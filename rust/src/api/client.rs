use std::cmp::Ordering;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    committed_or_spooled_datamap, is_committed_datamap as s3_is_committed_datamap,
    is_empty_or_slash_only_key, normalize_folder_prefix as s3_normalize_folder_prefix,
    normalize_listing_prefix, normalize_manifest_datamap as s3_normalize_manifest_datamap,
    normalize_object_key, sanitize_download_filename, validate_and_normalize_folder_key,
    validate_and_normalize_object_key, SPOOLED_DATAMAP,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::{
    escape_shell_double_quoted, unescape_shell_double_quoted,
    validate_tenant_name as s3_validate_tenant_name,
};

#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
    flutter_rust_bridge::setup_default_user_utils();
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ConnectionConfig {
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub passphrase: String,
}

impl std::fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("passphrase", &"***REDACTED***")
            .finish()
    }
}

fn extract_embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    if !v6.is_loopback() && !v6.is_unspecified() {
        if let Some(v4) = v6.to_ipv4() {
            return Some(v4);
        }
    }
    let segs = v6.segments();
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0]
        || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0]
    {
        return Some(std::net::Ipv4Addr::from(
            ((segs[6] as u32) << 16) | (segs[7] as u32),
        ));
    }
    None
}

fn validate_endpoint_ipv4(v4: std::net::Ipv4Addr) -> Result<(), String> {
    if v4.octets()[0] == 0 {
        return Err(format!(
            "Forbidden: Unspecified IPv4 address ({v4}) is rejected"
        ));
    }
    if v4.is_link_local() {
        return Err(format!(
            "Forbidden: Cloud metadata service or link-local IP ({v4}) is rejected"
        ));
    }
    if v4 == std::net::Ipv4Addr::new(100, 100, 100, 200) {
        return Err(
            "Forbidden: Cloud metadata service IP (100.100.100.200) is rejected".to_string(),
        );
    }
    if v4.is_multicast() || v4.is_broadcast() {
        return Err(format!(
            "Forbidden: Multicast or broadcast IPv4 address ({v4}) is rejected"
        ));
    }
    Ok(())
}

fn validate_endpoint_ipv6(v6: std::net::Ipv6Addr) -> Result<(), String> {
    if v6.is_unspecified() {
        return Err("Forbidden: Unspecified IPv6 address (::) is rejected".to_string());
    }
    if v6.is_multicast() {
        return Err(format!(
            "Forbidden: Multicast IPv6 address ({v6}) is rejected"
        ));
    }
    let segs = v6.segments();
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(format!(
            "Forbidden: Link-local IPv6 address ({v6}) is rejected"
        ));
    }
    if segs[0] == 0xfd00 && segs[1] == 0x0ec2 {
        return Err(format!(
            "Forbidden: Cloud metadata service IPv6 address ({v6}) is rejected"
        ));
    }
    if let Some(v4) = extract_embedded_ipv4(v6) {
        validate_endpoint_ipv4(v4)?;
    }
    Ok(())
}

fn validate_endpoint_ip(ip: std::net::IpAddr) -> Result<(), String> {
    match ip {
        std::net::IpAddr::V4(v4) => validate_endpoint_ipv4(v4),
        std::net::IpAddr::V6(v6) => validate_endpoint_ipv6(v6),
    }
}

fn validate_endpoint_domain(domain: &str) -> Result<(), String> {
    let clean = domain.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty() {
        return Err("Endpoint must include a host name or IP address".to_string());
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
        return Err(format!(
            "Forbidden: Cloud metadata service host ({domain}) is rejected"
        ));
    }
    Ok(())
}

fn parse_and_validate_endpoint(endpoint: &str) -> Result<url::Url, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("Endpoint cannot be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Forbidden: Endpoint contains null bytes".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c == '\x7f')
    {
        return Err("Endpoint cannot contain whitespace or control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        r
    } else if let Some(r) = lower.strip_prefix("https://") {
        r
    } else {
        return Err("Endpoint must start with http:// or https://".to_string());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("Endpoint must include a host name or IP address".to_string());
    }
    if authority.contains('\\') {
        return Err("Forbidden: Endpoint authority cannot contain backslashes".to_string());
    }
    if authority.contains('@') {
        return Err("Forbidden: Endpoint URL cannot contain userinfo credentials".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("Invalid endpoint URL: {e}"))?;
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            validate_endpoint_ip(std::net::IpAddr::V4(v4))?;
            let raw_host = authority.split(':').next().unwrap_or("");
            if raw_host.parse::<std::net::Ipv4Addr>() != Ok(v4) {
                return Err(format!(
                    "Forbidden: Non-canonical IPv4 address encoding ({raw_host}) is rejected"
                ));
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
        None => Err("Endpoint must include a host name or IP address".to_string()),
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    parse_and_validate_endpoint(endpoint).map(|_| ())
}

#[flutter_rust_bridge::frb(sync)]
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
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_bucket_name(name: &str) -> Result<(), String> {
    crate::s3_utils::validate_bucket_name(name)
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_object_key(key: &str) -> Result<(), String> {
    crate::s3_utils::validate_object_key(key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassphraseRating {
    Weak,
    Fair,
    Good,
    Strong,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseStrengthInfo {
    pub rating: PassphraseRating,
    pub score: u8,
    pub feedback: String,
    pub is_acceptable: bool,
}

#[flutter_rust_bridge::frb(sync)]
pub fn evaluate_passphrase_strength(passphrase: &str) -> PassphraseStrengthInfo {
    let len = passphrase.len();
    if len == 0 {
        return PassphraseStrengthInfo {
            rating: PassphraseRating::Weak,
            score: 0,
            feedback: "Passphrase is empty. Zero-knowledge encryption requires a strong passphrase.".to_string(),
            is_acceptable: false,
        };
    }

    let has_lower = passphrase.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    let has_symbol = passphrase.chars().any(|c| !c.is_ascii_alphanumeric());

    let mut score = 0u8;
    if len >= 8 {
        score += 1;
    }
    if len >= 12 {
        score += 1;
    }
    let varieties = [has_lower, has_upper, has_digit, has_symbol].iter().filter(|&&v| v).count();
    if varieties >= 3 {
        score += 1;
    }
    if varieties == 4 && len >= 14 {
        score += 1;
    }

    let (rating, feedback, is_acceptable) = match score {
        0 | 1 => (
            PassphraseRating::Weak,
            "Weak: Passphrase should be at least 12 characters with mixed letters, numbers, and symbols.".to_string(),
            false,
        ),
        2 => (
            PassphraseRating::Fair,
            "Fair: Moderate protection. Recommended: 12+ characters with symbols.".to_string(),
            true,
        ),
        3 => (
            PassphraseRating::Good,
            "Good: Strong zero-knowledge protection for your vault.".to_string(),
            true,
        ),
        _ => (
            PassphraseRating::Strong,
            "Strong: Excellent high-entropy cryptographic passphrase.".to_string(),
            true,
        ),
    };

    PassphraseStrengthInfo {
        rating,
        score,
        feedback,
        is_acceptable,
    }
}

impl ConnectionConfig {
    #[flutter_rust_bridge::frb(sync)]
    pub fn default_config() -> Self {
        Self {
            endpoint: "http://127.0.0.1:8080".to_string(),
            tenant: String::new(),
            bucket: String::new(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: String::new(),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_valid(&self) -> bool {
        validate_endpoint(&self.endpoint).is_ok()
            && !self.tenant.trim().is_empty()
            && validate_bucket_name(self.bucket.trim()).is_ok()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
            && !self.passphrase.trim().is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub is_connected: bool,
    pub message: String,
    pub spool_used_bytes: Option<u64>,
    pub spool_max_bytes: Option<u64>,
    pub pending_uploads: Option<u64>,
    pub tenant_used_bytes: Option<u64>,
    pub tenant_quota_bytes: Option<u64>,
    pub tenant_monthly_used_bytes: Option<u64>,
    pub tenant_monthly_quota_bytes: Option<u64>,
}

fn extract_metric_labels_and_val<'a>(line: &'a str, prefix: &str) -> Option<(Option<&'a str>, u64)> {
    let trimmed = line.trim();
    if trimmed.starts_with('#') {
        return None;
    }
    let rest = trimmed.strip_prefix(prefix)?;
    let (labels, val_section) = if let Some(after_open) = rest.strip_prefix('{') {
        let mut in_quotes = false;
        let mut escaped = false;
        let mut close_idx = None;
        for (idx, ch) in after_open.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if in_quotes {
                match ch {
                    '\\' => escaped = true,
                    '"' => in_quotes = false,
                    _ => {}
                }
            } else {
                match ch {
                    '"' => in_quotes = true,
                    '}' => {
                        close_idx = Some(idx);
                        break;
                    }
                    _ => {}
                }
            }
        }
        let idx = close_idx?;
        (Some(&after_open[..idx]), &after_open[idx + 1..])
    } else if rest.is_empty() || rest.starts_with(char::is_whitespace) {
        (None, rest)
    } else {
        return None;
    };
    let token = val_section.split_whitespace().next()?;
    let val = token.parse::<u64>().ok().or_else(|| {
        token
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0 && *v <= u64::MAX as f64)
            .map(|v| v.round() as u64)
    })?;
    Some((labels, val))
}

fn extract_metric_val(line: &str, prefix: &str) -> Option<u64> {
    extract_metric_labels_and_val(line, prefix).map(|(_, val)| val)
}

fn parse_prometheus_labels(labels: &str) -> Option<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut rest = labels.trim();
    while !rest.is_empty() {
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim_start();
            continue;
        }
        let eq_idx = rest.find('=')?;
        let key = rest[..eq_idx].trim();
        if key.is_empty() {
            return None;
        }
        rest = rest[eq_idx + 1..].trim_start();
        rest = rest.strip_prefix('"')?;
        let mut value = String::new();
        let mut escaped = false;
        let mut closed = false;
        let mut consumed = 0usize;
        for (idx, ch) in rest.char_indices() {
            consumed = idx + ch.len_utf8();
            if escaped {
                match ch {
                    'n' => value.push('\n'),
                    '\\' => value.push('\\'),
                    '"' => value.push('"'),
                    other => {
                        value.push('\\');
                        value.push(other);
                    }
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                value.push(ch);
            }
        }
        if !closed {
            return None;
        }
        out.push((key.to_string(), value));
        rest = rest[consumed..].trim_start();
    }
    Some(out)
}

fn extract_tenant_metric_bytes(body: &str, metric_prefix: &str, tenant_id: &str) -> Option<u64> {
    let clean_tenant = tenant_id.trim();
    let mut fallback_val = None;
    let mut unlabeled_count = 0usize;

    for line in body.lines() {
        if let Some((labels, val)) = extract_metric_labels_and_val(line, metric_prefix) {
            if !clean_tenant.is_empty() {
                match labels {
                    None => {
                        unlabeled_count += 1;
                        if fallback_val.is_none() {
                            fallback_val = Some(val);
                        }
                    }
                    Some(lbl_str) => {
                        let Some(pairs) = parse_prometheus_labels(lbl_str) else {
                            continue;
                        };
                        if let Some((_, tid)) = pairs.iter().find(|(k, _)| k == "tenant_id") {
                            if tid.trim() == clean_tenant {
                                return Some(val);
                            }
                            // Line carries an explicit `tenant_id="..."` for a different tenant;
                            // never adopt another tenant's metric as fallback.
                        } else if !pairs.iter().any(|(k, _)| k == "tenant") {
                            // Only metric lines with no `tenant_id` or `tenant` label qualify
                            // as fallback when `clean_tenant` is non-empty.
                            unlabeled_count += 1;
                            if fallback_val.is_none() {
                                fallback_val = Some(val);
                            }
                        }
                    }
                }
            } else if fallback_val.is_none() {
                fallback_val = Some(val);
            }
        }
    }

    if clean_tenant.is_empty() || unlabeled_count == 1 {
        fallback_val
    } else {
        None
    }
}

fn extract_tenant_quota_bytes(body: &str, tenant_id: &str) -> Option<u64> {
    extract_tenant_metric_bytes(body, "s3nomi_tenant_quota_bytes", tenant_id)
}

#[flutter_rust_bridge::frb(sync)]
pub fn parse_metrics_response(status_code: u16, body: &str) -> ConnectionStatus {
    parse_metrics_response_for_tenant(status_code, body, "")
}

#[flutter_rust_bridge::frb(sync)]
pub fn parse_metrics_response_for_tenant(
    status_code: u16,
    body: &str,
    tenant_id: &str,
) -> ConnectionStatus {
    if status_code != 200 {
        return ConnectionStatus {
            is_connected: false,
            message: format!("Gateway returned HTTP error status: {status_code}"),
            spool_used_bytes: None,
            spool_max_bytes: None,
            pending_uploads: None,
            tenant_used_bytes: None,
            tenant_quota_bytes: None,
            tenant_monthly_used_bytes: None,
            tenant_monthly_quota_bytes: None,
        };
    }

    if !body.contains("s3nomi_spool")
        && !body.contains("s3nomi_tenant_")
        && !body.contains("s3nomi_pending_uploads")
    {
        return ConnectionStatus {
            is_connected: false,
            message: "Connected to host, but S3nomi metrics not confirmed.".to_string(),
            spool_used_bytes: None,
            spool_max_bytes: None,
            pending_uploads: None,
            tenant_used_bytes: None,
            tenant_quota_bytes: None,
            tenant_monthly_used_bytes: None,
            tenant_monthly_quota_bytes: None,
        };
    }

    let mut spool_used = None;
    let mut spool_max = None;
    let mut pending_uploads = None;

    for line in body.lines() {
        if let Some(val) = extract_metric_val(line, "s3nomi_spool_used_bytes") {
            spool_used = Some(val);
        } else if let Some(val) = extract_metric_val(line, "s3nomi_spool_max_bytes") {
            spool_max = Some(val);
        } else if let Some(val) = extract_metric_val(line, "s3nomi_pending_uploads") {
            pending_uploads = Some(val);
        }
    }

    let tenant_used_bytes =
        extract_tenant_metric_bytes(body, "s3nomi_tenant_used_bytes", tenant_id);
    let tenant_quota_bytes = extract_tenant_quota_bytes(body, tenant_id);
    let tenant_monthly_used_bytes =
        extract_tenant_metric_bytes(body, "s3nomi_tenant_monthly_used_bytes", tenant_id);
    let tenant_monthly_quota_bytes =
        extract_tenant_metric_bytes(body, "s3nomi_tenant_monthly_quota_bytes", tenant_id);

    ConnectionStatus {
        is_connected: true,
        message: "Connected to S3nomi Gateway! Spool cache active.".to_string(),
        spool_used_bytes: spool_used,
        spool_max_bytes: spool_max,
        pending_uploads,
        tenant_used_bytes,
        tenant_quota_bytes,
        tenant_monthly_used_bytes,
        tenant_monthly_quota_bytes,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMetadata {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified_epoch_ms: i64,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

impl ObjectMetadata {
    #[flutter_rust_bridge::frb(sync)]
    pub fn format_size(&self) -> String {
        format_bytes(self.size_bytes)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_folder(&self) -> bool {
        self.key.ends_with('/')
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_display_name(&self, prefix: String) -> String {
        if !prefix.is_empty() && self.key.starts_with(&prefix) {
            self.key[prefix.len()..].to_string()
        } else {
            self.key.clone()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3FolderListing {
    pub current_prefix: String,
    pub subfolders: Vec<String>,
    pub files: Vec<ObjectMetadata>,
}

#[flutter_rust_bridge::frb(sync)]
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StorageQuotaInfo {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub used_display: String,
    pub total_display: String,
    pub ratio: f64,
    pub monthly_used_bytes: u64,
    pub monthly_total_bytes: u64,
    pub monthly_used_display: String,
    pub monthly_total_display: String,
    pub monthly_ratio: f64,
    pub pending_uploads: u64,
}

#[flutter_rust_bridge::frb(sync)]
pub fn calculate_quota(used_bytes: u64, total_bytes: u64) -> StorageQuotaInfo {
    calculate_tenant_quota(used_bytes, total_bytes, 0, 0, 0)
}

#[flutter_rust_bridge::frb(sync)]
pub fn calculate_tenant_quota(
    used_bytes: u64,
    total_bytes: u64,
    monthly_used_bytes: u64,
    monthly_total_bytes: u64,
    pending_uploads: u64,
) -> StorageQuotaInfo {
    let ratio = match total_bytes.cmp(&0) {
        Ordering::Equal => 0.0,
        _ => (used_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0),
    };
    let monthly_ratio = match monthly_total_bytes.cmp(&0) {
        Ordering::Equal => 0.0,
        _ => (monthly_used_bytes as f64 / monthly_total_bytes as f64).clamp(0.0, 1.0),
    };

    StorageQuotaInfo {
        used_bytes,
        total_bytes,
        used_display: format_bytes(used_bytes),
        total_display: format_bytes(total_bytes),
        ratio,
        monthly_used_bytes,
        monthly_total_bytes,
        monthly_used_display: format_bytes(monthly_used_bytes),
        monthly_total_display: format_bytes(monthly_total_bytes),
        monthly_ratio,
        pending_uploads,
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_platform_downloads_dir() -> String {
    #[cfg(target_arch = "wasm32")]
    {
        return "Downloads".to_string();
    }
    #[cfg(not(target_arch = "wasm32"))]
    if let Some(dir) = dirs::download_dir() {
        dir.to_string_lossy().to_string()
    } else if let Ok(home) = std::env::var("HOME") {
        let path = std::path::Path::new(&home).join("Downloads");
        path.to_string_lossy().to_string()
    } else {
        std::env::current_dir()
            .map(|p| p.join("Downloads").to_string_lossy().to_string())
            .unwrap_or_else(|_| "Downloads".to_string())
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct LocalServerInfo {
    pub pid: u32,
    pub port: u16,
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub is_running: bool,
    pub message: String,
}

impl std::fmt::Debug for LocalServerInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalServerInfo")
            .field("pid", &self.pid)
            .field("port", &self.port)
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("is_running", &self.is_running)
            .field("message", &self.message)
            .finish()
    }
}

#[flutter_rust_bridge::frb(ignore)]
pub fn find_s3nomi_binary(name: &str) -> Option<std::path::PathBuf> {
    if let Ok(disabled) = std::env::var(format!("DISABLE_{}_BIN", name.to_uppercase())) {
        if disabled == "1" {
            return None;
        }
    }

    if let Ok(env_path) = std::env::var(format!("{}_BIN", name.to_uppercase())) {
        let p = std::path::PathBuf::from(env_path);
        if p.exists() {
            return Some(p);
        }
    }

    if let Ok(s3nomi_dir) = std::env::var("S3NOMI_DIR") {
        let base = std::path::PathBuf::from(s3nomi_dir);
        for profile in ["release", "debug"] {
            let p = base.join("target").join(profile).join(name);
            if p.exists() {
                return Some(p);
            }
        }
    }

    let candidates = [
        format!("../s3nomi/target/release/{name}"),
        format!("../s3nomi/target/debug/{name}"),
        format!("../../s3nomi/target/release/{name}"),
        format!("../../s3nomi/target/debug/{name}"),
    ];

    for candidate in &candidates {
        let p = std::path::PathBuf::from(candidate);
        if p.exists() {
            return Some(p);
        }
    }

    None
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_local_s3nomi_running(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    let addr: SocketAddr = match format!("127.0.0.1:{}", port).parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(250)) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let auth_header = std::env::var("S3NOMI_METRICS_TOKEN")
            .ok()
            .map(|mut s| {
                let trimmed = s.trim().to_string();
                s.zeroize();
                trimmed
            })
            .filter(|s| !s.is_empty())
            .map(|tok| Zeroizing::new(format!("Authorization: Bearer {}\r\n", tok)))
            .unwrap_or_default();
        let req = Zeroizing::new(format!(
            "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n{}Connection: close\r\n\r\n",
            port,
            auth_header.as_str()
        ));
        if stream.write_all(req.as_bytes()).is_ok() {
            let mut buf = [0u8; 1024];
            let mut total = 0usize;
            while total < buf.len() {
                match stream.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n;
                        let partial = String::from_utf8_lossy(&buf[..total]);
                        if partial.contains("200 OK")
                            || partial.contains("s3nomi_spool_max_bytes")
                            || partial.contains("# Unauthorized: Invalid or missing metrics token")
                        {
                            return true;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }
    }
    false
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    if let Ok(status_str) = std::fs::read_to_string(format!("/proc/{}/status", pid)) {
        for line in status_str.lines() {
            if let Some(state) = line.strip_prefix("State:") {
                if state.trim_start().starts_with('Z') {
                    return false;
                }
            }
        }
    }
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

#[cfg(unix)]
fn send_unix_signal(pid: u32, sig: libc::c_int) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

#[cfg(unix)]
fn collect_descendant_pids(parent_pid: u32) -> Vec<u32> {
    let self_pid = std::process::id();
    if parent_pid == 0 || parent_pid == self_pid {
        return Vec::new();
    }
    let mut descendants = Vec::new();
    let mut queue = std::collections::VecDeque::new();
    let mut visited = std::collections::HashSet::new();
    queue.push_back(parent_pid);
    visited.insert(parent_pid);

    if let Ok(proc_entries) = std::fs::read_dir("/proc") {
        let mut procs: Vec<(u32, u32, u32)> = Vec::new();
        for entry in proc_entries.flatten() {
            let file_name = entry.file_name();
            let Some(pid) = file_name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if pid == 0 {
                continue;
            }
            if let Ok(stat_str) = std::fs::read_to_string(entry.path().join("stat")) {
                if let Some(end_comm) = stat_str.rfind(')') {
                    let fields: Vec<&str> = stat_str[end_comm + 1..].split_whitespace().collect();
                    if fields.len() >= 3 {
                        let ppid = fields[1].parse::<u32>().unwrap_or(0);
                        let pgrp = fields[2].parse::<u32>().unwrap_or(0);
                        procs.push((pid, ppid, pgrp));
                    }
                }
            }
        }

        let group_pids: Vec<u32> = procs
            .iter()
            .filter_map(|&(pid, _, pgrp)| (pgrp == parent_pid && pid > 0).then_some(pid))
            .collect();
        if !group_pids.contains(&self_pid) {
            for gpid in group_pids {
                if visited.insert(gpid) {
                    descendants.push(gpid);
                    queue.push_back(gpid);
                }
            }
        }

        while let Some(ppid) = queue.pop_front() {
            for &(child_pid, proc_ppid, _) in &procs {
                if proc_ppid == ppid
                    && child_pid > 0
                    && child_pid != self_pid
                    && visited.insert(child_pid)
                {
                    descendants.push(child_pid);
                    queue.push_back(child_pid);
                }
            }
        }
        return descendants;
    }

    if let Ok(out) = std::process::Command::new("pgrep")
        .arg("-g")
        .arg(parent_pid.to_string())
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let group_pids: Vec<u32> = stdout
            .lines()
            .filter_map(|l| l.trim().parse::<u32>().ok())
            .filter(|&p| p > 0)
            .collect();
        if !group_pids.contains(&self_pid) {
            for gpid in group_pids {
                if visited.insert(gpid) {
                    descendants.push(gpid);
                    queue.push_back(gpid);
                }
            }
        }
    }

    while let Some(ppid) = queue.pop_front() {
        if let Ok(out) = std::process::Command::new("pgrep")
            .arg("-P")
            .arg(ppid.to_string())
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Ok(child_pid) = line.trim().parse::<u32>() {
                    if child_pid > 0 && child_pid != self_pid && visited.insert(child_pid) {
                        descendants.push(child_pid);
                        queue.push_back(child_pid);
                    }
                }
            }
        }
    }
    descendants
}

#[cfg(unix)]
fn single_pid_uses_run_dir(pid: u32, run_dir: &str) -> bool {
    if pid == 0 || pid == std::process::id() || run_dir.trim().is_empty() {
        return false;
    }
    if let Ok(cmdline) = std::fs::read(format!("/proc/{}/cmdline", pid)) {
        let cmd_str = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        if cmd_str.contains(run_dir) || cmd_str.contains("s3nomi") {
            return true;
        }
    }
    if let Ok(entries) = std::fs::read_dir(format!("/proc/{}/fd", pid)) {
        for entry in entries.flatten() {
            if let Ok(target) = std::fs::read_link(entry.path()) {
                if target.to_string_lossy().contains(run_dir) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(unix)]
fn pid_uses_run_dir(pid: u32, run_dir: &str) -> bool {
    if single_pid_uses_run_dir(pid, run_dir) {
        return true;
    }
    for cpid in collect_descendant_pids(pid) {
        if single_pid_uses_run_dir(cpid, run_dir) {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn terminate_existing_server_for_dir(run_dir: &str, pid_path: &str) -> bool {
    let self_pid = std::process::id();
    let mut stopped_any = false;
    let mut killed_pids = std::collections::HashSet::new();

    if let Ok(pid_str) = std::fs::read_to_string(pid_path) {
        if let Ok(old_pid) = pid_str.trim().parse::<u32>() {
            if old_pid > 0 && old_pid != self_pid && pid_uses_run_dir(old_pid, run_dir) {
                if let Ok(true) = stop_local_s3nomi_gateway(old_pid) {
                    stopped_any = true;
                }
                killed_pids.insert(old_pid);
            }
        }
    }

    if !run_dir.trim().is_empty() {
        if let Ok(out) = std::process::Command::new("pgrep")
            .arg("-f")
            .arg(run_dir)
            .output()
        {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                if let Ok(pid) = line.trim().parse::<u32>() {
                    if pid > 0 && pid != self_pid && !killed_pids.contains(&pid) {
                        if let Ok(true) = stop_local_s3nomi_gateway(pid) {
                            stopped_any = true;
                        }
                        killed_pids.insert(pid);
                    }
                }
            }
        }
    }

    stopped_any
}

#[cfg(unix)]
const STOP_SERVER_POLL_INTERVAL_MS: u64 = 50;
#[cfg(unix)]
const STOP_SERVER_GRACE_PERIOD_MS: u64 = 3_000;
#[cfg(unix)]
const STOP_SERVER_MAX_POLLS: usize =
    (STOP_SERVER_GRACE_PERIOD_MS / STOP_SERVER_POLL_INTERVAL_MS) as usize;

#[flutter_rust_bridge::frb(sync)]
pub fn stop_local_s3nomi_gateway(pid: u32) -> Result<bool, String> {
    if pid == 0 {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        let descendants = collect_descendant_pids(pid);
        let signaled_parent = send_unix_signal(pid, libc::SIGTERM);
        if !signaled_parent && descendants.is_empty() {
            return Ok(false);
        }
        let mut signaled_descendants = false;
        for poll_idx in 0..=STOP_SERVER_MAX_POLLS {
            if !is_pid_alive(pid) {
                if !signaled_descendants {
                    signaled_descendants = true;
                    for &cpid in &descendants {
                        if is_pid_alive(cpid) {
                            let _ = send_unix_signal(cpid, libc::SIGTERM);
                        }
                    }
                }
                if descendants.iter().all(|&cpid| !is_pid_alive(cpid)) {
                    return Ok(true);
                }
            }
            if poll_idx < STOP_SERVER_MAX_POLLS {
                std::thread::sleep(std::time::Duration::from_millis(
                    STOP_SERVER_POLL_INTERVAL_MS,
                ));
            }
        }
        for cpid in collect_descendant_pids(pid) {
            let _ = send_unix_signal(cpid, libc::SIGKILL);
        }
        for &cpid in &descendants {
            let _ = send_unix_signal(cpid, libc::SIGKILL);
        }
        let _ = send_unix_signal(pid, libc::SIGKILL);
        for _ in 0..20 {
            if !is_pid_alive(pid) && descendants.iter().all(|&cpid| !is_pid_alive(cpid)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        Ok(true)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = pid;
        return Ok(false);
    }
    #[cfg(all(not(unix), not(target_arch = "wasm32")))]
    {
        let status = std::process::Command::new("taskkill")
            .arg("/F")
            .arg("/PID")
            .arg(pid.to_string())
            .status();
        match status {
            Ok(s) => Ok(s.success()),
            Err(e) => Err(format!("Failed to stop PID {}: {}", pid, e)),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_secure_server_dir_meta(dir: &std::path::Path, meta: &std::fs::Metadata) -> Result<(), String> {
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Security error: refusing to use symlinked server directory {}",
            dir.display()
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(format!(
            "Security error: server directory path {} is not a directory",
            dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = unsafe { libc::geteuid() };
        if meta.uid() != current_uid {
            return Err(format!(
                "Security error: server directory {} is owned by UID {}, expected {}",
                dir.display(),
                meta.uid(),
                current_uid
            ));
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn ensure_secure_server_dir(dir: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        verify_secure_server_dir_meta(dir, &meta)?;
    } else {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Failed to create server directory {}: {}", dir.display(), e))?;
    }
    let meta = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("Failed to inspect server directory {}: {}", dir.display(), e))?;
    verify_secure_server_dir_meta(dir, &meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            format!(
                "Failed to set 0700 permissions on server directory {}: {}",
                dir.display(),
                e
            )
        })?;
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn open_secure_server_file_for_write(path: &std::path::Path) -> Result<std::fs::File, String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Security error: refusing to write to symlink {}",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "Security error: server file path {} is not a regular file",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let current_uid = unsafe { libc::geteuid() };
            if meta.uid() != current_uid {
                return Err(format!(
                    "Security error: server file {} is owned by UID {}, expected {}",
                    path.display(),
                    meta.uid(),
                    current_uid
                ));
            }
        }
        let _ = std::fs::remove_file(path);
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed to create secure file {}: {}", path.display(), e))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| format!("Failed to inspect secure file {}: {}", path.display(), e))?;
    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
        let _ = std::fs::remove_file(path);
        return Err(format!(
            "Security error: opened file {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

#[cfg(not(target_arch = "wasm32"))]
fn write_secure_server_file(path: &std::path::Path, content: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut file = open_secure_server_file_for_write(path)?;
    file.write_all(content)
        .map_err(|e| format!("Failed to write to {}: {}", path.display(), e))?;
    file.sync_all()
        .map_err(|e| format!("Failed to sync {}: {}", path.display(), e))?;
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn read_secure_server_file_to_string(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to inspect {}: {}", path.display(), e))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "Security error: refusing to read symlink {}",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "Security error: {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = unsafe { libc::geteuid() };
        if meta.uid() != current_uid {
            return Err(format!(
                "Security error: {} is owned by UID {}, expected {}",
                path.display(),
                meta.uid(),
                current_uid
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed to open {}: {}", path.display(), e))?;
    let mut out = String::new();
    file.take(64 * 1024)
        .read_to_string(&mut out)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    Ok(out)
}

#[flutter_rust_bridge::frb(sync)]
pub fn shutdown_and_cleanup_local_server(port: u16, pid: u32) -> Result<bool, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (port, pid);
        return Ok(false);
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut did_stop = false;
        if pid > 0 {
            if let Ok(stopped) = stop_local_s3nomi_gateway(pid) {
                did_stop = stopped;
            }
        }
        if port > 0 {
            let temp_dir = std::env::temp_dir();
            for prefix in ["s3nomi_srv_", "s3nomi_test_"] {
                let run_path = temp_dir.join(format!("{prefix}{port}"));
                let Ok(meta) = std::fs::symlink_metadata(&run_path) else {
                    continue;
                };
                if verify_secure_server_dir_meta(&run_path, &meta).is_err() {
                    continue;
                }
                #[cfg(unix)]
                {
                    let pid_path = run_path.join("server.pid");
                    if terminate_existing_server_for_dir(
                        &run_path.to_string_lossy(),
                        &pid_path.to_string_lossy(),
                    ) {
                        did_stop = true;
                    }
                }
                let _ = std::fs::remove_dir_all(&run_path);
            }
        }
        Ok(did_stop || port > 0)
    }
}

pub fn start_local_s3nomi_gateway(
    port: u16,
    tenant: String,
    bucket: String,
) -> Result<LocalServerInfo, String> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (port, tenant, bucket);
        return Err(
            "Local S3nomi server cannot be spawned from a web browser. Connect to a running S3nomi gateway endpoint instead."
                .to_string(),
        );
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
    if port == 0 {
        return Err("Invalid port 0: Port must be between 1 and 65535".to_string());
    }

    let tenant_clean = if tenant.trim().is_empty() {
        "dev-tenant".to_string()
    } else {
        tenant.trim().to_string()
    };

    let bucket_clean = if bucket.trim().is_empty() {
        "dev-bucket".to_string()
    } else {
        bucket.trim().to_string()
    };

    s3_validate_tenant_name(&tenant_clean)?;
    validate_bucket_name(&bucket_clean)?;

    let endpoint = format!("http://127.0.0.1:{}", port);
    let temp_dir = std::env::temp_dir();
    let srv_dir = temp_dir.join(format!("s3nomi_srv_{}", port));
    let legacy_test_dir = temp_dir.join(format!("s3nomi_test_{}", port));

    // Reject symlinked or foreign-owned server directory before reading or modifying anything.
    if let Ok(meta) = std::fs::symlink_metadata(&srv_dir) {
        verify_secure_server_dir_meta(&srv_dir, &meta)?;
    }
    if let Ok(meta) = std::fs::symlink_metadata(&legacy_test_dir) {
        verify_secure_server_dir_meta(&legacy_test_dir, &meta)?;
    }

    let run_dir = srv_dir.to_string_lossy().to_string();
    let spool_dir = format!("{}/spool", run_dir);
    let db_path = format!("{}/s3nomi.db", run_dir);
    let log_path = format!("{}/server.log", run_dir);
    let pid_path = format!("{}/server.pid", run_dir);
    let env_path = format!("{}/credentials.env", run_dir);

    // If already running on this port, reuse only when valid credentials match
    // (checking both s3nomi_srv_{port} and s3nomi_test_{port} from scripts/test_server.sh).
    if is_local_s3nomi_running(port) {
        let candidate_dirs = [&srv_dir, &legacy_test_dir];
        let mut access_key = String::new();
        let mut secret_key = String::new();
        let mut env_tenant = String::new();
        let mut env_bucket = String::new();
        let mut active_dir = &srv_dir;

        for cand_dir in candidate_dirs {
            let cand_env = cand_dir.join("credentials.env");
            if let Ok(content) = read_secure_server_file_to_string(&cand_env) {
                let mut ak_found = String::new();
                let mut sk_found = String::new();
                let mut tn_found = String::new();
                let mut bk_found = String::new();
                for line in content.lines() {
                    if let Some(ak) = line.strip_prefix("export AWS_ACCESS_KEY_ID=\"") {
                        ak_found = unescape_shell_double_quoted(ak.trim_end_matches('"').trim());
                    } else if let Some(sk) = line.strip_prefix("export AWS_SECRET_ACCESS_KEY=\"") {
                        sk_found = unescape_shell_double_quoted(sk.trim_end_matches('"').trim());
                    } else if let Some(tn) = line.strip_prefix("export S3NOMI_TEST_TENANT=\"") {
                        tn_found = unescape_shell_double_quoted(tn.trim_end_matches('"').trim());
                    } else if let Some(bk) = line.strip_prefix("export S3NOMI_TEST_BUCKET=\"") {
                        bk_found = unescape_shell_double_quoted(bk.trim_end_matches('"').trim());
                    }
                }
                if !ak_found.is_empty() && !sk_found.is_empty() {
                    access_key = ak_found;
                    secret_key = sk_found;
                    env_tenant = tn_found;
                    env_bucket = bk_found;
                    active_dir = cand_dir;
                    break;
                }
            }
        }

        let has_fjall_db = active_dir.join("s3nomi.db").join("version").exists()
            || std::path::Path::new(&db_path).join("version").exists();
        let effective_env_tenant = if env_tenant.is_empty() {
            "dev-tenant"
        } else {
            env_tenant.as_str()
        };
        let effective_env_bucket = if env_bucket.is_empty() {
            "dev-bucket"
        } else {
            env_bucket.as_str()
        };
        let tenant_matches = effective_env_tenant == tenant_clean;
        let bucket_matches = effective_env_bucket == bucket_clean;
        let can_reuse =
            !access_key.is_empty() && !secret_key.is_empty() && tenant_matches && bucket_matches;

        if can_reuse {
            let pid: u32 = read_secure_server_file_to_string(&active_dir.join("server.pid"))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);

            return Ok(LocalServerInfo {
                pid,
                port,
                endpoint,
                tenant: tenant_clean,
                bucket: bucket_clean,
                access_key,
                secret_key,
                is_running: true,
                message: format!("S3nomi server is already active on port {}", port),
            });
        }

        if !has_fjall_db && (access_key.is_empty() || secret_key.is_empty()) {
            return Err(format!(
                "S3nomi server is already active on port {}, but valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY were not found in {}",
                port, env_path
            ));
        }
    }

    // Locate binaries
    let onboard_bin = find_s3nomi_binary("onboard").ok_or_else(|| {
        "Cannot find 'onboard' binary. Please build s3nomi via: (cd ../s3nomi && cargo build --release)".to_string()
    })?;
    let s3nomi_bin = find_s3nomi_binary("s3nomi").ok_or_else(|| {
        "Cannot find 's3nomi' binary. Please build s3nomi via: (cd ../s3nomi && cargo build --release)".to_string()
    })?;

    // Terminate any existing s3nomi process using /tmp/s3nomi_srv_{port} or /tmp/s3nomi_test_{port}
    // before running onboard so Fjall's exclusive directory lock on s3nomi.db is released.
    #[cfg(unix)]
    {
        terminate_existing_server_for_dir(&run_dir, &pid_path);
        if legacy_test_dir.exists() {
            let legacy_pid = legacy_test_dir.join("server.pid");
            terminate_existing_server_for_dir(
                &legacy_test_dir.to_string_lossy(),
                &legacy_pid.to_string_lossy(),
            );
        }
    }

    if !std::path::Path::new(&db_path).join("version").exists() {
        let _ = std::fs::remove_dir_all(&srv_dir);
    } else {
        let _ = std::fs::remove_file(&pid_path);
        let _ = std::fs::remove_file(&env_path);
    }
    ensure_secure_server_dir(&srv_dir)?;
    ensure_secure_server_dir(std::path::Path::new(&spool_dir))?;

    // 1. Provision tenant
    let onboard_output = match std::process::Command::new(&onboard_bin)
        .arg("--db")
        .arg(&db_path)
        .arg("--tenant")
        .arg(&tenant_clean)
        .arg("--bucket")
        .arg(&bucket_clean)
        .arg("--quota-gb")
        .arg("20")
        .output()
    {
        Ok(out) => out,
        Err(e) => return Err(format!("Failed to execute onboard: {}", e)),
    };

    if !onboard_output.status.success() {
        let err = String::from_utf8_lossy(&onboard_output.stderr);
        return Err(format!("Onboard failed: {}", err));
    }

    let onboard_stdout = String::from_utf8_lossy(&onboard_output.stdout);
    let mut access_key = String::new();
    let mut secret_key = String::new();

    for line in onboard_stdout.lines() {
        let trimmed = line.trim();
        if let Some(ak) = trimmed.strip_prefix("export AWS_ACCESS_KEY_ID=\"") {
            access_key = ak.trim_end_matches('"').trim().to_string();
        } else if let Some(sk) = trimmed.strip_prefix("export AWS_SECRET_ACCESS_KEY=\"") {
            secret_key = sk.trim_end_matches('"').trim().to_string();
        } else if let Some((k, v)) = trimmed.split_once(':') {
            if k.contains("Access Key ID") {
                access_key = v.trim().to_string();
            } else if k.contains("Secret Key") {
                secret_key = v.trim().to_string();
            } else {
                // Ignore other lines with colon
            }
        }
    }

    if access_key.is_empty() || secret_key.is_empty() {
        return Err(
            "Failed to parse onboard credentials: onboard did not output valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY".to_string(),
        );
    }

    let env_content = zeroize::Zeroizing::new(format!(
        "export AWS_ACCESS_KEY_ID=\"{}\"\nexport AWS_SECRET_ACCESS_KEY=\"{}\"\nexport AWS_ENDPOINT_URL=\"{}\"\nexport S3NOMI_TEST_BUCKET=\"{}\"\nexport S3NOMI_TEST_TENANT=\"{}\"\n",
        escape_shell_double_quoted(&access_key),
        escape_shell_double_quoted(&secret_key),
        escape_shell_double_quoted(&endpoint),
        escape_shell_double_quoted(&bucket_clean),
        escape_shell_double_quoted(&tenant_clean)
    ));
    write_secure_server_file(std::path::Path::new(&env_path), env_content.as_bytes())?;

    // 2. Launch s3nomi daemon
    let log_file = open_secure_server_file_for_write(std::path::Path::new(&log_path))
        .map_err(|e| format!("Failed to create log file {}: {}", log_path, e))?;
    let log_file_err = log_file
        .try_clone()
        .map_err(|e| format!("Failed to clone log file handle: {}", e))?;

    let mut cmd = std::process::Command::new(&s3nomi_bin);
    cmd.arg("--bind")
        .arg(format!("127.0.0.1:{}", port))
        .arg("--db")
        .arg(&db_path)
        .arg("--spool-dir")
        .arg(&spool_dir)
        .arg("--max-spool-gb")
        .arg("20")
        .arg("--upload-workers")
        .arg("2")
        .arg("--download-workers")
        .arg("4")
        .arg("--commit-batch-size")
        .arg("5")
        .arg("--commit-window-ms")
        .arg("100")
        .arg("--devnet")
        .stdin(std::process::Stdio::null())
        .stdout(log_file)
        .stderr(log_file_err);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Err(format!("Failed to spawn s3nomi process: {}", e)),
    };

    let mut child = child;
    let pid = child.id();
    if let Err(e) = write_secure_server_file(
        std::path::Path::new(&pid_path),
        pid.to_string().as_bytes(),
    ) {
        let _ = stop_local_s3nomi_gateway(pid);
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("Failed to write PID file {}: {}", pid_path, e));
    }

    let retries: usize = std::env::var("S3NOMI_HEALTH_RETRIES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(120);

    let mut healthy = false;
    for _ in 0..retries {
        std::thread::sleep(std::time::Duration::from_millis(200));
        if is_local_s3nomi_running(port) {
            healthy = true;
            break;
        }
    }

    if !healthy {
        let _ = stop_local_s3nomi_gateway(pid);
        #[cfg(unix)]
        terminate_existing_server_for_dir(&run_dir, &pid_path);
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&pid_path);
        return Err(format!(
            "S3nomi server failed health check on port {} within 35 seconds. See log at {}",
            port, log_path
        ));
    }

    std::thread::spawn(move || {
        let _ = child.wait();
    });

    Ok(LocalServerInfo {
        pid,
        port,
        endpoint,
        tenant: tenant_clean,
        bucket: bucket_clean,
        access_key,
        secret_key,
        is_running: true,
        message: format!("S3nomi daemon active on port {} (PID {})", port, pid),
    })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppDesignSystem {
    Auto,
    Material,
    Cupertino,
    Fluent,
}

#[flutter_rust_bridge::frb(sync)]
pub fn resolve_design_system(preference: AppDesignSystem, os_name: String) -> AppDesignSystem {
    if preference != AppDesignSystem::Auto {
        return preference;
    }
    let lower = os_name.to_lowercase();
    if lower.contains("windows") {
        AppDesignSystem::Fluent
    } else if lower.contains("macos") || lower.contains("darwin") || lower.contains("ios") {
        AppDesignSystem::Cupertino
    } else {
        AppDesignSystem::Material
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppThemeMode {
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppColorPreset {
    OceanBlue,
    ForestEmerald,
    NordicSlate,
    SunsetAmber,
    RoyalPurple,
    HighContrastMono,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorPresetDetails {
    pub preset: AppColorPreset,
    pub name: String,
    pub description: String,
    pub primary_hex_light: String,
    pub primary_hex_dark: String,
    pub accent_hex: String,
    pub wcag_rating: String,
    pub contrast_ratio_light: String,
    pub contrast_ratio_dark: String,
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_preset_details(preset: AppColorPreset) -> ColorPresetDetails {
    match preset {
        AppColorPreset::OceanBlue => ColorPresetDetails {
            preset,
            name: "Ocean Blue (Autonomi Default)".to_string(),
            description: "S3nomi signature deep blue and cyan with high readability".to_string(),
            primary_hex_light: "#1565C0".to_string(),
            primary_hex_dark: "#90CAF9".to_string(),
            accent_hex: "#00ACC1".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "8.4:1".to_string(),
            contrast_ratio_dark: "12.1:1".to_string(),
        },
        AppColorPreset::ForestEmerald => ColorPresetDetails {
            preset,
            name: "Forest Emerald".to_string(),
            description: "Deep forest green with tranquil high contrast".to_string(),
            primary_hex_light: "#1B5E20".to_string(),
            primary_hex_dark: "#81C784".to_string(),
            accent_hex: "#00897B".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "9.3:1".to_string(),
            contrast_ratio_dark: "10.5:1".to_string(),
        },
        AppColorPreset::NordicSlate => ColorPresetDetails {
            preset,
            name: "Nordic Slate".to_string(),
            description: "Neutral architectural slate and cool steel".to_string(),
            primary_hex_light: "#263238".to_string(),
            primary_hex_dark: "#B0BEC5".to_string(),
            accent_hex: "#546E7A".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "12.8:1".to_string(),
            contrast_ratio_dark: "11.2:1".to_string(),
        },
        AppColorPreset::SunsetAmber => ColorPresetDetails {
            preset,
            name: "Sunset Amber".to_string(),
            description: "Rich bronze and amber with high contrast".to_string(),
            primary_hex_light: "#BF360C".to_string(),
            primary_hex_dark: "#FFB74D".to_string(),
            accent_hex: "#FF8F00".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "7.9:1".to_string(),
            contrast_ratio_dark: "10.8:1".to_string(),
        },
        AppColorPreset::RoyalPurple => ColorPresetDetails {
            preset,
            name: "Royal Purple".to_string(),
            description: "Regal deep violet and lavender".to_string(),
            primary_hex_light: "#4A148C".to_string(),
            primary_hex_dark: "#CE93D8".to_string(),
            accent_hex: "#8E24AA".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "11.4:1".to_string(),
            contrast_ratio_dark: "9.8:1".to_string(),
        },
        AppColorPreset::HighContrastMono => ColorPresetDetails {
            preset,
            name: "High Contrast Monochrome".to_string(),
            description: "Maximum black and white contrast for extreme accessibility".to_string(),
            primary_hex_light: "#000000".to_string(),
            primary_hex_dark: "#FFFFFF".to_string(),
            accent_hex: "#616161".to_string(),
            wcag_rating: "WCAG AAA (Maximum)".to_string(),
            contrast_ratio_light: "21.0:1".to_string(),
            contrast_ratio_dark: "21.0:1".to_string(),
        },
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_all_preset_details() -> Vec<ColorPresetDetails> {
    vec![
        get_preset_details(AppColorPreset::OceanBlue),
        get_preset_details(AppColorPreset::ForestEmerald),
        get_preset_details(AppColorPreset::NordicSlate),
        get_preset_details(AppColorPreset::SunsetAmber),
        get_preset_details(AppColorPreset::RoyalPurple),
        get_preset_details(AppColorPreset::HighContrastMono),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppScreenMode {
    DesktopTablet,
    CompactMobile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppScreenLayoutPreference {
    Auto,
    DesktopTablet,
    CompactMobile,
}

#[flutter_rust_bridge::frb(sync)]
pub fn resolve_screen_mode(width_dp: f64) -> AppScreenMode {
    if width_dp >= 800.0 {
        AppScreenMode::DesktopTablet
    } else {
        AppScreenMode::CompactMobile
    }
}

/// Result of the network phase of a gateway sync, applied to the session afterwards.
#[derive(Debug, Clone, Default)]
pub struct GatewaySnapshot {
    pub buckets: Vec<String>,
    pub objects: Vec<ObjectMetadata>,
    /// True only when `objects` is the complete, successfully fetched remote listing
    /// (so objects absent from it may be pruned locally).
    pub objects_listed: bool,
    pub datamap_updates: Vec<ObjectMetadata>,
    pub tenant_used_bytes: Option<u64>,
    pub tenant_quota_bytes: Option<u64>,
    pub tenant_monthly_used_bytes: Option<u64>,
    pub tenant_monthly_quota_bytes: Option<u64>,
    pub pending_uploads: Option<u64>,
    pub spool_used_bytes: Option<u64>,
    pub spool_max_bytes: Option<u64>,
}

struct S3nomiSessionInner {
    config: ConnectionConfig,
    derived_key: Option<Zeroizing<[u8; 32]>>,
    http_client: S3HttpClient,
    metrics_token: Option<Zeroizing<String>>,
    buckets: Vec<String>,
    deleted_buckets: std::collections::HashSet<String>,
    current_bucket: String,
    objects: Vec<ObjectMetadata>,
    bucket_objects: std::collections::HashMap<String, Vec<ObjectMetadata>>,
    total_quota_bytes: u64,
    server_quota_synced: bool,
    tenant_used_bytes: Option<u64>,
    monthly_used_bytes: Option<u64>,
    monthly_quota_bytes: Option<u64>,
    pending_uploads: Option<u64>,
    spool_used_bytes: Option<u64>,
    spool_max_bytes: Option<u64>,
    design_system: AppDesignSystem,
    theme_mode: AppThemeMode,
    color_preset: AppColorPreset,
    screen_layout_pref: AppScreenLayoutPreference,
    spawned_server: Option<LocalServerInfo>,
    fast_mode: bool,
    /// Keys observed remotely during an in-flight streamed sync (None when idle).
    sync_seen_keys: Option<std::collections::HashSet<String>>,
    sync_bucket: String,
    /// Previously committed datamaps for `(bucket, key)` pairs that have since been
    /// overwritten by an uncommitted (`"spooled"`) upload.
    overwritten_datamaps: std::collections::HashMap<(String, String), String>,
}

impl Zeroize for S3nomiSessionInner {
    fn zeroize(&mut self) {
        self.config.zeroize();
        if let Some(key) = self.derived_key.as_mut() {
            key.zeroize();
        }
        self.derived_key = None;
        self.http_client.zeroize();
        if let Some(tok) = self.metrics_token.as_mut() {
            tok.zeroize();
        }
        self.metrics_token = None;
        if let Some(srv) = self.spawned_server.as_mut() {
            srv.zeroize();
        }
    }
}

#[flutter_rust_bridge::frb(opaque)]
pub struct S3nomiSession {
    inner: std::sync::RwLock<S3nomiSessionInner>,
}

impl Zeroize for S3nomiSession {
    fn zeroize(&mut self) {
        self.write_inner().zeroize();
    }
}

impl Drop for S3nomiSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for S3nomiSession {}

/// Owned connection details for streaming a bucket listing without borrowing the session.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GatewayListSource {
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: String,
    pub bucket: String,
}

impl std::fmt::Debug for GatewayListSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayListSource")
            .field("endpoint", &self.endpoint)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("bucket", &self.bucket)
            .finish()
    }
}

/// Streams the bucket listing to Dart one page at a time instead of buffering the
/// whole catalog in Rust. Errors surface as a stream error so the caller can skip pruning.
pub fn stream_gateway_objects(
    source: GatewayListSource,
    sink: crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), String> {
    // Report failures through the stream itself. Returning `Err` from a stream
    // function only rejects its (unawaited) Dart Future, which surfaces as an
    // uncaught async error instead of reaching the caller's `await for`.
    if let Err(e) = stream_gateway_objects_inner(source, &sink) {
        let _ = sink.add_error(e);
    }
    Ok(())
}

fn for_each_gateway_object_page<F>(
    source: &GatewayListSource,
    mut on_page: F,
) -> Result<(), String>
where
    F: FnMut(Vec<ObjectMetadata>) -> Result<(), String>,
{
    let http_client = S3HttpClient::new(
        source.endpoint.clone(),
        source.access_key.clone(),
        source.secret_key.clone(),
    );
    if !http_client.is_configured() {
        return Err("Not connected to an S3nomi gateway".to_string());
    }
    if !is_endpoint_secure(&source.endpoint) {
        return Err("Gateway endpoint is not secure (HTTPS or loopback required)".to_string());
    }
    let bucket = source.bucket.trim();
    if bucket.is_empty() {
        return Ok(());
    }
    http_client.list_objects_paged(bucket, "", |page| {
        let metas: Vec<ObjectMetadata> = page
            .into_iter()
            .map(|rec| ObjectMetadata {
                key: rec.key,
                size_bytes: rec.size_bytes,
                last_modified_epoch_ms: rec.last_modified,
                data_map: rec.data_map,
                batch_offset: rec.batch_offset,
                file_length: rec.file_length,
            })
            .collect();
        on_page(metas)
    })
}

fn stream_gateway_objects_inner(
    source: GatewayListSource,
    sink: &crate::frb_generated::StreamSink<Vec<ObjectMetadata>>,
) -> Result<(), String> {
    for_each_gateway_object_page(&source, |metas| {
        sink.add(metas).map_err(|e| format!("Stream closed: {}", e))
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn verify_no_symlink_components(file_path: &std::path::Path, overwrite: bool) -> Result<(), String> {
    use std::path::{Component, PathBuf};

    let _ = file_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| "Target path must specify a valid file name".to_string())?;

    let mut cur = PathBuf::new();
    let mut components = file_path.components().peekable();
    while let Some(comp) = components.next() {
        let is_last = components.peek().is_none();
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(
                    "Path traversal error: target path cannot contain '..' segments".to_string(),
                );
            }
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            ));
                        }
                        if is_last {
                            if meta.file_type().is_dir() {
                                return Err(format!(
                                    "Target path '{}' is a directory",
                                    file_path.display()
                                ));
                            }
                            if !overwrite {
                                return Err(format!(
                                    "Refusing to overwrite existing file: {}",
                                    file_path.display()
                                ));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "Failed to inspect path component '{}': {e}",
                            cur.display()
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn prepare_and_canonicalize_download_target(
    file_path: &std::path::Path,
    overwrite: bool,
) -> Result<std::path::PathBuf, String> {
    use std::path::{Component, Path, PathBuf};

    let file_name = file_path
        .file_name()
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
        .ok_or_else(|| "Target path must specify a valid file name".to_string())?;

    let parent = file_path.parent().unwrap_or_else(|| Path::new(""));
    let mut cur = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {
                if cur.as_os_str().is_empty() {
                    cur.push(".");
                }
            }
            Component::ParentDir => {
                return Err(
                    "Path traversal error: target path cannot contain '..' segments".to_string(),
                );
            }
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if let Err(create_err) = std::fs::create_dir(&cur) {
                            if create_err.kind() != std::io::ErrorKind::AlreadyExists {
                                return Err(format!(
                                    "Failed to create parent directory: {create_err}"
                                ));
                            }
                        }
                        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
                            format!("Failed to verify parent directory '{}': {e}", cur.display())
                        })?;
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "Path traversal error: refusing to follow symlink at '{}'",
                                cur.display()
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(format!(
                                "Failed to create parent directory '{}': path component is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) => {
                        return Err(format!("Failed to create parent directory: {e}"));
                    }
                }
            }
        }
    }

    let effective_parent = if cur.as_os_str().is_empty() {
        Path::new(".")
    } else {
        cur.as_path()
    };

    let canonical_parent = std::fs::canonicalize(effective_parent).map_err(|e| {
        format!(
            "Failed to canonicalize parent directory '{}': {e}",
            effective_parent.display()
        )
    })?;

    let resolved_target = canonical_parent.join(file_name);
    verify_no_symlink_components(&resolved_target, overwrite)?;
    verify_no_symlink_components(file_path, overwrite)?;

    Ok(resolved_target)
}

#[cfg(target_arch = "wasm32")]
fn trigger_wasm_browser_download(payload_bytes: &[u8], target_path: &str) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen::JsValue;

    let raw_name = std::path::Path::new(target_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(target_path);
    let download_name = sanitize_download_filename(raw_name);

    let global = js_sys::global();
    let doc = js_sys::Reflect::get(&global, &JsValue::from_str("document"))
        .ok()
        .filter(|d| d.is_object() && !d.is_null() && !d.is_undefined())
        .ok_or_else(|| {
            "Browser DOM document is unavailable in Worker context; use downloadObjectToPayload and triggerBrowserDownload on the main UI thread".to_string()
        })?;
    let create_el_fn = js_sys::Reflect::get(&doc, &JsValue::from_str("createElement"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| "document.createElement is unavailable".to_string())?;

    let u8_array = js_sys::Uint8Array::new_with_length(payload_bytes.len() as u32);
    u8_array.copy_from(payload_bytes);

    let parts = js_sys::Array::new();
    parts.push(&u8_array);

    let blob_opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &blob_opts,
        &JsValue::from_str("type"),
        &JsValue::from_str("application/octet-stream"),
    );

    let blob_ctor = js_sys::Reflect::get(&global, &JsValue::from_str("Blob"))
        .map_err(|_| "Browser Blob API is unavailable".to_string())?;
    let blob_ctor_fn = blob_ctor
        .dyn_ref::<js_sys::Function>()
        .ok_or_else(|| "Browser Blob constructor is unavailable".to_string())?;

    let blob_args = js_sys::Array::of2(&parts, &blob_opts);
    let blob = js_sys::Reflect::construct(blob_ctor_fn, &blob_args)
        .map_err(|_| "Failed to construct download Blob".to_string())?;

    let url_obj = js_sys::Reflect::get(&global, &JsValue::from_str("URL"))
        .map_err(|_| "Browser URL API is unavailable".to_string())?;
    let create_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("createObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
        .ok_or_else(|| "URL.createObjectURL is unavailable".to_string())?;
    let revoke_obj_url = js_sys::Reflect::get(&url_obj, &JsValue::from_str("revokeObjectURL"))
        .ok()
        .and_then(|v| v.dyn_into::<js_sys::Function>().ok());

    let object_url = create_obj_url
        .call1(&url_obj, &blob)
        .map_err(|_| "URL.createObjectURL failed".to_string())?;

    let click_result: Result<(), String> = (|| {
        let anchor = create_el_fn
            .call1(&doc, &JsValue::from_str("a"))
            .map_err(|_| "Failed to create download anchor element".to_string())?;
        let _ = js_sys::Reflect::set(&anchor, &JsValue::from_str("href"), &object_url);
        let _ = js_sys::Reflect::set(
            &anchor,
            &JsValue::from_str("download"),
            &JsValue::from_str(&download_name),
        );
        let body = js_sys::Reflect::get(&doc, &JsValue::from_str("body")).ok();
        let appended = if let Some(ref b) = body {
            if b.is_object() && !b.is_null() {
                js_sys::Reflect::get(b, &JsValue::from_str("appendChild"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                    .and_then(|f| f.call1(b, &anchor).ok())
                    .is_some()
            } else {
                false
            }
        } else {
            false
        };
        let click_fn = js_sys::Reflect::get(&anchor, &JsValue::from_str("click"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .ok_or_else(|| "Anchor click method is unavailable".to_string())?;
        let click_res = click_fn
            .call0(&anchor)
            .map(|_| ())
            .map_err(|_| "Anchor click invocation failed".to_string());
        if appended {
            if let Some(ref b) = body {
                if let Some(remove_fn) = js_sys::Reflect::get(b, &JsValue::from_str("removeChild"))
                    .ok()
                    .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
                {
                    let _ = remove_fn.call1(b, &anchor);
                }
            }
        }
        click_res
    })();

    if let Err(err) = click_result {
        if let Some(revoke_fn) = revoke_obj_url {
            let _ = revoke_fn.call1(&url_obj, &object_url);
        }
        return Err(err);
    }

    if let Some(revoke_fn) = revoke_obj_url {
        let scheduled = js_sys::Reflect::get(&global, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|v| v.dyn_into::<js_sys::Function>().ok())
            .and_then(|set_timeout_fn| {
                let bound_revoke = revoke_fn.bind1(&url_obj, &object_url);
                set_timeout_fn
                    .call2(&global, &bound_revoke, &JsValue::from_f64(30_000.0))
                    .ok()
            })
            .is_some();
        if !scheduled {
            let _ = revoke_fn.call1(&url_obj, &object_url);
        }
    }

    Ok(())
}

impl S3nomiSessionInner {
    fn has_vault_key_configured(&self) -> bool {
        self.derived_key.is_some() || !self.config.passphrase.trim().is_empty()
    }

    fn effective_metrics_token(&self) -> Option<Zeroizing<String>> {
        if let Some(tok) = self
            .metrics_token
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(Zeroizing::new(tok.to_string()));
        }
        std::env::var("S3NOMI_METRICS_TOKEN")
            .ok()
            .map(|mut s| {
                let trimmed = s.trim().to_string();
                s.zeroize();
                trimmed
            })
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
    }

    fn apply_metrics_status(&mut self, status: &ConnectionStatus) {
        if let Some(quota) = status.tenant_quota_bytes {
            if quota > 0 {
                self.total_quota_bytes = quota;
                self.server_quota_synced = true;
            }
        }
        if let Some(used) = status.tenant_used_bytes {
            self.tenant_used_bytes = Some(used);
        }
        if let Some(monthly_used) = status.tenant_monthly_used_bytes {
            self.monthly_used_bytes = Some(monthly_used);
        }
        if let Some(monthly_quota) = status.tenant_monthly_quota_bytes {
            self.monthly_quota_bytes = Some(monthly_quota);
        }
        if let Some(pending) = status.pending_uploads {
            self.pending_uploads = Some(pending);
        }
        if let Some(spool_used) = status.spool_used_bytes {
            self.spool_used_bytes = Some(spool_used);
        }
        if let Some(spool_max) = status.spool_max_bytes {
            self.spool_max_bytes = Some(spool_max);
        }
    }

    fn local_multi_bucket_used_bytes(&self) -> u64 {
        let active_used: u64 = self.objects.iter().map(|o| o.size_bytes).sum();
        let inactive_used: u64 = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .flat_map(|(_, objs)| objs.iter())
            .map(|o| o.size_bytes)
            .sum();
        active_used.saturating_add(inactive_used)
    }

    fn local_multi_bucket_pending_uploads(&self) -> u64 {
        let active_pending = self
            .objects
            .iter()
            .filter(|o| !S3nomiSession::is_committed_datamap(&o.data_map))
            .count() as u64;
        let inactive_pending = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .flat_map(|(_, objs)| objs.iter())
            .filter(|o| !S3nomiSession::is_committed_datamap(&o.data_map))
            .count() as u64;
        active_pending.saturating_add(inactive_pending)
    }

    fn adjust_local_quota_delta(&mut self, before_local: u64, after_local: u64) {
        if after_local > before_local {
            let added = after_local - before_local;
            if let Some(used) = self.tenant_used_bytes {
                self.tenant_used_bytes = Some(used.saturating_add(added));
            }
            if let Some(monthly) = self.monthly_used_bytes {
                self.monthly_used_bytes = Some(monthly.saturating_add(added));
            }
        } else if before_local > after_local {
            let removed = before_local - after_local;
            if let Some(used) = self.tenant_used_bytes {
                self.tenant_used_bytes = Some(used.saturating_sub(removed));
            }
            if let Some(monthly) = self.monthly_used_bytes {
                self.monthly_used_bytes = Some(monthly.saturating_sub(removed));
            }
        }
    }

    fn adjust_local_pending_delta(&mut self, before_pending: u64, after_pending: u64) {
        if after_pending > before_pending {
            let added = after_pending - before_pending;
            if let Some(pending) = self.pending_uploads {
                self.pending_uploads = Some(pending.saturating_add(added));
            }
        } else if before_pending > after_pending {
            let removed = before_pending - after_pending;
            if let Some(pending) = self.pending_uploads {
                self.pending_uploads = Some(pending.saturating_sub(removed));
            }
        }
    }

    fn switch_active_bucket(&mut self, new_bucket: String) {
        if self.current_bucket != new_bucket {
            if self.sync_seen_keys.is_some() {
                // Poison sync_bucket so in-flight pages from the previous bucket are ignored
                // even if the user later switches back to the original bucket before finish_object_sync.
                self.sync_bucket = "\0".to_string();
            }
            let prev_bucket = std::mem::replace(&mut self.current_bucket, new_bucket);
            let prev_objects = std::mem::take(&mut self.objects);
            if !prev_bucket.is_empty() || !prev_objects.is_empty() {
                self.bucket_objects.insert(prev_bucket, prev_objects);
            }
            self.objects = self
                .bucket_objects
                .remove(&self.current_bucket)
                .unwrap_or_default();
        }
        self.config.bucket = self.current_bucket.clone();
    }

    fn resolve_target_bucket(&self, bucket: Option<String>) -> String {
        bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.current_bucket.clone())
    }

    fn objects_in_bucket(&self, target_bucket: &str) -> Option<&Vec<ObjectMetadata>> {
        if self.current_bucket == target_bucket {
            Some(&self.objects)
        } else {
            self.bucket_objects.get(target_bucket)
        }
    }

    fn existing_objects_in_bucket_mut(
        &mut self,
        target_bucket: &str,
    ) -> Option<&mut Vec<ObjectMetadata>> {
        if self.current_bucket == target_bucket {
            Some(&mut self.objects)
        } else {
            self.bucket_objects.get_mut(target_bucket)
        }
    }

    fn objects_in_bucket_mut(&mut self, target_bucket: &str) -> &mut Vec<ObjectMetadata> {
        if self.current_bucket == target_bucket {
            &mut self.objects
        } else {
            if !target_bucket.is_empty()
                && validate_bucket_name(target_bucket).is_ok()
                && !self.deleted_buckets.contains(target_bucket)
                && !self.buckets.iter().any(|b| b == target_bucket)
            {
                self.buckets.push(target_bucket.to_string());
            }
            self.bucket_objects
                .entry(target_bucket.to_string())
                .or_default()
        }
    }

    fn require_http_client(&self) -> Result<S3HttpClient, String> {
        if !self.http_client.is_configured() {
            return Err("Not connected to an S3nomi gateway".to_string());
        }
        if !is_endpoint_secure(&self.config.endpoint) {
            return Err(
                "Gateway endpoint is not secure (HTTPS or loopback required)".to_string(),
            );
        }
        Ok(self.http_client.clone())
    }
}

impl S3nomiSession {
    #[flutter_rust_bridge::frb(ignore)]
    fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, S3nomiSessionInner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn write_inner(&self) -> std::sync::RwLockWriteGuard<'_, S3nomiSessionInner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn new(mut config: ConnectionConfig) -> Self {
        let trimmed = config.bucket.trim().to_string();
        let initial_bucket = if !trimmed.is_empty() && validate_bucket_name(&trimmed).is_ok() {
            trimmed.clone()
        } else {
            String::new()
        };
        config.bucket = trimmed;

        let initial_buckets = if !initial_bucket.is_empty() {
            vec![initial_bucket.clone()]
        } else {
            Vec::new()
        };

        let http_client = S3HttpClient::new(
            config.endpoint.clone(),
            config.access_key.clone(),
            config.secret_key.clone(),
        );

        Self {
            inner: std::sync::RwLock::new(S3nomiSessionInner {
                config,
                derived_key: None,
                http_client,
                metrics_token: None,
                buckets: initial_buckets,
                deleted_buckets: std::collections::HashSet::new(),
                current_bucket: initial_bucket,
                objects: Vec::new(),
                bucket_objects: std::collections::HashMap::new(),
                total_quota_bytes: 100 * 1024 * 1024 * 1024, // 100 GiB (s3nomi-onboard default)
                server_quota_synced: false,
                tenant_used_bytes: None,
                monthly_used_bytes: None,
                monthly_quota_bytes: None,
                pending_uploads: None,
                spool_used_bytes: None,
                spool_max_bytes: None,
                design_system: AppDesignSystem::Auto,
                theme_mode: AppThemeMode::System,
                color_preset: AppColorPreset::OceanBlue,
                screen_layout_pref: AppScreenLayoutPreference::Auto,
                spawned_server: None,
                fast_mode: true,
                sync_seen_keys: None,
                sync_bucket: String::new(),
                overwritten_datamaps: std::collections::HashMap::new(),
            }),
        }
    }

    /// Creates a session initialized with a pre-derived 256-bit vault encryption key,
    /// avoiding passing cleartext passphrases across background worker isolates.
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_derived_key(mut config: ConnectionConfig, mut derived_key: [u8; 32]) -> Self {
        config.passphrase.zeroize();
        let session = Self::new(config);
        session.set_derived_key(derived_key);
        derived_key.zeroize();
        session
    }

    /// Updates the session's pre-derived 256-bit vault encryption key in-place.
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_derived_key(&self, mut derived_key: [u8; 32]) {
        let mut inner = self.write_inner();
        inner.config.passphrase.zeroize();
        inner.derived_key = Some(Zeroizing::new(derived_key));
        derived_key.zeroize();
    }

    /// Returns whether this session has an active 256-bit vault encryption key configured
    /// (either already derived/cached in memory or derivable from a configured passphrase).
    #[flutter_rust_bridge::frb(sync)]
    pub fn has_vault_key(&self) -> bool {
        self.read_inner().has_vault_key_configured()
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn is_derived_key_cached(&self) -> bool {
        self.read_inner().derived_key.is_some()
    }

    /// Signals all in-flight S3 HTTP operations associated with this session (and its
    /// endpoint across worker isolates) to abort immediately, while installing a fresh
    /// cancellation token so subsequent operations on this session proceed normally.
    #[flutter_rust_bridge::frb(sync)]
    pub fn cancel_active_transfers(&self) {
        let mut inner = self.write_inner();
        let _ = inner.http_client.cancel_and_reset();
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn set_transfer_cancelled(&self, cancelled: bool) {
        self.read_inner().http_client.set_cancelled(cancelled);
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn is_transfer_cancelled(&self) -> bool {
        self.read_inner().http_client.is_cancelled()
    }

    /// Returns the session's 256-bit vault encryption key derived once in Rust and cached.
    #[flutter_rust_bridge::frb(sync)]
    pub fn derive_vault_key(&self) -> Result<[u8; 32], String> {
        let passphrase = {
            let inner = self.read_inner();
            if let Some(key) = inner.derived_key.as_ref() {
                return Ok(**key);
            }
            if inner.config.passphrase.trim().is_empty() {
                return Err(
                    "Vault passphrase is required for zero-knowledge encryption/decryption"
                        .to_string(),
                );
            }
            Zeroizing::new(inner.config.passphrase.clone())
        };

        let derived = Zeroizing::new(
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase(&passphrase),
        );
        let mut inner = self.write_inner();
        if let Some(existing) = inner.derived_key.as_ref() {
            return Ok(**existing);
        }
        if inner.config.passphrase.as_str() == passphrase.as_str() {
            inner.derived_key = Some(derived.clone());
        } else if inner.config.passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        Ok(*derived)
    }

    /// Encrypts a payload in-place using the session's pre-derived 256-bit vault key
    /// without exposing the cleartext passphrase to Dart.
    #[flutter_rust_bridge::frb(sync)]
    pub fn encrypt_payload_envelope(
        &self,
        payload: &mut crate::api::payload::S3nomiPayload,
    ) -> Result<(), String> {
        let key = self.derive_vault_key()?;
        payload.encrypt_envelope_with_key(key)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_metrics_token(&self, mut token: Option<String>) {
        let cleaned = token
            .as_ref()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new);
        if let Some(t) = token.as_mut() {
            t.zeroize();
        }
        self.write_inner().metrics_token = cleaned;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_metrics_token(&self) -> Option<String> {
        self.read_inner().metrics_token.as_ref().map(|t| (**t).clone())
    }

    /// Verifies S3 credentials (`access_key` + `secret_key`) via a SigV4-authenticated
    /// `ListBuckets` (`GET /`) request, verifies access to `config.bucket` if non-empty
    /// via `list_objects_page(bucket, None, 1)` (accepting `200 OK` or `404 NoSuchBucket`
    /// for a new lazy bucket while rejecting `403 AccessDenied`), and fetches `/metrics`
    /// (with an optional Bearer token) to populate spool and tenant quota telemetry
    /// without failing the S3 connection if `/metrics` returns `401` or `403`.
    pub fn verify_and_connect(&self) -> Result<ConnectionStatus, String> {
        let (endpoint, bucket, tenant, http_client, token, has_vault_key) = {
            let inner = self.read_inner();
            (
                inner.config.endpoint.clone(),
                inner.config.bucket.trim().to_string(),
                inner.config.tenant.clone(),
                inner.http_client.clone(),
                inner.effective_metrics_token(),
                inner.has_vault_key_configured(),
            )
        };

        validate_endpoint(&endpoint)?;
        if !bucket.is_empty() {
            validate_bucket_name(&bucket)?;
        }

        if !http_client.is_configured() {
            return Err(
                "AWS Access Key ID and Secret Access Key are required to authenticate with S3nomi"
                    .to_string(),
            );
        }

        if !has_vault_key {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }

        // Pre-warm and cache the Argon2id-derived vault master key on the background worker thread.
        let _ = Zeroizing::new(self.derive_vault_key()?);

        let remote_buckets = http_client.list_buckets()?;

        if !bucket.is_empty() && !remote_buckets.iter().any(|b| b.trim() == bucket) {
            http_client.list_objects_page(&bucket, None, 1)?;
        }

        {
            let mut inner = self.write_inner();
            for b in remote_buckets {
                let b = b.trim().to_string();
                if !b.is_empty()
                    && validate_bucket_name(&b).is_ok()
                    && !inner.deleted_buckets.contains(&b)
                    && !inner.buckets.contains(&b)
                {
                    inner.buckets.push(b);
                }
            }
            if !bucket.is_empty() {
                inner.deleted_buckets.remove(&bucket);
                if !inner.buckets.contains(&bucket) {
                    inner.buckets.push(bucket.clone());
                }
                inner.switch_active_bucket(bucket);
            } else if inner.current_bucket.is_empty() {
                if let Some(first) = inner.buckets.first().cloned() {
                    inner.switch_active_bucket(first);
                }
            }
        }

        match http_client.fetch_metrics(token.as_deref().map(String::as_str)) {
            Ok((200, body)) => {
                let parsed = parse_metrics_response_for_tenant(200, &body, &tenant);
                self.write_inner().apply_metrics_status(&parsed);
                if parsed.is_connected {
                    Ok(parsed)
                } else {
                    Ok(ConnectionStatus {
                        is_connected: true,
                        message: "Connected to S3nomi Gateway! S3 credentials verified."
                            .to_string(),
                        spool_used_bytes: parsed.spool_used_bytes,
                        spool_max_bytes: parsed.spool_max_bytes,
                        pending_uploads: parsed.pending_uploads,
                        tenant_used_bytes: parsed.tenant_used_bytes,
                        tenant_quota_bytes: parsed.tenant_quota_bytes,
                        tenant_monthly_used_bytes: parsed.tenant_monthly_used_bytes,
                        tenant_monthly_quota_bytes: parsed.tenant_monthly_quota_bytes,
                    })
                }
            }
            _ => Ok(ConnectionStatus {
                is_connected: true,
                message:
                    "Connected to S3nomi Gateway! S3 credentials verified (metrics telemetry restricted)."
                        .to_string(),
                spool_used_bytes: None,
                spool_max_bytes: None,
                pending_uploads: None,
                tenant_used_bytes: None,
                tenant_quota_bytes: None,
                tenant_monthly_used_bytes: None,
                tenant_monthly_quota_bytes: None,
            }),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_fast_mode(&self) -> bool {
        self.read_inner().fast_mode
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_fast_mode(&self, enabled: bool) {
        self.write_inner().fast_mode = enabled;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_spawned_server(&self) -> Option<LocalServerInfo> {
        self.read_inner().spawned_server.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_spawned_server(&self, server: Option<LocalServerInfo>) {
        let prev = {
            let mut inner = self.write_inner();
            let prev = inner.spawned_server.take();
            if server.is_some() && !inner.server_quota_synced {
                inner.total_quota_bytes = 20 * 1024 * 1024 * 1024; // 20 GiB (--quota-gb 20 in start_local_s3nomi_gateway)
            }
            inner.spawned_server = server.clone();
            prev
        };
        if let Some(prev) = prev {
            match &server {
                Some(next) => {
                    if prev.port != next.port {
                        let _ = shutdown_and_cleanup_local_server(prev.port, prev.pid);
                    } else if prev.pid > 0 && prev.pid != next.pid {
                        let _ = stop_local_s3nomi_gateway(prev.pid);
                    }
                }
                None => {
                    let _ = shutdown_and_cleanup_local_server(prev.port, prev.pid);
                }
            }
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn shutdown_and_cleanup_server(&self) -> bool {
        let srv = self.write_inner().spawned_server.take();
        if let Some(srv) = srv {
            shutdown_and_cleanup_local_server(srv.port, srv.pid).unwrap_or(false)
        } else {
            false
        }
    }

    pub fn upload_payload(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
    ) -> Result<ObjectMetadata, String> {
        self.upload_payload_in_bucket(key, payload, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_payload_in_bucket(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let is_sync = !self.is_fast_mode();
        self.upload_payload_mode_in_bucket(key, payload, is_sync, bucket)
    }

    pub fn upload_payload_mode(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        is_sync: bool,
    ) -> Result<ObjectMetadata, String> {
        self.upload_payload_mode_in_bucket(key, payload, is_sync, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_payload_mode_in_bucket(
        &self,
        key: String,
        payload: &crate::api::payload::S3nomiPayload,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            bytes::Bytes::new()
        } else if payload.is_envelope_encrypted() {
            bytes::Bytes::copy_from_slice(payload.get_data())
        } else {
            let derived_key = self.derive_vault_key()?;
            payload.to_envelope_bytes_with_key(derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    pub fn upload_file_from_path(
        &self,
        key: String,
        file_path: String,
    ) -> Result<ObjectMetadata, String> {
        self.upload_file_from_path_in_bucket(key, file_path, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_file_from_path_in_bucket(
        &self,
        key: String,
        file_path: String,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let is_sync = !self.is_fast_mode();
        self.upload_file_from_path_mode_in_bucket(key, file_path, is_sync, bucket)
    }

    pub fn upload_file_from_path_mode(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
    ) -> Result<ObjectMetadata, String> {
        self.upload_file_from_path_mode_in_bucket(key, file_path, is_sync, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_file_from_path_mode_in_bucket(
        &self,
        key: String,
        file_path: String,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        let payload = crate::api::payload::S3nomiPayload::from_file(&file_path)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            bytes::Bytes::new()
        } else {
            let derived_key = self.derive_vault_key()?;
            payload.into_envelope_bytes_with_key(derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    pub fn upload_object(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_in_bucket(key, raw_bytes, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_object_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let is_sync = !self.is_fast_mode();
        self.upload_object_mode_in_bucket(key, raw_bytes, is_sync, bucket)
    }

    pub fn upload_object_mode(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_mode_in_bucket(key, raw_bytes, is_sync, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_object_mode_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let clean_key = validate_and_normalize_object_key(&key)?;
        let encrypted_bytes = if clean_key.ends_with('/') {
            bytes::Bytes::new()
        } else {
            let derived_key = self.derive_vault_key()?;
            let payload = crate::api::payload::S3nomiPayload::new(raw_bytes);
            payload.into_envelope_bytes_with_key(derived_key)?
        };
        self.upload_payload_internal(clean_key, encrypted_bytes, is_sync, bucket)
    }

    pub fn upload_object_sync(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_sync_in_bucket(key, raw_bytes, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn upload_object_sync_in_bucket(
        &self,
        key: String,
        raw_bytes: Vec<u8>,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        self.upload_object_mode_in_bucket(key, raw_bytes, true, bucket)
    }

    /// Convenience wrapper (not exposed over FFI) running fetch + apply back to back.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps(&self) -> Result<usize, String> {
        self.update_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn update_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Result<usize, String> {
        let target_bucket = {
            let inner = self.read_inner();
            inner.resolve_target_bucket(bucket)
        };
        if target_bucket.trim().is_empty() {
            return Ok(0);
        }
        let updates = self.fetch_pending_datamaps_in_bucket(Some(target_bucket.clone()));
        Ok(self.apply_datamap_updates_in_bucket(updates, Some(target_bucket)))
    }

    /// Network phase: HEADs every object lacking a real datamap. Takes `&self` so
    /// flutter_rust_bridge only holds a shared read lock during the HTTP calls.
    pub fn fetch_pending_datamaps(&self) -> Vec<ObjectMetadata> {
        self.fetch_pending_datamaps_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn fetch_pending_datamaps_in_bucket(
        &self,
        bucket: Option<String>,
    ) -> Vec<ObjectMetadata> {
        self.collect_datamap_updates(bucket)
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn is_committed_datamap(data_map: &str) -> bool {
        s3_is_committed_datamap(data_map)
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn normalize_manifest_datamap(raw: &str) -> String {
        s3_normalize_manifest_datamap(raw)
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn collect_datamap_updates(&self, bucket: Option<String>) -> Vec<ObjectMetadata> {
        let (http_client, endpoint, target_bucket, pending, overwritten_datamaps) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            let pending: Vec<ObjectMetadata> = inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| {
                    objs.iter()
                        .filter(|o| !Self::is_committed_datamap(&o.data_map))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            (
                inner.http_client.clone(),
                inner.config.endpoint.clone(),
                target_bucket,
                pending,
                inner.overwritten_datamaps.clone(),
            )
        };

        if !http_client.is_configured()
            || !is_endpoint_secure(&endpoint)
            || target_bucket.trim().is_empty()
            || pending.is_empty()
        {
            return Vec::new();
        }

        if http_client.is_cancelled() {
            return Vec::new();
        }

        if let Ok(manifest_entries) = http_client.get_bucket_manifest(&target_bucket) {
            let mut by_key: std::collections::HashMap<String, crate::s3_client::ManifestEntry> =
                std::collections::HashMap::with_capacity(manifest_entries.len());
            for entry in manifest_entries {
                if entry.is_latest == Some(false) {
                    continue;
                }
                match by_key.entry(entry.key.clone()) {
                    std::collections::hash_map::Entry::Vacant(v) => {
                        v.insert(entry);
                    }
                    std::collections::hash_map::Entry::Occupied(mut o) => {
                        if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                            o.insert(entry);
                        }
                    }
                }
            }

            let mut updates = Vec::new();
            for obj in &pending {
                if let Some(entry) = by_key.get(&obj.key) {
                    let normalized = Self::normalize_manifest_datamap(&entry.datamap);
                    if Self::is_committed_datamap(&normalized) {
                        let size_matches = entry.size == obj.size_bytes;
                        let was_overwritten = overwritten_datamaps
                            .contains_key(&(target_bucket.clone(), obj.key.clone()));
                        if (entry.is_latest == Some(true) || was_overwritten) && !size_matches {
                            continue;
                        }
                        let mut updated = obj.clone();
                        updated.data_map = normalized;
                        if entry.batch_offset > 0 {
                            updated.batch_offset = entry.batch_offset;
                        }
                        if entry.file_length > 0 {
                            updated.file_length = entry.file_length;
                        }
                        updates.push(updated);
                    }
                }
            }
            return updates;
        }

        if http_client.is_cancelled() {
            return Vec::new();
        }

        Self::collect_datamap_updates_via_head(
            &http_client,
            &target_bucket,
            &pending,
            &overwritten_datamaps,
        )
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn collect_datamap_updates_via_head(
        http_client: &S3HttpClient,
        current_bucket: &str,
        pending: &[ObjectMetadata],
        overwritten_datamaps: &std::collections::HashMap<(String, String), String>,
    ) -> Vec<ObjectMetadata> {
        #[cfg(target_arch = "wasm32")]
        {
            let mut updates = Vec::new();
            for obj in pending {
                if http_client.is_cancelled() {
                    break;
                }
                match http_client.head_object(current_bucket, &obj.key) {
                    Ok(head_res) => {
                        if Self::is_committed_datamap(&head_res.data_map) {
                            let was_overwritten = overwritten_datamaps
                                .contains_key(&(current_bucket.to_string(), obj.key.clone()));
                            if was_overwritten
                                && head_res.file_length > 0
                                && head_res.file_length != obj.size_bytes
                            {
                                continue;
                            }
                            let mut updated = obj.clone();
                            updated.data_map = head_res.data_map;
                            if head_res.batch_offset > 0 {
                                updated.batch_offset = head_res.batch_offset;
                            }
                            if head_res.file_length > 0 {
                                updated.file_length = head_res.file_length;
                            }
                            updates.push(updated);
                        }
                    }
                    Err(e) => {
                        if !e.contains("404")
                            && !e.contains("NoSuchKey")
                            && !e.contains("Not Found")
                        {
                            break;
                        }
                    }
                }
            }
            return updates;
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
            const MAX_CONCURRENT_HEADS: usize = 16;
            let workers = pending.len().min(MAX_CONCURRENT_HEADS);
            if workers == 0 {
                return Vec::new();
            }
            let next = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let abort_ref = &abort;
            let bucket = current_bucket;
            let updates_mutex: std::sync::Mutex<Vec<ObjectMetadata>> =
                std::sync::Mutex::new(Vec::new());

            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        if abort_ref.load(Ordering::Relaxed) || http_client.is_cancelled() {
                            abort_ref.store(true, Ordering::Relaxed);
                            break;
                        }
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        let Some(obj) = pending.get(idx) else {
                            break;
                        };
                        match http_client.head_object(bucket, &obj.key) {
                            Ok(head_res) => {
                                if Self::is_committed_datamap(&head_res.data_map) {
                                    let was_overwritten = overwritten_datamaps
                                        .contains_key(&(bucket.to_string(), obj.key.clone()));
                                    if !(was_overwritten
                                        && head_res.file_length > 0
                                        && head_res.file_length != obj.size_bytes)
                                    {
                                        let mut updated = obj.clone();
                                        updated.data_map = head_res.data_map;
                                        if head_res.batch_offset > 0 {
                                            updated.batch_offset = head_res.batch_offset;
                                        }
                                        if head_res.file_length > 0 {
                                            updated.file_length = head_res.file_length;
                                        }
                                        if let Ok(mut guard) = updates_mutex.lock() {
                                            guard.push(updated);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                if !e.contains("404")
                                    && !e.contains("NoSuchKey")
                                    && !e.contains("Not Found")
                                {
                                    abort_ref.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                        }
                    });
                }
            });

            updates_mutex.into_inner().unwrap_or_else(|e| e.into_inner())
        }
    }

    /// Local-state phase; fast, so the write lock is held briefly.
    /// Returns the number of objects updated.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_datamap_updates(&self, updates: Vec<ObjectMetadata>) -> usize {
        self.apply_datamap_updates_in_bucket(updates, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn apply_datamap_updates_in_bucket(
        &self,
        updates: Vec<ObjectMetadata>,
        bucket: Option<String>,
    ) -> usize {
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        if target_bucket.trim().is_empty() {
            return 0;
        }
        let before_pending = inner.local_multi_bucket_pending_uploads();
        let mut updated_count = 0;
        let mut cleared_overwritten: Vec<String> = Vec::new();
        if let Some(target_objects) = inner.existing_objects_in_bucket_mut(&target_bucket) {
            for upd in updates {
                let clean_key = normalize_object_key(&upd.key).to_string();
                if let Some(obj) = target_objects.iter_mut().find(|o| o.key == clean_key) {
                    if (upd.size_bytes > 0 && obj.size_bytes != upd.size_bytes)
                        || (upd.last_modified_epoch_ms > 0
                            && obj.last_modified_epoch_ms > upd.last_modified_epoch_ms)
                    {
                        continue;
                    }
                    obj.data_map = upd.data_map;
                    if upd.batch_offset > 0 {
                        obj.batch_offset = upd.batch_offset;
                    }
                    if upd.file_length > 0 {
                        obj.file_length = upd.file_length;
                    }
                    let now_committed = Self::is_committed_datamap(&obj.data_map);
                    if now_committed {
                        cleared_overwritten.push(clean_key);
                    }
                    updated_count += 1;
                }
            }
        }
        for clean_key in cleared_overwritten {
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), clean_key));
        }
        let after_pending = inner.local_multi_bucket_pending_uploads();
        inner.adjust_local_pending_delta(before_pending, after_pending);
        updated_count
    }

    fn upload_payload_internal(
        &self,
        clean_key: String,
        encrypted_bytes: bytes::Bytes,
        is_sync: bool,
        bucket: Option<String>,
    ) -> Result<ObjectMetadata, String> {
        let payload_len = encrypted_bytes.len() as u64;
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            (
                inner.require_http_client()?,
                inner.resolve_target_bucket(bucket),
            )
        };
        let res = http_client.put_object_advanced(
            &target_bucket,
            &clean_key,
            encrypted_bytes,
            is_sync,
        )?;
        let data_map = committed_or_spooled_datamap(&res.data_map);
        let batch_offset = res.batch_offset;
        let file_length = res.file_length;

        let meta = ObjectMetadata {
            key: clean_key,
            size_bytes: payload_len,
            last_modified_epoch_ms: chrono::Utc::now().timestamp_millis(),
            data_map,
            batch_offset,
            file_length,
        };

        let mut inner = self.write_inner();
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_multi_bucket_pending_uploads();
        let prev_committed_dm = {
            let target_objects = inner.objects_in_bucket_mut(&target_bucket);
            let prev_committed_dm = target_objects
                .iter()
                .find(|o| o.key == meta.key && Self::is_committed_datamap(&o.data_map))
                .map(|o| o.data_map.clone());
            target_objects.retain(|o| o.key != meta.key);
            target_objects.push(meta.clone());
            prev_committed_dm
        };
        if Self::is_committed_datamap(&meta.data_map) {
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), meta.key.clone()));
        } else if let Some(old_dm) = prev_committed_dm {
            inner
                .overwritten_datamaps
                .insert((target_bucket.clone(), meta.key.clone()), old_dm);
        }
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.insert(meta.key.clone());
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_multi_bucket_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
        Ok(meta)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_theme_mode(&self) -> AppThemeMode {
        self.read_inner().theme_mode
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_theme_mode(&self, mode: AppThemeMode) {
        self.write_inner().theme_mode = mode;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_color_preset(&self) -> AppColorPreset {
        self.read_inner().color_preset
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_color_preset(&self, preset: AppColorPreset) {
        self.write_inner().color_preset = preset;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_screen_layout_preference(&self) -> AppScreenLayoutPreference {
        self.read_inner().screen_layout_pref
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_screen_layout_preference(&self, pref: AppScreenLayoutPreference) {
        self.write_inner().screen_layout_pref = pref;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn resolve_screen_layout(&self, width_dp: f64) -> AppScreenMode {
        match self.read_inner().screen_layout_pref {
            AppScreenLayoutPreference::DesktopTablet => AppScreenMode::DesktopTablet,
            AppScreenLayoutPreference::CompactMobile => AppScreenMode::CompactMobile,
            AppScreenLayoutPreference::Auto => resolve_screen_mode(width_dp),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_design_system(&self) -> AppDesignSystem {
        self.read_inner().design_system
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_design_system(&self, system: AppDesignSystem) {
        self.write_inner().design_system = system;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn active_design_system(&self, os_name: String) -> AppDesignSystem {
        resolve_design_system(self.read_inner().design_system, os_name)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_config(&self) -> ConnectionConfig {
        self.read_inner().config.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn update_config(&self, mut config: ConnectionConfig) {
        let http_client = S3HttpClient::new(
            config.endpoint.clone(),
            config.access_key.clone(),
            config.secret_key.clone(),
        );
        let mut inner = self.write_inner();
        let endpoint_changed = config.endpoint.trim().trim_end_matches('/')
            != inner.config.endpoint.trim().trim_end_matches('/');
        let tenant_changed = config.tenant.trim() != inner.config.tenant.trim();
        let access_key_changed = config.access_key.trim() != inner.config.access_key.trim();
        let secret_key_changed = config.secret_key.trim() != inner.config.secret_key.trim();
        let context_changed = endpoint_changed || tenant_changed || access_key_changed;
        let creds_or_tenant_changed = context_changed || secret_key_changed;
        let new_pass_trimmed = config.passphrase.trim();
        let derived_key = if !new_pass_trimmed.is_empty() {
            if config.passphrase == inner.config.passphrase && inner.derived_key.is_some() {
                inner.derived_key.clone()
            } else {
                None
            }
        } else if !creds_or_tenant_changed && inner.config.passphrase.trim().is_empty() {
            inner.derived_key.clone()
        } else {
            None
        };
        let trimmed_bucket = config.bucket.trim().to_string();

        if context_changed {
            inner.buckets.clear();
            inner.bucket_objects.clear();
            inner.objects.clear();
            inner.deleted_buckets.clear();
            inner.overwritten_datamaps.clear();
            inner.sync_seen_keys = None;
            inner.sync_bucket.clear();
            inner.server_quota_synced = false;
            inner.total_quota_bytes = if inner.spawned_server.is_some() {
                20 * 1024 * 1024 * 1024
            } else {
                100 * 1024 * 1024 * 1024
            };
            inner.tenant_used_bytes = None;
            inner.monthly_used_bytes = None;
            inner.monthly_quota_bytes = None;
            inner.pending_uploads = None;
            inner.spool_used_bytes = None;
            inner.spool_max_bytes = None;

            if !trimmed_bucket.is_empty() && validate_bucket_name(&trimmed_bucket).is_ok() {
                inner.buckets.push(trimmed_bucket.clone());
                inner.current_bucket = trimmed_bucket.clone();
                config.bucket = trimmed_bucket;
            } else if trimmed_bucket.is_empty() {
                inner.current_bucket.clear();
                config.bucket.clear();
            } else {
                inner.current_bucket.clear();
                config.bucket = trimmed_bucket;
            }
        } else if !trimmed_bucket.is_empty() && validate_bucket_name(&trimmed_bucket).is_ok() {
            inner.deleted_buckets.remove(&trimmed_bucket);
            if !inner.buckets.contains(&trimmed_bucket) {
                inner.buckets.push(trimmed_bucket.clone());
            }
            inner.switch_active_bucket(trimmed_bucket.clone());
            config.bucket = trimmed_bucket;
        } else if trimmed_bucket.is_empty() {
            config.bucket = inner.current_bucket.clone();
        } else {
            config.bucket = trimmed_bucket;
        }

        inner.derived_key = derived_key;
        inner.http_client = http_client;
        inner.config = config;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_buckets(&self) -> Vec<String> {
        self.read_inner().buckets.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn current_bucket(&self) -> String {
        self.read_inner().current_bucket.clone()
    }

    pub fn add_bucket(&self, name: String) -> Result<bool, String> {
        let trimmed = name.trim().to_string();
        validate_bucket_name(&trimmed)?;
        let mut inner = self.write_inner();
        if inner.buckets.contains(&trimmed) {
            Ok(false)
        } else {
            // s3nomi provisions buckets lazily on the first object write (PutObject);
            // PUT /{bucket} (CreateBucket) is not supported and returns 501 NotImplemented.
            inner.deleted_buckets.remove(&trimmed);
            inner.buckets.push(trimmed.clone());
            inner.switch_active_bucket(trimmed);
            Ok(true)
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn select_bucket(&self, name: String) -> bool {
        let trimmed = name.trim().to_string();
        let mut inner = self.write_inner();
        if inner.buckets.contains(&trimmed) {
            inner.switch_active_bucket(trimmed);
            true
        } else {
            false
        }
    }

    pub fn delete_bucket(&self, name: String) -> Result<bool, String> {
        let trimmed = name.trim();
        let (http_client, local_keys) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            if inner.buckets.len() <= 1 || !inner.buckets.iter().any(|b| b == trimmed) {
                return Ok(false);
            }
            let local_keys: Vec<String> = if inner.current_bucket == trimmed {
                inner.objects.iter().map(|o| o.key.clone()).collect()
            } else {
                inner
                    .bucket_objects
                    .get(trimmed)
                    .map(|objs| objs.iter().map(|o| o.key.clone()).collect())
                    .unwrap_or_default()
            };
            (http_client, local_keys)
        };
        http_client.delete_all_objects_in_bucket(trimmed, &local_keys)?;
        let mut inner = self.write_inner();
        if inner.buckets.len() <= 1 {
            return Ok(false);
        }
        if let Some(pos) = inner.buckets.iter().position(|b| b == trimmed) {
            let before_local = inner.local_multi_bucket_used_bytes();
            let before_pending = inner.local_multi_bucket_pending_uploads();
            inner.deleted_buckets.insert(trimmed.to_string());
            inner.buckets.remove(pos);
            inner.bucket_objects.remove(trimmed);
            inner.overwritten_datamaps.retain(|(b, _), _| b != trimmed);
            if inner.current_bucket == trimmed {
                inner.objects.clear();
                let next_bucket = inner.buckets.first().cloned().unwrap_or_default();
                inner.current_bucket = next_bucket;
                let next_curr = inner.current_bucket.clone();
                inner.objects = inner.bucket_objects.remove(&next_curr).unwrap_or_default();
                inner.config.bucket = inner.current_bucket.clone();
            }
            let after_local = inner.local_multi_bucket_used_bytes();
            let after_pending = inner.local_multi_bucket_pending_uploads();
            inner.adjust_local_quota_delta(before_local, after_local);
            inner.adjust_local_pending_delta(before_pending, after_pending);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Saves an object to `target_path`. If the file already exists the call fails
    /// unless `overwrite` is true (callers should confirm with the user first).
    pub fn download_object_to_path(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
    ) -> Result<String, String> {
        self.download_object_to_path_in_bucket(key, target_path, overwrite, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_to_path_in_bucket(
        &self,
        key: String,
        target_path: String,
        overwrite: bool,
        bucket: Option<String>,
    ) -> Result<String, String> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err("Object key cannot be empty".to_string());
        }
        if trimmed_key.ends_with('/') {
            return Err("Cannot download a folder marker as a single file".to_string());
        }

        let trimmed_target = target_path.trim();
        if trimmed_target.is_empty() {
            return Err("Target path cannot be empty".to_string());
        }
        if trimmed_target.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("Path traversal error: target path cannot contain '..' segments".to_string());
        }
        if trimmed_target.contains('\0') {
            return Err("Path traversal error: target path cannot contain null bytes".to_string());
        }
        if trimmed_target.ends_with(['/', '\\']) {
            return Err("Target path cannot be a directory".to_string());
        }

        let target_bucket = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(
                    "Vault passphrase is required for zero-knowledge encryption/decryption"
                        .to_string(),
                );
            }
            let bucket_objs = inner.objects_in_bucket(&target_bucket);
            let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
            if !inner.http_client.is_configured() {
                if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                    let _ = inner.require_http_client()?;
                }
                if obj_meta.is_none() {
                    return Err(format!(
                        "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                    ));
                }
            } else if target_bucket.trim().is_empty() {
                return Err("Target bucket cannot be empty".to_string());
            }
            target_bucket
        };

        #[cfg(target_arch = "wasm32")]
        {
            let payload =
                self.download_object_to_payload_in_bucket(trimmed_key.to_string(), Some(target_bucket))?;
            return Self::write_downloaded_payload_to_path(
                payload.get_data(),
                trimmed_target,
                overwrite,
            );
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            let file_path = std::path::Path::new(trimmed_target);
            verify_no_symlink_components(file_path, overwrite)?;

            let payload = self
                .download_object_to_payload_in_bucket(trimmed_key.to_string(), Some(target_bucket))?;
            Self::write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite)
        }
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn write_downloaded_payload_to_path(
        payload_bytes: &[u8],
        trimmed_target: &str,
        overwrite: bool,
    ) -> Result<String, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = overwrite;
            trigger_wasm_browser_download(payload_bytes, trimmed_target)?;
            Ok(trimmed_target.to_string())
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Write;
            let file_path = std::path::Path::new(trimmed_target);
            verify_no_symlink_components(file_path, overwrite)?;
            let resolved_target = prepare_and_canonicalize_download_target(file_path, overwrite)?;

            if !overwrite {
                let mut opts = std::fs::OpenOptions::new();
                // create_new closes the check-then-write race on the exists() check above.
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.custom_flags(libc::O_NOFOLLOW);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
                }
                let mut f = opts.open(&resolved_target).map_err(|e| {
                    #[cfg(unix)]
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        return format!(
                            "Path traversal error: refusing to follow symlink at '{}': {e}",
                            file_path.display()
                        );
                    }
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        return format!(
                            "Refusing to overwrite existing file: {}",
                            file_path.display()
                        );
                    }
                    format!("Failed to write to {}: {e}", file_path.display())
                })?;

                let fd_meta = f.metadata().map_err(|e| {
                    format!("Failed to inspect opened file {}: {e}", file_path.display())
                })?;
                if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
                    let _ = std::fs::remove_file(&resolved_target);
                    return Err(format!(
                        "Path traversal error: target '{}' is not a regular file",
                        file_path.display()
                    ));
                }
                let path_meta = std::fs::symlink_metadata(&resolved_target).map_err(|e| {
                    format!(
                        "Failed to verify opened target '{}': {e}",
                        file_path.display()
                    )
                })?;
                if path_meta.file_type().is_symlink() {
                    return Err(format!(
                        "Path traversal error: refusing to follow symlink at '{}'",
                        file_path.display()
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
                        return Err(format!(
                            "Path traversal error: TOCTOU race detected on '{}'",
                            file_path.display()
                        ));
                    }
                }
                verify_no_symlink_components(&resolved_target, true)?;
                verify_no_symlink_components(file_path, true)?;

                if let Err(e) = f
                    .write_all(payload_bytes)
                    .and_then(|()| f.sync_all())
                {
                    drop(f);
                    let _ = std::fs::remove_file(&resolved_target);
                    return Err(format!("Failed to write to {}: {e}", file_path.display()));
                }
            } else {
                // Atomic overwrite: write to a sibling temporary file with create_new(true) + O_NOFOLLOW,
                // flush to disk via sync_all(), re-verify no symlinks in the target path, and atomically
                // rename over resolved_target so an existing file is never truncated in-place before the
                // new payload is completely written.
                if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
                    if existing_meta.file_type().is_symlink() {
                        return Err(format!(
                            "Path traversal error: refusing to follow symlink at '{}'",
                            file_path.display()
                        ));
                    }
                    if existing_meta.file_type().is_dir() {
                        return Err(format!(
                            "Target path '{}' is a directory",
                            file_path.display()
                        ));
                    }
                }

                let parent_dir = resolved_target
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."));
                let mut rand_bytes = [0u8; 8];
                let _ = getrandom::getrandom(&mut rand_bytes);
                let rand_suffix = u64::from_le_bytes(rand_bytes);
                let temp_name = format!(
                    ".s3nomi_dl_tmp_{}_{:016x}",
                    std::process::id(),
                    rand_suffix
                );
                let temp_path = parent_dir.join(temp_name);

                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::OpenOptionsExt;
                    opts.custom_flags(0x0020_0000);
                }
                let mut temp_file = opts
                    .open(&temp_path)
                    .map_err(|e| format!("Failed to write to {}: {e}", file_path.display()))?;

                let write_res: Result<(), String> = (|| {
                    let fd_meta = temp_file.metadata().map_err(|e| {
                        format!("Failed to inspect temp file for {}: {e}", file_path.display())
                    })?;
                    if fd_meta.file_type().is_symlink() || !fd_meta.file_type().is_file() {
                        return Err(format!(
                            "Path traversal error: temporary file for '{}' is not a regular file",
                            file_path.display()
                        ));
                    }
                    #[cfg(unix)]
                    if let Ok(existing_meta) = std::fs::symlink_metadata(&resolved_target) {
                        if existing_meta.file_type().is_file() {
                            let _ = temp_file.set_permissions(existing_meta.permissions());
                        }
                    }

                    temp_file
                        .write_all(payload_bytes)
                        .map_err(|e| format!("Failed to write to {}: {e}", file_path.display()))?;
                    temp_file
                        .sync_all()
                        .map_err(|e| format!("Failed to sync {}: {e}", file_path.display()))?;
                    Ok(())
                })();
                drop(temp_file);
                if let Err(e) = write_res {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(e);
                }

                if let Err(e) = verify_no_symlink_components(&resolved_target, true)
                    .and_then(|()| verify_no_symlink_components(file_path, true))
                {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(e);
                }
                if let Ok(target_meta) = std::fs::symlink_metadata(&resolved_target) {
                    if target_meta.file_type().is_symlink() {
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(format!(
                            "Path traversal error: refusing to follow symlink at '{}'",
                            file_path.display()
                        ));
                    }
                    if target_meta.file_type().is_dir() {
                        let _ = std::fs::remove_file(&temp_path);
                        return Err(format!(
                            "Target path '{}' is a directory",
                            file_path.display()
                        ));
                    }
                }

                if let Err(e) = std::fs::rename(&temp_path, &resolved_target) {
                    let _ = std::fs::remove_file(&temp_path);
                    return Err(format!("Failed to write to {}: {e}", file_path.display()));
                }
            }

            Ok(resolved_target.to_string_lossy().to_string())
        }
    }

    pub fn download_object_to_payload(&self, key: String) -> Result<crate::api::payload::S3nomiPayload, String> {
        self.download_object_to_payload_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_to_payload_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<crate::api::payload::S3nomiPayload, String> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err("Object key cannot be empty".to_string());
        }
        if trimmed_key.ends_with('/') {
            return Err("Cannot download a folder marker as a single file".to_string());
        }

        let (http_client, target_bucket, expected_size) = {
            let inner = self.read_inner();
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(
                    "Vault passphrase is required for zero-knowledge encryption/decryption"
                        .to_string(),
                );
            }
            let bucket_objs = inner.objects_in_bucket(&target_bucket);
            let obj_meta = bucket_objs.and_then(|objs| objs.iter().find(|o| o.key == trimmed_key));
            if !inner.http_client.is_configured() {
                if bucket_objs.map(|objs| objs.is_empty()).unwrap_or(true) {
                    let _ = inner.require_http_client()?;
                }
                if obj_meta.is_none() {
                    return Err(format!(
                        "Object '{trimmed_key}' not found in bucket '{target_bucket}'"
                    ));
                }
            }
            let expected_size = obj_meta
                .map(|o| o.size_bytes.max(o.file_length))
                .unwrap_or(0);
            let http_client = inner.require_http_client()?;
            if target_bucket.trim().is_empty() {
                return Err("Target bucket cannot be empty".to_string());
            }
            (http_client, target_bucket, expected_size)
        };
        let derived_key = Zeroizing::new(self.derive_vault_key()?);

        let enc_bytes =
            http_client.get_object_with_size_hint(&target_bucket, trimmed_key, expected_size)?;

        let mut payload = crate::api::payload::S3nomiPayload::new(enc_bytes);
        payload
            .decrypt_envelope_with_key(*derived_key)
            .map_err(|e| format!("Failed to decrypt '{trimmed_key}': {e}"))?;
        Ok(payload)
    }

    pub fn download_object_to_downloads_folder(&self, key: String) -> Result<String, String> {
        self.download_object_to_downloads_folder_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn download_object_to_downloads_folder_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<String, String> {
        let trimmed_key = normalize_object_key(&key);
        if is_empty_or_slash_only_key(trimmed_key) {
            return Err("Object key cannot be empty".to_string());
        }
        if trimmed_key.ends_with('/') {
            return Err("Cannot download a folder marker as a single file".to_string());
        }
        let dl_dir = get_platform_downloads_dir();
        let sanitized = sanitize_download_filename(trimmed_key);
        let dir = std::path::Path::new(&dl_dir);
        let base = std::path::Path::new(&sanitized);
        let stem = base.file_stem().and_then(|s| s.to_str()).unwrap_or(&sanitized);
        let ext = base.extension().and_then(|e| e.to_str());
        #[cfg(target_arch = "wasm32")]
        let target_exists = |_: &std::path::Path| -> bool { false };
        #[cfg(not(target_arch = "wasm32"))]
        let target_exists = |p: &std::path::Path| -> bool {
            p.exists() || p.symlink_metadata().is_ok()
        };

        // Download and decrypt the payload once so a concurrent filename collision
        // (`AlreadyExists` on `create_new(true)`) can immediately retry the next
        // `stem (n).ext` candidate without re-fetching from the S3 gateway.
        let payload = self.download_object_to_payload_in_bucket(trimmed_key.to_string(), bucket)?;

        let mut n = 0u32;
        loop {
            let candidate = if n == 0 {
                dir.join(&sanitized)
            } else {
                let name = match ext {
                    Some(e) => format!("{} ({}).{}", stem, n, e),
                    None => format!("{} ({})", stem, n),
                };
                dir.join(name)
            };
            if target_exists(&candidate) {
                n = n.saturating_add(1);
                continue;
            }
            match Self::write_downloaded_payload_to_path(
                payload.get_data(),
                &candidate.to_string_lossy(),
                false,
            ) {
                Ok(saved_path) => return Ok(saved_path),
                Err(e) if e.starts_with("Refusing to overwrite existing file:") => {
                    n = n.saturating_add(1);
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_objects(&self) -> Vec<ObjectMetadata> {
        self.list_objects_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn list_objects_in_bucket(&self, bucket: Option<String>) -> Vec<ObjectMetadata> {
        let inner = self.read_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        inner
            .objects_in_bucket(&target_bucket)
            .cloned()
            .unwrap_or_default()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn add_object(&self, item: ObjectMetadata) {
        self.add_object_in_bucket(item, None);
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn add_object_in_bucket(&self, item: ObjectMetadata, bucket: Option<String>) {
        self.add_objects_batch_in_bucket(vec![item], bucket);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn add_objects_batch(&self, items: Vec<ObjectMetadata>) {
        self.add_objects_batch_in_bucket(items, None);
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn add_objects_batch_in_bucket(
        &self,
        items: Vec<ObjectMetadata>,
        bucket: Option<String>,
    ) {
        let normalized_items: Vec<ObjectMetadata> = items
            .into_iter()
            .filter_map(|mut item| {
                item.key = normalize_object_key(&item.key).to_string();
                if is_empty_or_slash_only_key(&item.key) {
                    None
                } else {
                    Some(item)
                }
            })
            .collect();
        if normalized_items.is_empty() {
            return;
        }
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_multi_bucket_pending_uploads();
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let mut recorded_overwritten: Vec<(String, String)> = Vec::new();
        let mut added_keys: Vec<String> = Vec::with_capacity(normalized_items.len());
        {
            let target_objects = inner.objects_in_bucket_mut(&target_bucket);
            let mut index: std::collections::HashMap<String, usize> = target_objects
                .iter()
                .enumerate()
                .map(|(i, o)| (o.key.clone(), i))
                .collect();
            for item in normalized_items {
                let item_key = item.key.clone();
                let item_committed = Self::is_committed_datamap(&item.data_map);
                let mut prev_committed_dm = None;
                if let Some(&idx) = index.get(&item_key) {
                    if Self::is_committed_datamap(&target_objects[idx].data_map) {
                        prev_committed_dm = Some(target_objects[idx].data_map.clone());
                    }
                    target_objects[idx] = item;
                } else {
                    let idx = target_objects.len();
                    index.insert(item_key.clone(), idx);
                    target_objects.push(item);
                }
                if item_committed {
                    recorded_overwritten.retain(|(k, _)| k != &item_key);
                    cleared_overwritten.push(item_key.clone());
                } else if let Some(old_dm) = prev_committed_dm {
                    cleared_overwritten.retain(|k| k != &item_key);
                    recorded_overwritten.retain(|(k, _)| k != &item_key);
                    recorded_overwritten.push((item_key.clone(), old_dm));
                }
                added_keys.push(item_key);
            }
        }
        for key in cleared_overwritten {
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), key));
        }
        for (key, old_dm) in recorded_overwritten {
            inner
                .overwritten_datamaps
                .insert((target_bucket.clone(), key), old_dm);
        }
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                for key in added_keys {
                    seen.insert(key);
                }
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_multi_bucket_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
    }

    pub fn remove_object(&self, key: String) -> Result<bool, String> {
        self.remove_object_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn remove_object_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<bool, String> {
        let clean_key = normalize_object_key(&key).to_string();
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            let exists = inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| objs.iter().any(|o| o.key == clean_key))
                .unwrap_or(false);
            if is_empty_or_slash_only_key(&clean_key) || !exists {
                return Ok(false);
            }
            (http_client, target_bucket)
        };
        http_client.delete_object(&target_bucket, &clean_key)?;
        let mut inner = self.write_inner();
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_multi_bucket_pending_uploads();
        let removed_opt = if inner.current_bucket == target_bucket {
            if let Some(pos) = inner.objects.iter().position(|o| o.key == clean_key) {
                let removed = inner.objects.remove(pos);
                inner
                    .overwritten_datamaps
                    .remove(&(target_bucket.clone(), clean_key.clone()));
                if inner.sync_bucket == target_bucket {
                    if let Some(seen) = inner.sync_seen_keys.as_mut() {
                        seen.remove(&clean_key);
                    }
                }
                Some(removed)
            } else {
                None
            }
        } else if let Some(pos) = inner
            .bucket_objects
            .get(&target_bucket)
            .and_then(|objs| objs.iter().position(|o| o.key == clean_key))
        {
            let removed = inner
                .bucket_objects
                .get_mut(&target_bucket)
                .map(|objs| objs.remove(pos));
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), clean_key.clone()));
            if inner.sync_bucket == target_bucket {
                if let Some(seen) = inner.sync_seen_keys.as_mut() {
                    seen.remove(&clean_key);
                }
            }
            removed
        } else {
            None
        };

        if removed_opt.is_some() {
            let after_local = inner.local_multi_bucket_used_bytes();
            let after_pending = inner.local_multi_bucket_pending_uploads();
            inner.adjust_local_quota_delta(before_local, after_local);
            inner.adjust_local_pending_delta(before_pending, after_pending);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn remove_object_by_key(&self, key: String) -> Result<bool, String> {
        self.remove_object(key)
    }

    /// Convenience wrapper (not exposed over FFI) running `fetch_gateway_metadata`,
    /// `apply_gateway_snapshot`, and paged object streaming via `for_each_gateway_object_page`
    /// without buffering the entire bucket catalog into a single `Vec`.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn sync_from_gateway(&self) -> Result<usize, String> {
        let meta = self.fetch_gateway_metadata()?;
        self.apply_gateway_snapshot(meta);
        if !self.current_bucket().trim().is_empty() {
            let source = self.object_stream_source();
            self.begin_object_sync();
            let res = for_each_gateway_object_page(&source, |page| {
                self.apply_object_page(page);
                Ok(())
            });
            self.finish_object_sync(res.is_ok());
            res?;
        }
        Ok(self.read_inner().objects.len())
    }

    /// Local-state phase of a gateway sync; fast, so the write lock is held briefly.
    /// Returns the resulting number of known objects.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_gateway_snapshot(&self, snapshot: GatewaySnapshot) -> usize {
        {
            let mut inner = self.write_inner();
            if let Some(quota) = snapshot.tenant_quota_bytes {
                if quota > 0 {
                    inner.total_quota_bytes = quota;
                    inner.server_quota_synced = true;
                }
            }
            if let Some(used) = snapshot.tenant_used_bytes {
                inner.tenant_used_bytes = Some(used);
            }
            if let Some(monthly_used) = snapshot.tenant_monthly_used_bytes {
                inner.monthly_used_bytes = Some(monthly_used);
            }
            if let Some(monthly_quota) = snapshot.tenant_monthly_quota_bytes {
                inner.monthly_quota_bytes = Some(monthly_quota);
            }
            if let Some(pending) = snapshot.pending_uploads {
                inner.pending_uploads = Some(pending);
            }
            if let Some(spool_used) = snapshot.spool_used_bytes {
                inner.spool_used_bytes = Some(spool_used);
            }
            if let Some(spool_max) = snapshot.spool_max_bytes {
                inner.spool_max_bytes = Some(spool_max);
            }

            for b in snapshot.buckets {
                let b = b.trim().to_string();
                if !b.is_empty()
                    && validate_bucket_name(&b).is_ok()
                    && !inner.deleted_buckets.contains(&b)
                    && !inner.buckets.contains(&b)
                {
                    inner.buckets.push(b);
                }
            }
            if inner.current_bucket.is_empty() {
                if let Some(first) = inner.buckets.first().cloned() {
                    inner.current_bucket = first.clone();
                    inner.config.bucket = first;
                }
            }

            let normalized_objects: Vec<ObjectMetadata> = snapshot
                .objects
                .into_iter()
                .filter_map(|mut rec| {
                    rec.key = validate_and_normalize_object_key(&rec.key).ok()?;
                    Some(rec)
                })
                .collect();

            // Only prune when the remote listing was fully and successfully retrieved;
            // a failed/skipped listing must never wipe local state.
            if snapshot.objects_listed {
                let before_local = inner.local_multi_bucket_used_bytes();
                let before_pending = inner.local_multi_bucket_pending_uploads();
                let remote_keys: std::collections::HashSet<&str> =
                    normalized_objects.iter().map(|o| o.key.as_str()).collect();
                let active_bucket = inner.current_bucket.clone();
                inner.objects.retain(|o| remote_keys.contains(o.key.as_str()));
                inner
                    .overwritten_datamaps
                    .retain(|(b, k), _| b != &active_bucket || remote_keys.contains(k.as_str()));
                let after_local = inner.local_multi_bucket_used_bytes();
                let after_pending = inner.local_multi_bucket_pending_uploads();
                inner.adjust_local_quota_delta(before_local, after_local);
                if snapshot.pending_uploads.is_none() {
                    inner.adjust_local_pending_delta(before_pending, after_pending);
                }
            }

            let active_bucket = inner.current_bucket.clone();
            for mut rec in normalized_objects {
                let mut prev_committed = None;
                let now_committed;
                let rec_key = rec.key.clone();
                if let Some(existing) = inner.objects.iter_mut().find(|o| o.key == rec.key) {
                    if Self::is_committed_datamap(&existing.data_map) {
                        prev_committed = Some((existing.size_bytes, existing.data_map.clone()));
                    }
                    if Self::is_committed_datamap(&rec.data_map) {
                        existing.data_map = rec.data_map;
                    } else if let Some((prev_size, _)) = &prev_committed {
                        if *prev_size != rec.size_bytes {
                            existing.data_map = if rec.data_map.is_empty() {
                                SPOOLED_DATAMAP.to_string()
                            } else {
                                rec.data_map
                            };
                            existing.batch_offset = rec.batch_offset;
                            existing.file_length = if rec.file_length > 0 {
                                rec.file_length
                            } else {
                                rec.size_bytes
                            };
                        }
                    } else if existing.data_map.is_empty() && !rec.data_map.is_empty() {
                        existing.data_map = rec.data_map;
                    }
                    if rec.batch_offset > 0 {
                        existing.batch_offset = rec.batch_offset;
                    }
                    if rec.file_length > 0 {
                        existing.file_length = rec.file_length;
                    }
                    let size_changed = existing.size_bytes != rec.size_bytes;
                    existing.size_bytes = rec.size_bytes;
                    if rec.last_modified_epoch_ms > 0 || size_changed {
                        existing.last_modified_epoch_ms = rec.last_modified_epoch_ms;
                    }
                    now_committed = Self::is_committed_datamap(&existing.data_map);
                } else {
                    if rec.data_map.is_empty() {
                        rec.data_map = SPOOLED_DATAMAP.to_string();
                    }
                    now_committed = Self::is_committed_datamap(&rec.data_map);
                    inner.objects.push(rec);
                }
                if inner.sync_bucket == active_bucket {
                    if let Some(seen) = inner.sync_seen_keys.as_mut() {
                        seen.insert(rec_key.clone());
                    }
                }
                if now_committed {
                    inner
                        .overwritten_datamaps
                        .remove(&(active_bucket.clone(), rec_key));
                } else if let Some((_, old_dm)) = prev_committed {
                    inner
                        .overwritten_datamaps
                        .insert((active_bucket.clone(), rec_key), old_dm);
                }
            }
        }

        self.apply_datamap_updates(snapshot.datamap_updates);

        self.read_inner().objects.len()
    }

    /// Network phase for gateway metadata (`list_buckets` and `/metrics` only).
    /// Pair with `stream_gateway_objects` for paginated object listing and
    /// `fetch_pending_datamaps` for datamap resolution.
    pub fn fetch_gateway_metadata(&self) -> Result<GatewaySnapshot, String> {
        let (http_client, token, tenant) = {
            let inner = self.read_inner();
            (
                inner.require_http_client()?,
                inner.effective_metrics_token(),
                inner.config.tenant.clone(),
            )
        };
        let mut snapshot = GatewaySnapshot {
            buckets: http_client.list_buckets()?,
            objects: Vec::new(),
            objects_listed: false,
            datamap_updates: Vec::new(),
            ..GatewaySnapshot::default()
        };
        if let Ok((200, body)) = http_client.fetch_metrics(token.as_deref().map(String::as_str)) {
            let parsed = parse_metrics_response_for_tenant(200, &body, &tenant);
            snapshot.tenant_used_bytes = parsed.tenant_used_bytes;
            snapshot.tenant_quota_bytes = parsed.tenant_quota_bytes;
            snapshot.tenant_monthly_used_bytes = parsed.tenant_monthly_used_bytes;
            snapshot.tenant_monthly_quota_bytes = parsed.tenant_monthly_quota_bytes;
            snapshot.pending_uploads = parsed.pending_uploads;
            snapshot.spool_used_bytes = parsed.spool_used_bytes;
            snapshot.spool_max_bytes = parsed.spool_max_bytes;
        }
        Ok(snapshot)
    }

    /// Snapshot of what is needed to stream the current bucket's listing. Owned, so
    /// the stream does not hold a lock on the session while pages are applied.
    #[flutter_rust_bridge::frb(sync)]
    pub fn object_stream_source(&self) -> GatewayListSource {
        let inner = self.read_inner();
        GatewayListSource {
            endpoint: inner.config.endpoint.clone(),
            access_key: inner.config.access_key.clone(),
            secret_key: inner.config.secret_key.clone(),
            bucket: inner.current_bucket.clone(),
        }
    }

    /// Starts a streamed object sync: resets the set of keys seen remotely.
    #[flutter_rust_bridge::frb(sync)]
    pub fn begin_object_sync(&self) {
        let mut inner = self.write_inner();
        inner.sync_seen_keys = Some(std::collections::HashSet::new());
        inner.sync_bucket = inner.current_bucket.clone();
    }

    /// Merges one streamed page of remote objects into local state.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_object_page(&self, page: Vec<ObjectMetadata>) -> usize {
        let mut inner = self.write_inner();
        if inner.sync_seen_keys.is_some() && inner.sync_bucket != inner.current_bucket {
            return inner.objects.len();
        }
        let mut index: std::collections::HashMap<String, usize> = inner
            .objects
            .iter()
            .enumerate()
            .map(|(i, o)| (o.key.clone(), i))
            .collect();
        for mut rec in page {
            let Ok(clean_key) = validate_and_normalize_object_key(&rec.key) else {
                continue;
            };
            rec.key = clean_key;
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.insert(rec.key.clone());
            }
            if let Some(&i) = index.get(&rec.key) {
                let active_bucket = inner.current_bucket.clone();
                let rec_key = rec.key.clone();
                let prev_committed = if Self::is_committed_datamap(&inner.objects[i].data_map) {
                    Some((
                        inner.objects[i].size_bytes,
                        inner.objects[i].data_map.clone(),
                    ))
                } else {
                    None
                };
                let existing = &mut inner.objects[i];
                if Self::is_committed_datamap(&rec.data_map) {
                    existing.data_map = rec.data_map;
                } else if let Some((prev_size, _)) = &prev_committed {
                    if *prev_size != rec.size_bytes {
                        existing.data_map = if rec.data_map.is_empty() {
                            SPOOLED_DATAMAP.to_string()
                        } else {
                            rec.data_map
                        };
                        existing.batch_offset = rec.batch_offset;
                        existing.file_length = if rec.file_length > 0 {
                            rec.file_length
                        } else {
                            rec.size_bytes
                        };
                    }
                } else if existing.data_map.is_empty() && !rec.data_map.is_empty() {
                    existing.data_map = rec.data_map;
                }
                if rec.batch_offset > 0 {
                    existing.batch_offset = rec.batch_offset;
                }
                if rec.file_length > 0 {
                    existing.file_length = rec.file_length;
                }
                let size_changed = existing.size_bytes != rec.size_bytes;
                existing.size_bytes = rec.size_bytes;
                if rec.last_modified_epoch_ms > 0 || size_changed {
                    existing.last_modified_epoch_ms = rec.last_modified_epoch_ms;
                }
                let now_committed = Self::is_committed_datamap(&existing.data_map);
                if now_committed {
                    inner
                        .overwritten_datamaps
                        .remove(&(active_bucket, rec_key));
                } else if let Some((_, old_dm)) = prev_committed {
                    inner
                        .overwritten_datamaps
                        .insert((active_bucket, rec_key), old_dm);
                }
            } else {
                let active_bucket = inner.current_bucket.clone();
                let rec_key = rec.key.clone();
                if rec.data_map.is_empty() {
                    rec.data_map = SPOOLED_DATAMAP.to_string();
                }
                if Self::is_committed_datamap(&rec.data_map) {
                    inner
                        .overwritten_datamaps
                        .remove(&(active_bucket, rec_key));
                }
                index.insert(rec.key.clone(), inner.objects.len());
                inner.objects.push(rec);
            }
        }
        inner.objects.len()
    }

    /// Ends a streamed object sync. Prunes local objects absent from the remote
    /// listing only when `complete` is true (i.e. the stream finished without error).
    #[flutter_rust_bridge::frb(sync)]
    pub fn finish_object_sync(&self, complete: bool) -> usize {
        let mut inner = self.write_inner();
        let sync_bucket = std::mem::take(&mut inner.sync_bucket);
        if let Some(seen) = inner.sync_seen_keys.take() {
            // Never prune if the active bucket changed mid-sync.
            if complete && sync_bucket == inner.current_bucket {
                let before_local = inner.local_multi_bucket_used_bytes();
                let before_pending = inner.local_multi_bucket_pending_uploads();
                inner.objects.retain(|o| seen.contains(&o.key));
                inner
                    .overwritten_datamaps
                    .retain(|(b, k), _| b != &sync_bucket || seen.contains(k));
                let after_local = inner.local_multi_bucket_used_bytes();
                let after_pending = inner.local_multi_bucket_pending_uploads();
                inner.adjust_local_quota_delta(before_local, after_local);
                inner.adjust_local_pending_delta(before_pending, after_pending);
            }
        }
        inner.objects.len()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_quota_info(&self) -> StorageQuotaInfo {
        let inner = self.read_inner();
        let local_used = inner.local_multi_bucket_used_bytes();
        let total_used = inner
            .tenant_used_bytes
            .map(|u| u.max(local_used))
            .unwrap_or(local_used);
        let local_pending = inner.local_multi_bucket_pending_uploads();
        let total_pending = inner.pending_uploads.unwrap_or(local_pending);
        calculate_tenant_quota(
            total_used,
            inner.total_quota_bytes,
            inner.monthly_used_bytes.unwrap_or(0),
            inner.monthly_quota_bytes.unwrap_or(0),
            total_pending,
        )
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_folders_and_files(&self, prefix: String) -> S3FolderListing {
        let clean_prefix = normalize_listing_prefix(&prefix);

        let mut subfolders_set = std::collections::BTreeSet::new();
        let mut files = Vec::new();

        {
            let inner = self.read_inner();
            for obj in &inner.objects {
                if obj.key.starts_with(&clean_prefix) {
                    let remainder = &obj.key[clean_prefix.len()..];
                    if remainder.is_empty() {
                        continue;
                    }

                    if let Some(slash_idx) = remainder.find('/') {
                        let folder_name = &remainder[..=slash_idx];
                        let full_subfolder = format!("{}{}", clean_prefix, folder_name);
                        subfolders_set.insert(full_subfolder);
                    } else {
                        files.push(obj.clone());
                    }
                }
            }
        }

        let subfolders: Vec<String> = subfolders_set.into_iter().collect();
        files.sort_by(|a, b| a.key.cmp(&b.key));

        S3FolderListing {
            current_prefix: clean_prefix,
            subfolders,
            files,
        }
    }

    pub fn create_folder(&self, folder_path: String) -> Result<bool, String> {
        self.create_folder_in_bucket(folder_path, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn create_folder_in_bucket(
        &self,
        folder_path: String,
        bucket: Option<String>,
    ) -> Result<bool, String> {
        let clean = validate_and_normalize_folder_key(&folder_path)?;
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            if inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| objs.iter().any(|o| o.key == clean))
                .unwrap_or(false)
            {
                return Ok(false);
            }
            (http_client, target_bucket)
        };

        let res =
            http_client.put_object_advanced(&target_bucket, &clean, bytes::Bytes::new(), false)?;
        let data_map = committed_or_spooled_datamap(&res.data_map);

        let folder_marker = ObjectMetadata {
            key: clean,
            size_bytes: 0,
            last_modified_epoch_ms: chrono::Utc::now().timestamp_millis(),
            data_map,
            batch_offset: 0,
            file_length: 0,
        };
        self.add_object_in_bucket(folder_marker, Some(target_bucket));
        Ok(true)
    }

    /// Convenience wrapper (not exposed over FFI) running both phases back to back.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_objects_batch(&self, keys: Vec<String>) -> Result<usize, String> {
        let target_bucket = self.read_inner().current_bucket.clone();
        self.delete_remote_objects_in_bucket(keys.clone(), Some(target_bucket.clone()))?;
        Ok(self.remove_local_objects_in_bucket(keys, Some(target_bucket)))
    }

    /// Network phase of a batch delete. Takes `&self` so flutter_rust_bridge only
    /// holds a shared read lock while HTTP requests are in flight, keeping other
    /// session reads (theme, listings) responsive.
    pub fn delete_remote_objects(&self, keys: Vec<String>) -> Result<(), String> {
        self.delete_remote_objects_in_bucket(keys, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_remote_objects_in_bucket(
        &self,
        keys: Vec<String>,
        bucket: Option<String>,
    ) -> Result<(), String> {
        let (http_client, current_bucket) = {
            let inner = self.read_inner();
            (
                inner.require_http_client()?,
                inner.resolve_target_bucket(bucket),
            )
        };
        if keys.is_empty() {
            return Ok(());
        }

        #[cfg(target_arch = "wasm32")]
        {
            for k in &keys {
                if http_client.is_cancelled() {
                    return Err("Transfer cancelled".to_string());
                }
                let clean_k = normalize_object_key(k);
                if !is_empty_or_slash_only_key(clean_k) {
                    http_client.delete_object(&current_bucket, clean_k)?;
                }
            }
            return Ok(());
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
            // Bounded worker pool: at most 16 workers, created once per call,
            // each pulling the next key from a shared counter.
            const MAX_WORKERS: usize = 16;
            let workers = keys.len().min(MAX_WORKERS);
            let next = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
            let keys_ref = &keys;
            let client_ref = &http_client;
            let bucket_ref = &current_bucket;
            let abort_ref = &abort;
            let err_ref = &first_err;
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| loop {
                        if abort_ref.load(AtomicOrdering::Relaxed) || client_ref.is_cancelled() {
                            if client_ref.is_cancelled() {
                                abort_ref.store(true, AtomicOrdering::Relaxed);
                                let mut guard = err_ref.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.is_none() {
                                    *guard = Some("Transfer cancelled".to_string());
                                }
                            }
                            break;
                        }
                        let i = next.fetch_add(1, AtomicOrdering::Relaxed);
                        match keys_ref.get(i) {
                            Some(k) => {
                                let clean_k = normalize_object_key(k);
                                if !is_empty_or_slash_only_key(clean_k) {
                                    if let Err(e) = client_ref.delete_object(bucket_ref, clean_k) {
                                        abort_ref.store(true, AtomicOrdering::Relaxed);
                                        let mut guard = err_ref.lock().unwrap_or_else(|e| e.into_inner());
                                        if guard.is_none() {
                                            *guard = Some(e);
                                        }
                                        break;
                                    }
                                }
                            }
                            None => break,
                        }
                    });
                }
            });

            if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                return Err(err);
            }
            Ok(())
        }
    }

    /// Local-state phase of a batch delete; fast, so the write lock is held briefly.
    #[flutter_rust_bridge::frb(sync)]
    pub fn remove_local_objects(&self, keys: Vec<String>) -> usize {
        self.remove_local_objects_in_bucket(keys, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn remove_local_objects_in_bucket(
        &self,
        keys: Vec<String>,
        bucket: Option<String>,
    ) -> usize {
        let key_set: std::collections::HashSet<String> = keys
            .into_iter()
            .map(|k| normalize_object_key(&k).to_string())
            .filter(|k| !is_empty_or_slash_only_key(k))
            .collect();
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_multi_bucket_pending_uploads();
        let removed_count = if inner.current_bucket == target_bucket {
            let initial_len = inner.objects.len();
            inner.objects.retain(|o| !key_set.contains(&o.key));
            initial_len - inner.objects.len()
        } else if let Some(objs) = inner.bucket_objects.get_mut(&target_bucket) {
            let initial_len = objs.len();
            objs.retain(|o| !key_set.contains(&o.key));
            initial_len - objs.len()
        } else {
            0
        };
        inner
            .overwritten_datamaps
            .retain(|(b, k), _| b != &target_bucket || !key_set.contains(k));
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.retain(|k| !key_set.contains(k));
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_multi_bucket_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
        removed_count
    }

    #[flutter_rust_bridge::frb(ignore)]
    fn normalize_folder_prefix(folder_prefix: &str) -> Option<String> {
        s3_normalize_folder_prefix(folder_prefix)
    }

    /// Convenience wrapper running both folder-delete phases back to back on a worker thread.
    pub fn delete_folder(&self, folder_prefix: String) -> Result<usize, String> {
        self.delete_folder_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_folder_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> Result<usize, String> {
        let target_bucket = self.read_inner().resolve_target_bucket(bucket);
        self.delete_folder_remote_in_bucket(folder_prefix.clone(), Some(target_bucket.clone()))?;
        Ok(self.remove_local_folder_in_bucket(folder_prefix, Some(target_bucket)))
    }

    /// Network phase of a folder delete. Takes `&self` so flutter_rust_bridge only
    /// holds a shared read lock while HTTP requests are in flight.
    pub fn delete_folder_remote(&self, folder_prefix: String) -> Result<(), String> {
        self.delete_folder_remote_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn delete_folder_remote_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> Result<(), String> {
        let Some(clean) = Self::normalize_folder_prefix(&folder_prefix) else {
            self.read_inner().require_http_client()?;
            return Ok(());
        };

        let (http_client, target_bucket, local_keys) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            let local_keys: Vec<String> = inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| {
                    objs.iter()
                        .filter(|o| o.key.starts_with(&clean))
                        .map(|o| o.key.clone())
                        .collect()
                })
                .unwrap_or_default();
            (http_client, target_bucket, local_keys)
        };

        let mut key_set: std::collections::BTreeSet<String> = local_keys.into_iter().collect();
        if !target_bucket.trim().is_empty() {
            http_client.list_objects_paged(&target_bucket, &clean, |page| {
                for rec in page {
                    let k = normalize_object_key(&rec.key).to_string();
                    if !is_empty_or_slash_only_key(&k) && k.starts_with(&clean) {
                        key_set.insert(k);
                    }
                }
                Ok(())
            })?;
        }

        if key_set.is_empty() {
            key_set.insert(clean);
        }

        let keys_to_delete: Vec<String> = key_set.into_iter().collect();
        self.delete_remote_objects_in_bucket(keys_to_delete, Some(target_bucket))
    }

    /// Local-state phase of a folder delete; fast, so the write lock is held briefly.
    /// Returns the number of local objects removed.
    #[flutter_rust_bridge::frb(sync)]
    pub fn remove_local_folder(&self, folder_prefix: String) -> usize {
        self.remove_local_folder_in_bucket(folder_prefix, None)
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn remove_local_folder_in_bucket(
        &self,
        folder_prefix: String,
        bucket: Option<String>,
    ) -> usize {
        let Some(clean) = Self::normalize_folder_prefix(&folder_prefix) else {
            return 0;
        };
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_multi_bucket_pending_uploads();
        let removed_count = if inner.current_bucket == target_bucket {
            let initial_len = inner.objects.len();
            inner.objects.retain(|o| !o.key.starts_with(&clean));
            initial_len - inner.objects.len()
        } else if let Some(objs) = inner.bucket_objects.get_mut(&target_bucket) {
            let initial_len = objs.len();
            objs.retain(|o| !o.key.starts_with(&clean));
            initial_len - objs.len()
        } else {
            0
        };
        inner
            .overwritten_datamaps
            .retain(|(b, k), _| b != &target_bucket || !k.starts_with(&clean));
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.retain(|k| !k.starts_with(&clean));
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_multi_bucket_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
        removed_count
    }
}

#[cfg(test)]
#[allow(unused_mut)]
mod tests {
    use super::*;

    fn sample_valid_config() -> ConnectionConfig {
        ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".to_string(),
            tenant: "test-tenant".to_string(),
            bucket: "test-bucket".to_string(),
            access_key: "AKIA_UNIT_TEST_KEY".to_string(),
            secret_key: "SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5".to_string(),
            passphrase: "UnitVaultPassphrase!2026".to_string(),
        }
    }

    fn sample_connected_config() -> ConnectionConfig {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }
                let first_line = first_line.trim();
                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("PUT /") {
                        let dm = if first_line.contains("?sync=true")
                            || first_line.contains("&sync=true")
                        {
                            vec![
                                ("etag", "\"mock-etag\""),
                                ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"mock\"]}"),
                            ]
                        } else {
                            vec![("etag", "\"mock-etag\"")]
                        };
                        ("200 OK", dm, Vec::new())
                    } else if first_line.starts_with("DELETE /") {
                        ("204 No Content", Vec::new(), Vec::new())
                    } else if first_line.starts_with("GET / HTTP") {
                        (
                            "200 OK",
                            Vec::new(),
                            b"<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>"
                                .to_vec(),
                        )
                    } else if first_line.starts_with("GET /")
                        && first_line.contains("list-type=2")
                    {
                        (
                            "200 OK",
                            Vec::new(),
                            b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"
                                .to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };
                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        ConnectionConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "test-tenant".to_string(),
            bucket: "test-bucket".to_string(),
            access_key: "AKIA_UNIT_TEST_KEY".to_string(),
            secret_key: "SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5".to_string(),
            passphrase: "UnitVaultPassphrase!2026".to_string(),
        }
    }

    #[test]
    fn test_connection_config_defaults_and_validation() {
        let def = ConnectionConfig::default_config();
        assert!(!def.is_valid());

        let auto = sample_valid_config();
        assert!(auto.is_valid());

        let mut partial = auto.clone();
        partial.endpoint = "   ".to_string();
        assert!(!partial.is_valid());

        let mut partial2 = auto.clone();
        partial2.tenant = "".to_string();
        assert!(!partial2.is_valid());

        let mut partial3 = auto.clone();
        partial3.bucket = "".to_string();
        assert!(!partial3.is_valid());

        let mut partial4 = auto.clone();
        partial4.access_key = "".to_string();
        assert!(!partial4.is_valid());

        let mut partial5 = auto.clone();
        partial5.secret_key = "".to_string();
        assert!(!partial5.is_valid());

        let mut partial6 = auto.clone();
        partial6.passphrase = "   ".to_string();
        assert!(!partial6.is_valid());

        // Credential redaction in Debug
        let debug_str = format!("{:?}", auto);
        assert!(!debug_str.contains("SECRET_UNIT_TEST_KEY_3dqSUgSg4JECIdmEvA5"));
        assert!(!debug_str.contains("UnitVaultPassphrase!2026"));
        assert!(debug_str.contains("***REDACTED***"));

        // validate_endpoint branches
        assert!(validate_endpoint("http://127.0.0.1:8080").is_ok());
        assert!(validate_endpoint("https://s3nomi.example.com").is_ok());
        assert!(validate_endpoint("").is_err());
        assert!(validate_endpoint("ftp://example.com").is_err());
        assert!(validate_endpoint("http://169.254.169.254/latest").is_err());
        assert!(validate_endpoint("http://localhost:8080\0bad").is_err());
    }

    #[test]
    fn test_parse_metrics_response_branches() {
        // Non-200 branch
        let non_200 = parse_metrics_response(500, "");
        assert!(!non_200.is_connected);
        assert!(non_200.message.contains("500"));

        // 200 without s3nomi_spool branch
        let no_spool = parse_metrics_response(200, "generic_metric 123\n");
        assert!(!no_spool.is_connected);
        assert!(no_spool.message.contains("metrics not confirmed"));

        // 200 with spool metrics
        let valid = parse_metrics_response(
            200,
            "s3nomi_spool_used_bytes 4096\ns3nomi_spool_max_bytes 1048576\ns3nomi_spool other 0",
        );
        assert!(valid.is_connected);
        assert_eq!(valid.spool_used_bytes, Some(4096));
        assert_eq!(valid.spool_max_bytes, Some(1048576));

        // Malformed lines with prefix
        let malformed = parse_metrics_response(
            200,
            "s3nomi_spool\ns3nomi_spool_used_bytes invalid\ns3nomi_spool_max_bytes bad",
        );
        assert!(malformed.is_connected);
        assert_eq!(malformed.spool_used_bytes, None);
        assert_eq!(malformed.spool_max_bytes, None);
    }

    #[test]
    fn test_format_bytes_branches() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_bytes(10 * 1024 * 1024 * 1024), "10.0 GB");
    }

    #[test]
    fn test_quota_calculation_branches() {
        // Zero total quota
        let zero_total = calculate_quota(100, 0);
        assert_eq!(zero_total.ratio, 0.0);

        // Normal ratio
        let normal = calculate_quota(500, 1000);
        assert_eq!(normal.ratio, 0.5);

        // Clamped ratio
        let clamped = calculate_quota(2000, 1000);
        assert_eq!(clamped.ratio, 1.0);
    }

    #[test]
    fn test_object_metadata_formatting_and_helpers() {
        let item_short = ObjectMetadata {
            key: "folder/file1".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"key\":\"folder/file1\"}".to_string(),
            batch_offset: 0,
            file_length: 128,
        };
        assert_eq!(item_short.format_size(), "128 B");
        assert!(!item_short.is_folder());
        assert_eq!(item_short.get_display_name("folder/".to_string()), "file1");
        assert_eq!(item_short.get_display_name("".to_string()), "folder/file1");

        let item_long = ObjectMetadata {
            key: "folder/".to_string(),
            size_bytes: 65536,
            last_modified_epoch_ms: 2000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 65536,
        };
        assert_eq!(item_long.format_size(), "64.0 KB");
        assert!(item_long.is_folder());
    }

    #[test]
    fn test_session_state_and_bucket_management() {
        let mut cfg = sample_connected_config();
        cfg.bucket = "custom-init".to_string();
        let mut session = S3nomiSession::new(cfg.clone());

        assert_eq!(session.current_bucket(), "custom-init");
        assert_eq!(session.get_config().bucket, "custom-init");

        // Add valid bucket
        assert!(session.add_bucket("vault-2".to_string()).unwrap());
        assert_eq!(session.current_bucket(), "vault-2");

        // Duplicate bucket
        assert!(!session.add_bucket("vault-2".to_string()).unwrap());

        // Empty bucket
        assert!(session.add_bucket("   ".to_string()).is_err());

        // Select bucket branches
        assert!(session.select_bucket("custom-init".to_string()));
        assert_eq!(session.current_bucket(), "custom-init");
        assert!(!session.select_bucket("non-existent".to_string()));

        // Update config with new bucket
        let mut new_cfg = cfg.clone();
        new_cfg.bucket = "updated-bucket".to_string();
        session.update_config(new_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // Update config with existing bucket
        let mut existing_cfg = cfg.clone();
        existing_cfg.bucket = "updated-bucket".to_string();
        session.update_config(existing_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // Update config with blank bucket
        let mut blank_cfg = cfg.clone();
        blank_cfg.bucket = "  ".to_string();
        session.update_config(blank_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // List buckets
        let list = session.list_buckets();
        assert!(list.contains(&"updated-bucket".to_string()));

        // Object management
        let initial_count = session.list_objects().len();
        let new_item = ObjectMetadata {
            key: "test.bin".to_string(),
            size_bytes: 1024,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"test\"]}".to_string(),
            batch_offset: 0,
            file_length: 1024,
        };
        session.add_object(new_item);
        assert_eq!(session.list_objects().len(), initial_count + 1);

        // Quota info with object
        let quota = session.get_quota_info();
        assert!(quota.ratio > 0.0);
        assert_eq!(quota.used_bytes, 1024);

        // Remove object branches
        assert!(session.remove_object("test.bin".into()).unwrap());
        assert!(!session.remove_object("nonexistent.bin".into()).unwrap());
        assert!(!session.remove_object("   ".into()).unwrap());

        // Quota info with empty objects
        let empty_quota = session.get_quota_info();
        assert_eq!(empty_quota.ratio, 0.0);
        assert_eq!(empty_quota.used_bytes, 0);
    }

    #[test]
    fn test_session_with_empty_bucket_in_config() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.bucket = "  ".to_string();
        let session = S3nomiSession::new(cfg);
        assert_eq!(session.current_bucket(), "");
        assert_eq!(session.list_buckets().len(), 0);
    }

    #[test]
    fn test_resolve_design_system_branches() {
        // Preference override takes priority regardless of OS
        assert_eq!(
            resolve_design_system(AppDesignSystem::Fluent, "linux".to_string()),
            AppDesignSystem::Fluent
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Cupertino, "windows".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Material, "macos".to_string()),
            AppDesignSystem::Material
        );

        // Auto resolution branches
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "Windows 11".to_string()),
            AppDesignSystem::Fluent
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "macOS Sonoma".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "darwin".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "iOS 17".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "Linux Ubuntu".to_string()),
            AppDesignSystem::Material
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "Android 14".to_string()),
            AppDesignSystem::Material
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "FreeBSD".to_string()),
            AppDesignSystem::Material
        );
    }

    #[test]
    fn test_session_design_system_management() {
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(session.get_design_system(), AppDesignSystem::Auto);
        assert_eq!(
            session.active_design_system("windows".to_string()),
            AppDesignSystem::Fluent
        );

        session.set_design_system(AppDesignSystem::Cupertino);
        assert_eq!(session.get_design_system(), AppDesignSystem::Cupertino);
        assert_eq!(
            session.active_design_system("linux".to_string()),
            AppDesignSystem::Cupertino
        );
    }

    #[test]
    fn test_platform_downloads_dir() {
        let dir = get_platform_downloads_dir();
        assert!(!dir.trim().is_empty());
    }

    #[test]
    fn test_session_bucket_deletion_branches() {
        let mut cfg = sample_connected_config();
        cfg.bucket = "test-bucket".to_string();
        let mut session = S3nomiSession::new(cfg);
        // Initially 1 bucket: cannot delete sole bucket
        assert!(!session.delete_bucket("test-bucket".to_string()).unwrap());
        assert_eq!(session.list_buckets().len(), 1);

        // Add 2 more buckets
        assert!(session.add_bucket("backup-bucket".to_string()).unwrap());
        assert!(session.add_bucket("archive-bucket".to_string()).unwrap());
        assert_eq!(session.current_bucket(), "archive-bucket");

        // Try deleting non-existent bucket
        assert!(!session.delete_bucket("unknown-bucket".to_string()).unwrap());

        // Delete active bucket -> falls back to buckets[0]
        assert!(session.delete_bucket("archive-bucket".to_string()).unwrap());
        assert_eq!(session.current_bucket(), "test-bucket");
        assert_eq!(session.list_buckets().len(), 2);

        // Delete non-active bucket
        assert!(session.delete_bucket("backup-bucket".to_string()).unwrap());
        assert_eq!(session.list_buckets().len(), 1);
        assert_eq!(session.current_bucket(), "test-bucket");

        // Now cannot delete again
        assert!(!session.delete_bucket("test-bucket".to_string()).unwrap());
    }

    #[test]
    fn test_session_download_object_success_and_error_branches() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.bucket = "test-bucket".to_string();
        let mut session = S3nomiSession::new(cfg);
        let sample_obj = ObjectMetadata {
            key: "welcome_package.bin".to_string(),
            size_bytes: 65536,
            last_modified_epoch_ms: 1775800000000,
            data_map: "autonomi://{\"chunks\":[\"89f2a4b0c1e87d3a24b1\"]}".to_string(),
            batch_offset: 0,
            file_length: 65536,
        };
        session.add_object(sample_obj.clone());

        // Test download not found
        let err = session.download_object_to_downloads_folder("non_existent.bin".to_string());
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("not found"));

        // Test unconfigured gateway error
        let unconf_res = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "/tmp/dummy_unconf.bin".to_string(),
            false,
        );
        assert!(unconf_res.is_err());
        assert!(unconf_res.unwrap_err().contains("Not connected to an S3nomi gateway"));

        // Test live download from mock S3 gateway with genuine envelope decryption
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let raw_payload = b"Authentic decrypted content for live download test!";
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw_payload.to_vec());
        enc_payload.encrypt_envelope("UnitVaultPassphrase!2026").unwrap();
        let enc_bytes = enc_payload.into_bytes();

        let enc_bytes_clone = enc_bytes.clone();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                        enc_bytes_clone.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&enc_bytes_clone);
                    let _ = stream.flush();
                }
            }
        });

        let mut configured_cfg = sample_valid_config();
        configured_cfg.endpoint = format!("http://127.0.0.1:{}", port);
        configured_cfg.bucket = "test-bucket".to_string();
        let mut configured_session = S3nomiSession::new(configured_cfg);
        configured_session.add_object(sample_obj.clone());

        // Test download to custom temp path
        let temp_dir = std::env::temp_dir().join("s3nomi_unit_tests");
        let target_path = temp_dir.join("downloaded_sample.bin");
        let res = configured_session.download_object_to_path(
            "welcome_package.bin".to_string(),
            target_path.to_string_lossy().to_string(),
            false,
        );
        assert!(res.is_ok());
        let saved_path = res.unwrap();
        assert_eq!(saved_path, target_path.to_string_lossy().to_string());
        assert!(std::path::Path::new(&saved_path).exists());

        // Verify written genuine content matches original payload exactly
        let content = std::fs::read(&saved_path).unwrap();
        assert_eq!(content, raw_payload);

        // Clean up
        let _ = std::fs::remove_file(saved_path);
        let _ = std::fs::remove_dir(temp_dir);

        // Test download to actual platform downloads directory
        let dl_res = configured_session.download_object_to_downloads_folder("welcome_package.bin".to_string());
        assert!(dl_res.is_ok());
        let dl_file = dl_res.unwrap();
        assert!(std::path::Path::new(&dl_file).exists());
        let dl_content = std::fs::read(&dl_file).unwrap();
        assert_eq!(dl_content, raw_payload);
        let _ = std::fs::remove_file(dl_file);

        // Test empty key error
        let empty_key = session.download_object_to_downloads_folder("   ".to_string());
        assert!(empty_key.is_err());
        assert!(empty_key.unwrap_err().contains("cannot be empty"));

        // Test path traversal rejection
        let traversal = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "../../etc/passwd".to_string(),
            false,
        );
        assert!(traversal.is_err());
        assert!(traversal.unwrap_err().contains("Path traversal error"));

        // Test null byte rejection
        let null_path = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "/tmp/file\0evil".to_string(),
            false,
        );
        assert!(null_path.is_err());
        assert!(null_path.unwrap_err().contains("null bytes"));

        // Test empty target rejection
        let empty_target = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "   ".to_string(),
            false,
        );
        assert!(empty_target.is_err());
        assert!(empty_target.unwrap_err().contains("Target path cannot be empty"));
    }

    #[test]
    fn test_theme_presets_and_wcag_compliance() {
        let presets = get_all_preset_details();
        assert_eq!(presets.len(), 6);

        for p in presets {
            assert!(!p.name.is_empty());
            assert!(!p.description.is_empty());
            assert!(p.primary_hex_light.starts_with('#'));
            assert!(p.primary_hex_dark.starts_with('#'));
            assert!(p.accent_hex.starts_with('#'));
            assert!(p.wcag_rating.contains("WCAG AAA"));
            assert!(!p.contrast_ratio_light.is_empty());
            assert!(!p.contrast_ratio_dark.is_empty());
        }

        let mono = get_preset_details(AppColorPreset::HighContrastMono);
        assert_eq!(mono.primary_hex_light, "#000000");
        assert_eq!(mono.primary_hex_dark, "#FFFFFF");
    }

    #[test]
    fn test_screen_mode_resolution_and_session_preferences() {
        assert_eq!(resolve_screen_mode(1024.0), AppScreenMode::DesktopTablet);
        assert_eq!(resolve_screen_mode(800.0), AppScreenMode::DesktopTablet);
        assert_eq!(resolve_screen_mode(799.0), AppScreenMode::CompactMobile);
        assert_eq!(resolve_screen_mode(360.0), AppScreenMode::CompactMobile);

        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(session.get_theme_mode(), AppThemeMode::System);
        assert_eq!(session.get_color_preset(), AppColorPreset::OceanBlue);
        assert_eq!(session.get_screen_layout_preference(), AppScreenLayoutPreference::Auto);

        // Auto resolution adapts to width
        assert_eq!(session.resolve_screen_layout(1200.0), AppScreenMode::DesktopTablet);
        assert_eq!(session.resolve_screen_layout(500.0), AppScreenMode::CompactMobile);

        // Force desktop tablet
        session.set_screen_layout_preference(AppScreenLayoutPreference::DesktopTablet);
        assert_eq!(session.resolve_screen_layout(500.0), AppScreenMode::DesktopTablet);

        // Force compact mobile
        session.set_screen_layout_preference(AppScreenLayoutPreference::CompactMobile);
        assert_eq!(session.resolve_screen_layout(1400.0), AppScreenMode::CompactMobile);

        // Theme and preset mutation
        session.set_theme_mode(AppThemeMode::Dark);
        assert_eq!(session.get_theme_mode(), AppThemeMode::Dark);

        session.set_color_preset(AppColorPreset::ForestEmerald);
        assert_eq!(session.get_color_preset(), AppColorPreset::ForestEmerald);
    }

    #[test]
    fn test_bucket_name_validation_and_rejection() {
        // Valid s3nomi bucket names (1..=63 bytes, underscores, uppercase, dots, hyphens)
        assert!(validate_bucket_name("valid-bucket-123").is_ok());
        assert!(validate_bucket_name("my.sub.domain.vault").is_ok());
        assert!(validate_bucket_name("b_test").is_ok());
        assert!(validate_bucket_name("vault_1").is_ok());
        assert!(validate_bucket_name("vault_primary").is_ok());
        assert!(validate_bucket_name("MyBucket").is_ok());
        assert!(validate_bucket_name("ab").is_ok());
        assert!(validate_bucket_name("a").is_ok());
        assert!(validate_bucket_name(&"a".repeat(63)).is_ok());

        // Empty or whitespace-only
        assert!(validate_bucket_name("").is_err());
        assert!(validate_bucket_name("   ").is_err());
        // Too long (> 63 bytes)
        let long_name = "a".repeat(64);
        assert!(validate_bucket_name(&long_name).is_err());
        // Reserved s3nomi internal bucket/tenant IDs
        assert!(validate_bucket_name("__batch__").is_err());
        assert!(validate_bucket_name("__system__").is_err());
        // Dot or consecutive dots ('..')
        assert!(validate_bucket_name(".").is_err());
        assert!(validate_bucket_name("..").is_err());
        assert!(validate_bucket_name("../escaped").is_err());
        assert!(validate_bucket_name("two..dots").is_err());
        // Path separators or null bytes
        assert!(validate_bucket_name("bad/bucket").is_err());
        assert!(validate_bucket_name("bad\\bucket").is_err());
        assert!(validate_bucket_name("bad\0bucket").is_err());
        // Whitespace or control characters
        assert!(validate_bucket_name("bad bucket").is_err());
        assert!(validate_bucket_name("bad\tbucket").is_err());
        assert!(validate_bucket_name("bad\nbucket").is_err());
        assert!(validate_bucket_name("bad\x7fbucket").is_err());

        // add_bucket integration with s3nomi bucket naming rules
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert!(session.add_bucket("b_test".to_string()).unwrap());
        assert!(session.add_bucket("vault_1".to_string()).unwrap());
        assert!(session.add_bucket("__batch__".to_string()).is_err());
        assert!(session.add_bucket("__system__".to_string()).is_err());
        assert!(session.add_bucket("bad/bucket".to_string()).is_err());
        assert!(session.add_bucket("..".to_string()).is_err());
    }

    #[test]
    fn test_object_key_validation_branches() {
        assert!(validate_object_key("documents/report.pdf").is_ok());
        assert!(validate_object_key("folder/report_v2.txt").is_ok());
        assert!(validate_object_key(".hidden").is_ok());
        assert!(validate_object_key("docs/.gitignore").is_ok());
        assert!(validate_object_key(&"k".repeat(1024)).is_ok());

        // Empty or slash-only
        assert!(validate_object_key("").is_err());
        assert!(validate_object_key("   ").is_err());
        let long_key = "k".repeat(1025);
        assert!(validate_object_key(&long_key).is_err());

        // Null bytes and ASCII control characters (0x00..=0x1F and 0x7F DEL)
        assert!(validate_object_key("file\0null.txt").is_err());
        assert!(validate_object_key("file\x01ctrl.txt").is_err());
        assert!(validate_object_key("file\nnewline.txt").is_err());
        assert!(validate_object_key("file\x7fdel.txt").is_err());

        // Dot-only keys
        assert!(validate_object_key(".").is_err());
        assert!(validate_object_key("..").is_err());
        assert!(validate_object_key("...").is_err());
        assert!(validate_object_key("/...").is_err());

        // '.' and '..' path segments and '..' substrings
        assert!(validate_object_key("./evil.txt").is_err());
        assert!(validate_object_key("folder/./evil.txt").is_err());
        assert!(validate_object_key("folder\\.\\evil.txt").is_err());
        assert!(validate_object_key("../evil.txt").is_err());
        assert!(validate_object_key("folder/../evil.txt").is_err());
        assert!(validate_object_key("folder\\..\\evil.txt").is_err());
        assert!(validate_object_key("folder/report..v2.txt").is_err());
        assert!(validate_object_key("foo..bar").is_err());

        // create_folder enforces s3nomi object key rules
        let mut session = S3nomiSession::new(sample_connected_config());
        assert!(session.create_folder("valid_folder".to_string()).unwrap());
        assert!(session.create_folder(".".to_string()).is_err());
        assert!(session.create_folder("..".to_string()).is_err());
        assert!(session.create_folder("...".to_string()).is_err());
        assert!(session.create_folder("sub/./dir".to_string()).is_err());
        assert!(session.create_folder("sub/../dir".to_string()).is_err());
        assert!(session.create_folder("report..v2".to_string()).is_err());
        assert!(session.create_folder("bad\x7ffolder".to_string()).is_err());
    }

    #[test]
    fn test_is_endpoint_secure_branches() {
        assert!(is_endpoint_secure("https://s3.amazonaws.com"));
        assert!(is_endpoint_secure("http://127.0.0.1:8080"));
        assert!(is_endpoint_secure("http://localhost:9120"));
        assert!(is_endpoint_secure("http://[::1]:8080"));
        assert!(is_endpoint_secure("http://[::1]"));
        assert!(is_endpoint_secure("http://[::1]/path"));
        // Unbracketed ::1 is invalid per RFC 3986 and must be rejected
        assert!(!is_endpoint_secure("http://::1:8080"));
        assert!(!is_endpoint_secure("http://::1"));
        assert!(!is_endpoint_secure("http://remote.insecure.gateway.org:8080"));
        assert!(!is_endpoint_secure("http://127.0.0.1.attacker.com"));
        assert!(!is_endpoint_secure("http://localhost.attacker.com:80"));
        assert!(!is_endpoint_secure("http://127.0.0.1@attacker.com"));
        assert!(!is_endpoint_secure("http://[::1].attacker.com"));
        assert!(is_endpoint_secure("http://127.0.0.1/path"));
    }

    #[test]
    fn test_passphrase_strength_evaluation_branches() {
        // Empty
        let empty = evaluate_passphrase_strength("");
        assert_eq!(empty.rating, PassphraseRating::Weak);
        assert_eq!(empty.score, 0);
        assert!(!empty.is_acceptable);

        // Weak (< 8 chars)
        let weak = evaluate_passphrase_strength("short");
        assert_eq!(weak.rating, PassphraseRating::Weak);
        assert!(!weak.is_acceptable);

        // Fair (>= 12 chars, 2 variety -> score 2)
        let fair = evaluate_passphrase_strength("lowercase1234");
        assert_eq!(fair.rating, PassphraseRating::Fair);
        assert_eq!(fair.score, 2);
        assert!(fair.is_acceptable);

        // Good (>= 12 chars, 3 variety)
        let good = evaluate_passphrase_strength("Password1234");
        assert_eq!(good.rating, PassphraseRating::Good);
        assert_eq!(good.score, 3);
        assert!(good.is_acceptable);

        // Strong (>= 14 chars, all 4 variety)
        let strong = evaluate_passphrase_strength("SuperSecretVault!2026");
        assert_eq!(strong.rating, PassphraseRating::Strong);
        assert_eq!(strong.score, 4);
        assert!(strong.is_acceptable);
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn test_find_s3nomi_binary_branches() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Via environment variable
        std::env::set_var("SH_TEST_BIN", "/bin/sh");
        let found_sh = find_s3nomi_binary("sh_test");
        std::env::remove_var("SH_TEST_BIN");
        assert!(found_sh.is_some());

        // Environment variable pointing to non-existent path
        std::env::set_var("SH_NONEXISTENT_BIN", "/nonexistent_path_xyz_123");
        assert!(find_s3nomi_binary("sh_nonexistent").is_none());
        std::env::remove_var("SH_NONEXISTENT_BIN");

        // Known candidate if built, or none
        let nonexistent = find_s3nomi_binary("completely_missing_nonexistent_binary");
        assert!(nonexistent.is_none());

        // Disabled via environment variable
        std::env::set_var("DISABLE_S3NOMI_BIN", "1");
        assert!(find_s3nomi_binary("s3nomi").is_none());
        std::env::remove_var("DISABLE_S3NOMI_BIN");

        // Actual binaries if compiled in workspace
        let s3nomi_res = find_s3nomi_binary("s3nomi");
        let onboard_res = find_s3nomi_binary("onboard");
        assert!(s3nomi_res.is_some());
        assert!(s3nomi_res.unwrap().exists());
        assert!(onboard_res.is_some());
        assert!(onboard_res.unwrap().exists());
    }

    #[test]
    fn test_is_local_s3nomi_running_and_mock_server() {
        use std::io::Write;
        use std::net::TcpListener;

        // Port 0
        assert!(!is_local_s3nomi_running(0));

        // Closed port
        assert!(!is_local_s3nomi_running(1));

        // Mock TCP server responding with healthy metrics
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let resp = "HTTP/1.0 200 OK\r\nContent-Length: 35\r\n\r\ns3nomi_spool_max_bytes 10737418240\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        assert!(is_local_s3nomi_running(port));
        let _ = handle.join();

        // Mock TCP server responding with non-healthy response
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let handle2 = std::thread::spawn(move || {
            let (mut stream, _) = listener2.accept().unwrap();
            let resp = "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });
        assert!(!is_local_s3nomi_running(port2));
        let _ = handle2.join();
    }

    #[test]
    fn test_stop_local_s3nomi_gateway_branches() {
        // PID 0 returns Ok(false)
        assert_eq!(stop_local_s3nomi_gateway(0), Ok(false));

        // Non-existent PID returns Ok(false)
        assert_eq!(stop_local_s3nomi_gateway(9999999), Ok(false));
    }

    #[test]
    fn test_start_local_s3nomi_gateway_validation_and_running_branches() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::io::Write;
        use std::net::TcpListener;

        // Port 0 error
        let err0 = start_local_s3nomi_gateway(0, "t".into(), "b".into());
        assert!(err0.is_err());
        assert!(err0.unwrap_err().contains("Invalid port 0"));

        // Invalid bucket name error
        let err_bucket = start_local_s3nomi_gateway(8080, "t".into(), "__batch__".into());
        assert!(err_bucket.is_err());
        assert!(err_bucket.unwrap_err().contains("reserved"));

        // Server already running branch with mock TCP server
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // Write mock env files
        let run_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port))
            .to_string_lossy()
            .to_string();
        std::fs::create_dir_all(&run_dir).unwrap();
        let env_file = format!("{}/credentials.env", run_dir);
        let pid_file = format!("{}/server.pid", run_dir);
        std::fs::write(&env_file, "export AWS_ACCESS_KEY_ID=\"AK_MOCK_123\"\nexport AWS_SECRET_ACCESS_KEY=\"SK_MOCK_456\"\nexport UNRELATED=\"IGNORED\"\n").unwrap();
        std::fs::write(&pid_file, "12345\n").unwrap();

        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let resp = "HTTP/1.0 200 OK\r\n\r\ns3nomi_spool_max_bytes 50\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let res = start_local_s3nomi_gateway(port, "".into(), "".into());
        assert!(res.is_ok());
        let info = res.unwrap();
        assert_eq!(info.port, port);
        assert_eq!(info.access_key, "AK_MOCK_123");
        assert_eq!(info.secret_key, "SK_MOCK_456");
        assert_eq!(info.pid, 12345);
        assert!(info.is_running);
        assert_eq!(info.tenant, "dev-tenant");
        assert_eq!(info.bucket, "dev-bucket");

        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&run_dir);

        // Server already running branch without credentials env file must fail instead of returning fake credentials
        let listener_fb = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_fb = listener_fb.local_addr().unwrap().port();

        let handle_fb = std::thread::spawn(move || {
            let (mut stream, _) = listener_fb.accept().unwrap();
            let resp = "HTTP/1.0 200 OK\r\n\r\ns3nomi_spool_max_bytes 50\n";
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let res_fb = start_local_s3nomi_gateway(port_fb, "custom-t".into(), "custom-b".into());
        assert!(res_fb.is_err());
        let err_fb = res_fb.unwrap_err();
        assert!(
            err_fb.contains("valid AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"),
            "Expected missing credentials error, got: {err_fb}"
        );

        let _ = handle_fb.join();

        // Error branch: missing onboard binary
        std::env::set_var("DISABLE_ONBOARD_BIN", "1");
        let err_no_onboard = start_local_s3nomi_gateway(12345, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("DISABLE_ONBOARD_BIN");
        assert!(err_no_onboard.is_err());
        assert!(err_no_onboard.unwrap_err().contains("Cannot find 'onboard'"));

        // Error branch: missing s3nomi binary
        std::env::set_var("DISABLE_S3NOMI_BIN", "1");
        let err_no_s3nomi = start_local_s3nomi_gateway(12345, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("DISABLE_S3NOMI_BIN");
        assert!(err_no_s3nomi.is_err());
        assert!(err_no_s3nomi.unwrap_err().contains("Cannot find 's3nomi'"));

        // Error branch: onboard process fails
        let mock_onboard_fail = "/tmp/mock_onboard_fail.sh";
        std::fs::write(mock_onboard_fail, "#!/bin/sh\nexit 1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_fail, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_fail);
        let err_onboard_fail = start_local_s3nomi_gateway(12346, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        let _ = std::fs::remove_file(mock_onboard_fail);
        assert!(err_onboard_fail.is_err());
        assert!(err_onboard_fail.unwrap_err().contains("Onboard failed"));

        // Error branch: onboard outputs invalid credentials
        let mock_onboard_nokeys = "/tmp/mock_onboard_nokeys.sh";
        std::fs::write(mock_onboard_nokeys, "#!/bin/sh\necho 'no keys'\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_nokeys, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_nokeys);
        let err_nokeys = start_local_s3nomi_gateway(12347, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        let _ = std::fs::remove_file(mock_onboard_nokeys);
        assert!(err_nokeys.is_err());
        assert!(err_nokeys.unwrap_err().contains("Failed to parse onboard credentials"));

        // Error branch: server health check timeout
        let mock_onboard_ok = "/tmp/mock_onboard_ok.sh";
        let mock_s3nomi_hang = "/tmp/mock_s3nomi_hang.sh";
        std::fs::write(mock_onboard_ok, "#!/bin/sh\necho 'Access Key ID: AK_TEST'\necho 'Secret Key: SK_TEST'\nexit 0\n").unwrap();
        std::fs::write(mock_s3nomi_hang, "#!/bin/sh\nsleep 10\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_ok, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(mock_s3nomi_hang, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_ok);
        std::env::set_var("S3NOMI_BIN", mock_s3nomi_hang);
        std::env::set_var("S3NOMI_HEALTH_RETRIES", "1");
        let err_timeout = start_local_s3nomi_gateway(12348, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        std::env::remove_var("S3NOMI_HEALTH_RETRIES");
        let _ = std::fs::remove_file(mock_onboard_ok);
        let _ = std::fs::remove_file(mock_s3nomi_hang);
        assert!(err_timeout.is_err());
        assert!(err_timeout.unwrap_err().contains("failed health check"));

        // Error branch: onboard fails to execute (directory instead of executable binary)
        std::env::set_var("ONBOARD_BIN", "/tmp");
        let err_onboard_exec = start_local_s3nomi_gateway(12349, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        assert!(err_onboard_exec.is_err());
        assert!(err_onboard_exec.unwrap_err().contains("Failed to execute onboard"));

        // Error branch: s3nomi fails to spawn (directory instead of executable binary)
        let mock_onboard_dummy = "/tmp/mock_onboard_dummy.sh";
        std::fs::write(mock_onboard_dummy, "#!/bin/sh\necho 'Access Key ID: AK_TEST'\necho 'Secret Key: SK_TEST'\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_dummy, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::env::set_var("ONBOARD_BIN", mock_onboard_dummy);
        std::env::set_var("S3NOMI_BIN", "/tmp");
        let err_spawn = start_local_s3nomi_gateway(12350, "valid-tenant".into(), "valid-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(mock_onboard_dummy);
        assert!(err_spawn.is_err());
        assert!(err_spawn.unwrap_err().contains("Failed to spawn s3nomi process"));

        // Full spawn and health poll success branch
        let mock_onboard_good = "/tmp/mock_onboard_good.sh";
        let mock_s3nomi_good = "/tmp/mock_s3nomi_good.sh";
        std::fs::write(mock_onboard_good, "#!/bin/sh\necho 'Other Header: Ignored Info'\necho 'Access Key ID: AK_UNIT_123'\necho 'Secret Key: SK_UNIT_456'\nexit 0\n").unwrap();
        std::fs::write(
            mock_s3nomi_good,
            "#!/bin/sh\nPORT=8080\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"--bind\" ]; then\n    PORT=$(echo \"$2\" | cut -d: -f2)\n    shift 2\n  else\n    shift\n  fi\ndone\nexec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
        ).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(mock_onboard_good, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(mock_s3nomi_good, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let listener_live = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_live = listener_live.local_addr().unwrap().port();
        drop(listener_live);

        std::env::set_var("ONBOARD_BIN", mock_onboard_good);
        std::env::set_var("S3NOMI_BIN", mock_s3nomi_good);

        let live_res = start_local_s3nomi_gateway(port_live, "live-unit-tenant".into(), "live-unit-bucket".into());
        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(mock_onboard_good);
        let _ = std::fs::remove_file(mock_s3nomi_good);

        assert!(live_res.is_ok());
        let live_info = live_res.unwrap();
        assert_eq!(live_info.port, port_live);
        assert_eq!(live_info.tenant, "live-unit-tenant");
        assert_eq!(live_info.bucket, "live-unit-bucket");
        assert_eq!(live_info.access_key, "AK_UNIT_123");
        assert_eq!(live_info.secret_key, "SK_UNIT_456");
        assert!(live_info.is_running);
        assert!(is_local_s3nomi_running(port_live));

        // Shutdown daemon
        let stop_res = stop_local_s3nomi_gateway(live_info.pid);
        assert!(stop_res.is_ok());
        assert!(stop_res.unwrap());
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join(format!("s3nomi_srv_{}", port_live)));
    }

    #[test]
    fn test_folder_and_path_style_s3_keys() {
        let meta_folder = ObjectMetadata {
            key: "documents/".to_string(),
            size_bytes: 0,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://folder".to_string(),
            batch_offset: 0,
            file_length: 0,
        };
        assert!(meta_folder.is_folder());

        let meta_file = ObjectMetadata {
            key: "documents/report.pdf".to_string(),
            size_bytes: 1024,
            last_modified_epoch_ms: 200,
            data_map: "autonomi://file".to_string(),
            batch_offset: 0,
            file_length: 1024,
        };
        assert!(!meta_file.is_folder());
        assert_eq!(meta_file.get_display_name("documents/".to_string()), "report.pdf");
        assert_eq!(meta_file.get_display_name("".to_string()), "documents/report.pdf");

        let mut cfg = sample_connected_config();
        cfg.passphrase = String::new();
        let mut session = S3nomiSession::new(cfg);
        assert!(session.create_folder("docs".to_string()).unwrap());
        assert!(!session.create_folder("docs".to_string()).unwrap()); // duplicate returns Ok(false)
        assert!(session.create_folder("".to_string()).is_err()); // empty returns Err
        assert!(session.create_folder("bad\0name".to_string()).is_err()); // invalid key returns Err

        session.add_object(meta_file);
        session.add_object(ObjectMetadata {
            key: "docs/subfolder/archive.tar.gz".to_string(),
            size_bytes: 2048,
            last_modified_epoch_ms: 300,
            data_map: "autonomi://tar".to_string(),
            batch_offset: 0,
            file_length: 2048,
        });
        session.add_object(ObjectMetadata {
            key: "root_file.bin".to_string(),
            size_bytes: 512,
            last_modified_epoch_ms: 400,
            data_map: "autonomi://root".to_string(),
            batch_offset: 0,
            file_length: 512,
        });

        // Test uploading empty non-folder file requires passphrase; fails when empty and succeeds when set
        assert_eq!(
            session
                .upload_object("empty_zero_byte.txt".to_string(), vec![])
                .unwrap_err(),
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        let mut cfg_with_pass = session.get_config();
        cfg_with_pass.passphrase = "UnitVaultPassphrase!2026".to_string();
        session.update_config(cfg_with_pass);
        let empty_file_meta = session.upload_object("empty_zero_byte.txt".to_string(), vec![]).unwrap();
        assert_eq!(empty_file_meta.key, "empty_zero_byte.txt");

        // Test root listing with "/" and ""
        let root_listing = session.list_folders_and_files("/".to_string());
        assert_eq!(root_listing.current_prefix, "");
        assert!(root_listing.subfolders.contains(&"docs/".to_string()));
        assert!(root_listing.subfolders.contains(&"documents/".to_string()));
        assert_eq!(root_listing.files.len(), 2);
        assert_eq!(root_listing.files[0].key, "empty_zero_byte.txt");
        assert_eq!(root_listing.files[1].key, "root_file.bin");

        // Test subfolder listing
        let docs_listing = session.list_folders_and_files("docs/".to_string());
        assert_eq!(docs_listing.current_prefix, "docs/");
        assert_eq!(docs_listing.subfolders, vec!["docs/subfolder/".to_string()]);
        assert_eq!(docs_listing.files.len(), 0);

        // Test subfolder files listing
        let sub_listing = session.list_folders_and_files("docs/subfolder/".to_string());
        assert_eq!(sub_listing.current_prefix, "docs/subfolder/");
        assert_eq!(sub_listing.subfolders.len(), 0);
        assert_eq!(sub_listing.files.len(), 1);
        assert_eq!(sub_listing.files[0].key, "docs/subfolder/archive.tar.gz");

        // Test delete folder
        assert_eq!(session.delete_folder("".to_string()).unwrap(), 0);
        let deleted = session.delete_folder("docs".to_string()).unwrap();
        assert_eq!(deleted, 2); // docs/ marker and docs/subfolder/archive.tar.gz
        let after_delete = session.list_folders_and_files("".to_string());
        assert!(!after_delete.subfolders.contains(&"docs/".to_string()));
    }

    #[test]
    fn test_apply_gateway_snapshot_prunes_only_when_listed() {
        let obj = |k: &str| ObjectMetadata {
            key: k.into(),
            size_bytes: 1,
            last_modified_epoch_ms: 0,
            data_map: "autonomi://x".into(),
            batch_offset: 0,
            file_length: 1,
        };
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        session.add_object(obj("keep"));
        session.add_object(obj("ghost"));

        // Unlisted snapshot must not prune.
        session.apply_gateway_snapshot(GatewaySnapshot::default());
        assert_eq!(session.list_objects().len(), 2);

        session.apply_gateway_snapshot(GatewaySnapshot {
            objects: vec![obj("keep")],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        let keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(keys, vec!["keep".to_string()]);
    }

    #[test]
    fn test_session_s3_network_operations() {
        let list_xml = r#"<ListBucketResult><Contents><Key>remote1.pdf</Key><Size>512</Size><ETag>"e1"</ETag></Contents><Contents><Key>sync_doc.pdf</Key><Size>14</Size><ETag>"put-etag"</ETag></Contents></ListBucketResult>"#;
        let list_b_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>remote-b</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 1024];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let (status, body, extra_headers) = if req_str.starts_with("GET /test-bucket") || req_str.starts_with("GET /remote-b") {
                    if req_str.contains("?list-type=2") || req_str.contains("prefix=") {
                        ("200 OK", list_xml.as_bytes().to_vec(), vec![])
                    } else {
                        ("200 OK", b"some-content".to_vec(), vec![])
                    }
                } else if req_str.starts_with("GET / HTTP") {
                    ("200 OK", list_b_xml.as_bytes().to_vec(), vec![])
                } else if req_str.starts_with("PUT /") {
                    ("200 OK", vec![], vec![("etag", "\"put-etag\""), ("x-amz-meta-datamap", "autonomi://sync-meta")])
                } else if req_str.starts_with("DELETE /") {
                    ("204 No Content", vec![], vec![])
                } else {
                    ("200 OK", vec![], vec![])
                };

                let mut h_str = String::new();
                for (k, v) in extra_headers {
                    h_str.push_str(&format!("{}: {}\r\n", k, v));
                }
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                    status,
                    body.len(),
                    h_str
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{}", port);
        cfg.bucket = "test-bucket".to_string();
        let mut session = S3nomiSession::new(cfg);

        // upload_object_sync
        let sync_meta = session.upload_object_sync("sync_doc.pdf".to_string(), b"live sync data".to_vec()).unwrap();
        assert_eq!(sync_meta.key, "sync_doc.pdf");
        assert_eq!(sync_meta.data_map, "autonomi://sync-meta");

        // sync_from_gateway
        let count = session.sync_from_gateway().unwrap();
        assert!(count >= 2);
        assert!(session.list_buckets().contains(&"remote-b".to_string()));

        // remove_object with live delete
        assert!(session.remove_object("sync_doc.pdf".into()).unwrap());

        // add_bucket and delete_bucket with live S3
        assert!(session.add_bucket("network-b".to_string()).unwrap());
        assert!(session.delete_bucket("network-b".to_string()).unwrap());

        // delete_folder with live S3
        let folder_item = ObjectMetadata {
            key: "net_folder/item.txt".to_string(),
            size_bytes: 100,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://f".to_string(),
            batch_offset: 0,
            file_length: 100,
        };
        session.add_object(folder_item);
        let del_cnt = session.delete_folder("net_folder".to_string()).unwrap();
        assert_eq!(del_cnt, 1);
    }

    #[test]
    fn test_shutdown_and_cleanup_server_and_session() {
        // 1. Port 0, PID 0 returns Ok(false)
        assert_eq!(shutdown_and_cleanup_local_server(0, 0), Ok(false));

        // 2. Port > 0, non-existent directory
        assert_eq!(shutdown_and_cleanup_local_server(55432, 0), Ok(true));

        // 3. Port > 0, existing run dir and db file
        let port = 55433;
        let run_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port))
            .to_string_lossy()
            .to_string();
        std::fs::create_dir_all(&run_dir).unwrap();
        let db_file = format!("{}/s3nomi.db", run_dir);
        std::fs::write(&db_file, b"fjall dummy database content").unwrap();
        assert!(std::path::Path::new(&db_file).exists());

        let res = shutdown_and_cleanup_local_server(port, 0);
        assert_eq!(res, Ok(true));
        assert!(!std::path::Path::new(&run_dir).exists());

        // 4. PID > 0 (dummy process pid)
        let _ = shutdown_and_cleanup_local_server(55434, 9999998);

        // 5. S3nomiSession spawned server tracking and cleanup
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert!(session.get_spawned_server().is_none());
        assert!(!session.shutdown_and_cleanup_server());

        let port_session = 55435;
        let session_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port_session))
            .to_string_lossy()
            .to_string();
        std::fs::create_dir_all(&session_dir).unwrap();
        std::fs::write(format!("{}/s3nomi.db", session_dir), b"database").unwrap();

        let info = LocalServerInfo {
            pid: 0,
            port: port_session,
            endpoint: format!("http://127.0.0.1:{}", port_session),
            tenant: "test-tenant".to_string(),
            bucket: "test-vault".to_string(),
            access_key: "test-ak".to_string(),
            secret_key: "test-sk".to_string(),
            is_running: true,
            message: "running".to_string(),
        };

        session.set_spawned_server(Some(info.clone()));
        assert_eq!(session.get_spawned_server(), Some(info));
        assert!(session.shutdown_and_cleanup_server());
        assert!(session.get_spawned_server().is_none());
        assert!(!std::path::Path::new(&session_dir).exists());
        assert!(!session.shutdown_and_cleanup_server());
    }

    #[test]
    fn test_upload_payload_mode_folder_and_replacement_branches() {
        let mut session = S3nomiSession::new(sample_connected_config());
        let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());

        assert!(session
            .upload_payload_mode("bad\0key".into(), &empty_payload, true)
            .is_err());

        let meta = session
            .upload_payload_mode("docs/".into(), &empty_payload, true)
            .unwrap();
        assert_eq!(meta.key, "docs/");
        assert_eq!(meta.size_bytes, 0);
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(meta.data_map, "spooled");

        // Replace existing folder marker key in session
        let meta_updated = session
            .upload_payload_mode("docs/".into(), &empty_payload, true)
            .unwrap();
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(meta_updated.data_map, "spooled");
    }

    #[test]
    fn test_client_fast_mode_and_upload_mode() {
        let mut session = S3nomiSession::new(sample_connected_config());
        assert!(session.is_fast_mode());
        session.set_fast_mode(false);
        assert!(!session.is_fast_mode());

        // upload_object_mode with sync
        let meta_sync = session.upload_object_mode("sync_file.txt".into(), b"data".to_vec(), true).unwrap();
        assert_eq!(meta_sync.key, "sync_file.txt");

        // upload_object_mode with async
        let meta_async = session.upload_object_mode("async_file.txt".into(), b"data".to_vec(), false).unwrap();
        assert_eq!(meta_async.key, "async_file.txt");
    }

    #[test]
    fn test_client_update_pending_datamaps_and_sync() {
        // Unconfigured endpoint returns Ok(0)
        let mut unconfigured_cfg = ConnectionConfig::default_config();
        unconfigured_cfg.endpoint = "invalid-url".into();
        let mut unconfigured = S3nomiSession::new(unconfigured_cfg);
        assert_eq!(unconfigured.update_pending_datamaps().unwrap(), 0);

        // No pending keys
        let mut empty_session = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(empty_session.update_pending_datamaps().unwrap(), 0);

        // Mock server with HEAD returning confirmed datamap, and list_objects returning updated metadata
        let list_xml = r#"<ListBucketResult><Contents><Key>spooled.dat</Key><Size>200</Size><ETag>"e1"</ETag></Contents><Contents><Key>new_item.dat</Key><Size>300</Size><ETag>"e2"</ETag></Contents></ListBucketResult>"#;
        let list_buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name></Bucket><Bucket><Name>discovered-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // HEAD for spooled.dat
            (200, vec![
                ("etag", "\"etag123\""),
                ("x-amz-meta-datamap", "autonomi://confirmed-datamap-hash"),
                ("x-amz-meta-batch-offset", "512"),
                ("x-amz-meta-file-length", "1024"),
            ], vec![]),
            // list_buckets for sync_from_gateway
            (200, vec![], list_buckets_xml.as_bytes().to_vec()),
            // list_objects for sync_from_gateway
            (200, vec![("x-amz-meta-datamap", "autonomi://datamap-item")], list_xml.as_bytes().to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        session.add_object(ObjectMetadata {
            key: "spooled.dat".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });

        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 1);
        assert_eq!(session.list_objects()[0].data_map, "autonomi://confirmed-datamap-hash");
        assert_eq!(session.list_objects()[0].batch_offset, 512);
        assert_eq!(session.list_objects()[0].file_length, 1024);

        // sync_from_gateway updates existing and discovers new objects/buckets
        let count = session.sync_from_gateway().unwrap();
        assert_eq!(count, 2);
        assert!(session.list_buckets().contains(&"discovered-bucket".to_string()));
    }

    #[test]
    fn test_client_download_fallback_and_remove_object() {
        let raw_bytes = b"plain non-envelope content".to_vec();
        let mut enc = crate::api::payload::S3nomiPayload::new(raw_bytes.clone());
        enc.encrypt_envelope("CustomPassphrase!123").unwrap();
        let enc_bytes = enc.into_bytes();
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // GET object (plaintext, not an envelope)
            (200, vec![], raw_bytes.clone()),
            // GET object (valid envelope)
            (200, vec![], enc_bytes),
            // DELETE object
            (204, vec![], vec![]),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "b1".into(),
            passphrase: "CustomPassphrase!123".into(),
        });

        session.add_object(ObjectMetadata {
            key: "data.raw".into(),
            size_bytes: raw_bytes.len() as u64,
            last_modified_epoch_ms: 1000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: raw_bytes.len() as u64,
        });

        // Decryption failures (e.g. non-envelope data) must surface as errors, never as raw bytes.
        let tmp_dir = std::env::temp_dir().join(format!("s3nomi_nested_{}", std::process::id()));
        let target_file = tmp_dir.join("subfolder1").join("subfolder2").join("out.raw");
        let err = session
            .download_object_to_path("data.raw".into(), target_file.to_string_lossy().to_string(), false)
            .unwrap_err();
        assert!(err.contains("Failed to decrypt"), "unexpected error: {err}");
        assert!(!target_file.exists());

        // A correctly encrypted envelope round-trips; parent directories are created.
        let saved_path = session
            .download_object_to_path("data.raw".into(), target_file.to_string_lossy().to_string(), false)
            .unwrap();
        assert!(std::path::Path::new(&saved_path).exists());
        assert_eq!(std::fs::read(&saved_path).unwrap(), raw_bytes);

        // Existing file is refused without overwrite and left untouched.
        std::fs::write(&target_file, b"stale").unwrap();
        let refused = session.download_object_to_path(
            "data.raw".into(),
            target_file.to_string_lossy().to_string(),
            false,
        );
        assert!(refused.unwrap_err().contains("Refusing to overwrite"));
        assert_eq!(std::fs::read(&target_file).unwrap(), b"stale");
        let _ = std::fs::remove_dir_all(&tmp_dir);

        // Empty key error
        assert!(session.download_object_to_downloads_folder("".into()).is_err());

        // remove_object by key calls gateway delete and removes from list
        assert!(session.remove_object("data.raw".into()).unwrap());
        assert_eq!(session.list_objects().len(), 0);

        // remove_object for absent key returns false
        assert!(!session.remove_object("data.raw".into()).unwrap());
    }

    #[test]
    fn test_server_helpers_edge_cases() {
        assert!(!is_local_s3nomi_running(0));
        assert!(!is_local_s3nomi_running(1));
        assert_eq!(stop_local_s3nomi_gateway(0).unwrap(), false);
    }

    #[test]
    fn test_zero_copy_payload_and_file_uploads_and_downloads() {
        let mut session = S3nomiSession::new(sample_connected_config());

        // 1. Upload via S3nomiPayload handle
        let raw = b"Zero-copy FFI payload content test 2026!";
        let payload = crate::api::payload::S3nomiPayload::new(raw.to_vec());
        let meta1 = session.upload_payload("payload_test.txt".into(), &payload).unwrap();
        assert_eq!(meta1.key, "payload_test.txt");
        assert_eq!(session.list_objects().len(), 1);

        // Upload already-encrypted payload via upload_payload_mode
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw.to_vec());
        enc_payload.encrypt_envelope("UnitVaultPassphrase!2026").unwrap();
        let meta_enc = session.upload_payload_mode("enc_payload.bin".into(), &enc_payload, false).unwrap();
        assert_eq!(meta_enc.key, "enc_payload.bin");
        assert_eq!(session.list_objects().len(), 2);

        // 2. Upload directly from file path on disk
        let temp_dir = std::env::temp_dir();
        let test_file = temp_dir.join("zero_copy_upload_source.txt");
        std::fs::write(&test_file, b"Direct disk-to-S3 upload content without FFI copying!").unwrap();

        let meta2 = session.upload_file_from_path("disk_upload.txt".into(), test_file.to_string_lossy().to_string()).unwrap();
        assert_eq!(meta2.key, "disk_upload.txt");
        assert_eq!(session.list_objects().len(), 3);

        // upload_file_from_path_mode with sync=true
        let meta3 = session.upload_file_from_path_mode("disk_upload_sync.txt".into(), test_file.to_string_lossy().to_string(), true).unwrap();
        assert_eq!(meta3.key, "disk_upload_sync.txt");
        assert_eq!(session.list_objects().len(), 4);

        // Error branches for upload_file_from_path
        assert!(session.upload_file_from_path("bad.txt".into(), "/tmp/nonexistent_file_xyz987.bin".into()).is_err());
        assert!(session.upload_file_from_path("   ".into(), test_file.to_string_lossy().to_string()).is_err());
        assert!(session.upload_file_from_path_mode("bad_key\0.txt".into(), test_file.to_string_lossy().to_string(), false).is_err());
        assert!(session.upload_payload("bad_key\0.txt".into(), &payload).is_err());

        let _ = std::fs::remove_file(&test_file);

        // 3. download_object_to_payload error branches
        assert!(session.download_object_to_payload("".into()).is_err());
        assert!(session.download_object_to_payload("non_existent.txt".into()).is_err());
        session.update_config(ConnectionConfig::default_config());
        assert_eq!(
            session.download_object_to_payload("payload_test.txt".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
    }

    #[test]
    fn test_create_folder_returns_false_when_gateway_fails() {
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            (500, vec![], b"boom".to_vec()),
            (200, vec![], vec![]),
        ]);
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        // Gateway error: returns Err and leaves no phantom folder in the local cache.
        assert!(session.create_folder("docs".into()).is_err());
        assert!(session.list_objects().is_empty());

        // Gateway success: folder is recorded.
        assert!(session.create_folder("docs".into()).unwrap());
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "docs/");
    }

    #[test]
    fn test_streamed_object_sync_merges_pages_and_prunes_only_when_complete() {
        let obj = |k: &str, ts: i64| ObjectMetadata {
            key: k.into(),
            size_bytes: 1,
            last_modified_epoch_ms: ts,
            data_map: "autonomi://x".into(),
            batch_offset: 0,
            file_length: 1,
        };
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        session.add_object(obj("keep", 1));
        session.add_object(obj("ghost", 1));

        // Incomplete stream (e.g. network error mid-listing) must not prune.
        session.begin_object_sync();
        session.apply_object_page(vec![obj("keep", 2)]);
        assert_eq!(session.finish_object_sync(false), 2);

        // Complete stream across two pages: new objects added, timestamps updated, ghost pruned.
        session.begin_object_sync();
        session.apply_object_page(vec![obj("keep", 3)]);
        session.apply_object_page(vec![obj("new", 4)]);
        assert_eq!(session.finish_object_sync(true), 2);

        let mut objs = session.list_objects();
        objs.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(objs.iter().map(|o| o.key.as_str()).collect::<Vec<_>>(), vec!["keep", "new"]);
        assert_eq!(objs[0].last_modified_epoch_ms, 3);

        // Finishing with no sync in flight is a harmless no-op.
        assert_eq!(session.finish_object_sync(true), 2);

        // Switching buckets mid-sync must isolate per-bucket state, ignore incoming pages from the old bucket, and skip pruning.
        session.add_bucket("first-bucket".into()).unwrap();
        assert!(session.list_objects().is_empty());
        session.add_bucket("second-bucket".into()).unwrap();
        session.add_object(obj("b2-keep-1", 10));
        session.add_object(obj("b2-keep-2", 20));
        assert_eq!(session.list_objects().len(), 2);

        session.select_bucket("first-bucket".into());
        assert!(session.list_objects().is_empty());
        session.begin_object_sync();
        session.select_bucket("second-bucket".into());
        assert_eq!(session.apply_object_page(vec![obj("stale-from-old-bucket", 99)]), 2);
        assert_eq!(session.finish_object_sync(true), 2);
        assert!(session.list_objects().iter().all(|o| o.key != "stale-from-old-bucket"));
        assert_eq!(session.list_objects().len(), 2);
    }

    #[test]
    fn test_cross_bucket_object_state_isolation() {
        let obj = |k: &str, size: u64| ObjectMetadata {
            key: k.into(),
            size_bytes: size,
            last_modified_epoch_ms: 1000,
            data_map: format!("autonomi://{{\"key\":\"{k}\"}}"),
            batch_offset: 0,
            file_length: size,
        };

        let mut alpha_cfg = sample_connected_config();
        alpha_cfg.bucket = "bucket-alpha".into();
        let mut session = S3nomiSession::new(alpha_cfg);
        session.add_object(obj("alpha_doc.txt", 100));
        session.create_folder("alpha_dir".into()).unwrap();
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 100);
        assert_eq!(session.list_folders_and_files("".into()).subfolders, vec!["alpha_dir/"]);

        // 1. Adding a new bucket switches to it with an empty object list while preserving multi-bucket tenant quota.
        assert!(session.add_bucket("bucket-beta".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-beta");
        assert!(session.list_objects().is_empty());
        assert_eq!(session.get_quota_info().used_bytes, 100);
        assert!(session.list_folders_and_files("".into()).subfolders.is_empty());
        assert!(session.list_folders_and_files("".into()).files.is_empty());

        session.add_object(obj("beta_report.pdf", 250));
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 350);

        // 2. Switching back to bucket-alpha restores alpha's objects and keeps total multi-bucket quota.
        assert!(session.select_bucket("bucket-alpha".into()));
        assert_eq!(session.current_bucket(), "bucket-alpha");
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 350);
        assert_eq!(session.list_folders_and_files("".into()).files[0].key, "alpha_doc.txt");

        // 3. update_config switching to a third bucket isolates its object list while aggregating tenant quota.
        let mut gamma_cfg = session.get_config();
        gamma_cfg.bucket = "bucket-gamma".into();
        session.update_config(gamma_cfg);
        assert_eq!(session.current_bucket(), "bucket-gamma");
        assert!(session.list_objects().is_empty());
        session.add_object(obj("gamma_notes.md", 50));
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 400);

        // 4. Deleting an inactive bucket (bucket-beta) purges its cached objects and subtracts its bytes from tenant quota.
        assert!(session.delete_bucket("bucket-beta".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-gamma");
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 150);
        // Re-adding bucket-beta starts fresh with 0 objects.
        assert!(session.add_bucket("bucket-beta".into()).unwrap());
        assert!(session.list_objects().is_empty());

        // 5. Deleting the active bucket (bucket-beta) purges its objects and restores the first remaining bucket (bucket-alpha).
        session.add_object(obj("beta_temp.bin", 999));
        assert_eq!(session.get_quota_info().used_bytes, 1149);
        assert!(session.delete_bucket("bucket-beta".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-alpha");
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 150);
    }

    #[test]
    fn test_fetch_gateway_metadata_and_stream_source() {
        let list_b_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>remote-b</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![(200, vec![], list_b_xml.as_bytes().to_vec())]);
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep.clone(),
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: String::new(),
        });

        let meta = session.fetch_gateway_metadata().unwrap();
        assert_eq!(meta.buckets, vec!["remote-b".to_string()]);
        assert!(meta.objects.is_empty());
        assert!(!meta.objects_listed); // metadata alone must never trigger pruning

        let src = session.object_stream_source();
        assert_eq!(src.endpoint, ep);
        assert_eq!(src.bucket, "test-bucket");

        // Unconfigured session returns Err("Not connected to an S3nomi gateway").
        let unconfigured = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(
            unconfigured.fetch_gateway_metadata().unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
    }

    #[test]
    fn test_validate_object_key_rejects_slash_only_and_add_object_deduplicates() {
        assert!(validate_object_key("/").is_err());
        assert!(validate_object_key("///").is_err());
        assert!(validate_object_key("  /  ").is_err());

        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        session.add_object(ObjectMetadata {
            key: "dup.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 10,
            data_map: "autonomi://{\"v\":\"old\"}".into(),
            batch_offset: 0,
            file_length: 100,
        });
        session.add_object(ObjectMetadata {
            key: "dup.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 20,
            data_map: "autonomi://{\"v\":\"new\"}".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].size_bytes, 250);
        assert_eq!(session.get_quota_info().used_bytes, 250);

        // apply_gateway_snapshot and apply_object_page update size_bytes and last_modified_epoch_ms
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec![],
            objects: vec![ObjectMetadata {
                key: "dup.bin".into(),
                size_bytes: 512,
                last_modified_epoch_ms: 30,
                data_map: "autonomi://{\"v\":\"new2\"}".into(),
                batch_offset: 0,
                file_length: 512,
            }],
            objects_listed: true,
            datamap_updates: vec![],
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.list_objects()[0].size_bytes, 512);
        assert_eq!(session.list_objects()[0].last_modified_epoch_ms, 30);

        session.apply_object_page(vec![ObjectMetadata {
            key: "dup.bin".into(),
            size_bytes: 1024,
            last_modified_epoch_ms: 40,
            data_map: "autonomi://{\"v\":\"new3\"}".into(),
            batch_offset: 0,
            file_length: 1024,
        }]);
        assert_eq!(session.list_objects()[0].size_bytes, 1024);
        assert_eq!(session.list_objects()[0].last_modified_epoch_ms, 40);

        // download_object_to_path rejects '..' segments but allows '..' within a filename
        let traversal_err = session
            .download_object_to_path("dup.bin".into(), "/tmp/../etc/passwd".into(), true)
            .unwrap_err();
        assert!(traversal_err.contains("Path traversal error"));

        let valid_dots_err = session
            .download_object_to_path("dup.bin".into(), "/tmp/report..v2.bin".into(), true)
            .unwrap_err();
        assert!(!valid_dots_err.contains("Path traversal error"));
    }

    #[test]
    fn test_upload_key_normalization_and_bucket_config_sync() {
        let mut cfg = sample_connected_config();
        cfg.bucket = String::new();
        cfg.passphrase = "VaultPassphrase!Test".into();
        let mut session = S3nomiSession::new(cfg);
        let payload = crate::api::payload::S3nomiPayload::new(b"normalized payload".to_vec());
        let meta = session
            .upload_payload_mode("///nested/file.txt".into(), &payload, true)
            .expect("upload_payload_mode should strip leading slashes");
        assert_eq!(meta.key, "nested/file.txt");

        assert!(session.upload_payload_mode("///".into(), &payload, true).is_err());
        assert!(session.upload_payload_mode("bad\0key".into(), &payload, true).is_err());
        assert!(session.upload_object("bad\0key".into(), vec![]).is_err());
        assert!(session.upload_object_mode("bad\0key".into(), vec![], false).is_err());
        assert!(session.upload_object_sync("///".into(), vec![]).is_err());

        // Bucket mutations keep config.bucket synchronized with current_bucket
        assert!(session.add_bucket("  alpha-vault  ".into()).unwrap());
        assert_eq!(session.current_bucket(), "alpha-vault");
        assert_eq!(session.get_config().bucket, "alpha-vault");

        assert!(session.add_bucket("beta-vault".into()).unwrap());
        assert_eq!(session.current_bucket(), "beta-vault");
        assert_eq!(session.get_config().bucket, "beta-vault");

        assert!(session.select_bucket("  alpha-vault  ".into()));
        assert_eq!(session.current_bucket(), "alpha-vault");
        assert_eq!(session.get_config().bucket, "alpha-vault");

        assert!(session.delete_bucket("alpha-vault".into()).unwrap());
        assert_eq!(session.current_bucket(), "beta-vault");
        assert_eq!(session.current_bucket(), session.get_config().bucket);

        // S3nomiSession::new and update_config keep config.bucket normalized and synced
        let mut padded_cfg = ConnectionConfig::default_config();
        padded_cfg.bucket = "  padded-bucket  ".into();
        let mut s2 = S3nomiSession::new(padded_cfg);
        assert_eq!(s2.current_bucket(), "padded-bucket");
        assert_eq!(s2.get_config().bucket, "padded-bucket");

        let mut updated_cfg = ConnectionConfig::default_config();
        updated_cfg.bucket = "  updated-bucket  ".into();
        s2.update_config(updated_cfg);
        assert_eq!(s2.current_bucket(), "updated-bucket");
        assert_eq!(s2.get_config().bucket, "updated-bucket");

        // Empty bucket in update_config preserves active current_bucket in config.bucket
        let mut blank_cfg = ConnectionConfig::default_config();
        blank_cfg.bucket = "   ".into();
        s2.update_config(blank_cfg);
        assert_eq!(s2.current_bucket(), "updated-bucket");
        assert_eq!(s2.get_config().bucket, "updated-bucket");

        // upload_payload strips leading slashes while preserving valid spaces in S3 object keys
        let created = session
            .upload_payload("///dir/item.bin".into(), &payload)
            .expect("upload_payload should strip leading slashes");
        assert_eq!(created.key, "dir/item.bin");
        let created_spaced = session
            .upload_payload("///  dir/item.bin  ".into(), &payload)
            .expect("upload_payload should preserve leading and trailing spaces after leading slashes");
        assert_eq!(created_spaced.key, "  dir/item.bin  ");

        // parse_metrics_response supports Prometheus labels, float format, and trailing timestamps
        let prom_body = r#"
# HELP s3nomi_spool_used_bytes Used spool cache bytes
# TYPE s3nomi_spool_used_bytes gauge
s3nomi_spool_used_bytes{instance="localhost:9000",tenant="prod"} 4096.0 1710000000000
s3nomi_spool_max_bytes{instance="localhost:9000"} 104857600
"#;
        let parsed = parse_metrics_response(200, prom_body);
        assert!(parsed.is_connected);
        assert_eq!(parsed.spool_used_bytes, Some(4096));
        assert_eq!(parsed.spool_max_bytes, Some(104_857_600));
    }

    #[test]
    fn test_endpoint_authority_and_download_delete_normalization() {
        // Empty authority or internal whitespace/control chars are rejected
        assert!(validate_endpoint("http://").is_err());
        assert!(validate_endpoint("https://").is_err());
        assert!(validate_endpoint("http:///path").is_err());
        assert!(validate_endpoint("https://?query=1").is_err());
        assert!(validate_endpoint("http://127.0.0.1:8080 /foo").is_err());
        assert!(validate_endpoint("http://127.0.0.1:8080\n/foo").is_err());
        assert!(!is_endpoint_secure("https://"));
        assert!(!is_endpoint_secure("https:///foo"));
        assert!(!is_endpoint_secure("http://127.0.0.1:8080 /foo"));

        // Leading/trailing whitespace is still trimmed and accepted for valid endpoints
        assert!(validate_endpoint("  http://127.0.0.1:8080/  ").is_ok());
        assert!(is_endpoint_secure("  http://127.0.0.1:8080/  "));
        assert!(is_endpoint_secure("  https://s3.example.com  "));

        // add_object, remove_local_objects, and download folder-marker guards normalize keys
        let mut norm_cfg = ConnectionConfig::default_config();
        norm_cfg.bucket = "norm-bucket".into();
        let mut session = S3nomiSession::new(norm_cfg);
        session.add_object(ObjectMetadata {
            key: "///docs/readme.txt".into(),
            size_bytes: 12,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"norm\"]}".into(),
            batch_offset: 0,
            file_length: 12,
        });
        session.add_object(ObjectMetadata {
            key: " /// ".into(),
            size_bytes: 0,
            last_modified_epoch_ms: 1000,
            data_map: String::new(),
            batch_offset: 0,
            file_length: 0,
        });
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "docs/readme.txt");

        // Folder markers are rejected by download methods
        assert!(session
            .download_object_to_payload("docs/".into())
            .unwrap_err()
            .contains("folder marker"));
        assert!(session
            .download_object_to_path("/docs/".into(), "/tmp/out.bin".into(), true)
            .unwrap_err()
            .contains("folder marker"));
        assert!(session
            .download_object_to_downloads_folder("docs/".into())
            .unwrap_err()
            .contains("folder marker"));

        // Leading slashes in download_object_to_payload match the normalized key in self.objects
        // (and fail at the unconfigured gateway step rather than 'not found in bucket')
        let dl_err = session
            .download_object_to_payload("/docs/readme.txt".into())
            .unwrap_err();
        assert!(
            dl_err.contains("Not connected to an S3nomi gateway"),
            "Expected gateway error after matching normalized key, got: {dl_err}"
        );

        // remove_local_objects normalizes leading slashes
        assert_eq!(
            session.remove_local_objects(vec!["//docs/readme.txt".into()]),
            1
        );
        assert!(session.list_objects().is_empty());
    }

    #[test]
    fn test_high_entropy_payload_upload_roundtrip_and_snapshot_normalization() {
        // 1. High-entropy unencrypted payload (e.g. compressed/random data) must still receive
        //    envelope encryption on upload so download decryption succeeds.
        let high_entropy_raw = crate::api::payload::S3nomiPayload::new(
            (0..4096usize).map(|i| (i & 0xFF) as u8).collect(),
        );
        assert!(high_entropy_raw.is_entropy_valid());
        assert!(!high_entropy_raw.is_envelope_encrypted());
        let expected_bytes = high_entropy_raw.get_data().to_vec();

        // Idempotent encrypt_envelope check
        let mut idempotent_payload = high_entropy_raw.clone();
        idempotent_payload
            .encrypt_envelope("UnitVaultPassphrase!2026")
            .unwrap();
        assert!(idempotent_payload.is_envelope_encrypted());
        let len_after_first = idempotent_payload.len();
        idempotent_payload
            .encrypt_envelope("UnitVaultPassphrase!2026")
            .unwrap();
        assert_eq!(idempotent_payload.len(), len_after_first);
        idempotent_payload
            .decrypt_envelope("UnitVaultPassphrase!2026")
            .unwrap();
        assert!(!idempotent_payload.is_envelope_encrypted());
        assert_eq!(idempotent_payload.into_bytes(), expected_bytes);

        // Mock S3 gateway that captures the PUT body and echoes it back on GET
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Read, Write};
            let mut stored_body = Vec::new();
            for step in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            content_len = rest.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body);
                    if step == 0 {
                        stored_body = body;
                        let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-he\"\r\nx-amz-meta-datamap: autonomi://{\"chunks\":[\"he\"]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            stored_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.write_all(&stored_body);
                    }
                    let _ = stream.flush();
                }
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "vault-test".to_string();
        let mut session = S3nomiSession::new(cfg);

        let uploaded = session
            .upload_payload("archive.zip".into(), &high_entropy_raw)
            .expect("upload high-entropy payload");
        assert_eq!(uploaded.key, "archive.zip");
        assert_eq!(uploaded.size_bytes, (expected_bytes.len() + 44) as u64);

        let downloaded = session
            .download_object_to_payload("archive.zip".into())
            .expect("download and decrypt high-entropy payload");
        assert_eq!(downloaded.into_bytes(), expected_bytes);

        // 2. validate_object_key rejects '.' / '..' segments, '..' substrings, dot-only keys, and DEL (\x7f)
        assert!(validate_object_key("../secret.bin").is_err());
        assert!(validate_object_key("docs/../../etc/passwd").is_err());
        assert!(validate_object_key("docs\\..\\secret.bin").is_err());
        assert!(validate_object_key("./secret.bin").is_err());
        assert!(validate_object_key("docs/./secret.bin").is_err());
        assert!(validate_object_key(".").is_err());
        assert!(validate_object_key("...").is_err());
        assert!(validate_object_key("bad\x7fkey.bin").is_err());
        assert!(validate_object_key("docs/report..v2.pdf").is_err());
        assert!(validate_object_key("folder/report..v2.txt").is_err());
        assert!(validate_object_key("docs/report_v2.pdf").is_ok());

        // 3. ConnectionConfig::is_valid validates s3nomi bucket naming rules
        let mut bad_bucket_cfg = sample_valid_config();
        bad_bucket_cfg.bucket = "b_test".to_string();
        assert!(bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "vault_1".to_string();
        assert!(bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "__batch__".to_string();
        assert!(!bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "__system__".to_string();
        assert!(!bad_bucket_cfg.is_valid());
        bad_bucket_cfg.bucket = "bad/bucket".to_string();
        assert!(!bad_bucket_cfg.is_valid());

        // 4. apply_gateway_snapshot and apply_object_page normalize keys and auto-select first bucket
        let mut empty_b_cfg = ConnectionConfig::default_config();
        empty_b_cfg.bucket = String::new();
        let mut empty_bucket_session = S3nomiSession::new(empty_b_cfg);
        assert_eq!(empty_bucket_session.current_bucket(), "");

        empty_bucket_session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec![
                "  discovered-bucket  ".into(),
                "  vault_primary  ".into(),
                "__batch__".into(),
                "__system__".into(),
                "   ".into(),
            ],
            objects: vec![
                ObjectMetadata {
                    key: "///folder/file.txt".into(),
                    size_bytes: 42,
                    last_modified_epoch_ms: 100,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 42,
                },
                ObjectMetadata {
                    key: " /// ".into(),
                    size_bytes: 0,
                    last_modified_epoch_ms: 100,
                    data_map: String::new(),
                    batch_offset: 0,
                    file_length: 0,
                },
            ],
            objects_listed: true,
            datamap_updates: vec![ObjectMetadata {
                key: "/folder/file.txt".into(),
                size_bytes: 42,
                last_modified_epoch_ms: 100,
                data_map: "autonomi://{\"chunks\":[\"confirmed\"]}".into(),
                batch_offset: 12,
                file_length: 42,
            }],
            ..GatewaySnapshot::default()
        });
        assert_eq!(empty_bucket_session.current_bucket(), "discovered-bucket");
        assert_eq!(empty_bucket_session.get_config().bucket, "discovered-bucket");
        assert_eq!(empty_bucket_session.list_objects().len(), 1);
        assert_eq!(empty_bucket_session.list_objects()[0].key, "folder/file.txt");
        assert_eq!(
            empty_bucket_session.list_objects()[0].data_map,
            "autonomi://{\"chunks\":[\"confirmed\"]}"
        );

        empty_bucket_session.begin_object_sync();
        empty_bucket_session.apply_object_page(vec![
            ObjectMetadata {
                key: "/folder/file.txt".into(),
                size_bytes: 84,
                last_modified_epoch_ms: 200,
                data_map: "autonomi://{\"chunks\":[\"confirmed2\"]}".into(),
                batch_offset: 0,
                file_length: 84,
            },
            ObjectMetadata {
                key: "///".into(),
                size_bytes: 0,
                last_modified_epoch_ms: 200,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 0,
            },
        ]);
        empty_bucket_session.finish_object_sync(true);
        assert_eq!(empty_bucket_session.list_objects().len(), 1);
        assert_eq!(empty_bucket_session.list_objects()[0].size_bytes, 84);

        // 5. update_config and apply_gateway_snapshot preserve underscored buckets and filter invalid/reserved names
        assert!(empty_bucket_session
            .list_buckets()
            .contains(&"vault_primary".to_string()));
        assert!(!empty_bucket_session
            .list_buckets()
            .contains(&"__batch__".to_string()));
        assert!(!empty_bucket_session
            .list_buckets()
            .contains(&"__system__".to_string()));
        let mut invalid_cfg = empty_bucket_session.get_config();
        invalid_cfg.bucket = "bad/bucket".into();
        empty_bucket_session.update_config(invalid_cfg);
        assert_eq!(empty_bucket_session.current_bucket(), "discovered-bucket");
        assert!(!empty_bucket_session
            .list_buckets()
            .contains(&"bad/bucket".to_string()));
    }

    #[test]
    fn test_empty_zero_byte_file_upload_and_download_roundtrip() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let stored_bytes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let stored_clone = Arc::clone(&stored_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                if req_str.starts_with("PUT ") {
                    if let Some(idx) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        let body = &buf[idx + 4..n];
                        *stored_clone.lock().unwrap() = body.to_vec();
                    }
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-empty\"\r\nx-amz-meta-datamap: autonomi://{\"chunks\":[\"empty\"]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let body = stored_clone.lock().unwrap().clone();
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(&body);
                }
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://{addr}");
        cfg.passphrase = "ZeroByteFileVaultKey!2026".to_string();
        let mut session = S3nomiSession::new(cfg);

        // 1. upload_payload_mode with 0-byte S3nomiPayload on a regular file key must encrypt a 44-byte envelope
        let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());
        let sync_meta = session
            .upload_payload_mode("empty_sync.txt".into(), &empty_payload, true)
            .unwrap();
        assert_eq!(sync_meta.key, "empty_sync.txt");
        assert_eq!(sync_meta.size_bytes, 44);
        assert!(!sync_meta.data_map.starts_with("autonomi://folder-marker/"));

        let dec_sync = session.download_object_to_payload("empty_sync.txt".into()).unwrap();
        assert!(dec_sync.is_empty());
        assert_eq!(dec_sync.len(), 0);

        // 2. upload_file_from_path with a 0-byte disk file must also encrypt and decrypt back to 0 bytes
        let temp_dir = std::env::temp_dir();
        let empty_src = temp_dir.join("s3nomi_zero_byte_src.txt");
        let empty_dst = temp_dir.join("s3nomi_zero_byte_dst.txt");
        std::fs::write(&empty_src, b"").unwrap();
        let _ = std::fs::remove_file(&empty_dst);

        let file_meta = session
            .upload_file_from_path_mode(
                "empty_disk.txt".into(),
                empty_src.to_string_lossy().to_string(),
                true,
            )
            .unwrap();
        assert_eq!(file_meta.size_bytes, 44);

        let saved_path = session
            .download_object_to_path(
                "empty_disk.txt".into(),
                empty_dst.to_string_lossy().to_string(),
                true,
            )
            .unwrap();
        assert_eq!(std::fs::read(&saved_path).unwrap(), b"");

        let _ = std::fs::remove_file(&empty_src);
        let _ = std::fs::remove_file(&empty_dst);
        server.join().unwrap();
    }

    #[test]
    fn test_list_objects_and_sync_preserve_spooled_state_for_head_polling() {
        let list_buckets_xml = r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>test-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>"#;
        let list_xml = r#"<ListBucketResult><Contents><Key>still_spooled.dat</Key><Size>128</Size><ETag>"e-spool"</ETag></Contents><Contents><Key>already_committed.dat</Key><Size>256</Size><ETag>"e-comm"</ETag></Contents><Contents><Key>remote_discovered.dat</Key><Size>512</Size><ETag>"e-rem"</ETag></Contents></ListBucketResult>"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. PUT sync without x-amz-meta-datamap header -> must record "spooled", not fake URI
            (200, vec![("etag", "\"etag-no-dm\"")], vec![]),
            // 2. sync_from_gateway: list_buckets
            (200, vec![], list_buckets_xml.as_bytes().to_vec()),
            // 3. sync_from_gateway: list_objects_paged (fetch_gateway_metadata no longer triggers premature HEAD/manifest calls)
            (200, vec![], list_xml.as_bytes().to_vec()),
            // 4. Subsequent update_pending_datamaps: HEAD for still_spooled.dat -> now committed with autonomi://
            (
                200,
                vec![
                    ("etag", "\"e-spool\""),
                    ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"9f8e7d6c5b4a\"]}"),
                    ("x-amz-meta-batch-offset", "64"),
                    ("x-amz-meta-file-length", "128"),
                ],
                vec![],
            ),
            // 6. Subsequent update_pending_datamaps: HEAD for remote_discovered.dat -> committed with autonomi://
            (
                200,
                vec![
                    ("etag", "\"e-rem\""),
                    ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"1a2b3c4d5e6f\"]}"),
                    ("x-amz-meta-batch-offset", "128"),
                    ("x-amz-meta-file-length", "512"),
                ],
                vec![],
            ),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        // 1. Sync upload when gateway omits x-amz-meta-datamap must stay "spooled"
        let uploaded = session
            .upload_object_sync("still_spooled.dat".into(), b"payload".to_vec())
            .unwrap();
        assert_eq!(uploaded.data_map, "spooled");

        // Pre-populate an object committed with a genuine "autonomi://" coordinate
        session.add_object(ObjectMetadata {
            key: "already_committed.dat".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"already_committed_hex\"]}".into(),
            batch_offset: 32,
            file_length: 256,
        });

        // 2. sync_from_gateway runs ListObjectsV2; must NOT overwrite "spooled" or committed "autonomi://..." with fake URIs
        let total = session.sync_from_gateway().unwrap();
        assert_eq!(total, 3);

        let objs = session.list_objects();
        let spooled_obj = objs.iter().find(|o| o.key == "still_spooled.dat").unwrap();
        let comm_obj = objs.iter().find(|o| o.key == "already_committed.dat").unwrap();
        let rem_obj = objs.iter().find(|o| o.key == "remote_discovered.dat").unwrap();
        assert_eq!(spooled_obj.data_map, "spooled");
        assert_eq!(comm_obj.data_map, "autonomi://{\"chunks\":[\"already_committed_hex\"]}");
        assert_eq!(rem_obj.data_map, "spooled");

        // 3. Streamed page sync (apply_object_page) with empty/spooled data_map also preserves state
        session.begin_object_sync();
        session.apply_object_page(vec![
            ObjectMetadata {
                key: "still_spooled.dat".into(),
                size_bytes: 128,
                last_modified_epoch_ms: 2000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 128,
            },
            ObjectMetadata {
                key: "already_committed.dat".into(),
                size_bytes: 256,
                last_modified_epoch_ms: 2000,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 256,
            },
            ObjectMetadata {
                key: "remote_discovered.dat".into(),
                size_bytes: 512,
                last_modified_epoch_ms: 2000,
                data_map: String::new(),
                batch_offset: 0,
                file_length: 512,
            },
        ]);
        session.finish_object_sync(true);

        // 4. Subsequent HEAD polling resolves both pending objects (and skips already_committed.dat)
        let updated_count = session.update_pending_datamaps().unwrap();
        assert_eq!(updated_count, 2);

        let objs_after = session.list_objects();
        let spooled_after = objs_after.iter().find(|o| o.key == "still_spooled.dat").unwrap();
        let comm_after = objs_after.iter().find(|o| o.key == "already_committed.dat").unwrap();
        let rem_after = objs_after.iter().find(|o| o.key == "remote_discovered.dat").unwrap();
        assert_eq!(comm_after.data_map, "autonomi://{\"chunks\":[\"already_committed_hex\"]}");
        let mut resolved = vec![
            (spooled_after.data_map.as_str(), spooled_after.batch_offset),
            (rem_after.data_map.as_str(), rem_after.batch_offset),
        ];
        resolved.sort_unstable();
        assert_eq!(
            resolved,
            vec![
                ("autonomi://{\"chunks\":[\"1a2b3c4d5e6f\"]}", 128),
                ("autonomi://{\"chunks\":[\"9f8e7d6c5b4a\"]}", 64),
            ]
        );
    }

    #[test]
    fn test_lazy_bucket_provisioning_no_such_bucket_listing_and_delete_bucket_purges_objects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);
        let fail_delete: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let fail_clone = Arc::clone(&fail_delete);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, body) = if first_line.starts_with("PUT / ")
                    || (first_line.starts_with("PUT /") && !first_line[5..].contains('/'))
                    || (first_line.starts_with("DELETE /") && !first_line[8..].contains('/'))
                {
                    // s3nomi returns 501 NotImplemented for bucket-level PUT/DELETE /{bucket}
                    (
                        "501 Not Implemented",
                        b"<Error><Code>NotImplemented</Code></Error>".to_vec(),
                    )
                } else if first_line.starts_with("GET / HTTP") {
                    (
                        "200 OK",
                        b"<ListAllMyBucketsResult><Buckets><Bucket><Name>primary-bucket</Name></Bucket><Bucket><Name>lazy-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_vec(),
                    )
                } else if first_line.starts_with("GET /unmaterialized-bucket?") {
                    (
                        "404 Not Found",
                        b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
                    )
                } else if first_line.starts_with("GET /lazy-bucket?") {
                    (
                        "200 OK",
                        b"<ListBucketResult><Contents><Key>remote_only.bin</Key><Size>32</Size></Contents></ListBucketResult>".to_vec(),
                    )
                } else if first_line.starts_with("DELETE /lazy-bucket/") {
                    if *fail_clone.lock().unwrap() {
                        ("500 Internal Server Error", b"Delete failed".to_vec())
                    } else {
                        ("204 No Content", Vec::new())
                    }
                } else {
                    ("200 OK", Vec::new())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "primary-bucket".into(),
            passphrase: String::new(),
        });

        // 1. add_bucket must be purely lazy and make 0 HTTP calls (never PUT /{bucket}).
        assert!(session.add_bucket("unmaterialized-bucket".into()).unwrap());
        assert_eq!(session.current_bucket(), "unmaterialized-bucket");
        assert!(request_log.lock().unwrap().is_empty());

        // 2. Syncing an unmaterialized lazy bucket (404 NoSuchBucket) succeeds with 0 objects
        //    and prunes stale local state cleanly via streamed sync.
        session.add_object(ObjectMetadata {
            key: "stale_ghost.bin".into(),
            size_bytes: 10,
            last_modified_epoch_ms: 1,
            data_map: "autonomi://{\"chunks\":[\"ghost\"]}".into(),
            batch_offset: 0,
            file_length: 10,
        });
        assert_eq!(session.sync_from_gateway().unwrap(), 0);
        assert!(session.list_objects().is_empty());

        // 3. Deleting an unmaterialized bucket succeeds after checking ListObjectsV2 (404 -> 0 objects).
        assert!(session.delete_bucket("unmaterialized-bucket".into()).unwrap());
        assert!(!session.list_buckets().contains(&"unmaterialized-bucket".to_string()));

        // 4. Switch to lazy-bucket and add a local object; simulate gateway failure during delete_bucket.
        assert!(session.select_bucket("lazy-bucket".into()));
        session.add_object(ObjectMetadata {
            key: "local_cached.bin".into(),
            size_bytes: 64,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"local\"]}".into(),
            batch_offset: 0,
            file_length: 64,
        });
        *fail_delete.lock().unwrap() = true;
        assert!(session.delete_bucket("lazy-bucket".into()).is_err());
        assert_eq!(session.current_bucket(), "lazy-bucket");
        assert_eq!(session.list_objects().len(), 1);

        // 5. Now allow delete_object to succeed: delete_bucket purges both remote_only.bin and local_cached.bin.
        *fail_delete.lock().unwrap() = false;
        assert!(session.delete_bucket("lazy-bucket".into()).unwrap());
        assert_eq!(session.current_bucket(), "primary-bucket");
        assert!(!session.list_buckets().contains(&"lazy-bucket".to_string()));

        // 6. apply_gateway_snapshot must NOT resurrect lazy-bucket from ListBuckets after deletion,
        //    until explicitly re-added via add_bucket.
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["primary-bucket".into(), "lazy-bucket".into()],
            ..GatewaySnapshot::default()
        });
        assert!(!session.list_buckets().contains(&"lazy-bucket".to_string()));

        assert!(session.add_bucket("lazy-bucket".into()).unwrap());
        assert!(session.list_buckets().contains(&"lazy-bucket".to_string()));

        let logged = request_log.lock().unwrap().clone();
        assert!(logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket/remote_only.bin")));
        assert!(logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket/local_cached.bin")));
        assert!(!logged.iter().any(|r| r.starts_with("PUT /lazy-bucket ")));
        assert!(!logged.iter().any(|r| r.starts_with("DELETE /lazy-bucket ")));
    }

    #[test]
    fn test_verify_and_connect_auth_lazy_bucket_and_restricted_metrics() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // 1. Validation & empty credential errors before network
        let mut bad_ep_cfg = ConnectionConfig::default_config();
        bad_ep_cfg.endpoint = "ftp://bad".into();
        let mut bad_ep = S3nomiSession::new(bad_ep_cfg);
        assert!(bad_ep.verify_and_connect().is_err());

        let mut bad_bucket = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: String::new(),
            bucket: "__batch__".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: String::new(),
        });
        assert!(bad_bucket.verify_and_connect().is_err());

        let mut empty_creds = S3nomiSession::new(ConnectionConfig::default_config());
        let cred_err = empty_creds.verify_and_connect().unwrap_err();
        assert!(cred_err.contains("Access Key"));

        let empty_pass = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "tenant-alpha".into(),
            bucket: "alpha-vault".into(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "   ".into(),
        });
        let pass_err = empty_pass.verify_and_connect().unwrap_err();
        assert_eq!(
            pass_err,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        // 2. Mock s3nomi server testing SigV4 auth, bucket ownership, lazy 404, and /metrics restrictions
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let req_lower = req.to_ascii_lowercase();

                let (status, body): (&str, String) = if first_line.starts_with("GET /metrics ") {
                    if req_lower.contains("authorization: bearer valid-metrics-token") {
                        (
                            "200 OK",
                            "s3nomi_spool_used_bytes 2048\ns3nomi_spool_max_bytes 10485760\ns3nomi_tenant_quota_bytes{tenant_id=\"other-tenant\"} 5000000\ns3nomi_tenant_quota_bytes{tenant_id=\"tenant-alpha\"} 53687091200\n".to_string(),
                        )
                    } else if req_lower.contains("authorization: bearer non-spool-token") {
                        ("200 OK", "up 1\n".to_string())
                    } else if req_lower.contains("authorization: bearer forbidden-token") {
                        ("403 Forbidden", "# Access Denied: local only\n".to_string())
                    } else {
                        ("401 Unauthorized", "# Unauthorized: metrics token required\n".to_string())
                    }
                } else if req_lower.contains("credential=valid_ak_bad_sig/") {
                    (
                        "403 Forbidden",
                        "<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided.</Message></Error>".to_string(),
                    )
                } else if !req_lower.contains("credential=valid_ak/") {
                    (
                        "403 Forbidden",
                        "<Error><Code>InvalidAccessKeyId</Code><Message>The AWS Access Key Id you provided does not exist in our records.</Message></Error>".to_string(),
                    )
                } else if first_line.starts_with("GET / HTTP") {
                    (
                        "200 OK",
                        "<ListAllMyBucketsResult><Buckets><Bucket><Name>alpha-vault</Name></Bucket><Bucket><Name>b_test</Name></Bucket><Bucket><Name>__batch__</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_string(),
                    )
                } else if first_line.starts_with("GET /forbidden-vault?") {
                    (
                        "403 Forbidden",
                        "<Error><Code>AccessDenied</Code><Message>Access Denied: Bucket belongs to another tenant</Message></Error>".to_string(),
                    )
                } else if first_line.starts_with("GET /lazy-unmaterialized?") {
                    (
                        "404 Not Found",
                        "<Error><Code>NoSuchBucket</Code><Message>The specified bucket does not exist</Message></Error>".to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        "<ListBucketResult><Name>alpha-vault</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>".to_string(),
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let endpoint = format!("http://{addr}");

        // 2a. Wrong access_key -> rejected with 403 InvalidAccessKeyId even if /metrics were open
        let mut wrong_ak = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "alpha-vault".into(),
            access_key: "WRONG_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let ak_err = wrong_ak.verify_and_connect().unwrap_err();
        assert!(ak_err.contains("403 Forbidden") && ak_err.contains("InvalidAccessKeyId"));

        // 2a-bis. Wrong secret_key -> rejected with 403 SignatureDoesNotMatch
        let mut wrong_sk = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "alpha-vault".into(),
            access_key: "VALID_AK_BAD_SIG".into(),
            secret_key: "wrong_sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let sk_err = wrong_sk.verify_and_connect().unwrap_err();
        assert!(sk_err.contains("403 Forbidden") && sk_err.contains("SignatureDoesNotMatch"));

        // 2b. Cross-tenant bucket -> rejected with 403 AccessDenied on ListObjectsV2
        let mut cross_tenant = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "forbidden-vault".into(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let ct_err = cross_tenant.verify_and_connect().unwrap_err();
        assert!(ct_err.contains("403 Forbidden") && ct_err.contains("AccessDenied"));

        // 2c. Valid S3 credentials + unmaterialized lazy bucket (404 NoSuchBucket) + 401 /metrics -> succeeds!
        let mut lazy_session = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: "lazy-unmaterialized".into(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let status_restricted = lazy_session.verify_and_connect().unwrap();
        assert!(status_restricted.is_connected);
        assert!(status_restricted.message.contains("metrics telemetry restricted"));
        assert_eq!(lazy_session.current_bucket(), "lazy-unmaterialized");
        assert!(lazy_session.list_buckets().contains(&"alpha-vault".to_string()));
        assert!(lazy_session.list_buckets().contains(&"b_test".to_string()));
        assert!(!lazy_session.list_buckets().contains(&"__batch__".to_string()));
        assert!(lazy_session.list_buckets().contains(&"lazy-unmaterialized".to_string()));

        // 2d. Valid S3 credentials + valid metrics_token -> populates spool & tenant quota telemetry!
        lazy_session.set_metrics_token(Some("  valid-metrics-token  ".into()));
        assert_eq!(lazy_session.get_metrics_token(), Some("valid-metrics-token".to_string()));
        let status_full = lazy_session.verify_and_connect().unwrap();
        assert!(status_full.is_connected);
        assert_eq!(status_full.spool_used_bytes, Some(2048));
        assert_eq!(status_full.spool_max_bytes, Some(10_485_760));
        assert_eq!(lazy_session.get_quota_info().total_bytes, 53_687_091_200);

        // 2e. Empty config.bucket auto-selects first bucket from ListBuckets; S3NOMI_METRICS_TOKEN env fallback
        lazy_session.set_metrics_token(Some("   ".into()));
        assert_eq!(lazy_session.get_metrics_token(), None);
        std::env::set_var("S3NOMI_METRICS_TOKEN", "forbidden-token");
        let mut auto_bucket_session = S3nomiSession::new(ConnectionConfig {
            endpoint: endpoint.clone(),
            tenant: "tenant-alpha".into(),
            bucket: String::new(),
            access_key: "VALID_AK".into(),
            secret_key: "sk".into(),
            passphrase: "Pass!2026".into(),
        });
        let status_403_metrics = auto_bucket_session.verify_and_connect().unwrap();
        std::env::remove_var("S3NOMI_METRICS_TOKEN");
        assert!(status_403_metrics.is_connected);
        assert_eq!(auto_bucket_session.current_bucket(), "alpha-vault");

        // 2f. 200 OK /metrics without s3nomi_spool still succeeds after S3 auth
        auto_bucket_session.set_metrics_token(Some("non-spool-token".into()));
        let status_non_spool = auto_bucket_session.verify_and_connect().unwrap();
        assert!(status_non_spool.is_connected);
        assert!(status_non_spool.message.contains("S3 credentials verified"));

        // 3. extract_tenant_quota_bytes fallback and cross-tenant isolation branches
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant_id=\"only\"} 999\n", ""),
            Some(999)
        );
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant_id=\"only\"} 999\n", "unmatched"),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes{tenant=\"only\"} 999\n", "only"),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes("s3nomi_tenant_quota_bytes 999\n", "unmatched"),
            Some(999)
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{instance=\"127.0.0.1:8080\"} 999\n",
                "unmatched"
            ),
            Some(999)
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{parent_tenant_id=\"alpha\", tenant_id=\"beta\"} 999\n",
                "alpha"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{instance=\"127.0.0.1:8080\", tenant_id=\"team}alpha\\\"\\\\\\n\\t\"} 4096\n",
                "team}alpha\"\\\n\\t"
            ),
            Some(4096)
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=\"a\"} 1\ns3nomi_tenant_quota_bytes{tenant_id=\"b\"} 2\n",
                "unmatched"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes 1\ns3nomi_tenant_quota_bytes 2\n",
                "unmatched"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=unquoted} 999\n",
                "unquoted"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{=\"empty_key\"} 999\n",
                "empty_key"
            ),
            None
        );
        assert_eq!(
            extract_tenant_quota_bytes(
                "s3nomi_tenant_quota_bytes{tenant_id=\"unterminated} 999\n",
                "unterminated"
            ),
            None
        );

        // 4. Tenant metrics parsing, monthly quota, pending uploads, and local delta adjustments
        let full_prom = concat!(
            "# HELP s3nomi_spool_used_bytes Current bytes in spool\n",
            "s3nomi_spool_used_bytes 4096\n",
            "s3nomi_spool_max_bytes 21474836480\n",
            "s3nomi_pending_uploads 3\n",
            "s3nomi_tenant_used_bytes{tenant_id=\"other\"} 999999\n",
            "s3nomi_tenant_used_bytes{tenant_id=\"tenant-alpha\"} 5242880\n",
            "s3nomi_tenant_quota_bytes{tenant_id=\"tenant-alpha\"} 21474836480\n",
            "s3nomi_tenant_monthly_used_bytes{tenant_id=\"tenant-alpha\"} 2097152\n",
            "s3nomi_tenant_monthly_quota_bytes{tenant_id=\"tenant-alpha\"} 9019431321\n",
        );
        let parsed_tenant = parse_metrics_response_for_tenant(200, full_prom, "tenant-alpha");
        assert!(parsed_tenant.is_connected);
        assert_eq!(parsed_tenant.spool_used_bytes, Some(4096));
        assert_eq!(parsed_tenant.spool_max_bytes, Some(21_474_836_480));
        assert_eq!(parsed_tenant.pending_uploads, Some(3));
        assert_eq!(parsed_tenant.tenant_used_bytes, Some(5_242_880));
        assert_eq!(parsed_tenant.tenant_quota_bytes, Some(21_474_836_480));
        assert_eq!(parsed_tenant.tenant_monthly_used_bytes, Some(2_097_152));
        assert_eq!(parsed_tenant.tenant_monthly_quota_bytes, Some(9_019_431_321));

        // Default session starts at 100 GiB (s3nomi-onboard default); spawned local server adjusts to 20 GiB if unsynced
        let mut quota_cfg = ConnectionConfig::default_config();
        quota_cfg.tenant = "tenant-alpha".into();
        quota_cfg.bucket = "b1".into();
        let mut quota_session = S3nomiSession::new(quota_cfg);
        assert_eq!(quota_session.get_quota_info().total_bytes, 100 * 1024 * 1024 * 1024);
        quota_session.set_spawned_server(Some(LocalServerInfo {
            port: 9099,
            endpoint: "http://127.0.0.1:9099".into(),
            pid: 0,
            access_key: "ak".into(),
            secret_key: "sk".into(),
            tenant: "tenant-alpha".into(),
            bucket: "b1".into(),
            is_running: true,
            message: String::new(),
        }));
        assert_eq!(quota_session.get_quota_info().total_bytes, 20 * 1024 * 1024 * 1024);

        // Applying gateway snapshot with tenant metrics updates total/monthly quota and pending uploads
        quota_session.apply_gateway_snapshot(GatewaySnapshot {
            tenant_used_bytes: parsed_tenant.tenant_used_bytes,
            tenant_quota_bytes: parsed_tenant.tenant_quota_bytes,
            tenant_monthly_used_bytes: parsed_tenant.tenant_monthly_used_bytes,
            tenant_monthly_quota_bytes: parsed_tenant.tenant_monthly_quota_bytes,
            pending_uploads: parsed_tenant.pending_uploads,
            spool_used_bytes: parsed_tenant.spool_used_bytes,
            spool_max_bytes: parsed_tenant.spool_max_bytes,
            ..GatewaySnapshot::default()
        });
        let q = quota_session.get_quota_info();
        assert_eq!(q.used_bytes, 5_242_880);
        assert_eq!(q.total_bytes, 21_474_836_480);
        assert_eq!(q.monthly_used_bytes, 2_097_152);
        assert_eq!(q.monthly_total_bytes, 9_019_431_321);
        assert_eq!(q.pending_uploads, 3);
        assert_eq!(q.used_display, "5.00 MB");
        assert_eq!(q.monthly_used_display, "2.00 MB");

        // Adding and removing local objects adjusts server-reported tenant_used_bytes and monthly_used_bytes immediately
        quota_session.add_object(ObjectMetadata {
            key: "extra.bin".into(),
            size_bytes: 1_048_576,
            last_modified_epoch_ms: 100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 1_048_576,
        });
        let q_after_add = quota_session.get_quota_info();
        assert_eq!(q_after_add.used_bytes, 6_291_456);
        assert_eq!(q_after_add.monthly_used_bytes, 3_145_728);

        assert_eq!(quota_session.remove_local_objects(vec!["extra.bin".into()]), 1);
        let q_after_rem = quota_session.get_quota_info();
        assert_eq!(q_after_rem.used_bytes, 5_242_880);
        assert_eq!(q_after_rem.monthly_used_bytes, 2_097_152);
    }

    #[test]
    fn test_sync_upload_timeout_downgrades_to_spooled_and_resolves_via_polling() {
        let timeout_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>RequestTimeout</Code><Message>Upload spooled but timed out waiting for decentralized Autonomi commit</Message></Error>"#;
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. upload_object_sync -> 400 RequestTimeout -> downgraded to "spooled"
            (400, vec![], timeout_xml.as_bytes().to_vec()),
            // 2. upload_payload (with fast_mode = false) -> 408 RequestTimeout -> downgraded to "spooled"
            (408, vec![], timeout_xml.as_bytes().to_vec()),
            // 3. Manifest polling -> sync_slow_1.bin committed to autonomi://, sync_slow_2.bin still spooled
            (
                200,
                vec![("content-type", "application/json")],
                br#"[{"key":"sync_slow_1.bin","size":128,"etag":"\"e1\"","datamap":"{\"chunks\":[\"a\"]}","batch_offset":64,"file_length":128},{"key":"sync_slow_2.bin","size":128,"etag":"\"e2\"","datamap":"","batch_offset":0,"file_length":0}]"#.to_vec(),
            ),
            // 4. Async upload (fast_mode = true) receiving 400 RequestTimeout -> still fails
            (400, vec![], timeout_xml.as_bytes().to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "t-sync".into(),
            bucket: "b-sync".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(0),
            ..GatewaySnapshot::default()
        });

        // 1. upload_object_sync downgrades RequestTimeout to "spooled" and increments pending_uploads
        let meta1 = session
            .upload_object_sync("sync_slow_1.bin".into(), b"confidential sync payload 1".to_vec())
            .unwrap();
        assert_eq!(meta1.key, "sync_slow_1.bin");
        assert_eq!(meta1.data_map, "spooled");
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        // 2. Switching session to Sync Mode (fast_mode = false) also downgrades 408 RequestTimeout to "spooled"
        session.set_fast_mode(false);
        let payload2 = crate::api::payload::S3nomiPayload::new(b"confidential sync payload 2".to_vec());
        let meta2 = session.upload_payload("sync_slow_2.bin".into(), &payload2).unwrap();
        assert_eq!(meta2.key, "sync_slow_2.bin");
        assert_eq!(meta2.data_map, "spooled");
        assert_eq!(session.get_quota_info().pending_uploads, 2);
        assert_eq!(session.list_objects().len(), 2);

        // 3. Background datamap polling transitions sync_slow_1.bin to autonomi:// and decrements pending_uploads
        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 1);
        assert_eq!(session.get_quota_info().pending_uploads, 1);
        let objs = session.list_objects();
        let o1 = objs.iter().find(|o| o.key == "sync_slow_1.bin").unwrap();
        let o2 = objs.iter().find(|o| o.key == "sync_slow_2.bin").unwrap();
        assert_eq!(o1.data_map, "autonomi://{\"chunks\":[\"a\"]}");
        assert_eq!(o1.batch_offset, 64);
        assert_eq!(o1.file_length, 128);
        assert_eq!(o2.data_map, "spooled");

        // 4. In Fast Mode (is_sync = false), a 400 RequestTimeout response remains an error
        session.set_fast_mode(true);
        let async_err = session.upload_object("async_err.bin".into(), b"payload".to_vec());
        assert!(async_err.is_err());
        assert!(async_err.unwrap_err().contains("RequestTimeout"));
    }

    #[test]
    fn test_bucket_manifest_polling_and_folder_markers_and_head_fallback() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        assert_eq!(S3nomiSession::normalize_manifest_datamap(""), "spooled");
        assert_eq!(S3nomiSession::normalize_manifest_datamap("spooled"), "spooled");
        assert_eq!(S3nomiSession::normalize_manifest_datamap("autonomi://"), "spooled");
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("autonomi://{\"chunks\":[\"c1\"]}"),
            "autonomi://{\"chunks\":[\"c1\"]}"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("enc:deadbeef"),
            "spooled"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("raw:cafebabe"),
            "spooled"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("autonomi://datamap/legacy"),
            "spooled"
        );
        assert_eq!(
            S3nomiSession::normalize_manifest_datamap("autonomi://folder-marker/legacy"),
            "spooled"
        );
        assert!(S3nomiSession::is_committed_datamap("autonomi://{\"chunks\":[\"c1\"]}"));
        assert!(!S3nomiSession::is_committed_datamap(""));
        assert!(!S3nomiSession::is_committed_datamap("spooled"));
        assert!(!S3nomiSession::is_committed_datamap("autonomi://"));
        assert!(!S3nomiSession::is_committed_datamap("enc:deadbeef"));
        assert!(!S3nomiSession::is_committed_datamap("raw:cafebabe"));
        assert!(!S3nomiSession::is_committed_datamap("autonomi://datamap/legacy"));
        assert!(!S3nomiSession::is_committed_datamap("autonomi://folder-marker/legacy"));

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("PUT /manifest-bucket/") {
                        // Spooled PUT (no x-amz-meta-datamap header yet)
                        ("200 OK", vec![("etag", "\"e-put\"")], Vec::new())
                    } else if first_line
                        .starts_with("GET /_s3nomi/manifest/manifest-bucket?versions=true ")
                        || first_line.starts_with("GET /_s3nomi/manifest/manifest-bucket ")
                    {
                        let manifest = r#"[
                            {
                                "key": "folder-a/",
                                "size": 0,
                                "etag": "\"e-folder\"",
                                "datamap": "{\"chunks\":[]}",
                                "datamap_json": {"chunks":[]},
                                "batch_offset": 0,
                                "file_length": 0,
                                "created_at": "2026-10-12 00:00:00"
                            },
                            {
                                "key": "folder-a/doc1.bin",
                                "size": 512,
                                "etag": "\"e-doc1\"",
                                "datamap": "{\"chunks\":[{\"hash\":\"h1\"}]}",
                                "datamap_json": {"chunks":[{"hash":"h1"}]},
                                "batch_offset": 64,
                                "file_length": 512,
                                "created_at": "2026-10-12 00:00:00"
                            },
                            {
                                "key": "folder-a/doc2.bin",
                                "size": 1024,
                                "etag": "\"e-doc2\"",
                                "datamap": "",
                                "datamap_json": null,
                                "batch_offset": 0,
                                "file_length": 1024,
                                "created_at": "2026-10-12 00:00:00"
                            }
                        ]"#;
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.as_bytes().to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-manifest".into(),
            bucket: "manifest-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        // 1. create_folder and upload_object record "spooled" (never synthetic autonomi://folder-marker/...)
        assert!(session.create_folder("folder-a".into()).unwrap());
        let folder_obj = session
            .list_objects()
            .into_iter()
            .find(|o| o.key == "folder-a/")
            .unwrap();
        assert_eq!(folder_obj.data_map, "spooled");

        let doc1 = session
            .upload_object("folder-a/doc1.bin".into(), b"payload 1".to_vec())
            .unwrap();
        assert_eq!(doc1.data_map, "spooled");
        let doc2 = session
            .upload_object("folder-a/doc2.bin".into(), b"payload 2".to_vec())
            .unwrap();
        assert_eq!(doc2.data_map, "spooled");

        request_log.lock().unwrap().clear();

        // 2. update_pending_datamaps uses a single GET /_s3nomi/manifest/{bucket} request and 0 HEAD calls
        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 2);

        let logged = request_log.lock().unwrap().clone();
        assert_eq!(logged.len(), 1);
        assert!(logged[0].starts_with("GET /_s3nomi/manifest/manifest-bucket?versions=true HTTP"));
        assert!(!logged.iter().any(|r| r.starts_with("HEAD ")));

        let objs = session.list_objects();
        let folder_after = objs.iter().find(|o| o.key == "folder-a/").unwrap();
        let doc1_after = objs.iter().find(|o| o.key == "folder-a/doc1.bin").unwrap();
        let doc2_after = objs.iter().find(|o| o.key == "folder-a/doc2.bin").unwrap();
        assert_eq!(folder_after.data_map, "autonomi://{\"chunks\":[]}");
        assert_eq!(doc1_after.data_map, "autonomi://{\"chunks\":[{\"hash\":\"h1\"}]}");
        assert_eq!(doc1_after.batch_offset, 64);
        assert_eq!(doc1_after.file_length, 512);
        assert_eq!(doc2_after.data_map, "spooled");
    }

    #[test]
    fn test_gateway_error_propagation_and_state_consistency() {
        let access_denied_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>AccessDenied</Code><Message>Access Denied by s3nomi gateway</Message></Error>"#;
        let internal_err_xml = r#"<?xml version="1.0" encoding="UTF-8"?><Error><Code>InternalError</Code><Message>Spool database failure</Message></Error>"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. remove_object -> 403 AccessDenied -> must return Err and keep object in session
            (403, vec![], access_denied_xml.as_bytes().to_vec()),
            // 2. remove_object -> 204 No Content -> succeeds and decrements pending_uploads
            (204, vec![], Vec::new()),
            // 3. delete_folder -> 500 InternalError -> must return Err and keep folder objects in session
            (500, vec![], internal_err_xml.as_bytes().to_vec()),
            // 4. delete_objects_batch -> 403 AccessDenied -> must return Err and keep objects in session
            (403, vec![], access_denied_xml.as_bytes().to_vec()),
            // 5. delete_folder -> ListObjectsV2 (200 OK) + DELETE (204 No Content) -> succeeds and removes local folder
            (
                200,
                vec![],
                b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".to_vec(),
            ),
            (204, vec![], Vec::new()),
            // 6. fetch_gateway_metadata -> 403 AccessDenied on ListBuckets -> must return Err
            (403, vec![], access_denied_xml.as_bytes().to_vec()),
            // 7. sync_from_gateway -> 500 InternalError on ListBuckets -> must return Err
            (500, vec![], internal_err_xml.as_bytes().to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: "t-err".into(),
            bucket: "b-err".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "VaultPassphrase!Test".into(),
        });
        session.add_object(ObjectMetadata {
            key: "spooled_keep.bin".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 256,
        });
        session.add_object(ObjectMetadata {
            key: "folder1/nested.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 200,
            data_map: "autonomi://{\"chunks\":[\"nested\"]}".into(),
            batch_offset: 0,
            file_length: 512,
        });
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(2),
            ..GatewaySnapshot::default()
        });

        // 1. remove_object propagates gateway error and preserves local object & quota
        let rm_err = session.remove_object("spooled_keep.bin".into()).unwrap_err();
        assert!(rm_err.contains("AccessDenied"), "unexpected error: {rm_err}");
        assert_eq!(session.list_objects().len(), 2);
        assert_eq!(session.get_quota_info().used_bytes, 768);
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // 2. remove_object on 204 No Content removes object and decrements pending_uploads for spooled object
        assert!(session.remove_object("spooled_keep.bin".into()).unwrap());
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.get_quota_info().used_bytes, 512);
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        // 3. delete_folder propagates gateway error and preserves local folder objects
        let folder_err = session.delete_folder("folder1".into()).unwrap_err();
        assert!(
            folder_err.contains("InternalError"),
            "unexpected error: {folder_err}"
        );
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "folder1/nested.bin");

        // 4. delete_objects_batch propagates gateway error and preserves local objects
        let batch_err = session
            .delete_objects_batch(vec!["folder1/nested.bin".into()])
            .unwrap_err();
        assert!(
            batch_err.contains("AccessDenied"),
            "unexpected error: {batch_err}"
        );
        assert_eq!(session.list_objects().len(), 1);

        // 5. delete_folder on 204 No Content succeeds and removes local folder objects
        assert_eq!(session.delete_folder("folder1".into()).unwrap(), 1);
        assert!(session.list_objects().is_empty());

        // 6. fetch_gateway_metadata propagates ListBuckets error instead of swallowing with unwrap_or_default()
        let meta_err = session.fetch_gateway_metadata().unwrap_err();
        assert!(
            meta_err.contains("AccessDenied"),
            "unexpected error: {meta_err}"
        );

        // 7. sync_from_gateway propagates ListBuckets error
        let sync_err = session.sync_from_gateway().unwrap_err();
        assert!(
            sync_err.contains("InternalError"),
            "unexpected error: {sync_err}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_start_local_s3nomi_gateway_terminates_existing_fjall_lock_holder_before_onboard() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let run_dir = std::env::temp_dir()
            .join(format!("s3nomi_srv_{}", port))
            .to_string_lossy()
            .to_string();
        let db_dir = format!("{}/s3nomi.db", run_dir);
        let spool_dir = format!("{}/spool", run_dir);
        let pid_file = format!("{}/server.pid", run_dir);
        let lock_holder_pid_file = format!("{}/lock_holder.pid", run_dir);
        let _ = std::fs::remove_dir_all(&run_dir);
        std::fs::create_dir_all(&db_dir).unwrap();
        std::fs::create_dir_all(&spool_dir).unwrap();
        std::fs::write(format!("{}/version", db_dir), b"2").unwrap();

        // Spawn a background process referencing run_dir (simulating an existing s3nomi daemon
        // holding the Fjall lock on /tmp/s3nomi_srv_{port}/s3nomi.db before HTTP metrics are ready).
        let mut stale_child = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("sleep 30 # --db {}", db_dir))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stale_pid = stale_child.id();
        std::fs::write(&pid_file, format!("{}\n", stale_pid)).unwrap();
        std::fs::write(&lock_holder_pid_file, format!("{}\n", stale_pid)).unwrap();
        std::thread::spawn(move || {
            let _ = stale_child.wait();
        });
        assert!(is_pid_alive(stale_pid));

        let mock_onboard = format!("/tmp/mock_onboard_fjall_{}.sh", port);
        let mock_s3nomi = format!("/tmp/mock_s3nomi_fjall_{}.sh", port);

        // mock_onboard verifies that the old lock-holder PID is no longer alive when onboard runs,
        // and creates s3nomi.db/version to mimic Fjall directory persistence.
        std::fs::write(
            &mock_onboard,
            format!(
                "#!/bin/sh\n\
                 if [ -f \"{lock_pid}\" ]; then\n\
                   OLD_PID=$(cat \"{lock_pid}\")\n\
                   if [ -n \"$OLD_PID\" ] && kill -0 \"$OLD_PID\" 2>/dev/null; then\n\
                     echo \"Fjall database lock held by running s3nomi PID $OLD_PID\" >&2\n\
                     exit 1\n\
                   fi\n\
                 fi\n\
                 TENANT=\"dev-tenant\"\n\
                 while [ $# -gt 0 ]; do\n\
                   if [ \"$1\" = \"--tenant\" ]; then\n\
                     TENANT=\"$2\"\n\
                     shift 2\n\
                   elif [ \"$1\" = \"--db\" ]; then\n\
                     mkdir -p \"$2\"\n\
                     echo 2 > \"$2/version\"\n\
                     shift 2\n\
                   else\n\
                     shift\n\
                   fi\n\
                 done\n\
                 echo \"Access Key ID: AK_${{TENANT}}\"\n\
                 echo \"Secret Key: SK_${{TENANT}}\"\n\
                 exit 0\n",
                lock_pid = lock_holder_pid_file
            ),
        )
        .unwrap();

        std::fs::write(
            &mock_s3nomi,
            "#!/bin/sh\n\
             PORT=8080\n\
             while [ $# -gt 0 ]; do\n\
               if [ \"$1\" = \"--bind\" ]; then\n\
                 PORT=$(echo \"$2\" | cut -d: -f2)\n\
                 shift 2\n\
               else\n\
                 shift\n\
               fi\n\
             done\n\
             exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
        )
        .unwrap();

        std::fs::set_permissions(&mock_onboard, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_s3nomi, std::fs::Permissions::from_mode(0o755)).unwrap();

        std::env::set_var("ONBOARD_BIN", &mock_onboard);
        std::env::set_var("S3NOMI_BIN", &mock_s3nomi);

        // 1. start_local_s3nomi_gateway must terminate stale_pid BEFORE running mock_onboard
        let info1 = start_local_s3nomi_gateway(port, "tenant_one".into(), "bucket_one".into())
            .expect("start_local_s3nomi_gateway must stop existing Fjall lock holder before onboard");
        assert!(!is_pid_alive(stale_pid));
        assert_eq!(info1.access_key, "AK_tenant_one");
        assert_eq!(info1.secret_key, "SK_tenant_one");
        assert!(is_pid_alive(info1.pid));

        // 2. Calling start_local_s3nomi_gateway again with the same tenant & bucket reuses the running server
        let info_same = start_local_s3nomi_gateway(port, "tenant_one".into(), "bucket_one".into())
            .expect("same tenant/bucket should reuse running server");
        assert_eq!(info_same.pid, info1.pid);
        assert_eq!(info_same.access_key, "AK_tenant_one");

        // 3. Calling start_local_s3nomi_gateway with a new tenant stops info1.pid (releasing Fjall lock),
        //    runs onboard for tenant_two against the same s3nomi.db, and starts a new daemon.
        std::fs::write(&lock_holder_pid_file, format!("{}\n", info1.pid)).unwrap();
        let info2 = start_local_s3nomi_gateway(port, "tenant_two".into(), "bucket_two".into())
            .expect("re-onboarding a new tenant on the same port must stop previous daemon before onboard");
        assert!(!is_pid_alive(info1.pid));
        assert_eq!(info2.access_key, "AK_tenant_two");
        assert_eq!(info2.secret_key, "SK_tenant_two");
        assert!(is_pid_alive(info2.pid));

        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        let _ = std::fs::remove_file(&mock_onboard);
        let _ = std::fs::remove_file(&mock_s3nomi);

        // 4. shutdown_and_cleanup_local_server with pid == 0 still terminates info2.pid via server.pid/run_dir
        assert_eq!(shutdown_and_cleanup_local_server(port, 0), Ok(true));
        assert!(!is_pid_alive(info2.pid));
        assert!(!std::path::Path::new(&run_dir).exists());
    }

    #[test]
    fn test_empty_passphrase_and_onboard_credentials_enforcement() {
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: String::new(),
            tenant: "t".into(),
            bucket: "b".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "   ".into(),
        });

        let err1 = session
            .upload_object("secret.bin".into(), vec![1, 2, 3])
            .unwrap_err();
        assert_eq!(
            err1,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let err2 = session
            .upload_object_mode("secret.bin".into(), vec![1, 2, 3], true)
            .unwrap_err();
        assert_eq!(
            err2,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let err3 = session
            .upload_object_sync("secret.bin".into(), vec![1, 2, 3])
            .unwrap_err();
        assert_eq!(
            err3,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let payload = crate::api::payload::S3nomiPayload::new(b"hello".to_vec());
        let err4 = session
            .upload_payload("secret.bin".into(), &payload)
            .unwrap_err();
        assert_eq!(
            err4,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        let tmp_file = format!("/tmp/s3nomi_empty_pass_{}.bin", std::process::id());
        std::fs::write(&tmp_file, b"file-data").unwrap();
        let err5 = session
            .upload_file_from_path("secret.bin".into(), tmp_file.clone())
            .unwrap_err();
        let _ = std::fs::remove_file(&tmp_file);
        assert_eq!(
            err5,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        // Folder markers do not encrypt payload bytes and remain allowed without a passphrase when connected.
        let mut folder_cfg = sample_connected_config();
        folder_cfg.passphrase = "   ".into();
        let mut folder_session = S3nomiSession::new(folder_cfg);
        assert!(folder_session.create_folder("docs".into()).is_ok());

        // Download with empty/whitespace passphrase must also fail with explicit error before network I/O.
        session.add_object(ObjectMetadata {
            key: "secret.bin".into(),
            size_bytes: 16,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://{\"chunks\":[\"1\"]}".into(),
            batch_offset: 0,
            file_length: 16,
        });
        session.update_config(ConnectionConfig {
            endpoint: "http://127.0.0.1:9".into(),
            tenant: "t".into(),
            bucket: "b".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "   ".into(),
        });
        let err_dl1 = session
            .download_object_to_payload("secret.bin".into())
            .unwrap_err();
        assert_eq!(
            err_dl1,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        let err_dl2 = session
            .download_object_to_path("secret.bin".into(), "/tmp/s3nomi_dl_never.bin".into(), true)
            .unwrap_err();
        assert_eq!(
            err_dl2,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        let err_dl3 = session
            .download_object_to_downloads_folder("secret.bin".into())
            .unwrap_err();
        assert_eq!(
            err_dl3,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );

        #[cfg(unix)]
        {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            use std::net::TcpListener;
            use std::os::unix::fs::PermissionsExt;

            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);

            let mock_onboard_empty = format!("/tmp/mock_onboard_empty_{}.sh", port);
            std::fs::write(&mock_onboard_empty, "#!/bin/sh\necho 'Done without credentials'\nexit 0\n")
                .unwrap();
            std::fs::set_permissions(&mock_onboard_empty, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::env::set_var("ONBOARD_BIN", &mock_onboard_empty);

            let gw_err = start_local_s3nomi_gateway(port, "t1".into(), "b1".into()).unwrap_err();
            assert!(
                gw_err.contains("Failed to parse onboard credentials"),
                "unexpected error: {gw_err}"
            );

            // Verify real onboard export format (`export AWS_ACCESS_KEY_ID="..."`) is parsed properly
            let mock_s3nomi = format!("/tmp/mock_s3nomi_export_{}.sh", port);
            std::fs::write(
                &mock_onboard_empty,
                "#!/bin/sh\necho 'export AWS_ACCESS_KEY_ID=\"AKIA_REAL_ONBOARD\"'\necho 'export AWS_SECRET_ACCESS_KEY=\"SECRET_REAL_ONBOARD\"'\nexit 0\n",
            )
            .unwrap();
            std::fs::write(
                &mock_s3nomi,
                "#!/bin/sh\n\
                 PORT=8080\n\
                 while [ $# -gt 0 ]; do\n\
                   if [ \"$1\" = \"--bind\" ]; then\n\
                     PORT=$(echo \"$2\" | cut -d: -f2)\n\
                     shift 2\n\
                   else\n\
                     shift\n\
                   fi\n\
                 done\n\
                 exec python3 -c \"from http.server import HTTPServer, BaseHTTPRequestHandler\nimport sys\nclass H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        self.send_response(200)\n        self.end_headers()\n        self.wfile.write(b's3nomi_spool_max_bytes 50')\n    def log_message(self, format, *args):\n        pass\nHTTPServer(('127.0.0.1', int(sys.argv[1])), H).serve_forever()\" \"$PORT\"\n",
            )
            .unwrap();
            std::fs::set_permissions(&mock_s3nomi, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::env::set_var("S3NOMI_BIN", &mock_s3nomi);

            let info = start_local_s3nomi_gateway(port, "t1".into(), "b1".into())
                .expect("export AWS_ACCESS_KEY_ID format must be parsed");
            assert_eq!(info.access_key, "AKIA_REAL_ONBOARD");
            assert_eq!(info.secret_key, "SECRET_REAL_ONBOARD");

            std::env::remove_var("ONBOARD_BIN");
            std::env::remove_var("S3NOMI_BIN");
            let _ = std::fs::remove_file(&mock_onboard_empty);
            let _ = std::fs::remove_file(&mock_s3nomi);
            let _ = shutdown_and_cleanup_local_server(port, info.pid);
        }
    }

    #[test]
    fn test_unconfigured_session_rejects_all_remote_s3_operations() {
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: String::new(),
            tenant: "t".into(),
            bucket: "vault-1".into(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(session.add_bucket("vault-2".into()).unwrap());
        session.add_object(ObjectMetadata {
            key: "docs/file.txt".into(),
            size_bytes: 128,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"existing\"]}".into(),
            batch_offset: 0,
            file_length: 128,
        });

        let payload = crate::api::payload::S3nomiPayload::new(b"test-bytes".to_vec());
        let empty_payload = crate::api::payload::S3nomiPayload::new(Vec::new());

        assert_eq!(
            session.upload_object("new.bin".into(), vec![1, 2, 3]).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_object_mode("new.bin".into(), vec![1, 2, 3], false)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_object_sync("new.bin".into(), vec![1, 2, 3])
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.upload_payload("new.bin".into(), &payload).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_payload_mode("folder/".into(), &empty_payload, true)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );

        let tmp_file = format!("/tmp/s3nomi_unconf_upload_{}.bin", std::process::id());
        std::fs::write(&tmp_file, b"disk-bytes").unwrap();
        assert_eq!(
            session
                .upload_file_from_path("disk.bin".into(), tmp_file.clone())
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .upload_file_from_path_mode("disk.bin".into(), tmp_file.clone(), true)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        let _ = std::fs::remove_file(&tmp_file);

        assert_eq!(
            session.create_folder("new_folder".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.remove_object("docs/file.txt".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.delete_bucket("vault-2".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .delete_remote_objects(vec!["docs/file.txt".into()])
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .delete_objects_batch(vec!["docs/file.txt".into()])
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.delete_folder_remote("docs".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.delete_folder("docs".into()).unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .download_object_to_payload("docs/file.txt".into())
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session
                .download_object_to_path("docs/file.txt".into(), "/tmp/s3nomi_never.bin".into(), true)
                .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.fetch_gateway_metadata().unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert_eq!(
            session.sync_from_gateway().unwrap_err(),
            "Not connected to an S3nomi gateway"
        );

        // Local state must be completely untouched by rejected remote calls.
        assert_eq!(session.list_buckets(), vec!["vault-1", "vault-2"]);
        assert_eq!(session.list_objects().len(), 1);
        assert_eq!(session.list_objects()[0].key, "docs/file.txt");

        // Insecure non-loopback HTTP endpoint must also be rejected consistently.
        session.update_config(ConnectionConfig {
            endpoint: "http://remote.insecure.example.com:8080".into(),
            tenant: "t".into(),
            bucket: "vault-2".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(session
            .upload_object("new.bin".into(), vec![1, 2, 3])
            .unwrap_err()
            .contains("not secure"));
        assert!(session
            .create_folder("new_folder".into())
            .unwrap_err()
            .contains("not secure"));
        assert!(session
            .remove_object("docs/file.txt".into())
            .unwrap_err()
            .contains("not secure"));
        assert!(session
            .delete_bucket("vault-2".into())
            .unwrap_err()
            .contains("not secure"));

        // Unbracketed ::1 endpoint must also be rejected as insecure per RFC 3986
        session.update_config(ConnectionConfig {
            endpoint: "http://::1:8080".into(),
            tenant: "t".into(),
            bucket: "vault-2".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        assert!(session
            .upload_object("new.bin".into(), vec![1, 2, 3])
            .unwrap_err()
            .contains("not secure"));
        assert!(session.fetch_pending_datamaps().is_empty());
    }

    #[test]
    fn test_legacy_datamap_prefixes_are_rejected_and_polled_until_real_autonomi_uri() {
        let manifest_legacy = br#"[
            {"key":"item_enc.bin","size":64,"etag":"\"e1\"","datamap":"enc:deadbeef","batch_offset":0,"file_length":64},
            {"key":"item_raw.bin","size":64,"etag":"\"e2\"","datamap":"raw:cafebabe","batch_offset":0,"file_length":64},
            {"key":"item_dm.bin","size":64,"etag":"\"e3\"","datamap":"autonomi://datamap/legacy","batch_offset":0,"file_length":64},
            {"key":"item_fm.bin","size":64,"etag":"\"e4\"","datamap":"autonomi://folder-marker/legacy","batch_offset":0,"file_length":64}
        ]"#;
        let manifest_committed = br#"[
            {"key":"item_enc.bin","size":64,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c1\"]}","batch_offset":16,"file_length":64},
            {"key":"item_raw.bin","size":64,"etag":"\"e2\"","datamap":"autonomi://{\"chunks\":[\"c2\"]}","batch_offset":32,"file_length":64},
            {"key":"item_dm.bin","size":64,"etag":"\"e3\"","datamap":"{\"chunks\":[\"c3\"]}","batch_offset":48,"file_length":64},
            {"key":"item_fm.bin","size":64,"etag":"\"e4\"","datamap":"{\"chunks\":[]}","batch_offset":0,"file_length":0}
        ]"#;

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. PUT returning legacy enc: header -> downgraded to "spooled"
            (200, vec![("etag", "\"e1\""), ("x-amz-meta-datamap", "enc:deadbeef")], vec![]),
            // 2. PUT returning legacy raw: header -> downgraded to "spooled"
            (200, vec![("etag", "\"e2\""), ("x-amz-meta-datamap", "raw:cafebabe")], vec![]),
            // 3. PUT returning legacy autonomi://datamap/ header -> downgraded to "spooled"
            (200, vec![("etag", "\"e3\""), ("x-amz-meta-datamap", "autonomi://datamap/legacy")], vec![]),
            // 4. PUT returning legacy autonomi://folder-marker/ header -> downgraded to "spooled"
            (200, vec![("etag", "\"e4\""), ("x-amz-meta-datamap", "autonomi://folder-marker/legacy")], vec![]),
            // 5. First manifest poll returns legacy prefixes -> 0 updates applied
            (200, vec![("content-type", "application/json")], manifest_legacy.to_vec()),
            // 6. Second manifest poll returns real DataMap JSON -> all 4 objects transition to autonomi://
            (200, vec![("content-type", "application/json")], manifest_committed.to_vec()),
        ]);

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: ep,
            tenant: String::new(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            bucket: "legacy-test-bucket".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });

        for key in ["item_enc.bin", "item_raw.bin", "item_dm.bin", "item_fm.bin"] {
            let meta = session
                .upload_object_sync(key.into(), b"payload".to_vec())
                .unwrap();
            assert_eq!(
                meta.data_map, "spooled",
                "Legacy datamap header for {key} must be normalized to spooled"
            );
        }

        // First poll: manifest contains legacy prefixes -> none considered committed
        assert_eq!(session.update_pending_datamaps().unwrap(), 0);
        for obj in session.list_objects() {
            assert_eq!(obj.data_map, "spooled");
        }

        // Second poll: manifest contains real DataMap JSON -> all 4 transition to autonomi://
        assert_eq!(session.update_pending_datamaps().unwrap(), 4);
        for obj in session.list_objects() {
            assert!(obj.data_map.starts_with("autonomi://{\"chunks\":"));
        }
    }

    #[test]
    fn test_init_app_is_idempotent() {
        init_app();
        init_app();
    }

    #[test]
    fn test_zeroize_on_drop_debug_redaction_and_prederived_key_session() {
        use zeroize::{Zeroize, ZeroizeOnDrop};

        fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<ConnectionConfig>();
        assert_zeroize_on_drop::<GatewayListSource>();
        assert_zeroize_on_drop::<LocalServerInfo>();
        assert_zeroize_on_drop::<crate::s3_client::S3HttpClient>();
        assert_zeroize_on_drop::<S3nomiSession>();

        // 1. Debug redaction on ConnectionConfig, GatewayListSource, LocalServerInfo, and S3HttpClient
        let mut cfg = ConnectionConfig {
            endpoint: "http://127.0.0.1:8080".into(),
            tenant: "tenant-1".into(),
            bucket: "vault-1".into(),
            access_key: "AKIA_PUBLIC_ID".into(),
            secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
            passphrase: "SUPER_SECRET_VAULT_PASSPHRASE".into(),
        };
        let cfg_dbg = format!("{cfg:?}");
        assert!(!cfg_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(!cfg_dbg.contains("SUPER_SECRET_VAULT_PASSPHRASE"));
        assert!(cfg_dbg.contains("***REDACTED***"));

        let mut src = GatewayListSource {
            endpoint: "http://127.0.0.1:8080".into(),
            access_key: "AKIA_PUBLIC_ID".into(),
            secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
            bucket: "vault-1".into(),
        };
        let src_dbg = format!("{src:?}");
        assert!(!src_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(src_dbg.contains("***REDACTED***"));

        let mut srv = LocalServerInfo {
            port: 8080,
            endpoint: "http://127.0.0.1:8080".into(),
            pid: 1234,
            access_key: "AKIA_PUBLIC_ID".into(),
            secret_key: "SUPER_SECRET_AWS_KEY_VALUE".into(),
            tenant: "tenant-1".into(),
            bucket: "vault-1".into(),
            is_running: true,
            message: "ok".into(),
        };
        let srv_dbg = format!("{srv:?}");
        assert!(!srv_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(srv_dbg.contains("***REDACTED***"));

        let http = crate::s3_client::S3HttpClient::new(
            "http://127.0.0.1:8080".into(),
            "AKIA_PUBLIC_ID".into(),
            "SUPER_SECRET_AWS_KEY_VALUE".into(),
        );
        let http_dbg = format!("{http:?}");
        assert!(!http_dbg.contains("SUPER_SECRET_AWS_KEY_VALUE"));
        assert!(http_dbg.contains("***REDACTED***"));

        // Explicit zeroize clears secret fields
        cfg.zeroize();
        src.zeroize();
        srv.zeroize();
        assert!(cfg.secret_key.is_empty() && cfg.passphrase.is_empty());
        assert!(src.secret_key.is_empty());
        assert!(srv.secret_key.is_empty());

        // 2. S3nomiSession::with_derived_key & encrypt_payload_envelope work without cleartext passphrase
        let mut parent_cfg = sample_connected_config();
        parent_cfg.passphrase = "MainSessionMasterPassphrase!2026".into();
        let parent_session = S3nomiSession::new(parent_cfg);
        assert!(parent_session.has_vault_key());
        let derived_key = parent_session
            .derive_vault_key()
            .expect("derive_vault_key should return cached 32-byte key");

        // Encrypt a payload via session without reading passphrase out of session
        let plaintext = b"Confidential payload encrypted via session derived key".to_vec();
        let mut payload = crate::api::payload::S3nomiPayload::new(plaintext.clone());
        parent_session
            .encrypt_payload_envelope(&mut payload)
            .expect("encrypt_payload_envelope should succeed");
        assert!(payload.is_envelope_encrypted());

        // Worker session constructed with empty passphrase and pre-derived 32-byte key
        let mut worker_cfg = sample_connected_config();
        worker_cfg.passphrase = String::new();
        let mut worker_session = S3nomiSession::with_derived_key(worker_cfg, derived_key);
        assert!(worker_session.has_vault_key());
        assert!(worker_session.get_config().passphrase.is_empty());

        // Upload & download roundtrip on worker session with empty passphrase
        let raw_upload = b"Worker isolate file upload without cleartext passphrase".to_vec();
        let upload_meta = worker_session
            .upload_object_sync("worker_file.bin".into(), raw_upload.clone())
            .expect("worker_session should encrypt and upload using pre-derived key");
        assert_eq!(upload_meta.key, "worker_file.bin");

        // Zeroize worker session clears derived_key and credentials
        worker_session.zeroize();
        assert!(!worker_session.has_vault_key());
        assert!(worker_session.derive_vault_key().is_err());
    }

    #[test]
    fn test_ssrf_endpoint_validation_ipv4_ipv6_mapped_and_hostnames() {
        // Valid endpoints remain accepted
        let valid_endpoints = [
            "http://127.0.0.1:8080",
            "http://localhost:9120",
            "http://[::1]:8080",
            "https://s3nomi.example.com:8443",
            "https://[2001:db8::1]:8443",
            "https://192.0.2.10:9000",
        ];
        for ep in valid_endpoints {
            assert!(
                validate_endpoint(ep).is_ok(),
                "Expected valid endpoint '{ep}' to be accepted, got: {:?}",
                validate_endpoint(ep)
            );
        }

        // SSRF vectors that must be rejected across both HTTP and HTTPS
        let forbidden_endpoints = [
            // IPv4 link-local (169.254.0.0/16) & cloud metadata
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://169.254.0.1:8080",
            "http://169.254.255.254",
            "http://100.100.100.200/latest/meta-data/",
            "https://100.100.100.200/",
            // Unspecified IPv4 (0.0.0.0/8)
            "http://0.0.0.0:8080",
            "https://0.0.0.0/",
            "http://0.1.2.3:8080",
            "http://0:8080",
            // Multicast & broadcast IPv4
            "http://224.0.0.1:8080",
            "https://239.255.255.250:1900",
            "http://255.255.255.255:8080",
            // Alternate IPv4 encodings (decimal integer, hex, octal, shorthand, trailing dot)
            "http://2852039166/latest",
            "http://0xa9fea9fe/latest",
            "http://0xa9.0xfe.0xa9.0xfe/latest",
            "http://0251.0376.0251.0376/latest",
            "http://169.254.43518/latest",
            "http://2130706433:8080",
            "http://0177.0.0.1:8080",
            "http://0x7f.0.0.1:8080",
            "http://127.1:8080",
            "http://127.0.0.1.:8080",
            // IPv6 unspecified, link-local (fe80::/10), multicast (ff00::/8), AWS EC2 metadata (fd00:ec2::254)
            "http://[::]:8080",
            "https://[0:0:0:0:0:0:0:0]:8443",
            "http://[fe80::1]:8080",
            "https://[fe80::aede:48ff:fe00:1122]/",
            "http://[febf::1]:8080",
            "http://[fe80::1%25eth0]:8080",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "https://[fd00:ec2::254]/",
            "http://[ff02::1]:8080",
            "https://[ff00::1]:8443",
            // IPv4-mapped IPv6 (::ffff:0:0/96) & IPv4-compatible / SIIT / NAT64 IPv6
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::ffff:a9fe:a9fe]/",
            "http://[::ffff:169.254.170.2]/",
            "http://[::ffff:0.0.0.0]:8080",
            "http://[::ffff:100.100.100.200]/",
            "http://[::ffff:224.0.0.1]/",
            "http://[::ffff:255.255.255.255]/",
            "http://[::169.254.169.254]/",
            "http://[::ffff:0:169.254.169.254]/",
            "http://[64:ff9b::169.254.169.254]/",
            // Cloud metadata hostnames & authority bypasses
            "http://metadata.google.internal/computeMetadata/v1/",
            "https://metadata.google.internal./",
            "http://sub.metadata.google.internal/",
            "http://metadata.goog/",
            "http://sub.metadata.goog/",
            "http://metadata/",
            "http://instance-data/",
            "http://instance-data.ec2.internal/",
            "http://metadata.azure.internal/",
            "http://169.254.169.254.nip.io/",
            "http://127.0.0.1@169.254.169.254/",
            "http://user:pass@localhost:8080/",
            "http://127.0.0.1\\evil.com/",
            "http://./",
        ];

        for ep in forbidden_endpoints {
            assert!(
                validate_endpoint(ep).is_err(),
                "Expected SSRF/forbidden endpoint '{ep}' to be rejected"
            );
            assert!(
                !is_endpoint_secure(ep),
                "Expected SSRF/forbidden endpoint '{ep}' to not be marked secure"
            );
        }

        // Session verify_and_connect must reject SSRF endpoints before making any network request
        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://[::ffff:169.254.169.254]".into(),
            tenant: "t".into(),
            bucket: "vault".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "UnitVaultPassphrase!2026".into(),
        });
        let err = session
            .verify_and_connect()
            .expect_err("verify_and_connect must reject IPv4-mapped metadata endpoint");
        assert!(err.contains("Forbidden") || err.contains("169.254.169.254"));
    }

    #[test]
    fn test_download_object_to_path_symlink_and_toctou_protection() {
        let base_dir = std::env::temp_dir().join(format!(
            "s3nomi_symlink_toctou_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let work_dir = base_dir.join("workspace");
        let outside_dir = base_dir.join("outside_secret");
        std::fs::create_dir_all(&work_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let victim_file = outside_dir.join("host_passwd.txt");
        let victim_initial = b"DO_NOT_OVERWRITE_HOST_FILE_2026";
        std::fs::write(&victim_file, victim_initial).unwrap();

        let raw_payload = b"Decrypted S3nomi object payload bytes";
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw_payload.to_vec());
        enc_payload
            .encrypt_envelope("UnitVaultPassphrase!2026")
            .unwrap();
        let enc_bytes = enc_payload.into_bytes();

        // Spawn a mock S3 server that also simulates mid-flight TOCTOU symlink swaps on specific paths
        let raced_file_target = work_dir.join("toctou_raced_file.bin");
        let raced_dir_parent = work_dir.join("toctou_raced_dir");
        std::fs::create_dir_all(&raced_dir_parent).unwrap();
        let raced_dir_target = raced_dir_parent.join("inside.bin");

        let victim_for_server = victim_file.clone();
        let outside_for_server = outside_dir.clone();
        let raced_file_for_server = raced_file_target.clone();
        let raced_dir_for_server = raced_dir_parent.clone();
        let enc_for_server = enc_bytes.clone();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for req_idx in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);

                #[cfg(unix)]
                {
                    if req_str.contains("/race_file.bin") {
                        // Simulate TOCTOU: after pre-flight validation succeeded and while HTTP GET is in flight,
                        // an attacker places a symlink at the target file path pointing to victim_file.
                        let _ = std::fs::remove_file(&raced_file_for_server);
                        let _ = std::os::unix::fs::symlink(&victim_for_server, &raced_file_for_server);
                    } else if req_str.contains("/race_dir.bin") {
                        // Simulate TOCTOU: while HTTP GET is in flight, an attacker swaps the parent directory
                        // with a symlink pointing to outside_dir.
                        let _ = std::fs::remove_dir_all(&raced_dir_for_server);
                        let _ = std::os::unix::fs::symlink(&outside_for_server, &raced_dir_for_server);
                    }
                }
                let _ = req_idx;

                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                    enc_for_server.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&enc_for_server);
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "sec-bucket".into();
        cfg.passphrase = "UnitVaultPassphrase!2026".into();
        let mut session = S3nomiSession::new(cfg);

        for key in ["item.bin", "race_file.bin", "race_dir.bin"] {
            session.add_object(ObjectMetadata {
                key: key.into(),
                size_bytes: raw_payload.len() as u64,
                last_modified_epoch_ms: 1700000000000,
                data_map: "autonomi://{\"chunks\":[\"sec\"]}".into(),
                batch_offset: 0,
                file_length: raw_payload.len() as u64,
            });
        }

        // 1. Directory target paths (trailing slash or existing directory) must be rejected
        let trailing_slash_err = session
            .download_object_to_path(
                "item.bin".into(),
                format!("{}/", work_dir.display()),
                true,
            )
            .unwrap_err();
        assert!(trailing_slash_err.contains("directory"));

        let existing_dir_err = session
            .download_object_to_path(
                "item.bin".into(),
                work_dir.to_string_lossy().to_string(),
                true,
            )
            .unwrap_err();
        assert!(existing_dir_err.contains("directory"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            // 2. Symlink at target file path pointing to existing victim file (both overwrite=false and overwrite=true)
            let file_symlink = work_dir.join("evil_file_link.bin");
            symlink(&victim_file, &file_symlink).unwrap();

            for overwrite in [false, true] {
                let err = session
                    .download_object_to_path(
                        "item.bin".into(),
                        file_symlink.to_string_lossy().to_string(),
                        overwrite,
                    )
                    .expect_err("symlink at target file path must be rejected");
                assert!(
                    err.contains("symlink"),
                    "Expected symlink error for overwrite={overwrite}, got: {err}"
                );
                assert_eq!(
                    std::fs::read(&victim_file).unwrap(),
                    victim_initial,
                    "Victim file must never be modified or truncated"
                );
            }

            // 3. Dangling symlink at target file path pointing to non-existent file
            let nonexistent_victim = outside_dir.join("dangling_created.txt");
            let dangling_file_symlink = work_dir.join("dangling_file_link.bin");
            symlink(&nonexistent_victim, &dangling_file_symlink).unwrap();

            for overwrite in [false, true] {
                let err = session
                    .download_object_to_path(
                        "item.bin".into(),
                        dangling_file_symlink.to_string_lossy().to_string(),
                        overwrite,
                    )
                    .expect_err("dangling symlink at target file path must be rejected");
                assert!(err.contains("symlink"), "Expected symlink error, got: {err}");
                assert!(
                    !nonexistent_victim.exists(),
                    "Dangling symlink target must never be created"
                );
            }

            // 4. Symlink in parent directory component (direct and nested non-existent child)
            let dir_symlink = work_dir.join("linked_outside_dir");
            symlink(&outside_dir, &dir_symlink).unwrap();

            for target in [
                dir_symlink.join("host_passwd.txt"),
                dir_symlink.join("nested_sub").join("escaped.bin"),
            ] {
                for overwrite in [false, true] {
                    let err = session
                        .download_object_to_path(
                            "item.bin".into(),
                            target.to_string_lossy().to_string(),
                            overwrite,
                        )
                        .expect_err("symlink in parent directory component must be rejected");
                    assert!(err.contains("symlink"), "Expected symlink error, got: {err}");
                    assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);
                    assert!(!outside_dir.join("nested_sub").exists());
                }
            }

            // 5. Dangling symlink in parent directory component
            let dangling_dir_symlink = work_dir.join("dangling_parent_link");
            symlink(outside_dir.join("missing_dir_target"), &dangling_dir_symlink).unwrap();
            let err_dangling_parent = session
                .download_object_to_path(
                    "item.bin".into(),
                    dangling_dir_symlink
                        .join("child.bin")
                        .to_string_lossy()
                        .to_string(),
                    true,
                )
                .expect_err("dangling parent directory symlink must be rejected");
            assert!(err_dangling_parent.contains("symlink"));
            assert!(!outside_dir.join("missing_dir_target").exists());

            // 6. Mid-download TOCTOU race: target file replaced with symlink during HTTP GET
            let toctou_file_err = session
                .download_object_to_path(
                    "race_file.bin".into(),
                    raced_file_target.to_string_lossy().to_string(),
                    true,
                )
                .expect_err("TOCTOU raced file symlink must be rejected before open/write");
            assert!(
                toctou_file_err.contains("symlink"),
                "Expected symlink error on TOCTOU file race, got: {toctou_file_err}"
            );
            assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);

            // 7. Mid-download TOCTOU race: parent directory replaced with symlink during HTTP GET
            let toctou_dir_err = session
                .download_object_to_path(
                    "race_dir.bin".into(),
                    raced_dir_target.to_string_lossy().to_string(),
                    true,
                )
                .expect_err("TOCTOU raced parent directory symlink must be rejected");
            assert!(
                toctou_dir_err.contains("symlink"),
                "Expected symlink error on TOCTOU dir race, got: {toctou_dir_err}"
            );
            assert_eq!(std::fs::read(&victim_file).unwrap(), victim_initial);
            assert!(!outside_dir.join("inside.bin").exists());
        }

        // 8. Legitimate download and legitimate overwrite (truncating larger file to smaller payload) succeed
        let clean_target = work_dir.join("clean_subdir").join("legit.bin");
        std::fs::create_dir_all(clean_target.parent().unwrap()).unwrap();
        std::fs::write(&clean_target, vec![b'X'; 512]).unwrap();

        let saved = session
            .download_object_to_path(
                "item.bin".into(),
                clean_target.to_string_lossy().to_string(),
                true,
            )
            .expect("legitimate overwrite of regular file in symlink-free directory should succeed");
        assert_eq!(
            std::path::Path::new(&saved),
            std::fs::canonicalize(&clean_target).unwrap()
        );
        assert_eq!(std::fs::read(&saved).unwrap(), raw_payload);

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn test_network_session_methods_use_async_frb_call_mode() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let frb_rs = std::fs::read_to_string(manifest_dir.join("src/frb_generated.rs"))
            .expect("src/frb_generated.rs must exist");
        let client_dart =
            std::fs::read_to_string(manifest_dir.join("../lib/src/rust/api/client.dart"))
                .expect("../lib/src/rust/api/client.dart must exist");

        let sync_dispatch_section = frb_rs
            .split("fn pde_ffi_dispatcher_sync_impl(")
            .nth(1)
            .expect("pde_ffi_dispatcher_sync_impl must exist in frb_generated.rs");

        for method in [
            "add_bucket",
            "delete_bucket",
            "remove_object",
            "create_folder",
            "delete_folder",
        ] {
            let impl_fn = format!("fn wire__crate__api__client__S3NomiSession_{method}_impl(");
            let fn_body = frb_rs
                .split(&impl_fn)
                .nth(1)
                .and_then(|rest| rest.split("\nfn ").next())
                .unwrap_or_else(|| panic!("Missing {impl_fn} in frb_generated.rs"));

            assert!(
                fn_body.contains("FfiCallMode::Normal"),
                "{method} must use FfiCallMode::Normal (async worker pool), got:\n{fn_body}"
            );
            assert!(
                !fn_body.contains("FfiCallMode::Sync"),
                "{method} must not use FfiCallMode::Sync"
            );
            assert!(
                !sync_dispatch_section.contains(&format!("S3NomiSession_{method}_impl")),
                "{method} must not be registered in pde_ffi_dispatcher_sync_impl"
            );
        }

        assert!(client_dart.contains("Future<bool> addBucket({required String name});"));
        assert!(client_dart.contains("Future<bool> deleteBucket({required String name});"));
        assert!(client_dart.contains("Future<bool> removeObject({required String key, String? bucket});"));
        assert!(client_dart.contains("Future<bool> createFolder({required String folderPath, String? bucket});"));
        assert!(client_dart.contains("Future<BigInt> deleteFolder({required String folderPrefix, String? bucket});"));
    }

    #[test]
    fn test_zero_copy_upload_pipeline_branches_and_envelope_roundtrip() {
        let pass = "PipelineZeroCopyPass!2026";
        let derived_key = crate::api::payload::S3nomiPayload::derive_key_from_passphrase(pass);
        let pt1 = b"Borrowed S3nomiPayload uploaded without intermediate S3nomiPayload::clone".to_vec();
        let pt2 = b"File read directly into pre-reserved Vec<u8> and encrypted in-place".to_vec();
        let pt3 = b"Raw Vec<u8> with pre-reserved 44-byte envelope capacity encrypted in-place".to_vec();

        // Pre-compute encrypted envelopes so mock GET responses can return real decryptable envelopes
        let mut mock_get1 = crate::api::payload::S3nomiPayload::new(pt1.clone());
        mock_get1.encrypt_envelope_with_key(derived_key).unwrap();
        let mut mock_get2 = crate::api::payload::S3nomiPayload::new(pt2.clone());
        mock_get2.encrypt_envelope_with_key(derived_key).unwrap();
        let mut mock_get3 = crate::api::payload::S3nomiPayload::new(pt3.clone());
        mock_get3.encrypt_envelope_with_key(derived_key).unwrap();

        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![
            // 1. upload_payload_mode (unencrypted borrowed payload)
            (200, vec![("etag", "\"e1\""), ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"1\"]}")], vec![]),
            // 2. upload_file_from_path_mode (regular file)
            (200, vec![("etag", "\"e2\""), ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"2\"]}")], vec![]),
            // 3. upload_file_from_path_mode (folder marker key ending with '/')
            (200, vec![("etag", "\"ef1\"")], vec![]),
            // 4. upload_object_mode (pre-reserved capacity Vec<u8>)
            (200, vec![("etag", "\"e3\""), ("x-amz-meta-datamap", "autonomi://{\"chunks\":[\"3\"]}")], vec![]),
            // 5. upload_object_mode (folder marker key ending with '/')
            (200, vec![("etag", "\"ef2\"")], vec![]),
            // 6. GET responses for download_object_to_payload verification
            (200, vec![("content-type", "application/octet-stream")], mock_get1.into_bytes()),
            (200, vec![("content-type", "application/octet-stream")], mock_get2.into_bytes()),
            (200, vec![("content-type", "application/octet-stream")], mock_get3.into_bytes()),
        ]);

        let cfg = ConnectionConfig {
            endpoint: ep,
            tenant: "t".to_string(),
            bucket: "b1".to_string(),
            access_key: "ak".to_string(),
            secret_key: "sk".to_string(),
            passphrase: String::new(),
        };
        let mut session = S3nomiSession::with_derived_key(cfg, derived_key);

        // 1. Borrowed unencrypted S3nomiPayload uploaded via upload_payload_mode
        let payload1 = crate::api::payload::S3nomiPayload::new(pt1.clone());
        let m1 = session
            .upload_payload_mode("borrowed.bin".into(), &payload1, true)
            .expect("upload_payload_mode should succeed");
        assert_eq!(m1.size_bytes, (pt1.len() + 44) as u64);
        assert!(!payload1.is_envelope_encrypted());

        // 2 & 3. File upload (regular file key + folder marker key)
        let tmp_file = std::env::temp_dir().join(format!(
            "s3nomi_pipeline_file_{}.bin",
            std::process::id()
        ));
        std::fs::write(&tmp_file, &pt2).unwrap();
        let m2 = session
            .upload_file_from_path_mode(
                "from_disk.bin".into(),
                tmp_file.to_string_lossy().to_string(),
                false,
            )
            .expect("upload_file_from_path_mode should succeed");
        assert_eq!(m2.size_bytes, (pt2.len() + 44) as u64);

        let mf1 = session
            .upload_file_from_path_mode(
                "disk_folder/".into(),
                tmp_file.to_string_lossy().to_string(),
                false,
            )
            .expect("upload_file_from_path_mode with folder key");
        assert_eq!(mf1.size_bytes, 0);
        let _ = std::fs::remove_file(&tmp_file);

        // 4 & 5. Raw Vec<u8> with pre-reserved +44 capacity and folder marker key
        let mut reserved_vec = Vec::with_capacity(pt3.len() + 44);
        reserved_vec.extend_from_slice(&pt3);
        let m3 = session
            .upload_object_mode("reserved.bin".into(), reserved_vec, true)
            .expect("upload_object_mode should succeed");
        assert_eq!(m3.size_bytes, (pt3.len() + 44) as u64);

        let mf2 = session
            .upload_object_mode("obj_folder/".into(), b"ignored".to_vec(), false)
            .expect("upload_object_mode with folder key");
        assert_eq!(mf2.size_bytes, 0);

        // 6. Verify round-trip decryption via download_object_to_payload
        let dl1 = session.download_object_to_payload("borrowed.bin".into()).unwrap();
        assert_eq!(dl1.into_bytes(), pt1);
        let dl2 = session.download_object_to_payload("from_disk.bin".into()).unwrap();
        assert_eq!(dl2.into_bytes(), pt2);
        let dl3 = session.download_object_to_payload("reserved.bin".into()).unwrap();
        assert_eq!(dl3.into_bytes(), pt3);
    }

    #[test]
    fn test_fetch_gateway_metadata_avoids_full_bucket_listing_and_streams_pages_once() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                if first_line.is_empty() {
                    continue;
                }
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("GET / HTTP") {
                        (
                            "200 OK",
                            vec![("content-type", "application/xml")],
                            b"<ListAllMyBucketsResult><Buckets><Bucket><Name>paged-bucket</Name></Bucket><Bucket><Name>second-bucket</Name></Bucket></Buckets></ListAllMyBucketsResult>".to_vec(),
                        )
                    } else if first_line.starts_with("GET /metrics ") {
                        let metrics = "\
s3nomi_spool_used_bytes 2048\n\
s3nomi_spool_max_bytes 1048576\n\
s3nomi_pending_uploads 2\n\
s3nomi_tenant_used_bytes{tenant_id=\"t-paged\"} 4096\n\
s3nomi_tenant_quota_bytes{tenant_id=\"t-paged\"} 10737418240\n\
s3nomi_tenant_monthly_used_bytes{tenant_id=\"t-paged\"} 2048\n\
s3nomi_tenant_monthly_quota_bytes{tenant_id=\"t-paged\"} 5368709120\n";
                        ("200 OK", vec![("content-type", "text/plain")], metrics.as_bytes().to_vec())
                    } else if first_line.starts_with("GET /paged-bucket?continuation-token=tok-page-2&list-type=2 ") {
                        let page2 = "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>page2_obj.bin</Key><Size>2048</Size><ETag>\"e2\"</ETag></Contents></ListBucketResult>";
                        ("200 OK", vec![("content-type", "application/xml")], page2.as_bytes().to_vec())
                    } else if first_line.starts_with("GET /paged-bucket?list-type=2 ") {
                        let page1 = "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken>tok-page-2</NextContinuationToken><Contents><Key>pending_obj.bin</Key><Size>1024</Size><ETag>\"e1\"</ETag></Contents><Contents><Key>page1_obj.bin</Key><Size>1024</Size><ETag>\"e1b\"</ETag></Contents></ListBucketResult>";
                        ("200 OK", vec![("content-type", "application/xml")], page1.as_bytes().to_vec())
                    } else if first_line
                        .starts_with("GET /_s3nomi/manifest/paged-bucket?versions=true ")
                        || first_line.starts_with("GET /_s3nomi/manifest/paged-bucket ")
                    {
                        let manifest = r#"[
                            {"key":"pending_obj.bin","size":1024,"etag":"\"e1\"","datamap":"{\"chunks\":[\"c-pend\"]}","batch_offset":16,"file_length":1024},
                            {"key":"page1_obj.bin","size":1024,"etag":"\"e1b\"","datamap":"{\"chunks\":[\"c-p1\"]}","batch_offset":32,"file_length":1024},
                            {"key":"page2_obj.bin","size":2048,"etag":"\"e2\"","datamap":"{\"chunks\":[\"c-p2\"]}","batch_offset":64,"file_length":2048}
                        ]"#;
                        ("200 OK", vec![("content-type", "application/json")], manifest.as_bytes().to_vec())
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-paged".into(),
            bucket: "paged-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "VaultPassphrase!2026".into(),
        });

        // Pre-populate a spooled object and a stale local object to verify:
        // (a) fetch_gateway_metadata does NOT trigger ListObjectsV2 or manifest/HEAD calls,
        // (b) streamed sync prunes the stale object and merges both pages exactly once.
        session.add_object(ObjectMetadata {
            key: "pending_obj.bin".into(),
            size_bytes: 1024,
            last_modified_epoch_ms: 10,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 1024,
        });
        session.add_object(ObjectMetadata {
            key: "stale_removed.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 5,
            data_map: "autonomi://{\"chunks\":[\"old\"]}".into(),
            batch_offset: 0,
            file_length: 512,
        });

        // 1. fetch_gateway_metadata must ONLY request ListBuckets (GET /) and GET /metrics
        let meta = session.fetch_gateway_metadata().unwrap();
        assert_eq!(
            meta.buckets,
            vec!["paged-bucket".to_string(), "second-bucket".to_string()]
        );
        assert!(meta.objects.is_empty());
        assert!(!meta.objects_listed);
        assert!(meta.datamap_updates.is_empty());
        assert_eq!(meta.tenant_used_bytes, Some(4096));
        assert_eq!(meta.tenant_quota_bytes, Some(10_737_418_240));
        assert_eq!(meta.pending_uploads, Some(2));

        let meta_reqs = request_log.lock().unwrap().clone();
        assert_eq!(meta_reqs.len(), 2, "expected only GET / and GET /metrics, got: {meta_reqs:?}");
        assert!(meta_reqs.iter().any(|r| r.starts_with("GET / HTTP")));
        assert!(meta_reqs.iter().any(|r| r.starts_with("GET /metrics ")));
        assert!(!meta_reqs.iter().any(|r| r.contains("list-type=2")));
        assert!(!meta_reqs.iter().any(|r| r.contains("/_s3nomi/manifest/")));
        assert!(!meta_reqs.iter().any(|r| r.starts_with("HEAD ")));

        request_log.lock().unwrap().clear();

        // 2. Apply metadata snapshot and stream pages via for_each_gateway_object_page
        session.apply_gateway_snapshot(meta);
        session.begin_object_sync();
        let mut streamed_pages = 0usize;
        for_each_gateway_object_page(&session.object_stream_source(), |page| {
            streamed_pages += 1;
            session.apply_object_page(page);
            Ok(())
        })
        .unwrap();
        assert_eq!(session.finish_object_sync(true), 3);
        assert_eq!(streamed_pages, 2);

        let stream_reqs = request_log.lock().unwrap().clone();
        assert_eq!(
            stream_reqs.len(),
            2,
            "bucket must be paginated once across 2 pages, got: {stream_reqs:?}"
        );
        assert!(stream_reqs[0].starts_with("GET /paged-bucket?list-type=2 "));
        assert!(stream_reqs[1].starts_with("GET /paged-bucket?continuation-token=tok-page-2&list-type=2 "));

        // 3. Resolve pending datamaps once after streaming completes
        request_log.lock().unwrap().clear();
        let updates = session.fetch_pending_datamaps();
        assert_eq!(updates.len(), 3);
        assert_eq!(session.apply_datamap_updates(updates), 3);

        let manifest_reqs = request_log.lock().unwrap().clone();
        assert_eq!(manifest_reqs.len(), 1);
        assert!(manifest_reqs[0].starts_with("GET /_s3nomi/manifest/paged-bucket?versions=true "));

        let final_objs = session.list_objects();
        assert_eq!(final_objs.len(), 3);
        assert!(final_objs.iter().all(|o| o.data_map.starts_with("autonomi://")));
        assert!(!final_objs.iter().any(|o| o.key == "stale_removed.bin"));

        // 4. Verify for_each_gateway_object_page validation & empty-bucket branches
        assert_eq!(
            for_each_gateway_object_page(
                &GatewayListSource {
                    endpoint: String::new(),
                    access_key: String::new(),
                    secret_key: String::new(),
                    bucket: "b".into(),
                },
                |_| Ok(())
            )
            .unwrap_err(),
            "Not connected to an S3nomi gateway"
        );
        assert!(
            for_each_gateway_object_page(
                &GatewayListSource {
                    endpoint: "http://remote.insecure.example.com:8080".into(),
                    access_key: "ak".into(),
                    secret_key: "sk".into(),
                    bucket: "b".into(),
                },
                |_| Ok(())
            )
            .unwrap_err()
            .contains("not secure")
        );
        request_log.lock().unwrap().clear();
        assert!(
            for_each_gateway_object_page(
                &GatewayListSource {
                    endpoint: format!("http://{addr}"),
                    access_key: "ak".into(),
                    secret_key: "sk".into(),
                    bucket: "   ".into(),
                },
                |_| panic!("empty bucket must not emit pages")
            )
            .is_ok()
        );
        assert!(request_log.lock().unwrap().is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn test_server_orphan_cleanup_on_health_failure_and_set_spawned_server_replacement() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;

        // 0. Guard branches in collect_descendant_pids and single_pid_uses_run_dir
        assert!(collect_descendant_pids(0).is_empty());
        assert!(collect_descendant_pids(std::process::id()).is_empty());
        assert!(!pid_uses_run_dir(0, "/tmp/s3nomi_srv_test"));
        assert!(!pid_uses_run_dir(std::process::id(), "/tmp/s3nomi_srv_test"));
        assert!(!pid_uses_run_dir(1, "   "));

        // Verify pid_uses_run_dir detects descendant process holding run_dir when parent cmdline does not
        let wrapper_script = "/tmp/parent_wrapper_desc_test.sh";
        let unique_run_dir = "/tmp/desc_only_run_dir_tag_991";
        std::fs::write(
            wrapper_script,
            format!(
                "#!/bin/sh\nsh -c 'sleep 30 # {tag}' &\nwait\n",
                tag = unique_run_dir
            ),
        )
        .unwrap();
        std::fs::set_permissions(wrapper_script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut wrapper_child = std::process::Command::new(wrapper_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let wrapper_pid = wrapper_child.id();
        std::thread::spawn(move || {
            let _ = wrapper_child.wait();
        });
        for _ in 0..20 {
            if !collect_descendant_pids(wrapper_pid).is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(!single_pid_uses_run_dir(wrapper_pid, unique_run_dir));
        assert!(pid_uses_run_dir(wrapper_pid, unique_run_dir));
        assert_eq!(stop_local_s3nomi_gateway(wrapper_pid), Ok(true));
        assert!(!is_pid_alive(wrapper_pid));
        let _ = std::fs::remove_file(wrapper_script);

        // 1. Health-check failure must kill & reap both the spawned s3nomi child process
        //    AND any child/descendant processes (e.g. anvil / antnode) it spawned.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port_fail = listener.local_addr().unwrap().port();
        drop(listener);

        let daemon_pid_file = format!("/tmp/s3nomi_orphan_daemon_{}.pid", port_fail);
        let anvil_pid_file = format!("/tmp/s3nomi_orphan_anvil_{}.pid", port_fail);
        let _ = std::fs::remove_file(&daemon_pid_file);
        let _ = std::fs::remove_file(&anvil_pid_file);

        let mock_onboard = format!("/tmp/mock_onboard_orphan_{}.sh", port_fail);
        let mock_s3nomi_fail = format!("/tmp/mock_s3nomi_orphan_{}.sh", port_fail);

        std::fs::write(
            &mock_onboard,
            "#!/bin/sh\necho 'export AWS_ACCESS_KEY_ID=\"AK_ORPHAN\"'\necho 'export AWS_SECRET_ACCESS_KEY=\"SK_ORPHAN\"'\nexit 0\n",
        )
        .unwrap();
        // mock_s3nomi_fail spawns a child `sleep 60` process (simulating anvil/antnode)
        // and blocks without ever binding the HTTP metrics port.
        std::fs::write(
            &mock_s3nomi_fail,
            format!(
                "#!/bin/sh\n\
                 echo $$ > \"{daemon_pid}\"\n\
                 sleep 60 &\n\
                 ANVIL_PID=$!\n\
                 echo $ANVIL_PID > \"{anvil_pid}\"\n\
                 wait $ANVIL_PID\n",
                daemon_pid = daemon_pid_file,
                anvil_pid = anvil_pid_file,
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mock_onboard, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_s3nomi_fail, std::fs::Permissions::from_mode(0o755))
            .unwrap();

        std::env::set_var("ONBOARD_BIN", &mock_onboard);
        std::env::set_var("S3NOMI_BIN", &mock_s3nomi_fail);
        std::env::set_var("S3NOMI_HEALTH_RETRIES", "2");

        let res = start_local_s3nomi_gateway(port_fail, "orphan-tenant".into(), "orphan-bucket".into());

        std::env::remove_var("ONBOARD_BIN");
        std::env::remove_var("S3NOMI_BIN");
        std::env::remove_var("S3NOMI_HEALTH_RETRIES");
        let _ = std::fs::remove_file(&mock_onboard);
        let _ = std::fs::remove_file(&mock_s3nomi_fail);

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("failed health check"));

        let daemon_pid: u32 = std::fs::read_to_string(&daemon_pid_file)
            .expect("daemon pid file must be written")
            .trim()
            .parse()
            .unwrap();
        let anvil_pid: u32 = std::fs::read_to_string(&anvil_pid_file)
            .expect("anvil child pid file must be written")
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&daemon_pid_file);
        let _ = std::fs::remove_file(&anvil_pid_file);

        assert!(
            !is_pid_alive(daemon_pid),
            "spawned s3nomi daemon PID {daemon_pid} must be killed and reaped on health-check failure"
        );
        assert!(
            !is_pid_alive(anvil_pid),
            "spawned child (anvil) PID {anvil_pid} must not be orphaned on health-check failure"
        );
        let fail_run_dir = std::env::temp_dir().join(format!("s3nomi_srv_{}", port_fail));
        assert!(
            !fail_run_dir.join("server.pid").exists(),
            "stale server.pid must be removed on health-check failure"
        );
        let _ = std::fs::remove_dir_all(&fail_run_dir);

        // 2. S3nomiSession::set_spawned_server must stop previously tracked server when PID or port differs
        let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port1 = l1.local_addr().unwrap().port();
        drop(l1);
        let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        drop(l2);

        let dir1 = std::env::temp_dir().join(format!("s3nomi_srv_{}", port1));
        let dir2 = std::env::temp_dir().join(format!("s3nomi_srv_{}", port2));
        std::fs::create_dir_all(&dir1).unwrap();
        std::fs::create_dir_all(&dir2).unwrap();
        std::fs::write(dir1.join("s3nomi.db"), b"db1").unwrap();
        std::fs::write(dir2.join("s3nomi.db"), b"db2").unwrap();

        let spawn_dummy_daemon = |tag_dir: &std::path::Path| -> u32 {
            let mut child = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("sleep 60 # --db {}", tag_dir.display()))
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            pid
        };

        let pid1 = spawn_dummy_daemon(&dir1);
        assert!(is_pid_alive(pid1));

        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        let info1 = LocalServerInfo {
            pid: pid1,
            port: port1,
            endpoint: format!("http://127.0.0.1:{}", port1),
            tenant: "t1".into(),
            bucket: "b1".into(),
            access_key: "ak1".into(),
            secret_key: "sk1".into(),
            is_running: true,
            message: "srv1".into(),
        };
        session.set_spawned_server(Some(info1.clone()));
        assert!(is_pid_alive(pid1));

        // 2a. Setting identical (port1, pid1) must keep pid1 alive and dir1 intact
        session.set_spawned_server(Some(info1.clone()));
        assert!(is_pid_alive(pid1));
        assert!(dir1.exists());

        // 2b. Setting a new PID on the SAME port (port1, pid2) must stop pid1 while keeping pid2 alive and dir1 intact
        let pid2 = spawn_dummy_daemon(&dir1);
        assert!(is_pid_alive(pid2));
        let mut info1_respawned = info1.clone();
        info1_respawned.pid = pid2;
        session.set_spawned_server(Some(info1_respawned));
        assert!(!is_pid_alive(pid1), "previous PID {pid1} on same port must be stopped");
        assert!(is_pid_alive(pid2), "new PID {pid2} on same port must remain alive");
        assert!(dir1.exists(), "dir1 must be preserved when re-spawning on the same port");

        // 2c. Setting a server on a DIFFERENT port (port2, pid3) must shut down pid2 and clean up dir1
        let pid3 = spawn_dummy_daemon(&dir2);
        assert!(is_pid_alive(pid3));
        let info2 = LocalServerInfo {
            pid: pid3,
            port: port2,
            endpoint: format!("http://127.0.0.1:{}", port2),
            tenant: "t2".into(),
            bucket: "b2".into(),
            access_key: "ak2".into(),
            secret_key: "sk2".into(),
            is_running: true,
            message: "srv2".into(),
        };
        session.set_spawned_server(Some(info2));
        assert!(!is_pid_alive(pid2), "previous PID {pid2} on old port1 must be stopped");
        assert!(!dir1.exists(), "old port1 run directory must be cleaned up");
        assert!(is_pid_alive(pid3), "new PID {pid3} on port2 must remain alive");
        assert!(dir2.exists());

        // 2d. Setting None must shut down pid3 and clean up dir2
        session.set_spawned_server(None);
        assert!(!is_pid_alive(pid3), "PID {pid3} must be stopped when set_spawned_server(None) is called");
        assert!(!dir2.exists(), "port2 run directory must be cleaned up when set_spawned_server(None) is called");
        assert!(session.get_spawned_server().is_none());
    }

    #[test]
    #[cfg(unix)]
    fn test_stop_local_s3nomi_gateway_graceful_flush_polling_and_sigkill_escalation() {
        use std::os::unix::fs::PermissionsExt;
        use std::time::{Duration, Instant};

        // 1. Graceful SIGTERM shutdown taking > 250ms (400ms Fjall journal & spool flush):
        //    Verify stop_local_s3nomi_gateway polls kill -0 every 50ms without SIGKILLing mid-flush
        //    or interrupting the SIGTERM handler's flush subprocess.
        let flush_ready = format!("/tmp/s3nomi_fjall_flush_ready_{}.pid", std::process::id());
        let flush_marker = format!("/tmp/s3nomi_fjall_flush_marker_{}.txt", std::process::id());
        let flush_script = format!("/tmp/s3nomi_graceful_flush_{}.sh", std::process::id());
        let _ = std::fs::remove_file(&flush_ready);
        let _ = std::fs::remove_file(&flush_marker);
        let _ = std::fs::remove_file(&flush_script);

        std::fs::write(
            &flush_script,
            format!(
                "#!/bin/sh\n\
                 trap 'sleep 0.4 && printf \"FJALL_JOURNAL_AND_SPOOL_FLUSHED\" > \"{marker}\"; exit 0' TERM\n\
                 sleep 60 &\n\
                 CHILD_PID=$!\n\
                 echo $CHILD_PID > \"{ready}\"\n\
                 wait $CHILD_PID\n",
                marker = flush_marker,
                ready = flush_ready
            ),
        )
        .unwrap();
        std::fs::set_permissions(&flush_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut flush_child = std::process::Command::new(&flush_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let flush_pid = flush_child.id();
        std::thread::spawn(move || {
            let _ = flush_child.wait();
        });

        for _ in 0..50 {
            if let Ok(s) = std::fs::read_to_string(&flush_ready) {
                if s.trim().parse::<u32>().is_ok() {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_file(&flush_ready);
        assert!(is_pid_alive(flush_pid));

        let t_start = Instant::now();
        let stop_res = stop_local_s3nomi_gateway(flush_pid);
        let elapsed = t_start.elapsed();
        let _ = std::fs::remove_file(&flush_script);

        assert_eq!(stop_res, Ok(true));
        assert!(
            !is_pid_alive(flush_pid),
            "gracefully flushing daemon PID {flush_pid} must have exited"
        );
        assert!(
            elapsed >= Duration::from_millis(350),
            "stop_local_s3nomi_gateway must wait for the >250ms SIGTERM flush (elapsed: {:?})",
            elapsed
        );
        assert!(
            elapsed < Duration::from_millis(2500),
            "stop_local_s3nomi_gateway must return as soon as kill -0 polling detects exit without waiting full 3s (elapsed: {:?})",
            elapsed
        );
        let marker_contents = std::fs::read_to_string(&flush_marker)
            .expect("SIGTERM flush handler must complete writing Fjall journal marker without being SIGKILLed after 250ms");
        let _ = std::fs::remove_file(&flush_marker);
        assert_eq!(marker_contents, "FJALL_JOURNAL_AND_SPOOL_FLUSHED");

        // 2. Unresponsive daemon (and child) ignoring SIGTERM:
        //    Verify stop_local_s3nomi_gateway polls kill -0 every 50ms for the 3-second grace period
        //    before escalating to SIGKILL and reaping both parent and descendant processes.
        let stubborn_child_pid_file =
            format!("/tmp/s3nomi_stubborn_child_{}.pid", std::process::id());
        let stubborn_script = format!("/tmp/s3nomi_stubborn_{}.sh", std::process::id());
        let _ = std::fs::remove_file(&stubborn_child_pid_file);
        let _ = std::fs::remove_file(&stubborn_script);

        std::fs::write(
            &stubborn_script,
            format!(
                "#!/bin/sh\n\
                 trap '' TERM\n\
                 sh -c \"trap '' TERM; sleep 60\" &\n\
                 CHILD_PID=$!\n\
                 echo $CHILD_PID > \"{child_pid_file}\"\n\
                 while :; do sleep 1; done\n",
                child_pid_file = stubborn_child_pid_file
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stubborn_script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut stubborn_proc = std::process::Command::new(&stubborn_script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let stubborn_pid = stubborn_proc.id();
        std::thread::spawn(move || {
            let _ = stubborn_proc.wait();
        });

        let mut stubborn_child_pid = 0u32;
        for _ in 0..30 {
            if let Ok(s) = std::fs::read_to_string(&stubborn_child_pid_file) {
                if let Ok(p) = s.trim().parse::<u32>() {
                    if p > 0 {
                        stubborn_child_pid = p;
                        break;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(stubborn_child_pid > 0, "stubborn child PID must be recorded");
        assert!(is_pid_alive(stubborn_pid));
        assert!(is_pid_alive(stubborn_child_pid));

        let t_kill_start = Instant::now();
        let kill_res = stop_local_s3nomi_gateway(stubborn_pid);
        let kill_elapsed = t_kill_start.elapsed();
        let _ = std::fs::remove_file(&stubborn_script);
        let _ = std::fs::remove_file(&stubborn_child_pid_file);

        assert_eq!(kill_res, Ok(true));
        assert!(
            kill_elapsed >= Duration::from_millis(STOP_SERVER_GRACE_PERIOD_MS),
            "stop_local_s3nomi_gateway must poll for the full 3-second grace period before SIGKILL (elapsed: {:?})",
            kill_elapsed
        );
        assert!(
            !is_pid_alive(stubborn_pid),
            "stubborn daemon PID {stubborn_pid} must be terminated via SIGKILL after 3s grace period"
        );
        assert!(
            !is_pid_alive(stubborn_child_pid),
            "stubborn child PID {stubborn_child_pid} must be terminated via SIGKILL after 3s grace period"
        );
    }

    #[test]
    fn test_shared_s3_utils_consolidation_across_client_and_s3_client() {
        use crate::s3_utils;

        // 1. Hex & SHA-256 helpers shared between s3_utils and s3_client
        let sample = b"s3nomi-shared-utils-payload";
        assert_eq!(
            s3_utils::sha256_hex(sample),
            crate::s3_client::sha256_hex(sample)
        );
        assert_eq!(
            s3_utils::hex_encode([0xde, 0xad, 0xbe, 0xef]),
            crate::s3_client::hex_encode([0xde, 0xad, 0xbe, 0xef])
        );

        // 2. Bucket & object key validation and normalization shared between s3_utils, s3_client, and api::client
        for bucket in [
            "vault_primary",
            "b_test",
            "__batch__",
            "__system__",
            ".",
            "..",
            "bad/bucket",
            "",
        ] {
            assert_eq!(
                validate_bucket_name(bucket),
                s3_utils::validate_bucket_name(bucket)
            );
            assert_eq!(
                validate_bucket_name(bucket),
                crate::s3_client::validate_bucket_name(bucket)
            );
        }

        for key in [
            "  ///docs/report_v1.pdf  ",
            "folder/sub/",
            "../evil.txt",
            "folder/report..v2.txt",
            "folder/./dot.txt",
            "...",
            "bad\x7f.bin",
            "///",
        ] {
            assert_eq!(
                validate_object_key(key),
                s3_utils::validate_object_key(key)
            );
            assert_eq!(
                validate_object_key(key),
                crate::s3_client::validate_object_key(key)
            );
        }

        // 3. Folder prefix and datamap helpers shared between s3_utils and S3nomiSession
        for prefix in ["", "   ///  ", "  /archive/2026 ", "archive/2026/"] {
            assert_eq!(
                S3nomiSession::normalize_folder_prefix(prefix),
                s3_utils::normalize_folder_prefix(prefix)
            );
        }

        for dm in [
            "",
            "spooled",
            "autonomi://",
            "autonomi://{\"chunks\":[\"c1\"]}",
            "{\"chunks\":[\"c1\"]}",
            "enc:legacy",
            "raw:legacy",
            "autonomi://datamap/legacy",
            "autonomi://folder-marker/legacy",
        ] {
            assert_eq!(
                S3nomiSession::is_committed_datamap(dm),
                s3_utils::is_committed_datamap(dm)
            );
            assert_eq!(
                S3nomiSession::normalize_manifest_datamap(dm),
                s3_utils::normalize_manifest_datamap(dm)
            );
        }
    }

    #[test]
    fn test_s3nomi_server_alignment_full_lifecycle_and_validation_suite() {
        use std::collections::BTreeMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        // 1. Bucket & object key validation alignment with s3nomi gateway
        for valid_bucket in ["b_test", "vault_1", "primary-vault", "my.vault.2026"] {
            assert!(
                validate_bucket_name(valid_bucket).is_ok(),
                "Expected bucket '{valid_bucket}' to be valid"
            );
        }
        for invalid_bucket in ["__batch__", "__system__", ".", "..", "a..b", "bad/bucket", "bad\\bucket", ""] {
            assert!(
                validate_bucket_name(invalid_bucket).is_err(),
                "Expected bucket '{invalid_bucket}' to be rejected"
            );
        }

        for invalid_key in [
            "folder/report..v2.txt",
            "./dot_segment.txt",
            "folder/./dot_segment.txt",
            "...",
            ".",
            "..",
            "bad\x7fdel.txt",
            "bad\0null.txt",
        ] {
            assert!(
                validate_object_key(invalid_key).is_err(),
                "Expected object key '{invalid_key:?}' to be rejected"
            );
        }
        assert!(validate_object_key("folder/report_v2.txt").is_ok());

        // 2. Entropy alignment on 1..=35 byte Argon2id encrypted envelopes (len 45..=79) vs 70..=500 byte ASCII plaintexts
        for pt_len in [1usize, 8, 17, 29, 35] {
            let pt: Vec<u8> = (0..pt_len).map(|i| b'a' + (i % 26) as u8).collect();
            let mut p = crate::api::payload::S3nomiPayload::new(pt);
            assert!(!p.is_entropy_valid());
            p.encrypt_envelope("AlignmentVaultPass!2026").unwrap();
            assert_eq!(p.len(), pt_len + 44);
            assert!((45..=79).contains(&p.len()));
            let ent = p.compute_entropy();
            assert!(ent > 0.0 && ent < 7.9, "unexpected short envelope entropy: {ent}");
            assert!(p.is_entropy_valid());
        }
        let sample_ascii = b"The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA.\n";
        for ascii_len in [70usize, 140, 260, 500] {
            let buf: Vec<u8> = sample_ascii.iter().copied().cycle().take(ascii_len).collect();
            let p = crate::api::payload::S3nomiPayload::new(buf);
            let ent = p.compute_entropy();
            assert!(ent < 6.0, "ASCII plaintext entropy must be < 6.0, got {ent}");
            assert!(!p.is_entropy_valid());
        }

        // 3. Stateful s3nomi-aligned mock gateway exercising lazy bucket materialization,
        //    PutObject -> GET /_s3nomi/manifest/{bucket} batch datamap updates, delete_bucket cleanup,
        //    verify_and_connect auth + --metrics-token, and per-tenant quota parsing.
        let bucket_store: Arc<Mutex<BTreeMap<String, BTreeMap<String, Vec<u8>>>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        bucket_store
            .lock()
            .unwrap()
            .insert("b_test".to_string(), BTreeMap::new());
        let store_clone = Arc::clone(&bucket_store);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let req_lower = req.to_ascii_lowercase();
                let parts: Vec<&str> = first_line.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let method = parts[0];
                let raw_target = parts[1];
                let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

                let (status, content_type, body): (&str, &str, Vec<u8>) = if path == "/metrics" {
                    if req_lower.contains("authorization: bearer secret-metrics-token") {
                        let prom = concat!(
                            "s3nomi_spool_used_bytes 1024\n",
                            "s3nomi_spool_max_bytes 21474836480\n",
                            "s3nomi_pending_uploads 0\n",
                            "s3nomi_tenant_used_bytes{tenant_id=\"align-tenant\"} 65536\n",
                            "s3nomi_tenant_quota_bytes{tenant_id=\"align-tenant\"} 10737418240\n",
                            "s3nomi_tenant_monthly_used_bytes{tenant_id=\"align-tenant\"} 32768\n",
                            "s3nomi_tenant_monthly_quota_bytes{tenant_id=\"align-tenant\"} 5368709120\n",
                        );
                        ("200 OK", "text/plain", prom.as_bytes().to_vec())
                    } else {
                        ("401 Unauthorized", "text/plain", b"Unauthorized".to_vec())
                    }
                } else if !req_lower.contains("credential=ak_align/") {
                    (
                        "403 Forbidden",
                        "application/xml",
                        b"<Error><Code>InvalidAccessKeyId</Code></Error>".to_vec(),
                    )
                } else if method == "GET" && path == "/" {
                    let store = store_clone.lock().unwrap();
                    let mut xml = String::from("<ListAllMyBucketsResult><Buckets>");
                    for b in store.keys() {
                        xml.push_str(&format!("<Bucket><Name>{b}</Name></Bucket>"));
                    }
                    xml.push_str("<Bucket><Name>__batch__</Name></Bucket></Buckets></ListAllMyBucketsResult>");
                    ("200 OK", "application/xml", xml.into_bytes())
                } else if method == "GET" && path.starts_with("/_s3nomi/manifest/") {
                    let b = path.trim_start_matches("/_s3nomi/manifest/");
                    let store = store_clone.lock().unwrap();
                    let mut entries = Vec::new();
                    if let Some(objs) = store.get(b) {
                        for (idx, (k, v)) in objs.iter().enumerate() {
                            let offset = (idx as u64 + 1) * 32;
                            let flen = v.len() as u64;
                            entries.push(format!(
                                r#"{{"key":"{k}","size":{flen},"etag":"\"e-{idx}\"","datamap":"{{\"chunks\":[\"chunk_{idx}\"]}}","batch_offset":{offset},"file_length":{flen}}}"#
                            ));
                        }
                    }
                    let json = format!("[{}]", entries.join(","));
                    ("200 OK", "application/json", json.into_bytes())
                } else {
                    let trimmed = path.trim_start_matches('/');
                    if let Some((b, k)) = trimmed.split_once('/') {
                        let mut store = store_clone.lock().unwrap();
                        if method == "PUT" {
                            let body_bytes = buf[..n]
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|pos| buf[pos + 4..n].to_vec())
                                .unwrap_or_default();
                            store
                                .entry(b.to_string())
                                .or_default()
                                .insert(k.to_string(), body_bytes);
                            ("200 OK", "application/xml", Vec::new())
                        } else if method == "DELETE" {
                            if let Some(objs) = store.get_mut(b) {
                                objs.remove(k);
                            }
                            ("204 No Content", "application/xml", Vec::new())
                        } else {
                            ("404 Not Found", "application/xml", Vec::new())
                        }
                    } else {
                        let b = trimmed;
                        let store = store_clone.lock().unwrap();
                        if method == "GET" && query.contains("list-type=2") {
                            match store.get(b) {
                                None => (
                                    "404 Not Found",
                                    "application/xml",
                                    b"<Error><Code>NoSuchBucket</Code></Error>".to_vec(),
                                ),
                                Some(objs) => {
                                    let mut xml = String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                                    for (k, v) in objs {
                                        xml.push_str(&format!(
                                            "<Contents><Key>{k}</Key><Size>{}</Size><ETag>\"etag\"</ETag></Contents>",
                                            v.len()
                                        ));
                                    }
                                    xml.push_str("</ListBucketResult>");
                                    ("200 OK", "application/xml", xml.into_bytes())
                                }
                            }
                        } else {
                            (
                                "501 Not Implemented",
                                "application/xml",
                                b"<Error><Code>NotImplemented</Code></Error>".to_vec(),
                            )
                        }
                    }
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "align-tenant".into(),
            bucket: "b_test".into(),
            access_key: "AK_ALIGN".into(),
            secret_key: "SK_ALIGN".into(),
            passphrase: "AlignmentVaultPass!2026".into(),
        });

        // verify_and_connect succeeds when /metrics returns 401 (protected by --metrics-token)
        let st_unauth = session.verify_and_connect().unwrap();
        assert!(st_unauth.is_connected);
        assert!(st_unauth.message.contains("metrics telemetry restricted"));

        // Setting the metrics token retrieves full spool & per-tenant quota metrics
        session.set_metrics_token(Some("secret-metrics-token".into()));
        let st_auth = session.verify_and_connect().unwrap();
        assert!(st_auth.is_connected);
        assert_eq!(st_auth.spool_max_bytes, Some(21_474_836_480));
        assert_eq!(session.get_quota_info().total_bytes, 10_737_418_240);

        // Lazy bucket lifecycle: add_bucket("vault_1") -> 404 NoSuchBucket handled as empty -> PutObject materializes -> manifest resolves -> delete_bucket purges all objects
        assert!(session.add_bucket("vault_1".into()).unwrap());
        assert_eq!(session.current_bucket(), "vault_1");
        assert_eq!(session.sync_from_gateway().unwrap(), 0);
        assert!(session.list_objects().is_empty());

        let up1 = session
            .upload_object("doc_a.bin".into(), b"hello lazy bucket 1".to_vec())
            .unwrap();
        let up2 = session
            .upload_object("doc_b.bin".into(), b"hello lazy bucket 2222".to_vec())
            .unwrap();
        assert_eq!(up1.data_map, "spooled");
        assert_eq!(up2.data_map, "spooled");

        // Manifest poll updates both objects with autonomi://{DataMap JSON}, batch_offset, and file_length
        assert_eq!(session.update_pending_datamaps().unwrap(), 2);
        let objs = session.list_objects();
        assert_eq!(objs.len(), 2);
        for o in &objs {
            assert!(o.data_map.starts_with("autonomi://{\"chunks\":"));
            assert!(o.batch_offset > 0);
            assert!(o.file_length >= 44);
        }

        // delete_bucket deletes all objects in vault_1 on the server and switches back to b_test
        assert!(session.delete_bucket("vault_1".into()).unwrap());
        assert_eq!(session.current_bucket(), "b_test");
        assert!(
            bucket_store
                .lock()
                .unwrap()
                .get("vault_1")
                .map(|m| m.is_empty())
                .unwrap_or(true)
        );
    }

    #[test]
    fn test_remove_object_key_based_deletion_resists_concurrent_index_shifts() {
        let deleted_paths: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let deleted_clone = deleted_paths.clone();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if let Some(rest) = first_line.strip_prefix("DELETE ") {
                    let path = rest.split_whitespace().next().unwrap_or("").to_string();
                    deleted_clone.lock().unwrap().push(path);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "race-tenant".into(),
            bucket: "race-bucket".into(),
            access_key: "AK_RACE".into(),
            secret_key: "SK_RACE".into(),
            passphrase: "RaceVaultPassphrase!2026".into(),
        });

        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(0),
            ..GatewaySnapshot::default()
        });

        for (key, size) in [("alpha.bin", 100u64), ("beta_target.bin", 200), ("gamma.bin", 300)] {
            session.add_object(ObjectMetadata {
                key: key.into(),
                size_bytes: size,
                last_modified_epoch_ms: 1000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: size,
            });
        }
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        // Start a sync and mutate the object vector before remove_object executes:
        // remove alpha.bin (shifting beta_target.bin from index 1 to 0 and gamma.bin to 1)
        // and prepend a newly paged object.
        session.begin_object_sync();
        session.apply_object_page(vec![
            ObjectMetadata {
                key: "00_prepended.bin".into(),
                size_bytes: 50,
                last_modified_epoch_ms: 1001,
                data_map: "autonomi://{\"chunks\":[\"00\"]}".into(),
                batch_offset: 0,
                file_length: 50,
            },
            ObjectMetadata {
                key: "beta_target.bin".into(),
                size_bytes: 200,
                last_modified_epoch_ms: 1000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 200,
            },
            ObjectMetadata {
                key: "gamma.bin".into(),
                size_bytes: 300,
                last_modified_epoch_ms: 1000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 300,
            },
        ]);
        session.remove_local_objects(vec!["alpha.bin".into()]);
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Delete beta_target.bin by key (with leading slash normalization) and verify
        // gamma.bin and 00_prepended.bin are never touched.
        assert!(session.remove_object("/beta_target.bin".into()).unwrap());
        let remaining: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(remaining, vec!["gamma.bin", "00_prepended.bin"]);
        assert_eq!(session.get_quota_info().used_bytes, 350);
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        // Finishing the active sync must not resurrect beta_target.bin because remove_object
        // also pruned it from sync_seen_keys.
        session.finish_object_sync(true);
        let after_sync: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(after_sync, vec!["gamma.bin", "00_prepended.bin"]);

        // remove_object_by_key alias works identically and returns false once already removed.
        assert!(session.remove_object_by_key("gamma.bin".into()).unwrap());
        assert!(!session.remove_object_by_key("gamma.bin".into()).unwrap());
        assert_eq!(session.get_quota_info().used_bytes, 50);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        let paths = deleted_paths.lock().unwrap().clone();
        assert_eq!(
            paths,
            vec![
                "/race-bucket/beta_target.bin".to_string(),
                "/race-bucket/gamma.bin".to_string(),
            ]
        );
    }

    #[test]
    fn test_finish_object_sync_preserves_concurrent_uploads_and_adjusts_quota_on_prune() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            use std::io::{Read, Write};
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.starts_with("PUT ") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nETag: \"e-put\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "sync-tenant".into(),
            bucket: "sync-bucket".into(),
            access_key: "AK_SYNC".into(),
            secret_key: "SK_SYNC".into(),
            passphrase: "SyncVaultPassphrase!2026".into(),
        });

        // 1. Verify apply_gateway_snapshot with objects_listed: true adjusts quota when pruning stale objects
        session.apply_gateway_snapshot(GatewaySnapshot {
            tenant_used_bytes: Some(1_000),
            tenant_monthly_used_bytes: Some(1_000),
            tenant_quota_bytes: Some(10_000),
            tenant_monthly_quota_bytes: Some(10_000),
            ..GatewaySnapshot::default()
        });
        session.add_object(ObjectMetadata {
            key: "kept_snap.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
            batch_offset: 0,
            file_length: 400,
        });
        session.add_object(ObjectMetadata {
            key: "pruned_snap.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 1000,
            data_map: "autonomi://{\"chunks\":[\"p1\"]}".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_650);
        assert_eq!(session.get_quota_info().monthly_used_bytes, 1_650);

        session.apply_gateway_snapshot(GatewaySnapshot {
            objects: vec![ObjectMetadata {
                key: "kept_snap.bin".into(),
                size_bytes: 400,
                last_modified_epoch_ms: 1001,
                data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
                batch_offset: 0,
                file_length: 400,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_400);
        assert_eq!(session.get_quota_info().monthly_used_bytes, 1_400);

        // 2. Add a stale local object before starting a streamed sync, then complete
        //    upload_object, add_object, and create_folder while the sync is in flight.
        session.add_object(ObjectMetadata {
            key: "stale_before_sync.bin".into(),
            size_bytes: 300,
            last_modified_epoch_ms: 1002,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 300,
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_700);
        assert_eq!(session.get_quota_info().monthly_used_bytes, 1_700);

        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "kept_snap.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1003,
            data_map: "autonomi://{\"chunks\":[\"k1\"]}".into(),
            batch_offset: 0,
            file_length: 400,
        }]);

        // Concurrent single-file upload during active stream
        let uploaded = session
            .upload_object("/concurrent_single.bin".into(), b"concurrent payload".to_vec())
            .unwrap();
        assert_eq!(uploaded.key, "concurrent_single.bin");

        // Concurrent folder-worker object insertion during active stream
        session.add_object(ObjectMetadata {
            key: "/concurrent_folder/worker_part.bin".into(),
            size_bytes: 500,
            last_modified_epoch_ms: 1004,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 500,
        });

        // Concurrent folder creation during active stream
        assert!(session.create_folder("concurrent_created_dir".into()).unwrap());

        // Apply a second remote page and complete the streamed sync
        session.apply_object_page(vec![ObjectMetadata {
            key: "page2_remote.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1005,
            data_map: "autonomi://{\"chunks\":[\"p2\"]}".into(),
            batch_offset: 0,
            file_length: 100,
        }]);

        let final_len = session.finish_object_sync(true);
        assert_eq!(final_len, 5);

        let mut keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "concurrent_created_dir/".to_string(),
                "concurrent_folder/worker_part.bin".to_string(),
                "concurrent_single.bin".to_string(),
                "kept_snap.bin".to_string(),
                "page2_remote.bin".to_string(),
            ]
        );
        assert!(!keys.contains(&"stale_before_sync.bin".to_string()));

        // Quota must reflect the 300-byte reduction from pruning stale_before_sync.bin
        let expected_used = 1_400 + uploaded.size_bytes + 500;
        assert_eq!(session.get_quota_info().used_bytes, expected_used);
        assert_eq!(session.get_quota_info().monthly_used_bytes, expected_used);
    }

    #[test]
    fn test_overwriting_committed_object_with_spooled_upload_ignores_stale_manifest_datamap() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let manifest_phase = Arc::new(Mutex::new(1u8));
        let phase_clone = Arc::clone(&manifest_phase);
        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                log_clone.lock().unwrap().push(first_line.clone());

                let (status, headers, body): (&str, Vec<(&str, &str)>, Vec<u8>) =
                    if first_line.starts_with("PUT /overwrite-bucket/") {
                        // Fast-mode spooled PUT (no x-amz-meta-datamap header yet)
                        ("200 OK", vec![("etag", "\"e-v2-spooled\"")], Vec::new())
                    } else if first_line
                        .starts_with("GET /_s3nomi/manifest/overwrite-bucket?versions=true ")
                    {
                        let phase = *phase_clone.lock().unwrap();
                        let manifest = match phase {
                            // Phase 1: s3nomi versioned manifest while v2 is still spooled in disk_info:
                            // old v1 committed record has is_latest: false (shadowed by active spool),
                            // and we also include a synthetic unversioned/stale-size entry for folder_item.bin
                            // to verify both is_latest == Some(false) and overwritten_datamaps size/datamap guards.
                            1 => {
                                r#"[
                                {
                                    "key": "report.bin",
                                    "version_id": "v1",
                                    "is_latest": false,
                                    "size": 60,
                                    "etag": "\"e-v1\"",
                                    "datamap": "{\"chunks\":[\"v1-old-chunk\"]}",
                                    "batch_offset": 16,
                                    "file_length": 60,
                                    "created_at": "2026-11-11 00:00:00"
                                },
                                {
                                    "key": "folder_item.bin",
                                    "size": 100,
                                    "etag": "\"e-folder-v1\"",
                                    "datamap": "{\"chunks\":[\"folder-v1-old\"]}",
                                    "batch_offset": 32,
                                    "file_length": 100,
                                    "created_at": "2026-11-11 00:00:00"
                                }
                            ]"#
                            }
                            // Phase 2: s3nomi commits v2 to Autonomi (listed first with is_latest: true,
                            // followed by historical v1 with is_latest: false).
                            _ => {
                                r#"[
                                {
                                    "key": "report.bin",
                                    "version_id": "v2",
                                    "is_latest": true,
                                    "size": 74,
                                    "etag": "\"e-v2\"",
                                    "datamap": "{\"chunks\":[\"v2-new-chunk\"]}",
                                    "batch_offset": 128,
                                    "file_length": 74,
                                    "created_at": "2026-11-11 00:01:00"
                                },
                                {
                                    "key": "report.bin",
                                    "version_id": "v1",
                                    "is_latest": false,
                                    "size": 60,
                                    "etag": "\"e-v1\"",
                                    "datamap": "{\"chunks\":[\"v1-old-chunk\"]}",
                                    "batch_offset": 16,
                                    "file_length": 60,
                                    "created_at": "2026-11-11 00:00:00"
                                },
                                {
                                    "key": "folder_item.bin",
                                    "version_id": "fv2",
                                    "is_latest": true,
                                    "size": 240,
                                    "etag": "\"e-folder-v2\"",
                                    "datamap": "{\"chunks\":[\"folder-v2-new\"]}",
                                    "batch_offset": 256,
                                    "file_length": 240,
                                    "created_at": "2026-11-11 00:01:00"
                                }
                            ]"#
                            }
                        };
                        (
                            "200 OK",
                            vec![("content-type", "application/json")],
                            manifest.as_bytes().to_vec(),
                        )
                    } else {
                        ("404 Not Found", Vec::new(), Vec::new())
                    };

                let mut h_str = String::new();
                for (k, v) in headers {
                    h_str.push_str(&format!("{k}: {v}\r\n"));
                }
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{h_str}Connection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-overwrite".into(),
            bucket: "overwrite-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "OverwriteVaultPass!2026".into(),
        });

        // Seed initial committed objects (v1)
        session.apply_gateway_snapshot(GatewaySnapshot {
            pending_uploads: Some(0),
            ..GatewaySnapshot::default()
        });
        session.add_object(ObjectMetadata {
            key: "report.bin".into(),
            size_bytes: 60,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"v1-old-chunk\"]}".into(),
            batch_offset: 16,
            file_length: 60,
        });
        session.add_object(ObjectMetadata {
            key: "folder_item.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"folder-v1-old\"]}".into(),
            batch_offset: 32,
            file_length: 100,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // Overwrite report.bin via upload_object (30-byte plaintext -> 74-byte encrypted envelope)
        let v2_plain = b"012345678901234567890123456789".to_vec();
        let v2_obj = session
            .upload_object("report.bin".into(), v2_plain)
            .unwrap();
        assert_eq!(v2_obj.size_bytes, 74);
        assert_eq!(v2_obj.data_map, "spooled");
        assert_eq!(v2_obj.batch_offset, 0);
        assert_eq!(v2_obj.file_length, 74);

        // Overwrite folder_item.bin via add_object (as folder worker isolate does)
        session.add_object(ObjectMetadata {
            key: "folder_item.bin".into(),
            size_bytes: 240,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 240,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Phase 1 poll: manifest still returns old v1 committed records; neither spooled object
        // may be overwritten with the stale v1 datamap/offset/length.
        assert_eq!(session.update_pending_datamaps().unwrap(), 0);
        let objs_phase1 = session.list_objects();
        let rep_p1 = objs_phase1.iter().find(|o| o.key == "report.bin").unwrap();
        let fld_p1 = objs_phase1
            .iter()
            .find(|o| o.key == "folder_item.bin")
            .unwrap();
        assert_eq!(rep_p1.data_map, "spooled");
        assert_eq!(rep_p1.size_bytes, 74);
        assert_eq!(rep_p1.batch_offset, 0);
        assert_eq!(fld_p1.data_map, "spooled");
        assert_eq!(fld_p1.size_bytes, 240);
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Also verify apply_datamap_updates rejects an in-flight stale update captured before overwrite
        let stale_applied = session.apply_datamap_updates(vec![ObjectMetadata {
            key: "report.bin".into(),
            size_bytes: 60,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"v1-old-chunk\"]}".into(),
            batch_offset: 16,
            file_length: 60,
        }]);
        assert_eq!(stale_applied, 0);

        // Phase 2 poll: s3nomi commits v2 to Autonomi (with v1 still in version history as is_latest: false).
        // Both objects must transition to their new v2 autonomi:// datamaps and offsets, and never get
        // clobbered by the trailing v1 entry in the same manifest response.
        *manifest_phase.lock().unwrap() = 2;
        assert_eq!(session.update_pending_datamaps().unwrap(), 2);

        let objs_phase2 = session.list_objects();
        let rep_p2 = objs_phase2.iter().find(|o| o.key == "report.bin").unwrap();
        let fld_p2 = objs_phase2
            .iter()
            .find(|o| o.key == "folder_item.bin")
            .unwrap();
        assert_eq!(rep_p2.data_map, "autonomi://{\"chunks\":[\"v2-new-chunk\"]}");
        assert_eq!(rep_p2.batch_offset, 128);
        assert_eq!(rep_p2.file_length, 74);
        assert_eq!(fld_p2.data_map, "autonomi://{\"chunks\":[\"folder-v2-new\"]}");
        assert_eq!(fld_p2.batch_offset, 256);
        assert_eq!(fld_p2.file_length, 240);
        assert_eq!(session.get_quota_info().pending_uploads, 0);
    }

    #[test]
    fn test_delete_folder_remote_lists_and_deletes_unpaged_remote_prefix_objects() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let list_queries: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let list_clone = Arc::clone(&list_queries);
        let deleted_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let deleted_clone = Arc::clone(&deleted_paths);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();

                if let Some(rest) = first_line.strip_prefix("GET ") {
                    let target = rest.split_whitespace().next().unwrap_or("").to_string();
                    list_clone.lock().unwrap().push(target.clone());
                    let xml = if target.contains("continuation-token=page2-token") {
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>project/sub/unpaged_page2.bin</Key>
    <Size>300</Size>
  </Contents>
</ListBucketResult>"#
                    } else {
                        r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>page2-token</NextContinuationToken>
  <Contents>
    <Key>project/paged.bin</Key>
    <Size>100</Size>
  </Contents>
  <Contents>
    <Key>project/unpaged_page1.bin</Key>
    <Size>200</Size>
  </Contents>
  <Contents>
    <Key>other/keep.bin</Key>
    <Size>400</Size>
  </Contents>
</ListBucketResult>"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else if let Some(rest) = first_line.strip_prefix("DELETE ") {
                    let path = rest.split_whitespace().next().unwrap_or("").to_string();
                    deleted_clone.lock().unwrap().push(path);
                    let _ = stream.write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-folder".into(),
            bucket: "folder-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "FolderDeleteVaultPass!2026".into(),
        });

        // Only project/paged.bin and other/keep.bin are in local session.objects;
        // project/unpaged_page1.bin and project/sub/unpaged_page2.bin exist only on the remote gateway.
        session.add_object(ObjectMetadata {
            key: "project/paged.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        });
        session.add_object(ObjectMetadata {
            key: "other/keep.bin".into(),
            size_bytes: 400,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 400,
        });

        let removed_local = session.delete_folder("project".into()).unwrap();
        assert_eq!(removed_local, 1);

        let remaining: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(remaining, vec!["other/keep.bin".to_string()]);

        let queries = list_queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 2);
        assert!(queries[0].contains("prefix=project%2F"));
        assert!(queries[1].contains("prefix=project%2F"));
        assert!(queries[1].contains("continuation-token=page2-token"));

        let mut deleted = deleted_paths.lock().unwrap().clone();
        deleted.sort();
        assert_eq!(
            deleted,
            vec![
                "/folder-bucket/project/paged.bin".to_string(),
                "/folder-bucket/project/sub/unpaged_page2.bin".to_string(),
                "/folder-bucket/project/unpaged_page1.bin".to_string(),
            ]
        );
    }

    #[test]
    fn test_cross_bucket_in_flight_operations_do_not_pollute_switched_bucket() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let recorded_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let req_clone = Arc::clone(&recorded_requests);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }
                let fl = first_line.trim().to_string();
                req_clone.lock().unwrap().push(fl.clone());

                if fl.starts_with("PUT /") {
                    let resp = "HTTP/1.1 200 OK\r\netag: \"mock-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if fl.starts_with("DELETE /") {
                    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if fl.starts_with("GET /") && fl.contains("list-type=2") {
                    let xml = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(xml);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-cross".into(),
            bucket: "bucket-a".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "CrossBucketVaultPass!2026".into(),
        });

        // Seed bucket-a with initial objects
        session.add_object(ObjectMetadata {
            key: "shared_name.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        });
        session.add_object(ObjectMetadata {
            key: "alpha_batch.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });
        session.add_object(ObjectMetadata {
            key: "alpha_old_dir/nested.bin".into(),
            size_bytes: 300,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 300,
        });

        // Create and switch to bucket-b, and seed bucket-b with objects of the same keys
        assert!(session.add_bucket("bucket-b".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-b");
        session.add_object(ObjectMetadata {
            key: "shared_name.bin".into(),
            size_bytes: 555,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 555,
        });
        session.add_object(ObjectMetadata {
            key: "alpha_old_dir/nested.bin".into(),
            size_bytes: 777,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 777,
        });

        // While bucket-b is active, run in-flight uploads, folder creation, and deletions
        // that were initiated on bucket-a.
        let up_meta = session
            .upload_object_in_bucket(
                "alpha_uploaded.bin".into(),
                vec![10, 20, 30, 40],
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(up_meta.key, "alpha_uploaded.bin");

        let mut payload = crate::api::payload::S3nomiPayload::new(vec![99; 64]);
        session.encrypt_payload_envelope(&mut payload).unwrap();
        let payload_meta = session
            .upload_payload_in_bucket(
                "alpha_payload.bin".into(),
                &payload,
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(payload_meta.key, "alpha_payload.bin");

        assert!(session
            .create_folder_in_bucket("alpha_new_folder/".into(), Some("bucket-a".into()))
            .unwrap());

        session.add_object_in_bucket(
            ObjectMetadata {
                key: "alpha_worker_added.bin".into(),
                size_bytes: 128,
                last_modified_epoch_ms: 3_000,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 128,
            },
            Some("bucket-a".into()),
        );

        assert!(session
            .remove_object_in_bucket("shared_name.bin".into(), Some("bucket-a".into()))
            .unwrap());

        session
            .delete_remote_objects_in_bucket(
                vec!["alpha_batch.bin".into()],
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(
            session.remove_local_objects_in_bucket(
                vec!["alpha_batch.bin".into()],
                Some("bucket-a".into())
            ),
            1
        );

        assert_eq!(
            session
                .delete_folder_in_bucket("alpha_old_dir/".into(), Some("bucket-a".into()))
                .unwrap(),
            1
        );

        // Verify bucket-b was neither polluted by bucket-a uploads nor had its own matching keys deleted
        assert_eq!(session.current_bucket(), "bucket-b");
        let mut bucket_b_keys: Vec<(String, u64)> = session
            .list_objects()
            .into_iter()
            .map(|o| (o.key, o.size_bytes))
            .collect();
        bucket_b_keys.sort();
        assert_eq!(
            bucket_b_keys,
            vec![
                ("alpha_old_dir/nested.bin".to_string(), 777),
                ("shared_name.bin".to_string(), 555),
            ]
        );

        // Verify every remote S3 request targeted /bucket-a/ and never /bucket-b/
        let reqs = recorded_requests.lock().unwrap().clone();
        assert!(!reqs.is_empty());
        for r in &reqs {
            assert!(
                r.contains("/bucket-a/") || r.contains("/bucket-a?"),
                "Expected request to target /bucket-a, got: {r}"
            );
            assert!(
                !r.contains("/bucket-b"),
                "Unexpected cross-bucket request to /bucket-b: {r}"
            );
        }

        // Switch back to bucket-a and verify all bucket-a mutations were accurately recorded
        assert!(session.select_bucket("bucket-a".into()));
        let mut bucket_a_keys: Vec<String> = session
            .list_objects()
            .into_iter()
            .map(|o| o.key)
            .collect();
        bucket_a_keys.sort();
        assert_eq!(
            bucket_a_keys,
            vec![
                "alpha_new_folder/".to_string(),
                "alpha_payload.bin".to_string(),
                "alpha_uploaded.bin".to_string(),
                "alpha_worker_added.bin".to_string(),
            ]
        );
    }

    #[test]
    fn test_update_config_purges_cross_tenant_state_and_preserves_pre_derived_vault_key() {
        let mut cfg_a = sample_connected_config();
        cfg_a.tenant = "tenant-alpha".into();
        cfg_a.bucket = "alpha-bucket-1".into();
        cfg_a.access_key = "AKIA_ALPHA".into();
        cfg_a.secret_key = "SECRET_ALPHA".into();
        cfg_a.passphrase = "AlphaPassphrase!2026".into();

        let session = S3nomiSession::new(cfg_a.clone());

        // Populate tenant-alpha with multiple buckets, cached objects, deleted_buckets,
        // pending_uploads, spool telemetry, server quota, and an in-flight sync.
        session.add_object(ObjectMetadata {
            key: "alpha_file_1.bin".into(),
            size_bytes: 4_096,
            last_modified_epoch_ms: 1_000,
            data_map: "autonomi://{\"chunks\":[\"a1\"]}".into(),
            batch_offset: 0,
            file_length: 4_096,
        });
        assert!(session.add_bucket("alpha-bucket-2".into()).unwrap());
        session.add_object(ObjectMetadata {
            key: "alpha_file_2.bin".into(),
            size_bytes: 8_192,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 8_192,
        });
        assert!(session.add_bucket("shared-deleted-bucket".into()).unwrap());
        assert!(session.delete_bucket("shared-deleted-bucket".into()).unwrap());

        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["alpha-bucket-1".into(), "alpha-bucket-2".into()],
            objects: Vec::new(),
            objects_listed: false,
            datamap_updates: Vec::new(),
            tenant_used_bytes: Some(50_000),
            tenant_quota_bytes: Some(500_000),
            tenant_monthly_used_bytes: Some(25_000),
            tenant_monthly_quota_bytes: Some(250_000),
            pending_uploads: Some(4),
            spool_used_bytes: Some(16_384),
            spool_max_bytes: Some(1_048_576),
        });
        session.begin_object_sync();
        session.apply_object_page(vec![ObjectMetadata {
            key: "alpha_streamed.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 3_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 512,
        }]);

        let quota_alpha = session.get_quota_info();
        assert_eq!(quota_alpha.used_bytes, 50_000);
        assert_eq!(quota_alpha.total_bytes, 500_000);
        assert_eq!(quota_alpha.pending_uploads, 4);

        // 1. Switch to tenant-beta via update_config: all tenant-alpha buckets, objects,
        //    deleted_buckets, spool metrics, quota, and in-flight sync state must be cleared.
        let cfg_b = ConnectionConfig {
            endpoint: cfg_a.endpoint.clone(),
            tenant: "tenant-beta".into(),
            bucket: "beta-bucket".into(),
            access_key: "AKIA_BETA".into(),
            secret_key: "SECRET_BETA".into(),
            passphrase: "BetaPassphrase!2026".into(),
        };
        session.update_config(cfg_b);

        assert_eq!(session.current_bucket(), "beta-bucket");
        assert_eq!(session.list_buckets(), vec!["beta-bucket".to_string()]);
        assert!(session.list_objects().is_empty());

        let quota_beta = session.get_quota_info();
        assert_eq!(quota_beta.used_bytes, 0);
        assert_eq!(quota_beta.total_bytes, 100 * 1024 * 1024 * 1024);
        assert_eq!(quota_beta.monthly_used_bytes, 0);
        assert_eq!(quota_beta.monthly_total_bytes, 0);
        assert_eq!(quota_beta.pending_uploads, 0);

        // A bucket previously deleted under tenant-alpha ("shared-deleted-bucket") must NOT
        // be suppressed when tenant-beta's gateway snapshot includes it.
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["beta-bucket".into(), "shared-deleted-bucket".into()],
            ..GatewaySnapshot::default()
        });
        assert!(session
            .list_buckets()
            .contains(&"shared-deleted-bucket".to_string()));

        // Finishing the stale sync from tenant-alpha must be a no-op on tenant-beta.
        session.add_object(ObjectMetadata {
            key: "beta_keep.bin".into(),
            size_bytes: 256,
            last_modified_epoch_ms: 4_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 256,
        });
        assert_eq!(session.finish_object_sync(true), 1);
        assert_eq!(session.list_objects().len(), 1);

        // 2. Switching endpoint or access_key with an empty bucket clears current_bucket and buckets.
        session.update_config(ConnectionConfig {
            endpoint: "http://127.0.0.1:19999".into(),
            tenant: "tenant-beta".into(),
            bucket: "   ".into(),
            access_key: "AKIA_BETA".into(),
            secret_key: "SECRET_BETA".into(),
            passphrase: "BetaPassphrase!2026".into(),
        });
        assert_eq!(session.current_bucket(), "");
        assert!(session.list_buckets().is_empty());
        assert!(session.list_objects().is_empty());
        assert_eq!(session.get_config().bucket, "");

        // 3. Session initialized via with_derived_key (or set_derived_key) zeroes config.passphrase;
        //    subsequent update_config calls that keep tenant/endpoint/credentials intact must
        //    preserve the pre-derived 256-bit vault key instead of wiping it to None.
        let custom_key = [0x5Au8; 32];
        let keyed_session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: "http://127.0.0.1:8080".into(),
                tenant: "keyed-tenant".into(),
                bucket: "vault-1".into(),
                access_key: "AKIA_KEYED".into(),
                secret_key: "SECRET_KEYED".into(),
                passphrase: "WillBeZeroizedImmediately".into(),
            },
            custom_key,
        );
        assert!(keyed_session.has_vault_key());
        assert_eq!(keyed_session.get_config().passphrase, "");
        assert_eq!(keyed_session.derive_vault_key().unwrap(), custom_key);

        // Updating bucket via get_config() (where passphrase is "") must preserve custom_key.
        let mut updated_bucket_cfg = keyed_session.get_config();
        updated_bucket_cfg.bucket = "vault-2".into();
        keyed_session.update_config(updated_bucket_cfg);
        assert_eq!(keyed_session.current_bucket(), "vault-2");
        assert!(keyed_session.has_vault_key());
        assert_eq!(keyed_session.derive_vault_key().unwrap(), custom_key);

        // set_derived_key on a session that previously had a passphrase also zeroes config.passphrase
        // and preserves the new pre-derived key across same-tenant update_config calls.
        let second_key = [0xA5u8; 32];
        session.set_derived_key(second_key);
        assert_eq!(session.get_config().passphrase, "");
        let mut same_tenant_cfg = session.get_config();
        same_tenant_cfg.bucket = "rekeyed-bucket".into();
        session.update_config(same_tenant_cfg);
        assert!(session.has_vault_key());
        assert_eq!(session.derive_vault_key().unwrap(), second_key);

        // Changing tenant/endpoint/credentials with an empty passphrase must clear derived_key.
        let mut diff_tenant_cfg = keyed_session.get_config();
        diff_tenant_cfg.tenant = "other-tenant".into();
        keyed_session.update_config(diff_tenant_cfg);
        assert!(!keyed_session.has_vault_key());
        assert!(keyed_session.derive_vault_key().is_err());
    }

    #[test]
    fn test_pending_uploads_accounting_across_overwrites_folders_batch_deletes_and_restricted_metrics() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len: usize = 0;
                let mut is_sync_put = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("content-length:") {
                        content_len = rest.trim().parse().unwrap_or(0);
                    }
                    if lower.starts_with("x-s3nomi-sync:") && lower.contains("true") {
                        is_sync_put = true;
                    }
                }
                if content_len > 0 {
                    let mut body_buf = vec![0u8; content_len];
                    let _ = reader.read_exact(&mut body_buf);
                }
                let fl = first_line.trim();
                if fl.starts_with("PUT /") {
                    if is_sync_put {
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "etag: \"sync-etag\"\r\n",
                            "x-amz-meta-datamap: autonomi://{\"chunks\":[\"sync_commit_7_3\"]}\r\n",
                            "Content-Length: 0\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    } else {
                        let resp = "HTTP/1.1 200 OK\r\netag: \"fast-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                    }
                } else if fl.starts_with("DELETE /") {
                    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if fl.starts_with("GET /") && fl.contains("list-type=2") {
                    let xml = b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(xml);
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-pending-7-3".into(),
            bucket: "bucket-main".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "PendingAccountingVault!2026".into(),
        });

        // Phase 1: Restricted /metrics mode (`pending_uploads == None`) derives pending count
        // dynamically across all local state transitions and buckets.
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        assert!(session.create_folder("docs/".into()).unwrap());
        assert_eq!(session.get_quota_info().pending_uploads, 1);

        session.add_object(ObjectMetadata {
            key: "docs/a.bin".into(),
            size_bytes: 120,
            last_modified_epoch_ms: 1_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 120,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Phase 2: /metrics becomes available and reports authoritative baseline (2 pending).
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["bucket-main".into()],
            pending_uploads: Some(2),
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Fast-mode upload of `fast.bin` increments pending_uploads to 3.
        let fast_meta = session
            .upload_object("fast.bin".into(), vec![1, 2, 3, 4])
            .unwrap();
        assert_eq!(fast_meta.data_map, "spooled");
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        // Overwriting existing spooled `fast.bin` via Sync Mode (`upload_object_sync`)
        // commits immediately (`autonomi://...`) and MUST decrement pending_uploads back to 2.
        let sync_meta = session
            .upload_object_sync("fast.bin".into(), vec![5, 6, 7, 8, 9])
            .unwrap();
        assert!(sync_meta.data_map.starts_with("autonomi://"));
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Overwriting committed `fast.bin` with a spooled `add_object` increments pending_uploads to 3;
        // overwriting spooled with spooled leaves it at 3; overwriting spooled with committed decrements to 2.
        session.add_object(ObjectMetadata {
            key: "fast.bin".into(),
            size_bytes: 200,
            last_modified_epoch_ms: 2_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 200,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        session.add_object(ObjectMetadata {
            key: "fast.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 2_500,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 3);

        session.add_object(ObjectMetadata {
            key: "fast.bin".into(),
            size_bytes: 250,
            last_modified_epoch_ms: 3_000,
            data_map: "autonomi://{\"chunks\":[\"manual_commit\"]}".into(),
            batch_offset: 0,
            file_length: 250,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Add batch spooled objects and verify `remove_local_objects` decrements pending_uploads.
        session.add_object(ObjectMetadata {
            key: "batch_1.bin".into(),
            size_bytes: 64,
            last_modified_epoch_ms: 3_100,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 64,
        });
        session.add_object(ObjectMetadata {
            key: "batch_2.bin".into(),
            size_bytes: 64,
            last_modified_epoch_ms: 3_200,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 64,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 4);

        assert_eq!(
            session.remove_local_objects(vec![
                "batch_1.bin".into(),
                "batch_2.bin".into(),
                "fast.bin".into(), // committed object: removing it must not decrement pending_uploads
            ]),
            3
        );
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // `remove_local_folder` (and `delete_folder`) removes `docs/` and `docs/a.bin` (both spooled),
        // decrementing pending_uploads from 2 to 0.
        assert_eq!(session.remove_local_folder("docs/".into()), 2);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // `finish_object_sync(true)` pruning stale spooled objects must decrement pending_uploads.
        session.add_object(ObjectMetadata {
            key: "stale_spooled.bin".into(),
            size_bytes: 512,
            last_modified_epoch_ms: 4_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 512,
        });
        assert_eq!(session.get_quota_info().pending_uploads, 1);
        session.begin_object_sync();
        // Remote listing returns 0 objects, so `stale_spooled.bin` is pruned on finish.
        assert_eq!(session.finish_object_sync(true), 0);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // `delete_bucket` on a bucket containing uncommitted objects must decrement pending_uploads
        // whether the deleted bucket is active or inactive.
        assert!(session.add_bucket("bucket-temp".into()).unwrap());
        assert_eq!(session.current_bucket(), "bucket-temp");
        session.add_object(ObjectMetadata {
            key: "temp_1.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 5_000,
            data_map: "spooled".into(),
            batch_offset: 0,
            file_length: 100,
        });
        assert!(session.create_folder("temp_dir/".into()).unwrap());
        assert_eq!(session.get_quota_info().pending_uploads, 2);

        // Switch back to `bucket-main` so `bucket-temp` is in `bucket_objects`, then delete `bucket-temp`.
        assert!(session.select_bucket("bucket-main".into()));
        assert!(session.delete_bucket("bucket-temp".into()).unwrap());
        assert_eq!(session.get_quota_info().pending_uploads, 0);
    }

    #[test]
    fn test_object_keys_and_folders_preserve_leading_and_trailing_spaces_without_collision() {
        use std::collections::HashMap;
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let request_log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&request_log);
        let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let store_clone = Arc::clone(&store);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                let mut buf = vec![0u8; 16384];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_string();
                log_clone.lock().unwrap().push(first_line.clone());

                let parts: Vec<&str> = first_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let target = parts.get(1).copied().unwrap_or("");

                if method == "PUT" {
                    let body = if let Some(idx) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
                        buf[idx + 4..n].to_vec()
                    } else {
                        Vec::new()
                    };
                    let path_only = target.split('?').next().unwrap_or(target).to_string();
                    store_clone.lock().unwrap().insert(path_only, body);
                    let resp = "HTTP/1.1 200 OK\r\nETag: \"etag-space\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                } else if method == "GET" && target.starts_with("/_s3nomi/manifest/space-bucket") {
                    let manifest_json = br#"[
                        {"key":"report.txt","size":60,"etag":"\"e1\"","datamap":"{\"chunks\":[\"dm_exact\"]}","batch_offset":0,"file_length":60},
                        {"key":" report.txt","size":61,"etag":"\"e2\"","datamap":"{\"chunks\":[\"dm_leading\"]}","batch_offset":0,"file_length":61},
                        {"key":"report.txt ","size":62,"etag":"\"e3\"","datamap":"{\"chunks\":[\"dm_trailing\"]}","batch_offset":0,"file_length":62},
                        {"key":" report.txt ","size":63,"etag":"\"e4\"","datamap":"{\"chunks\":[\"dm_both\"]}","batch_offset":0,"file_length":63}
                    ]"#;
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        manifest_json.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(manifest_json);
                } else if method == "GET" && target.starts_with("/space-bucket?") {
                    // ListObjectsV2 for delete_folder(" spaced folder ")
                    let xml = if target.contains("prefix=%20spaced%20folder%20%2F") {
                        r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key> spaced folder /</Key><Size>0</Size></Contents><Contents><Key> spaced folder / item.bin </Key><Size>12</Size></Contents></ListBucketResult>"#
                    } else {
                        r#"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>"#
                    };
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        xml.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    let _ = stream.write_all(xml.as_bytes());
                } else if method == "GET" {
                    let path_only = target.split('?').next().unwrap_or(target);
                    if let Some(body) = store_clone.lock().unwrap().get(path_only).cloned() {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(&body);
                    } else {
                        let err = b"<Error><Code>NoSuchKey</Code></Error>";
                        let header = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            err.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(err);
                    }
                } else if method == "DELETE" {
                    let path_only = target.split('?').next().unwrap_or(target);
                    store_clone.lock().unwrap().remove(path_only);
                    let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes());
                }
                let _ = stream.flush();
            }
        });

        let mut session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://{addr}"),
            tenant: "t-space".into(),
            bucket: "space-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "SpacePreservationVault!2026".into(),
        });

        // 1. Upload 4 distinct keys that differ only by leading/trailing spaces (plus optional leading '/')
        session
            .upload_object("report.txt".into(), b"payload-exact".to_vec())
            .unwrap();
        session
            .upload_object(" report.txt".into(), b"payload-leading".to_vec())
            .unwrap();
        session
            .upload_object("report.txt ".into(), b"payload-trailing".to_vec())
            .unwrap();
        session
            .upload_object("/// report.txt ".into(), b"payload-both".to_vec())
            .unwrap();

        assert_eq!(session.list_objects().len(), 4);

        // 2. Poll manifest and verify each spaced key receives its own distinct datamap
        let updated = session.update_pending_datamaps().unwrap();
        assert_eq!(updated, 4);
        let objs = session.list_objects();
        assert_eq!(
            objs.iter().find(|o| o.key == "report.txt").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_exact\"]}"
        );
        assert_eq!(
            objs.iter().find(|o| o.key == " report.txt").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_leading\"]}"
        );
        assert_eq!(
            objs.iter().find(|o| o.key == "report.txt ").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_trailing\"]}"
        );
        assert_eq!(
            objs.iter().find(|o| o.key == " report.txt ").unwrap().data_map,
            "autonomi://{\"chunks\":[\"dm_both\"]}"
        );

        // 3. Download each key and verify zero cross-key collision
        assert_eq!(
            session
                .download_object_to_payload("report.txt".into())
                .unwrap()
                .into_bytes(),
            b"payload-exact"
        );
        assert_eq!(
            session
                .download_object_to_payload(" report.txt".into())
                .unwrap()
                .into_bytes(),
            b"payload-leading"
        );
        assert_eq!(
            session
                .download_object_to_payload("report.txt ".into())
                .unwrap()
                .into_bytes(),
            b"payload-trailing"
        );
        assert_eq!(
            session
                .download_object_to_payload(" report.txt ".into())
                .unwrap()
                .into_bytes(),
            b"payload-both"
        );

        // 4. Deleting `" report.txt "` must ONLY delete `/space-bucket/%20report.txt%20`
        //    and MUST NOT delete `"report.txt"`, `" report.txt"`, or `"report.txt "`.
        assert!(session.remove_object(" report.txt ".into()).unwrap());
        let remaining_keys: Vec<String> = session.list_objects().into_iter().map(|o| o.key).collect();
        assert_eq!(remaining_keys.len(), 3);
        assert!(remaining_keys.contains(&"report.txt".to_string()));
        assert!(remaining_keys.contains(&" report.txt".to_string()));
        assert!(remaining_keys.contains(&"report.txt ".to_string()));
        assert!(!remaining_keys.contains(&" report.txt ".to_string()));

        // `"report.txt"` is still intact on the server and downloadable!
        assert_eq!(
            session
                .download_object_to_payload("report.txt".into())
                .unwrap()
                .into_bytes(),
            b"payload-exact"
        );

        // 5. Folder creation and remote/local deletion preserve leading/trailing spaces in folder names
        assert!(session.create_folder(" spaced folder /".into()).unwrap());
        assert!(session.create_folder("spaced folder/".into()).unwrap());
        let removed_local = session
            .delete_folder(" spaced folder ".into())
            .unwrap();
        assert_eq!(removed_local, 1);
        // Unspaced `"spaced folder/"` must remain untouched in local state!
        assert!(session
            .list_objects()
            .iter()
            .any(|o| o.key == "spaced folder/"));
        assert!(!session
            .list_objects()
            .iter()
            .any(|o| o.key.starts_with(" spaced folder /")));

        let logged = request_log.lock().unwrap().clone();
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/report.txt ")));
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/%20report.txt ")));
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/report.txt%20 ")));
        assert!(logged.iter().any(|l| l.starts_with("PUT /space-bucket/%20report.txt%20 ")));
        assert!(logged.iter().any(|l| l.starts_with("DELETE /space-bucket/%20report.txt%20 ")));
        assert!(!logged.iter().any(|l| l.starts_with("DELETE /space-bucket/report.txt ")));
        assert!(logged.iter().any(|l| l.starts_with("DELETE /space-bucket/%20spaced%20folder%20/%20item.bin%20 ")));
    }

    #[test]
    fn test_add_objects_batch_upserts_in_linear_time_and_tracks_quota_pending_and_sync() {
        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: "http://127.0.0.1:9".into(),
            tenant: "t-batch".into(),
            bucket: "batch-bucket".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            passphrase: "BatchPassphrase!2026".into(),
        });

        // Seed baseline server quota/pending telemetry
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["batch-bucket".into(), "other-bucket".into()],
            objects: vec![],
            objects_listed: false,
            datamap_updates: vec![],
            tenant_used_bytes: Some(1_000),
            tenant_quota_bytes: Some(100_000),
            tenant_monthly_used_bytes: Some(1_000),
            tenant_monthly_quota_bytes: Some(100_000),
            pending_uploads: Some(0),
            spool_used_bytes: Some(0),
            spool_max_bytes: Some(100_000),
        });

        // 1. Empty / slash-only batch is a no-op
        session.add_objects_batch(vec![
            ObjectMetadata {
                key: "".into(),
                size_bytes: 500,
                last_modified_epoch_ms: 1,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 500,
            },
            ObjectMetadata {
                key: "///".into(),
                size_bytes: 500,
                last_modified_epoch_ms: 1,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 500,
            },
        ]);
        assert!(session.list_objects().is_empty());
        assert_eq!(session.get_quota_info().used_bytes, 1_000);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        // 2. Seed an existing committed object and start an object sync
        session.add_object(ObjectMetadata {
            key: "dir/existing.bin".into(),
            size_bytes: 100,
            last_modified_epoch_ms: 10,
            data_map: "autonomi://{\"chunks\":[\"old_committed\"]}".into(),
            batch_offset: 0,
            file_length: 100,
        });
        assert_eq!(session.get_quota_info().used_bytes, 1_100);
        assert_eq!(session.get_quota_info().pending_uploads, 0);

        session.begin_object_sync();

        // 3. Batch upsert during active sync:
        //    - Overwrites `dir/existing.bin` (committed -> spooled, size 100 -> 250)
        //    - Inserts `dir/intra_flip.bin` as committed then overwrites it with spooled in the same batch
        //    - Inserts `dir/intra_commit.bin` as spooled then overwrites it with committed in the same batch
        //    - Inserts `///dir/new_spooled.bin` (leading slashes normalized)
        session.add_objects_batch(vec![
            ObjectMetadata {
                key: "dir/existing.bin".into(),
                size_bytes: 250,
                last_modified_epoch_ms: 20,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 250,
            },
            ObjectMetadata {
                key: "dir/intra_flip.bin".into(),
                size_bytes: 50,
                last_modified_epoch_ms: 21,
                data_map: "autonomi://{\"chunks\":[\"flip_v1\"]}".into(),
                batch_offset: 0,
                file_length: 50,
            },
            ObjectMetadata {
                key: "dir/intra_flip.bin".into(),
                size_bytes: 80,
                last_modified_epoch_ms: 22,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 80,
            },
            ObjectMetadata {
                key: "dir/intra_commit.bin".into(),
                size_bytes: 60,
                last_modified_epoch_ms: 23,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 60,
            },
            ObjectMetadata {
                key: "dir/intra_commit.bin".into(),
                size_bytes: 70,
                last_modified_epoch_ms: 24,
                data_map: "autonomi://{\"chunks\":[\"commit_v2\"]}".into(),
                batch_offset: 0,
                file_length: 70,
            },
            ObjectMetadata {
                key: "///dir/new_spooled.bin".into(),
                size_bytes: 100,
                last_modified_epoch_ms: 25,
                data_map: "spooled".into(),
                batch_offset: 0,
                file_length: 100,
            },
        ]);

        // Finish sync: all 4 keys added via add_objects_batch must be retained in sync_seen_keys
        assert_eq!(session.finish_object_sync(true), 4);
        // Total local size = 250 + 80 + 70 + 100 = 500 -> server baseline 1_000 + 500 = 1_500
        // Pending spooled = existing.bin + intra_flip.bin + new_spooled.bin = 3
        let quota = session.get_quota_info();
        assert_eq!(quota.used_bytes, 1_500);
        assert_eq!(quota.pending_uploads, 3);

        // Verify overwritten_datamaps recorded both `dir/existing.bin` and `dir/intra_flip.bin`,
        // and cleared `dir/intra_commit.bin`
        {
            let inner = session.read_inner();
            assert_eq!(
                inner
                    .overwritten_datamaps
                    .get(&("batch-bucket".into(), "dir/existing.bin".into()))
                    .map(String::as_str),
                Some("autonomi://{\"chunks\":[\"old_committed\"]}")
            );
            assert_eq!(
                inner
                    .overwritten_datamaps
                    .get(&("batch-bucket".into(), "dir/intra_flip.bin".into()))
                    .map(String::as_str),
                Some("autonomi://{\"chunks\":[\"flip_v1\"]}")
            );
            assert!(!inner
                .overwritten_datamaps
                .contains_key(&("batch-bucket".into(), "dir/intra_commit.bin".into())));
        }

        // 4. Cross-bucket batch insertion into `other-bucket`
        session.add_objects_batch_in_bucket(
            vec![
                ObjectMetadata {
                    key: "other/a.bin".into(),
                    size_bytes: 200,
                    last_modified_epoch_ms: 30,
                    data_map: "spooled".into(),
                    batch_offset: 0,
                    file_length: 200,
                },
                ObjectMetadata {
                    key: "other/b.bin".into(),
                    size_bytes: 300,
                    last_modified_epoch_ms: 31,
                    data_map: "autonomi://{\"chunks\":[\"other_b\"]}".into(),
                    batch_offset: 0,
                    file_length: 300,
                },
            ],
            Some("other-bucket".into()),
        );
        // Active bucket (`batch-bucket`) still has 4 objects, while multi-bucket quota/pending includes `other-bucket`
        assert_eq!(session.list_objects().len(), 4);
        let quota_after_other = session.get_quota_info();
        assert_eq!(quota_after_other.used_bytes, 2_000);
        assert_eq!(quota_after_other.pending_uploads, 4);

        session.select_bucket("other-bucket".into());
        assert_eq!(session.list_objects().len(), 2);
    }

    #[test]
    fn test_cross_bucket_download_isolation_and_worker_empty_object_list_download() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let passphrase = "CrossBucketDownloadPass!2026";
        let raw_bucket_a = b"Bucket A authentic secret payload bytes";
        let raw_bucket_b = b"Bucket B DIFFERENT secret payload bytes";

        let mut enc_a = crate::api::payload::S3nomiPayload::new(raw_bucket_a.to_vec());
        enc_a.encrypt_envelope(passphrase).unwrap();
        let bytes_a = enc_a.into_bytes();
        let bytes_a_len = bytes_a.len() as u64;

        let mut enc_b = crate::api::payload::S3nomiPayload::new(raw_bucket_b.to_vec());
        enc_b.encrypt_envelope(passphrase).unwrap();
        let bytes_b = enc_b.into_bytes();
        let bytes_b_len = bytes_b.len() as u64;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let body = if first_line.starts_with("GET /bucket-a/") {
                    Some(&bytes_a[..])
                } else if first_line.starts_with("GET /bucket-b/") {
                    Some(&bytes_b[..])
                } else {
                    None
                };
                match body {
                    Some(b) => {
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = stream.write_all(header.as_bytes());
                        let _ = stream.write_all(b);
                    }
                    None => {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                }
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "bucket-a".to_string();
        cfg.passphrase = passphrase.to_string();
        let session = S3nomiSession::new(cfg.clone());

        // Populate same-named object in both bucket-a and bucket-b, then switch active bucket to bucket-b.
        session.add_object_in_bucket(
            ObjectMetadata {
                key: "shared/report.bin".into(),
                size_bytes: bytes_a_len,
                last_modified_epoch_ms: 100,
                data_map: "autonomi://{\"chunks\":[\"a\"]}".into(),
                batch_offset: 0,
                file_length: bytes_a_len,
            },
            Some("bucket-a".into()),
        );
        session.add_object_in_bucket(
            ObjectMetadata {
                key: "shared/report.bin".into(),
                size_bytes: bytes_b_len,
                last_modified_epoch_ms: 200,
                data_map: "autonomi://{\"chunks\":[\"b\"]}".into(),
                batch_offset: 0,
                file_length: bytes_b_len,
            },
            Some("bucket-b".into()),
        );
        session.select_bucket("bucket-b".into());
        assert_eq!(session.current_bucket(), "bucket-b");

        // 1. Explicit bucket-a download while active bucket is bucket-b must fetch & decrypt bucket-a's object.
        let payload_a = session
            .download_object_to_payload_in_bucket("shared/report.bin".into(), Some("bucket-a".into()))
            .unwrap();
        assert_eq!(payload_a.get_data(), raw_bucket_a);

        // 2. download_object_to_path_in_bucket with explicit bucket-a while active bucket is bucket-b.
        let temp_dir = std::env::temp_dir().join(format!("s3nomi_cross_bucket_dl_{port}"));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let target_a = temp_dir.join("from_bucket_a.bin");
        let saved_a = session
            .download_object_to_path_in_bucket(
                "shared/report.bin".into(),
                target_a.to_string_lossy().to_string(),
                false,
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(std::fs::read(&saved_a).unwrap(), raw_bucket_a);

        // 3. download_object_to_downloads_folder_in_bucket with explicit bucket-a while active bucket is bucket-b.
        let dl_saved = session
            .download_object_to_downloads_folder_in_bucket(
                "shared/report.bin".into(),
                Some("bucket-a".into()),
            )
            .unwrap();
        assert_eq!(std::fs::read(&dl_saved).unwrap(), raw_bucket_a);
        let _ = std::fs::remove_file(&dl_saved);

        // 4. Worker session constructed via with_derived_key has an empty local `inner.objects` list,
        //    yet must still be able to download remote objects from the gateway.
        let derived_key = session.derive_vault_key().unwrap();
        let worker_session = S3nomiSession::with_derived_key(cfg, derived_key);
        assert!(worker_session.list_objects().is_empty());

        let worker_payload = worker_session
            .download_object_to_payload("shared/report.bin".into())
            .unwrap();
        assert_eq!(worker_payload.get_data(), raw_bucket_a);

        let target_worker = temp_dir.join("from_worker_session.bin");
        let saved_worker = worker_session
            .download_object_to_path_in_bucket(
                "shared/report.bin".into(),
                target_worker.to_string_lossy().to_string(),
                false,
                Some("bucket-b".into()),
            )
            .unwrap();
        assert_eq!(std::fs::read(&saved_worker).unwrap(), raw_bucket_b);

        let _ = std::fs::remove_dir_all(&temp_dir);
        server_thread.join().unwrap();
    }

    #[test]
    fn test_concurrent_download_to_downloads_folder_and_cancel_active_transfers() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let passphrase = "concurrent-downloads-passphrase";
        let raw_data = b"concurrent-single-file-download-payload".to_vec();
        let mut enc_payload = crate::api::payload::S3nomiPayload::new(raw_data.clone());
        enc_payload.encrypt_envelope(passphrase).unwrap();
        let enc_bytes = enc_payload.get_data().to_vec();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let get_requests = Arc::new(AtomicUsize::new(0));
        let get_requests_srv = get_requests.clone();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf);
                get_requests_srv.fetch_add(1, Ordering::SeqCst);
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
                    enc_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&enc_bytes);
                let _ = stream.flush();
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "dl-race-bucket".to_string();
        cfg.passphrase = passphrase.to_string();
        let session = Arc::new(S3nomiSession::new(cfg.clone()));

        let unique_key = format!("nested/race_report_{port}.bin");
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let s = session.clone();
            let b = barrier.clone();
            let k = unique_key.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.download_object_to_downloads_folder(k)
            }));
        }

        let mut saved_paths = Vec::new();
        for h in handles {
            let path = h
                .join()
                .unwrap()
                .expect("concurrent download_object_to_downloads_folder must retry candidate name on AlreadyExists");
            assert_eq!(std::fs::read(&path).unwrap(), raw_data);
            saved_paths.push(path);
        }

        // All 4 threads must have written distinct files and issued exactly 4 HTTP GET requests (no re-downloads on collision).
        let unique_paths: std::collections::HashSet<String> =
            saved_paths.iter().cloned().collect();
        assert_eq!(unique_paths.len(), 4);
        assert_eq!(get_requests.load(Ordering::SeqCst), 4);

        for p in &saved_paths {
            let _ = std::fs::remove_file(p);
        }

        // Verify cancel_active_transfers cancels worker sessions sharing the endpoint and resets the main session.
        let derived_key = session.derive_vault_key().unwrap();
        let worker_session = S3nomiSession::with_derived_key(cfg, derived_key);
        assert!(!session.is_transfer_cancelled());
        assert!(!worker_session.is_transfer_cancelled());

        session.cancel_active_transfers();
        assert!(
            worker_session.is_transfer_cancelled(),
            "Worker session on the same endpoint must observe cancellation when main session cancels active transfers"
        );
        assert!(
            !session.is_transfer_cancelled(),
            "Main session must immediately reset its own cancel flag for subsequent operations"
        );

        server_thread.join().unwrap();
    }

    #[test]
    fn test_datamaps_and_list_objects_in_bucket_survive_active_bucket_switch() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("GET /_s3nomi/manifest/bucket-alpha") {
                        let resp = "HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    } else {
                        assert!(
                            req.starts_with("HEAD /bucket-alpha/pending.rs "),
                            "Expected HEAD request scoped to bucket-alpha, got: {req}"
                        );
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Length: 128\r\n",
                            "x-amz-meta-datamap: autonomi://confirmed-alpha-datamap\r\n",
                            "x-amz-meta-batch-offset: 64\r\n",
                            "x-amz-meta-file-length: 128\r\n",
                            "Connection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                }
            }
        });

        let mut cfg = sample_valid_config();
        cfg.endpoint = format!("http://127.0.0.1:{port}");
        cfg.bucket = "bucket-alpha".to_string();
        let session = S3nomiSession::new(cfg);

        session.add_object_in_bucket(
            ObjectMetadata {
                key: "pending.rs".to_string(),
                size_bytes: 128,
                last_modified_epoch_ms: 1700000000000,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 0,
            },
            Some("bucket-alpha".to_string()),
        );
        session.add_object_in_bucket(
            ObjectMetadata {
                key: "pending.rs".to_string(),
                size_bytes: 256,
                last_modified_epoch_ms: 1700000000000,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 0,
            },
            Some("bucket-beta".to_string()),
        );

        // Switch active bucket to bucket-beta before fetching/applying datamaps for bucket-alpha
        session.select_bucket("bucket-beta".to_string());
        assert_eq!(session.current_bucket(), "bucket-beta");

        let alpha_objs = session.list_objects_in_bucket(Some("bucket-alpha".to_string()));
        assert_eq!(alpha_objs.len(), 1);
        assert_eq!(alpha_objs[0].size_bytes, 128);

        let updates = session.fetch_pending_datamaps_in_bucket(Some("bucket-alpha".to_string()));
        assert_eq!(updates.len(), 1);
        assert_eq!(
            updates[0].data_map,
            "autonomi://confirmed-alpha-datamap"
        );
        assert_eq!(updates[0].batch_offset, 64);
        assert_eq!(updates[0].file_length, 128);

        let updated_count = session
            .apply_datamap_updates_in_bucket(updates.clone(), Some("bucket-alpha".to_string()));
        assert_eq!(updated_count, 1);

        // Verify bucket-alpha was updated while bucket-beta remained untouched
        let alpha_after = session.list_objects_in_bucket(Some("bucket-alpha".to_string()));
        assert_eq!(
            alpha_after[0].data_map,
            "autonomi://confirmed-alpha-datamap"
        );
        let beta_after = session.list_objects_in_bucket(Some("bucket-beta".to_string()));
        assert_eq!(beta_after[0].data_map, "spooled");

        // Verify applying updates to a deleted/non-existent bucket does not resurrect it
        let ghost_updated = session
            .apply_datamap_updates_in_bucket(updates, Some("deleted-bucket".to_string()));
        assert_eq!(ghost_updated, 0);
        assert!(!session.list_buckets().contains(&"deleted-bucket".to_string()));

        server_thread.join().unwrap();
    }

    #[test]
    fn test_secure_server_dir_permissions_symlink_rejection_and_atomic_download_overwrite() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let temp_dir = std::env::temp_dir();

        // 1. Atomic overwrite in write_downloaded_payload_to_path replaces inode via rename
        //    without truncating an already-open reader's file descriptor in-place.
        let atomic_dir = temp_dir.join(format!("s3nomi_atomic_dl_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&atomic_dir);
        std::fs::create_dir_all(&atomic_dir).expect("create atomic_dir");
        let target_file = atomic_dir.join("document.bin");
        let initial_bytes = b"Initial important file content before overwrite";
        std::fs::write(&target_file, initial_bytes).expect("write initial file");

        let mut open_reader = std::fs::File::open(&target_file).expect("open existing file");
        let new_bytes = b"Replacement payload written atomically via sibling temp rename!";
        let written_path = S3nomiSession::write_downloaded_payload_to_path(
            new_bytes,
            &target_file.to_string_lossy(),
            true,
        )
        .expect("atomic overwrite should succeed");
        assert_eq!(
            std::fs::read(&written_path).expect("read replaced file"),
            new_bytes
        );

        // Because overwrite used temp-file + rename instead of in-place set_len(0),
        // the previously opened file descriptor still reads the intact original bytes!
        #[cfg(unix)]
        {
            use std::io::Read;
            let mut old_fd_contents = Vec::new();
            open_reader
                .read_to_end(&mut old_fd_contents)
                .expect("read from old fd");
            assert_eq!(old_fd_contents, initial_bytes);
        }
        drop(open_reader);
        let _ = std::fs::remove_dir_all(&atomic_dir);

        // 2. Secure server directory & file helpers enforce 0700 / 0600 and reject symlinks
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sec_dir = temp_dir.join(format!("s3nomi_sec_dir_test_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&sec_dir);
            ensure_secure_server_dir(&sec_dir).expect("ensure_secure_server_dir");
            let dir_mode = std::fs::symlink_metadata(&sec_dir)
                .expect("stat sec_dir")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "Server directory must have 0700 permissions");

            let cred_path = sec_dir.join("credentials.env");
            write_secure_server_file(&cred_path, b"export AWS_ACCESS_KEY_ID=\"AK\"\n")
                .expect("write_secure_server_file");
            let file_mode = std::fs::symlink_metadata(&cred_path)
                .expect("stat cred_path")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "credentials.env must have 0600 permissions");

            // Symlinked credentials.env must be rejected on write and read
            let victim_file = sec_dir.join("victim.txt");
            std::fs::write(&victim_file, b"untouched").expect("write victim");
            let _ = std::fs::remove_file(&cred_path);
            std::os::unix::fs::symlink(&victim_file, &cred_path).expect("symlink cred_path");
            assert!(
                write_secure_server_file(&cred_path, b"overwrite").is_err(),
                "write_secure_server_file must reject symlink"
            );
            assert!(
                read_secure_server_file_to_string(&cred_path).is_err(),
                "read_secure_server_file_to_string must reject symlink"
            );
            assert_eq!(std::fs::read(&victim_file).unwrap(), b"untouched");
            let _ = std::fs::remove_dir_all(&sec_dir);

            // Symlinked /tmp/s3nomi_srv_{port} must be rejected by start_local_s3nomi_gateway
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let srv_link = temp_dir.join(format!("s3nomi_srv_{port}"));
            let target_dir = temp_dir.join(format!("s3nomi_srv_target_{port}"));
            let _ = std::fs::remove_file(&srv_link);
            let _ = std::fs::remove_dir_all(&srv_link);
            let _ = std::fs::remove_dir_all(&target_dir);
            std::fs::create_dir_all(&target_dir).unwrap();
            std::os::unix::fs::symlink(&target_dir, &srv_link).unwrap();

            let sym_err = start_local_s3nomi_gateway(
                port,
                "test-tenant".to_string(),
                "test-bucket".to_string(),
            )
            .expect_err("symlinked s3nomi_srv_{port} must be rejected");
            assert!(
                sym_err.contains("symlink"),
                "Expected symlink rejection error, got: {sym_err}"
            );
            let _ = std::fs::remove_file(&srv_link);
            let _ = std::fs::remove_dir_all(&target_dir);
        }
    }

    #[test]
    fn test_lazy_argon2id_session_key_derivation_and_caching() {
        // 1. S3nomiSession::new defers Argon2id derivation (no UI-thread blocking on construction)
        let mut cfg = sample_connected_config();
        cfg.passphrase = "DeferredVaultPassphrase!2026".to_string();
        let session = S3nomiSession::new(cfg.clone());
        assert!(
            session.has_vault_key(),
            "has_vault_key() must report true when passphrase is configured"
        );
        assert!(
            !session.is_derived_key_cached(),
            "S3nomiSession::new must defer Argon2id derivation until first vault key use"
        );

        // 2. derive_vault_key() derives once and caches the 32-byte key in the session
        let k1 = session
            .derive_vault_key()
            .expect("derive_vault_key should derive and cache key");
        assert!(session.is_derived_key_cached());
        assert_eq!(
            k1,
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
                "DeferredVaultPassphrase!2026"
            )
        );

        // 3. update_config with the SAME passphrase preserves the cached key without re-deriving
        let mut same_pass_cfg = cfg.clone();
        same_pass_cfg.bucket = "updated-bucket".to_string();
        session.update_config(same_pass_cfg);
        assert!(
            session.is_derived_key_cached(),
            "update_config with unchanged passphrase must preserve cached derived_key"
        );
        assert_eq!(session.derive_vault_key().unwrap(), k1);

        // 4. update_config with a DIFFERENT passphrase invalidates the cache lazily (without running Argon2id synchronously)
        let mut new_pass_cfg = cfg.clone();
        new_pass_cfg.passphrase = "RotatedVaultPassphrase#2027".to_string();
        session.update_config(new_pass_cfg);
        assert!(session.has_vault_key());
        assert!(
            !session.is_derived_key_cached(),
            "update_config with new passphrase must defer Argon2id until verify_and_connect or derive_vault_key"
        );

        // 5. verify_and_connect pre-warms and caches the derived key on the worker thread
        let status = session
            .verify_and_connect()
            .expect("verify_and_connect should succeed and pre-warm derived_key");
        assert!(status.is_connected);
        assert!(
            session.is_derived_key_cached(),
            "verify_and_connect must pre-warm and cache derived_key"
        );
        let k2 = session.derive_vault_key().unwrap();
        assert_ne!(k1, k2);
        assert_eq!(
            k2,
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase(
                "RotatedVaultPassphrase#2027"
            )
        );

        // 6. Clearing passphrase invalidates vault key
        let mut empty_pass_cfg = cfg;
        empty_pass_cfg.passphrase.clear();
        session.update_config(empty_pass_cfg);
        assert!(!session.has_vault_key());
        assert!(!session.is_derived_key_cached());
        assert!(session.derive_vault_key().is_err());
    }

    #[test]
    fn test_validate_endpoint_rejects_wasm_ctl_rpc_uris() {
        for bad_uri in [
            "wasm-ctl://reset",
            "wasm-ctl://timeout/on",
            "wasm-ctl://timeout/off",
            "wasm-ctl://vfs/delete/secret",
            "wasm-ctl://vfs/symlink/a?target=b",
        ] {
            let err = validate_endpoint(bad_uri)
                .expect_err("validate_endpoint must reject wasm-ctl:// test RPC URIs");
            assert!(
                err.contains("http://") || err.contains("https://"),
                "Unexpected error for {bad_uri}: {err}"
            );
            assert!(!is_endpoint_secure(bad_uri));
        }
    }

    #[test]
    fn test_metrics_token_health_check_and_roundtrip_bucket_switch_sync_isolation() {
        // 1. is_local_s3nomi_running recognizes a token-protected s3nomi /metrics endpoint
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            use std::io::{Read, Write};
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let body = b"# Unauthorized: Invalid or missing metrics token\n";
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            }
        });
        assert!(
            is_local_s3nomi_running(port),
            "is_local_s3nomi_running must detect live s3nomi gateway even when /metrics requires a bearer token"
        );
        let _ = handle.join();

        // 2. Round-trip bucket switch (A -> B -> A) mid-sync must poison the sync and never prune A
        let obj = |k: &str, ts: i64| ObjectMetadata {
            key: k.into(),
            size_bytes: 10,
            last_modified_epoch_ms: ts,
            data_map: "autonomi://{\"c\":1}".into(),
            batch_offset: 0,
            file_length: 10,
        };
        let mut cfg = sample_valid_config();
        cfg.bucket = "bucket-a".to_string();
        let session = S3nomiSession::new(cfg);
        session.add_bucket("bucket-b".to_string()).unwrap();
        session.select_bucket("bucket-a".to_string());
        session.add_object(obj("keep-a1", 1));
        session.add_object(obj("keep-a2", 2));
        assert_eq!(session.list_objects().len(), 2);

        session.begin_object_sync();
        session.select_bucket("bucket-b".to_string());
        // Page arriving while on bucket-b is ignored
        assert_eq!(session.apply_object_page(vec![obj("keep-a1", 1)]), 0);
        // Switching back to bucket-a before finish_object_sync must still ignore stale pages and skip pruning
        session.select_bucket("bucket-a".to_string());
        assert_eq!(session.apply_object_page(vec![obj("keep-a1", 1)]), 2);
        assert_eq!(session.finish_object_sync(true), 2);
        assert_eq!(session.list_objects().len(), 2);

        // 3. apply_gateway_snapshot mid-sync records snapshot keys into sync_seen_keys
        session.begin_object_sync();
        session.apply_object_page(vec![obj("keep-a1", 1), obj("keep-a2", 2)]);
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["bucket-a".to_string(), "bucket-b".to_string()],
            objects: vec![obj("keep-a1", 1), obj("keep-a2", 2), obj("from-snapshot", 3)],
            objects_listed: true,
            datamap_updates: Vec::new(),
            ..GatewaySnapshot::default()
        });
        assert_eq!(session.finish_object_sync(true), 3);
        assert!(session.list_objects().iter().any(|o| o.key == "from-snapshot"));

        // 4. start_local_s3nomi_gateway rejects invalid tenant names with shell metacharacters
        let bad_tenant_err = start_local_s3nomi_gateway(
            port,
            "bad\"$(id)\"".to_string(),
            "valid-bucket".to_string(),
        )
        .unwrap_err();
        assert!(
            bad_tenant_err.contains("Tenant name"),
            "Expected tenant validation error, got: {bad_tenant_err}"
        );
    }

    #[test]
    fn test_missing_last_modified_preserves_existing_timestamp_and_manifest_prefers_is_latest_true() {
        let mut cfg = sample_valid_config();
        cfg.bucket = "bucket-ts".to_string();
        let session = S3nomiSession::new(cfg);

        session.add_object(ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1_700_000_005_000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
        });

        // A ListObjectsV2 page without <LastModified> (0) and same size must NOT clobber 1_700_000_005_000
        session.apply_object_page(vec![ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 0,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
        }]);
        assert_eq!(
            session.list_objects()[0].last_modified_epoch_ms,
            1_700_000_005_000
        );

        // A snapshot without <LastModified> (0) and same size must also preserve 1_700_000_005_000
        session.apply_gateway_snapshot(GatewaySnapshot {
            buckets: vec!["bucket-ts".to_string()],
            objects: vec![ObjectMetadata {
                key: "doc.bin".to_string(),
                size_bytes: 128,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 128,
            }],
            objects_listed: true,
            ..GatewaySnapshot::default()
        });
        assert_eq!(
            session.list_objects()[0].last_modified_epoch_ms,
            1_700_000_005_000
        );

        // Manifest returning an unflagged version before `is_latest: Some(true)` selects `is_latest: Some(true)`
        let manifest_json = r#"[
            {"key":"doc.bin","size":128,"etag":"\"e-old\"","datamap":"{\"chunks\":[\"old\"]}","batch_offset":1,"file_length":128,"is_latest":null},
            {"key":"doc.bin","size":128,"etag":"\"e-new\"","datamap":"{\"chunks\":[\"latest\"]}","batch_offset":64,"file_length":128,"is_latest":true}
        ]"#;
        let (ep, _tx) = crate::s3_client::tests::spawn_mock_s3_server(vec![(
            200,
            vec![("content-type", "application/json")],
            manifest_json.as_bytes().to_vec(),
        )]);
        let mut live_cfg = sample_valid_config();
        live_cfg.endpoint = ep;
        live_cfg.bucket = "bucket-ts".to_string();
        session.update_config(live_cfg);
        session.add_object(ObjectMetadata {
            key: "doc.bin".to_string(),
            size_bytes: 128,
            last_modified_epoch_ms: 1_700_000_005_000,
            data_map: "spooled".to_string(),
            batch_offset: 0,
            file_length: 128,
        });

        let updates = session.fetch_pending_datamaps();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].data_map, "autonomi://{\"chunks\":[\"latest\"]}");
        assert_eq!(updates[0].batch_offset, 64);

        // Cancelled session skips manifest/HEAD network calls immediately
        session.cancel_active_transfers();
        assert!(session.fetch_pending_datamaps().is_empty());
    }
}



