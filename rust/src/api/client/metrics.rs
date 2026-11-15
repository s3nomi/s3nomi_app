#![allow(unused_imports)]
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
use super::*;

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

pub(super) fn extract_metric_labels_and_val<'a>(line: &'a str, prefix: &str) -> Option<(Option<&'a str>, u64)> {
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

pub(super) fn extract_metric_val(line: &str, prefix: &str) -> Option<u64> {
    extract_metric_labels_and_val(line, prefix).map(|(_, val)| val)
}

pub(super) fn parse_prometheus_labels(labels: &str) -> Option<Vec<(String, String)>> {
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

pub(super) fn extract_tenant_metric_bytes(body: &str, metric_prefix: &str, tenant_id: &str) -> Option<u64> {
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
            } else {
                if let Some(lbl_str) = labels {
                    if parse_prometheus_labels(lbl_str).is_none() {
                        continue;
                    }
                }
                unlabeled_count += 1;
                if fallback_val.is_none() {
                    fallback_val = Some(val);
                }
            }
        }
    }

    if unlabeled_count == 1 {
        fallback_val
    } else {
        None
    }
}

pub(super) fn extract_tenant_quota_bytes(body: &str, tenant_id: &str) -> Option<u64> {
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

