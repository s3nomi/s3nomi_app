use crate::api::client::metrics::{ConnectionStatus, StorageQuotaInfo};
use crate::utc_time::{self, UtcDateTime};
use std::cmp::Ordering;

/// UTC `(year, month)` calendar-month key used to detect `s3nomi` gateway
/// `s3nomi_tenant_monthly_used_bytes` resets across month boundaries (`32.9`).
type UtcMonthKey = (i32, u8);

/// Default unsynced tenant quota (`100 GiB`, matching `s3nomi-onboard` default).
pub const DEFAULT_REMOTE_QUOTA_BYTES: u64 = 100 * 1024 * 1024 * 1024;

/// Default unsynced local-sandbox quota (`20 GiB`, matching `--quota-gb 20` in `start_local_s3nomi_gateway`).
pub const DEFAULT_LOCAL_SERVER_QUOTA_BYTES: u64 = 20 * 1024 * 1024 * 1024;

/// Tracks authoritative gateway `/metrics` & `ListBuckets` quota telemetry alongside optimistic
/// local byte/pending-upload adjustments (`30.11`).
#[derive(Clone, Debug)]
pub struct QuotaTracker {
    total_quota_bytes: u64,
    server_quota_synced: bool,
    tenant_used_bytes: Option<u64>,
    monthly_used_bytes: Option<u64>,
    monthly_quota_bytes: Option<u64>,
    pending_uploads: Option<u64>,
    spool_used_bytes: Option<u64>,
    spool_max_bytes: Option<u64>,
    /// UTC `(year, month)` of the last authoritative `tenant_monthly_used_bytes`
    /// baseline applied from `/metrics` or a gateway snapshot (`32.9`).
    monthly_baseline_month: Option<UtcMonthKey>,
    /// Clock-injectable seam (epoch millis) for deterministic month-boundary tests.
    clock: fn() -> i64,
}

impl Default for QuotaTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaTracker {
    pub const fn new() -> Self {
        Self {
            total_quota_bytes: DEFAULT_REMOTE_QUOTA_BYTES,
            server_quota_synced: false,
            tenant_used_bytes: None,
            monthly_used_bytes: None,
            monthly_quota_bytes: None,
            pending_uploads: None,
            spool_used_bytes: None,
            spool_max_bytes: None,
            monthly_baseline_month: None,
            clock: utc_time::now_unix_millis,
        }
    }

    /// Overrides the UTC clock source (epoch millis) for deterministic
    /// month-boundary rollover tests (`32.9`).
    pub fn with_clock(mut self, clock: fn() -> i64) -> Self {
        self.clock = clock;
        self
    }

    /// In-place variant of [`Self::with_clock`] for rebinding an existing
    /// tracker's clock without resetting its state (`32.9` tests).
    pub fn set_clock(&mut self, clock: fn() -> i64) {
        self.clock = clock;
    }

    fn current_utc_month_key(&self) -> UtcMonthKey {
        let now = UtcDateTime::from_unix_millis((self.clock)());
        (now.year, now.month)
    }

    /// Whether the authoritative `monthly_used_bytes` baseline belongs to a UTC
    /// month strictly older than the current clock month (gateway resets
    /// `s3nomi_tenant_monthly_used_bytes` to `0` at each rollover).
    fn monthly_baseline_is_stale(&self) -> bool {
        match self.monthly_baseline_month {
            Some(baseline) => baseline < self.current_utc_month_key(),
            None => false,
        }
    }

    pub const fn default_unsynced_quota_bytes(matches_spawned_local_server: bool) -> u64 {
        if matches_spawned_local_server {
            DEFAULT_LOCAL_SERVER_QUOTA_BYTES
        } else {
            DEFAULT_REMOTE_QUOTA_BYTES
        }
    }

    pub const fn total_quota_bytes(&self) -> u64 {
        self.total_quota_bytes
    }

    pub const fn is_server_quota_synced(&self) -> bool {
        self.server_quota_synced
    }

    pub const fn tenant_used_bytes(&self) -> Option<u64> {
        self.tenant_used_bytes
    }

    /// Authoristic-ish read of the monthly counter (`32.14`): when the stamped
    /// baseline belongs to a strictly older UTC month than the current clock,
    /// the gateway has already reset `s3nomi_tenant_monthly_used_bytes` to `0`,
    /// so this read reports `0` (never the inflated previous-month value)
    /// until the next authoritative `/metrics` sync.
    pub fn monthly_used_bytes(&self) -> Option<u64> {
        if self.monthly_baseline_is_stale() {
            return Some(0);
        }
        self.monthly_used_bytes
    }

    pub const fn monthly_quota_bytes(&self) -> Option<u64> {
        self.monthly_quota_bytes
    }

    pub const fn pending_uploads(&self) -> Option<u64> {
        self.pending_uploads
    }

    pub const fn spool_used_bytes(&self) -> Option<u64> {
        self.spool_used_bytes
    }

    pub const fn spool_max_bytes(&self) -> Option<u64> {
        self.spool_max_bytes
    }

    pub fn on_spawned_server_attached(&mut self) {
        if !self.server_quota_synced {
            self.total_quota_bytes = DEFAULT_LOCAL_SERVER_QUOTA_BYTES;
        }
    }

    pub fn reset(&mut self, matches_spawned_local_server: bool) {
        self.server_quota_synced = false;
        self.total_quota_bytes = Self::default_unsynced_quota_bytes(matches_spawned_local_server);
        self.tenant_used_bytes = None;
        self.monthly_used_bytes = None;
        self.monthly_quota_bytes = None;
        self.pending_uploads = None;
        self.spool_used_bytes = None;
        self.spool_max_bytes = None;
        self.monthly_baseline_month = None;
    }

    pub fn apply_metrics_status(
        &mut self,
        status: &ConnectionStatus,
        matches_spawned_local_server: bool,
    ) {
        if let Some(quota) = status.tenant_quota_bytes.filter(|&q| q > 0) {
            self.total_quota_bytes = quota;
            self.server_quota_synced = true;
        } else {
            self.server_quota_synced = false;
            self.total_quota_bytes =
                Self::default_unsynced_quota_bytes(matches_spawned_local_server);
        }
        self.tenant_used_bytes = status.tenant_used_bytes;
        self.monthly_used_bytes = status.tenant_monthly_used_bytes;
        self.monthly_baseline_month = status
            .tenant_monthly_used_bytes
            .map(|_| self.current_utc_month_key());
        self.monthly_quota_bytes = status.tenant_monthly_quota_bytes;
        self.pending_uploads = status.pending_uploads;
        self.spool_used_bytes = status.spool_used_bytes;
        self.spool_max_bytes = status.spool_max_bytes;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_snapshot_telemetry(
        &mut self,
        tenant_quota_bytes: Option<u64>,
        tenant_used_bytes: Option<u64>,
        tenant_monthly_used_bytes: Option<u64>,
        tenant_monthly_quota_bytes: Option<u64>,
        pending_uploads: Option<u64>,
        spool_used_bytes: Option<u64>,
        spool_max_bytes: Option<u64>,
    ) {
        if let Some(quota) = tenant_quota_bytes.filter(|&q| q > 0) {
            self.total_quota_bytes = quota;
            self.server_quota_synced = true;
        }
        if let Some(used) = tenant_used_bytes {
            self.tenant_used_bytes = Some(used);
        }
        if let Some(monthly_used) = tenant_monthly_used_bytes {
            self.monthly_used_bytes = Some(monthly_used);
            self.monthly_baseline_month = Some(self.current_utc_month_key());
        }
        if let Some(monthly_quota) = tenant_monthly_quota_bytes {
            self.monthly_quota_bytes = Some(monthly_quota);
        }
        if let Some(pending) = pending_uploads {
            self.pending_uploads = Some(pending);
        }
        if let Some(spool_used) = spool_used_bytes {
            self.spool_used_bytes = Some(spool_used);
        }
        if let Some(spool_max) = spool_max_bytes {
            self.spool_max_bytes = Some(spool_max);
        }
    }

    pub fn adjust_local_quota_delta(&mut self, before_local: u64, after_local: u64) {
        if after_local > before_local {
            let added = after_local - before_local;
            if let Some(used) = self.tenant_used_bytes {
                self.tenant_used_bytes = Some(used.saturating_add(added));
            }
            // UTC month rollover (`32.9`): the gateway resets
            // `s3nomi_tenant_monthly_used_bytes` to `0` at each calendar-month
            // boundary, so a stale previous-month baseline must roll to `0`
            // before accumulating this month's optimistic local deltas.
            if self.monthly_baseline_is_stale() {
                self.monthly_used_bytes = Some(0);
                self.monthly_baseline_month = Some(self.current_utc_month_key());
            }
            if let Some(monthly) = self.monthly_used_bytes {
                self.monthly_used_bytes = Some(monthly.saturating_add(added));
            }
        } else if before_local > after_local {
            let removed = before_local - after_local;
            if let Some(used) = self.tenant_used_bytes {
                self.tenant_used_bytes = Some(used.saturating_sub(removed));
            }
        }
    }

    pub fn adjust_local_pending_delta(&mut self, before_pending: u64, after_pending: u64) {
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

    pub fn raise_pending_floor(&mut self, counted_pending: u64) {
        if let Some(p) = self.pending_uploads {
            if counted_pending > p {
                self.pending_uploads = Some(counted_pending);
            }
        }
    }

    pub fn reconcile_resolved_unverified_pending(
        &mut self,
        before_pending: u64,
        after_pending: u64,
        resolved_unverified_count: u64,
        all_buckets_tracked: bool,
        unverified_remaining_len: usize,
        actual_total_pending: u64,
    ) {
        if resolved_unverified_count == 0 {
            return;
        }
        if all_buckets_tracked && unverified_remaining_len == 0 {
            if let Some(p) = self.pending_uploads {
                self.pending_uploads = Some(p.min(actual_total_pending));
            }
        } else if all_buckets_tracked || before_pending <= after_pending {
            let counted_plus_unverified =
                after_pending.saturating_add(unverified_remaining_len as u64);
            if let Some(p) = self.pending_uploads {
                if p > counted_plus_unverified {
                    let dec = (p - counted_plus_unverified).min(resolved_unverified_count);
                    self.pending_uploads = Some(p.saturating_sub(dec));
                }
            }
        }
    }

    pub fn compute_quota_info(
        &self,
        local_used_bytes: u64,
        local_all_pending: u64,
        local_counted_pending: u64,
    ) -> StorageQuotaInfo {
        let total_used = self
            .tenant_used_bytes
            .map(|u| u.max(local_used_bytes))
            .unwrap_or(local_used_bytes);
        let total_pending = self
            .pending_uploads
            .map(|p| p.max(local_counted_pending))
            .unwrap_or(local_all_pending);
        // Quota reads observing a newer UTC month than the last `/metrics`
        // baseline report the rolled-over gateway counter as `0` until the next
        // authoritative sync (`32.9`; non-mutating read path).
        let effective_monthly_used = if self.monthly_baseline_is_stale() {
            0
        } else {
            self.monthly_used_bytes.unwrap_or(0)
        };
        calculate_tenant_quota_info(
            total_used,
            self.total_quota_bytes,
            effective_monthly_used,
            self.monthly_quota_bytes.unwrap_or(0),
            total_pending,
        )
    }
}

pub(crate) fn extract_metric_labels_and_val<'a>(
    line: &'a str,
    prefix: &str,
) -> Option<(Option<&'a str>, u64)> {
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

pub(crate) fn extract_metric_val(line: &str, prefix: &str) -> Option<u64> {
    extract_metric_labels_and_val(line, prefix).map(|(_, val)| val)
}

pub(crate) fn parse_prometheus_labels(labels: &str) -> Option<Vec<(String, String)>> {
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

pub(crate) fn extract_tenant_metric_bytes(
    body: &str,
    metric_prefix: &str,
    tenant_id: &str,
) -> Option<u64> {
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

pub(crate) fn extract_tenant_quota_bytes(body: &str, tenant_id: &str) -> Option<u64> {
    extract_tenant_metric_bytes(body, "s3nomi_tenant_quota_bytes", tenant_id)
}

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

pub fn format_bytes_display(bytes: u64) -> String {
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

pub fn calculate_tenant_quota_info(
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
        used_display: format_bytes_display(used_bytes),
        total_display: format_bytes_display(total_bytes),
        ratio,
        monthly_used_bytes,
        monthly_total_bytes,
        monthly_used_display: format_bytes_display(monthly_used_bytes),
        monthly_total_display: format_bytes_display(monthly_total_bytes),
        monthly_ratio,
        pending_uploads,
    }
}
