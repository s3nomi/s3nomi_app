use super::retry::{
    extract_transport_security_error_for_endpoint, read_bounded_body_checked, RetryDecision,
    DEFAULT_METRICS_TIMEOUT,
};
use super::{select_shared_client_with_strict_pq_for_endpoint, S3HttpClient};
use crate::api::client::config::{MaintenanceWindowState, MaintenanceWindowStatus};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_utils::{
    ensure_endpoint_secure_transport, sanitize_diagnostic_single_line_text,
    sanitize_wire_error_text,
};
use crate::utc_time::{parse_rfc3339_to_epoch_millis, UtcDateTime};
use http::header::{HeaderMap, HeaderValue, CACHE_CONTROL};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

/// Passive HTTP response header carrying active or all-clear scheduled maintenance state.
pub const MAINTENANCE_HEADER: &str = "x-s3nomi-maintenance";

/// Maximum body size (`64 KiB`) accepted from unauthenticated `GET /_s3nomi/maintenance`.
pub const MAX_MAINTENANCE_RESPONSE_BYTES: u64 = 64 * 1024;

/// Maximum serialized length accepted for a passive `x-s3nomi-maintenance` header value.
const MAX_MAINTENANCE_HEADER_BYTES: usize = 512;

/// Maximum distinct endpoint origins tracked in the sticky maintenance cache.
pub(crate) const MAX_MAINTENANCE_CACHE_ENTRIES: usize = 128;

/// Maximum timeout used for best-effort `502`/`503` maintenance status fallback probes.
const GATEWAY_ERROR_MAINTENANCE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Minimum delay between automatic `502`/`503` fallback probes to the same endpoint origin.
const GATEWAY_ERROR_MAINTENANCE_PROBE_COOLDOWN: Duration = Duration::from_secs(3);

/// Monotonic timestamp on native targets, epoch milliseconds on `wasm32`.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ProbeTimestamp(std::time::Instant);

#[cfg(target_arch = "wasm32")]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ProbeTimestamp(i64);

impl ProbeTimestamp {
    fn now() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self(std::time::Instant::now())
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self(crate::utc_time::now_unix_millis())
        }
    }

    fn is_within_cooldown(self, now: Self, cooldown: Duration) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            now.0.saturating_duration_since(self.0) < cooldown
        }
        #[cfg(target_arch = "wasm32")]
        {
            let elapsed_ms = now.0.saturating_sub(self.0);
            let cooldown_ms = i64::try_from(cooldown.as_millis()).unwrap_or(i64::MAX);
            (0..cooldown_ms).contains(&elapsed_ms)
        }
    }
}

fn gateway_error_probe_cooldowns() -> &'static RwLock<HashMap<String, ProbeTimestamp>> {
    static COOLDOWNS: OnceLock<RwLock<HashMap<String, ProbeTimestamp>>> = OnceLock::new();
    COOLDOWNS.get_or_init(|| RwLock::new(HashMap::new()))
}

fn try_acquire_gateway_error_probe_slot(endpoint: &str) -> bool {
    let Some(origin) = normalize_maintenance_endpoint_origin(endpoint) else {
        return false;
    };
    let now = ProbeTimestamp::now();
    let mut guard = gateway_error_probe_cooldowns()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(last) = guard.get(&origin) {
        if last.is_within_cooldown(now, GATEWAY_ERROR_MAINTENANCE_PROBE_COOLDOWN) {
            return false;
        }
    }
    if !guard.contains_key(&origin) && guard.len() >= MAX_MAINTENANCE_CACHE_ENTRIES {
        guard.retain(|_, ts| ts.is_within_cooldown(now, GATEWAY_ERROR_MAINTENANCE_PROBE_COOLDOWN));
        if guard.len() >= MAX_MAINTENANCE_CACHE_ENTRIES {
            if let Some(evict_key) = guard
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&evict_key);
            }
        }
    }
    guard.insert(origin, now);
    true
}

/// Default machine-readable maintenance `reason_code` used when synthesizing passive header state.
pub const DEFAULT_MAINTENANCE_REASON_CODE: &str = "scheduled_maintenance";

/// Canonical zero-PII advisory reminding users to export and store bucket coordinate manifests
/// offline prior to gateway downtime.
pub const MAINTENANCE_MANIFEST_BACKUP_GUIDANCE: &str = "Before maintenance begins, export and save an offline copy of your bucket coordinate manifests (.s3nomi-manifest.v3 or /_s3nomi/manifest/{bucket} .ndjson) in a safe offline location so your committed encrypted files remain directly recoverable from the Autonomi P2P network while the gateway is offline.";

pub(crate) struct CachedMaintenanceEntry {
    pub(crate) seq: u64,
    pub(crate) status: MaintenanceWindowStatus,
}

static MAINTENANCE_TOUCH_SEQ: AtomicU64 = AtomicU64::new(1);

fn maintenance_cache() -> &'static RwLock<HashMap<String, CachedMaintenanceEntry>> {
    static STORE: OnceLock<RwLock<HashMap<String, CachedMaintenanceEntry>>> = OnceLock::new();
    STORE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Normalizes an HTTP/HTTPS endpoint URL to its canonical origin (`scheme://host[:port]`),
/// omitting default ports (`80` for `http`, `443` for `https`).
pub fn normalize_maintenance_endpoint_origin(endpoint: &str) -> Option<String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    match parsed.port() {
        Some(port) => Some(format!("{scheme}://{host}:{port}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

/// Validates a maintenance `notice_id` (`1..=128` ASCII `[A-Za-z0-9_-]`).
pub(crate) fn validate_maintenance_notice_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// Strictly validates a canonical UTC Zulu timestamp (`YYYY-MM-DDTHH:MM:SSZ`) and returns it.
pub fn validate_canonical_zulu_timestamp(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 20 {
        return None;
    }
    let is_digits = |range: std::ops::Range<usize>| bytes[range].iter().all(|b| b.is_ascii_digit());
    if !is_digits(0..4)
        || bytes[4] != b'-'
        || !is_digits(5..7)
        || bytes[7] != b'-'
        || !is_digits(8..10)
        || bytes[10] != b'T'
        || !is_digits(11..13)
        || bytes[13] != b':'
        || !is_digits(14..16)
        || bytes[16] != b':'
        || !is_digits(17..19)
        || bytes[19] != b'Z'
    {
        return None;
    }
    let dt = UtcDateTime::parse_rfc3339(trimmed)?;
    if dt.format_rfc3339_secs() != trimmed {
        return None;
    }
    Some(trimmed.to_string())
}

fn sanitize_single_line_field(raw: &str, max_bytes: usize) -> String {
    let cleaned = sanitize_diagnostic_single_line_text(raw);
    sanitize_wire_error_text(cleaned.trim(), max_bytes)
}

fn synthesized_active_summary(starts_at_zulu: &str, ends_at_zulu: &str) -> String {
    format!(
        "Scheduled maintenance window: {starts_at_zulu} to {ends_at_zulu}. Export and back up bucket manifests in a safe offline place."
    )
}

fn synthesized_all_clear_summary(cleared_at_zulu: Option<&str>) -> String {
    match cleared_at_zulu {
        Some(ts) => format!("Maintenance window cleared at {ts}."),
        None => "Maintenance window cleared.".to_string(),
    }
}

/// Validates and sanitizes a [`MaintenanceWindowStatus`] decoded from server JSON or headers.
pub fn sanitize_maintenance_status(
    mut status: MaintenanceWindowStatus,
) -> Option<MaintenanceWindowStatus> {
    status.notice_id = validate_maintenance_notice_id(&status.notice_id)?;
    if status.revision == 0 {
        return None;
    }
    status.starts_at_zulu = validate_canonical_zulu_timestamp(&status.starts_at_zulu)?;
    status.ends_at_zulu = validate_canonical_zulu_timestamp(&status.ends_at_zulu)?;
    let start_ms = parse_rfc3339_to_epoch_millis(&status.starts_at_zulu)?;
    let end_ms = parse_rfc3339_to_epoch_millis(&status.ends_at_zulu)?;
    if end_ms <= start_ms {
        return None;
    }

    let announced = status.announced_at_zulu.trim();
    status.announced_at_zulu = if announced.is_empty() {
        String::new()
    } else {
        validate_canonical_zulu_timestamp(announced)?
    };

    status.cleared_at_zulu = match status.cleared_at_zulu.take() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(validate_canonical_zulu_timestamp(trimmed)?)
            }
        }
    };
    if status.state == MaintenanceWindowState::Active {
        status.cleared_at_zulu = None;
    }

    let clean_reason = sanitize_single_line_field(&status.reason_code, 64);
    status.reason_code = if clean_reason.is_empty() {
        DEFAULT_MAINTENANCE_REASON_CODE.to_string()
    } else {
        clean_reason
    };

    status.operator_note = status
        .operator_note
        .take()
        .map(|s| sanitize_single_line_field(&s, 512))
        .filter(|s| !s.is_empty());

    let clean_summary = sanitize_single_line_field(&status.summary, 512);
    status.summary = if clean_summary.is_empty() {
        match status.state {
            MaintenanceWindowState::Active => {
                synthesized_active_summary(&status.starts_at_zulu, &status.ends_at_zulu)
            }
            MaintenanceWindowState::AllClear => {
                synthesized_all_clear_summary(status.cleared_at_zulu.as_deref())
            }
        }
    } else {
        clean_summary
    };

    let clean_guidance = sanitize_single_line_field(&status.manifest_backup_guidance, 1024);
    status.manifest_backup_guidance =
        if clean_guidance.is_empty() && status.state == MaintenanceWindowState::Active {
            MAINTENANCE_MANIFEST_BACKUP_GUIDANCE.to_string()
        } else {
            clean_guidance
        };

    if status.state == MaintenanceWindowState::Active {
        status.backup_manifests_reminder = true;
    }

    Some(status)
}

/// Parses a passive `x-s3nomi-maintenance` header value into a validated [`MaintenanceWindowStatus`].
///
/// Supported wire formats:
/// - `active;id=<notice_id>;rev=<rev>;start=<starts_at_zulu>;end=<ends_at_zulu>;backup_manifests=true`
/// - `all_clear;id=<notice_id>;rev=<rev>;cleared=<cleared_at_zulu>`
pub fn parse_maintenance_header_value(raw: &str) -> Option<MaintenanceWindowStatus> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MAINTENANCE_HEADER_BYTES {
        return None;
    }
    if !trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    let mut parts = trimmed.split(';');
    let state = match parts.next()?.trim() {
        "active" => MaintenanceWindowState::Active,
        "all_clear" => MaintenanceWindowState::AllClear,
        _ => return None,
    };

    let mut seen_keys = HashSet::new();
    let mut notice_id: Option<String> = None;
    let mut revision: Option<u64> = None;
    let mut starts_at_zulu: Option<String> = None;
    let mut ends_at_zulu: Option<String> = None;
    let mut cleared_at_zulu: Option<String> = None;
    let mut backup_manifests: Option<bool> = None;

    for segment in parts {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        let (key_raw, val_raw) = seg.split_once('=')?;
        let key = key_raw.trim();
        let val = val_raw.trim();
        if key.is_empty() || !seen_keys.insert(key) {
            return None;
        }
        match key {
            "id" => {
                notice_id = Some(validate_maintenance_notice_id(val)?);
            }
            "rev" => {
                let parsed = val.parse::<u64>().ok()?;
                if parsed == 0 {
                    return None;
                }
                revision = Some(parsed);
            }
            "start" => {
                starts_at_zulu = Some(validate_canonical_zulu_timestamp(val)?);
            }
            "end" => {
                ends_at_zulu = Some(validate_canonical_zulu_timestamp(val)?);
            }
            "cleared" => {
                if !val.is_empty() {
                    cleared_at_zulu = Some(validate_canonical_zulu_timestamp(val)?);
                }
            }
            "backup_manifests" => {
                backup_manifests = match val {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => return None,
                };
            }
            _ => {}
        }
    }

    let notice_id = notice_id?;
    let revision = revision?;

    match state {
        MaintenanceWindowState::Active => {
            let start = starts_at_zulu?;
            let end = ends_at_zulu?;
            let start_ms = parse_rfc3339_to_epoch_millis(&start)?;
            let end_ms = parse_rfc3339_to_epoch_millis(&end)?;
            if end_ms <= start_ms {
                return None;
            }
            let summary = synthesized_active_summary(&start, &end);
            sanitize_maintenance_status(MaintenanceWindowStatus {
                state,
                notice_id,
                revision,
                starts_at_zulu: start,
                ends_at_zulu: end,
                announced_at_zulu: String::new(),
                cleared_at_zulu: None,
                reason_code: DEFAULT_MAINTENANCE_REASON_CODE.to_string(),
                operator_note: None,
                summary,
                backup_manifests_reminder: backup_manifests.unwrap_or(true),
                manifest_backup_guidance: MAINTENANCE_MANIFEST_BACKUP_GUIDANCE.to_string(),
            })
        }
        MaintenanceWindowState::AllClear => Some(MaintenanceWindowStatus {
            state,
            notice_id,
            revision,
            starts_at_zulu: String::new(),
            ends_at_zulu: String::new(),
            announced_at_zulu: String::new(),
            cleared_at_zulu: cleared_at_zulu.clone(),
            reason_code: DEFAULT_MAINTENANCE_REASON_CODE.to_string(),
            operator_note: None,
            summary: synthesized_all_clear_summary(cleared_at_zulu.as_deref()),
            backup_manifests_reminder: false,
            manifest_backup_guidance: String::new(),
        }),
    }
}

/// Parses a `GET /_s3nomi/maintenance` JSON response (`{"maintenance": <object | null>}`).
pub fn parse_maintenance_json_response(
    raw_bytes: &[u8],
) -> Result<Option<MaintenanceWindowStatus>, S3nomiError> {
    #[derive(serde::Deserialize)]
    struct MaintenanceEnvelope {
        maintenance: Option<serde_json::Value>,
    }

    let env: MaintenanceEnvelope = serde_json::from_slice(raw_bytes).map_err(|e| {
        S3nomiError::internal(format!(
            "Failed to parse GET /_s3nomi/maintenance JSON: {e}"
        ))
    })?;
    let Some(value) = env.maintenance else {
        return Ok(None);
    };
    let parsed: MaintenanceWindowStatus = serde_json::from_value(value)
        .map_err(|e| S3nomiError::internal(format!("Invalid maintenance notice payload: {e}")))?;
    match sanitize_maintenance_status(parsed) {
        Some(valid) => Ok(Some(valid)),
        None => Err(S3nomiError::internal(
            "Maintenance notice payload failed schema or Zulu timestamp validation",
        )),
    }
}

fn is_rich_json_status(status: &MaintenanceWindowStatus) -> bool {
    !status.announced_at_zulu.is_empty() || status.operator_note.is_some()
}

fn merge_maintenance_status(
    existing: Option<&MaintenanceWindowStatus>,
    incoming: MaintenanceWindowStatus,
    from_passive_header: bool,
) -> Option<MaintenanceWindowStatus> {
    let incoming = if from_passive_header && incoming.state == MaintenanceWindowState::AllClear {
        // Passive all_clear headers omit start/end window bounds; keep prior validation invariants.
        incoming
    } else {
        sanitize_maintenance_status(incoming)?
    };

    let Some(curr) = existing else {
        return Some(incoming);
    };

    if incoming.revision < curr.revision {
        return None;
    }

    if incoming.revision > curr.revision {
        return Some(incoming);
    }

    // Equal revision: never transition Active <-> AllClear for a different notice_id,
    // and never reopen an already-cleared revision.
    if incoming.notice_id != curr.notice_id {
        return None;
    }

    match (curr.state, incoming.state) {
        (MaintenanceWindowState::AllClear, MaintenanceWindowState::Active) => None,
        (MaintenanceWindowState::Active, MaintenanceWindowState::AllClear) => {
            let mut cleared = incoming;
            if cleared.starts_at_zulu.is_empty() {
                cleared.starts_at_zulu = curr.starts_at_zulu.clone();
            }
            if cleared.ends_at_zulu.is_empty() {
                cleared.ends_at_zulu = curr.ends_at_zulu.clone();
            }
            if cleared.announced_at_zulu.is_empty() {
                cleared.announced_at_zulu = curr.announced_at_zulu.clone();
            }
            Some(cleared)
        }
        (MaintenanceWindowState::Active, MaintenanceWindowState::Active)
        | (MaintenanceWindowState::AllClear, MaintenanceWindowState::AllClear) => {
            if from_passive_header && is_rich_json_status(curr) {
                // Preserve richer JSON fields when a passive header repeats the same revision.
                None
            } else if !from_passive_header || !is_rich_json_status(curr) {
                let mut merged = incoming;
                if merged.starts_at_zulu.is_empty() {
                    merged.starts_at_zulu = curr.starts_at_zulu.clone();
                }
                if merged.ends_at_zulu.is_empty() {
                    merged.ends_at_zulu = curr.ends_at_zulu.clone();
                }
                if merged.announced_at_zulu.is_empty() {
                    merged.announced_at_zulu = curr.announced_at_zulu.clone();
                }
                if merged.cleared_at_zulu.is_none() {
                    merged.cleared_at_zulu = curr.cleared_at_zulu.clone();
                }
                Some(merged)
            } else {
                None
            }
        }
    }
}

pub(crate) fn store_maintenance_entry_in_map(
    map: &mut HashMap<String, CachedMaintenanceEntry>,
    origin: String,
    incoming: MaintenanceWindowStatus,
    from_passive_header: bool,
    seq: u64,
) -> bool {
    let existing = map.get(&origin).map(|e| &e.status);
    let Some(next) = merge_maintenance_status(existing, incoming, from_passive_header) else {
        return false;
    };
    if !map.contains_key(&origin) && map.len() >= MAX_MAINTENANCE_CACHE_ENTRIES {
        let all_clear_victim = map
            .iter()
            .filter(|(_, entry)| entry.status.state == MaintenanceWindowState::AllClear)
            .min_by_key(|(_, entry)| entry.seq)
            .map(|(k, _)| k.clone());
        let evict_key = match all_clear_victim {
            Some(k) => Some(k),
            None if next.state == MaintenanceWindowState::AllClear => {
                // Never evict an Active maintenance entry to cache an AllClear probe.
                return false;
            }
            None => map
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone()),
        };
        if let Some(k) = evict_key {
            map.remove(&k);
        }
    }
    map.insert(origin, CachedMaintenanceEntry { seq, status: next });
    true
}

fn store_maintenance_status(
    endpoint: &str,
    incoming: MaintenanceWindowStatus,
    from_passive_header: bool,
) -> bool {
    let Some(origin) = normalize_maintenance_endpoint_origin(endpoint) else {
        return false;
    };
    let seq = MAINTENANCE_TOUCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut guard = maintenance_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    store_maintenance_entry_in_map(&mut guard, origin, incoming, from_passive_header, seq)
}

/// Validates and merges a full JSON [`MaintenanceWindowStatus`] into the sticky per-origin cache.
pub(crate) fn record_maintenance_status_for_endpoint(
    endpoint: &str,
    status: MaintenanceWindowStatus,
) -> bool {
    store_maintenance_status(endpoint, status, false)
}

/// Parses and records a passive `x-s3nomi-maintenance` header from an HTTP response.
///
/// Fails closed if duplicate `x-s3nomi-maintenance` headers are present.
/// Returns `true` when the response carried a single syntactically valid maintenance header.
pub(crate) fn record_maintenance_header_for_endpoint(endpoint: &str, headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(MAINTENANCE_HEADER).iter();
    let Some(first) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(raw) = first.to_str() else {
        return false;
    };
    let Some(parsed) = parse_maintenance_header_value(raw) else {
        return false;
    };
    let _ = store_maintenance_status(endpoint, parsed, true);
    true
}

/// Looks up the sticky cached [`MaintenanceWindowStatus`] for an endpoint origin (`0` I/O).
pub fn get_maintenance_status_for_endpoint(endpoint: &str) -> Option<MaintenanceWindowStatus> {
    let origin = normalize_maintenance_endpoint_origin(endpoint)?;
    let guard = maintenance_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    guard.get(&origin).map(|e| e.status.clone())
}

#[cfg(test)]
pub(crate) fn clear_maintenance_status_for_endpoint(endpoint: &str) {
    let Some(origin) = normalize_maintenance_endpoint_origin(endpoint) else {
        return;
    };
    let mut guard = maintenance_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    guard.remove(&origin);
    drop(guard);
    let mut cooldowns = gateway_error_probe_cooldowns()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    cooldowns.remove(&origin);
}

#[cfg(test)]
#[allow(dead_code)]
pub(crate) fn clear_all_maintenance_statuses() {
    let mut guard = maintenance_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    guard.clear();
    drop(guard);
    let mut cooldowns = gateway_error_probe_cooldowns()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    cooldowns.clear();
}

/// Performs a single unauthenticated `GET /_s3nomi/maintenance` probe (`<= 64 KiB`, `no-store`,
/// redirects blocked) and updates the sticky per-origin maintenance cache on valid payload.
///
/// Returns `Ok(None)` when the endpoint has no maintenance record (`"maintenance": null`) or
/// returns `404`/`405` (legacy gateway), without ever clearing an already-active cached status.
pub fn fetch_maintenance_status_from_endpoint(
    endpoint: &str,
    timeout: Duration,
    cancel_flag: Option<&AtomicBool>,
) -> Result<Option<MaintenanceWindowStatus>, S3nomiError> {
    let origin = normalize_maintenance_endpoint_origin(endpoint)
        .ok_or_else(|| S3nomiError::invalid_endpoint("Invalid gateway endpoint URL"))?;
    ensure_endpoint_secure_transport(&origin)?;
    if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
        return Err(S3nomiError::cancelled());
    }
    let url = format!("{origin}/_s3nomi/maintenance");
    let (client, is_strict_pq) = select_shared_client_with_strict_pq_for_endpoint(&origin)?;
    let effective_timeout = if timeout.is_zero() {
        DEFAULT_METRICS_TIMEOUT
    } else {
        timeout
    };

    let resp = client
        .get(&url)
        .header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .timeout(effective_timeout)
        .send()
        .map_err(|err| {
            if cancel_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
                return S3nomiError::cancelled();
            }
            if let Some(sec_err) = extract_transport_security_error_for_endpoint(&err, is_strict_pq)
            {
                return sec_err;
            }
            let code = if err.is_connect() || err.is_timeout() {
                S3nomiErrorCode::StreamInterrupted
            } else {
                S3nomiErrorCode::Internal
            };
            let msg = crate::api::client::diagnostics::redact_diagnostic_text(format!(
                "GET /_s3nomi/maintenance failed: {err}"
            ));
            S3nomiError::new(code, msg)
        })?;

    let status = resp.status();
    let code_u16 = status.as_u16();
    if (300..400).contains(&code_u16) {
        drop(resp);
        return Err(S3nomiError::invalid_endpoint(
            "Security error: HTTP redirect on /_s3nomi/maintenance is forbidden",
        ));
    }
    let _ = record_maintenance_header_for_endpoint(&origin, resp.headers());
    if code_u16 == 404 || code_u16 == 405 {
        drop(resp);
        return Ok(None);
    }
    if !status.is_success() {
        drop(resp);
        return Err(S3nomiError::internal(format!(
            "GET /_s3nomi/maintenance returned status {status}"
        )));
    }

    let raw = match read_bounded_body_checked(
        resp,
        1,
        1,
        MAX_MAINTENANCE_RESPONSE_BYTES,
        MAX_MAINTENANCE_RESPONSE_BYTES as usize,
        "Failed to read /_s3nomi/maintenance response",
        |declared, cap| match declared {
            Some(len) => format!(
                "GET /_s3nomi/maintenance response exceeds size limit ({len} > {cap} bytes)"
            ),
            None => format!("GET /_s3nomi/maintenance response exceeds size limit ({cap} bytes)"),
        },
    ) {
        RetryDecision::Done(bytes) => bytes,
        RetryDecision::Retry => {
            return Err(S3nomiError::stream_interrupted(
                "Incomplete /_s3nomi/maintenance response body",
            ));
        }
        RetryDecision::Fail(err) => return Err(err),
    };

    let parsed = parse_maintenance_json_response(&raw)?;
    if let Some(ref notice) = parsed {
        let _ = record_maintenance_status_for_endpoint(&origin, notice.clone());
    }
    Ok(parsed)
}

impl S3HttpClient {
    /// Fetches unauthenticated `GET /_s3nomi/maintenance` (`<= 64 KiB`, `Cache-Control: no-store`)
    /// and merges any valid maintenance notice into the sticky per-origin cache.
    pub fn fetch_maintenance_status(&self) -> Result<Option<MaintenanceWindowStatus>, S3nomiError> {
        let timeout = self.control_plane_timeout.min(DEFAULT_METRICS_TIMEOUT);
        fetch_maintenance_status_from_endpoint(&self.endpoint, timeout, Some(&self.cancel_flag))
    }

    /// Returns the sticky cached [`MaintenanceWindowStatus`] for this client's endpoint origin.
    pub fn maintenance_window_status(&self) -> Option<MaintenanceWindowStatus> {
        get_maintenance_status_for_endpoint(&self.endpoint)
    }

    /// Best-effort single-shot fallback probe invoked when a gateway request terminates with
    /// `502`/`503` without an `x-s3nomi-maintenance` header (picks up static proxy fallback JSON
    /// during gateway restarts without ever clearing an already-active cached banner).
    pub(crate) fn maybe_probe_maintenance_on_gateway_error(&self) {
        if self.is_cancelled() || !try_acquire_gateway_error_probe_slot(&self.endpoint) {
            return;
        }
        let timeout = self
            .control_plane_timeout
            .min(GATEWAY_ERROR_MAINTENANCE_PROBE_TIMEOUT);
        let _ = fetch_maintenance_status_from_endpoint(
            &self.endpoint,
            timeout,
            Some(&self.cancel_flag),
        );
    }
}
