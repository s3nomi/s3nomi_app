use crate::utc_time::UtcDateTime;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

/// Maximum number of sanitized diagnostic events retained in the in-memory ring buffer.
pub const MAX_DIAGNOSTIC_LOG_ENTRIES: usize = 100;

/// Maximum UTF-8 byte length stored per diagnostic field after secret redaction.
pub const MAX_DIAGNOSTIC_FIELD_BYTES: usize = 4096;

/// Upper bound on concurrent non-default diagnostic scopes so test isolates cannot grow unboundedly.
const MAX_DIAGNOSTIC_SCOPES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticLogEntry {
    pub id: u64,
    pub timestamp_utc: String,
    pub source: String,
    pub summary: String,
    pub details: String,
}

static NEXT_DIAGNOSTIC_ID: AtomicU64 = AtomicU64::new(1);
static DIAGNOSTIC_RING_BUFFERS: OnceLock<Mutex<BTreeMap<String, VecDeque<DiagnosticLogEntry>>>> =
    OnceLock::new();

fn ring_buffers() -> &'static Mutex<BTreeMap<String, VecDeque<DiagnosticLogEntry>>> {
    DIAGNOSTIC_RING_BUFFERS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn normalize_scope_key(scope: Option<&str>) -> &str {
    scope.map(str::trim).unwrap_or("")
}

fn truncate_utf8_safe(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 15);
    out.push_str(&s[..end]);
    out.push_str("...[truncated]");
    out
}

fn is_key_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn normalize_ident_lower(raw: &str) -> String {
    raw.bytes()
        .filter(|b| *b != b'_' && *b != b'-')
        .map(|b| (b as char).to_ascii_lowercase())
        .collect()
}

fn is_sensitive_field_name(raw_ident: &str) -> bool {
    let norm = normalize_ident_lower(raw_ident);
    matches!(
        norm.as_str(),
        "secretkey"
            | "awssecretaccesskey"
            | "secretaccesskey"
            | "accesskey"
            | "awsaccesskeyid"
            | "accesskeyid"
            | "passphrase"
            | "masterpassphrase"
            | "confirmpassphrase"
            | "derivedkey"
            | "derivedkeyhex"
            | "vaultkey"
            | "capsulekey"
            | "sharecapsulekey"
            | "fragmenttoken"
            | "sharefragment"
            | "payloadkey"
            | "capsuleb64"
            | "metricstoken"
            | "password"
            | "passwd"
            | "privatekey"
            | "apikey"
            | "sessiontoken"
            | "xamzsignature"
            | "xamzcredential"
            | "xamzsecuritytoken"
            | "signature"
    )
}

/// Redacts URL userinfo credentials (`http(s)://user:pass@host` -> `http(s)://[REDACTED]@host`).
fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_idx = scheme_pos + 3;
        out.push_str(&rest[..after_scheme_idx]);
        let after_scheme = &rest[after_scheme_idx..];

        let authority_end = after_scheme
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', ']'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];

        if let Some(at_pos) = authority.rfind('@') {
            if !authority[..at_pos].is_empty() {
                out.push_str("[REDACTED]@");
                out.push_str(&authority[at_pos + 1..]);
                rest = &after_scheme[authority_end..];
                continue;
            }
        }
        out.push_str(authority);
        rest = &after_scheme[authority_end..];
    }
    out.push_str(rest);
    out
}

/// Redacts URL `#<fragment>` secrets (such as `/s/<share_id>#<43-char-capsule_key>` or
/// `https://host/s/<id>#<capsule_key>`) and standalone `#<base64url>` share fragment tokens
/// without touching short `#0` stack frames, `# Heading` prose, or `#RRGGBB` hex colors (`35.1`).
fn redact_url_and_share_fragments(input: &str) -> String {
    if !input.contains('#') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last_copied = 0usize;
    let mut i = 0usize;

    let is_uri_delim = |b: u8| -> bool {
        matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'}' | b'>' | b',' | b';'
        )
    };
    let is_b64url_char = |b: u8| -> bool { b.is_ascii_alphanumeric() || b == b'_' || b == b'-' };

    while i < bytes.len() {
        if bytes[i] == b'#' {
            let frag_start = i + 1;
            let mut frag_end = frag_start;
            while frag_end < bytes.len() && !is_uri_delim(bytes[frag_end]) {
                frag_end += 1;
            }
            let frag = &input[frag_start..frag_end];
            if !frag.is_empty() && frag != "[REDACTED]" {
                // Find start of enclosing non-delimiter token preceding `#`.
                let mut tok_start = i;
                while tok_start > 0 && !is_uri_delim(bytes[tok_start - 1]) {
                    tok_start -= 1;
                }
                let prefix = &input[tok_start..i];
                let is_url_or_share_path = prefix.contains("://")
                    || prefix.contains("/s/")
                    || prefix.starts_with("s/")
                    || prefix.contains("/_s3nomi/shares/")
                    || prefix.starts_with("_s3nomi/shares/")
                    || prefix.ends_with("share.html");
                // Also scrub `<share_id>#<b64url>`, `key=#<b64url>`, or standalone `#<b64url>`
                // carrying >= 22 base64url characters (>= 132-bit secret, covering 43-char 256-bit
                // `capsule_key`).
                let is_high_entropy_b64url_fragment =
                    frag.len() >= 22 && frag.bytes().all(is_b64url_char);

                if is_url_or_share_path || is_high_entropy_b64url_fragment {
                    out.push_str(&input[last_copied..frag_start]);
                    out.push_str("[REDACTED]");
                    last_copied = frag_end;
                    i = frag_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

/// Redacts `Authorization: ...` header values (`Bearer`, `AWS4-HMAC-SHA256`, `Basic`, etc.).
fn redact_authorization_headers(input: &str) -> String {
    let bytes = input.as_bytes();
    let needle = b"authorization";
    let mut out = String::with_capacity(input.len());
    let mut last_copied = 0usize;
    let mut idx = 0usize;

    while idx + needle.len() <= bytes.len() {
        let prev_is_ident = idx > 0 && is_key_ident_char(bytes[idx - 1]);
        if !prev_is_ident && bytes[idx..idx + needle.len()].eq_ignore_ascii_case(needle) {
            let mut cursor = idx + needle.len();
            if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                cursor += 1;
            }
            while cursor < bytes.len() && (bytes[cursor] == b' ' || bytes[cursor] == b'\t') {
                cursor += 1;
            }
            if cursor < bytes.len() && (bytes[cursor] == b':' || bytes[cursor] == b'=') {
                cursor += 1;
                while cursor < bytes.len() && (bytes[cursor] == b' ' || bytes[cursor] == b'\t') {
                    cursor += 1;
                }
                out.push_str(&input[last_copied..cursor]);
                let val_end =
                    if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                        let quote = bytes[cursor];
                        out.push(quote as char);
                        cursor += 1;
                        let mut end = cursor;
                        while end < bytes.len()
                            && bytes[end] != quote
                            && bytes[end] != b'\n'
                            && bytes[end] != b'\r'
                        {
                            end += 1;
                        }
                        out.push_str("[REDACTED]");
                        end
                    } else {
                        let mut end = cursor;
                        while end < bytes.len()
                            && !matches!(
                                bytes[end],
                                b'\r' | b'\n' | b',' | b';' | b'"' | b'\'' | b'}' | b')'
                            )
                        {
                            end += 1;
                        }
                        let trimmed_end = input[cursor..end].trim_end().len() + cursor;
                        out.push_str("[REDACTED]");
                        trimmed_end
                    };
                last_copied = val_end;
                idx = val_end;
                continue;
            }
        }
        idx += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

/// Redacts sensitive key-value assignments in JSON, query strings, env vars, and structured logs.
fn redact_sensitive_key_values(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last_copied = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if is_key_ident_char(bytes[i]) {
            let start = i;
            while i < bytes.len() && is_key_ident_char(bytes[i]) {
                i += 1;
            }
            let ident = &input[start..i];
            if is_sensitive_field_name(ident) {
                let mut cursor = i;
                // Optional closing quote right after JSON key: `"secretKey": "..."`
                if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                    cursor += 1;
                }
                while cursor < bytes.len() && (bytes[cursor] == b' ' || bytes[cursor] == b'\t') {
                    cursor += 1;
                }
                if cursor < bytes.len() && (bytes[cursor] == b':' || bytes[cursor] == b'=') {
                    cursor += 1;
                    while cursor < bytes.len() && (bytes[cursor] == b' ' || bytes[cursor] == b'\t')
                    {
                        cursor += 1;
                    }
                    out.push_str(&input[last_copied..cursor]);
                    if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                        let quote = bytes[cursor];
                        out.push(quote as char);
                        cursor += 1;
                        let mut end = cursor;
                        while end < bytes.len() {
                            if bytes[end] == b'\\' && end + 1 < bytes.len() {
                                end += 2;
                                continue;
                            }
                            if bytes[end] == quote || bytes[end] == b'\n' || bytes[end] == b'\r' {
                                break;
                            }
                            end += 1;
                        }
                        out.push_str("[REDACTED]");
                        last_copied = end;
                        i = end;
                        continue;
                    } else {
                        let mut end = cursor;
                        while end < bytes.len()
                            && !matches!(
                                bytes[end],
                                b' ' | b'\t'
                                    | b'\r'
                                    | b'\n'
                                    | b'&'
                                    | b','
                                    | b';'
                                    | b'}'
                                    | b')'
                                    | b']'
                                    | b'"'
                                    | b'\''
                            )
                        {
                            end += 1;
                        }
                        out.push_str("[REDACTED]");
                        last_copied = end;
                        i = end;
                        continue;
                    }
                }
            }
            continue;
        }
        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

/// Redacts standalone AWS-style access keys (`AKIA...`, `ASIA...`), `Bearer <token>` fragments,
/// and raw 64-character hex secrets (256-bit keys) unless part of an `autonomi://` datamap URI.
fn redact_standalone_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last_copied = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        // 1. Standalone `Bearer <token>`
        if i + 7 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer")
            && (bytes[i + 6] == b' ' || bytes[i + 6] == b'\t')
        {
            let mut cursor = i + 6;
            while cursor < bytes.len() && (bytes[cursor] == b' ' || bytes[cursor] == b'\t') {
                cursor += 1;
            }
            let mut end = cursor;
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')' | b'}' | b']'
                )
            {
                end += 1;
            }
            if end > cursor && &input[cursor..end] != "[REDACTED]" {
                out.push_str(&input[last_copied..cursor]);
                out.push_str("[REDACTED]");
                last_copied = end;
                i = end;
                continue;
            }
        }

        // 2. AWS Access Key ID prefixes (`AKIA` / `ASIA` followed by >= 8 uppercase/digit/_/- chars)
        if i + 12 <= bytes.len()
            && (i == 0 || !is_key_ident_char(bytes[i - 1]))
            && (&bytes[i..i + 4] == b"AKIA" || &bytes[i..i + 4] == b"ASIA")
        {
            let mut end = i + 4;
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase()
                    || bytes[end].is_ascii_digit()
                    || bytes[end] == b'_')
            {
                end += 1;
            }
            if end - i >= 12 {
                out.push_str(&input[last_copied..i]);
                out.push_str("[REDACTED_ACCESS_KEY]");
                last_copied = end;
                i = end;
                continue;
            }
        }

        // 3. Raw 64-character hex tokens (256-bit derived keys) unless preceded by `autonomi://`
        if i + 64 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && bytes[i..i + 64].iter().all(|b| b.is_ascii_hexdigit())
            && (i + 64 == bytes.len() || !bytes[i + 64].is_ascii_hexdigit())
        {
            let prefix_window = &input[i.saturating_sub(24)..i];
            if !prefix_window.contains("autonomi://") {
                out.push_str(&input[last_copied..i]);
                out.push_str("[REDACTED_HEX_KEY]");
                last_copied = i + 64;
                i += 64;
                continue;
            }
        }

        i += 1;
    }

    out.push_str(&input[last_copied..]);
    out
}

pub(crate) fn redact_diagnostic_str(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let step1 = redact_url_userinfo(input);
    let step2 = redact_url_and_share_fragments(&step1);
    let step3 = redact_authorization_headers(&step2);
    let step4 = redact_sensitive_key_values(&step3);
    redact_standalone_tokens(&step4)
}

/// Scrubs credentials, passphrases, bearer/SigV4 tokens, URL userinfo, AWS access keys,
/// and raw 256-bit hex keys from diagnostic text prior to local display or bug-report export.
#[flutter_rust_bridge::frb(sync)]
pub fn redact_diagnostic_text(input: String) -> String {
    redact_diagnostic_str(&input)
}

/// Records a secret-redacted unhandled framework or async error in the bounded local ring buffer.
#[flutter_rust_bridge::frb(sync)]
pub fn record_diagnostic_error(
    source: String,
    summary: String,
    details: String,
) -> DiagnosticLogEntry {
    record_diagnostic_error_scoped(source, summary, details, None)
}

/// Records a secret-redacted unhandled error in an optional named diagnostic scope (`None` = global).
#[flutter_rust_bridge::frb(sync)]
pub fn record_diagnostic_error_scoped(
    source: String,
    summary: String,
    details: String,
    scope: Option<String>,
) -> DiagnosticLogEntry {
    let clean_source = {
        let trimmed = source.trim();
        let raw = if trimmed.is_empty() {
            "runtime"
        } else {
            trimmed
        };
        truncate_utf8_safe(&redact_diagnostic_str(raw), 64)
    };
    let clean_summary = {
        let trimmed = summary.trim();
        let raw = if trimmed.is_empty() {
            "Unhandled application error"
        } else {
            trimmed
        };
        truncate_utf8_safe(&redact_diagnostic_str(raw), MAX_DIAGNOSTIC_FIELD_BYTES)
    };
    let clean_details = truncate_utf8_safe(
        &redact_diagnostic_str(details.trim()),
        MAX_DIAGNOSTIC_FIELD_BYTES,
    );

    let entry = DiagnosticLogEntry {
        id: NEXT_DIAGNOSTIC_ID.fetch_add(1, Ordering::Relaxed),
        timestamp_utc: UtcDateTime::now().format_rfc3339_secs(),
        source: clean_source,
        summary: clean_summary,
        details: clean_details,
    };

    let scope_key = normalize_scope_key(scope.as_deref());
    let mut map = ring_buffers().lock().unwrap_or_else(|p| p.into_inner());
    if !scope_key.is_empty() && !map.contains_key(scope_key) && map.len() >= MAX_DIAGNOSTIC_SCOPES {
        if let Some(evict_key) = map.keys().find(|k| !k.is_empty()).cloned() {
            map.remove(&evict_key);
        }
    }
    let buf = map
        .entry(scope_key.to_string())
        .or_insert_with(|| VecDeque::with_capacity(MAX_DIAGNOSTIC_LOG_ENTRIES));
    while buf.len() >= MAX_DIAGNOSTIC_LOG_ENTRIES {
        buf.pop_front();
    }
    buf.push_back(entry.clone());
    entry
}

/// Returns all recorded diagnostic entries ordered newest-first.
#[flutter_rust_bridge::frb(sync)]
pub fn list_diagnostic_logs() -> Vec<DiagnosticLogEntry> {
    list_diagnostic_logs_scoped(None)
}

/// Returns all recorded diagnostic entries in `scope` (`None` = global) ordered newest-first.
#[flutter_rust_bridge::frb(sync)]
pub fn list_diagnostic_logs_scoped(scope: Option<String>) -> Vec<DiagnosticLogEntry> {
    let scope_key = normalize_scope_key(scope.as_deref());
    let map = ring_buffers().lock().unwrap_or_else(|p| p.into_inner());
    map.get(scope_key)
        .map(|buf| buf.iter().rev().cloned().collect())
        .unwrap_or_default()
}

/// Returns the current number of entries in the local diagnostic ring buffer.
#[flutter_rust_bridge::frb(sync)]
pub fn diagnostic_log_count() -> u32 {
    diagnostic_log_count_scoped(None)
}

/// Returns the current number of entries in `scope` (`None` = global).
#[flutter_rust_bridge::frb(sync)]
pub fn diagnostic_log_count_scoped(scope: Option<String>) -> u32 {
    let scope_key = normalize_scope_key(scope.as_deref());
    let map = ring_buffers().lock().unwrap_or_else(|p| p.into_inner());
    map.get(scope_key).map_or(0, |buf| buf.len() as u32)
}

/// Clears all entries from the local diagnostic ring buffer.
#[flutter_rust_bridge::frb(sync)]
pub fn clear_diagnostic_logs() {
    clear_diagnostic_logs_scoped(None);
}

/// Clears all entries from `scope` (`None` = global), releasing non-default scope storage.
#[flutter_rust_bridge::frb(sync)]
pub fn clear_diagnostic_logs_scoped(scope: Option<String>) {
    let scope_key = normalize_scope_key(scope.as_deref());
    let mut map = ring_buffers().lock().unwrap_or_else(|p| p.into_inner());
    if scope_key.is_empty() {
        if let Some(buf) = map.get_mut("") {
            buf.clear();
        }
    } else {
        map.remove(scope_key);
    }
}

/// Formats a sanitized, zero-telemetry plain-text diagnostic report suitable for clipboard copy.
#[flutter_rust_bridge::frb(sync)]
pub fn export_diagnostic_report(app_version: String, platform: String) -> String {
    export_diagnostic_report_scoped(app_version, platform, None)
}

/// Formats a sanitized diagnostic report for `scope` (`None` = global).
#[flutter_rust_bridge::frb(sync)]
pub fn export_diagnostic_report_scoped(
    app_version: String,
    platform: String,
    scope: Option<String>,
) -> String {
    let entries = list_diagnostic_logs_scoped(scope);
    let ver = if app_version.trim().is_empty() {
        "1.0.0"
    } else {
        app_version.trim()
    };
    let plat = if platform.trim().is_empty() {
        "unknown"
    } else {
        platform.trim()
    };

    let mut out = String::new();
    out.push_str("=== S3nomi Local Diagnostic Report (Zero-Telemetry / Secrets Redacted) ===\n");
    out.push_str(&format!(
        "Version: {}\nPlatform: {}\nGenerated: {}\nRecorded Events: {}\n\n",
        redact_diagnostic_str(ver),
        redact_diagnostic_str(plat),
        UtcDateTime::now().format_rfc3339_secs(),
        entries.len()
    ));

    if entries.is_empty() {
        out.push_str("No unhandled framework or async errors recorded in this session.\n");
        return out;
    }

    for entry in entries {
        out.push_str(&format!(
            "[#{} | {} | {}] {}\n",
            entry.id, entry.timestamp_utc, entry.source, entry.summary
        ));
        if !entry.details.is_empty() {
            out.push_str(&entry.details);
            if !entry.details.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_SERIAL_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn test_redact_diagnostic_text_scrubs_secrets_urls_headers_and_hex_keys() {
        let raw = concat!(
            "Failed request to https://admin:SuperSecretPass!99@s3.example.com:9000/bucket?X-Amz-Signature=abcdef123456&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261122 ",
            "headers={Authorization: Bearer my-metrics-secret-token-99, \"secretKey\": \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\", ",
            "'passphrase': 'Correct-Horse-Battery-Staple!2026', derived_key_hex=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef} ",
            "accessKey=AKIA_LIVE_TENANT_KEY_01 autonomi://fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        );
        let scrubbed = redact_diagnostic_text(raw.to_string());

        assert!(
            !scrubbed.contains("SuperSecretPass!99"),
            "URL password leaked: {scrubbed}"
        );
        assert!(
            scrubbed.contains("https://[REDACTED]@s3.example.com:9000"),
            "URL host lost: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("abcdef123456"),
            "SigV4 signature leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("AKIAIOSFODNN7EXAMPLE"),
            "Amz credential leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("my-metrics-secret-token-99"),
            "Bearer token leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("wJalrXUtnFEMI"),
            "Secret key leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("Correct-Horse-Battery-Staple"),
            "Passphrase leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
            "256-bit hex key leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains("AKIA_LIVE_TENANT_KEY_01"),
            "AKIA token leaked: {scrubbed}"
        );
        // Non-secret Autonomi datamap coordinate URI is preserved
        assert!(
            scrubbed.contains(
                "autonomi://fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
            ),
            "Autonomi datamap coordinate should remain readable: {scrubbed}"
        );

        // Empty input & standalone Bearer / quoted Authorization / escaped JSON quotes
        assert_eq!(redact_diagnostic_text(String::new()), "");
        let extra = redact_diagnostic_text(
            "\"Authorization\": \"AWS4-HMAC-SHA256 Credential=AKIA1234567890ABCD\", token: Bearer raw_tok_123, \"passphrase\":\"a\\\"b\""
                .to_string(),
        );
        assert!(!extra.contains("AKIA1234567890ABCD"));
        assert!(!extra.contains("raw_tok_123"));
        assert!(!extra.contains("a\\\"b"));

        // Share-link `#<capsule_key>` fragments & share-secret JSON/KV fields (`35.1`)
        let share_secret = "K7gNU3sdo-OL0wNhqoVWhr3g6s1xYv72ol_pe_Unols";
        let share_diag = redact_diagnostic_text(format!(
            "Failed share https://app.s3nomi.net/s/sh_99#{share_secret} rel=/s/sh_99#{share_secret} \
             bare=sh_99#{share_secret} standalone=#{share_secret} \
             {{\"capsule_key\":\"{share_secret}\",\"fragment_token\":\"{share_secret}\",\"payload_key\":\"secret_pk_1\"}} \
             frame=#0 color=#1E293B # Heading"
        ));
        assert!(
            !share_diag.contains(share_secret),
            "256-bit share #fragment key leaked: {share_diag}"
        );
        assert!(
            !share_diag.contains("secret_pk_1"),
            "payload_key field leaked: {share_diag}"
        );
        assert!(share_diag.contains("https://app.s3nomi.net/s/sh_99#[REDACTED]"));
        assert!(share_diag.contains("rel=/s/sh_99#[REDACTED]"));
        assert!(share_diag.contains("bare=sh_99#[REDACTED]"));
        assert!(share_diag.contains("standalone=#[REDACTED]"));
        assert!(share_diag.contains("frame=#0 color=#1E293B # Heading"));
    }

    #[test]
    fn test_diagnostic_ring_buffer_eviction_utf8_truncation_and_export() {
        let _guard = TEST_SERIAL_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        clear_diagnostic_logs();
        assert_eq!(diagnostic_log_count(), 0);

        let empty_report = export_diagnostic_report(String::new(), String::new());
        assert!(empty_report.contains("Version: 1.0.0"));
        assert!(empty_report.contains("Platform: unknown"));
        assert!(empty_report.contains("No unhandled framework or async errors recorded"));

        // Multi-byte UTF-8 truncation safety + empty source/summary defaults
        let huge_utf8 = "🔒".repeat(1500);
        let first = record_diagnostic_error(String::new(), String::new(), huge_utf8);
        assert_eq!(first.source, "runtime");
        assert_eq!(first.summary, "Unhandled application error");
        assert!(first.details.ends_with("...[truncated]"));
        assert!(first.details.len() <= MAX_DIAGNOSTIC_FIELD_BYTES + 16);

        clear_diagnostic_logs();
        for idx in 0..(MAX_DIAGNOSTIC_LOG_ENTRIES + 15) {
            record_diagnostic_error(
                "async".to_string(),
                format!("Error #{idx} secret_key=leak_{idx}"),
                format!("stack line {idx}"),
            );
        }
        assert_eq!(diagnostic_log_count() as usize, MAX_DIAGNOSTIC_LOG_ENTRIES);

        let logs = list_diagnostic_logs();
        assert_eq!(logs.len(), MAX_DIAGNOSTIC_LOG_ENTRIES);
        // Newest-first ordering, oldest 15 evicted, secrets redacted
        let newest_expected = format!(
            "Error #{} secret_key=[REDACTED]",
            MAX_DIAGNOSTIC_LOG_ENTRIES + 14
        );
        let oldest_retained = "Error #15 secret_key=[REDACTED]";
        assert_eq!(logs.first().unwrap().summary, newest_expected);
        assert_eq!(logs.last().unwrap().summary, oldest_retained);

        let report = export_diagnostic_report("1.0.0+1".to_string(), "linux".to_string());
        assert!(report.contains("Version: 1.0.0+1"));
        assert!(report.contains("Platform: linux"));
        assert!(report.contains(&newest_expected));
        assert!(!report.contains("leak_"));

        clear_diagnostic_logs();
        assert_eq!(diagnostic_log_count(), 0);
    }

    #[test]
    fn test_scoped_diagnostic_ring_buffers_are_isolated() {
        let scope_a = Some("isolate_scope_alpha".to_string());
        let scope_b = Some("isolate_scope_beta".to_string());
        clear_diagnostic_logs_scoped(scope_a.clone());
        clear_diagnostic_logs_scoped(scope_b.clone());

        record_diagnostic_error_scoped(
            "ui".to_string(),
            "Alpha event 1".to_string(),
            String::new(),
            scope_a.clone(),
        );
        record_diagnostic_error_scoped(
            "ui".to_string(),
            "Alpha event 2".to_string(),
            String::new(),
            scope_a.clone(),
        );
        record_diagnostic_error_scoped(
            "net".to_string(),
            "Beta event 1".to_string(),
            String::new(),
            scope_b.clone(),
        );

        assert_eq!(diagnostic_log_count_scoped(scope_a.clone()), 2);
        assert_eq!(diagnostic_log_count_scoped(scope_b.clone()), 1);
        assert!(
            export_diagnostic_report_scoped("1.0.0".into(), "linux".into(), scope_b.clone())
                .contains("Beta event 1")
        );

        clear_diagnostic_logs_scoped(scope_a.clone());
        assert_eq!(diagnostic_log_count_scoped(scope_a.clone()), 0);
        assert_eq!(diagnostic_log_count_scoped(scope_b.clone()), 1);

        clear_diagnostic_logs_scoped(scope_b.clone());
        assert_eq!(diagnostic_log_count_scoped(scope_b), 0);
    }
}
