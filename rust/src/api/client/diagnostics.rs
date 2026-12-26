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

const DIAGNOSTIC_OOM_FALLBACK: &str = "[redacted:oom]";

fn try_reserve_capacity(buf: &mut String, additional: usize) -> Result<(), ()> {
    buf.try_reserve(additional).map_err(|_| ())
}

#[inline]
fn try_push_str(buf: &mut String, s: &str) -> Result<(), ()> {
    try_reserve_capacity(buf, s.len())?;
    buf.push_str(s);
    Ok(())
}

#[inline]
fn try_push_char(buf: &mut String, c: char) -> Result<(), ()> {
    try_reserve_capacity(buf, c.len_utf8())?;
    buf.push(c);
    Ok(())
}

fn truncate_utf8_safe(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::new();
    if try_push_str(&mut out, &s[..end]).is_err()
        || try_push_str(&mut out, "...[truncated]").is_err()
    {
        return DIAGNOSTIC_OOM_FALLBACK.to_string();
    }
    out
}

fn is_key_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_sensitive_field_name(raw_ident: &str) -> bool {
    let mut norm = [0u8; 32];
    let mut len = 0usize;
    for b in raw_ident.bytes() {
        if b == b'_' || b == b'-' {
            continue;
        }
        if len >= norm.len() {
            return false;
        }
        norm[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let Ok(norm_str) = std::str::from_utf8(&norm[..len]) else {
        return false;
    };
    matches!(
        norm_str,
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
            | "ak"
            | "sk"
            | "vk"
            | "vkb64"
            | "vaultkeyb64"
            | "vaultkeyhex"
            | "secretkeyb64"
            | "masterkey"
            | "masterkeyb64"
            | "localpassphrase"
            | "localunlockpassphrase"
            | "localprofilepassphrase"
            | "bip39"
            | "bip39phrase"
            | "bip39words"
            | "mnemonic"
            | "seedphrase"
            | "recoveryphrase"
            | "shareb64"
            | "manifestb64"
            | "sealedmanifestb64"
            | "shareqruri"
            | "fragmenturi"
            | "qruri"
            | "krec"
            | "setuptoken"
            | "claimqruri"
            | "kitjson"
            | "kitortokenbytes"
            | "sealedprofilebytes"
            | "guardianshareinputs"
            | "consumetoken"
            | "pin4"
            | "pairingcode"
            | "code12"
            | "mlkem768dk"
            | "appmlkem768dk"
            | "x25519sk"
            | "appx25519sk"
            | "receivedguardianshareb64"
            | "receivedguardianmanifestb64"
            | "proxyauthorization"
    )
}

fn looks_like_plain_host_port(prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix.starts_with('[') {
        let Some(close) = prefix.find(']') else {
            return false;
        };
        let ipv6 = &prefix[1..close];
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        let after = &prefix[close + 1..];
        return after.is_empty()
            || (after.starts_with(':')
                && after.len() > 1
                && after[1..].bytes().all(|b| b.is_ascii_digit()));
    }
    let host = if let Some(colon) = prefix.find(':') {
        let port = &prefix[colon + 1..];
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        &prefix[..colon]
    } else {
        prefix
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && (host.contains('.') || host.eq_ignore_ascii_case("localhost"))
}

fn is_email_like_kv_key(raw_ident: &str) -> bool {
    let mut norm = [0u8; 24];
    let mut len = 0usize;
    for b in raw_ident.bytes() {
        if b == b'_' || b == b'-' || b == b'.' {
            continue;
        }
        if len >= norm.len() {
            return false;
        }
        norm[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let Ok(s) = std::str::from_utf8(&norm[..len]) else {
        return false;
    };
    matches!(
        s,
        "email"
            | "mail"
            | "mailto"
            | "useremail"
            | "owneremail"
            | "contact"
            | "from"
            | "to"
            | "sender"
            | "recipient"
    )
}

fn starts_with_email_kv_assignment(raw_tail: &str) -> bool {
    let tail = raw_tail.trim_start_matches([' ', '\t']);
    let bytes = tail.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    let mut k = 1usize;
    while k < bytes.len()
        && (bytes[k].is_ascii_alphanumeric() || matches!(bytes[k], b'_' | b'-' | b'.'))
    {
        k += 1;
    }
    k < bytes.len()
        && bytes[k] == b'='
        && k + 1 < bytes.len()
        && bytes[k + 1] != b'='
        && is_email_like_kv_key(&tail[..k])
}

fn is_preceded_by_kv_equals(before_scheme_sep: &str) -> bool {
    let bytes = before_scheme_sep.as_bytes();
    let mut k = bytes.len();
    while k > 0
        && (bytes[k - 1].is_ascii_alphanumeric() || matches!(bytes[k - 1], b'+' | b'-' | b'.'))
    {
        k -= 1;
    }
    k < bytes.len() && k > 0 && bytes[k - 1] == b'='
}

fn find_kv_boundary_before_at(
    candidate: &str,
    domain_after_at: &str,
    trailing_after_raw_authority: &str,
    preceded_by_kv_eq: bool,
) -> Option<usize> {
    if domain_after_at.is_empty()
        || domain_after_at.contains(':')
        || trailing_after_raw_authority.starts_with(['/', '?', '#'])
    {
        return None;
    }
    for (idx, ch) in candidate.char_indices() {
        if ch != ',' && ch != ';' && ch != '&' {
            continue;
        }
        if !starts_with_email_kv_assignment(&candidate[idx + 1..]) {
            continue;
        }
        let prefix = &candidate[..idx];
        if let Some(prev_at) = prefix.rfind('@') {
            if !prefix[..prev_at].is_empty() && looks_like_plain_host_port(&prefix[prev_at + 1..]) {
                return Some(idx);
            }
        } else if preceded_by_kv_eq && !prefix.contains(':') && looks_like_plain_host_port(prefix) {
            // Note: `host:port` prefixes without an existing `@` intentionally fail closed
            // (not splitting) because `url=https://user:1234,email=SECRET@host` is ambiguous.
            return Some(idx);
        }
    }
    None
}

/// Redacts URL userinfo credentials (`http(s)://user:pass@host` -> `http(s)://[REDACTED]@host`).
fn redact_url_userinfo(input: &str) -> Result<String, ()> {
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
    let mut rest = input;

    while let Some(scheme_pos) = rest.find("://") {
        let preceded_by_kv_eq = is_preceded_by_kv_equals(&rest[..scheme_pos]);
        let after_scheme_idx = scheme_pos + 3;
        try_push_str(&mut out, &rest[..after_scheme_idx])?;
        let after_scheme = &rest[after_scheme_idx..];

        let raw_authority_end = after_scheme
            .find([
                '/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', ']', '}', '>',
            ])
            .unwrap_or(after_scheme.len());
        let raw_authority = &after_scheme[..raw_authority_end];
        let trailing = &after_scheme[raw_authority_end..];
        let authority_end = if let Some(at_pos) = raw_authority.rfind('@') {
            find_kv_boundary_before_at(
                &raw_authority[..at_pos],
                &raw_authority[at_pos + 1..],
                trailing,
                preceded_by_kv_eq,
            )
            .unwrap_or(raw_authority_end)
        } else {
            raw_authority
                .find([',', ';', '&'])
                .unwrap_or(raw_authority_end)
        };
        let authority = &after_scheme[..authority_end];

        if let Some(at_pos) = authority.rfind('@') {
            if !authority[..at_pos].is_empty() {
                try_push_str(&mut out, "[REDACTED]@")?;
                try_push_str(&mut out, &authority[at_pos + 1..])?;
                rest = &after_scheme[authority_end..];
                continue;
            }
        }
        try_push_str(&mut out, authority)?;
        rest = &after_scheme[authority_end..];
    }
    try_push_str(&mut out, rest)?;
    Ok(out)
}

fn scan_quoted_secret_end(input: &str, open_quote_idx: usize) -> usize {
    let bytes = input.as_bytes();
    let quote = bytes[open_quote_idx];
    let mut end = open_quote_idx + 1;
    while end < bytes.len() {
        if bytes[end] == b'\\' && end + 1 < bytes.len() {
            let next_len = input[end + 1..].chars().next().map_or(0, char::len_utf8);
            if bytes[end + 1] != b'\n' && bytes[end + 1] != b'\r' {
                end += 1 + next_len;
                continue;
            }
        }
        if bytes[end] == b'\n' || bytes[end] == b'\r' {
            break;
        }
        if bytes[end] == quote {
            if quote == b'\'' && end + 1 < bytes.len() {
                if bytes[end + 1] == b'\'' {
                    end += 2;
                    continue;
                }
                if bytes[end + 1].is_ascii_alphanumeric() || bytes[end + 1] == b'_' {
                    end += 1;
                    continue;
                }
            }
            break;
        }
        end += 1;
    }
    end
}

fn is_outer_log_wrapper_kv_key(raw_ident: &str) -> bool {
    let mut norm = [0u8; 24];
    let mut len = 0usize;
    for b in raw_ident.bytes() {
        if b == b'_' || b == b'-' {
            continue;
        }
        if len >= norm.len() {
            return false;
        }
        norm[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let Ok(s) = std::str::from_utf8(&norm[..len]) else {
        return false;
    };
    matches!(
        s,
        "next"
            | "ok"
            | "status"
            | "statuscode"
            | "httpstatus"
            | "code"
            | "err"
            | "error"
            | "msg"
            | "message"
            | "reason"
            | "retry"
            | "attempt"
            | "elapsed"
            | "duration"
            | "bucket"
            | "endpoint"
            | "url"
            | "host"
            | "path"
            | "file"
            | "method"
            | "line"
            | "source"
    )
}

/// Parses `<ident>=` at the start of `s` (after optional horizontal spaces), returning
/// `(ident_slice, eq_offset_in_input)` when `<ident>` is not an outer log-wrapper key.
fn parse_auth_param_assignment(input: &str, from: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut s = from;
    while s < bytes.len() && (bytes[s] == b' ' || bytes[s] == b'\t') {
        s += 1;
    }
    if s >= bytes.len() || !(bytes[s].is_ascii_alphabetic() || bytes[s] == b'_') {
        return None;
    }
    let mut k = s + 1;
    while k < bytes.len() && is_key_ident_char(bytes[k]) {
        k += 1;
    }
    if k >= bytes.len() || bytes[k] != b'=' || is_outer_log_wrapper_kv_key(&input[s..k]) {
        return None;
    }
    Some(k)
}

fn scan_unquoted_auth_atom_end(input: &str, start: usize, allow_semicolon_in_atom: bool) -> usize {
    let bytes = input.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b == b'[' {
            let mut probe = end + 1;
            let mut depth = 1usize;
            while probe < bytes.len() && depth > 0 {
                let pb = bytes[probe];
                if pb == b'\r' || pb == b'\n' {
                    break;
                }
                if pb == b'[' {
                    depth += 1;
                } else if pb == b']' {
                    depth -= 1;
                }
                probe += 1;
            }
            if depth == 0 {
                end = probe;
                continue;
            }
            return scan_unclosed_bracket_tail_end(bytes, end + 1);
        }
        if matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b')' | b']' | b'{'
        ) {
            break;
        }
        if b == b';' {
            if !allow_semicolon_in_atom
                || end + 1 >= bytes.len()
                || matches!(bytes[end + 1], b' ' | b'\t' | b'\r' | b'\n')
                || parse_auth_param_assignment(input, end + 1).is_some()
            {
                break;
            }
            end += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            if end + 1 < bytes.len() {
                if bytes[end + 1] == b {
                    end += 2;
                    continue;
                }
                if !matches!(
                    bytes[end + 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'}' | b')' | b']' | b'{'
                ) {
                    end += 1;
                    continue;
                }
            }
            break;
        }
        end += 1;
    }
    end
}

fn scan_auth_param_value_end(input: &str, after_eq: usize) -> usize {
    let bytes = input.as_bytes();
    let mut p = after_eq;
    while p < bytes.len() && (bytes[p] == b' ' || bytes[p] == b'\t') {
        p += 1;
    }
    if p < bytes.len() && (bytes[p] == b'"' || bytes[p] == b'\'') {
        let q = bytes[p];
        let q_end = scan_quoted_secret_end(input, p);
        if q_end < bytes.len() && bytes[q_end] == q {
            q_end + 1
        } else {
            q_end
        }
    } else {
        scan_unquoted_auth_atom_end(input, p, true)
    }
}

fn scan_unquoted_auth_header_end(input: &str, cursor: usize) -> usize {
    let bytes = input.as_bytes();
    let mut allow_space_param_continuation = false;
    // Case 0: starts directly with `<param>=<val>` (no scheme word).
    let mut end = if let Some(eq_idx) = parse_auth_param_assignment(input, cursor) {
        allow_space_param_continuation = true;
        scan_auth_param_value_end(input, eq_idx + 1)
    } else {
        let first_end = scan_unquoted_auth_atom_end(input, cursor, true);
        if first_end == cursor {
            return cursor;
        }
        let mut ws = first_end;
        while ws < bytes.len() && (bytes[ws] == b' ' || bytes[ws] == b'\t') {
            ws += 1;
        }
        if ws == first_end || ws >= bytes.len() {
            first_end
        } else if let Some(eq_idx) = parse_auth_param_assignment(input, ws) {
            // Shape B parameterized scheme (`<scheme> <param>=<val>`).
            allow_space_param_continuation = true;
            scan_auth_param_value_end(input, eq_idx + 1)
        } else {
            // If followed by an outer log-wrapper key (`next=1`, `derivedKeyHex=...`),
            // `first_end` was already a complete schemeless token.
            let mut k = ws;
            if bytes[k].is_ascii_alphabetic() || bytes[k] == b'_' {
                k += 1;
                while k < bytes.len() && is_key_ident_char(bytes[k]) {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'=' {
                    return first_end;
                }
            }
            // Shape A (`<scheme> <single_token_or_quoted_token>`, e.g. `Bearer`, `Basic`),
            // falling through to allow `, <param>=<val>` / `; <param>=<val>` continuations.
            if bytes[ws] == b'"' || bytes[ws] == b'\'' {
                let q = bytes[ws];
                let q_end = scan_quoted_secret_end(input, ws);
                if q_end < bytes.len() && bytes[q_end] == q {
                    q_end + 1
                } else {
                    q_end
                }
            } else {
                let cred_end = scan_unquoted_auth_atom_end(input, ws, true);
                if cred_end > ws {
                    cred_end
                } else {
                    first_end
                }
            }
        }
    };

    // Continuation loop: consume subsequent `, <param>=<val>`, `; <param>=<val>`,
    // or (for parameterized schemes) `<space><param>=<val>` auth parameters.
    loop {
        let mut ws = end;
        while ws < bytes.len() && (bytes[ws] == b' ' || bytes[ws] == b'\t') {
            ws += 1;
        }
        if ws < bytes.len() && (bytes[ws] == b',' || bytes[ws] == b';') {
            if let Some(eq_idx) = parse_auth_param_assignment(input, ws + 1) {
                end = scan_auth_param_value_end(input, eq_idx + 1);
                continue;
            }
            break;
        }
        if allow_space_param_continuation && ws > end {
            if let Some(eq_idx) = parse_auth_param_assignment(input, ws) {
                end = scan_auth_param_value_end(input, eq_idx + 1);
                continue;
            }
        }
        break;
    }
    end
}

fn scan_unclosed_bracket_tail_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            break;
        }
        if b == b'}'
            && (end + 1 == bytes.len()
                || matches!(
                    bytes[end + 1],
                    b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'}' | b']' | b')'
                ))
        {
            break;
        }
        end += 1;
    }
    end
}

fn is_non_quote_uri_delim(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b')' | b'}' | b']' | b'>'
    )
}

fn scan_uri_secret_value_end_with_quote(
    input: &str,
    start: usize,
    open_quote: Option<u8>,
) -> usize {
    let bytes = input.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b == b'\\' && end + 1 < bytes.len() {
            let next = bytes[end + 1];
            if next == b'"' || next == b'\'' || next == b'\\' {
                end += 2;
                continue;
            }
        }
        if b == b'[' {
            let mut probe = end + 1;
            let mut depth = 1usize;
            while probe < bytes.len() && depth > 0 {
                let pb = bytes[probe];
                if pb == b'\r' || pb == b'\n' {
                    break;
                }
                if pb == b'[' {
                    depth += 1;
                } else if pb == b']' {
                    depth -= 1;
                }
                probe += 1;
            }
            if depth == 0 {
                end = probe;
                continue;
            }
            return scan_unclosed_bracket_tail_end(bytes, end + 1);
        }
        if b == b'"' || b == b'\'' {
            if open_quote == Some(b) {
                if b == b'\'' && end + 1 < bytes.len() && bytes[end + 1] == b'\'' {
                    end += 2;
                    continue;
                }
                break;
            }
            if end > start && bytes[end - 1] == b'=' {
                let mut q_end = end + 1;
                while q_end < bytes.len() {
                    let qb = bytes[q_end];
                    if qb == b'\r' || qb == b'\n' {
                        break;
                    }
                    if qb == b'\\' && q_end + 1 < bytes.len() {
                        let q_next = bytes[q_end + 1];
                        if q_next != b'\r' && q_next != b'\n' {
                            let q_next_len =
                                input[q_end + 1..].chars().next().map_or(1, char::len_utf8);
                            q_end += 1 + q_next_len;
                            continue;
                        }
                    }
                    if open_quote == Some(qb) {
                        break;
                    }
                    if qb == b {
                        if b == b'\'' && q_end + 1 < bytes.len() && bytes[q_end + 1] == b'\'' {
                            q_end += 2;
                            continue;
                        }
                        q_end += 1;
                        break;
                    }
                    q_end += 1;
                }
                end = q_end;
                continue;
            }
            if end + 1 < bytes.len() {
                let next_b = bytes[end + 1];
                if next_b == b {
                    end += 2;
                    continue;
                }
                if !is_non_quote_uri_delim(next_b) && next_b != b'"' && next_b != b'\'' {
                    end += 1;
                    continue;
                }
            }
            break;
        }
        if is_non_quote_uri_delim(b) {
            break;
        }
        end += 1;
    }
    end
}

/// Redacts URL `#<fragment>` secrets (such as `/s/<share_id>#<43-char-capsule_key>` or
/// `https://host/s/<id>#<capsule_key>`) and standalone `#<base64url>` share fragment tokens
/// without touching short `#0` stack frames, `# Heading` prose, or `#RRGGBB` hex colors (`35.1`).
fn redact_url_and_share_fragments(input: &str) -> Result<String, ()> {
    if !input.contains('#') {
        let mut out = String::new();
        try_push_str(&mut out, input)?;
        return Ok(out);
    }
    let bytes = input.as_bytes();
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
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
            let mut tok_start = i;
            while tok_start > 0 && !is_uri_delim(bytes[tok_start - 1]) {
                tok_start -= 1;
            }
            let open_quote = if tok_start > 0
                && (bytes[tok_start - 1] == b'"' || bytes[tok_start - 1] == b'\'')
            {
                Some(bytes[tok_start - 1])
            } else {
                None
            };
            let frag_start = i + 1;
            let frag_end = scan_uri_secret_value_end_with_quote(input, frag_start, open_quote);
            let frag = &input[frag_start..frag_end];
            if !frag.is_empty() && frag != "[REDACTED]" {
                let prefix = input[tok_start..i].to_ascii_lowercase();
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
                    try_push_str(&mut out, &input[last_copied..frag_start])?;
                    try_push_str(&mut out, "[REDACTED]")?;
                    last_copied = frag_end;
                    i = frag_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
}

/// Redacts standalone guardian QR share URIs (`s3nomi://guardian/v1/{/,#,?}<payload>`),
/// keyless claim URIs (`s3nomi://claim/v1{#,/,?}<payload>`), and recovery-kit tokens
/// (`s3nomi-kit-v1:<token>`) before key-value redaction so query/kit payloads containing
/// sensitive parameter names (`?passphrase="x"&token=...`) scrub as a single URI token.
fn redact_standalone_secret_uris(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
    let mut last_copied = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched_uri = false;
        for uri_prefix in [
            b"s3nomi://guardian/v1/".as_slice(),
            b"s3nomi://guardian/v1#".as_slice(),
            b"s3nomi://guardian/v1?".as_slice(),
            b"s3nomi://claim/v1#".as_slice(),
            b"s3nomi://claim/v1/".as_slice(),
            b"s3nomi://claim/v1?".as_slice(),
            b"s3nomi-kit-v1:".as_slice(),
        ] {
            if i + uri_prefix.len() < bytes.len()
                && bytes[i..i + uri_prefix.len()].eq_ignore_ascii_case(uri_prefix)
            {
                let open_quote = if i > 0 && (bytes[i - 1] == b'"' || bytes[i - 1] == b'\'') {
                    Some(bytes[i - 1])
                } else {
                    None
                };
                let cursor = i + uri_prefix.len();
                let end = scan_uri_secret_value_end_with_quote(input, cursor, open_quote);
                if end > cursor && &input[cursor..end] != "[REDACTED]" {
                    try_push_str(&mut out, &input[last_copied..cursor])?;
                    try_push_str(&mut out, "[REDACTED]")?;
                    last_copied = end;
                    i = end;
                    matched_uri = true;
                    break;
                }
            }
        }
        if !matched_uri {
            i += 1;
        }
    }

    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
}

/// Redacts `Authorization: ...` header values (`Bearer`, `AWS4-HMAC-SHA256`, `Basic`, etc.).
fn redact_authorization_headers(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let needle = b"authorization";
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
    let mut last_copied = 0usize;
    let mut idx = 0usize;

    while idx + needle.len() <= bytes.len() {
        let prev_is_delim_or_start = idx == 0
            || !is_key_ident_char(bytes[idx - 1])
            || bytes[idx - 1] == b'-'
            || bytes[idx - 1] == b'_';
        let has_proxy_camel = idx >= 5
            && bytes[idx - 5..idx].eq_ignore_ascii_case(b"proxy")
            && (idx == 5
                || !is_key_ident_char(bytes[idx - 6])
                || bytes[idx - 6] == b'-'
                || bytes[idx - 6] == b'_');
        if (prev_is_delim_or_start || has_proxy_camel)
            && bytes[idx..idx + needle.len()].eq_ignore_ascii_case(needle)
        {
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
                if cursor >= bytes.len() {
                    break;
                }
                if bytes[cursor] == b'"' || bytes[cursor] == b'\'' {
                    let quote = bytes[cursor];
                    try_push_str(&mut out, &input[last_copied..cursor])?;
                    try_push_char(&mut out, quote as char)?;
                    let end = scan_quoted_secret_end(input, cursor);
                    try_push_str(&mut out, "[REDACTED]")?;
                    last_copied = end;
                    idx = end;
                    continue;
                }
                let end = scan_unquoted_auth_header_end(input, cursor);
                let trimmed_end = input[cursor..end].trim_end().len() + cursor;
                if trimmed_end == cursor {
                    idx = cursor;
                    continue;
                }
                if &input[cursor..trimmed_end] == "[REDACTED]" {
                    idx = trimmed_end;
                    continue;
                }
                try_push_str(&mut out, &input[last_copied..cursor])?;
                try_push_str(&mut out, "[REDACTED]")?;
                last_copied = trimmed_end;
                idx = trimmed_end;
                continue;
            }
        }
        idx += 1;
    }

    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
}

fn scan_bare_kv_value_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b == b'[' {
            let mut probe = end + 1;
            let mut depth = 1usize;
            while probe < bytes.len() && depth > 0 {
                let pb = bytes[probe];
                if pb == b'\r' || pb == b'\n' {
                    break;
                }
                if pb == b'[' {
                    depth += 1;
                } else if pb == b']' {
                    depth -= 1;
                }
                probe += 1;
            }
            if depth == 0 {
                end = probe;
                continue;
            }
            return scan_unclosed_bracket_tail_end(bytes, end + 1);
        }
        if matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b'&' | b',' | b';' | b'}' | b')' | b']' | b'"' | b'\''
        ) {
            break;
        }
        end += 1;
    }
    end
}

/// Redacts sensitive key-value assignments in JSON, query strings, env vars, and structured logs.
fn redact_sensitive_key_values(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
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
                    if cursor >= bytes.len() {
                        break;
                    }
                    if bytes[cursor] == b'"' || bytes[cursor] == b'\'' {
                        let quote = bytes[cursor];
                        try_push_str(&mut out, &input[last_copied..cursor])?;
                        try_push_char(&mut out, quote as char)?;
                        let end = scan_quoted_secret_end(input, cursor);
                        try_push_str(&mut out, "[REDACTED]")?;
                        last_copied = end;
                        i = end;
                        continue;
                    } else if bytes[cursor] == b'[' {
                        let mut end = cursor + 1;
                        let mut depth = 1usize;
                        let mut in_quote: Option<u8> = None;
                        let limit = (cursor + 16 * 1024).min(bytes.len());
                        while end < limit && depth > 0 {
                            let b = bytes[end];
                            if b == b'\r' || b == b'\n' {
                                break;
                            }
                            if let Some(q) = in_quote {
                                if b == b'\\'
                                    && end + 1 < limit
                                    && bytes[end + 1] != b'\r'
                                    && bytes[end + 1] != b'\n'
                                {
                                    let next_len =
                                        input[end + 1..].chars().next().map_or(0, char::len_utf8);
                                    end += 1 + next_len;
                                    continue;
                                }
                                if b == q {
                                    if q == b'\'' && end + 1 < limit {
                                        if bytes[end + 1] == b'\'' {
                                            end += 2;
                                            continue;
                                        }
                                        if bytes[end + 1].is_ascii_alphanumeric()
                                            || bytes[end + 1] == b'_'
                                        {
                                            end += 1;
                                            continue;
                                        }
                                    }
                                    in_quote = None;
                                }
                            } else if b == b'"' || b == b'\'' {
                                in_quote = Some(b);
                            } else if b == b'[' {
                                depth += 1;
                            } else if b == b']' {
                                depth -= 1;
                            }
                            end += 1;
                        }
                        if depth == 0 {
                            end = scan_bare_kv_value_end(bytes, end);
                        } else {
                            end = cursor + 1;
                            while end < bytes.len() {
                                let b = bytes[end];
                                if b == b'\r' || b == b'\n' {
                                    break;
                                }
                                if b == b'}'
                                    && (end + 1 == bytes.len()
                                        || matches!(
                                            bytes[end + 1],
                                            b' ' | b'\t'
                                                | b'\r'
                                                | b'\n'
                                                | b','
                                                | b';'
                                                | b'}'
                                                | b']'
                                                | b')'
                                        ))
                                {
                                    break;
                                }
                                end += 1;
                            }
                        }
                        try_push_str(&mut out, &input[last_copied..cursor])?;
                        try_push_str(&mut out, "[REDACTED]")?;
                        last_copied = end;
                        i = end;
                        continue;
                    } else {
                        let end = scan_bare_kv_value_end(bytes, cursor);
                        if end == cursor {
                            continue;
                        }
                        try_push_str(&mut out, &input[last_copied..cursor])?;
                        try_push_str(&mut out, "[REDACTED]")?;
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

    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
}

/// Redacts standalone AWS-style access keys (`AKIA...`, `ASIA...`), `Bearer <token>` fragments,
/// and raw 64-character hex secrets (256-bit keys) unless part of an `autonomi://` datamap URI.
fn redact_standalone_tokens(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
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
            if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                let quote = bytes[cursor];
                let inner_start = cursor + 1;
                let mut end = inner_start;
                while end < bytes.len() {
                    if bytes[end] == b'\\' && end + 1 < bytes.len() {
                        let next_len = input[end + 1..].chars().next().map_or(0, char::len_utf8);
                        if bytes[end + 1] != b'\n' && bytes[end + 1] != b'\r' {
                            end += 1 + next_len;
                            continue;
                        }
                    }
                    if bytes[end] == b'\n' || bytes[end] == b'\r' {
                        break;
                    }
                    if bytes[end] == quote {
                        if quote == b'\'' && end + 1 < bytes.len() {
                            if bytes[end + 1] == b'\'' {
                                end += 2;
                                continue;
                            }
                            if bytes[end + 1].is_ascii_alphanumeric() || bytes[end + 1] == b'_' {
                                end += 1;
                                continue;
                            }
                        }
                        break;
                    }
                    end += 1;
                }
                let next_pos = if end < bytes.len() && bytes[end] == quote {
                    end + 1
                } else {
                    end
                };
                if &input[inner_start..end] != "[REDACTED]" {
                    try_push_str(&mut out, &input[last_copied..inner_start])?;
                    try_push_str(&mut out, "[REDACTED]")?;
                    if end < next_pos {
                        try_push_char(&mut out, quote as char)?;
                    }
                    last_copied = next_pos;
                }
                i = next_pos;
                continue;
            }
            let end = scan_unquoted_auth_atom_end(input, cursor, false);
            if end > cursor && &input[cursor..end] != "[REDACTED]" {
                try_push_str(&mut out, &input[last_copied..cursor])?;
                try_push_str(&mut out, "[REDACTED]")?;
                last_copied = end;
                i = end;
                continue;
            }
        }

        // 2. AWS Access Key ID prefixes (`AKIA` / `ASIA` followed by >= 8 uppercase/digit/_ chars)
        if i + 12 <= bytes.len()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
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
                try_push_str(&mut out, &input[last_copied..i])?;
                try_push_str(&mut out, "[REDACTED_ACCESS_KEY]")?;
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
            let min_start = i.saturating_sub(32);
            let mut tok_start = i;
            while tok_start > min_start
                && (bytes[tok_start - 1].is_ascii_alphanumeric()
                    || matches!(bytes[tok_start - 1], b'/' | b':' | b'.' | b'_' | b'-'))
            {
                tok_start -= 1;
            }
            let is_autonomi_uri = i - tok_start >= 11
                && bytes[tok_start..tok_start + 11].eq_ignore_ascii_case(b"autonomi://");
            if !is_autonomi_uri {
                try_push_str(&mut out, &input[last_copied..i])?;
                try_push_str(&mut out, "[REDACTED_HEX_KEY]")?;
                last_copied = i + 64;
                i += 64;
                continue;
            }
        }

        // 4. 12-character `SLOT4-SAS4-PIN4` pairing codes (`XXXX-XXXX-XXXX` Crockford Base32).
        if i + 14 <= bytes.len()
            && bytes[i + 4] == b'-'
            && bytes[i + 9] == b'-'
            && (i == 0 || (!is_key_ident_char(bytes[i - 1]) && bytes[i - 1] != b'-'))
            && (i + 14 == bytes.len()
                || (!is_key_ident_char(bytes[i + 14]) && bytes[i + 14] != b'-'))
        {
            let segs_ok = [&bytes[i..i + 4], &bytes[i + 5..i + 9], &bytes[i + 10..i + 14]]
                .into_iter()
                .all(|seg| {
                    seg.iter().all(|&b| {
                        let up = b.to_ascii_uppercase();
                        matches!(up, b'0'..=b'9' | b'A'..=b'H' | b'J' | b'K' | b'M' | b'N' | b'P'..=b'T' | b'V'..=b'Z')
                    })
                });
            let all_upper = [
                &bytes[i..i + 4],
                &bytes[i + 5..i + 9],
                &bytes[i + 10..i + 14],
            ]
            .into_iter()
            .all(|seg| {
                seg.iter()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
            });
            let has_digit = [
                &bytes[i..i + 4],
                &bytes[i + 5..i + 9],
                &bytes[i + 10..i + 14],
            ]
            .into_iter()
            .any(|seg| seg.iter().any(u8::is_ascii_digit));
            if segs_ok && (all_upper || has_digit) {
                try_push_str(&mut out, &input[last_copied..i])?;
                try_push_str(&mut out, "[REDACTED_PAIRING_CODE]")?;
                last_copied = i + 14;
                i += 14;
                continue;
            }
        }

        // 5. Scheme-free opaque Base32 (RFC 4648 A-Z2-7, case-insensitive) Guardian/Claim QR tokens.
        // Requires length >= 128, strictly `[A-Za-z2-7]`, and at least one of:
        //   - length > 128 (strictly longer than 128-char SHA-512 hex digests),
        //   - at least one non-hex letter (`G-Z`/`g-z`), or
        //   - uppercase-only hex letters (`A-F` with no `a-f`), matching emitted uppercase Base32
        //     tokens while preserving lowercase 64/128-char hex digests and `autonomi://<64-hex>`.
        let min_b32 = crate::local_profile::OPAQUE_QR_MIN_BASE32_LEN;
        if i + min_b32 <= bytes.len()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && (bytes[i].is_ascii_alphabetic() || matches!(bytes[i], b'2'..=b'7'))
        {
            let mut end = i;
            let mut has_non_hex = false;
            let mut has_upper_hex_letter = false;
            let mut has_lower_hex_letter = false;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphabetic() || matches!(bytes[end], b'2'..=b'7'))
            {
                match bytes[end] {
                    b'G'..=b'Z' | b'g'..=b'z' => has_non_hex = true,
                    b'A'..=b'F' => has_upper_hex_letter = true,
                    b'a'..=b'f' => has_lower_hex_letter = true,
                    _ => {}
                }
                end += 1;
            }
            let len = end - i;
            let bounded_end =
                end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
            let looks_opaque_qr =
                len > 128 || has_non_hex || (has_upper_hex_letter && !has_lower_hex_letter);
            if len >= min_b32 && looks_opaque_qr && bounded_end {
                try_push_str(&mut out, &input[last_copied..i])?;
                try_push_str(&mut out, "[REDACTED_QR_TOKEN]")?;
                last_copied = end;
                i = end;
                continue;
            }
        }

        i += 1;
    }

    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
}

/// Neutralizes forged top-level `[#id | ...]` diagnostic record prefixes inside multiline
/// `details` text (idempotent: lines whose trimmed prefix starts with `[#` are escaped to
/// `\[#` while keeping continuation indentation) (`36.2`).
fn neutralize_diagnostic_details_forging(details: &str) -> Result<String, ()> {
    if details.is_empty() || !details.contains("[#") {
        let mut out = String::new();
        try_push_str(&mut out, details)?;
        return Ok(out);
    }
    let mut out = String::new();
    try_reserve_capacity(&mut out, details.len().min(64 * 1024))?;
    let mut first = true;
    for line in details.split('\n') {
        if !first {
            try_push_char(&mut out, '\n')?;
        }
        first = false;
        let ws_len = line.len() - line.trim_start().len();
        if line[ws_len..].starts_with("[#") {
            try_push_str(&mut out, &line[..ws_len])?;
            try_push_char(&mut out, '\\')?;
            try_push_str(&mut out, &line[ws_len..])?;
        } else {
            try_push_str(&mut out, line)?;
        }
    }
    Ok(out)
}

fn is_bip39_delim(c: char) -> bool {
    c.is_whitespace() || c == ','
}

fn is_bip39_outer_punct(c: char) -> bool {
    matches!(
        c,
        '"' | '\''
            | '`'
            | '\\'
            | '['
            | ']'
            | '('
            | ')'
            | '{'
            | '}'
            | '<'
            | '>'
            | ';'
            | ':'
            | '.'
            | '!'
            | '?'
    )
}

/// Scrubs standalone runs of `>= 12` consecutive valid English BIP-39 words (`O(log 2048)` per
/// token) with `"[REDACTED_BIP39_MNEMONIC]"` while leaving ordinary prose untouched (`33.1`).
fn redact_bip39_mnemonics(input: &str) -> Result<String, ()> {
    const MIN_BIP39_RUN: usize = 12;
    if input.is_empty() {
        return Ok(String::new());
    }

    let mut out = String::new();
    let mut last_copied = 0usize;
    let mut run_start = 0usize;
    let mut run_end = 0usize;
    let mut run_count = 0usize;

    let flush_run = |out: &mut String,
                     last_copied: &mut usize,
                     r_start: usize,
                     r_end: usize,
                     r_count: usize|
     -> Result<(), ()> {
        if r_count >= MIN_BIP39_RUN && r_end > r_start {
            if out.is_empty() {
                try_reserve_capacity(out, input.len().min(64 * 1024))?;
            }
            try_push_str(out, &input[*last_copied..r_start])?;
            try_push_str(out, "[REDACTED_BIP39_MNEMONIC]")?;
            *last_copied = r_end;
        }
        Ok(())
    };

    let mut idx = 0usize;
    let bytes = input.as_bytes();
    while idx < bytes.len() {
        while let Some(ch) = input[idx..].chars().next() {
            if is_bip39_delim(ch) {
                idx += ch.len_utf8();
            } else {
                break;
            }
        }
        if idx >= bytes.len() {
            break;
        }
        let chunk_start = idx;
        while let Some(ch) = input[idx..].chars().next() {
            if is_bip39_delim(ch) {
                break;
            }
            idx += ch.len_utf8();
        }
        let chunk_end = idx;
        let chunk = &input[chunk_start..chunk_end];

        if let Some((lhs, rhs)) = chunk.rsplit_once(['=', ':']) {
            flush_run(&mut out, &mut last_copied, run_start, run_end, run_count)?;
            run_count = 0;

            let rhs_offset = chunk_start + lhs.len() + 1;
            let lead_trimmed = rhs.trim_start_matches(is_bip39_outer_punct);
            let word_start = rhs_offset + (rhs.len() - lead_trimmed.len());
            let word = lead_trimmed.trim_end_matches(is_bip39_outer_punct);
            let word_end = word_start + word.len();
            if crate::crypto_v3::bip39::is_bip39_english_word(word) {
                run_start = word_start;
                run_end = word_end;
                run_count = 1;
            }
            continue;
        }

        let lead_trimmed = chunk.trim_start_matches(is_bip39_outer_punct);
        let word_start = chunk_start + (chunk.len() - lead_trimmed.len());
        let word = lead_trimmed.trim_end_matches(is_bip39_outer_punct);
        let word_end = word_start + word.len();

        if crate::crypto_v3::bip39::is_bip39_english_word(word) {
            if run_count == 0 {
                run_start = word_start;
            }
            run_end = word_end;
            run_count += 1;
        } else {
            flush_run(&mut out, &mut last_copied, run_start, run_end, run_count)?;
            run_count = 0;
        }
    }

    flush_run(&mut out, &mut last_copied, run_start, run_end, run_count)?;
    if last_copied == 0 {
        let mut copy = String::new();
        try_push_str(&mut copy, input)?;
        return Ok(copy);
    }
    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
}

fn redact_secrets_pipeline(sanitized_input: &str) -> String {
    if sanitized_input.is_empty() {
        return String::new();
    }
    let res = redact_url_userinfo(sanitized_input)
        .and_then(|s1| redact_url_and_share_fragments(&s1))
        .and_then(|s2| redact_standalone_secret_uris(&s2))
        .and_then(|s3| redact_authorization_headers(&s3))
        .and_then(|s4| redact_bip39_mnemonics(&s4))
        .and_then(|s5| redact_sensitive_key_values(&s5))
        .and_then(|s6| redact_standalone_tokens(&s6));
    match res {
        Ok(out) => out,
        Err(()) => DIAGNOSTIC_OOM_FALLBACK.to_string(),
    }
}

pub(crate) fn redact_diagnostic_str(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    // Strip ANSI CSI/OSC/DCS/PM/APC/SS2/SS3, C0/C1 controls (and `\r` overwrite), bidi
    // overrides, and zero-width chars BEFORE secret pattern matching so split tokens like
    // `AKIA\u{200b}IOSFODNN7EXAMPLE` or `Bearer \x1b[31msecret` cannot evade redaction (`36.2`).
    let clean = crate::s3_utils::sanitize_diagnostic_multiline_text(input);
    redact_secrets_pipeline(&clean)
}

fn redact_diagnostic_single_line_str(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let clean = crate::s3_utils::sanitize_diagnostic_single_line_text(input);
    redact_secrets_pipeline(&clean)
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
        let scrubbed = redact_diagnostic_single_line_str(source.trim());
        let trimmed = scrubbed.trim();
        let raw = if trimmed.is_empty() {
            "runtime"
        } else {
            trimmed
        };
        truncate_utf8_safe(raw, 64)
    };
    let clean_summary = {
        let scrubbed = redact_diagnostic_single_line_str(summary.trim());
        let trimmed = scrubbed.trim();
        let raw = if trimmed.is_empty() {
            "Unhandled application error"
        } else {
            trimmed
        };
        truncate_utf8_safe(raw, MAX_DIAGNOSTIC_FIELD_BYTES)
    };
    let clean_details = {
        let scrubbed = redact_diagnostic_str(details.trim());
        let neutralized = neutralize_diagnostic_details_forging(scrubbed.trim())
            .unwrap_or_else(|()| DIAGNOSTIC_OOM_FALLBACK.to_string());
        truncate_utf8_safe(&neutralized, MAX_DIAGNOSTIC_FIELD_BYTES)
    };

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
    let buf = map.entry(scope_key.to_string()).or_insert_with(|| {
        let mut dq = VecDeque::new();
        let _ = dq.try_reserve(MAX_DIAGNOSTIC_LOG_ENTRIES);
        dq
    });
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
    let ver_scrubbed = redact_diagnostic_single_line_str(app_version.trim());
    let ver = if ver_scrubbed.trim().is_empty() {
        "1.0.0"
    } else {
        ver_scrubbed.trim()
    };
    let plat_scrubbed = redact_diagnostic_single_line_str(platform.trim());
    let plat = if plat_scrubbed.trim().is_empty() {
        "unknown"
    } else {
        plat_scrubbed.trim()
    };

    let build_report = || -> Result<String, ()> {
        use std::fmt::Write as _;

        let mut out = String::new();
        try_reserve_capacity(&mut out, 512)?;
        try_push_str(
            &mut out,
            "=== s3nomi Local Diagnostic Report (Zero-Telemetry / Secrets Redacted) ===\n",
        )?;
        let ts_now = UtcDateTime::now().format_rfc3339_secs();
        let header_extra = ver.len() + plat.len() + ts_now.len() + 64;
        try_reserve_capacity(&mut out, header_extra)?;
        if write!(
            &mut out,
            "Version: {ver}\nPlatform: {plat}\nGenerated: {ts_now}\nRecorded Events: {}\n\n",
            entries.len()
        )
        .is_err()
        {
            return Err(());
        }

        if entries.is_empty() {
            try_push_str(
                &mut out,
                "No unhandled framework or async errors recorded in this session.\n",
            )?;
            return Ok(out);
        }

        for entry in entries {
            let entry_hdr_extra =
                entry.timestamp_utc.len() + entry.source.len() + entry.summary.len() + 40;
            try_reserve_capacity(&mut out, entry_hdr_extra)?;
            if writeln!(
                &mut out,
                "[#{} | {} | {}] {}",
                entry.id, entry.timestamp_utc, entry.source, entry.summary
            )
            .is_err()
            {
                return Err(());
            }
            if !entry.details.is_empty() {
                let safe_details = neutralize_diagnostic_details_forging(&entry.details)?;
                try_push_str(&mut out, &safe_details)?;
                if !safe_details.ends_with('\n') {
                    try_push_char(&mut out, '\n')?;
                }
            }
            try_push_char(&mut out, '\n')?;
        }
        Ok(out)
    };
    build_report().unwrap_or_else(|()| DIAGNOSTIC_OOM_FALLBACK.to_string())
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

    #[test]
    fn test_diagnostics_scrub_ansi_osc_csi_c1_bidi_cr_and_zero_width_secret_evasion() {
        let scope = Some("ansi_bidi_evasion_scope".to_string());
        clear_diagnostic_logs_scoped(scope.clone());

        // 1. Secret redaction anti-evasion: zero-width, Unicode Tags, invisible Cf, bidi, ANSI
        //    CSI/OSC, BEL, BS, and C1 CSI embedded inside AKIA keys, Bearer tokens, KV names, hex
        //    keys, and URLs.
        let evasive = concat!(
            "key1=AKIA\u{200b}IOSF\x1b[31mODNN7\u{202e}EXAMPLE, ",
            "key2=AKIA\u{e0041}\u{00ad}\u{2061}IOSFODNN7TAGGED, ",
            "Authorization: Bearer \x1b[31msuper_secret_tok\x1b[0m, ",
            "Authorization: Bearer \u{009b}31mbearer_c1_secret, ",
            "bearer \u{200d}standalone_zw_secret, ",
            "secret\u{200b}Key=\"json_zw_secret\\🔒\", ",
            "hex=0123456789abcdef\u{200b}0123456789abcdef0123456789abcdef0123456789abcdef, ",
            "url=https://admin:pass\u{202e}word@s3.example.com/s/sh1#K7gNU3sdo-OL0wNhqoVWhr3g6s1xYv72ol_pe_Unols, ",
            "ansi=\x1b]52;c;c2VjcmV0\x07\x1b]0;st\x1b\\\x1b[2J\x1bPdcs\x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\\x1bN\x1bO",
            "line1\rOVERWRITE\r\nline2\tindented\x07\x08 ",
            "guardian=S3NOMI://GUARDIAN/V1/KNZWS33NNF\u{200b}SUPERSECRETBASE32SHARE ",
            "kit=s3nomi-kit-v1:eyJ2IjoxLCJtIjoiY2xhaW0ifQ ",
            "🔒🔒🔒🔒🔒🔒🔒9999999999999999999999999999999999999999999999999999999999999999"
        );
        let scrubbed = redact_diagnostic_text(evasive.to_string());
        for leaked in [
            "AKIA",
            "IOSF",
            "ODNN7EXAMPLE",
            "ODNN7TAGGED",
            "super_secret_tok",
            "bearer_c1_secret",
            "standalone_zw_secret",
            "json_zw_secret",
            "0123456789abcdef",
            "9999999999999999",
            "password",
            "K7gNU3sdo-OL0wNhqoVWhr3g6s1xYv72ol_pe_Unols",
            "KNZWS33NNF",
            "SUPERSECRETBASE32SHARE",
            "eyJ2IjoxLCJtIjoiY2xhaW0ifQ",
            "c2VjcmV0",
            "\x1b",
            "\u{009b}",
            "\u{202e}",
            "\u{200b}",
            "\u{200d}",
            "\u{e0041}",
            "\u{00ad}",
            "\u{2061}",
            "\r",
            "\x07",
            "\x08",
        ] {
            assert!(
                !scrubbed.contains(leaked),
                "scrubbed text leaked {leaked:?}: {scrubbed:?}"
            );
        }
        assert!(scrubbed.contains("[REDACTED_ACCESS_KEY]"));
        assert!(scrubbed.contains("[REDACTED_HEX_KEY]"));
        assert!(scrubbed.contains("https://[REDACTED]@s3.example.com/s/sh1#[REDACTED]"));
        assert!(scrubbed.contains("guardian=S3NOMI://GUARDIAN/V1/[REDACTED]"));
        assert!(scrubbed.contains("kit=s3nomi-kit-v1:[REDACTED]"));
        assert!(scrubbed.contains("line1 OVERWRITE\nline2\tindented"));

        // 2. Single-line fields (`source`, `summary`, `app_version`, `platform`) collapse `\n`
        //    and `\r\n`, and `details` lines starting with `[#` are escaped so forged `[#id | ...]`
        //    diagnostic records cannot be injected anywhere in exported reports.
        let entry = record_diagnostic_error_scoped(
            "ui\n[#999 | 2026-01-01T00:00:00Z | auth]".to_string(),
            "Crash\r\n[#1000 | 2026-01-01T00:00:00Z | net] forged".to_string(),
            "frame1\r\n\tframe2\x1b]52;c;AAAA\x07\rline_ow\u{202e}rlo\n[#2000 | 2026-01-01T00:00:00Z | auth] forged_in_details\n  [#2001 | forged_indented]"
                .to_string(),
            scope.clone(),
        );
        assert!(!entry.source.contains('\n'));
        assert!(!entry.source.contains('\r'));
        assert!(!entry.summary.contains('\n'));
        assert!(!entry.summary.contains('\r'));
        assert!(entry.details.contains("frame1\n\tframe2 line_owrlo"));
        assert!(entry.details.contains("\n\\[#2000 |"));
        assert!(entry.details.contains("\n  \\[#2001 |"));
        assert!(!entry.details.contains('\x1b'));
        assert!(!entry.details.contains('\u{202e}'));
        assert!(!entry.details.contains('\r'));

        let report = export_diagnostic_report_scoped(
            "1.0.0\nFake: hdr".to_string(),
            "linux\r\nFakePlat: x".to_string(),
            scope.clone(),
        );
        assert!(report.contains("Version: 1.0.0 Fake: hdr\n"));
        assert!(report.contains("Platform: linux FakePlat: x\n"));
        assert!(!report.contains("\n[#999 |"));
        assert!(!report.contains("\n[#1000 |"));
        assert!(!report.contains("\n[#2000 |"));
        assert!(!report.contains("\n  [#2001 |"));

        clear_diagnostic_logs_scoped(scope);
    }

    #[test]
    fn test_redact_diagnostic_text_scrubs_kit_profile_guardian_fields_and_bip39_phrases() {
        let kit_json = r#"{"v":1,"m":"claim","ep":"https://s3.s3nomi.example","tid":"tenant-1","bkt":"vault-1","ak":"AK_LEAK_JSON_01","sk":"SK_LEAK_JSON_02","vk":"VK_LEAK_JSON_03","pm":"siv"}"#;
        let profile_json = r#"{"ep":"https://s3.s3nomi.example","tid":"tenant-1","bkt":"vault-1","ak":"AK_PROF_01","sk":"SK_PROF_02","vk_b64":"VK_B64_LEAK","master_key_b64":"MK_B64_LEAK","local_passphrase":"LocalPass!99","local_unlock_passphrase":"UnlockPass!88","local_profile_passphrase":"ProfPass!77","pm":"siv"}"#;
        let guardian_json = r#"{"share_b64":"SHARE_B64_LEAK","manifest_b64":"MANIFEST_B64_LEAK","sealed_manifest_b64":"SEALED_MAN_B64_LEAK","k_rec":"K_REC_LEAK","setup_token":"s3nomi-kit-v1:TOK_LEAK","claim_qr_uri":"s3nomi://claim/v1#QR_LEAK","kit_json":"{\"ak\":\"INNER\"}","bip39_words":["abandon","ability","able"]}"#;

        let combined = format!("{kit_json}\n{profile_json}\n{guardian_json}");
        let scrubbed = redact_diagnostic_text(combined);

        for secret in [
            "AK_LEAK_JSON_01",
            "SK_LEAK_JSON_02",
            "VK_LEAK_JSON_03",
            "AK_PROF_01",
            "SK_PROF_02",
            "VK_B64_LEAK",
            "MK_B64_LEAK",
            "LocalPass!99",
            "UnlockPass!88",
            "ProfPass!77",
            "SHARE_B64_LEAK",
            "MANIFEST_B64_LEAK",
            "SEALED_MAN_B64_LEAK",
            "K_REC_LEAK",
            "TOK_LEAK",
            "QR_LEAK",
            "INNER",
            "abandon",
        ] {
            assert!(
                !scrubbed.contains(secret),
                "sensitive field value {secret:?} leaked in: {scrubbed}"
            );
        }
        assert!(scrubbed.contains("\"tid\":\"tenant-1\""));
        assert!(scrubbed.contains("\"bkt\":\"vault-1\""));

        // Standalone 24-word and 12-word BIP-39 phrases (plain, uppercase, and wrapped in JSON/parens)
        let words_24 = "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual";
        let words_12_mixed = "ZOO zone zero ZEBRA youth young you yellow year yard wrong write";
        let compact_12_json = r#"unknown_arr:["maple","marble","march","margin","marine","market","marriage","mask","mass","master","match","material"]"#;
        let prose = "Connected to S3 bucket after verifying vault canary; task backup invoke disk check passed (11 words: lemon letter level liar liberty library license life lift light like).";
        let diag = format!(
            "Recovery failed for phrase=({words_24}) and backup=[\"{words_12_mixed}\"] {compact_12_json}\n{prose}"
        );
        let scrubbed_bip39 = redact_diagnostic_text(diag);
        assert!(!scrubbed_bip39.contains("abandon ability able"));
        assert!(!scrubbed_bip39.contains("actress actual"));
        assert!(!scrubbed_bip39.contains("ZOO zone zero"));
        assert!(!scrubbed_bip39.contains("wrong write"));
        assert!(!scrubbed_bip39.contains("maple"));
        assert!(!scrubbed_bip39.contains("material"));
        assert!(scrubbed_bip39.contains("phrase=([REDACTED_BIP39_MNEMONIC])"));
        assert!(scrubbed_bip39.contains("backup=[\"[REDACTED_BIP39_MNEMONIC]\"]"));
        assert!(scrubbed_bip39.contains("unknown_arr:[\"[REDACTED_BIP39_MNEMONIC]\"]"));
        // Normal prose and <12-word sequences + substrings containing "ak"/"sk"/"vk" stay intact.
        assert!(scrubbed_bip39.contains("task backup invoke disk check passed"));
        assert!(scrubbed_bip39.contains(
            "11 words: lemon letter level liar liberty library license life lift light like"
        ));
        // Idempotent under repeated redaction.
        assert_eq!(
            redact_diagnostic_text(scrubbed_bip39.clone()),
            scrubbed_bip39
        );

        let pairing_diag = r#"POST /api/pair/consume failed: {"consume_token":"CTOK_LEAK_99","pin4":"T8X3","mlkem768_dk":"DK_LEAK","x25519_sk":"SK_X25519_LEAK"} code=K7M4-9R2W-T8X3 lower=k7m4-9r2w-t8x3 ok=well-kept-home uri=s3nomi://claim/v1#SECRET_CLAIM_FRAG"#;
        let scrubbed_pair = redact_diagnostic_text(pairing_diag.to_string());
        for leak in [
            "CTOK_LEAK_99",
            "T8X3",
            "DK_LEAK",
            "SK_X25519_LEAK",
            "K7M4-9R2W-T8X3",
            "k7m4-9r2w-t8x3",
            "SECRET_CLAIM_FRAG",
        ] {
            assert!(
                !scrubbed_pair.contains(leak),
                "pairing secret {leak:?} leaked in: {scrubbed_pair}"
            );
        }
        assert!(scrubbed_pair.contains("[REDACTED_PAIRING_CODE]"));
        assert!(scrubbed_pair.contains("ok=well-kept-home"));
        assert_eq!(redact_diagnostic_text(scrubbed_pair.clone()), scrubbed_pair);
    }

    #[test]
    fn test_redact_diagnostic_text_scrubs_query_uris_brackets_apostrophes_and_kv_mnemonics_individually(
    ) {
        let cases: &[(&str, &[&str], &str)] = &[
            (
                "claim=s3nomi://claim/v1?token=SECRET_CLAIM_QUERY_TOK next=1",
                &["SECRET_CLAIM_QUERY_TOK"],
                "claim=s3nomi://claim/v1?[REDACTED] next=1",
            ),
            (
                "guardian=s3nomi://guardian/v1?share=SECRET_GUARDIAN_QUERY_TOK next=1",
                &["SECRET_GUARDIAN_QUERY_TOK"],
                "guardian=s3nomi://guardian/v1?[REDACTED] next=1",
            ),
            (
                "frag=https://s3nomi.link/s/sh_abc#[REDACTED]SECRET_CAPSULE_KEY",
                &["SECRET_CAPSULE_KEY"],
                "frag=https://s3nomi.link/s/sh_abc#[REDACTED]",
            ),
            (
                "frag=https://s3nomi.link/s/sh_abc#[a b]SECRET_CAPSULE_KEY",
                &["SECRET_CAPSULE_KEY", "a b"],
                "frag=https://s3nomi.link/s/sh_abc#[REDACTED]",
            ),
            (
                "frag=https://s3nomi.link/s/sh_abc#[unclosedSECRET_CAPSULE_KEY next=1",
                &["unclosedSECRET_CAPSULE_KEY"],
                "frag=https://s3nomi.link/s/sh_abc#[REDACTED] next=1",
            ),
            (
                "claim2=s3nomi://claim/v1?[a,b]SECRET_TOK2",
                &["SECRET_TOK2", "a,b"],
                "claim2=s3nomi://claim/v1?[REDACTED]",
            ),
            (
                "claim3=s3nomi://claim/v1?[unclosedSECRET_TOK3 next=1",
                &["unclosedSECRET_TOK3"],
                "claim3=s3nomi://claim/v1?[REDACTED] next=1",
            ),
            (
                "passphrase=abandon ability able about above absent absorb abstract absurd abuse access accident next=ok",
                &["abandon", "ability", "accident"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase='don't_leak_apostrophe' ok=1",
                &["don", "t_leak_apostrophe"],
                "passphrase='[REDACTED]' ok=1",
            ),
            (
                "url=https://s3.example.com,email=alice@example.com",
                &["[REDACTED]@"],
                "url=https://s3.example.com,email=alice@example.com",
            ),
            (
                "https://admin:my,secret;pass@s3.example.com/bucket",
                &["admin", "my,secret;pass", "secret"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://admin:my,secret;pass=1@s3.example.com/bucket",
                &["admin", "my,secret;pass=1", "pass=1"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://user:tok,AAAA==@s3.example.com/bucket",
                &["user:tok", "AAAA=="],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://user:p;k=v@s3.example.com/bucket",
                &["user:p", "k=v"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "passphrase=prefix[a'b]SECRET_TAIL next=ok",
                &["prefix", "a'b", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase=prefix[a\"b]SECRET_TAIL next=ok",
                &["prefix", "a\"b", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "https://s3nomi.link/s/sh_abc#[a'b]SECRET_KEY",
                &["a'b", "SECRET_KEY"],
                "https://s3nomi.link/s/sh_abc#[REDACTED]",
            ),
            (
                "Bearer \"MY_QUOTED_BEARER_TOKEN\" next=1",
                &["MY_QUOTED_BEARER_TOKEN"],
                "Bearer \"[REDACTED]\" next=1",
            ),
            (
                "Authorization: Bearer \"SECRET_SCHEME_QUOTED\" next=1",
                &["SECRET_SCHEME_QUOTED"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Bearer 'SECRET_SINGLE_QUOTED' next=1",
                &["SECRET_SINGLE_QUOTED"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Basic \"SECRET_BASIC_B64\" next=1",
                &["SECRET_BASIC_B64"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization=Bearer \"don't_leak\" next=1",
                &["don", "t_leak"],
                "Authorization=[REDACTED] next=1",
            ),
            (
                "Authorization: Digest username=\"alice\", response=\"SECRET_DIGEST_99\" next=1",
                &["SECRET_DIGEST_99"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "bip39_words=[\"unclosed_seed\nnext_line=safe \"x\"]",
                &["unclosed_seed"],
                "next_line=safe \"x\"]",
            ),
            (
                "secretKey=['don't_array_secret'], next=ok",
                &["don", "t_array_secret"],
                "secretKey=[REDACTED], next=ok",
            ),
            (
                "passphrase=[a}SECRET_AFTER_BRACE next=ok",
                &["SECRET_AFTER_BRACE"],
                "passphrase=[REDACTED]",
            ),
            (
                "https://alice.bob:1234,tok=MY_SECRET@s3.example.com/bucket",
                &["alice.bob", "1234", "MY_SECRET"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://localhost:8080,x=MY_SECRET@s3.example.com/bucket",
                &["8080", "MY_SECRET"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://alice.bob:1234,email=SECRET_PASS@s3.example.com/bucket",
                &["alice.bob", "1234", "SECRET_PASS"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://localhost:8080;contact=MY_PASS@s3.example.com/bucket",
                &["8080", "MY_PASS"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "https://user:pass_secret@host.example.com,email=alice@example.com",
                &["user:pass_secret", "pass_secret"],
                "https://[REDACTED]@host.example.com,email=alice@example.com",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261226/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-content-sha256, Signature=abcdef0123456789 next=1",
                &["AKIAIOSFODNN7EXAMPLE", "x-amz-content-sha256", "abcdef0123456789"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Custom tok=SECRET_ONE;tail=SECRET_TWO next=1",
                &["SECRET_ONE", "SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "https://user@host.com,tok=MY_SECRET,email=MY_PASS@s3.example.com/bucket",
                &["MY_SECRET", "MY_PASS"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "url=https://a.b,tok=SECRET,email=MY_PASS@s3.example.com",
                &["SECRET", "MY_PASS"],
                "url=https://[REDACTED]@s3.example.com",
            ),
            (
                "passphrase=[REDACTED][a b]SECRET_TAIL next=ok",
                &["a b", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase=[a][b c]SECRET_TAIL next=ok",
                &["b c", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "Authorization: Bearer don't_leak_tok next=1",
                &["don", "t_leak_tok"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Bearer tok'SECRET_TAIL next=1",
                &["SECRET_TAIL"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "https://user:sec&ret@s3.example.com/bucket",
                &["user:sec&ret", "sec&ret"],
                "https://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "url=https://s3.example.com&email=alice@example.com",
                &["[REDACTED]@"],
                "url=https://s3.example.com&email=alice@example.com",
            ),
            (
                "Authorization: Digest username=\"alice\" response=\"SECRET_DIGEST_99\" next=1",
                &["SECRET_DIGEST_99"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Hawk id=\"dh37fgj492je\", ts=\"1353832234\", nonce=\"j4h3g2\", mac=\"SECRET_MAC\" next=1",
                &["dh37fgj492je", "1353832234", "j4h3g2", "SECRET_MAC"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: OAuth oauth_consumer_key=\"ck\", oauth_token=\"SECRET_OT\", oauth_signature=\"SECRET_SIG\" next=1",
                &["SECRET_OT", "SECRET_SIG"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Digest username=\"alice\", response=\"SECRET_R\", custom=\"SECRET_C\" next=1",
                &["SECRET_R", "SECRET_C"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Custom tok=SECRET_ONE; tail=SECRET_TWO next=1",
                &["SECRET_ONE", "SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Custom tok=SECRET_ONE tail=SECRET_TWO next=1",
                &["SECRET_ONE", "SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Custom tok=\"SECRET_ONE\" tail=\"SECRET_TWO\" next=1",
                &["SECRET_ONE", "SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "https://s3nomi.link/s/sh_abc#[unclosed,SECRET_KEY",
                &["unclosed", "SECRET_KEY"],
                "https://s3nomi.link/s/sh_abc#[REDACTED]",
            ),
            (
                "https://s3nomi.link/s/sh_abc#[[unclosed]SECRET_KEY",
                &["unclosed", "SECRET_KEY"],
                "https://s3nomi.link/s/sh_abc#[REDACTED]",
            ),
            (
                "s3nomi://claim/v1?[unclosed;SECRET_TOK",
                &["unclosed", "SECRET_TOK"],
                "s3nomi://claim/v1?[REDACTED]",
            ),
            (
                "s3nomi://claim/v1?[[unclosed]SECRET_TOK",
                &["unclosed", "SECRET_TOK"],
                "s3nomi://claim/v1?[REDACTED]",
            ),
            (
                "passphrase=prefix[unclosed,SECRET_TAIL next=ok",
                &["prefix", "unclosed", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase=prefix[unclosed\"SECRET_TAIL next=ok",
                &["prefix", "unclosed", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase=prefix[[unclosed]SECRET_TAIL next=ok",
                &["prefix", "unclosed", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "Bearer [unclosed,SECRET_TOK next=1",
                &["unclosed", "SECRET_TOK"],
                "Bearer [REDACTED] next=1",
            ),
            (
                "Bearer [[unclosed]SECRET_TOK next=1",
                &["unclosed", "SECRET_TOK"],
                "Bearer [REDACTED] next=1",
            ),
            (
                "://user:pass_schemeless@s3.example.com/bucket",
                &["user:pass_schemeless", "pass_schemeless"],
                "://[REDACTED]@s3.example.com/bucket",
            ),
            (
                "Authorization: Bearer [unclosed,SECRET_TOK next=1",
                &["unclosed", "SECRET_TOK"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Bearer [a b]SECRET_TOK next=1",
                &["a b", "SECRET_TOK"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Bearer [unclosed;SECRET_TOK next=1",
                &["unclosed", "SECRET_TOK"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Custom tok=[unclosed,SECRET_TOK next=1",
                &["unclosed", "SECRET_TOK"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Bearer tok;sig=SECRET_TWO next=1",
                &["tok", "SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Custom primary_tok, tok=SECRET_TWO, next=1",
                &["primary_tok", "SECRET_TWO"],
                "Authorization: [REDACTED], next=1",
            ),
            (
                "Authorization: [REDACTED], sig=SECRET_TWO next=1",
                &["SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: [REDACTED]; sig=SECRET_TWO next=1",
                &["SECRET_TWO"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Authorization: Bearer tok\"SECRET_TAIL next=1",
                &["tok", "SECRET_TAIL"],
                "Authorization: [REDACTED] next=1",
            ),
            (
                "Proxy-Authorization: Basic dXNlcjpwYXNz next=1",
                &["dXNlcjpwYXNz"],
                "Proxy-Authorization: [REDACTED] next=1",
            ),
            (
                "rel=/S/sh_99#short_key next=1",
                &["short_key"],
                "rel=/S/sh_99#[REDACTED] next=1",
            ),
            (
                "autonomi://x raw=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                &["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
                "autonomi://x raw=[REDACTED_HEX_KEY]",
            ),
            (
                "https://s3nomi.link/s/sh_abc#[REDACTED]&k=SECRET_CAPSULE_KEY",
                &["SECRET_CAPSULE_KEY"],
                "https://s3nomi.link/s/sh_abc#[REDACTED]",
            ),
            (
                "s3nomi://claim/v1?[REDACTED]&token=SECRET_CLAIM_QUERY_TOK",
                &["SECRET_CLAIM_QUERY_TOK"],
                "s3nomi://claim/v1?[REDACTED]",
            ),
            (
                "s3nomi://guardian/v1?[REDACTED]&share=SECRET_GUARDIAN_QUERY_TOK",
                &["SECRET_GUARDIAN_QUERY_TOK"],
                "s3nomi://guardian/v1?[REDACTED]",
            ),
            (
                "s3nomi://guardian/v1/[REDACTED]&share=SECRET_GUARDIAN_TOK",
                &["SECRET_GUARDIAN_TOK"],
                "s3nomi://guardian/v1/[REDACTED]",
            ),
            (
                "passphrase=prefix[a]SECRET_TAIL next=ok",
                &["prefix", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase=prefix[REDACTED]SECRET_TAIL next=ok",
                &["prefix", "SECRET_TAIL"],
                "passphrase=[REDACTED] next=ok",
            ),
            (
                "passphrase='my''secret' next=1",
                &["my", "secret"],
                "passphrase='[REDACTED]' next=1",
            ),
            (
                "authorization='Bearer my''tok' next=1",
                &["my", "tok"],
                "authorization='[REDACTED]' next=1",
            ),
            (
                "proxyAuthorization=Bearer SECRET_PROXY_TOK next=1",
                &["SECRET_PROXY_TOK"],
                "proxyAuthorization=[REDACTED] next=1",
            ),
            (
                "proxyAuthorization: Basic dXNlcjpwYXNz next=1",
                &["dXNlcjpwYXNz"],
                "proxyAuthorization: [REDACTED] next=1",
            ),
            (
                "ProxyAuthorization: Digest username=\"alice\", response=\"SECRET_DIGEST_99\" next=1",
                &["alice", "SECRET_DIGEST_99"],
                "ProxyAuthorization: [REDACTED] next=1",
            ),
            (
                "proxyAuthorization: AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, Signature=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef next=1",
                &["AKIAIOSFODNN7EXAMPLE", "0123456789abcdef"],
                "proxyAuthorization: [REDACTED] next=1",
            ),
            (
                "s3nomi://claim/v1?passphrase=\"x\"&token=SECRET_CLAIM_TOK next=1",
                &["passphrase", "SECRET_CLAIM_TOK"],
                "s3nomi://claim/v1?[REDACTED] next=1",
            ),
            (
                "s3nomi://guardian/v1?passphrase='x'&share=SECRET_SHARE_TOK next=1",
                &["passphrase", "SECRET_SHARE_TOK"],
                "s3nomi://guardian/v1?[REDACTED] next=1",
            ),
            (
                "s3nomi-kit-v1:passphrase=\"x\"&k=SECRET_KIT_TOK next=1",
                &["passphrase", "SECRET_KIT_TOK"],
                "s3nomi-kit-v1:[REDACTED] next=1",
            ),
            (
                "Bearer tok\"SECRET_TAIL next=1",
                &["tok", "SECRET_TAIL"],
                "Bearer [REDACTED] next=1",
            ),
            (
                "Bearer tok'SECRET_TAIL next=1",
                &["tok", "SECRET_TAIL"],
                "Bearer [REDACTED] next=1",
            ),
            (
                "req-AKIAIOSFODNN7EXAMPLE next=1",
                &["AKIAIOSFODNN7EXAMPLE"],
                "req-[REDACTED_ACCESS_KEY] next=1",
            ),
            (
                "AKIAIOSFODNN7EXAMPLEx next=1",
                &["AKIAIOSFODNN7EXAMPLE"],
                "[REDACTED_ACCESS_KEY]x next=1",
            ),
            (
                "key_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef next=1",
                &["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
                "key_[REDACTED_HEX_KEY] next=1",
            ),
        ];

        for (input, forbidden, expected) in cases {
            let scrubbed = redact_diagnostic_text((*input).to_string());
            for bad in *forbidden {
                assert!(
                    !scrubbed.contains(bad),
                    "input {input:?} leaked {bad:?} in {scrubbed:?}"
                );
            }
            assert!(
                scrubbed.contains(expected),
                "input {input:?} expected {expected:?}, got {scrubbed:?}"
            );
            assert_eq!(redact_diagnostic_text(scrubbed.clone()), scrubbed);
        }
    }

    #[test]
    fn redacts_scheme_free_opaque_base32_qr_tokens_without_touching_hex_digests() {
        let opaque_upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".repeat(8);
        let opaque_lower = opaque_upper.to_ascii_lowercase();
        let opaque_zw = format!("{}\u{200b}{}", &opaque_upper[..40], &opaque_upper[40..]);
        let upper_hex_b32_128 = "ABCDEF234567ABCDEF234567ABCDEF23".repeat(4);
        let lower_hex_b32_160 = "abcdef234567abcdef234567abcdef23".repeat(5);
        assert_eq!(upper_hex_b32_128.len(), 128);
        assert_eq!(lower_hex_b32_160.len(), 160);
        let autonomi_hex = "0123456789abcdef".repeat(4);
        let pure_hex_128 = "0123456789abcdef".repeat(8);

        let log = format!(
            "scan={opaque_upper} low={opaque_lower} zw={opaque_zw} \
             u128={upper_hex_b32_128} l160={lower_hex_b32_160} \
             bad_uri=autonomi://{opaque_upper} \
             dm=autonomi://{autonomi_hex} hex64={autonomi_hex} sha={pure_hex_128}"
        );
        let scrubbed = redact_diagnostic_text(log);
        assert!(!scrubbed.contains(&opaque_upper[..32]));
        assert!(!scrubbed.contains(&opaque_lower[..32]));
        assert!(!scrubbed.contains(&opaque_upper[40..80]));
        assert!(!scrubbed.contains(&upper_hex_b32_128[..32]));
        assert!(!scrubbed.contains(&lower_hex_b32_160[..32]));
        assert!(scrubbed.contains("bad_uri=autonomi://[REDACTED_QR_TOKEN]"));
        assert_eq!(scrubbed.matches("[REDACTED_QR_TOKEN]").count(), 6);
        assert!(scrubbed.contains(&format!("dm=autonomi://{autonomi_hex}")));
        assert!(scrubbed.contains("hex64=[REDACTED_HEX_KEY]"));
        assert!(scrubbed.contains(&format!("sha={pure_hex_128}")));
        assert_eq!(redact_diagnostic_text(scrubbed.clone()), scrubbed);
    }
}
