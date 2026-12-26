//! Structured error codes, `[s3nomi:<code>]` JS wire-tag formatting, bearer `DataMap` redaction,
//! and `OutOfBandUdpBlocked` vs `OutOfBandP2pFailed` classification (`34.3`).

use std::fmt;

/// Error codes emitted by `s3nomi_oob_wasm`, serialized with `[s3nomi:<wire_tag>]` prefixes that
/// round-trip 1:1 through `S3nomiErrorFormatter.tryParseCodeName` in Dart (`34.2`, `34.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobWasmErrorCode {
    StreamInterrupted,
    AeadDecryptionFailed,
    OutOfBandNotCommitted,
    OutOfBandUdpBlocked,
    OutOfBandP2pFailed,
    OutOfBandCoordinateInvalid,
    NonV3BespokeCiphertext,
    ShareLinkExpiredOrRevoked,
    ShareCapsuleInvalid,
    InvalidEndpoint,
    ObjectTooLargeForBuffer,
    Cancelled,
    ServerFakeCommitDetected,
}

impl OobWasmErrorCode {
    /// Exact wire tag matching `rust/src/errors.rs` (`S3nomiErrorCode::as_wire_tag`) and FRB's
    /// generated Dart `S3nomiErrorCode.<variant>.name` (note capital second `P` in
    /// `"outOfBandP2PFailed"`).
    #[inline]
    pub const fn as_wire_tag(self) -> &'static str {
        match self {
            Self::StreamInterrupted => "streamInterrupted",
            Self::AeadDecryptionFailed => "aeadDecryptionFailed",
            Self::OutOfBandNotCommitted => "outOfBandNotCommitted",
            Self::OutOfBandUdpBlocked => "outOfBandUdpBlocked",
            Self::OutOfBandP2pFailed => "outOfBandP2PFailed",
            Self::OutOfBandCoordinateInvalid => "outOfBandCoordinateInvalid",
            Self::NonV3BespokeCiphertext => "nonV3BespokeCiphertext",
            Self::ShareLinkExpiredOrRevoked => "shareLinkExpiredOrRevoked",
            Self::ShareCapsuleInvalid => "shareCapsuleInvalid",
            Self::InvalidEndpoint => "invalidEndpoint",
            Self::ObjectTooLargeForBuffer => "objectTooLargeForBuffer",
            Self::Cancelled => "cancelled",
            Self::ServerFakeCommitDetected => "serverFakeCommitDetected",
        }
    }
}

/// Structured error produced inside `s3nomi_oob_wasm` (`34.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobWasmError {
    pub code: OobWasmErrorCode,
    pub message: String,
}

impl OobWasmError {
    #[inline]
    pub fn new(code: OobWasmErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: redact_oob_diagnostic(&message.into()),
        }
    }

    #[inline]
    pub fn not_committed(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::OutOfBandNotCommitted, message)
    }

    #[inline]
    pub fn udp_blocked(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::OutOfBandUdpBlocked, message)
    }

    #[inline]
    pub fn p2p_failed(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::OutOfBandP2pFailed, message)
    }

    #[inline]
    pub fn coordinate_invalid(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::OutOfBandCoordinateInvalid, message)
    }

    #[inline]
    pub fn invalid_endpoint(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::InvalidEndpoint, message)
    }

    #[inline]
    pub fn too_large(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::ObjectTooLargeForBuffer, message)
    }

    #[inline]
    pub fn stream_interrupted(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::StreamInterrupted, message)
    }

    #[inline]
    pub fn aead_decryption_failed(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::AeadDecryptionFailed, message)
    }

    #[inline]
    pub fn non_v3_bespoke_ciphertext(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::NonV3BespokeCiphertext, message)
    }

    #[inline]
    pub fn share_link_expired_or_revoked(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::ShareLinkExpiredOrRevoked, message)
    }

    #[inline]
    pub fn share_capsule_invalid(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::ShareCapsuleInvalid, message)
    }

    #[inline]
    pub fn server_fake_commit_detected(message: impl Into<String>) -> Self {
        Self::new(OobWasmErrorCode::ServerFakeCommitDetected, message)
    }

    #[inline]
    pub fn cancelled() -> Self {
        Self {
            code: OobWasmErrorCode::Cancelled,
            message: "Transfer cancelled".to_string(),
        }
    }

    /// Encodes `[s3nomi:<wire_tag>] <message>` for JS `Error` exceptions across `wasm-bindgen`.
    #[inline]
    pub fn to_wire_string(&self) -> String {
        format!("[s3nomi:{}] {}", self.code.as_wire_tag(), self.message)
    }
}

impl fmt::Display for OobWasmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire_string())
    }
}

impl std::error::Error for OobWasmError {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SensitiveMatchKind {
    AutonomiUri,
    EncToken,
    RawToken,
    JsonDataMapKey,
}

fn find_ascii_case_insensitive(haystack: &str, needle_lower: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || hb.len() < nb.len() {
        return None;
    }
    hb.windows(nb.len())
        .position(|win| win.eq_ignore_ascii_case(nb))
}

fn find_next_sensitive_token(s: &str) -> Option<(usize, usize, SensitiveMatchKind)> {
    const PATTERNS: &[(&str, SensitiveMatchKind)] = &[
        ("autonomi://", SensitiveMatchKind::AutonomiUri),
        ("enc:", SensitiveMatchKind::EncToken),
        ("raw:", SensitiveMatchKind::RawToken),
        ("\"infos\"", SensitiveMatchKind::JsonDataMapKey),
        ("\"src_hash\"", SensitiveMatchKind::JsonDataMapKey),
        ("\"dst_hash\"", SensitiveMatchKind::JsonDataMapKey),
        ("\"pre_hash\"", SensitiveMatchKind::JsonDataMapKey),
    ];

    PATTERNS
        .iter()
        .filter_map(|(pat, kind)| {
            find_ascii_case_insensitive(s, pat).map(|idx| (idx, pat.len(), *kind))
        })
        .min_by_key(|(idx, _, _)| *idx)
}

/// Advances JSON brace/string scanner state across `chunk`, returning `Some(end_offset)` as soon
/// as `depth` transitions back to `0` (when `stop_at_zero` is `true`).
fn scan_json_brace_state(
    chunk: &str,
    depth: &mut usize,
    in_string: &mut bool,
    escaped: &mut bool,
    stop_at_zero: bool,
) -> Option<usize> {
    for (i, &b) in chunk.as_bytes().iter().enumerate() {
        if *in_string {
            if *escaped {
                *escaped = false;
            } else if b == b'\\' {
                *escaped = true;
            } else if b == b'"' {
                *in_string = false;
            }
            continue;
        }
        match b {
            b'"' => *in_string = true,
            b'{' => *depth += 1,
            b'}' => {
                *depth = depth.saturating_sub(1);
                if stop_at_zero && *depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Given `s` starting with `{`, returns the byte offset immediately after the matching closing `}`
/// (respecting JSON string literals and backslash escapes), or `s.len()` if unclosed/malformed.
fn skip_balanced_json_object(s: &str) -> usize {
    if s.as_bytes().first() != Some(&b'{') {
        return 0;
    }
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    scan_json_brace_state(s, &mut depth, &mut in_string, &mut escaped, true).unwrap_or(s.len())
}

/// Given `open_prefix` starting at an unclosed `{` and `tail` continuing immediately after
/// `open_prefix`, returns the byte offset in `tail` immediately after the matching closing `}` (or
/// `tail.len()` if the object remains unclosed).
fn skip_remaining_json_object(open_prefix: &str, tail: &str) -> usize {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let _ = scan_json_brace_state(open_prefix, &mut depth, &mut in_string, &mut escaped, false);
    if depth == 0 {
        return 0;
    }
    scan_json_brace_state(tail, &mut depth, &mut in_string, &mut escaped, true)
        .unwrap_or(tail.len())
}

/// Returns the byte index of the outermost unclosed `{` inside `s`, if any.
fn find_unclosed_open_brace(s: &str) -> Option<usize> {
    let mut stack = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    for (i, &b) in s.as_bytes().iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => stack.push(i),
            b'}' => {
                let _ = stack.pop();
            }
            _ => {}
        }
    }
    stack.first().copied()
}

fn skip_scalar_token(s: &str) -> usize {
    s.find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | ']' | ',' | ';'))
        .unwrap_or(s.len())
}

fn is_key_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_sensitive_field_name(raw_ident: &str) -> bool {
    let norm: String = raw_ident
        .bytes()
        .filter(|b| *b != b'_' && *b != b'-')
        .map(|b| (b as char).to_ascii_lowercase())
        .collect();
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

        // 2. AWS Access Key ID prefixes (`AKIA` / `ASIA` followed by >= 8 uppercase/digit/_ chars)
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

        // 3. Raw 64-character hex tokens (256-bit derived vault keys), while preserving public
        // WebRTC Direct `/p2p/<64-hex>` peer IDs and `chunk <64-hex>` BLAKE3 content addresses.
        if i + 64 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && bytes[i..i + 64].iter().all(|b| b.is_ascii_hexdigit())
            && (i + 64 == bytes.len() || !bytes[i + 64].is_ascii_hexdigit())
        {
            let mut win_start = i.saturating_sub(24);
            while win_start < i && !input.is_char_boundary(win_start) {
                win_start += 1;
            }
            let lower_win = input[win_start..i].to_ascii_lowercase();
            let is_safe_public_id = lower_win.contains("autonomi://")
                || lower_win.ends_with("/p2p/")
                || lower_win.ends_with("chunk ");
            if !is_safe_public_id {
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

fn redact_share_url_fragments(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last_copied = 0usize;
    let mut i = 0usize;
    let is_uri_delim = |b: u8| {
        matches!(
            b,
            b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'}' | b'>' | b',' | b';'
        )
    };
    let is_b64url_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';

    while i < bytes.len() {
        if bytes[i] == b'#' {
            let frag_start = i + 1;
            let mut frag_end = frag_start;
            while frag_end < bytes.len() && !is_uri_delim(bytes[frag_end]) {
                frag_end += 1;
            }
            let frag = &input[frag_start..frag_end];
            if !frag.is_empty() && frag != "[REDACTED]" {
                let mut tok_start = i;
                while tok_start > 0 && !is_uri_delim(bytes[tok_start - 1]) {
                    tok_start -= 1;
                }
                let prefix = &input[tok_start..i];
                let is_share_url = prefix.contains("://")
                    || prefix.contains("/s/")
                    || prefix.starts_with("s/")
                    || prefix.contains("/_s3nomi/shares/")
                    || prefix.ends_with("share.html");
                let is_high_entropy = frag.len() >= 22 && frag.bytes().all(is_b64url_char);
                if is_share_url || is_high_entropy {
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

/// Scrubs bearer `autonomi://...` URIs (both hex and balanced/malformed JSON, case-insensitively),
/// `enc:`/`raw:` tokens, bare `DataMap` JSON fields (`"infos"`, `"src_hash"`, `"dst_hash"`,
/// `"pre_hash"`), share URL `#fragment` keys, URL userinfo credentials (`scheme://user:pass@host`),
/// `Authorization:` headers, sensitive `key=value` / `key: value` secret fields, standalone `Bearer`
/// / `AKIA` / `ASIA` credentials, and bare 64-hex secret keys from diagnostic strings (`34.3`, `35.2`).
pub fn redact_oob_diagnostic(input: &str) -> String {
    let mut scrubbed = String::with_capacity(input.len().min(320));
    let mut rest = input;

    while let Some((idx, pat_len, kind)) = find_next_sensitive_token(rest) {
        scrubbed.push_str(&rest[..idx]);
        let after_match = &rest[idx..];
        let after_prefix = &after_match[pat_len..];

        match kind {
            SensitiveMatchKind::AutonomiUri => {
                scrubbed.push_str("autonomi://[REDACTED]");
                let trimmed_ws = after_prefix.trim_start_matches([' ', '\t']);
                let ws_len = after_prefix.len() - trimmed_ws.len();
                if trimmed_ws.starts_with('{') {
                    let obj_end = skip_balanced_json_object(trimmed_ws);
                    rest = &after_prefix[ws_len + obj_end..];
                } else {
                    let tok_end = skip_scalar_token(after_prefix);
                    rest = &after_prefix[tok_end..];
                }
            }
            SensitiveMatchKind::EncToken | SensitiveMatchKind::RawToken => {
                let canonical = if kind == SensitiveMatchKind::EncToken {
                    "enc:[REDACTED]"
                } else {
                    "raw:[REDACTED]"
                };
                scrubbed.push_str(canonical);
                let tok_end = skip_scalar_token(after_prefix);
                rest = &after_prefix[tok_end..];
            }
            SensitiveMatchKind::JsonDataMapKey => {
                if let Some(open_brace_idx) = find_unclosed_open_brace(&scrubbed) {
                    let tail_end =
                        skip_remaining_json_object(&scrubbed[open_brace_idx..], after_match);
                    scrubbed.truncate(open_brace_idx);
                    scrubbed.push_str("[REDACTED_DATAMAP]");
                    rest = &after_match[tail_end..];
                } else {
                    scrubbed.push_str("[REDACTED_DATAMAP]");
                    rest = "";
                    break;
                }
            }
        }
    }

    if !rest.is_empty() {
        scrubbed.push_str(rest);
    }

    let scrubbed = redact_share_url_fragments(&scrubbed);
    let scrubbed = redact_url_userinfo(&scrubbed);
    let scrubbed = redact_authorization_headers(&scrubbed);
    let scrubbed = redact_sensitive_key_values(&scrubbed);
    let scrubbed = redact_standalone_tokens(&scrubbed);

    if scrubbed.chars().count() > 320 {
        let mut truncated: String = scrubbed.chars().take(320).collect();
        truncated.push_str("...");
        truncated
    } else {
        scrubbed
    }
}

fn is_webrtc_udp_policy_blocked_message(lower: &str) -> bool {
    lower.contains("disable_non_proxied_udp")
        || lower.contains("zero local ice candidates")
        || lower.contains("no local ice candidates")
        || lower.contains("ice candidate gathering blocked")
        || lower.contains("non-proxied udp blocked")
        || lower.contains("non-proxied udp is blocked")
}

/// Classifies an initial WebRTC Direct bootstrap/handshake failure into
/// [`OobWasmErrorCode::OutOfBandUdpBlocked`] when 100% of WebRTC peers fail ICE/DTLS/SDP setup
/// or browser policy blocks non-proxied UDP (`disable_non_proxied_udp` / zero local ICE
/// candidates), or [`OobWasmErrorCode::OutOfBandP2pFailed`] for post-handshake protocol
/// rejections.
pub fn classify_webrtc_connect_error(raw: &str) -> OobWasmError {
    let lower = raw.to_ascii_lowercase();
    if is_webrtc_udp_policy_blocked_message(&lower) {
        return OobWasmError::udp_blocked(format!(
            "WebRTC Direct UDP/ICE blocked by browser policy or extension (zero local ICE candidates / disable_non_proxied_udp): {}",
            redact_oob_diagnostic(raw)
        ));
    }
    if lower.contains("network_mismatch")
        || lower.contains("does not support the shared storage protocol")
    {
        return OobWasmError::p2p_failed(format!(
            "Autonomi WebRTC Direct protocol mismatch: {}",
            redact_oob_diagnostic(raw)
        ));
    }
    OobWasmError::udp_blocked(format!(
        "Unable to establish WebRTC Direct UDP/ICE session with any Autonomi bootstrap peer: {}",
        redact_oob_diagnostic(raw)
    ))
}

/// Classifies a chunk retrieval error from `ant_core::data::Client`, taking into account both
/// initial bootstrap status and the live `connected_peers` count so post-bootstrap 100% WebRTC/UDP
/// peer loss is reliably classified as [`OobWasmErrorCode::OutOfBandUdpBlocked`].
pub fn classify_webrtc_fetch_error(
    err: &ant_core::data::Error,
    was_bootstrapped: bool,
    connected_peers: usize,
) -> OobWasmError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    let transport_or_quorum_failure = matches!(
        err,
        ant_core::data::Error::Network(_)
            | ant_core::data::Error::Timeout(_)
            | ant_core::data::Error::InsufficientPeers(_)
    ) || lower.contains("insufficientpeers")
        || lower.contains("insufficient peers")
        || lower.contains("webrtc peer connection failed")
        || lower.contains("datachannel failed")
        || lower.contains("datachannel closed")
        || lower.contains("rtcpeerconnection")
        || lower.contains("failed-connection cache")
        || lower.contains("client pool is closed");

    let looks_all_seeds_unreachable = is_webrtc_udp_policy_blocked_message(&lower)
        || lower.contains("could not connect to any webrtcdirect seed")
        || lower.contains("bootstrap lookup timed out")
        || lower.contains("no bootstrap peers")
        || ((connected_peers == 0 || !was_bootstrapped) && transport_or_quorum_failure);

    if looks_all_seeds_unreachable {
        OobWasmError::udp_blocked(format!(
            "All Autonomi WebRTC Direct peers failed ICE/DTLS handshake ({connected_peers} connected peers): {}",
            redact_oob_diagnostic(&msg)
        ))
    } else {
        OobWasmError::p2p_failed(format!(
            "Autonomi WebRTC Direct chunk fetch failed: {}",
            redact_oob_diagnostic(&msg)
        ))
    }
}

/// Maps `ant_core::data::Client::chunk_get` outcomes into [`OobWasmError`], catching `ant-core`'s
/// `Ok(None)` return when 100% of WebRTC peers failed transport/dial (`connected_peers == 0`) so it
/// surfaces as [`OobWasmErrorCode::OutOfBandUdpBlocked`] instead of a false `NotFound` (`34.3`).
pub fn map_chunk_get_outcome<T>(
    res: Result<Option<T>, ant_core::data::Error>,
    was_bootstrapped: bool,
    connected_peers: usize,
) -> Result<Option<T>, OobWasmError> {
    match res {
        Ok(Some(chunk)) => Ok(Some(chunk)),
        Ok(None) => {
            if connected_peers == 0 {
                Err(OobWasmError::udp_blocked(
                    "All Autonomi WebRTC Direct peer connections failed during chunk retrieval (0 connected peers)",
                ))
            } else {
                Ok(None)
            }
        }
        Err(err) => Err(classify_webrtc_fetch_error(
            &err,
            was_bootstrapped,
            connected_peers,
        )),
    }
}
