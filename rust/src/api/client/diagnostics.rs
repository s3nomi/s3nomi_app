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

#[inline]
fn is_already_redacted_marker(tail: &str) -> bool {
    const MARKER: &str = "[REDACTED]";
    if let Some(after) = tail.strip_prefix(MARKER) {
        return after.is_empty()
            || matches!(
                after.as_bytes()[0],
                b' ' | b'\t'
                    | b'\r'
                    | b'\n'
                    | b'"'
                    | b'\''
                    | b','
                    | b';'
                    | b')'
                    | b'}'
                    | b']'
                    | b'>'
                    | b'&'
            );
    }
    false
}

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
    )
}

/// Redacts URL userinfo credentials (`http(s)://user:pass@host` -> `http(s)://[REDACTED]@host`).
fn redact_url_userinfo(input: &str) -> Result<String, ()> {
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
    let mut rest = input;

    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme_idx = scheme_pos + 3;
        try_push_str(&mut out, &rest[..after_scheme_idx])?;
        let after_scheme = &rest[after_scheme_idx..];

        let authority_end = after_scheme
            .find(['/', '?', '#', ' ', '\t', '\r', '\n', '"', '\'', ')', ']'])
            .unwrap_or(after_scheme.len());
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
            let frag_start = i + 1;
            let mut frag_end = frag_start;
            while frag_end < bytes.len() && !is_uri_delim(bytes[frag_end]) {
                frag_end += 1;
            }
            let frag = &input[frag_start..frag_end];
            if !frag.is_empty() && !is_already_redacted_marker(&input[frag_start..]) {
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

/// Redacts `Authorization: ...` header values (`Bearer`, `AWS4-HMAC-SHA256`, `Basic`, etc.).
fn redact_authorization_headers(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let needle = b"authorization";
    let mut out = String::new();
    try_reserve_capacity(&mut out, input.len().min(64 * 1024))?;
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
                try_push_str(&mut out, &input[last_copied..cursor])?;
                let val_end =
                    if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                        let quote = bytes[cursor];
                        try_push_char(&mut out, quote as char)?;
                        cursor += 1;
                        let mut end = cursor;
                        while end < bytes.len()
                            && bytes[end] != quote
                            && bytes[end] != b'\n'
                            && bytes[end] != b'\r'
                        {
                            end += 1;
                        }
                        try_push_str(&mut out, "[REDACTED]")?;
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
                        try_push_str(&mut out, "[REDACTED]")?;
                        trimmed_end
                    };
                last_copied = val_end;
                idx = val_end;
                continue;
            }
        }
        idx += 1;
    }

    try_push_str(&mut out, &input[last_copied..])?;
    Ok(out)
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
                    try_push_str(&mut out, &input[last_copied..cursor])?;
                    if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                        let quote = bytes[cursor];
                        try_push_char(&mut out, quote as char)?;
                        cursor += 1;
                        let mut end = cursor;
                        while end < bytes.len() {
                            if bytes[end] == b'\\' && end + 1 < bytes.len() {
                                let next_len =
                                    input[end + 1..].chars().next().map_or(0, char::len_utf8);
                                end += 1 + next_len;
                                continue;
                            }
                            if bytes[end] == quote || bytes[end] == b'\n' || bytes[end] == b'\r' {
                                break;
                            }
                            end += 1;
                        }
                        try_push_str(&mut out, "[REDACTED]")?;
                        last_copied = end;
                        i = end;
                        continue;
                    } else if cursor < bytes.len() && bytes[cursor] == b'[' {
                        let mut end = cursor + 1;
                        let mut depth = 1usize;
                        let mut in_quote: Option<u8> = None;
                        let limit = (cursor + 16 * 1024).min(bytes.len());
                        while end < limit && depth > 0 {
                            let b = bytes[end];
                            if let Some(q) = in_quote {
                                if b == b'\\' && end + 1 < limit {
                                    let next_len =
                                        input[end + 1..].chars().next().map_or(0, char::len_utf8);
                                    end += 1 + next_len;
                                    continue;
                                }
                                if b == q {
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
                        if depth != 0 {
                            end = cursor + 1;
                            while end < bytes.len() && !matches!(bytes[end], b'\r' | b'\n' | b'}') {
                                end += 1;
                            }
                        }
                        try_push_str(&mut out, "[REDACTED]")?;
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
                        if is_already_redacted_marker(&input[cursor..]) {
                            let next = cursor + "[REDACTED]".len();
                            try_push_str(&mut out, &input[last_copied..next])?;
                            last_copied = next;
                            i = next;
                        } else {
                            try_push_str(&mut out, "[REDACTED]")?;
                            last_copied = end;
                            i = end;
                        }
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
            let mut end = cursor;
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')' | b'}' | b']'
                )
            {
                end += 1;
            }
            if end > cursor && !is_already_redacted_marker(&input[cursor..]) {
                try_push_str(&mut out, &input[last_copied..cursor])?;
                try_push_str(&mut out, "[REDACTED]")?;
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
            let mut win_start = i.saturating_sub(24);
            while win_start < i && !input.is_char_boundary(win_start) {
                win_start += 1;
            }
            let prefix_window = &input[win_start..i];
            if !prefix_window.contains("autonomi://") {
                try_push_str(&mut out, &input[last_copied..i])?;
                try_push_str(&mut out, "[REDACTED_HEX_KEY]")?;
                last_copied = i + 64;
                i += 64;
                continue;
            }
        }

        // 4. Guardian QR share URIs (`S3NOMI://GUARDIAN/V1/<BASE32>` or `#`), keyless claim URIs
        //    (`s3nomi://claim/v1#<token>` or `/`), and recovery-kit tokens (`s3nomi-kit-v1:<token>`).
        for uri_prefix in [
            b"s3nomi://guardian/v1/".as_slice(),
            b"s3nomi://guardian/v1#".as_slice(),
            b"s3nomi://claim/v1#".as_slice(),
            b"s3nomi://claim/v1/".as_slice(),
            b"s3nomi-kit-v1:".as_slice(),
        ] {
            if i + uri_prefix.len() < bytes.len()
                && bytes[i..i + uri_prefix.len()].eq_ignore_ascii_case(uri_prefix)
            {
                let cursor = i + uri_prefix.len();
                let mut end = cursor;
                while end < bytes.len()
                    && !matches!(
                        bytes[end],
                        b' ' | b'\t'
                            | b'\r'
                            | b'\n'
                            | b'"'
                            | b'\''
                            | b','
                            | b';'
                            | b')'
                            | b'}'
                            | b']'
                            | b'>'
                    )
                {
                    end += 1;
                }
                if end > cursor && !is_already_redacted_marker(&input[cursor..]) {
                    try_push_str(&mut out, &input[last_copied..cursor])?;
                    try_push_str(&mut out, "[REDACTED]")?;
                    last_copied = end;
                    i = end;
                    break;
                }
            }
        }
        if i < last_copied {
            continue;
        }

        // 5. 12-character `SLOT4-SAS4-PIN4` pairing codes (`XXXX-XXXX-XXXX` Crockford Base32).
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
        .and_then(|s2| redact_authorization_headers(&s2))
        .and_then(|s3| redact_sensitive_key_values(&s3))
        .and_then(|s4| redact_standalone_tokens(&s4))
        .and_then(|s5| redact_bip39_mnemonics(&s5));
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
}
