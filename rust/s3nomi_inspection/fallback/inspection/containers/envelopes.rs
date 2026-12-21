//! Encrypted envelope container inspectors: binary & PEM-armored `age-encryption.org/v1`,
//! binary & ASCII-armored OpenPGP (`-----BEGIN PGP MESSAGE-----`), and zero-knowledge backup
//! repository KDF envelopes (`restic`, `kopia`, Cryptomator, and `borg`).

use std::borrow::Cow;

use super::{ContainerVerdict, contains_subslice, find_subslice};
use crate::gateway::inspection::entropy::{
    calculate_entropy_slice, has_long_ascii_prose_run, has_utf8_prose_span,
    is_plausible_encrypted_substream,
};

const AGE_ARMOR_BEGIN: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const AGE_ARMOR_END: &[u8] = b"-----END AGE ENCRYPTED FILE-----";
const PGP_ARMOR_BEGIN: &[u8] = b"-----BEGIN PGP MESSAGE-----";
const PGP_ARMOR_END: &[u8] = b"-----END PGP MESSAGE-----";

const BORG_README_V1: &[u8] =
    b"This is a Borg Backup repository.\nSee https://borgbackup.readthedocs.io/\n";
const BORG_README_V1_CRLF: &[u8] =
    b"This is a Borg Backup repository.\r\nSee https://borgbackup.readthedocs.io/\r\n";
const BORG_README_LEGACY: &[u8] = b"This is a Borg repository\n";
const BORG_README_LEGACY_CRLF: &[u8] = b"This is a Borg repository\r\n";

/// Decodes a canonical standard RFC 4648 Base64 token (`A-Za-z0-9+/`, optional `=` padding,
/// zero unused trailing bits) into at most `max_decoded_len` bytes.
pub(in crate::gateway::inspection) fn decode_std_base64_bounded(
    raw: &[u8],
    max_decoded_len: usize,
) -> Option<Vec<u8>> {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return None;
    }
    let mut pad = 0usize;
    while pad < 2 && s.len() > pad && s[s.len() - 1 - pad] == b'=' {
        pad += 1;
    }
    let body = &s[..s.len() - pad];
    if body.is_empty() {
        return None;
    }
    if pad > 0 && !(body.len() + pad).is_multiple_of(4) {
        return None;
    }
    let rem = body.len() % 4;
    if rem == 1 || (pad == 2 && rem != 2) || (pad == 1 && rem != 3) {
        return None;
    }
    let extra = match rem {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return None,
    };
    let out_len = (body.len() / 4).checked_mul(3)?.checked_add(extra)?;
    if out_len > max_decoded_len {
        return None;
    }

    let mut out = Vec::with_capacity(out_len);
    let mut quad = [0u8; 4];
    let mut q_idx = 0usize;
    let mut last_sextet = 0u8;
    for &b in body {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        last_sextet = val;
        quad[q_idx] = val;
        q_idx += 1;
        if q_idx == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            q_idx = 0;
        }
    }
    if (rem == 2 && (last_sextet & 0x0F) != 0)
        || (rem == 3 && (last_sextet & 0x03) != 0)
    {
        return None;
    }
    if q_idx == 2 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
    } else if q_idx == 3 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }
    Some(out)
}

/// Decodes a canonical RFC 4648 Base64url token (`A-Za-z0-9-_`, optional `=` padding,
/// zero unused trailing bits) into at most `max_decoded_len` bytes.
fn decode_url_base64_bounded(
    raw: &[u8],
    max_decoded_len: usize,
) -> Option<Vec<u8>> {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return None;
    }
    let mut pad = 0usize;
    while pad < 2 && s.len() > pad && s[s.len() - 1 - pad] == b'=' {
        pad += 1;
    }
    let body = &s[..s.len() - pad];
    if body.is_empty() {
        return None;
    }
    if pad > 0 && !(body.len() + pad).is_multiple_of(4) {
        return None;
    }
    let rem = body.len() % 4;
    if rem == 1 || (pad == 2 && rem != 2) || (pad == 1 && rem != 3) {
        return None;
    }
    let extra = match rem {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return None,
    };
    let out_len = (body.len() / 4).checked_mul(3)?.checked_add(extra)?;
    if out_len > max_decoded_len {
        return None;
    }

    let mut out = Vec::with_capacity(out_len);
    let mut quad = [0u8; 4];
    let mut q_idx = 0usize;
    let mut last_sextet = 0u8;
    for &b in body {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        last_sextet = val;
        quad[q_idx] = val;
        q_idx += 1;
        if q_idx == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            q_idx = 0;
        }
    }
    if (rem == 2 && (last_sextet & 0x0F) != 0)
        || (rem == 3 && (last_sextet & 0x03) != 0)
    {
        return None;
    }
    if q_idx == 2 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
    } else if q_idx == 3 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }
    Some(out)
}

/// Decodes an even-length ASCII hexadecimal string into raw bytes.
fn decode_exact_hex(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for pair in raw.chunks_exact(2) {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            b'A'..=b'F' => pair[0] - b'A' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            b'A'..=b'F' => pair[1] - b'A' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Parses an exact 36-byte RFC 4122 UUID (`8-4-4-4-12` hex with variant `10xx`), returning its 16 raw bytes.
fn parse_rfc4122_uuid_bytes(raw: &[u8]) -> Option<[u8; 16]> {
    if raw.len() != 36
        || raw[8] != b'-'
        || raw[13] != b'-'
        || raw[18] != b'-'
        || raw[23] != b'-'
    {
        return None;
    }
    let mut hex_compact = [0u8; 32];
    hex_compact[0..8].copy_from_slice(&raw[0..8]);
    hex_compact[8..12].copy_from_slice(&raw[9..13]);
    hex_compact[12..16].copy_from_slice(&raw[14..18]);
    hex_compact[16..20].copy_from_slice(&raw[19..23]);
    hex_compact[20..32].copy_from_slice(&raw[24..36]);
    let vec = decode_exact_hex(&hex_compact)?;
    let bytes: [u8; 16] = vec.try_into().ok()?;
    let version = bytes[6] >> 4;
    let variant_ok = (bytes[8] & 0xC0) == 0x80;
    ((1..=8).contains(&version) && variant_ok).then_some(bytes)
}

/// Strips at most 4 leading CR/LF bytes before an ASCII-armor header line.
fn strip_leading_armor_newlines(slice: &[u8]) -> Option<&[u8]> {
    let mut i = 0usize;
    while i < slice.len() && i < 4 && matches!(slice[i], b'\r' | b'\n') {
        i += 1;
    }
    if i < slice.len() && matches!(slice[i], b'\r' | b'\n') {
        return None;
    }
    Some(&slice[i..])
}

/// Returns `true` if `slice` starts with a supported ASCII-armored encrypted container banner.
pub(in crate::gateway::inspection) fn starts_with_ascii_armor_banner(
    slice: &[u8],
) -> bool {
    let Some(s) = strip_leading_armor_newlines(slice) else {
        return false;
    };
    s.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----\n")
        || s.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----\r\n")
        || s.starts_with(b"-----BEGIN PGP MESSAGE-----\n")
        || s.starts_with(b"-----BEGIN PGP MESSAGE-----\r\n")
}

/// Decodes an `age-encryption.org/v1` Base64 stanza body or header MAC (`A-Za-z0-9+/`, optional
/// `=`/`==` padding) into at most `max_decoded_len` bytes.
fn decode_age_base64_bounded(
    raw: &[u8],
    max_decoded_len: usize,
) -> Option<Vec<u8>> {
    let s = raw.trim_ascii();
    if s.is_empty() {
        return None;
    }
    let mut pad = 0usize;
    while pad < 2 && s.len() > pad && s[s.len() - 1 - pad] == b'=' {
        pad += 1;
    }
    let body = &s[..s.len() - pad];
    if body.is_empty() {
        return None;
    }
    if pad > 0 && !(body.len() + pad).is_multiple_of(4) {
        return None;
    }
    let rem = body.len() % 4;
    if rem == 1 || (pad == 2 && rem != 2) || (pad == 1 && rem != 3) {
        return None;
    }
    let extra = match rem {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return None,
    };
    let out_len = (body.len() / 4).checked_mul(3)?.checked_add(extra)?;
    if out_len > max_decoded_len {
        return None;
    }

    let mut out = Vec::with_capacity(out_len);
    let mut quad = [0u8; 4];
    let mut q_idx = 0usize;
    for &b in body {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        quad[q_idx] = val;
        q_idx += 1;
        if q_idx == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            out.push((quad[1] << 4) | (quad[2] >> 2));
            out.push((quad[2] << 6) | quad[3]);
            q_idx = 0;
        }
    }
    if q_idx == 2 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
    } else if q_idx == 3 {
        out.push((quad[0] << 2) | (quad[1] >> 4));
        out.push((quad[1] << 4) | (quad[2] >> 2));
    }
    Some(out)
}

/// Verifies that a decoded `age` wrapped file key or header MAC (`>= 16` bytes) is high-entropy
/// binary key material rather than Base64-encoded ASCII or UTF-8 prose.
fn is_valid_decoded_age_key_material(bytes: &[u8]) -> bool {
    bytes.len() >= 16
        && is_plausible_encrypted_substream(bytes)
        && !has_long_ascii_prose_run(bytes, 24)
        && !has_utf8_prose_span(bytes, 36)
        && !std::str::from_utf8(bytes).is_ok_and(|s| {
            s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        })
}

/// Validates a single stanza header line (`-> <stanza-type> [args...]`) in an `age-encryption.org/v1` envelope.
pub(in crate::gateway::inspection) fn is_valid_age_stanza_header(
    line: &[u8],
) -> bool {
    let Some(args_part) = line.strip_prefix(b"-> ") else {
        return false;
    };
    if args_part.is_empty()
        || args_part.starts_with(b" ")
        || args_part.ends_with(b" ")
        || contains_subslice(args_part, b"  ")
    {
        return false;
    }
    let mut tokens = args_part.split(|&b| b == b' ');
    let Some(stanza_type) = tokens.next() else {
        return false;
    };
    if !(1..=32).contains(&stanza_type.len())
        || !stanza_type.iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
        })
    {
        return false;
    }
    if stanza_type == b"mlkem768x25519" {
        let Some(arg) = tokens.next() else {
            return false;
        };
        if tokens.next().is_some()
            || line.len() != 1_512
            || arg.len() != 1_494
            || !arg
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        {
            return false;
        }
        return decode_age_base64_bounded(arg, 1_120).is_some_and(|dec| {
            dec.len() == 1_120 && is_valid_decoded_age_key_material(&dec)
        });
    }
    if !(4..=116).contains(&line.len()) {
        return false;
    }
    let mut arg_count = 0usize;
    for arg in tokens {
        arg_count += 1;
        if arg_count > 3
            || !(1..=88).contains(&arg.len())
            || !arg.iter().all(|&b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'+' | b'/' | b'=' | b'.' | b'_' | b'-')
            })
        {
            return false;
        }
    }
    true
}

/// Validates all recipient stanza header (`-> ...`) and Base64 body lines inside an `age-encryption.org/v1` header,
/// enforcing compact stanza arguments, canonical 64-column wrapping, and high-entropy decoded key material.
pub(in crate::gateway::inspection) fn validate_age_stanza_lines(
    stanza_region: &[u8],
) -> bool {
    let mut stanza_count = 0usize;
    let mut last_was_stanza_header = false;
    let mut saw_any_body_line = false;
    let mut saw_final_body_line = false;
    let mut cur_stanza_b64 = Vec::with_capacity(64);

    let validate_stanza_b64 = |b64: &[u8]| -> bool {
        b64.len() >= 22
            && decode_age_base64_bounded(b64, 1_056)
                .is_some_and(|dec| is_valid_decoded_age_key_material(&dec))
    };

    for raw_line in stanza_region.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"-> ") {
            if last_was_stanza_header || !is_valid_age_stanza_header(line) {
                return false;
            }
            if stanza_count > 0
                && (!saw_any_body_line || !validate_stanza_b64(&cur_stanza_b64))
            {
                return false;
            }
            stanza_count += 1;
            if stanza_count > 16 {
                return false;
            }
            cur_stanza_b64.clear();
            saw_any_body_line = false;
            saw_final_body_line = false;
            last_was_stanza_header = true;
        } else {
            if stanza_count == 0
                || saw_final_body_line
                || line.len() > 64
                || (line.is_empty() && !saw_any_body_line)
                || !line.iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
                })
            {
                return false;
            }
            if line.len() < 64 || line.contains(&b'=') {
                saw_final_body_line = true;
            }
            if cur_stanza_b64.len().saturating_add(line.len()) > 1_408 {
                return false;
            }
            cur_stanza_b64.extend_from_slice(line);
            saw_any_body_line = true;
            last_was_stanza_header = false;
        }
    }

    stanza_count > 0
        && !last_was_stanza_header
        && saw_any_body_line
        && validate_stanza_b64(&cur_stanza_b64)
}

/// Validates the 32-byte Base64 HMAC line (`43` unpadded chars or `44` chars with trailing `=`) of an `age` header.
pub(in crate::gateway::inspection) fn validate_age_header_mac(
    mac: &[u8],
) -> bool {
    (mac.len() == 43 || (mac.len() == 44 && mac.ends_with(b"=")))
        && decode_age_base64_bounded(mac, 32).is_some_and(|dec| {
            dec.len() == 32 && is_valid_decoded_age_key_material(&dec)
        })
}

/// Finds the end byte offset (`body_start <= 16_384`) of a validated `age-encryption.org/v1` header,
/// independent of remaining ciphertext length (allowing streaming header boundary detection).
pub(in crate::gateway::inspection) fn find_age_ciphertext_start(
    slice: &[u8],
) -> Option<usize> {
    let first_nl = if slice.starts_with(b"age-encryption.org/v1\n") {
        21
    } else if slice.starts_with(b"age-encryption.org/v1\r\n") {
        22
    } else {
        return None;
    };
    let search_limit = slice.len().min(16_384);
    let header_window = &slice[..search_limit];
    let dash_pos = find_subslice(header_window, b"\n--- ")?;
    if dash_pos <= first_nl {
        return None;
    }
    let stanza_region = slice
        .get(first_nl + 1..dash_pos)?
        .strip_suffix(b"\r")
        .unwrap_or(&slice[first_nl + 1..dash_pos]);
    if !validate_age_stanza_lines(stanza_region) {
        return None;
    }

    let after_dash = dash_pos + 5;
    let rel_nl = header_window
        .get(after_dash..)?
        .iter()
        .position(|&b| b == b'\n')?;
    let raw_mac = &header_window[after_dash..after_dash + rel_nl];
    let mac = raw_mac.strip_suffix(b"\r").unwrap_or(raw_mac);
    if !validate_age_header_mac(mac) {
        return None;
    }

    let body_start = after_dash + rel_nl + 1;
    (body_start <= 16_384).then_some(body_start)
}

/// Extracts the binary ciphertext payload following an `age-encryption.org/v1` header (`cipher_len >= 16`
/// to support 0..15-byte plaintexts carrying a 16-byte Poly1305 authentication tag).
pub(in crate::gateway::inspection) fn extract_age_ciphertext(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    let body_start = find_age_ciphertext_start(slice)?;
    let cipher_len = slice.len().saturating_sub(body_start);
    (cipher_len >= 16 && body_start <= 16_384)
        .then(|| Cow::Borrowed(&slice[body_start..]))
}

/// Inspects an `age-encryption.org/v1` binary container under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_age_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    match extract_age_ciphertext(slice) {
        Some(payload) => ContainerVerdict::EncryptedPayload(payload),
        None => ContainerVerdict::NotMatched,
    }
}

/// Decodes multi-line standard Base64 body lines up to `end_marker` (or up to a `256 KiB` head boundary).
fn decode_multiline_armor_body(
    body_region: &[u8],
    end_marker: &[u8],
    allow_pgp_crc24: bool,
    is_truncated_head: bool,
) -> Option<(Vec<u8>, bool)> {
    let mut b64_compact = Vec::with_capacity(body_region.len());
    let mut saw_end = false;
    let mut saw_crc24 = false;
    let mut saw_short_or_padded_line = false;
    let mut expected_wrap_width: Option<usize> = None;

    let mut pos = 0usize;
    while pos < body_region.len() {
        let next_nl = body_region[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel);
        let (raw_line, next_pos, is_final_fragment) = match next_nl {
            Some(nl) => (&body_region[pos..nl], nl + 1, false),
            None => (&body_region[pos..], body_region.len(), true),
        };
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        pos = next_pos;

        if line == end_marker {
            let rem = &body_region[pos..];
            if rem.len() > 16 || !rem.iter().all(|b| b.is_ascii_whitespace()) {
                return None;
            }
            saw_end = true;
            break;
        }
        if saw_crc24 {
            // Only `end_marker` (or truncated head cutoff right before `end_marker`) may follow `=xxxx`.
            if is_truncated_head
                && is_final_fragment
                && end_marker.starts_with(line)
            {
                break;
            }
            return None;
        }
        if allow_pgp_crc24 && line.starts_with(b"=") {
            if is_truncated_head && is_final_fragment && line.len() < 5 {
                if line[1..].iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
                }) {
                    break;
                }
                return None;
            }
            if line.len() == 5
                && line[1..].iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
                })
            {
                saw_crc24 = true;
                continue;
            }
            return None;
        }
        if is_truncated_head
            && is_final_fragment
            && line.starts_with(b"-")
            && end_marker.starts_with(line)
        {
            break;
        }
        if line.is_empty() || line.len() > 76 || saw_short_or_padded_line {
            return None;
        }
        if !line.iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
        }) {
            return None;
        }
        if is_truncated_head && is_final_fragment {
            if !line.contains(&b'=') {
                b64_compact.extend_from_slice(line);
            }
            break;
        }
        match expected_wrap_width {
            None => {
                if line.contains(&b'=') || line.len() < 48 {
                    saw_short_or_padded_line = true;
                } else if !line.len().is_multiple_of(4) {
                    return None;
                } else {
                    expected_wrap_width = Some(line.len());
                }
            }
            Some(width) => {
                if line.len() > width {
                    return None;
                }
                if line.len() < width || line.contains(&b'=') {
                    saw_short_or_padded_line = true;
                }
            }
        }
        b64_compact.extend_from_slice(line);
    }

    if b64_compact.is_empty() {
        return None;
    }
    if !saw_end {
        if !is_truncated_head {
            return None;
        }
        // Trim incomplete trailing quartet when truncated mid-stream at 256 KiB.
        if !b64_compact.contains(&b'=') {
            let full_quads = (b64_compact.len() / 4) * 4;
            b64_compact.truncate(full_quads);
        }
    }
    let decoded = decode_std_base64_bounded(
        &b64_compact,
        super::super::HEAD_INSPECTION_BYTES,
    )?;
    Some((decoded, saw_end))
}

/// Inspects a PEM-armored `-----BEGIN AGE ENCRYPTED FILE-----` container.
fn inspect_armored_age_container(slice: &[u8]) -> ContainerVerdict<'_> {
    let Some(trimmed) = strip_leading_armor_newlines(slice) else {
        return ContainerVerdict::NotMatched;
    };
    let rest = if let Some(r) =
        trimmed.strip_prefix(b"-----BEGIN AGE ENCRYPTED FILE-----\r\n")
    {
        r
    } else if let Some(r) =
        trimmed.strip_prefix(b"-----BEGIN AGE ENCRYPTED FILE-----\n")
    {
        r
    } else {
        return ContainerVerdict::NotMatched;
    };

    let is_truncated_head = slice.len() >= super::super::HEAD_INSPECTION_BYTES;
    let Some((decoded, _saw_end)) = decode_multiline_armor_body(
        rest,
        AGE_ARMOR_END,
        false,
        is_truncated_head,
    ) else {
        return ContainerVerdict::Unencrypted("ASCII-Armored Age File");
    };
    match extract_age_ciphertext(&decoded) {
        Some(inner) => {
            ContainerVerdict::EncryptedPayload(Cow::Owned(inner.into_owned()))
        }
        None => ContainerVerdict::Unencrypted("ASCII-Armored Age File"),
    }
}

#[derive(Clone, Copy)]
enum PgpBodyLength {
    Exact(usize),
    Partial(usize),
    Indeterminate,
}

/// Parses an OpenPGP RFC 4880 / RFC 9580 packet header starting at `data[pos]`, returning `(tag, hdr_len, body_len)`.
fn parse_openpgp_packet_header(
    data: &[u8],
    pos: usize,
) -> Option<(u8, usize, PgpBodyLength)> {
    let ctb = *data.get(pos)?;
    if (ctb & 0x80) == 0 {
        return None;
    }
    if (ctb & 0x40) != 0 {
        let tag = ctb & 0x3F;
        if tag == 0 {
            return None;
        }
        let b1 = *data.get(pos + 1)?;
        if b1 < 192 {
            Some((tag, 2, PgpBodyLength::Exact(b1 as usize)))
        } else if b1 <= 223 {
            let b2 = *data.get(pos + 2)?;
            let len = ((b1 as usize - 192) << 8) + (b2 as usize) + 192;
            Some((tag, 3, PgpBodyLength::Exact(len)))
        } else if b1 == 255 {
            let bytes = data.get(pos + 2..pos + 6)?;
            let len =
                u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                    as usize;
            Some((tag, 6, PgpBodyLength::Exact(len)))
        } else {
            let chunk_len = 1usize << (b1 & 0x1F);
            Some((tag, 2, PgpBodyLength::Partial(chunk_len)))
        }
    } else {
        let tag = (ctb >> 2) & 0x0F;
        if tag == 0 {
            return None;
        }
        match ctb & 0x03 {
            0 => {
                let b1 = *data.get(pos + 1)?;
                Some((tag, 2, PgpBodyLength::Exact(b1 as usize)))
            }
            1 => {
                let b = data.get(pos + 1..pos + 3)?;
                Some((
                    tag,
                    3,
                    PgpBodyLength::Exact(
                        u16::from_be_bytes([b[0], b[1]]) as usize
                    ),
                ))
            }
            2 => {
                let b = data.get(pos + 1..pos + 5)?;
                Some((
                    tag,
                    5,
                    PgpBodyLength::Exact(u32::from_be_bytes([
                        b[0], b[1], b[2], b[3],
                    ]) as usize),
                ))
            }
            _ => Some((tag, 1, PgpBodyLength::Indeterminate)),
        }
    }
}

/// Reassembles an OpenPGP new-format partial-body-length packet body into a contiguous buffer.
fn collect_openpgp_partial_body(
    data: &[u8],
    mut pos: usize,
    first_chunk_len: usize,
    require_complete_eof: bool,
) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut chunk_len = first_chunk_len;
    let mut is_partial = true;
    loop {
        let avail = data.len().saturating_sub(pos);
        if avail < chunk_len {
            if require_complete_eof {
                return None;
            }
            out.extend_from_slice(&data[pos..]);
            return Some((out, data.len()));
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
        if !is_partial {
            return Some((out, pos));
        }
        if pos == data.len() {
            return (!require_complete_eof).then_some((out, pos));
        }
        let b1 = *data.get(pos)?;
        if b1 < 192 {
            chunk_len = b1 as usize;
            pos += 1;
            is_partial = false;
        } else if b1 <= 223 {
            let Some(&b2) = data.get(pos + 1) else {
                return (!require_complete_eof).then_some((out, data.len()));
            };
            chunk_len = ((b1 as usize - 192) << 8) + (b2 as usize) + 192;
            pos += 2;
            is_partial = false;
        } else if b1 == 255 {
            let Some(b) = data.get(pos + 1..pos + 5) else {
                return (!require_complete_eof).then_some((out, data.len()));
            };
            chunk_len = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
            pos += 5;
            is_partial = false;
        } else {
            chunk_len = 1usize << (b1 & 0x1F);
            pos += 1;
        }
    }
}

fn openpgp_s2k_len_and_salt_ok(s2k_slice: &[u8]) -> Option<usize> {
    match *s2k_slice.first()? {
        0 => (1..=14).contains(s2k_slice.get(1)?).then_some(2),
        1 => {
            let hash_alg = *s2k_slice.get(1)?;
            let salt = s2k_slice.get(2..10)?;
            ((1..=14).contains(&hash_alg)
                && calculate_entropy_slice(salt) >= 2.0)
                .then_some(10)
        }
        3 => {
            let hash_alg = *s2k_slice.get(1)?;
            let salt = s2k_slice.get(2..10)?;
            ((1..=14).contains(&hash_alg)
                && s2k_slice.len() >= 11
                && calculate_entropy_slice(salt) >= 2.0)
                .then_some(11)
        }
        4 => {
            let salt = s2k_slice.get(1..17)?;
            (s2k_slice.len() >= 20 && is_plausible_encrypted_substream(salt))
                .then_some(20)
        }
        _ => None,
    }
}

/// Validates a PKESK (Tag 1) or SKESK (Tag 3) session-key packet body, requiring plausible
/// encrypted session-key material to block header-packet plaintext smuggling.
fn is_valid_openpgp_session_key_packet(tag: u8, body: &[u8]) -> bool {
    if has_long_ascii_prose_run(body, 48) {
        return false;
    }
    match tag {
        1 => match body.first().copied() {
            Some(3) => {
                if body.len() < 34 || body.len() > 1_088 {
                    return false;
                }
                let alg = body[9];
                match alg {
                    1 | 2 => {
                        let bitlen =
                            u16::from_be_bytes([body[10], body[11]]) as usize;
                        let mpi_bytes = bitlen.div_ceil(8);
                        (64..=1024).contains(&mpi_bytes)
                            && 12 + mpi_bytes == body.len()
                            && is_plausible_encrypted_substream(&body[12..])
                    }
                    16 => {
                        let bit1 =
                            u16::from_be_bytes([body[10], body[11]]) as usize;
                        let len1 = bit1.div_ceil(8);
                        if !(64..=512).contains(&len1) || 14 + len1 > body.len()
                        {
                            return false;
                        }
                        let bit2 = u16::from_be_bytes([
                            body[12 + len1],
                            body[13 + len1],
                        ]) as usize;
                        let len2 = bit2.div_ceil(8);
                        (64..=512).contains(&len2)
                            && 14 + len1 + len2 == body.len()
                            && is_plausible_encrypted_substream(
                                &body[12..12 + len1],
                            )
                            && is_plausible_encrypted_substream(
                                &body[14 + len1..],
                            )
                    }
                    18 => {
                        // RFC 6637 §8 / RFC 9580 §5.1.5 ECDH PKESK v3:
                        // ephemeral EC point MPI (`[bitlen_hi, bitlen_lo, point..]`) + `1`-byte wrapped_len + AES-KW bytes.
                        let bitlen =
                            u16::from_be_bytes([body[10], body[11]]) as usize;
                        let ephem_bytes = bitlen.div_ceil(8);
                        let Some(&wrapped_len_u8) = body.get(12 + ephem_bytes)
                        else {
                            return false;
                        };
                        let wrapped_len = wrapped_len_u8 as usize;
                        (32..=135).contains(&ephem_bytes)
                            && (16..=64).contains(&wrapped_len)
                            && 13 + ephem_bytes + wrapped_len == body.len()
                            && is_plausible_encrypted_substream(
                                &body[12..12 + ephem_bytes],
                            )
                            && is_plausible_encrypted_substream(
                                &body[13 + ephem_bytes..],
                            )
                    }
                    22 => {
                        (38..=128).contains(&body.len())
                            && is_plausible_encrypted_substream(&body[10..])
                    }
                    25 => {
                        (50..=96).contains(&body.len())
                            && is_plausible_encrypted_substream(&body[10..])
                    }
                    26 => {
                        (74..=120).contains(&body.len())
                            && is_plausible_encrypted_substream(&body[10..])
                    }
                    _ => false,
                }
            }
            Some(6) => {
                if body.len() < 36 || body.len() > 1_088 {
                    return false;
                }
                let key_info_len = body[1] as usize;
                if key_info_len > 36 || 3 + key_info_len > body.len() {
                    return false;
                }
                let alg = body[2 + key_info_len];
                if !matches!(alg, 1 | 2 | 16 | 18 | 25 | 26) {
                    return false;
                }
                let enc_material = &body[3 + key_info_len..];
                (32..=1040).contains(&enc_material.len())
                    && is_plausible_encrypted_substream(enc_material)
            }
            _ => false,
        },
        3 => match body.first().copied() {
            Some(4) => {
                let Some(&sym_alg) = body.get(1) else {
                    return false;
                };
                if !(1..=13).contains(&sym_alg) || body.len() > 96 {
                    return false;
                }
                let Some(s2k_len) =
                    body.get(2..).and_then(openpgp_s2k_len_and_salt_ok)
                else {
                    return false;
                };
                let esk = &body[2 + s2k_len..];
                esk.is_empty()
                    || ((17..=49).contains(&esk.len())
                        && is_plausible_encrypted_substream(esk))
            }
            Some(5) => {
                if body.len() < 5
                    || body.len() > 96
                    || !(7..=13).contains(&body[1])
                    || !(1..=3).contains(&body[2])
                {
                    return false;
                }
                let Some(s2k_len) = openpgp_s2k_len_and_salt_ok(&body[3..])
                else {
                    return false;
                };
                let rem = &body[3 + s2k_len..];
                rem.is_empty()
                    || ((36..=64).contains(&rem.len())
                        && is_plausible_encrypted_substream(rem))
            }
            Some(6) => {
                if body.len() < 32
                    || body.len() > 96
                    || !(7..=13).contains(&body[2])
                    || !(1..=3).contains(&body[3])
                {
                    return false;
                }
                let s2k_len = body[4] as usize;
                let Some(s2k_slice) = body.get(5..5 + s2k_len) else {
                    return false;
                };
                if openpgp_s2k_len_and_salt_ok(s2k_slice) != Some(s2k_len) {
                    return false;
                }
                let rem = &body[5 + s2k_len..];
                (24..=64).contains(&rem.len())
                    && is_plausible_encrypted_substream(rem)
            }
            _ => false,
        },
        _ => false,
    }
}

/// Extracts inner ciphertext from a binary OpenPGP encrypted packet sequence (`PKESK`/`SKESK` + `SEIPD`/`AEAD`/`SED`),
/// rejecting cleartext, signed-only, literal, compressed, and key-export packets.
pub(in crate::gateway::inspection) fn extract_openpgp_ciphertext(
    data: &[u8],
    require_complete_eof: bool,
) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut saw_key_pkt = false;
    let mut key_pkt_count = 0usize;
    let mut skesk_pkt_count = 0usize;
    let mut header_bytes = 0usize;

    while pos < data.len() {
        let (tag, hdr_len, len_kind) = parse_openpgp_packet_header(data, pos)?;
        let body_start = pos.checked_add(hdr_len)?;
        if body_start > data.len() {
            return None;
        }
        match tag {
            10 => {
                let PgpBodyLength::Exact(3) = len_kind else {
                    return None;
                };
                if pos != 0
                    || data.get(body_start..body_start + 3) != Some(b"PGP")
                {
                    return None;
                }
                header_bytes += hdr_len + 3;
                pos = body_start + 3;
            }
            1 | 3 => {
                let PgpBodyLength::Exact(len) = len_kind else {
                    return None;
                };
                let max_len = if tag == 1 { 1_088 } else { 96 };
                let end = body_start.checked_add(len)?;
                if len == 0 || len > max_len || end > data.len() {
                    return None;
                }
                let body = &data[body_start..end];
                if !is_valid_openpgp_session_key_packet(tag, body) {
                    return None;
                }
                key_pkt_count += 1;
                if tag == 3 {
                    skesk_pkt_count += 1;
                }
                if key_pkt_count > 16 || skesk_pkt_count > 4 {
                    return None;
                }
                saw_key_pkt = true;
                header_bytes += hdr_len + len;
                pos = end;
            }
            18 | 20 | 9 => {
                if !saw_key_pkt {
                    return None;
                }
                let (pkt_body, end_pos) = match len_kind {
                    PgpBodyLength::Exact(len) => {
                        let end = body_start.checked_add(len)?;
                        if end > data.len() {
                            if require_complete_eof {
                                return None;
                            }
                            (Cow::Borrowed(&data[body_start..]), data.len())
                        } else {
                            (Cow::Borrowed(&data[body_start..end]), end)
                        }
                    }
                    PgpBodyLength::Indeterminate => {
                        (Cow::Borrowed(&data[body_start..]), data.len())
                    }
                    PgpBodyLength::Partial(first_len) => {
                        let (vec, end) = collect_openpgp_partial_body(
                            data,
                            body_start,
                            first_len,
                            require_complete_eof,
                        )?;
                        (Cow::Owned(vec), end)
                    }
                };
                if end_pos != data.len() {
                    return None;
                }
                let cipher_slice: &[u8] = match tag {
                    18 => match pkt_body.first().copied() {
                        Some(1) => pkt_body.get(1..)?,
                        Some(2) => {
                            if pkt_body.len() < 52
                                || !(7..=13).contains(&pkt_body[1])
                                || !(1..=3).contains(&pkt_body[2])
                                || pkt_body[3] > 16
                                || !is_plausible_encrypted_substream(
                                    &pkt_body[4..36],
                                )
                                || has_long_ascii_prose_run(
                                    &pkt_body[4..36],
                                    24,
                                )
                            {
                                return None;
                            }
                            &pkt_body[36..]
                        }
                        _ => return None,
                    },
                    20 => {
                        if pkt_body.len() < 36
                            || pkt_body[0] != 1
                            || !(7..=13).contains(&pkt_body[1])
                            || !(1..=3).contains(&pkt_body[2])
                            || pkt_body[3] > 16
                        {
                            return None;
                        }
                        &pkt_body[4..]
                    }
                    9 => pkt_body.as_ref(),
                    _ => return None,
                };
                let min_cipher = if tag == 9 { 26 } else { 16 };
                let max_hdr_budget =
                    cipher_slice.len().saturating_mul(4).clamp(1_088, 4_096);
                if cipher_slice.len() < min_cipher
                    || header_bytes > max_hdr_budget
                {
                    return None;
                }
                return Some(cipher_slice.to_vec());
            }
            _ => return None,
        }
    }
    None
}

/// Resolves the byte offset (`<= 4_096`) where the inner encrypted stream begins inside a binary OpenPGP message,
/// returning `None` if headers are invalid or incomplete.
pub(in crate::gateway::inspection) fn find_openpgp_ciphertext_start(
    data: &[u8],
) -> Option<usize> {
    let mut pos = 0usize;
    let mut saw_key_pkt = false;
    let mut key_pkt_count = 0usize;
    let mut skesk_pkt_count = 0usize;
    let mut header_bytes = 0usize;

    while pos < data.len() {
        let (tag, hdr_len, len_kind) = parse_openpgp_packet_header(data, pos)?;
        let body_start = pos.checked_add(hdr_len)?;
        if body_start > data.len() {
            return None;
        }
        match tag {
            10 => {
                let PgpBodyLength::Exact(3) = len_kind else {
                    return None;
                };
                if pos != 0
                    || data.get(body_start..body_start + 3) != Some(b"PGP")
                {
                    return None;
                }
                header_bytes += hdr_len + 3;
                pos = body_start + 3;
            }
            1 | 3 => {
                let PgpBodyLength::Exact(len) = len_kind else {
                    return None;
                };
                let max_len = if tag == 1 { 1_088 } else { 96 };
                let end = body_start.checked_add(len)?;
                if len == 0 || len > max_len || end > data.len() {
                    return None;
                }
                let body = &data[body_start..end];
                if !is_valid_openpgp_session_key_packet(tag, body) {
                    return None;
                }
                key_pkt_count += 1;
                if tag == 3 {
                    skesk_pkt_count += 1;
                }
                if key_pkt_count > 16 || skesk_pkt_count > 4 {
                    return None;
                }
                saw_key_pkt = true;
                header_bytes += hdr_len + len;
                pos = end;
            }
            18 | 20 | 9 => {
                if !saw_key_pkt {
                    return None;
                }
                let sub_hdr = match tag {
                    18 => match data.get(body_start).copied() {
                        Some(1) => 1usize,
                        Some(2) => {
                            let hdr = data.get(body_start..body_start + 36)?;
                            if !(7..=13).contains(&hdr[1])
                                || !(1..=3).contains(&hdr[2])
                                || hdr[3] > 16
                                || !is_plausible_encrypted_substream(
                                    &hdr[4..36],
                                )
                                || has_long_ascii_prose_run(&hdr[4..36], 24)
                            {
                                return None;
                            }
                            36usize
                        }
                        _ => return None,
                    },
                    20 => {
                        let hdr = data.get(body_start..body_start + 4)?;
                        if hdr[0] != 1
                            || !(7..=13).contains(&hdr[1])
                            || !(1..=3).contains(&hdr[2])
                            || hdr[3] > 16
                        {
                            return None;
                        }
                        4usize
                    }
                    9 => 0usize,
                    _ => return None,
                };
                let cipher_start = body_start + sub_hdr;
                let total_hdr = header_bytes + hdr_len + sub_hdr;
                if total_hdr > 4_096 {
                    return None;
                }
                let cipher_avail = data.len().saturating_sub(cipher_start);
                let min_cipher = if tag == 9 { 26 } else { 16 };
                if cipher_avail >= min_cipher
                    || !matches!(len_kind, PgpBodyLength::Partial(_))
                {
                    if let PgpBodyLength::Exact(len) = len_kind
                        && len < sub_hdr + min_cipher
                    {
                        return None;
                    }
                    return Some(cipher_start);
                }
                return Some(cipher_start);
            }
            _ => return None,
        }
    }
    None
}

/// Returns `true` when `data` (`< 4_160 B`) is a structurally valid but still-incomplete prefix of
/// binary OpenPGP session-key packets (`Marker` / `PKESK` / `SKESK`) awaiting the `SEIPD` / `AED` / `SED` header.
pub(in crate::gateway::inspection) fn is_incomplete_openpgp_header_prefix(
    data: &[u8],
) -> bool {
    if data.is_empty() || data.len() >= 4_160 || (data[0] & 0x80) == 0 {
        return false;
    }
    let mut pos = 0usize;
    let mut key_pkt_count = 0usize;
    let mut skesk_pkt_count = 0usize;
    let mut header_bytes = 0usize;
    let mut saw_key_pkt = false;

    while pos < data.len() {
        let b0 = data[pos];
        if (b0 & 0x80) == 0 {
            return false;
        }
        let raw_tag = if (b0 & 0x40) != 0 {
            b0 & 0x3F
        } else {
            (b0 >> 2) & 0x0F
        };
        if !matches!(raw_tag, 1 | 3 | 10 | 18 | 20 | 9) {
            return false;
        }
        let Some((tag, hdr_len, len_kind)) =
            parse_openpgp_packet_header(data, pos)
        else {
            return pos + 6 >= data.len();
        };
        let Some(body_start) = pos.checked_add(hdr_len) else {
            return false;
        };
        if header_bytes + hdr_len > 4_096 {
            return false;
        }
        match tag {
            10 => {
                let PgpBodyLength::Exact(3) = len_kind else {
                    return false;
                };
                if pos != 0 {
                    return false;
                }
                if body_start + 3 > data.len() {
                    return data[body_start..]
                        .iter()
                        .zip(b"PGP")
                        .all(|(a, b)| a == b);
                }
                if &data[body_start..body_start + 3] != b"PGP" {
                    return false;
                }
                header_bytes += hdr_len + 3;
                pos = body_start + 3;
            }
            1 | 3 => {
                let PgpBodyLength::Exact(len) = len_kind else {
                    return false;
                };
                let max_len = if tag == 1 { 1_088 } else { 96 };
                if len == 0
                    || len > max_len
                    || header_bytes + hdr_len + len > 4_096
                {
                    return false;
                }
                let Some(end) = body_start.checked_add(len) else {
                    return false;
                };
                if end > data.len() {
                    // Validate version byte on the partial PKESK/SKESK packet as soon as available.
                    if let Some(&ver) = data.get(body_start) {
                        let ver_ok = if tag == 1 {
                            matches!(ver, 3 | 6)
                        } else {
                            matches!(ver, 4..=6)
                        };
                        if !ver_ok {
                            return false;
                        }
                    }
                    return true;
                }
                if !is_valid_openpgp_session_key_packet(
                    tag,
                    &data[body_start..end],
                ) {
                    return false;
                }
                key_pkt_count += 1;
                if tag == 3 {
                    skesk_pkt_count += 1;
                }
                if key_pkt_count > 16 || skesk_pkt_count > 4 {
                    return false;
                }
                saw_key_pkt = true;
                header_bytes += hdr_len + len;
                pos = end;
            }
            18 | 20 | 9 => {
                if !saw_key_pkt {
                    return false;
                }
                return data.len().saturating_sub(body_start) < 64;
            }
            _ => return false,
        }
    }
    saw_key_pkt
}

/// Validates a single RFC 4880 ASCII-armor `Key: Value` header line.
fn is_valid_pgp_armor_header_line(line: &[u8]) -> bool {
    let Some(colon) = line.iter().position(|&b| b == b':') else {
        return false;
    };
    let key = line[..colon].trim_ascii();
    let val = line[colon + 1..].trim_ascii();
    if val.is_empty()
        || val.len() > 64
        || !val.iter().all(|&b| (0x20..=0x7E).contains(&b))
    {
        return false;
    }
    key.eq_ignore_ascii_case(b"Version")
        || key.eq_ignore_ascii_case(b"Charset")
        || key.eq_ignore_ascii_case(b"Hash")
        || key.eq_ignore_ascii_case(b"MessageID")
        || (key.eq_ignore_ascii_case(b"Comment")
            && val.len() <= 48
            && val.split(|&b| b == b' ').count() <= 6)
}

/// Validates optional RFC 4880 ASCII-armor headers before the mandatory blank line, blocking prose stuffing.
fn strip_pgp_armor_headers(after_begin: &[u8]) -> Option<&[u8]> {
    let mut pos = 0usize;
    let mut hdr_count = 0usize;
    while pos < after_begin.len() {
        let nl_rel = after_begin[pos..].iter().position(|&b| b == b'\n')?;
        let raw_line = &after_begin[pos..pos + nl_rel];
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        pos += nl_rel + 1;
        if line.is_empty() {
            return Some(&after_begin[pos..]);
        }
        hdr_count += 1;
        if hdr_count > 4 || pos > 192 || !is_valid_pgp_armor_header_line(line) {
            return None;
        }
    }
    None
}

/// Inspects an ASCII-armored `-----BEGIN PGP MESSAGE-----` container.
fn inspect_armored_pgp_container(slice: &[u8]) -> ContainerVerdict<'_> {
    let Some(trimmed) = strip_leading_armor_newlines(slice) else {
        return ContainerVerdict::NotMatched;
    };
    let after_begin = if let Some(r) =
        trimmed.strip_prefix(b"-----BEGIN PGP MESSAGE-----\r\n")
    {
        r
    } else if let Some(r) =
        trimmed.strip_prefix(b"-----BEGIN PGP MESSAGE-----\n")
    {
        r
    } else if trimmed.starts_with(b"-----BEGIN PGP SIGNED MESSAGE-----")
        || trimmed.starts_with(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")
        || trimmed.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        return ContainerVerdict::Unencrypted("OpenPGP Cleartext/Key Block");
    } else {
        return ContainerVerdict::NotMatched;
    };

    let Some(body_region) = strip_pgp_armor_headers(after_begin) else {
        return ContainerVerdict::Unencrypted("OpenPGP Message");
    };
    let is_truncated_head = slice.len() >= super::super::HEAD_INSPECTION_BYTES;
    let Some((decoded, saw_end)) = decode_multiline_armor_body(
        body_region,
        PGP_ARMOR_END,
        true,
        is_truncated_head,
    ) else {
        return ContainerVerdict::Unencrypted("OpenPGP Message");
    };
    match extract_openpgp_ciphertext(&decoded, saw_end) {
        Some(cipher) => ContainerVerdict::EncryptedPayload(Cow::Owned(cipher)),
        None => ContainerVerdict::Unencrypted("OpenPGP Message"),
    }
}

/// Inspects a binary OpenPGP encrypted message (`PKESK`/`SKESK` + `SEIPD`/`AEAD`/`SED`).
fn inspect_binary_openpgp_container(slice: &[u8]) -> ContainerVerdict<'_> {
    let require_complete = slice.len() < super::super::HEAD_INSPECTION_BYTES;
    match extract_openpgp_ciphertext(slice, require_complete) {
        Some(cipher) => ContainerVerdict::EncryptedPayload(Cow::Owned(cipher)),
        None => ContainerVerdict::NotMatched,
    }
}

/// Returns `true` if `slice` is a binary `age-encryption.org/v1` or binary OpenPGP encrypted stream
/// (which carry pure ciphertext through EOF with no plaintext structural footer).
pub(in crate::gateway::inspection) fn is_binary_age_or_openpgp_container(
    slice: &[u8],
) -> bool {
    matches!(
        inspect_age_container(slice),
        ContainerVerdict::EncryptedPayload(_)
    ) || matches!(
        inspect_binary_openpgp_container(slice),
        ContainerVerdict::EncryptedPayload(_)
    )
}

const DECODED_ARMOR_WINDOW_BYTES: usize = super::super::CIPHERTEXT_WINDOW_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArmorPhase {
    PgpHeaders { hdr_count: u8, hdr_bytes: u16 },
    Body,
    ExpectEnd,
    AfterEnd { ws_bytes: u8 },
}

#[derive(Clone, Debug)]
struct ArmorActiveState {
    is_pgp: bool,
    phase: ArmorPhase,
    line_buf: [u8; 96],
    line_len: u8,
    expected_wrap_width: Option<u8>,
    saw_short_or_padded: bool,
    quad: [u8; 4],
    quad_len: u8,
    raw_bytes_seen: u64,
    decoded_seen: u64,
    header_buf: Vec<u8>,
    verified_hdr_end: Option<usize>,
    header_invalid: bool,
    verifier: super::super::BlockCipherVerifier,
}

impl ArmorActiveState {
    fn new(is_pgp: bool, initial_raw_bytes: u64) -> Self {
        Self {
            is_pgp,
            phase: if is_pgp {
                ArmorPhase::PgpHeaders {
                    hdr_count: 0,
                    hdr_bytes: 0,
                }
            } else {
                ArmorPhase::Body
            },
            line_buf: [0u8; 96],
            line_len: 0,
            expected_wrap_width: None,
            saw_short_or_padded: false,
            quad: [0u8; 4],
            quad_len: 0,
            raw_bytes_seen: initial_raw_bytes,
            decoded_seen: 0,
            header_buf: Vec::new(),
            verified_hdr_end: None,
            header_invalid: false,
            verifier: super::super::BlockCipherVerifier::new(),
        }
    }

    fn record_decoded_bytes(&mut self, bytes: &[u8]) {
        self.decoded_seen =
            self.decoded_seen.saturating_add(bytes.len() as u64);
        if self.header_invalid {
            return;
        }
        if self.verified_hdr_end.is_some() {
            self.verifier.push_bytes(bytes);
            return;
        }
        self.header_buf.extend_from_slice(bytes);
        let max_hdr = if self.is_pgp { 8_192 } else { 16_384 };
        if !self.is_pgp {
            if self.header_buf.len() >= 23
                && !self.header_buf.starts_with(b"age-encryption.org/v1\n")
                && !self.header_buf.starts_with(b"age-encryption.org/v1\r\n")
            {
                self.header_invalid = true;
                return;
            }
            if let Some(body_start) =
                find_age_ciphertext_start(&self.header_buf)
            {
                self.verified_hdr_end = Some(body_start);
                if body_start < self.header_buf.len() {
                    self.verifier.push_bytes(&self.header_buf[body_start..]);
                }
                self.header_buf.clear();
                self.header_buf.shrink_to_fit();
                return;
            }
        } else if let Some(cipher_start) =
            find_openpgp_ciphertext_start(&self.header_buf)
        {
            self.verified_hdr_end = Some(cipher_start);
            if cipher_start < self.header_buf.len() {
                self.verifier.push_bytes(&self.header_buf[cipher_start..]);
            }
            self.header_buf.clear();
            self.header_buf.shrink_to_fit();
            return;
        }
        if self.header_buf.len() > max_hdr {
            self.header_invalid = true;
        }
    }

    fn has_streaming_violation(&self) -> bool {
        self.header_invalid || self.verifier.violation().is_some()
    }

    fn flush_remaining_quad(&mut self, pad: usize) -> bool {
        let rem = self.quad_len as usize;
        if pad > 0 && rem + pad != 4 {
            return false;
        }
        match rem {
            0 => pad == 0,
            2 => {
                if (self.quad[1] & 0x0F) != 0 {
                    return false;
                }
                let b0 = (self.quad[0] << 2) | (self.quad[1] >> 4);
                self.quad_len = 0;
                self.record_decoded_bytes(&[b0]);
                true
            }
            3 => {
                if (self.quad[2] & 0x03) != 0 {
                    return false;
                }
                let b0 = (self.quad[0] << 2) | (self.quad[1] >> 4);
                let b1 = (self.quad[1] << 4) | (self.quad[2] >> 2);
                self.quad_len = 0;
                self.record_decoded_bytes(&[b0, b1]);
                true
            }
            _ => false,
        }
    }

    fn process_complete_line(&mut self, line: &[u8]) -> bool {
        match self.phase {
            ArmorPhase::PgpHeaders {
                mut hdr_count,
                mut hdr_bytes,
            } => {
                if line.is_empty() {
                    self.phase = ArmorPhase::Body;
                    return true;
                }
                hdr_count += 1;
                hdr_bytes = hdr_bytes.saturating_add(line.len() as u16 + 1);
                if hdr_count > 4
                    || hdr_bytes > 192
                    || !is_valid_pgp_armor_header_line(line)
                {
                    return false;
                }
                self.phase = ArmorPhase::PgpHeaders {
                    hdr_count,
                    hdr_bytes,
                };
                true
            }
            ArmorPhase::ExpectEnd => {
                if line != PGP_ARMOR_END {
                    return false;
                }
                self.phase = ArmorPhase::AfterEnd { ws_bytes: 0 };
                true
            }
            ArmorPhase::Body => {
                let end_marker = if self.is_pgp {
                    PGP_ARMOR_END
                } else {
                    AGE_ARMOR_END
                };
                if line == end_marker {
                    if !self.flush_remaining_quad(0) || self.decoded_seen == 0 {
                        return false;
                    }
                    self.phase = ArmorPhase::AfterEnd { ws_bytes: 0 };
                    return true;
                }
                if self.is_pgp && line.starts_with(b"=") {
                    if line.len() != 5
                        || !line[1..].iter().all(|&b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'+' | b'/')
                        })
                        || !self.flush_remaining_quad(0)
                        || self.decoded_seen == 0
                    {
                        return false;
                    }
                    self.phase = ArmorPhase::ExpectEnd;
                    return true;
                }
                if line.is_empty()
                    || line.len() > 76
                    || self.saw_short_or_padded
                {
                    return false;
                }
                let mut pad = 0usize;
                while pad < 2
                    && line.len() > pad
                    && line[line.len() - 1 - pad] == b'='
                {
                    pad += 1;
                }
                let body = &line[..line.len() - pad];
                if body.is_empty() {
                    return false;
                }
                match self.expected_wrap_width {
                    None => {
                        if pad > 0 || line.len() < 48 {
                            self.saw_short_or_padded = true;
                        } else if !line.len().is_multiple_of(4) {
                            return false;
                        } else {
                            self.expected_wrap_width = Some(line.len() as u8);
                        }
                    }
                    Some(w) => {
                        if line.len() > w as usize {
                            return false;
                        }
                        if line.len() < w as usize || pad > 0 {
                            self.saw_short_or_padded = true;
                        }
                    }
                }
                let mut dec = [0u8; 64];
                let mut dec_len = 0usize;
                for &b in body {
                    let sextet = match b {
                        b'A'..=b'Z' => b - b'A',
                        b'a'..=b'z' => b - b'a' + 26,
                        b'0'..=b'9' => b - b'0' + 52,
                        b'+' => 62,
                        b'/' => 63,
                        _ => return false,
                    };
                    self.quad[self.quad_len as usize] = sextet;
                    self.quad_len += 1;
                    if self.quad_len == 4 {
                        let q = self.quad;
                        self.quad_len = 0;
                        dec[dec_len] = (q[0] << 2) | (q[1] >> 4);
                        dec[dec_len + 1] = (q[1] << 4) | (q[2] >> 2);
                        dec[dec_len + 2] = (q[2] << 6) | q[3];
                        dec_len += 3;
                    }
                }
                if dec_len > 0 {
                    self.record_decoded_bytes(&dec[..dec_len]);
                }
                if pad > 0 && !self.flush_remaining_quad(pad) {
                    return false;
                }
                true
            }
            ArmorPhase::AfterEnd { .. } => false,
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            self.raw_bytes_seen += 1;
            if let ArmorPhase::AfterEnd { ref mut ws_bytes } = self.phase {
                if !b.is_ascii_whitespace() || *ws_bytes >= 16 {
                    return false;
                }
                *ws_bytes += 1;
                continue;
            }
            if b == b'\n' {
                let raw_len = self.line_len as usize;
                let mut line_copy = [0u8; 96];
                line_copy[..raw_len].copy_from_slice(&self.line_buf[..raw_len]);
                self.line_len = 0;
                let line = line_copy[..raw_len]
                    .strip_suffix(b"\r")
                    .unwrap_or(&line_copy[..raw_len]);
                if !self.process_complete_line(line) {
                    return false;
                }
            } else {
                let idx = self.line_len as usize;
                if idx >= self.line_buf.len() {
                    return false;
                }
                self.line_buf[idx] = b;
                self.line_len += 1;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
struct ArmorQuadPhaseDecoder {
    quad: [u8; 4],
    quad_len: u8,
    primed: bool,
    verifier: super::super::BlockCipherVerifier,
    head_sample: [u8; 256],
    head_sample_len: u16,
}

impl ArmorQuadPhaseDecoder {
    fn with_initial_offset(initial_quad_len: u8) -> Self {
        Self {
            quad: [0u8; 4],
            quad_len: initial_quad_len,
            primed: initial_quad_len == 0,
            verifier: super::super::BlockCipherVerifier::new(),
            head_sample: [0u8; 256],
            head_sample_len: 0,
        }
    }

    fn record_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if (self.head_sample_len as usize) < self.head_sample.len() {
                self.head_sample[self.head_sample_len as usize] = b;
                self.head_sample_len += 1;
            }
        }
        self.verifier.push_bytes(bytes);
    }

    fn push_sextets(&mut self, sextets: &[u8], pad: usize) {
        let mut out = [0u8; 64];
        let mut out_len = 0usize;
        for &sextet in sextets {
            self.quad[self.quad_len as usize] = sextet;
            self.quad_len += 1;
            if self.quad_len == 4 {
                let q = self.quad;
                self.quad_len = 0;
                if self.primed {
                    out[out_len] = (q[0] << 2) | (q[1] >> 4);
                    out[out_len + 1] = (q[1] << 4) | (q[2] >> 2);
                    out[out_len + 2] = (q[2] << 6) | q[3];
                    out_len += 3;
                } else {
                    self.primed = true;
                }
            }
        }
        if out_len > 0 {
            self.record_bytes(&out[..out_len]);
        }
        if pad > 0 {
            self.flush_padded_tail(pad);
        }
    }

    fn flush_padded_tail(&mut self, pad: usize) {
        if !self.primed {
            self.quad_len = 0;
            self.primed = true;
            return;
        }
        let rem = self.quad_len as usize;
        if pad > 0 && rem + pad != 4 {
            return;
        }
        if rem == 2 && (self.quad[1] & 0x0F) == 0 {
            let b0 = (self.quad[0] << 2) | (self.quad[1] >> 4);
            self.quad_len = 0;
            self.record_bytes(&[b0]);
        } else if rem == 3 && (self.quad[2] & 0x03) == 0 {
            let b0 = (self.quad[0] << 2) | (self.quad[1] >> 4);
            let b1 = (self.quad[1] << 4) | (self.quad[2] >> 2);
            self.quad_len = 0;
            self.record_bytes(&[b0, b1]);
        }
    }

    fn meets_entropy_bounds(&self, saw_end_footer: bool) -> bool {
        let decoded = self.verifier.total_bytes();
        if decoded >= DECODED_ARMOR_WINDOW_BYTES as u64 {
            return self
                .verifier
                .evaluate_eof(false, DECODED_ARMOR_WINDOW_BYTES as u64)
                .is_ok();
        }
        if decoded >= 4_096 {
            return self.verifier.evaluate_eof(false, 4_096).is_ok();
        }
        if saw_end_footer && decoded >= 16 {
            let sample = &self.head_sample[..self.head_sample_len as usize];
            if !is_plausible_encrypted_substream(sample)
                || has_long_ascii_prose_run(sample, 24)
            {
                return false;
            }
            return self.verifier.evaluate_eof(false, 16).is_ok();
        }
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContPhase {
    Body,
    ExpectPgpEnd,
    AfterEnd { ws_bytes: u8, is_pgp: bool },
}

/// Streaming O(1) validator for `part_number >= 2` of a multi-part ASCII-armored `age` or `OpenPGP` upload.
#[derive(Clone, Debug)]
struct ArmorContinuationState {
    phase: ContPhase,
    saw_first_newline: bool,
    first_b64_line_len: Option<u8>,
    first_b64_line_had_pad: bool,
    b64_line_count: u64,
    line_buf: [u8; 96],
    line_len: u8,
    expected_wrap_width: Option<u8>,
    saw_short_or_padded: bool,
    b64_body_chars: u64,
    pinned_decoder: Option<u8>,
    decoders: [ArmorQuadPhaseDecoder; 4],
}

impl ArmorContinuationState {
    fn new() -> Self {
        Self {
            phase: ContPhase::Body,
            saw_first_newline: false,
            first_b64_line_len: None,
            first_b64_line_had_pad: false,
            b64_line_count: 0,
            line_buf: [0u8; 96],
            line_len: 0,
            expected_wrap_width: None,
            saw_short_or_padded: false,
            b64_body_chars: 0,
            pinned_decoder: None,
            decoders: [
                ArmorQuadPhaseDecoder::with_initial_offset(0),
                ArmorQuadPhaseDecoder::with_initial_offset(1),
                ArmorQuadPhaseDecoder::with_initial_offset(2),
                ArmorQuadPhaseDecoder::with_initial_offset(3),
            ],
        }
    }

    fn process_line(&mut self, line: &[u8], is_first_line: bool) -> bool {
        match self.phase {
            ContPhase::ExpectPgpEnd => {
                if line != PGP_ARMOR_END {
                    return false;
                }
                self.phase = ContPhase::AfterEnd {
                    ws_bytes: 0,
                    is_pgp: true,
                };
                true
            }
            ContPhase::AfterEnd { .. } => false,
            ContPhase::Body => {
                if line == AGE_ARMOR_END || line == PGP_ARMOR_END {
                    for dec in &mut self.decoders {
                        dec.flush_padded_tail(0);
                    }
                    self.phase = ContPhase::AfterEnd {
                        ws_bytes: 0,
                        is_pgp: line == PGP_ARMOR_END,
                    };
                    return true;
                }
                if is_first_line
                    && !line.is_empty()
                    && line.contains(&b'-')
                    && (AGE_ARMOR_END.ends_with(line)
                        || PGP_ARMOR_END.ends_with(line))
                {
                    self.phase = ContPhase::AfterEnd {
                        ws_bytes: 0,
                        is_pgp: PGP_ARMOR_END.ends_with(line),
                    };
                    return true;
                }
                if line.starts_with(b"=") && line.len() == 5 {
                    if !line[1..].iter().all(|&b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
                    }) {
                        return false;
                    }
                    for dec in &mut self.decoders {
                        dec.flush_padded_tail(0);
                    }
                    self.phase = ContPhase::ExpectPgpEnd;
                    return true;
                }
                if is_first_line && line.is_empty() {
                    return true;
                }
                if line.is_empty()
                    || line.len() > 76
                    || self.saw_short_or_padded
                {
                    return false;
                }
                let mut pad = 0usize;
                while pad < 2
                    && line.len() > pad
                    && line[line.len() - 1 - pad] == b'='
                {
                    pad += 1;
                }
                let body = &line[..line.len() - pad];
                if body.is_empty() {
                    if is_first_line && (1..=2).contains(&pad) {
                        self.saw_short_or_padded = true;
                        for dec in &mut self.decoders {
                            dec.flush_padded_tail(pad);
                        }
                        return true;
                    }
                    return false;
                }
                if self.b64_line_count == 0 {
                    self.first_b64_line_len = Some(line.len() as u8);
                    self.first_b64_line_had_pad = pad > 0;
                }
                self.b64_line_count += 1;
                if !is_first_line {
                    match self.expected_wrap_width {
                        None => {
                            if pad > 0 || line.len() < 48 {
                                self.saw_short_or_padded = true;
                            } else if !line.len().is_multiple_of(4) {
                                return false;
                            } else {
                                self.expected_wrap_width =
                                    Some(line.len() as u8);
                            }
                        }
                        Some(w) => {
                            if line.len() > w as usize {
                                return false;
                            }
                            if line.len() < w as usize || pad > 0 {
                                self.saw_short_or_padded = true;
                            }
                        }
                    }
                } else if pad > 0 {
                    self.saw_short_or_padded = true;
                }
                let mut sextets = [0u8; 76];
                for (i, &b) in body.iter().enumerate() {
                    sextets[i] = match b {
                        b'A'..=b'Z' => b - b'A',
                        b'a'..=b'z' => b - b'a' + 26,
                        b'0'..=b'9' => b - b'0' + 52,
                        b'+' => 62,
                        b'/' => 63,
                        _ => return false,
                    };
                }
                self.b64_body_chars += body.len() as u64;
                if self.pinned_decoder.is_none()
                    && (self.b64_line_count >= 2 || self.first_b64_line_had_pad)
                    && let Some(first_len) = self.first_b64_line_len
                {
                    self.pinned_decoder =
                        Some(((4 - ((first_len as usize) % 4)) % 4) as u8);
                }
                if let Some(pin) = self.pinned_decoder {
                    self.decoders[pin as usize]
                        .push_sextets(&sextets[..body.len()], pad);
                } else {
                    for dec in &mut self.decoders {
                        dec.push_sextets(&sextets[..body.len()], pad);
                    }
                }
                true
            }
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if let ContPhase::AfterEnd {
                ref mut ws_bytes, ..
            } = self.phase
            {
                if !b.is_ascii_whitespace() || *ws_bytes >= 16 {
                    return false;
                }
                *ws_bytes += 1;
                continue;
            }
            if b == b'\n' {
                let raw_len = self.line_len as usize;
                let mut line_copy = [0u8; 96];
                line_copy[..raw_len].copy_from_slice(&self.line_buf[..raw_len]);
                self.line_len = 0;
                let line = line_copy[..raw_len]
                    .strip_suffix(b"\r")
                    .unwrap_or(&line_copy[..raw_len]);
                let first = !self.saw_first_newline;
                self.saw_first_newline = true;
                if !self.process_line(line, first) {
                    return false;
                }
            } else {
                let idx = self.line_len as usize;
                if idx >= self.line_buf.len() {
                    return false;
                }
                self.line_buf[idx] = b;
                self.line_len += 1;
            }
        }
        true
    }

    fn is_valid_part(
        &self,
        require_end_footer: Option<bool>,
        exact_initial_quad_len: Option<u8>,
    ) -> bool {
        let had_committed_after_end =
            matches!(self.phase, ContPhase::AfterEnd { .. });
        let mut state;
        let eval_ref: &Self = if self.line_len > 0 {
            let raw_len = self.line_len as usize;
            let raw_tail = &self.line_buf[..raw_len];
            let line = raw_tail.strip_suffix(b"\r").unwrap_or(raw_tail);
            if line == AGE_ARMOR_END
                || line == PGP_ARMOR_END
                || (!self.saw_first_newline
                    && !line.is_empty()
                    && line.contains(&b'-')
                    && (AGE_ARMOR_END.ends_with(line)
                        || PGP_ARMOR_END.ends_with(line)))
            {
                state = self.clone();
                state.line_len = 0;
                if !state.process_line(line, !self.saw_first_newline) {
                    return false;
                }
                &state
            } else {
                let valid_partial = (matches!(self.phase, ContPhase::Body)
                    && !self.saw_short_or_padded
                    && line.len()
                        <= self.expected_wrap_width.unwrap_or(76) as usize
                    && line.iter().all(|&b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'+' | b'/' | b'=')
                    }))
                    || (!line.is_empty()
                        && matches!(self.phase, ContPhase::Body)
                        && (AGE_ARMOR_END.starts_with(line)
                            || PGP_ARMOR_END.starts_with(line)))
                    || (!line.is_empty()
                        && matches!(self.phase, ContPhase::ExpectPgpEnd)
                        && PGP_ARMOR_END.starts_with(line))
                    || (matches!(self.phase, ContPhase::Body)
                        && line.starts_with(b"=")
                        && line.len() <= 5
                        && line[1..].iter().all(|&b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'+' | b'/')
                        }));
                if !valid_partial {
                    return false;
                }
                self
            }
        } else {
            self
        };

        let saw_end = matches!(eval_ref.phase, ContPhase::AfterEnd { .. });
        match require_end_footer {
            Some(true) if !saw_end => return false,
            Some(false) if had_committed_after_end => return false,
            _ => {}
        }
        // Only exempt `< 16` decoded bytes (`<= 20` Base64 body characters before CRC24 / `-----END ...-----`).
        if (saw_end || matches!(eval_ref.phase, ContPhase::ExpectPgpEnd))
            && eval_ref.b64_body_chars <= 20
        {
            return true;
        }

        // Determine the exact initial Base64 quartet phase:
        // 1. In `CompleteMultipartUpload`, `exact_initial_quad_len` supplies the exact `0..=3` sextets carried from prior parts.
        // 2. Otherwise, because complete non-terminal Base64 lines in both PEM `age` and RFC 4880 `OpenPGP` are 4-char aligned,
        //    whenever >= 2 Base64 lines exist or the first Base64 line had `=` padding (note: a single unpadded final Base64 line
        //    before `-----END ...-----` may legitimately have `len % 4 in {2, 3}` when `cur_phase == 0`),
        //    `first_b64_line_len` uniquely determines `(4 - (len % 4)) % 4`.
        let saw_pgp_end = matches!(
            eval_ref.phase,
            ContPhase::ExpectPgpEnd | ContPhase::AfterEnd { is_pgp: true, .. }
        );
        let pinned_phase: Option<usize> =
            if let Some(q) = exact_initial_quad_len {
                Some((q & 3) as usize)
            } else if let Some(first_len) = eval_ref.first_b64_line_len
                && (eval_ref.b64_line_count >= 2
                    || eval_ref.first_b64_line_had_pad
                    || saw_pgp_end)
            {
                Some((4 - ((first_len as usize) % 4)) % 4)
            } else {
                None
            };

        match pinned_phase {
            Some(idx) => {
                if let Some(active_pin) = eval_ref.pinned_decoder
                    && active_pin as usize != idx
                {
                    return false;
                }
                eval_ref.decoders[idx].meets_entropy_bounds(saw_end)
            }
            None => eval_ref
                .decoders
                .iter()
                .any(|d| d.meets_entropy_bounds(saw_end)),
        }
    }
}

#[derive(Clone, Debug)]
enum ArmorTrackState {
    Detecting { buf: [u8; 80], len: u8 },
    NotArmor,
    Invalid,
    Active(Box<ArmorActiveState>),
    Continuation(Box<ArmorContinuationState>),
}

/// Streaming O(1) validator and Base64-decoded byte-entropy accumulator for `> 256 KiB`
/// ASCII-armored `age` and `OpenPGP` streams, inspecting 100% of middle and tail bytes.
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct ArmorStreamTracker {
    state: ArmorTrackState,
}

impl ArmorStreamTracker {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            state: ArmorTrackState::Detecting {
                buf: [0u8; 80],
                len: 0,
            },
        }
    }

    pub(in crate::gateway::inspection) fn push_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match self.state {
            ArmorTrackState::NotArmor | ArmorTrackState::Invalid => {}
            ArmorTrackState::Active(ref mut active) => {
                if !active.push_bytes(chunk) {
                    self.state = ArmorTrackState::Invalid;
                }
            }
            ArmorTrackState::Continuation(ref mut cont) => {
                if !cont.push_bytes(chunk) {
                    self.state = ArmorTrackState::Invalid;
                }
            }
            ArmorTrackState::Detecting { mut buf, mut len } => {
                let first_b = if len == 0 { chunk[0] } else { buf[0] };
                let could_be_banner = matches!(first_b, b'-' | b'\r' | b'\n');
                let could_be_cont = first_b.is_ascii_alphanumeric()
                    || matches!(
                        first_b,
                        b'+' | b'/' | b'=' | b'-' | b' ' | b'\r' | b'\n'
                    );
                if !could_be_banner && !could_be_cont {
                    self.state = ArmorTrackState::NotArmor;
                    return;
                }
                if !could_be_banner {
                    let mut cont = Box::new(ArmorContinuationState::new());
                    let ok = cont.push_bytes(&buf[..len as usize])
                        && cont.push_bytes(chunk);
                    self.state = if ok {
                        ArmorTrackState::Continuation(cont)
                    } else {
                        ArmorTrackState::NotArmor
                    };
                    return;
                }
                let take = (buf.len() - len as usize).min(chunk.len());
                buf[len as usize..len as usize + take]
                    .copy_from_slice(&chunk[..take]);
                len += take as u8;
                let cur = &buf[..len as usize];
                if let Some(stripped) = strip_leading_armor_newlines(cur) {
                    let lead_ws = cur.len() - stripped.len();
                    if let Some(nl_rel) =
                        stripped.iter().position(|&b| b == b'\n')
                    {
                        let raw_banner = &stripped[..nl_rel];
                        let banner = raw_banner
                            .strip_suffix(b"\r")
                            .unwrap_or(raw_banner);
                        if banner == AGE_ARMOR_BEGIN
                            || banner == PGP_ARMOR_BEGIN
                        {
                            let is_pgp = banner == PGP_ARMOR_BEGIN;
                            let consumed_in_buf = lead_ws + nl_rel + 1;
                            let mut active = Box::new(ArmorActiveState::new(
                                is_pgp,
                                consumed_in_buf as u64,
                            ));
                            let ok = active.push_bytes(&cur[consumed_in_buf..])
                                && active.push_bytes(&chunk[take..]);
                            self.state = if ok {
                                ArmorTrackState::Active(active)
                            } else {
                                ArmorTrackState::Invalid
                            };
                            return;
                        }
                    } else {
                        let stripped_no_cr =
                            stripped.strip_suffix(b"\r").unwrap_or(stripped);
                        if stripped_no_cr.len() <= AGE_ARMOR_BEGIN.len()
                            && (AGE_ARMOR_BEGIN.starts_with(stripped_no_cr)
                                || PGP_ARMOR_BEGIN.starts_with(stripped_no_cr))
                        {
                            self.state =
                                ArmorTrackState::Detecting { buf, len };
                            return;
                        }
                    }
                }
                // Fall back to continuation tracking (e.g., part 2 starting with `\n` or `-----END ...-----`).
                let mut cont = Box::new(ArmorContinuationState::new());
                let ok =
                    cont.push_bytes(cur) && cont.push_bytes(&chunk[take..]);
                self.state = if ok {
                    ArmorTrackState::Continuation(cont)
                } else {
                    ArmorTrackState::NotArmor
                };
            }
        }
    }

    /// Returns `Some(label)` immediately mid-stream if decoded armor framing or any completed
    /// `64 KiB` decoded-binary window violated Track A inspection.
    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<&'static str> {
        match &self.state {
            ArmorTrackState::Invalid => Some("Invalid ASCII-Armored Stream"),
            ArmorTrackState::Active(active)
                if active.has_streaming_violation() =>
            {
                if let Some(
                    super::super::BlockViolation::UnencryptedPlaintext(fmt),
                ) = active.verifier.violation()
                {
                    Some(fmt)
                } else {
                    Some(if active.is_pgp {
                        "OpenPGP Message"
                    } else {
                        "ASCII-Armored Age File"
                    })
                }
            }
            ArmorTrackState::Continuation(cont) => {
                let saw_pgp_end = matches!(
                    cont.phase,
                    ContPhase::ExpectPgpEnd
                        | ContPhase::AfterEnd { is_pgp: true, .. }
                );
                let pinned = cont
                    .first_b64_line_len
                    .filter(|_| {
                        cont.b64_line_count >= 2
                            || cont.first_b64_line_had_pad
                            || saw_pgp_end
                    })
                    .map(|first_len| (4 - ((first_len as usize) % 4)) % 4);
                if let Some(idx) = pinned {
                    if let Some(v) = cont.decoders[idx].verifier.violation() {
                        return Some(match v {
                            super::super::BlockViolation::UnencryptedPlaintext(
                                fmt,
                            ) => fmt,
                            super::super::BlockViolation::LowEntropy => {
                                "ASCII-Armored Continuation"
                            }
                        });
                    }
                } else if cont
                    .decoders
                    .iter()
                    .all(|d| d.verifier.violation().is_some())
                {
                    return Some("ASCII-Armored Continuation");
                }
                None
            }
            _ => None,
        }
    }

    /// Captures O(1) armor continuation summary for `MultipartPartInspectionSummary`.
    pub(in crate::gateway::inspection) fn summarize_armor_part(
        &self,
    ) -> Option<crate::db::ArmorPartSummary> {
        match &self.state {
            ArmorTrackState::Active(active) => {
                let mut exit_quad = active.quad_len;
                if matches!(active.phase, ArmorPhase::Body)
                    && active.line_len > 0
                {
                    let raw = &active.line_buf[..active.line_len as usize];
                    let line = raw.strip_suffix(b"\r").unwrap_or(raw);
                    let b64_in_buf = line
                        .iter()
                        .take_while(|&&b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'+' | b'/')
                        })
                        .count();
                    exit_quad =
                        ((active.quad_len as usize + b64_in_buf) % 4) as u8;
                }
                Some(crate::db::ArmorPartSummary {
                    is_part1_banner: true,
                    is_pgp: Some(active.is_pgp),
                    saw_end_footer: matches!(
                        active.phase,
                        ArmorPhase::AfterEnd { .. }
                    ),
                    exit_quad_len: exit_quad,
                    candidate_phase_blocks_ok: [!active
                        .has_streaming_violation();
                        4],
                    candidate_phase_decoded_bytes: [active
                        .verifier
                        .total_bytes();
                        4],
                    pinned_phase: Some(0),
                })
            }
            ArmorTrackState::Continuation(cont) => {
                let is_pgp = match cont.phase {
                    ContPhase::ExpectPgpEnd => Some(true),
                    ContPhase::AfterEnd { is_pgp, .. } => Some(is_pgp),
                    ContPhase::Body => None,
                };
                let saw_end = matches!(
                    cont.phase,
                    ContPhase::AfterEnd { .. } | ContPhase::ExpectPgpEnd
                );
                let saw_pgp_end = matches!(
                    cont.phase,
                    ContPhase::ExpectPgpEnd
                        | ContPhase::AfterEnd { is_pgp: true, .. }
                );
                let pinned = cont
                    .first_b64_line_len
                    .filter(|_| {
                        cont.b64_line_count >= 2
                            || cont.first_b64_line_had_pad
                            || saw_pgp_end
                    })
                    .map(|first_len| {
                        ((4 - ((first_len as usize) % 4)) % 4) as u8
                    });
                let mut total_b64_chars = cont.b64_body_chars;
                if matches!(cont.phase, ContPhase::Body) && cont.line_len > 0 {
                    let raw = &cont.line_buf[..cont.line_len as usize];
                    let line = raw.strip_suffix(b"\r").unwrap_or(raw);
                    if !line.is_empty()
                        && !b"-----END".starts_with(line)
                        && !line.starts_with(b"-----END")
                        && !line.starts_with(b"=")
                    {
                        let uncommitted =
                            line.iter()
                                .take_while(|&&b| {
                                    b.is_ascii_alphanumeric()
                                        || matches!(b, b'+' | b'/')
                                })
                                .count() as u64;
                        total_b64_chars =
                            total_b64_chars.saturating_add(uncommitted);
                    }
                }
                let _ = saw_end;
                Some(crate::db::ArmorPartSummary {
                    is_part1_banner: false,
                    is_pgp,
                    saw_end_footer: matches!(
                        cont.phase,
                        ContPhase::AfterEnd { .. }
                    ),
                    exit_quad_len: (total_b64_chars % 4) as u8,
                    candidate_phase_blocks_ok: [
                        cont.decoders[0].verifier.violation().is_none(),
                        cont.decoders[1].verifier.violation().is_none(),
                        cont.decoders[2].verifier.violation().is_none(),
                        cont.decoders[3].verifier.violation().is_none(),
                    ],
                    candidate_phase_decoded_bytes: [
                        cont.decoders[0].verifier.total_bytes(),
                        cont.decoders[1].verifier.total_bytes(),
                        cont.decoders[2].verifier.total_bytes(),
                        cont.decoders[3].verifier.total_bytes(),
                    ],
                    pinned_phase: pinned,
                })
            }
            _ => None,
        }
    }

    /// Evaluates EOF completion and decoded binary ciphertext entropy across all `64 KiB` windows.
    pub(in crate::gateway::inspection) fn is_valid_encrypted_eof(
        &self,
    ) -> bool {
        let ArmorTrackState::Active(ref active_ref) = self.state else {
            return false;
        };
        let mut final_state;
        let active: &ArmorActiveState = if active_ref.line_len > 0 {
            final_state = (**active_ref).clone();
            let raw_len = final_state.line_len as usize;
            let mut line_copy = [0u8; 96];
            line_copy[..raw_len]
                .copy_from_slice(&final_state.line_buf[..raw_len]);
            final_state.line_len = 0;
            let line = line_copy[..raw_len]
                .strip_suffix(b"\r")
                .unwrap_or(&line_copy[..raw_len]);
            if !final_state.process_complete_line(line) {
                return false;
            }
            &final_state
        } else {
            active_ref
        };

        if !matches!(active.phase, ArmorPhase::AfterEnd { .. })
            || active.header_invalid
        {
            return false;
        }
        if active.verified_hdr_end.is_some() {
            return active.verifier.evaluate_eof(false, 16).is_ok();
        }
        let maybe_cipher = if active.is_pgp {
            extract_openpgp_ciphertext(&active.header_buf, true)
        } else {
            extract_age_ciphertext(&active.header_buf).map(|c| c.into_owned())
        };
        let Some(cipher) = maybe_cipher else {
            return false;
        };
        let mut v = super::super::BlockCipherVerifier::new();
        v.push_bytes(&cipher);
        v.evaluate_eof(false, 16).is_ok()
    }

    /// Validates `part_number == 1` of a multi-part ASCII-armored `age` or `OpenPGP` upload
    /// (whose `-----END ...-----` footer resides in a subsequent part, verified on assembly).
    pub(in crate::gateway::inspection) fn is_valid_encrypted_part1_prefix(
        &self,
        forbid_completed_eof: bool,
    ) -> bool {
        if !forbid_completed_eof && self.is_valid_encrypted_eof() {
            return true;
        }
        let ArmorTrackState::Active(ref active) = self.state else {
            return false;
        };
        if !matches!(active.phase, ArmorPhase::Body | ArmorPhase::ExpectEnd)
            || active.header_invalid
            || active.verified_hdr_end.is_none()
            || active.verifier.violation().is_some()
            || active.verifier.total_bytes() < 4_096
        {
            return false;
        }
        if active.line_len > 0 {
            let raw = &active.line_buf[..active.line_len as usize];
            let line = raw.strip_suffix(b"\r").unwrap_or(raw);
            let end_marker = if active.is_pgp {
                PGP_ARMOR_END
            } else {
                AGE_ARMOR_END
            };
            let max_w = active.expected_wrap_width.unwrap_or(76) as usize;
            let partial_ok = (matches!(active.phase, ArmorPhase::Body)
                && !active.saw_short_or_padded
                && line.len() <= max_w
                && line.iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
                }))
                || (line.len() <= end_marker.len()
                    && end_marker.starts_with(line))
                || (matches!(active.phase, ArmorPhase::Body)
                    && active.is_pgp
                    && line.starts_with(b"=")
                    && line.len() <= 5
                    && line[1..].iter().all(|&b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
                    }));
            if !partial_ok {
                return false;
            }
        }
        active.verifier.evaluate_eof(false, 4_096).is_ok()
    }

    /// Returns the number of buffered Base64 sextets (`0..=3`) at the current stream boundary
    /// (including any uncommitted Base64 characters in `line_buf`) when tracking an active armored stream.
    pub(in crate::gateway::inspection) fn current_active_quad_len(
        &self,
    ) -> Option<u8> {
        let ArmorTrackState::Active(ref active) = self.state else {
            return None;
        };
        if !matches!(active.phase, ArmorPhase::Body) {
            return Some(active.quad_len);
        }
        let raw = &active.line_buf[..active.line_len as usize];
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        let b64_in_buf = line
            .iter()
            .take_while(|&&b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/')
            })
            .count();
        Some(((active.quad_len as usize + b64_in_buf) % 4) as u8)
    }

    /// Validates `part_number >= 2` of a multi-part ASCII-armored `age` or `OpenPGP` upload.
    pub(in crate::gateway::inspection) fn is_valid_encrypted_continuation_part(
        &self,
        require_end_footer: Option<bool>,
        exact_initial_quad_len: Option<u8>,
    ) -> bool {
        match self.state {
            ArmorTrackState::Continuation(ref cont) => {
                cont.is_valid_part(require_end_footer, exact_initial_quad_len)
            }
            ArmorTrackState::Detecting { ref buf, len } if len > 0 => {
                let mut cont = ArmorContinuationState::new();
                cont.push_bytes(&buf[..len as usize])
                    && cont.is_valid_part(
                        require_end_footer,
                        exact_initial_quad_len,
                    )
            }
            _ => false,
        }
    }
}

/// Validates a `restic` repository key JSON envelope (`keys/<id>`).
fn extract_restic_key_json(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<u8>> {
    const ALLOWED: [&str; 9] = [
        "created", "username", "hostname", "kdf", "N", "r", "p", "salt", "data",
    ];
    if !map.keys().all(|k| ALLOWED.contains(&k.as_str())) {
        return None;
    }
    let kdf = map.get("kdf")?.as_str()?;
    if !matches!(kdf, "scrypt" | "pbkdf2" | "argon2id") {
        return None;
    }
    let n_param = map.get("N")?.as_u64()?;
    let r_param = map.get("r")?.as_u64()?;
    let p_param = map.get("p")?.as_u64()?;
    if !(1024..=(1 << 30)).contains(&n_param)
        || (kdf == "scrypt" && !n_param.is_power_of_two())
        || !(1..=64).contains(&r_param)
        || !(1..=64).contains(&p_param)
    {
        return None;
    }
    if let Some(created) = map.get("created") {
        let s = created.as_str()?;
        if !(10..=48).contains(&s.len())
            || !s.bytes().all(|b| {
                b.is_ascii_digit()
                    || matches!(b, b'-' | b':' | b'.' | b'T' | b'Z' | b'+')
            })
        {
            return None;
        }
    }
    for ident_key in ["username", "hostname"] {
        if let Some(v) = map.get(ident_key) {
            let s = v.as_str()?;
            if s.len() > 64
                || s.bytes().any(|b| b.is_ascii_control())
                || s.chars().filter(|c| c.is_whitespace()).count() > 2
            {
                return None;
            }
        }
    }
    let salt_b64 = map.get("salt")?.as_str()?;
    let salt = decode_std_base64_bounded(salt_b64.as_bytes(), 128)?;
    if !(16..=128).contains(&salt.len())
        || calculate_entropy_slice(&salt) < 3.4
        || salt
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return None;
    }
    let data_b64 = map.get("data")?.as_str()?;
    let data = decode_std_base64_bounded(data_b64.as_bytes(), 2_048)?;
    if data.len() < 48 || !is_plausible_encrypted_substream(&data) {
        return None;
    }
    Some(data)
}

/// Validates a `kopia.repository` or `kopia.blobcfg` JSON KDF format envelope.
///
/// Accepts Kopia's real serialized JSON tags (`keyAlgo`, `encryption`, `encryptedBlockFormat`,
/// `blockFormat`) alongside the Go struct field names (`keyDerivationAlgorithm`,
/// `encryptionAlgorithm`, `encryptedFormatBytes`, `encryptedBlock`), while preserving all
/// structural KDF/cipher/entropy checks so plaintext unencrypted JSON configs are rejected.
fn extract_kopia_repo_json(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<u8>> {
    const ALLOWED: [&str; 15] = [
        "tool",
        "buildInfo",
        "buildVersion",
        "version",
        "keyAlgo",
        "keyDerivationAlgorithm",
        "uniqueID",
        "encryption",
        "encryptionAlgorithm",
        "encryptedBlockFormat",
        "blockFormat",
        "encryptedFormatBytes",
        "encryptedBlock",
        "maxPackSize",
        "indexVersion",
    ];
    if !map.keys().all(|k| ALLOWED.contains(&k.as_str())) {
        return None;
    }
    if map.contains_key("encryption") && map.contains_key("encryptionAlgorithm")
    {
        return None;
    }
    if map.contains_key("keyAlgo") && map.contains_key("keyDerivationAlgorithm")
    {
        return None;
    }
    let enc_alg = map
        .get("encryption")
        .or_else(|| map.get("encryptionAlgorithm"))?
        .as_str()?;
    if enc_alg.is_empty()
        || enc_alg.len() > 64
        || enc_alg.chars().any(char::is_whitespace)
        || !(enc_alg.starts_with("AES") || enc_alg.starts_with("CHACHA20"))
    {
        return None;
    }
    let kdf_opt = map
        .get("keyAlgo")
        .or_else(|| map.get("keyDerivationAlgorithm"))
        .filter(|v| !v.is_null())
        .map(|v| v.as_str().ok_or(()))
        .transpose()
        .ok()?
        .filter(|s| !s.is_empty());
    let uid_opt = map
        .get("uniqueID")
        .filter(|v| !v.is_null())
        .map(|v| v.as_str().ok_or(()))
        .transpose()
        .ok()?
        .filter(|s| !s.is_empty());
    let has_kdf_and_uid = match (kdf_opt, uid_opt) {
        (Some(kdf), Some(uid_str)) => {
            if kdf.len() > 64
                || kdf.chars().any(char::is_whitespace)
                || !(kdf.starts_with("scrypt-")
                    || kdf.starts_with("pbkdf2-")
                    || kdf.starts_with("argon2")
                    || kdf.starts_with("hkdf-"))
            {
                return None;
            }
            let uid_bytes = decode_std_base64_bounded(uid_str.as_bytes(), 64)
                .or_else(|| decode_exact_hex(uid_str.as_bytes()))?;
            if !(16..=64).contains(&uid_bytes.len())
                || calculate_entropy_slice(&uid_bytes) < 3.4
            {
                return None;
            }
            true
        }
        (None, None) => false,
        _ => return None,
    };
    let mut is_kopia_tool = false;
    if let Some(tool) = map.get("tool") {
        let s = tool.as_str()?;
        if s.is_empty() || s.len() > 96 || s.chars().any(char::is_whitespace) {
            return None;
        }
        is_kopia_tool = s == "https://github.com/kopia/kopia";
    }
    if !has_kdf_and_uid && !(is_kopia_tool || map.contains_key("version")) {
        return None;
    }
    for meta_key in ["buildInfo", "buildVersion"] {
        if let Some(v) = map.get(meta_key) {
            let s = v.as_str()?;
            if s.len() > 96
                || s.bytes().any(|b| b.is_ascii_control())
                || s.split(' ').count() > 8
            {
                return None;
            }
        }
    }
    if let Some(ver) = map.get("version") {
        let ok = match ver {
            serde_json::Value::String(s) => {
                (1..=8).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            }
            serde_json::Value::Number(n) => {
                n.as_u64().is_some_and(|v| (1..=32).contains(&v))
            }
            _ => false,
        };
        if !ok {
            return None;
        }
    }
    if let Some(mps) = map.get("maxPackSize").filter(|v| !v.is_null())
        && mps
            .as_u64()
            .is_none_or(|v| !(1..=1_073_741_824).contains(&v))
    {
        return None;
    }
    if let Some(iv) = map.get("indexVersion").filter(|v| !v.is_null())
        && iv.as_u64().is_none_or(|v| !(1..=32).contains(&v))
    {
        return None;
    }
    let enc_format_keys = [
        "encryptedBlockFormat",
        "blockFormat",
        "encryptedFormatBytes",
        "encryptedBlock",
    ];
    let present_enc_keys = enc_format_keys
        .iter()
        .filter(|k| map.contains_key(**k))
        .count();
    if present_enc_keys != 1 {
        return None;
    }
    let enc_b64 = map
        .get("encryptedBlockFormat")
        .or_else(|| map.get("blockFormat"))
        .or_else(|| map.get("encryptedFormatBytes"))
        .or_else(|| map.get("encryptedBlock"))?
        .as_str()?;
    let enc_bytes = decode_std_base64_bounded(enc_b64.as_bytes(), 2_048)?;
    if enc_bytes.len() < 32 || !is_plausible_encrypted_substream(&enc_bytes) {
        return None;
    }
    Some(enc_bytes)
}

/// Validates a Cryptomator `masterkey.cryptomator` JSON KDF key-wrap envelope.
fn extract_cryptomator_masterkey_json(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Option<Vec<u8>> {
    const ALLOWED: [&str; 7] = [
        "version",
        "scryptSalt",
        "scryptCostParam",
        "scryptBlockSize",
        "primaryMasterKey",
        "hmacMasterKey",
        "versionMac",
    ];
    if map.len() != ALLOWED.len()
        || !ALLOWED.iter().all(|&k| map.contains_key(k))
    {
        return None;
    }
    let version = map.get("version")?.as_u64()?;
    let cost = map.get("scryptCostParam")?.as_u64()?;
    let block_size = map.get("scryptBlockSize")?.as_u64()?;
    if !(1..=10_000).contains(&version)
        || !(2..=(1 << 30)).contains(&cost)
        || !cost.is_power_of_two()
        || !(1..=64).contains(&block_size)
    {
        return None;
    }
    let salt = decode_std_base64_bounded(
        map.get("scryptSalt")?.as_str()?.as_bytes(),
        64,
    )?;
    let primary_kw = decode_std_base64_bounded(
        map.get("primaryMasterKey")?.as_str()?.as_bytes(),
        64,
    )?;
    let hmac_kw = decode_std_base64_bounded(
        map.get("hmacMasterKey")?.as_str()?.as_bytes(),
        64,
    )?;
    let ver_mac = decode_std_base64_bounded(
        map.get("versionMac")?.as_str()?.as_bytes(),
        64,
    )?;
    if !(8..=64).contains(&salt.len())
        || calculate_entropy_slice(&salt) < 2.25
        || (salt.len() >= 12
            && salt
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace()))
        || !(32..=64).contains(&primary_kw.len())
        || !(32..=64).contains(&hmac_kw.len())
        || ver_mac.len() != 32
        || !is_plausible_encrypted_substream(&primary_kw)
        || !is_plausible_encrypted_substream(&hmac_kw)
        || !is_plausible_encrypted_substream(&ver_mac)
    {
        return None;
    }
    let mut combined =
        Vec::with_capacity(primary_kw.len() + hmac_kw.len() + ver_mac.len());
    combined.extend_from_slice(&primary_kw);
    combined.extend_from_slice(&hmac_kw);
    combined.extend_from_slice(&ver_mac);
    is_plausible_encrypted_substream(&combined).then_some(combined)
}

/// Parses a flat JSON object (`String` / `Number` / `Null` / `Bool` scalar values only),
/// rejecting duplicate keys (`serde_json::Map` overwrite smuggling), nested arrays/objects, and trailing bytes.
fn parse_unique_flat_json_object(
    bytes: &[u8],
) -> Option<serde_json::Map<String, serde_json::Value>> {
    struct UniqueFlatMap(serde_json::Map<String, serde_json::Value>);

    impl<'de> serde::Deserialize<'de> for UniqueFlatMap {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct FlatVisitor;
            impl<'de> serde::de::Visitor<'de> for FlatVisitor {
                type Value = UniqueFlatMap;

                fn expecting(
                    &self,
                    f: &mut std::fmt::Formatter<'_>,
                ) -> std::fmt::Result {
                    f.write_str("a flat JSON object with unique keys")
                }

                fn visit_map<A>(
                    self,
                    mut access: A,
                ) -> Result<Self::Value, A::Error>
                where
                    A: serde::de::MapAccess<'de>,
                {
                    let mut map = serde_json::Map::new();
                    while let Some(key) = access.next_key::<String>()? {
                        if map.contains_key(&key) {
                            return Err(serde::de::Error::custom(
                                "duplicate JSON key",
                            ));
                        }
                        let val = access.next_value::<serde_json::Value>()?;
                        if matches!(
                            val,
                            serde_json::Value::Array(_)
                                | serde_json::Value::Object(_)
                        ) {
                            return Err(serde::de::Error::custom(
                                "nested JSON container not allowed",
                            ));
                        }
                        map.insert(key, val);
                    }
                    Ok(UniqueFlatMap(map))
                }
            }
            deserializer.deserialize_map(FlatVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let UniqueFlatMap(map) = serde::Deserialize::deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(map)
}

/// Dispatches small (`<= 4 KiB`) authenticated JSON KDF key envelopes (`restic`, `kopia`, Cryptomator).
fn inspect_json_kdf_envelope(slice: &[u8]) -> ContainerVerdict<'_> {
    if slice.len() > 4_096 {
        return ContainerVerdict::NotMatched;
    }
    let trimmed = slice.trim_ascii();
    if trimmed.len() < 32
        || slice.len().saturating_sub(trimmed.len()) > 32
        || !trimmed.starts_with(b"{")
        || !trimmed.ends_with(b"}")
        || trimmed.iter().filter(|b| b.is_ascii_whitespace()).count() > 192
    {
        return ContainerVerdict::NotMatched;
    }
    let Some(map) = parse_unique_flat_json_object(trimmed) else {
        return ContainerVerdict::NotMatched;
    };
    if let Some(payload) = extract_restic_key_json(&map)
        .or_else(|| extract_kopia_repo_json(&map))
        .or_else(|| extract_cryptomator_masterkey_json(&map))
        && trimmed.len() <= payload.len().saturating_mul(5).saturating_add(640)
    {
        ContainerVerdict::EncryptedPayload(Cow::Owned(payload))
    } else {
        ContainerVerdict::NotMatched
    }
}

/// Inspects a Cryptomator `vault.cryptomator` compact JWS/JWT configuration token.
fn inspect_cryptomator_vault_jwt(slice: &[u8]) -> ContainerVerdict<'_> {
    if slice.len() > 2_048 {
        return ContainerVerdict::NotMatched;
    }
    let trimmed = slice.trim_ascii();
    if slice.len().saturating_sub(trimmed.len()) > 16
        || !trimmed.starts_with(b"eyJ")
        || trimmed.iter().any(|b| b.is_ascii_whitespace())
    {
        return ContainerVerdict::NotMatched;
    }
    let mut parts = trimmed.split(|&b| b == b'.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return ContainerVerdict::NotMatched;
    };
    let (Some(hdr_bytes), Some(pay_bytes), Some(sig_bytes)) = (
        decode_url_base64_bounded(hdr_b64, 384),
        decode_url_base64_bounded(pay_b64, 384),
        decode_url_base64_bounded(sig_b64, 512),
    ) else {
        return ContainerVerdict::NotMatched;
    };
    if !(32..=512).contains(&sig_bytes.len())
        || !is_plausible_encrypted_substream(&sig_bytes)
    {
        return ContainerVerdict::NotMatched;
    }
    let (Some(hdr_map), Some(pay_map)) = (
        parse_unique_flat_json_object(&hdr_bytes),
        parse_unique_flat_json_object(&pay_bytes),
    ) else {
        return ContainerVerdict::NotMatched;
    };
    const HDR_ALLOWED: [&str; 3] = ["alg", "typ", "kid"];
    if !hdr_map.keys().all(|k| HDR_ALLOWED.contains(&k.as_str())) {
        return ContainerVerdict::NotMatched;
    }
    let Some(alg) = hdr_map.get("alg").and_then(|v| v.as_str()) else {
        return ContainerVerdict::NotMatched;
    };
    let Some(typ) = hdr_map.get("typ").and_then(|v| v.as_str()) else {
        return ContainerVerdict::NotMatched;
    };
    let Some(kid) = hdr_map.get("kid").and_then(|v| v.as_str()) else {
        return ContainerVerdict::NotMatched;
    };
    if !matches!(alg, "HS256" | "HS384" | "HS512" | "RS256" | "ES256")
        || !typ.eq_ignore_ascii_case("JWT")
        || kid.is_empty()
        || kid.len() > 256
        || kid.chars().any(char::is_whitespace)
        || !(kid.starts_with("masterkeyfile:") || kid.starts_with("hub+"))
    {
        return ContainerVerdict::NotMatched;
    }

    const PAY_ALLOWED: [&str; 4] =
        ["jti", "format", "cipherCombo", "shorteningThreshold"];
    if !pay_map.keys().all(|k| PAY_ALLOWED.contains(&k.as_str())) {
        return ContainerVerdict::NotMatched;
    }
    let Some(jti) = pay_map.get("jti").and_then(|v| v.as_str()) else {
        return ContainerVerdict::NotMatched;
    };
    let Some(format_ver) = pay_map.get("format").and_then(|v| v.as_u64())
    else {
        return ContainerVerdict::NotMatched;
    };
    let Some(cipher_combo) =
        pay_map.get("cipherCombo").and_then(|v| v.as_str())
    else {
        return ContainerVerdict::NotMatched;
    };
    if parse_rfc4122_uuid_bytes(jti.as_bytes()).is_none()
        || !(6..=20).contains(&format_ver)
        || !matches!(cipher_combo, "SIV_GCM" | "SIV_CTRMAC")
    {
        return ContainerVerdict::NotMatched;
    }
    if let Some(thresh) = pay_map.get("shorteningThreshold")
        && thresh.as_u64().is_none_or(|t| !(16..=4096).contains(&t))
    {
        return ContainerVerdict::NotMatched;
    }

    ContainerVerdict::EncryptedPayload(Cow::Owned(sig_bytes))
}

/// Inspects a Cryptomator 36-byte `dir.c9r` RFC 4122 v4 directory UUID pointer.
fn inspect_cryptomator_dir_c9r(slice: &[u8]) -> ContainerVerdict<'_> {
    if !(36..=38).contains(&slice.len()) {
        return ContainerVerdict::NotMatched;
    }
    let trimmed = slice
        .strip_suffix(b"\r\n")
        .or_else(|| slice.strip_suffix(b"\n"))
        .unwrap_or(slice);
    let Some(uuid_bytes) = parse_rfc4122_uuid_bytes(trimmed) else {
        return ContainerVerdict::NotMatched;
    };
    // Cryptomator `dir.c9r` uses CSPRNG UUIDv4 (`version == 4`); match the 16-byte small-sample
    // threshold (`3.28` => >= 10 distinct bytes, ~99.997% of random UUIDv4s) while rejecting nil/repetitive IDs.
    if (uuid_bytes[6] >> 4) != 4 || calculate_entropy_slice(&uuid_bytes) < 3.28
    {
        return ContainerVerdict::NotMatched;
    }
    ContainerVerdict::EncryptedPayload(Cow::Owned(uuid_bytes.to_vec()))
}

fn read_msgpack_bytes_or_str<'a>(
    raw: &'a [u8],
    pos: &mut usize,
) -> Option<&'a [u8]> {
    let tag = *raw.get(*pos)?;
    let (hdr_len, len) = match tag {
        0xa0..=0xbf => (1usize, (tag & 0x1f) as usize),
        0xc4 | 0xd9 => (2usize, *raw.get(*pos + 1)? as usize),
        0xc5 | 0xda => (
            3usize,
            u16::from_be_bytes([*raw.get(*pos + 1)?, *raw.get(*pos + 2)?])
                as usize,
        ),
        _ => return None,
    };
    let start = pos.checked_add(hdr_len)?;
    let end = start.checked_add(len)?;
    let out = raw.get(start..end)?;
    *pos = end;
    Some(out)
}

fn read_msgpack_u64(raw: &[u8], pos: &mut usize) -> Option<u64> {
    let tag = *raw.get(*pos)?;
    match tag {
        0x00..=0x7f => {
            *pos += 1;
            Some(tag as u64)
        }
        0xcc => {
            let v = *raw.get(*pos + 1)? as u64;
            *pos += 2;
            Some(v)
        }
        0xcd => {
            let v =
                u16::from_be_bytes([*raw.get(*pos + 1)?, *raw.get(*pos + 2)?])
                    as u64;
            *pos += 3;
            Some(v)
        }
        0xce => {
            let b = raw.get(*pos + 1..*pos + 5)?;
            *pos += 5;
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64)
        }
        0xcf => {
            let b = raw.get(*pos + 1..*pos + 9)?;
            *pos += 9;
            Some(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ]))
        }
        0xd0 => {
            let v = *raw.get(*pos + 1)? as i8;
            (v >= 0).then(|| {
                *pos += 2;
                v as u64
            })
        }
        0xd1 => {
            let v =
                i16::from_be_bytes([*raw.get(*pos + 1)?, *raw.get(*pos + 2)?]);
            (v >= 0).then(|| {
                *pos += 3;
                v as u64
            })
        }
        0xd2 => {
            let b = raw.get(*pos + 1..*pos + 5)?;
            let v = i32::from_be_bytes([b[0], b[1], b[2], b[3]]);
            (v >= 0).then(|| {
                *pos += 5;
                v as u64
            })
        }
        _ => None,
    }
}

/// Parses and validates BorgBackup's `EncryptedKey` MessagePack outer KDF envelope
/// (`borg/crypto/key.py`: Argon2id + ChaCha20-Poly1305 / AES-OCB in Borg 1.2+, or PBKDF2-SHA256 in Borg 1.0/1.1),
/// returning `salt || hash || data` as the verified high-entropy cryptographic payload.
fn extract_borg_encrypted_key_msgpack(raw: &[u8]) -> Option<Vec<u8>> {
    let first = *raw.first()?;
    let (mut pos, map_len) = match first {
        0x84..=0x8c => (1usize, (first & 0x0f) as usize),
        0xde => {
            let n = u16::from_be_bytes([*raw.get(1)?, *raw.get(2)?]) as usize;
            if !(4..=12).contains(&n) {
                return None;
            }
            (3usize, n)
        }
        _ => return None,
    };

    let mut seen_mask = 0u16;
    let mut is_argon2 = false;
    let mut salt_slice: Option<&[u8]> = None;
    let mut hash_slice: &[u8] = &[];
    let mut data_slice: Option<&[u8]> = None;

    for _ in 0..map_len {
        let key = read_msgpack_bytes_or_str(raw, &mut pos)?;
        let bit: u16 = match key {
            b"version" => {
                let v = read_msgpack_u64(raw, &mut pos)?;
                if !(1..=2).contains(&v) {
                    return None;
                }
                1 << 0
            }
            b"algorithm" => {
                let alg = read_msgpack_bytes_or_str(raw, &mut pos)?;
                match alg {
                    b"argon2 chacha20-poly1305" | b"argon2 aes-ocb" => {
                        is_argon2 = true;
                    }
                    b"sha256" | b"pbkdf2 sha256" => {
                        is_argon2 = false;
                    }
                    _ => return None,
                }
                1 << 1
            }
            b"salt" => {
                let s = read_msgpack_bytes_or_str(raw, &mut pos)?;
                if !(16..=64).contains(&s.len())
                    || calculate_entropy_slice(s) < 3.2
                    || s.iter().all(|&b| {
                        b.is_ascii_graphic() || b.is_ascii_whitespace()
                    })
                {
                    return None;
                }
                salt_slice = Some(s);
                1 << 2
            }
            b"data" => {
                let d = read_msgpack_bytes_or_str(raw, &mut pos)?;
                if !(48..=768).contains(&d.len())
                    || has_long_ascii_prose_run(d, 32)
                    || !is_plausible_encrypted_substream(d)
                    || calculate_entropy_slice(d) < 5.8
                    || d.chunks(128).any(|c| {
                        c.len() >= 32 && !is_plausible_encrypted_substream(c)
                    })
                {
                    return None;
                }
                data_slice = Some(d);
                1 << 3
            }
            b"hash" => {
                let h = read_msgpack_bytes_or_str(raw, &mut pos)?;
                if !h.is_empty()
                    && (!(32..=64).contains(&h.len())
                        || !is_plausible_encrypted_substream(h))
                {
                    return None;
                }
                hash_slice = h;
                1 << 4
            }
            b"iterations" => {
                let it = read_msgpack_u64(raw, &mut pos)?;
                if !(1_000..=100_000_000).contains(&it) {
                    return None;
                }
                1 << 5
            }
            b"argon2_memory_cost" => {
                let mc = read_msgpack_u64(raw, &mut pos)?;
                if !(1_024..=67_108_864).contains(&mc) {
                    return None;
                }
                1 << 6
            }
            b"argon2_parallelism" => {
                let p = read_msgpack_u64(raw, &mut pos)?;
                if !(1..=256).contains(&p) {
                    return None;
                }
                1 << 7
            }
            b"argon2_time_cost" => {
                let tc = read_msgpack_u64(raw, &mut pos)?;
                if !(1..=1_000).contains(&tc) {
                    return None;
                }
                1 << 8
            }
            b"argon2_type" => {
                let at = read_msgpack_bytes_or_str(raw, &mut pos)?;
                if !matches!(at, b"id" | b"i" | b"d") {
                    return None;
                }
                1 << 9
            }
            _ => return None,
        };
        if (seen_mask & bit) != 0 {
            return None;
        }
        seen_mask |= bit;
    }

    if pos != raw.len() || (seen_mask & 0b1111) != 0b1111 {
        return None;
    }
    if is_argon2 {
        if (seen_mask & (1 << 5)) != 0
            || (seen_mask & (0b1111 << 6)) != (0b1111 << 6)
        {
            return None;
        }
    } else if (seen_mask & (1 << 5)) == 0
        || (seen_mask & (0b1111 << 6)) != 0
        || hash_slice.is_empty()
    {
        return None;
    }

    let salt = salt_slice?;
    let data = data_slice?;
    let mut combined =
        Vec::with_capacity(salt.len() + hash_slice.len() + data.len());
    combined.extend_from_slice(salt);
    combined.extend_from_slice(hash_slice);
    combined.extend_from_slice(data);
    is_plausible_encrypted_substream(&combined).then_some(combined)
}
/// Inspects an encrypted Borg `[repository]` INI `config` carrying a `repokey` / `repokey-blake2` KDF blob.
fn inspect_borg_repo_config(slice: &[u8]) -> ContainerVerdict<'_> {
    if slice.len() > 8_192 {
        return ContainerVerdict::NotMatched;
    }
    let trimmed = slice.trim_ascii();
    let after_hdr = if let Some(r) = trimmed.strip_prefix(b"[repository]\r\n") {
        r
    } else if let Some(r) = trimmed.strip_prefix(b"[repository]\n") {
        r
    } else {
        return ContainerVerdict::NotMatched;
    };

    const ALLOWED_INT_KEYS: [&[u8]; 5] = [
        b"segments_per_dir",
        b"max_segment_size",
        b"append_only",
        b"storage_quota",
        b"additional_free_space",
    ];

    let mut saw_version = false;
    let mut id_bytes: Option<Vec<u8>> = None;
    let mut saw_key_field = false;
    let mut seen_ini_keys: Vec<&[u8]> = Vec::with_capacity(8);
    let mut blank_lines = 0usize;
    let mut key_b64 = Vec::new();
    let mut in_multiline_key = false;

    for raw_line in after_hdr.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.trim_ascii().is_empty() {
            blank_lines += 1;
            if blank_lines > 8 {
                return ContainerVerdict::NotMatched;
            }
            in_multiline_key = false;
            continue;
        }
        // Python `configparser` wraps multi-line `key = ...` continuation lines with leading space/tab.
        if in_multiline_key && matches!(line[0], b' ' | b'\t') {
            let cont = line.trim_ascii();
            if cont.len() > 1_024
                || key_b64.len().saturating_add(cont.len()) > 1_400
                || !cont.iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
                })
            {
                return ContainerVerdict::NotMatched;
            }
            key_b64.extend_from_slice(cont);
            continue;
        }
        in_multiline_key = false;

        let Some(eq_pos) = line.iter().position(|&b| b == b'=') else {
            return ContainerVerdict::NotMatched;
        };
        let k = line[..eq_pos].trim_ascii();
        let v = line[eq_pos + 1..].trim_ascii();
        if seen_ini_keys.contains(&k) {
            return ContainerVerdict::NotMatched;
        }
        seen_ini_keys.push(k);
        if k == b"version" {
            if !matches!(v, b"1" | b"2") {
                return ContainerVerdict::NotMatched;
            }
            saw_version = true;
        } else if k == b"id" {
            if v.len() != 64 {
                return ContainerVerdict::NotMatched;
            }
            let Some(decoded_id) = decode_exact_hex(v) else {
                return ContainerVerdict::NotMatched;
            };
            if calculate_entropy_slice(&decoded_id) < 4.2 {
                return ContainerVerdict::NotMatched;
            }
            id_bytes = Some(decoded_id);
        } else if k == b"key" {
            if saw_key_field || v.is_empty() {
                return ContainerVerdict::NotMatched;
            }
            if let Some(hex_key_id) = v.strip_prefix(b"BORG_KEY ") {
                // Real `borg init -e repokey` writes `key = BORG_KEY <64-hex>` followed by indented Base64 lines.
                if hex_key_id.len() != 64
                    || decode_exact_hex(hex_key_id).is_none()
                {
                    return ContainerVerdict::NotMatched;
                }
            } else if v.iter().all(|&b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
            }) {
                key_b64.extend_from_slice(v);
            } else {
                return ContainerVerdict::NotMatched;
            }
            saw_key_field = true;
            in_multiline_key = true;
        } else if ALLOWED_INT_KEYS.contains(&k) {
            if v.is_empty()
                || v.len() > 20
                || !v.iter().all(|b| b.is_ascii_digit())
            {
                return ContainerVerdict::NotMatched;
            }
        } else {
            return ContainerVerdict::NotMatched;
        }
    }

    if !saw_version
        || id_bytes.is_none()
        || key_b64.is_empty()
        || key_b64.len() > 1_400
    {
        return ContainerVerdict::NotMatched;
    }
    let Some(decoded_key) = decode_std_base64_bounded(&key_b64, 1_024) else {
        return ContainerVerdict::NotMatched;
    };
    let key_payload: &[u8] = if let Some(after_magic) =
        decoded_key.strip_prefix(b"BORG_KEY ")
    {
        let Some(nl) = after_magic.iter().position(|&b| b == b'\n') else {
            return ContainerVerdict::NotMatched;
        };
        let key_id_hex = after_magic[..nl]
            .strip_suffix(b"\r")
            .unwrap_or(&after_magic[..nl]);
        if key_id_hex.len() != 64 || decode_exact_hex(key_id_hex).is_none() {
            return ContainerVerdict::NotMatched;
        }
        &after_magic[nl + 1..]
    } else {
        &decoded_key
    };
    let Some(crypto_payload) = extract_borg_encrypted_key_msgpack(key_payload)
    else {
        return ContainerVerdict::NotMatched;
    };
    ContainerVerdict::EncryptedPayload(Cow::Owned(crypto_payload))
}

/// Validates that `s3_key` matches Cryptomator's long-name path layout
/// `d/<2-upper-alnum>/<30-upper-base32>/<base64url>.c9s/name.c9s` and `head` is a bounded,
/// whitespace-free base64url AES-SIV encrypted filename ending with `.c9r`.
fn is_valid_cryptomator_name_c9s_entry(s3_key: &str, head: &[u8]) -> bool {
    let segs: Vec<&str> = s3_key.split('/').collect();
    if segs.len() != 5 || segs[0] != "d" || segs[4] != "name.c9s" {
        return false;
    }
    let l1 = segs[1];
    let l2 = segs[2];
    let c9s_dir = segs[3];
    if l1.len() != 2
        || !l1
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    if l2.len() != 30
        || !l2.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
    {
        return false;
    }
    let Some(dir_b64) = c9s_dir.strip_suffix(".c9s") else {
        return false;
    };
    let (dir_b64_unpadded, pad) = if let Some(st) = dir_b64.strip_suffix("==") {
        (st, 2)
    } else if let Some(st) = dir_b64.strip_suffix('=') {
        (st, 1)
    } else {
        (dir_b64, 0)
    };
    let valid_len = match pad {
        0 => dir_b64_unpadded.len() % 4 != 1,
        1 => dir_b64_unpadded.len() % 4 == 3,
        _ => dir_b64_unpadded.len() % 4 == 2,
    };
    if !valid_len
        || dir_b64_unpadded.is_empty()
        || !dir_b64_unpadded
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return false;
    }
    if !(20..=4096).contains(&head.len())
        || head
            .iter()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some(enc_name) = head.strip_suffix(b".c9r") else {
        return false;
    };
    if enc_name.is_empty()
        || !enc_name.iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=')
        })
    {
        return false;
    }
    let Some(decoded) = decode_url_base64_bounded(enc_name, 3072) else {
        return false;
    };
    decoded.len() >= 16
}

/// Returns `true` if `(s3_key, head, total_bytes)` is a permitted key-scoped repository/directory marker:
/// 1. `0`-byte `/` suffix directory markers (`s3fs`, Cyberduck, `rclone`, S3 Console),
/// 2. Cryptomator long-name `d/<2>/<30>/<b64>.c9s/name.c9s` encrypted filename entries,
/// 3. Exact literal Borg repository `README` banner on `README` / `*/README`, or
/// 4. Exact 16-hex non-zero Borg 64-bit reservation `nonce` (`%016x`, e.g. `0000000010000000`) on `nonce` / `*/nonce`.
pub(crate) fn is_permitted_key_scoped_repo_marker(
    s3_key: &str,
    head: &[u8],
    total_bytes: u64,
) -> bool {
    if total_bytes == 0 && head.is_empty() && s3_key.ends_with('/') {
        return true;
    }
    if total_bytes != head.len() as u64 {
        return false;
    }
    if is_valid_cryptomator_name_c9s_entry(s3_key, head) {
        return true;
    }
    if s3_key == "README" || s3_key.ends_with("/README") {
        return matches!(
            head,
            BORG_README_V1
                | BORG_README_V1_CRLF
                | BORG_README_LEGACY
                | BORG_README_LEGACY_CRLF
        );
    }
    if s3_key == "nonce" || s3_key.ends_with("/nonce") {
        let trimmed = head
            .strip_suffix(b"\r\n")
            .or_else(|| head.strip_suffix(b"\n"))
            .unwrap_or(head);
        if trimmed.len() != 16
            || !trimmed
                .iter()
                .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            || !trimmed.iter().any(|b| b.is_ascii_digit())
        {
            return false;
        }
        if let Some(bytes) = decode_exact_hex(trimmed)
            && let Ok(arr) = <[u8; 8]>::try_from(bytes.as_slice())
        {
            return u64::from_be_bytes(arr) > 0;
        }
    }
    false
}

/// Dispatches envelope container formats (`age`, OpenPGP, and zero-knowledge backup KDF envelopes)
/// under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_envelope_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    if slice.len() < 10 {
        return ContainerVerdict::NotMatched;
    }
    match slice[0] {
        b'a' => {
            let v = inspect_age_container(slice);
            if v != ContainerVerdict::NotMatched {
                v
            } else {
                inspect_cryptomator_dir_c9r(slice)
            }
        }
        b'-' => {
            let v = inspect_armored_age_container(slice);
            if v != ContainerVerdict::NotMatched {
                v
            } else {
                inspect_armored_pgp_container(slice)
            }
        }
        0x84 | 0x85 | 0x86 | 0x8C | 0x8D | 0x8E | 0xA8 | 0xC1 | 0xC3 | 0xCA => {
            inspect_binary_openpgp_container(slice)
        }
        b'{' => inspect_json_kdf_envelope(slice),
        b'e' => {
            let v = inspect_cryptomator_vault_jwt(slice);
            if v != ContainerVerdict::NotMatched {
                v
            } else {
                inspect_cryptomator_dir_c9r(slice)
            }
        }
        b'[' => inspect_borg_repo_config(slice),
        b'0'..=b'9' | b'b'..=b'd' | b'f' | b'A'..=b'F' => {
            inspect_cryptomator_dir_c9r(slice)
        }
        b'\r' | b'\n' | b' ' | b'\t' => {
            if starts_with_ascii_armor_banner(slice) {
                let v = inspect_armored_age_container(slice);
                if v != ContainerVerdict::NotMatched {
                    return v;
                }
                return inspect_armored_pgp_container(slice);
            }
            if slice.len() <= 8_192 {
                let trimmed = slice.trim_ascii_start();
                return match trimmed.first().copied() {
                    Some(b'{') => inspect_json_kdf_envelope(slice),
                    Some(b'e') => inspect_cryptomator_vault_jwt(slice),
                    Some(b'[') => inspect_borg_repo_config(slice),
                    _ => ContainerVerdict::NotMatched,
                };
            }
            ContainerVerdict::NotMatched
        }
        _ => {
            // Handle `dir.c9r` UUIDs starting with `'a'` or `'e'` when not matched by `age` / JWT.
            if (36..=38).contains(&slice.len()) && slice[8] == b'-' {
                inspect_cryptomator_dir_c9r(slice)
            } else {
                ContainerVerdict::NotMatched
            }
        }
    }
}
