//! Encrypted archive container inspectors: 7z, RAR4/RAR5, PKZIP, WinZip-AES, and ODF/EPUB.

use std::borrow::Cow;

use super::{ContainerVerdict, contains_subslice, find_subslice};
use crate::gateway::inspection::entropy::{
    calculate_entropy_slice, has_long_ascii_prose_run,
    is_plausible_encrypted_substream,
};

const SEVEN_Z_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const ZIP_LFH_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_SPANNED_LFH_SIG: [u8; 8] =
    [0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04];

fn has_utf16_ascii_run(data: &[u8], min_chars: usize) -> bool {
    if data.len() < min_chars * 2 {
        return false;
    }
    let is_text_ascii = |b: u8| {
        b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')
    };
    for phase in 0..2usize {
        let mut le_run = 0usize;
        let mut be_run = 0usize;
        let mut i = phase;
        while i + 1 < data.len() {
            let (b0, b1) = (data[i], data[i + 1]);
            if is_text_ascii(b0) && b1 == 0 {
                le_run += 1;
                if le_run >= min_chars {
                    return true;
                }
            } else {
                le_run = 0;
            }
            if b0 == 0 && is_text_ascii(b1) {
                be_run += 1;
                if be_run >= min_chars {
                    return true;
                }
            } else {
                be_run = 0;
            }
            i += 2;
        }
    }
    false
}

/// Validates a 7z `NextHeader` (`0x17` `kEncodedHeader` `<= 256 B` or `0x01` `kHeader` `<= 1,024 B`)
/// containing the `7zAES` codec ID (`[0x06, 0xF1, 0x07, 0x01]`), rejecting structural header spoofs,
/// ASCII/UTF-8/UTF-16 prose, identical/zero runs, and all 151 interior unencrypted format magics.
fn is_valid_7z_encrypted_next_header(nh: &[u8]) -> bool {
    if nh.len() < 8 {
        return false;
    }
    match nh[0] {
        0x17 => {
            if nh.len() > 256
                || nh[1] != 0x06
                || !contains_subslice(&nh[1..], &[0x06, 0xF1, 0x07, 0x01])
            {
                return false;
            }
        }
        0x01 => {
            if nh.len() > 1_024
                || !matches!(nh[1], 0x02..=0x05)
                || !contains_subslice(&nh[4..], &[0x06, 0xF1, 0x07, 0x01])
            {
                return false;
            }
        }
        _ => return false,
    }
    if has_long_ascii_prose_run(nh, 32)
        || super::super::entropy::has_utf8_prose_span(nh, 32)
        || has_utf16_ascii_run(nh, 20)
        || super::super::has_zero_byte_run(nh, 24)
        || super::super::has_identical_byte_run(nh, 24)
        || super::super::signatures::scan_interior_unaligned_magics(nh, &[])
            .is_some()
    {
        return false;
    }
    for k in 0..nh.len().saturating_sub(15) {
        let sub = &nh[k..];
        let cand = matches!(
            sub[0],
            b'R' | b'B'
                | 0x1F
                | 0x28
                | 0x7F
                | b'S'
                | 0x89
                | 0xFF
                | b'G'
                | b'P'
                | b'O'
                | b'f'
                | b'M'
                | 0xFD
                | 0x04
                | 0x1A
                | 0xD0
                | 0x37
        ) || sub.get(4..8) == Some(b"ftyp");
        if cand
            && super::super::signatures::detect_unencrypted_format_slice(
                sub, 0.0, 7.9,
            )
            .is_some()
        {
            return false;
        }
    }
    true
}

/// Extracts encrypted payload bytes from a 7z archive if AES encryption is detected.
pub(in crate::gateway::inspection) fn extract_7z_ciphertext(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    if !slice.starts_with(&SEVEN_Z_MAGIC) || slice.len() <= 32 {
        return None;
    }
    let next_header_offset = u64::from_le_bytes(slice[12..20].try_into().ok()?);
    let next_header_size = u64::from_le_bytes(slice[20..28].try_into().ok()?);
    if next_header_offset == 0 {
        return None;
    }
    let nh_pos_u64 = 32u64.saturating_add(next_header_offset);

    if nh_pos_u64 < slice.len() as u64 {
        let nh_pos = nh_pos_u64 as usize;
        let packed_len = nh_pos.saturating_sub(32);
        let max_nh_size = if slice[nh_pos] == 0x17 { 256 } else { 1024 };
        if packed_len < 16
            || !(8..=max_nh_size).contains(&next_header_size)
            || (next_header_size as usize)
                > packed_len.saturating_mul(2).max(128)
        {
            return None;
        }
        let nh_end = nh_pos.checked_add(next_header_size as usize)?;
        if nh_end != slice.len() {
            return None;
        }
        let nh_bytes = &slice[nh_pos..nh_end];
        if is_valid_7z_encrypted_next_header(nh_bytes) {
            return Some(Cow::Borrowed(&slice[32..nh_pos]));
        }
        return None;
    }

    if slice.len() >= 65_536 && next_header_size > 0 {
        let stream = &slice[32..];
        let looks_like_unencrypted_7z_stream = matches!(stream[0], 0x00..=0x02)
            || (stream.len() >= 2 && stream[0] == 0x5D && stream[1] == 0x00)
            || (stream.len() >= 7
                && (stream[0] & 0xE0) == 0xE0
                && stream[6] == 0x00)
            || stream.starts_with(b"BZh")
            || stream.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
            || stream.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]);
        if !looks_like_unencrypted_7z_stream
            && calculate_entropy_slice(stream) >= 7.9
        {
            return Some(Cow::Borrowed(stream));
        }
    }

    None
}

/// Inspects a candidate 7z archive under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_7z_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    if !slice.starts_with(&SEVEN_Z_MAGIC) {
        return ContainerVerdict::NotMatched;
    }
    match extract_7z_ciphertext(slice) {
        Some(payload) => ContainerVerdict::EncryptedPayload(payload),
        None => ContainerVerdict::Unencrypted("Bare 7z Archive"),
    }
}

/// Decodes a RAR5 variable-length integer starting at `pos`, returning `(value, next_pos)`.
pub(in crate::gateway::inspection) fn read_rar5_vint(
    slice: &[u8],
    mut pos: usize,
) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *slice.get(pos)?;
        pos += 1;
        val |= u64::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

/// Extracts encrypted payload bytes from a RAR4 (`Rar!\x1A\x07\x00`) archive if all file entries are encrypted.
fn extract_rar4_ciphertext(slice: &[u8]) -> Option<Cow<'_, [u8]>> {
    if slice.len() < 14 {
        return None;
    }
    if slice[9] == 0x73 {
        let flags = u16::from_le_bytes([slice[10], slice[11]]);
        let raw_head_size =
            usize::from(u16::from_le_bytes([slice[12], slice[13]]));
        if (flags & 0x0080) != 0 {
            if !(13..=32).contains(&raw_head_size)
                || (flags & 0x8000) != 0
                || 7 + raw_head_size > slice.len()
            {
                return None;
            }
            let start = 7 + raw_head_size;
            let mut end = slice.len();
            if end >= start + 7
                && slice[end - 7..]
                    == [0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00]
            {
                end -= 7;
            }
            return (end >= start + 16)
                .then(|| Cow::Borrowed(&slice[start..end]));
        }
    }
    let mut pos = 7usize;
    let mut encrypted_data = Vec::new();
    while pos + 7 <= slice.len() {
        let head_type = slice[pos + 2];
        let head_flags = u16::from_le_bytes([slice[pos + 3], slice[pos + 4]]);
        let head_size =
            usize::from(u16::from_le_bytes([slice[pos + 5], slice[pos + 6]]));
        if !(7..=4096).contains(&head_size)
            || !(0x72..=0x7B).contains(&head_type)
        {
            return None;
        }
        if pos + head_size > slice.len() {
            if slice.len() < 65_536 {
                return None;
            }
            break;
        }
        let add_size = if (head_flags & 0x8000) != 0 || head_type == 0x74 {
            if head_size < 11 || pos + 11 > slice.len() {
                return None;
            }
            let low_pack = u64::from(u32::from_le_bytes(
                slice[pos + 7..pos + 11].try_into().ok()?,
            ));
            let high_pack = if head_type == 0x74 && (head_flags & 0x0100) != 0 {
                if head_size < 36 || pos + 36 > slice.len() {
                    return None;
                }
                u64::from(u32::from_le_bytes(
                    slice[pos + 32..pos + 36].try_into().ok()?,
                ))
            } else {
                0
            };
            ((high_pack << 32) | low_pack).min(usize::MAX as u64) as usize
        } else {
            0
        };
        let data_start = pos + head_size;
        if !is_clean_rar_unencrypted_header_payload(&slice[pos + 7..data_start])
        {
            return None;
        }
        let next_pos = data_start.saturating_add(add_size);
        if next_pos > slice.len() && slice.len() < 65_536 {
            return None;
        }
        let data_end = next_pos.min(slice.len());
        match head_type {
            0x73 => {
                if pos != 7 || !(13..=32).contains(&head_size) || add_size != 0
                {
                    return None;
                }
            }
            0x74 => {
                let is_dir = (head_flags & 0x00E0) == 0x00E0;
                if (head_flags & 0x0004) != 0 {
                    if is_dir && add_size > 0 {
                        return None;
                    }
                    if data_end > data_start {
                        let chunk = &slice[data_start..data_end];
                        if !is_plausible_encrypted_substream(chunk) {
                            return None;
                        }
                        encrypted_data.extend_from_slice(chunk);
                    }
                } else if !is_dir || add_size > 0 || head_size > 512 {
                    return None;
                }
            }
            0x75 | 0x7A => {
                if (head_flags & 0x0004) != 0 {
                    if data_end > data_start {
                        let chunk = &slice[data_start..data_end];
                        if !is_plausible_encrypted_substream(chunk) {
                            return None;
                        }
                        encrypted_data.extend_from_slice(chunk);
                    }
                } else if add_size > 0 || head_size > 64 {
                    return None;
                }
            }
            0x7B => {
                if add_size != 0 || head_size > 64 || data_start != slice.len()
                {
                    return None;
                }
                pos = data_start;
                break;
            }
            _ => {
                if add_size > 0 || head_size > 128 {
                    return None;
                }
            }
        }
        pos = next_pos;
    }
    if pos < slice.len() && slice.len() < 65_536 {
        return None;
    }
    let overhead = slice.len().saturating_sub(encrypted_data.len());
    if encrypted_data.len() < 16
        || overhead > encrypted_data.len().saturating_mul(2).max(512)
        || overhead > 16_384
    {
        return None;
    }
    Some(Cow::Owned(encrypted_data))
}

/// Verifies that an unencrypted RAR4 or RAR5 header block (`<= 4,096 B`) contains zero embedded
/// file magics, prose runs (ASCII, UTF-8, or UTF-16), or zero/identical-byte padding tunnels.
fn is_clean_rar_unencrypted_header_payload(hdr_payload: &[u8]) -> bool {
    if super::super::signatures::scan_interior_unaligned_magics(
        hdr_payload,
        &[],
    )
    .is_some()
    {
        return false;
    }
    !(super::super::entropy::has_long_ascii_prose_run(hdr_payload, 192)
        || super::super::entropy::has_utf8_prose_span(hdr_payload, 192)
        || super::super::entropy::has_utf16_ascii_prose_run(hdr_payload, 64)
        || super::super::has_zero_byte_run(hdr_payload, 64)
        || super::super::has_identical_byte_run(hdr_payload, 96))
}

/// Scans a RAR5 file/service header's extra area for a file encryption record (`rec_type == 1`).
fn has_rar5_file_encryption_extra(
    slice: &[u8],
    h_start: usize,
    header_end: usize,
    extra_size: usize,
) -> bool {
    if extra_size == 0
        || header_end > slice.len()
        || extra_size > header_end.saturating_sub(h_start)
    {
        return false;
    }
    let mut epos = header_end - extra_size;
    while epos < header_end {
        let Some((rec_size, r_start)) = read_rar5_vint(slice, epos) else {
            break;
        };
        if rec_size == 0 {
            break;
        }
        if let Some((rec_type, _)) = read_rar5_vint(slice, r_start)
            && rec_type == 1
        {
            return true;
        }
        epos = r_start.saturating_add(rec_size as usize);
    }
    false
}

/// Extracts encrypted payload bytes from a RAR5 (`Rar!\x1A\x07\x01\x00`) archive if all file entries are encrypted.
fn extract_rar5_ciphertext(slice: &[u8]) -> Option<Cow<'_, [u8]>> {
    let mut pos = 8usize;
    let mut encrypted_data = Vec::new();
    while pos + 7 <= slice.len() {
        let (header_size, h_start) = read_rar5_vint(slice, pos + 4)?;
        if !(3..=4096).contains(&header_size) {
            return None;
        }
        let header_end = h_start.saturating_add(header_size as usize);
        if header_end > slice.len() {
            if slice.len() < 65_536 {
                return None;
            }
            break;
        }
        let (header_type, p1) = read_rar5_vint(slice, h_start)?;
        let (header_flags, mut p2) = read_rar5_vint(slice, p1)?;
        if header_type == 4 {
            if pos != 8
                || header_size > 80
                || (header_flags & 0x0002) != 0
                || header_end > slice.len()
            {
                return None;
            }
            return (slice.len() >= header_end + 16)
                .then(|| Cow::Borrowed(&slice[header_end..]));
        }
        let extra_size = if (header_flags & 0x0001) != 0 {
            let (es, next) = read_rar5_vint(slice, p2)?;
            p2 = next;
            es as usize
        } else {
            0
        };
        let data_size = if (header_flags & 0x0002) != 0 {
            let (ds, next) = read_rar5_vint(slice, p2)?;
            p2 = next;
            ds as usize
        } else {
            0
        };
        let next_pos = header_end.saturating_add(data_size);
        if !is_clean_rar_unencrypted_header_payload(&slice[h_start..header_end])
        {
            return None;
        }
        if next_pos > slice.len() && slice.len() < 65_536 {
            return None;
        }
        match header_type {
            1 => {
                if pos != 8 || header_size > 64 || data_size != 0 {
                    return None;
                }
            }
            2 | 3 => {
                let file_flags =
                    read_rar5_vint(slice, p2).map(|(f, _)| f).unwrap_or(0);
                let is_dir = header_type == 2 && (file_flags & 0x0001) != 0;
                let file_encrypted = has_rar5_file_encryption_extra(
                    slice, h_start, header_end, extra_size,
                );
                let data_start = header_end.min(slice.len());
                let data_end = next_pos.min(slice.len());
                if file_encrypted {
                    if is_dir && data_size > 0 {
                        return None;
                    }
                    if data_end > data_start {
                        let chunk = &slice[data_start..data_end];
                        if !is_plausible_encrypted_substream(chunk) {
                            return None;
                        }
                        encrypted_data.extend_from_slice(chunk);
                    }
                } else if !is_dir || data_size > 0 || header_size > 512 {
                    return None;
                }
            }
            5 => {
                if data_size != 0
                    || header_size > 64
                    || header_end != slice.len()
                {
                    return None;
                }
                pos = header_end;
                break;
            }
            _ => return None,
        }
        pos = next_pos;
    }
    if pos < slice.len() && slice.len() < 65_536 {
        return None;
    }
    let overhead = slice.len().saturating_sub(encrypted_data.len());
    if encrypted_data.len() < 16
        || overhead > encrypted_data.len().saturating_mul(2).max(512)
        || overhead > 16_384
    {
        return None;
    }
    Some(Cow::Owned(encrypted_data))
}

/// Extracts encrypted payload bytes from a RAR4 or RAR5 archive if all file entries are encrypted.
pub(in crate::gateway::inspection) fn extract_rar_ciphertext(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    if slice.starts_with(b"Rar!\x1A\x07\x00") {
        extract_rar4_ciphertext(slice)
    } else if slice.starts_with(b"Rar!\x1A\x07\x01\x00") {
        extract_rar5_ciphertext(slice)
    } else {
        None
    }
}

/// Inspects a candidate RAR4/RAR5 archive under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_rar_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    match extract_rar_ciphertext(slice) {
        Some(payload) => ContainerVerdict::EncryptedPayload(payload),
        None => ContainerVerdict::NotMatched,
    }
}

/// Returns `true` if `s` starts with a recognized 4-byte PKZIP record signature.
pub(in crate::gateway::inspection) fn is_zip_record_sig(s: &[u8]) -> bool {
    s.len() >= 4
        && s[0] == 0x50
        && s[1] == 0x4B
        && matches!(
            [s[2], s[3]],
            [0x03, 0x04]
                | [0x01, 0x02]
                | [0x05, 0x06]
                | [0x06, 0x06]
                | [0x06, 0x07]
                | [0x07, 0x08]
        )
}

/// Finds the next PKZIP header signature offset in `slice` starting from `start`.
pub(in crate::gateway::inspection) fn find_next_zip_sig(
    slice: &[u8],
    start: usize,
) -> Option<usize> {
    if start + 4 > slice.len() {
        return None;
    }
    for (off, w) in slice[start..].windows(4).enumerate() {
        if is_zip_record_sig(w) {
            return Some(start + off);
        }
    }
    None
}

/// Checks whether a ZIP extra field block contains an aligned, structurally valid WinZip AES (`0x9901`) header.
pub(in crate::gateway::inspection) fn has_winzip_aes_extra(
    extra: &[u8],
) -> bool {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size =
            usize::from(u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]));
        let next_pos = pos.saturating_add(4).saturating_add(data_size);
        if next_pos > extra.len() {
            break;
        }
        if header_id == 0x9901 && data_size == 7 {
            let body = &extra[pos + 4..next_pos];
            let vendor_version = u16::from_le_bytes([body[0], body[1]]);
            let vendor_id = &body[2..4];
            let strength = body[4];
            let actual_method = u16::from_le_bytes([body[5], body[6]]);
            if matches!(vendor_version, 1 | 2)
                && vendor_id == b"AE"
                && matches!(strength, 1..=3)
                && actual_method != 99
            {
                return true;
            }
        }
        pos = next_pos;
    }
    false
}

/// Validates an unencrypted ODF/EPUB `META-INF/{manifest,encryption,container}.xml` entry (`meta_bit`:
/// `1` = `manifest.xml`, `2` = `encryption.xml`, `4` = `container.xml`), rejecting comment/attribute/text
/// prose stuffing, interior magics, and missing encryption-data declarations (`Some(true)` if the XML
/// declares ODF/EPUB encryption, `Some(false)` for a valid bounded `<= 2,048 B` `META-INF/container.xml`).
fn validate_odf_epub_meta_inf_xml(meta_bit: u8, body: &[u8]) -> Option<bool> {
    let max_len = if meta_bit == 4 { 2_048 } else { 16_384 };
    if body.is_empty()
        || body.len() > max_len
        || !starts_with_plaintext_xml_or_html(body)
        || super::super::entropy::has_whatwg_binary_bytes(body)
        || super::find_non_xml_interior_magic(body).is_some()
        || super::super::has_zero_byte_run(body, 32)
        || super::super::has_identical_byte_run(body, 64)
        || super::super::entropy::has_utf16_ascii_prose_run(body, 20)
    {
        return None;
    }
    // Enforce XML markup discipline: bound `<!-- ... -->` comments (`<= 128 B` total), whitespace-bearing
    // attribute prose (`<= 96 B` per attribute), and non-Base64 text nodes containing spaces (`<= 64 B`).
    let mut i = 0usize;
    let mut total_comment_bytes = 0usize;
    let mut in_tag = false;
    let mut quote_ch: u8 = 0;
    let mut attr_len = 0usize;
    let mut attr_spaces = 0usize;
    let mut text_non_ws = 0usize;
    let mut text_spaces = 0usize;
    while i < body.len() {
        if !in_tag && body[i..].starts_with(b"<!--") {
            let after = i + 4;
            let rel_end = find_subslice(&body[after..], b"-->")?;
            total_comment_bytes = total_comment_bytes.saturating_add(rel_end);
            if total_comment_bytes > 128 {
                return None;
            }
            i = after + rel_end + 3;
            continue;
        }
        let b = body[i];
        if in_tag {
            if quote_ch != 0 {
                if b == quote_ch {
                    if attr_spaces >= 3 && attr_len > 96 {
                        return None;
                    }
                    quote_ch = 0;
                    attr_len = 0;
                    attr_spaces = 0;
                } else {
                    attr_len += 1;
                    if b.is_ascii_whitespace() {
                        attr_spaces += 1;
                    }
                }
            } else if b == b'"' || b == b'\'' {
                quote_ch = b;
                attr_len = 0;
                attr_spaces = 0;
            } else if b == b'>' {
                in_tag = false;
                text_non_ws = 0;
                text_spaces = 0;
            }
        } else if b == b'<' {
            if text_spaces >= 2 && text_non_ws > 64 {
                return None;
            }
            in_tag = true;
        } else if b == b' ' {
            if text_non_ws > 0 {
                text_spaces += 1;
            }
        } else if !b.is_ascii_whitespace() {
            text_non_ws += 1;
            if text_spaces >= 2 && text_non_ws > 64 {
                return None;
            }
        }
        i += 1;
    }
    if in_tag || quote_ch != 0 {
        return None;
    }
    if meta_bit == 4 {
        if contains_subslice(body, b"<container") {
            Some(false)
        } else {
            None
        }
    } else if contains_subslice(body, b"<manifest:encryption-data")
        || contains_subslice(body, b"<encryption-data")
        || contains_subslice(body, b"<enc:EncryptedData")
        || contains_subslice(body, b"<EncryptedData")
        || contains_subslice(body, b"http://www.w3.org/2001/04/xmlenc#")
    {
        Some(true)
    } else {
        None
    }
}

/// Returns `true` if `data` begins with a plaintext XML or HTML header after leading ASCII whitespace/BOM.
pub(in crate::gateway::inspection) fn starts_with_plaintext_xml_or_html(
    data: &[u8],
) -> bool {
    let s = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    let s = s.trim_ascii_start();
    s.starts_with(b"<?xml")
        || s.starts_with(b"<!DOCTYPE")
        || s.starts_with(b"<!doctype")
        || s.starts_with(b"<office:")
        || s.starts_with(b"<document")
        || s.starts_with(b"<html")
        || s.starts_with(b"<HTML")
        || s.starts_with(b"<package")
        || s.starts_with(b"<container")
        || s.starts_with(b"<manifest:")
}

/// Advances past an optional `PK\x07\x08` Data Descriptor during ODF/EPUB manifest scanning.
fn advance_past_zip_data_descriptor_lenient(
    slice: &[u8],
    data_end: usize,
) -> usize {
    let mut next_pos = data_end;
    if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08]) {
        if next_pos + 16 <= slice.len()
            && (next_pos + 16 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 16..]))
        {
            next_pos += 16;
        } else if next_pos + 12 <= slice.len()
            && (next_pos + 12 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 12..]))
        {
            next_pos += 12;
        } else {
            next_pos =
                find_next_zip_sig(slice, next_pos + 4).unwrap_or(slice.len());
        }
    }
    next_pos
}

/// Advances past an optional `PK\x07\x08` Data Descriptor during strict ZIP entry validation.
fn advance_past_zip_data_descriptor_strict(
    slice: &[u8],
    data_end: usize,
) -> Option<usize> {
    let mut next_pos = data_end;
    if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08]) {
        if next_pos + 16 <= slice.len()
            && (next_pos + 16 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 16..]))
        {
            next_pos += 16;
        } else if next_pos + 24 <= slice.len()
            && (next_pos + 24 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 24..]))
        {
            next_pos += 24;
        } else if next_pos + 12 <= slice.len()
            && (next_pos + 12 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 12..]))
        {
            next_pos += 12;
        } else if slice.len() >= 65_536 && slice.len() - next_pos < 24 {
            next_pos = slice.len();
        } else {
            return None;
        }
    } else if next_pos < slice.len() && !is_zip_record_sig(&slice[next_pos..]) {
        if next_pos + 12 <= slice.len()
            && (next_pos + 12 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 12..]))
        {
            next_pos += 12;
        } else if next_pos + 20 <= slice.len()
            && (next_pos + 20 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 20..]))
        {
            next_pos += 20;
        }
    }
    Some(next_pos)
}

/// Scans PKZIP Local File Headers in `slice` to verify a valid ODF or EPUB `mimetype` entry and `META-INF/*.xml` encryption manifest.
pub(in crate::gateway::inspection) fn has_odf_or_epub_encryption_manifest(
    slice: &[u8],
) -> bool {
    let slice = if slice.starts_with(&ZIP_SPANNED_LFH_SIG) {
        &slice[4..]
    } else {
        slice
    };
    if slice.len() < 38 || !slice.starts_with(&ZIP_LFH_SIG) {
        return false;
    }
    let mut pos = 0usize;
    let mut valid_leading_mimetype = false;

    while pos + 30 <= slice.len() && slice[pos..].starts_with(&ZIP_LFH_SIG) {
        let flags = u16::from_le_bytes([slice[pos + 6], slice[pos + 7]]);
        let method = u16::from_le_bytes([slice[pos + 8], slice[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            slice[pos + 18],
            slice[pos + 19],
            slice[pos + 20],
            slice[pos + 21],
        ]) as usize;
        let name_len =
            usize::from(u16::from_le_bytes([slice[pos + 26], slice[pos + 27]]));
        let extra_len =
            usize::from(u16::from_le_bytes([slice[pos + 28], slice[pos + 29]]));
        if name_len > 1024 || extra_len > 1024 {
            return false;
        }
        let header_end = pos
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);
        if header_end > slice.len() {
            break;
        }
        let name = &slice[pos + 30..pos + 30 + name_len];
        let next_sig = find_next_zip_sig(slice, header_end);
        let data_end = if comp_size == 0 && (flags & 0x0008) == 0 {
            header_end
        } else if comp_size > 0 && comp_size < 0xFFFF_FFFF {
            let nominal = header_end.saturating_add(comp_size);
            if nominal <= slice.len()
                && (nominal == slice.len()
                    || is_zip_record_sig(&slice[nominal..]))
            {
                nominal
            } else {
                next_sig.unwrap_or_else(|| nominal.min(slice.len()))
            }
        } else {
            next_sig.unwrap_or(slice.len())
        };
        let entry_body = &slice[header_end..data_end];

        if pos == 0 {
            if name == b"mimetype"
                && method == 0
                && (1..=128).contains(&comp_size)
                && (entry_body
                    .starts_with(b"application/vnd.oasis.opendocument.")
                    || entry_body
                        .starts_with(b"application/x-vnd.oasis.opendocument.")
                    || entry_body.starts_with(b"application/epub+zip"))
            {
                valid_leading_mimetype = true;
            } else {
                return false;
            }
        } else if valid_leading_mimetype
            && method == 0
            && entry_body.len() <= 16_384
            && matches!(
                name,
                b"META-INF/manifest.xml" | b"META-INF/encryption.xml"
            )
            && starts_with_plaintext_xml_or_html(entry_body)
            && (contains_subslice(entry_body, b"<manifest:encryption-data")
                || contains_subslice(entry_body, b"<encryption-data")
                || contains_subslice(entry_body, b"<enc:EncryptedData")
                || contains_subslice(entry_body, b"<EncryptedData")
                || contains_subslice(
                    entry_body,
                    b"http://www.w3.org/2001/04/xmlenc#",
                ))
        {
            return true;
        }

        let next_pos =
            advance_past_zip_data_descriptor_lenient(slice, data_end);
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    false
}

/// Validates Central Directory (`PK\x01\x02`) entries starting at `start`, returning `Ok((next_offset, cd_entries))` or `Err(early_verdict)`.
fn scan_zip_central_directory_entries(
    slice: &[u8],
    start: usize,
    has_odf_epub_manifest_enc: bool,
    window_truncated: bool,
    max_cd_entries: Option<usize>,
) -> Result<(usize, usize), bool> {
    let mut cpos = start;
    let mut cd_entries = 0usize;
    let mut cd_meta_seen = 0u8;
    let mut cd_meta_total = 0usize;
    while cpos + 4 <= slice.len()
        && slice[cpos..cpos + 4] == [0x50, 0x4B, 0x01, 0x02]
    {
        if cpos + 46 > slice.len() {
            return Err(window_truncated);
        }
        cd_entries = cd_entries.saturating_add(1);
        if let Some(max_e) = max_cd_entries
            && cd_entries > max_e
        {
            return Err(false);
        }
        let cd_flags = u16::from_le_bytes([slice[cpos + 8], slice[cpos + 9]]);
        let cd_method =
            u16::from_le_bytes([slice[cpos + 10], slice[cpos + 11]]);
        let cd_comp_size = u32::from_le_bytes([
            slice[cpos + 20],
            slice[cpos + 21],
            slice[cpos + 22],
            slice[cpos + 23],
        ]) as usize;
        let cd_uncomp_size = u32::from_le_bytes([
            slice[cpos + 24],
            slice[cpos + 25],
            slice[cpos + 26],
            slice[cpos + 27],
        ]) as usize;
        let cd_name_len = usize::from(u16::from_le_bytes([
            slice[cpos + 28],
            slice[cpos + 29],
        ]));
        let cd_extra_len = usize::from(u16::from_le_bytes([
            slice[cpos + 30],
            slice[cpos + 31],
        ]));
        let cd_comment_len = usize::from(u16::from_le_bytes([
            slice[cpos + 32],
            slice[cpos + 33],
        ]));
        if cd_name_len > 1024 || cd_extra_len > 512 || cd_comment_len > 64 {
            return Err(false);
        }
        let cd_end = cpos
            .saturating_add(46)
            .saturating_add(cd_name_len)
            .saturating_add(cd_extra_len)
            .saturating_add(cd_comment_len);
        if cd_end > slice.len() {
            return Err(window_truncated);
        }
        let cd_var = &slice[cpos + 46..cd_end];
        if let Some(fmt) =
            super::super::signatures::scan_interior_unaligned_magics(
                cd_var,
                &[],
            )
            && fmt != "Unencrypted Zip Archive"
        {
            return Err(false);
        }
        let cd_name = &slice[cpos + 46..cpos + 46 + cd_name_len];
        let cd_extra = &slice
            [cpos + 46 + cd_name_len..cpos + 46 + cd_name_len + cd_extra_len];
        let cd_comment = &slice[cpos + 46 + cd_name_len + cd_extra_len..cd_end];
        if has_long_ascii_prose_run(cd_name, 128)
            || super::super::entropy::has_utf8_prose_span(cd_name, 128)
            || has_long_ascii_prose_run(cd_extra, 48)
            || super::super::entropy::has_utf8_prose_span(cd_extra, 48)
            || super::super::has_zero_byte_run(cd_extra, 32)
            || has_long_ascii_prose_run(cd_comment, 48)
            || super::super::entropy::has_utf8_prose_span(cd_comment, 48)
        {
            return Err(false);
        }
        let is_cd_dir = cd_name.ends_with(b"/")
            || (cd_comp_size == 0 && cd_uncomp_size == 0 && cd_method == 0);
        let cd_meta_bit = match cd_name {
            b"META-INF/manifest.xml" => Some(1u8),
            b"META-INF/encryption.xml" => Some(2u8),
            b"META-INF/container.xml" => Some(4u8),
            _ => None,
        };
        let is_cd_allowed_meta = (cd_name == b"mimetype"
            && cd_comp_size <= 128
            && (cd_flags & 0x0008) == 0)
            || (has_odf_epub_manifest_enc
                && cd_comp_size <= 16_384
                && (cd_flags & 0x0008) == 0
                && cd_meta_bit.is_some_and(|bit| (cd_meta_seen & bit) == 0)
                && cd_meta_total.saturating_add(cd_comp_size) <= 32_768);
        if let Some(bit) = cd_meta_bit
            && is_cd_allowed_meta
        {
            cd_meta_seen |= bit;
            cd_meta_total = cd_meta_total.saturating_add(cd_comp_size);
        }
        let cd_encrypted = (cd_flags & 0x0001) != 0
            || (cd_method == 99 && has_winzip_aes_extra(cd_extra))
            || (has_odf_epub_manifest_enc
                && cd_method == 0
                && !is_cd_allowed_meta);
        if !is_cd_dir && !is_cd_allowed_meta && !cd_encrypted {
            return Err(false);
        }
        cpos = cd_end;

        if cpos < slice.len() && slice[cpos] == 0 {
            let z_len = slice[cpos..].iter().take_while(|&&b| b == 0).count();
            if z_len <= 128
                && slice.get(cpos + z_len..cpos + z_len + 4)
                    == Some(&[0x50, 0x4B, 0x05, 0x06])
            {
                cpos += z_len;
            }
        }
    }
    Ok((cpos, cd_entries))
}

/// Validates the trailing Central Directory (`PK\x01\x02`), optional Zip64 EOCD (`PK\x06\x06` / `PK\x06\x07`),
/// and End of Central Directory (`PK\x05\x06`) records following all Local File Headers in `slice`.
pub(in crate::gateway::inspection) fn validate_zip_central_directory_and_eocd(
    slice: &[u8],
    start: usize,
    has_odf_epub_manifest_enc: bool,
) -> bool {
    validate_zip_central_directory_and_eocd_ext(
        slice,
        start,
        has_odf_epub_manifest_enc,
        slice.len() >= 65_536,
        None,
    )
}

pub(in crate::gateway::inspection) fn validate_zip_central_directory_and_eocd_ext(
    slice: &[u8],
    start: usize,
    has_odf_epub_manifest_enc: bool,
    window_truncated: bool,
    max_cd_entries: Option<usize>,
) -> bool {
    if start >= slice.len() {
        return window_truncated;
    }
    if let Some(fmt) = super::super::signatures::scan_interior_unaligned_magics(
        &slice[start..],
        &[],
    ) && fmt != "Unencrypted Zip Archive"
    {
        return false;
    }
    if window_truncated && slice.len() - start < 4 {
        let rem = &slice[start..];
        return ZIP_LFH_SIG.starts_with(rem)
            || [0x50u8, 0x4B, 0x01, 0x02].starts_with(rem)
            || [0x50u8, 0x4B, 0x05, 0x06].starts_with(rem)
            || [0x50u8, 0x4B, 0x06, 0x06].starts_with(rem);
    }

    let (mut cpos, _cd_entries) = match scan_zip_central_directory_entries(
        slice,
        start,
        has_odf_epub_manifest_enc,
        window_truncated,
        max_cd_entries,
    ) {
        Ok(res) => res,
        Err(verdict) => return verdict,
    };

    if slice.get(cpos..cpos + 4) == Some(&[0x50, 0x4B, 0x06, 0x06]) {
        if cpos + 12 > slice.len() {
            return window_truncated;
        }
        let Ok(sz_arr) = slice[cpos + 4..cpos + 12].try_into() else {
            return false;
        };
        let z64_size = u64::from_le_bytes(sz_arr);
        if !(44..=1024).contains(&z64_size) {
            return false;
        }
        let next = cpos.saturating_add(12).saturating_add(z64_size as usize);
        if next > slice.len() {
            return window_truncated;
        }
        let z64_ext = &slice[cpos + 56..next];
        if has_long_ascii_prose_run(z64_ext, 48)
            || super::super::entropy::has_utf8_prose_span(z64_ext, 48)
            || super::super::has_zero_byte_run(z64_ext, 32)
        {
            return false;
        }
        cpos = next;
    }

    if slice.get(cpos..cpos + 4) == Some(&[0x50, 0x4B, 0x06, 0x07]) {
        if cpos + 20 > slice.len() {
            return window_truncated;
        }
        cpos += 20;
    }

    if cpos == slice.len() {
        return window_truncated;
    }
    if window_truncated && slice.len() - cpos < 4 {
        let rem = &slice[cpos..];
        return [0x50u8, 0x4B, 0x01, 0x02].starts_with(rem)
            || [0x50u8, 0x4B, 0x05, 0x06].starts_with(rem)
            || [0x50u8, 0x4B, 0x06, 0x06].starts_with(rem)
            || [0x50u8, 0x4B, 0x06, 0x07].starts_with(rem);
    }

    if slice.get(cpos..cpos + 4) != Some(&[0x50, 0x4B, 0x05, 0x06]) {
        return false;
    }
    if cpos + 22 > slice.len() {
        return window_truncated;
    }
    let eocd_comment_len =
        usize::from(u16::from_le_bytes([slice[cpos + 20], slice[cpos + 21]]));
    if eocd_comment_len > 32 {
        return false;
    }
    let after_eocd = cpos + 22 + eocd_comment_len;
    if after_eocd > slice.len() {
        return window_truncated;
    }
    slice.len() - after_eocd <= 32
        && slice[after_eocd..].iter().all(|&b| b == 0)
}

/// Inspects a PKZIP / WinZip-AES / ODF / EPUB container under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_zip_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    if slice.len() < 10
        || !(slice.starts_with(&ZIP_LFH_SIG)
            || slice.starts_with(&ZIP_SPANNED_LFH_SIG))
    {
        return ContainerVerdict::NotMatched;
    }

    let slice = if slice.starts_with(&ZIP_SPANNED_LFH_SIG) {
        &slice[4..]
    } else {
        slice
    };
    if slice.len() < 10 {
        return ContainerVerdict::Unencrypted("Unencrypted Zip Archive");
    }
    if slice.len() < 30 {
        let flags = u16::from_le_bytes([slice[6], slice[7]]);
        let method = u16::from_le_bytes([slice[8], slice[9]]);
        let enc = (flags & 0x0001) != 0 || method == 99;
        return if enc {
            ContainerVerdict::EncryptedHeaderOnly
        } else {
            ContainerVerdict::Unencrypted("Unencrypted Zip Archive")
        };
    }

    let has_odf_epub_manifest_enc = has_odf_or_epub_encryption_manifest(slice);

    let mut pos = 0usize;
    let mut saw_leading_mimetype = false;
    let mut meta_seen_mask = 0u8;
    let mut meta_total_bytes = 0usize;
    let mut found_encrypted = false;
    let mut found_unencrypted_file = false;
    let mut truncated_lfh = false;
    let mut encrypted_payload = Vec::new();

    while pos < slice.len() && slice.get(pos..pos + 4) == Some(&ZIP_LFH_SIG) {
        if pos + 30 > slice.len() {
            truncated_lfh = true;
            if slice.len() < 65_536 {
                found_unencrypted_file = true;
            } else if pos + 10 <= slice.len() {
                let flags =
                    u16::from_le_bytes([slice[pos + 6], slice[pos + 7]]);
                let method =
                    u16::from_le_bytes([slice[pos + 8], slice[pos + 9]]);
                if !((flags & 0x0001) != 0
                    || method == 99
                    || has_odf_epub_manifest_enc)
                {
                    found_unencrypted_file = true;
                }
            }
            break;
        }
        let flags = u16::from_le_bytes([slice[pos + 6], slice[pos + 7]]);
        let method = u16::from_le_bytes([slice[pos + 8], slice[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            slice[pos + 18],
            slice[pos + 19],
            slice[pos + 20],
            slice[pos + 21],
        ]) as usize;
        let uncomp_size = u32::from_le_bytes([
            slice[pos + 22],
            slice[pos + 23],
            slice[pos + 24],
            slice[pos + 25],
        ]) as usize;
        let name_len =
            usize::from(u16::from_le_bytes([slice[pos + 26], slice[pos + 27]]));
        let extra_len =
            usize::from(u16::from_le_bytes([slice[pos + 28], slice[pos + 29]]));
        if name_len > 1024 || extra_len > 1024 {
            found_unencrypted_file = true;
            break;
        }
        let header_end = pos
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);

        if header_end > slice.len() {
            truncated_lfh = true;
            if slice.len() < 65_536
                || !((flags & 0x0001) != 0
                    || method == 99
                    || has_odf_epub_manifest_enc)
            {
                found_unencrypted_file = true;
            }
            break;
        }

        let name = &slice[pos + 30..pos + 30 + name_len];
        let extra = &slice[pos + 30 + name_len..header_end];
        if extra.len() > 512
            || has_long_ascii_prose_run(name, 128)
            || super::super::entropy::has_utf8_prose_span(name, 128)
            || has_long_ascii_prose_run(extra, 48)
            || super::super::entropy::has_utf8_prose_span(extra, 48)
            || super::super::has_zero_byte_run(extra, 32)
            || super::super::signatures::scan_interior_unaligned_magics(
                &slice[pos + 30..header_end],
                &[],
            )
            .is_some_and(|fmt| fmt != "Unencrypted Zip Archive")
        {
            found_unencrypted_file = true;
            break;
        }
        let is_first_mimetype =
            pos == 0 && name == b"mimetype" && comp_size <= 128;
        if is_first_mimetype {
            saw_leading_mimetype = true;
        }
        let is_dir_name = name.ends_with(b"/");
        let has_pkzip_or_aes_enc = (flags & 0x0001) != 0
            || (method == 99 && has_winzip_aes_extra(extra));

        let next_sig = find_next_zip_sig(slice, header_end);
        let mut signless_dd_advance = 0usize;
        let data_end = if comp_size == 0 && (flags & 0x0008) == 0 {
            header_end
        } else if comp_size > 0 && comp_size < 0xFFFF_FFFF {
            let nominal = header_end.saturating_add(comp_size);
            if nominal <= slice.len()
                && (nominal == slice.len()
                    || is_zip_record_sig(&slice[nominal..])
                    || (flags & 0x0008) != 0)
            {
                nominal
            } else if slice.len() < 65_536 {
                found_unencrypted_file = true;
                break;
            } else {
                nominal.min(slice.len())
            }
        } else {
            let mut end = next_sig.unwrap_or(slice.len());
            if (flags & 0x0008) != 0
                && slice.get(end..end + 4) != Some(&[0x50, 0x4B, 0x07, 0x08])
                && end < slice.len()
            {
                let is_z64 = has_zip64_extra(extra);
                if is_z64 && end >= header_end + 20 {
                    let dd_c = u64::from_le_bytes(
                        slice[end - 16..end - 8].try_into().unwrap_or([0; 8]),
                    ) as usize;
                    if dd_c == end - 20 - header_end {
                        end -= 20;
                        signless_dd_advance = 20;
                    }
                } else if !is_z64 && end >= header_end + 12 {
                    let dd_c = u32::from_le_bytes(
                        slice[end - 8..end - 4].try_into().unwrap_or([0; 4]),
                    ) as usize;
                    if dd_c == end - 12 - header_end {
                        end -= 12;
                        signless_dd_advance = 12;
                    }
                }
            }
            end
        };

        let entry_body = &slice[header_end..data_end];
        if is_first_mimetype
            && super::super::signatures::scan_interior_unaligned_magics(
                entry_body,
                &[],
            )
            .is_some()
        {
            found_unencrypted_file = true;
            break;
        }
        let meta_bit = match name {
            b"META-INF/manifest.xml" => Some(1u8),
            b"META-INF/encryption.xml" => Some(2u8),
            b"META-INF/container.xml" => Some(4u8),
            _ => None,
        };
        let is_meta_inf_xml = saw_leading_mimetype
            && has_odf_epub_manifest_enc
            && (flags & 0x0008) == 0
            && comp_size <= 16_384
            && entry_body.len() <= 16_384
            && meta_bit.is_some_and(|bit| {
                (meta_seen_mask & bit) == 0
                    && validate_odf_epub_meta_inf_xml(bit, entry_body).is_some()
            })
            && meta_total_bytes.saturating_add(comp_size) <= 32_768;
        if let Some(bit) = meta_bit
            && is_meta_inf_xml
        {
            meta_seen_mask |= bit;
            meta_total_bytes = meta_total_bytes.saturating_add(comp_size);
        }
        let is_manifest_encrypted_entry = saw_leading_mimetype
            && has_odf_epub_manifest_enc
            && !is_first_mimetype
            && !is_meta_inf_xml
            && !is_dir_name
            && method == 0
            && !entry_body.is_empty()
            && !starts_with_plaintext_xml_or_html(entry_body);
        let entry_encrypted =
            has_pkzip_or_aes_enc || is_manifest_encrypted_entry;

        let is_dir = is_dir_name
            || (comp_size == 0
                && uncomp_size == 0
                && data_end == header_end
                && !entry_encrypted);

        if entry_encrypted {
            if !entry_body.is_empty()
                && !is_plausible_encrypted_substream(entry_body)
            {
                found_unencrypted_file = true;
                break;
            }
            found_encrypted = true;
            if data_end > header_end {
                encrypted_payload.extend_from_slice(entry_body);
            }
        } else if !is_dir && !is_first_mimetype && !is_meta_inf_xml {
            found_unencrypted_file = true;
            break;
        }

        let Some(next_pos) = advance_past_zip_data_descriptor_strict(
            slice,
            data_end + signless_dd_advance,
        ) else {
            found_unencrypted_file = true;
            break;
        };
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    if !found_unencrypted_file
        && !truncated_lfh
        && pos < slice.len()
        && !validate_zip_central_directory_and_eocd(
            slice,
            pos,
            has_odf_epub_manifest_enc,
        )
    {
        found_unencrypted_file = true;
    }

    let overhead = slice.len().saturating_sub(encrypted_payload.len());
    if found_encrypted
        && !found_unencrypted_file
        && encrypted_payload.len() >= 16
        && overhead <= encrypted_payload.len().saturating_mul(2).max(1_024)
        && overhead <= 32_768
    {
        ContainerVerdict::EncryptedPayload(Cow::Owned(encrypted_payload))
    } else {
        ContainerVerdict::Unencrypted("Unencrypted Zip Archive")
    }
}

/// Streaming Track B inspector for 7z archives, enforcing AES codec `[0x06, 0xF1, 0x07, 0x01]`
/// and continuous `64 KiB` Q32.32 `7.9` + magic verification across `[32 .. 32 + next_header_offset]`.
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct SevenZStreamInspector {
    hdr_32: Vec<u8>,
    packed_remaining: u64,
    next_header_offset: u64,
    next_header_size: u64,
    end_hdr_buf: Vec<u8>,
    verifier: super::super::BlockCipherVerifier,
    total_bytes: u64,
    violation: Option<super::super::BlockViolation>,
}

impl SevenZStreamInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            hdr_32: Vec::with_capacity(32),
            packed_remaining: 0,
            next_header_offset: 0,
            next_header_size: 0,
            end_hdr_buf: Vec::new(),
            verifier: super::super::BlockCipherVerifier::new(),
            total_bytes: 0,
            violation: None,
        }
    }

    pub(in crate::gateway::inspection) fn push_bytes(
        &mut self,
        mut chunk: &[u8],
    ) {
        if self.violation.is_some() || chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        if self.hdr_32.len() < 32 {
            let need = 32 - self.hdr_32.len();
            let take = chunk.len().min(need);
            self.hdr_32.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            if self.hdr_32.len() == 32 {
                if !self.hdr_32.starts_with(&SEVEN_Z_MAGIC) {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "Bare 7z Archive",
                        ),
                    );
                    return;
                }
                let nh_off = u64::from_le_bytes(
                    self.hdr_32[12..20].try_into().unwrap_or([0; 8]),
                );
                let nh_size = u64::from_le_bytes(
                    self.hdr_32[20..28].try_into().unwrap_or([0; 8]),
                );
                if nh_off < 16 || !(8..=1_024).contains(&nh_size) {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "Bare 7z Archive",
                        ),
                    );
                    return;
                }
                self.next_header_offset = nh_off;
                self.next_header_size = nh_size;
                self.packed_remaining = nh_off;
            }
        }

        if self.packed_remaining > 0 && !chunk.is_empty() {
            let take = chunk
                .len()
                .min(self.packed_remaining.min(usize::MAX as u64) as usize);
            self.verifier.push_bytes(&chunk[..take]);
            self.packed_remaining -= take as u64;
            chunk = &chunk[take..];
            if let Some(v) = self.verifier.violation() {
                self.violation = Some(v);
                return;
            }
        }

        if self.packed_remaining == 0 && !chunk.is_empty() {
            let max_end_hdr = self.next_header_size as usize;
            if self.end_hdr_buf.len().saturating_add(chunk.len()) > max_end_hdr
            {
                self.violation =
                    Some(super::super::BlockViolation::UnencryptedPlaintext(
                        "Bare 7z Archive",
                    ));
                return;
            }
            self.end_hdr_buf.extend_from_slice(chunk);
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        self.violation.or_else(|| self.verifier.violation())
    }

    pub(in crate::gateway::inspection) fn is_valid_eof(&self) -> bool {
        if self.streaming_violation().is_some()
            || self.hdr_32.len() < 32
            || self.packed_remaining > 0
            || self.end_hdr_buf.len() as u64 != self.next_header_size
            || !is_valid_7z_encrypted_next_header(&self.end_hdr_buf)
        {
            return false;
        }
        self.verifier.evaluate_eof(false, 16).is_ok()
    }

    pub(in crate::gateway::inspection) fn is_valid_multipart_part1_prefix(
        &self,
    ) -> bool {
        self.streaming_violation().is_none()
            && self.hdr_32.len() == 32
            && self.verifier.total_bytes() >= 4_096
            && self.verifier.evaluate_eof(false, 16).is_ok()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RarVariant {
    Probing,
    Rar4 { header_crypt: bool },
    Rar5 { header_crypt: bool },
}

#[derive(Clone, Debug)]
enum RarPhase {
    Header,
    FilePayload {
        remaining: u64,
        encrypted: bool,
        sample: Vec<u8>,
    },
    AllEncryptedAfterHeader {
        eof_tail: Vec<u8>,
    },
    Ended,
}

/// Streaming Track B inspector for RAR4 / RAR5 encrypted archives, rejecting any unencrypted
/// non-directory file entry or failing `64 KiB` block immediately mid-stream.
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct RarStreamInspector {
    variant: RarVariant,
    phase: RarPhase,
    buf: Vec<u8>,
    framing_bytes: u64,
    total_bytes: u64,
    encrypted_entries: usize,
    verifier: super::super::BlockCipherVerifier,
    violation: Option<super::super::BlockViolation>,
}

impl RarStreamInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            variant: RarVariant::Probing,
            phase: RarPhase::Header,
            buf: Vec::with_capacity(64),
            framing_bytes: 0,
            total_bytes: 0,
            encrypted_entries: 0,
            verifier: super::super::BlockCipherVerifier::new(),
            violation: None,
        }
    }

    pub(in crate::gateway::inspection) fn push_bytes(
        &mut self,
        mut chunk: &[u8],
    ) {
        if self.violation.is_some() || chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        while !chunk.is_empty() && self.violation.is_none() {
            match self.variant {
                RarVariant::Probing => {
                    let take =
                        chunk.len().min(8usize.saturating_sub(self.buf.len()));
                    self.buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if self.buf.len() == 8
                        && self.buf == b"Rar!\x1A\x07\x01\x00"
                    {
                        self.variant = RarVariant::Rar5 {
                            header_crypt: false,
                        };
                        self.framing_bytes += 8;
                        self.buf.clear();
                    } else if self.buf.len() >= 7
                        && self.buf[..7] == *b"Rar!\x1A\x07\x00"
                    {
                        let leftover = self.buf[7..].to_vec();
                        self.variant = RarVariant::Rar4 {
                            header_crypt: false,
                        };
                        self.framing_bytes += 7;
                        self.buf = leftover;
                    } else if self.buf.len() == 8 {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted RAR Archive",
                            ),
                        );
                        return;
                    }
                }
                RarVariant::Rar4 { header_crypt: true }
                | RarVariant::Rar5 { header_crypt: true } => {
                    if let RarPhase::AllEncryptedAfterHeader {
                        ref mut eof_tail,
                    } = self.phase
                    {
                        if chunk.len() > 7 {
                            if !eof_tail.is_empty() {
                                let flushed = std::mem::take(eof_tail);
                                self.verifier.push_bytes(&flushed);
                                if let Some(v) = self.verifier.violation() {
                                    self.violation = Some(v);
                                    return;
                                }
                            }
                            let safe_len = chunk.len() - 7;
                            self.verifier.push_bytes(&chunk[..safe_len]);
                            if let Some(v) = self.verifier.violation() {
                                self.violation = Some(v);
                                return;
                            }
                            eof_tail.extend_from_slice(&chunk[safe_len..]);
                        } else {
                            // Buffer up to 7 trailing bytes in case RAR writes its 7-byte EOF marker.
                            for &b in chunk {
                                eof_tail.push(b);
                                if eof_tail.len() > 7 {
                                    let out = eof_tail.remove(0);
                                    self.verifier.push_byte(out);
                                    if let Some(v) = self.verifier.violation() {
                                        self.violation = Some(v);
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    chunk = &[];
                }
                RarVariant::Rar4 {
                    header_crypt: false,
                } => match &mut self.phase {
                    RarPhase::Ended => {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted RAR Archive",
                            ),
                        );
                        return;
                    }
                    RarPhase::FilePayload {
                        remaining,
                        encrypted,
                        sample,
                    } => {
                        let take = chunk
                            .len()
                            .min((*remaining).min(usize::MAX as u64) as usize);
                        let sub = &chunk[..take];
                        if *encrypted {
                            self.verifier.push_bytes(sub);
                            if sample.len() < 4_096 {
                                let keep =
                                    (4_096 - sample.len()).min(sub.len());
                                sample.extend_from_slice(&sub[..keep]);
                            }
                            if let Some(v) = self.verifier.violation() {
                                self.violation = Some(v);
                                return;
                            }
                        }
                        *remaining -= take as u64;
                        chunk = &chunk[take..];
                        if *remaining == 0 {
                            if *encrypted
                                && !sample.is_empty()
                                && !is_plausible_encrypted_substream(sample)
                            {
                                self.violation = Some(
                                        super::super::BlockViolation::UnencryptedPlaintext(
                                            "Unencrypted RAR Archive",
                                        ),
                                    );
                                return;
                            }
                            self.phase = RarPhase::Header;
                        }
                    }
                    RarPhase::Header => {
                        self.buf.push(chunk[0]);
                        chunk = &chunk[1..];
                        if self.buf.len() >= 7 {
                            let head_type = self.buf[2];
                            let head_flags =
                                u16::from_le_bytes([self.buf[3], self.buf[4]]);
                            let head_size = usize::from(u16::from_le_bytes([
                                self.buf[5],
                                self.buf[6],
                            ]));
                            if !(7..=4096).contains(&head_size)
                                || !(0x72..=0x7B).contains(&head_type)
                            {
                                self.violation = Some(
                                        super::super::BlockViolation::UnencryptedPlaintext(
                                            "Unencrypted RAR Archive",
                                        ),
                                    );
                                return;
                            }
                            if self.buf.len() < head_size {
                                continue;
                            }
                            let add_size: u64 = if (head_flags & 0x8000) != 0
                                || head_type == 0x74
                            {
                                if head_size < 11 {
                                    self.violation = Some(
                                            super::super::BlockViolation::UnencryptedPlaintext(
                                                "Unencrypted RAR Archive",
                                            ),
                                        );
                                    return;
                                }
                                let low = u64::from(u32::from_le_bytes(
                                    self.buf[7..11]
                                        .try_into()
                                        .unwrap_or([0; 4]),
                                ));
                                let high = if head_type == 0x74
                                    && (head_flags & 0x0100) != 0
                                {
                                    if head_size < 36 {
                                        self.violation = Some(
                                                super::super::BlockViolation::UnencryptedPlaintext(
                                                    "Unencrypted RAR Archive",
                                                ),
                                            );
                                        return;
                                    }
                                    u64::from(u32::from_le_bytes(
                                        self.buf[32..36]
                                            .try_into()
                                            .unwrap_or([0; 4]),
                                    ))
                                } else {
                                    0
                                };
                                (high << 32) | low
                            } else {
                                0
                            };
                            self.framing_bytes += head_size as u64;
                            if head_type == 0x73 && (head_flags & 0x0080) != 0 {
                                if !(13..=32).contains(&head_size) {
                                    self.violation = Some(
                                            super::super::BlockViolation::UnencryptedPlaintext(
                                                "Unencrypted RAR Archive",
                                            ),
                                        );
                                    return;
                                }
                                self.variant =
                                    RarVariant::Rar4 { header_crypt: true };
                                self.phase =
                                    RarPhase::AllEncryptedAfterHeader {
                                        eof_tail: Vec::new(),
                                    };
                                self.encrypted_entries += 1;
                                self.buf.clear();
                                continue;
                            }
                            if !is_clean_rar_unencrypted_header_payload(
                                &self.buf[7..head_size],
                            ) {
                                self.violation = Some(
                                    super::super::BlockViolation::UnencryptedPlaintext(
                                        "Unencrypted RAR Archive",
                                    ),
                                );
                                return;
                            }
                            match head_type {
                                0x73 => {
                                    if !(13..=32).contains(&head_size)
                                        || add_size != 0
                                    {
                                        self.violation = Some(
                                                super::super::BlockViolation::UnencryptedPlaintext(
                                                    "Unencrypted RAR Archive",
                                                ),
                                            );
                                        return;
                                    }
                                    self.buf.clear();
                                }
                                0x74 => {
                                    let is_dir =
                                        (head_flags & 0x00E0) == 0x00E0;
                                    let enc = (head_flags & 0x0004) != 0;
                                    if (enc && is_dir && add_size > 0)
                                        || (!enc && (!is_dir || add_size > 0))
                                    {
                                        self.violation = Some(
                                                super::super::BlockViolation::UnencryptedPlaintext(
                                                    "Unencrypted RAR Archive",
                                                ),
                                            );
                                        return;
                                    }
                                    if enc && add_size > 0 {
                                        self.encrypted_entries += 1;
                                    }
                                    self.buf.clear();
                                    if add_size > 0 {
                                        self.phase = RarPhase::FilePayload {
                                            remaining: add_size,
                                            encrypted: enc,
                                            sample: Vec::new(),
                                        };
                                    }
                                }
                                0x75 | 0x7A => {
                                    let enc = (head_flags & 0x0004) != 0;
                                    if !enc && add_size > 0 {
                                        self.violation = Some(
                                                super::super::BlockViolation::UnencryptedPlaintext(
                                                    "Unencrypted RAR Archive",
                                                ),
                                            );
                                        return;
                                    }
                                    if enc && add_size > 0 {
                                        self.encrypted_entries += 1;
                                    }
                                    self.buf.clear();
                                    if add_size > 0 {
                                        self.phase = RarPhase::FilePayload {
                                            remaining: add_size,
                                            encrypted: enc,
                                            sample: Vec::new(),
                                        };
                                    }
                                }
                                0x7B => {
                                    self.buf.clear();
                                    if add_size != 0 {
                                        self.violation = Some(
                                                super::super::BlockViolation::UnencryptedPlaintext(
                                                    "Unencrypted RAR Archive",
                                                ),
                                            );
                                        return;
                                    }
                                    self.phase = RarPhase::Ended;
                                }
                                _ => {
                                    self.buf.clear();
                                    if add_size > 0 || head_size > 128 {
                                        self.violation = Some(
                                                super::super::BlockViolation::UnencryptedPlaintext(
                                                    "Unencrypted RAR Archive",
                                                ),
                                            );
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    RarPhase::AllEncryptedAfterHeader { .. } => {}
                },
                RarVariant::Rar5 {
                    header_crypt: false,
                } => match &mut self.phase {
                    RarPhase::Ended => {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted RAR Archive",
                            ),
                        );
                        return;
                    }
                    RarPhase::FilePayload {
                        remaining,
                        encrypted,
                        sample,
                    } => {
                        let take = chunk
                            .len()
                            .min((*remaining).min(usize::MAX as u64) as usize);
                        let sub = &chunk[..take];
                        if *encrypted {
                            self.verifier.push_bytes(sub);
                            if sample.len() < 4_096 {
                                let keep =
                                    (4_096 - sample.len()).min(sub.len());
                                sample.extend_from_slice(&sub[..keep]);
                            }
                            if let Some(v) = self.verifier.violation() {
                                self.violation = Some(v);
                                return;
                            }
                        }
                        *remaining -= take as u64;
                        chunk = &chunk[take..];
                        if *remaining == 0 {
                            if *encrypted
                                && !sample.is_empty()
                                && !is_plausible_encrypted_substream(sample)
                            {
                                self.violation = Some(
                                    super::super::BlockViolation::UnencryptedPlaintext(
                                        "Unencrypted RAR Archive",
                                    ),
                                );
                                return;
                            }
                            self.phase = RarPhase::Header;
                        }
                    }
                    RarPhase::Header => {
                        self.buf.push(chunk[0]);
                        chunk = &chunk[1..];
                        if self.buf.len() >= 6
                            && let Some((header_size, h_start)) =
                                read_rar5_vint(&self.buf, 4)
                        {
                            if !(3..=4096).contains(&header_size) {
                                self.violation = Some(
                                    super::super::BlockViolation::UnencryptedPlaintext(
                                        "Unencrypted RAR Archive",
                                    ),
                                );
                                return;
                            }
                            let header_end = h_start + header_size as usize;
                            if self.buf.len() < header_end {
                                continue;
                            }
                            let Some((header_type, p1)) =
                                read_rar5_vint(&self.buf, h_start)
                            else {
                                self.violation = Some(
                                    super::super::BlockViolation::UnencryptedPlaintext(
                                        "Unencrypted RAR Archive",
                                    ),
                                );
                                return;
                            };
                            let Some((header_flags, mut p2)) =
                                read_rar5_vint(&self.buf, p1)
                            else {
                                self.violation = Some(
                                    super::super::BlockViolation::UnencryptedPlaintext(
                                        "Unencrypted RAR Archive",
                                    ),
                                );
                                return;
                            };
                            self.framing_bytes += header_end as u64;
                            if header_type == 4 {
                                if header_size > 80
                                    || (header_flags & 0x0002) != 0
                                {
                                    self.violation = Some(
                                        super::super::BlockViolation::UnencryptedPlaintext(
                                            "Unencrypted RAR Archive",
                                        ),
                                    );
                                    return;
                                }
                                self.variant =
                                    RarVariant::Rar5 { header_crypt: true };
                                self.phase =
                                    RarPhase::AllEncryptedAfterHeader {
                                        eof_tail: Vec::new(),
                                    };
                                self.encrypted_entries += 1;
                                self.buf.clear();
                                continue;
                            }
                            let extra_size = if (header_flags & 0x0001) != 0 {
                                let Some((es, n)) =
                                    read_rar5_vint(&self.buf, p2)
                                else {
                                    self.violation = Some(
                                        super::super::BlockViolation::UnencryptedPlaintext(
                                            "Unencrypted RAR Archive",
                                        ),
                                    );
                                    return;
                                };
                                p2 = n;
                                es as usize
                            } else {
                                0
                            };
                            let data_size = if (header_flags & 0x0002) != 0 {
                                let Some((ds, n)) =
                                    read_rar5_vint(&self.buf, p2)
                                else {
                                    self.violation = Some(
                                        super::super::BlockViolation::UnencryptedPlaintext(
                                            "Unencrypted RAR Archive",
                                        ),
                                    );
                                    return;
                                };
                                p2 = n;
                                ds
                            } else {
                                0
                            };
                            if !is_clean_rar_unencrypted_header_payload(
                                &self.buf[h_start..header_end],
                            ) {
                                self.violation = Some(
                                    super::super::BlockViolation::UnencryptedPlaintext(
                                        "Unencrypted RAR Archive",
                                    ),
                                );
                                return;
                            }
                            match header_type {
                                1 => {
                                    if header_size > 64 || data_size != 0 {
                                        self.violation = Some(
                                            super::super::BlockViolation::UnencryptedPlaintext(
                                                "Unencrypted RAR Archive",
                                            ),
                                        );
                                        return;
                                    }
                                    self.buf.clear();
                                }
                                2 | 3 => {
                                    let file_flags =
                                        read_rar5_vint(&self.buf, p2)
                                            .map(|(f, _)| f)
                                            .unwrap_or(0);
                                    let is_dir = header_type == 2
                                        && (file_flags & 0x0001) != 0;
                                    let enc = has_rar5_file_encryption_extra(
                                        &self.buf, h_start, header_end,
                                        extra_size,
                                    );
                                    if (enc && is_dir && data_size > 0)
                                        || (!enc && (!is_dir || data_size > 0))
                                    {
                                        self.violation = Some(
                                            super::super::BlockViolation::UnencryptedPlaintext(
                                                "Unencrypted RAR Archive",
                                            ),
                                        );
                                        return;
                                    }
                                    if enc && data_size > 0 {
                                        self.encrypted_entries += 1;
                                    }
                                    self.buf.clear();
                                    if data_size > 0 {
                                        self.phase = RarPhase::FilePayload {
                                            remaining: data_size,
                                            encrypted: enc,
                                            sample: Vec::new(),
                                        };
                                    }
                                }
                                5 => {
                                    self.buf.clear();
                                    if data_size != 0 || header_size > 64 {
                                        self.violation = Some(
                                            super::super::BlockViolation::UnencryptedPlaintext(
                                                "Unencrypted RAR Archive",
                                            ),
                                        );
                                        return;
                                    }
                                    self.phase = RarPhase::Ended;
                                }
                                _ => {
                                    self.violation = Some(
                                        super::super::BlockViolation::UnencryptedPlaintext(
                                            "Unencrypted RAR Archive",
                                        ),
                                    );
                                    return;
                                }
                            }
                        }
                    }
                    RarPhase::AllEncryptedAfterHeader { .. } => {}
                },
            }
            if self.framing_bytes > 65_536 + self.total_bytes / 16 {
                self.violation =
                    Some(super::super::BlockViolation::UnencryptedPlaintext(
                        "Unencrypted RAR Archive",
                    ));
                return;
            }
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        self.violation.or_else(|| self.verifier.violation())
    }

    pub(in crate::gateway::inspection) fn is_valid_eof(&self) -> bool {
        if self.streaming_violation().is_some() || self.encrypted_entries == 0 {
            return false;
        }
        let mut verifier_clone;
        let eval_v = if let RarPhase::AllEncryptedAfterHeader { ref eof_tail } =
            self.phase
        {
            verifier_clone = self.verifier.clone();
            if eof_tail.as_slice() != [0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00]
            {
                verifier_clone.push_bytes(eof_tail);
            }
            &verifier_clone
        } else {
            if !self.buf.is_empty()
                || matches!(self.phase, RarPhase::FilePayload { .. })
            {
                return false;
            }
            &self.verifier
        };
        eval_v.evaluate_eof(false, 16).is_ok()
    }

    pub(in crate::gateway::inspection) fn is_valid_multipart_part1_prefix(
        &self,
    ) -> bool {
        if self.streaming_violation().is_some()
            || self.encrypted_entries == 0
            || self.verifier.total_bytes() < 4_096
        {
            return false;
        }
        let mut verifier_clone;
        let eval_v = if let RarPhase::AllEncryptedAfterHeader { ref eof_tail } =
            self.phase
        {
            verifier_clone = self.verifier.clone();
            verifier_clone.push_bytes(eof_tail);
            &verifier_clone
        } else {
            &self.verifier
        };
        eval_v.evaluate_eof(false, 16).is_ok()
    }
}

#[derive(Clone, Debug)]
enum ZipStreamPhase {
    ExpectSig {
        buf: Vec<u8>,
    },
    LfhFixed {
        buf: Vec<u8>,
    },
    LfhNameExtra {
        flags: u16,
        method: u16,
        comp_size: u64,
        uncomp_size: u64,
        name_len: usize,
        extra_len: usize,
        buf: Vec<u8>,
    },
    FixedEntryPayload {
        remaining: u64,
        has_dd: bool,
        is_zip64: bool,
        expected_comp: u64,
        encrypted: bool,
        is_first_mimetype: bool,
        meta_inf_bit: Option<u8>,
        sample: Vec<u8>,
    },
    PostFixedDataDescriptor {
        is_zip64: bool,
        expected_comp: u64,
        buf: Vec<u8>,
    },
    DataDescriptorScan {
        is_zip64: bool,
        encrypted: bool,
        meta_inf_bit: Option<u8>,
        entry_bytes: u64,
        sample: Vec<u8>,
        ring: Vec<u8>,
    },
    CentralDirAndEocd {
        buf: Vec<u8>,
    },
}

fn has_zip64_extra(extra: &[u8]) -> bool {
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[p], extra[p + 1]]);
        let sz = usize::from(u16::from_le_bytes([extra[p + 2], extra[p + 3]]));
        p += 4;
        if p + sz > extra.len() {
            return false;
        }
        if id == 0x0001 {
            return true;
        }
        p += sz;
    }
    false
}

fn parse_zip64_comp_size(extra: &[u8], orig_uncomp: u64) -> Option<u64> {
    let mut p = 0usize;
    while p + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[p], extra[p + 1]]);
        let sz = usize::from(u16::from_le_bytes([extra[p + 2], extra[p + 3]]));
        p += 4;
        if p + sz > extra.len() {
            return None;
        }
        if id == 0x0001 {
            let mut foff = p;
            if orig_uncomp == 0xFFFF_FFFF {
                foff += 8;
            }
            if foff + 8 <= p + sz {
                return Some(u64::from_le_bytes(
                    extra[foff..foff + 8].try_into().ok()?,
                ));
            }
        }
        p += sz;
    }
    None
}

/// Streaming Track B inspector for PKZIP / WinZip-AES (`0x9901`) / ODF / EPUB archives.
/// Enforces per-entry encryption flags, `64 KiB` Q32.32 `7.9` + magic inspection across all
/// encrypted entry bodies, and bounded unencrypted Central Directory / EOCD framing at EOF.
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct ZipStreamInspector {
    phase: ZipStreamPhase,
    saw_spanned_prefix: bool,
    saw_leading_mimetype: bool,
    has_odf_manifest_hint: bool,
    saw_verified_odf_encryption_manifest: bool,
    used_odf_unencrypted_exemption: bool,
    meta_inf_seen_mask: u8,
    meta_inf_bytes: u64,
    entry_index: usize,
    encrypted_entries: usize,
    framing_bytes: u64,
    total_bytes: u64,
    verifier: super::super::BlockCipherVerifier,
    violation: Option<super::super::BlockViolation>,
}

impl ZipStreamInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            phase: ZipStreamPhase::ExpectSig {
                buf: Vec::with_capacity(4),
            },
            saw_spanned_prefix: false,
            saw_leading_mimetype: false,
            has_odf_manifest_hint: false,
            saw_verified_odf_encryption_manifest: false,
            used_odf_unencrypted_exemption: false,
            meta_inf_seen_mask: 0,
            meta_inf_bytes: 0,
            entry_index: 0,
            encrypted_entries: 0,
            framing_bytes: 0,
            total_bytes: 0,
            verifier: super::super::BlockCipherVerifier::new(),
            violation: None,
        }
    }

    fn note_framing(&mut self, bytes: u64) {
        self.framing_bytes = self.framing_bytes.saturating_add(bytes);
        if self.framing_bytes > 131_072 + self.total_bytes / 10 {
            self.violation =
                Some(super::super::BlockViolation::UnencryptedPlaintext(
                    "Unencrypted Zip Archive",
                ));
        }
    }

    fn feed_entry_byte_or_slice(
        &mut self,
        slice: &[u8],
        encrypted: bool,
        sample: &mut Vec<u8>,
    ) {
        if encrypted {
            self.verifier.push_bytes(slice);
            if let Some(v) = self.verifier.violation() {
                self.violation = Some(v);
            }
        }
        if sample.len() < 16_384 {
            let take = (16_384 - sample.len()).min(slice.len());
            sample.extend_from_slice(&slice[..take]);
        }
    }

    fn finish_entry_sample(
        &mut self,
        encrypted: bool,
        is_first_mimetype: bool,
        meta_inf_bit: Option<u8>,
        sample: &[u8],
    ) -> bool {
        if is_first_mimetype {
            if super::super::signatures::scan_interior_unaligned_magics(
                sample,
                &[],
            )
            .is_some()
            {
                return false;
            }
            if contains_subslice(sample, b"opendocument")
                || contains_subslice(sample, b"epub+zip")
            {
                self.has_odf_manifest_hint = true;
                self.used_odf_unencrypted_exemption = true;
                return true;
            }
            return false;
        }
        if let Some(bit) = meta_inf_bit {
            let Some(has_enc_decl) =
                validate_odf_epub_meta_inf_xml(bit, sample)
            else {
                return false;
            };
            self.used_odf_unencrypted_exemption = true;
            if has_enc_decl {
                self.saw_verified_odf_encryption_manifest = true;
            }
            return true;
        }
        if encrypted {
            return sample.is_empty()
                || is_plausible_encrypted_substream(sample);
        }
        sample.is_empty()
    }

    pub(in crate::gateway::inspection) fn push_bytes(
        &mut self,
        mut chunk: &[u8],
    ) {
        if self.violation.is_some() || chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        while !chunk.is_empty() && self.violation.is_none() {
            match &mut self.phase {
                ZipStreamPhase::ExpectSig { buf } => {
                    let take =
                        chunk.len().min(4usize.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if buf.len() < 4 {
                        continue;
                    }
                    let sig: [u8; 4] = [buf[0], buf[1], buf[2], buf[3]];
                    if self.entry_index == 0
                        && !self.saw_spanned_prefix
                        && sig == [0x50, 0x4B, 0x07, 0x08]
                    {
                        buf.clear();
                        self.saw_spanned_prefix = true;
                        self.note_framing(4);
                        continue;
                    }
                    if sig == ZIP_LFH_SIG {
                        self.note_framing(4);
                        let mut next_buf = Vec::with_capacity(30);
                        next_buf.extend_from_slice(&sig);
                        self.phase = ZipStreamPhase::LfhFixed { buf: next_buf };
                    } else if matches!(
                        sig,
                        [0x50, 0x4B, 0x01, 0x02]
                            | [0x50, 0x4B, 0x05, 0x06]
                            | [0x50, 0x4B, 0x06, 0x06]
                    ) {
                        let mut cd_buf = Vec::with_capacity(4_096);
                        cd_buf.extend_from_slice(&sig);
                        self.note_framing(4);
                        self.phase =
                            ZipStreamPhase::CentralDirAndEocd { buf: cd_buf };
                    } else {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted Zip Archive",
                            ),
                        );
                    }
                }
                ZipStreamPhase::LfhFixed { buf } => {
                    let take =
                        chunk.len().min(30usize.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if buf.len() < 30 {
                        continue;
                    }
                    let flags = u16::from_le_bytes([buf[6], buf[7]]);
                    let method = u16::from_le_bytes([buf[8], buf[9]]);
                    let comp_size = u64::from(u32::from_le_bytes([
                        buf[18], buf[19], buf[20], buf[21],
                    ]));
                    let uncomp_size = u64::from(u32::from_le_bytes([
                        buf[22], buf[23], buf[24], buf[25],
                    ]));
                    let name_len =
                        usize::from(u16::from_le_bytes([buf[26], buf[27]]));
                    let extra_len =
                        usize::from(u16::from_le_bytes([buf[28], buf[29]]));
                    if name_len > 1024 || extra_len > 512 {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted Zip Archive",
                            ),
                        );
                        return;
                    }
                    self.note_framing(26);
                    let total_ne = name_len + extra_len;
                    self.phase = ZipStreamPhase::LfhNameExtra {
                        flags,
                        method,
                        comp_size,
                        uncomp_size,
                        name_len,
                        extra_len,
                        buf: Vec::with_capacity(total_ne),
                    };
                }
                ZipStreamPhase::LfhNameExtra {
                    flags,
                    method,
                    comp_size,
                    uncomp_size,
                    name_len,
                    extra_len,
                    buf,
                } => {
                    let need = *name_len + *extra_len;
                    let take = chunk.len().min(need.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if buf.len() < need {
                        continue;
                    }
                    let name = &buf[..*name_len];
                    let extra = &buf[*name_len..];
                    if has_long_ascii_prose_run(name, 128)
                        || super::super::entropy::has_utf8_prose_span(name, 128)
                        || has_long_ascii_prose_run(extra, 48)
                        || super::super::entropy::has_utf8_prose_span(extra, 48)
                        || super::super::has_zero_byte_run(extra, 32)
                        || super::super::signatures::scan_interior_unaligned_magics(
                            buf, &[],
                        )
                        .is_some_and(|fmt| fmt != "Unencrypted Zip Archive")
                    {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted Zip Archive",
                            ),
                        );
                        return;
                    }
                    let is_zip64 = has_zip64_extra(extra);
                    let actual_comp = if *comp_size == 0xFFFF_FFFF {
                        parse_zip64_comp_size(extra, *uncomp_size)
                            .unwrap_or(*comp_size)
                    } else {
                        *comp_size
                    };
                    let is_first_mimetype = self.entry_index == 0
                        && name == b"mimetype"
                        && actual_comp <= 128;
                    if is_first_mimetype {
                        self.saw_leading_mimetype = true;
                    }
                    let is_dir_name = name.ends_with(b"/");
                    let has_dd = (*flags & 0x0008) != 0;
                    let meta_bit = match name {
                        b"META-INF/manifest.xml" => Some(1u8),
                        b"META-INF/encryption.xml" => Some(2u8),
                        b"META-INF/container.xml" => Some(4u8),
                        _ => None,
                    };
                    let meta_max = if meta_bit == Some(4) {
                        2_048u64
                    } else {
                        16_384u64
                    };
                    let is_meta_inf = self.saw_leading_mimetype
                        && self.has_odf_manifest_hint
                        && !has_dd
                        && actual_comp <= meta_max
                        && meta_bit.is_some_and(|bit| {
                            (self.meta_inf_seen_mask & bit) == 0
                        })
                        && self.meta_inf_bytes.saturating_add(actual_comp)
                            <= 32_768;
                    let active_meta_bit =
                        is_meta_inf.then_some(meta_bit).flatten();
                    if let Some(bit) = active_meta_bit {
                        self.meta_inf_seen_mask |= bit;
                        self.meta_inf_bytes =
                            self.meta_inf_bytes.saturating_add(actual_comp);
                        self.used_odf_unencrypted_exemption = true;
                    }
                    let has_pkzip_or_aes = (*flags & 0x0001) != 0
                        || (*method == 99 && has_winzip_aes_extra(extra));
                    let is_odf_manifest_enc = self.saw_leading_mimetype
                        && self.has_odf_manifest_hint
                        && !is_first_mimetype
                        && !is_meta_inf
                        && !is_dir_name
                        && *method == 0;
                    if is_odf_manifest_enc {
                        self.used_odf_unencrypted_exemption = true;
                    }
                    let encrypted = has_pkzip_or_aes || is_odf_manifest_enc;
                    let is_dir = is_dir_name
                        || (actual_comp == 0
                            && *uncomp_size == 0
                            && !has_dd
                            && !encrypted);
                    let f = *flags;
                    let ne_bytes = need as u64;
                    let framing_charge = if is_meta_inf {
                        ne_bytes.saturating_add(actual_comp)
                    } else {
                        ne_bytes
                    };
                    self.entry_index += 1;
                    self.note_framing(framing_charge);
                    if self.violation.is_some() {
                        return;
                    }
                    if !encrypted
                        && !is_dir
                        && !is_first_mimetype
                        && !is_meta_inf
                    {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted Zip Archive",
                            ),
                        );
                        return;
                    }
                    if encrypted && (actual_comp > 0 || has_dd) {
                        self.encrypted_entries += 1;
                    }
                    if actual_comp == 0 && !has_dd {
                        if is_first_mimetype || active_meta_bit.is_some() {
                            self.violation = Some(
                                super::super::BlockViolation::UnencryptedPlaintext(
                                    "Unencrypted Zip Archive",
                                ),
                            );
                            return;
                        }
                        self.phase = ZipStreamPhase::ExpectSig {
                            buf: Vec::with_capacity(4),
                        };
                    } else if actual_comp > 0 {
                        let use_dd = (f & 0x0008) != 0;
                        self.phase = ZipStreamPhase::FixedEntryPayload {
                            remaining: actual_comp,
                            has_dd: use_dd,
                            is_zip64,
                            expected_comp: actual_comp,
                            encrypted,
                            is_first_mimetype,
                            meta_inf_bit: active_meta_bit,
                            sample: Vec::new(),
                        };
                    } else {
                        self.phase = ZipStreamPhase::DataDescriptorScan {
                            is_zip64,
                            encrypted,
                            meta_inf_bit: active_meta_bit,
                            entry_bytes: 0,
                            sample: Vec::new(),
                            ring: Vec::with_capacity(28),
                        };
                    }
                }
                ZipStreamPhase::FixedEntryPayload {
                    remaining,
                    has_dd,
                    is_zip64,
                    expected_comp,
                    encrypted,
                    is_first_mimetype,
                    meta_inf_bit,
                    sample,
                } => {
                    let take = chunk
                        .len()
                        .min((*remaining).min(usize::MAX as u64) as usize);
                    let sub = &chunk[..take];
                    let enc = *encrypted;
                    let first_mt = *is_first_mimetype;
                    let meta = *meta_inf_bit;
                    let dd = *has_dd;
                    let z64 = *is_zip64;
                    let exp_comp = *expected_comp;
                    let mut moved_sample = std::mem::take(sample);
                    *remaining -= take as u64;
                    let finished_entry = *remaining == 0;
                    chunk = &chunk[take..];
                    self.feed_entry_byte_or_slice(sub, enc, &mut moved_sample);
                    if self.violation.is_some() {
                        return;
                    }
                    if finished_entry {
                        if !self.finish_entry_sample(
                            enc,
                            first_mt,
                            meta,
                            &moved_sample,
                        ) {
                            self.violation = Some(
                                super::super::BlockViolation::UnencryptedPlaintext(
                                    "Unencrypted Zip Archive",
                                ),
                            );
                            return;
                        }
                        if dd {
                            self.phase =
                                ZipStreamPhase::PostFixedDataDescriptor {
                                    is_zip64: z64,
                                    expected_comp: exp_comp,
                                    buf: Vec::with_capacity(24),
                                };
                        } else {
                            self.phase = ZipStreamPhase::ExpectSig {
                                buf: Vec::with_capacity(4),
                            };
                        }
                    } else if let ZipStreamPhase::FixedEntryPayload {
                        ref mut sample,
                        ..
                    } = self.phase
                    {
                        *sample = moved_sample;
                    }
                }
                ZipStreamPhase::PostFixedDataDescriptor {
                    is_zip64,
                    expected_comp,
                    buf,
                } => {
                    let z64 = *is_zip64;
                    let exp_comp = *expected_comp;
                    let window_cap = if z64 { 24usize } else { 16usize };
                    let target = if buf.len() < 4
                        || matches!(
                            [buf[0], buf[1], buf[2], buf[3]],
                            [0x50, 0x4B, 0x03, 0x04]
                                | [0x50, 0x4B, 0x01, 0x02]
                                | [0x50, 0x4B, 0x05, 0x06]
                                | [0x50, 0x4B, 0x06, 0x06]
                        ) {
                        4usize
                    } else {
                        window_cap
                    };
                    let take =
                        chunk.len().min(target.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if buf.len() < 4 {
                        continue;
                    }
                    if buf[..4] == ZIP_LFH_SIG {
                        let taken = std::mem::take(buf);
                        self.note_framing(4);
                        self.phase = ZipStreamPhase::LfhFixed { buf: taken };
                        continue;
                    } else if matches!(
                        [buf[0], buf[1], buf[2], buf[3]],
                        [0x50, 0x4B, 0x01, 0x02]
                            | [0x50, 0x4B, 0x05, 0x06]
                            | [0x50, 0x4B, 0x06, 0x06]
                    ) {
                        let taken = std::mem::take(buf);
                        self.note_framing(4);
                        self.phase =
                            ZipStreamPhase::CentralDirAndEocd { buf: taken };
                        continue;
                    }
                    if buf.len() < window_cap {
                        let more = chunk
                            .len()
                            .min(window_cap.saturating_sub(buf.len()));
                        buf.extend_from_slice(&chunk[..more]);
                        chunk = &chunk[more..];
                        if buf.len() < window_cap {
                            continue;
                        }
                    }
                    if buf[..4] == [0x50, 0x4B, 0x07, 0x08] {
                        let dd_comp = if z64 {
                            u64::from_le_bytes(
                                buf[8..16].try_into().unwrap_or([0; 8]),
                            )
                        } else {
                            u64::from(u32::from_le_bytes(
                                buf[8..12].try_into().unwrap_or([0; 4]),
                            ))
                        };
                        if dd_comp != exp_comp {
                            self.violation = Some(
                                super::super::BlockViolation::UnencryptedPlaintext(
                                    "Unencrypted Zip Archive",
                                ),
                            );
                            return;
                        }
                        self.note_framing(window_cap as u64);
                        self.phase = ZipStreamPhase::ExpectSig {
                            buf: Vec::with_capacity(4),
                        };
                    } else {
                        let dd_comp = if z64 {
                            u64::from_le_bytes(
                                buf[4..12].try_into().unwrap_or([0; 8]),
                            )
                        } else {
                            u64::from(u32::from_le_bytes(
                                buf[4..8].try_into().unwrap_or([0; 4]),
                            ))
                        };
                        let next_sig: [u8; 4] = [
                            buf[window_cap - 4],
                            buf[window_cap - 3],
                            buf[window_cap - 2],
                            buf[window_cap - 1],
                        ];
                        if dd_comp == exp_comp && next_sig == ZIP_LFH_SIG {
                            self.note_framing(window_cap as u64);
                            let mut next_buf = Vec::with_capacity(30);
                            next_buf.extend_from_slice(&next_sig);
                            self.phase =
                                ZipStreamPhase::LfhFixed { buf: next_buf };
                        } else if dd_comp == exp_comp
                            && matches!(
                                next_sig,
                                [0x50, 0x4B, 0x01, 0x02]
                                    | [0x50, 0x4B, 0x05, 0x06]
                                    | [0x50, 0x4B, 0x06, 0x06]
                            )
                        {
                            self.note_framing(window_cap as u64);
                            let mut cd_buf = Vec::with_capacity(4_096);
                            cd_buf.extend_from_slice(&next_sig);
                            self.phase = ZipStreamPhase::CentralDirAndEocd {
                                buf: cd_buf,
                            };
                        } else {
                            self.violation = Some(
                                super::super::BlockViolation::UnencryptedPlaintext(
                                    "Unencrypted Zip Archive",
                                ),
                            );
                            return;
                        }
                    }
                }
                ZipStreamPhase::DataDescriptorScan {
                    is_zip64,
                    encrypted,
                    meta_inf_bit,
                    entry_bytes,
                    sample,
                    ring,
                } => {
                    let z64 = *is_zip64;
                    let window_cap = if z64 { 24usize } else { 16usize };
                    let enc = *encrypted;
                    let meta = *meta_inf_bit;
                    let mut cur_bytes = *entry_bytes;
                    let mut local_sample = std::mem::take(sample);
                    let mut local_ring = std::mem::take(ring);
                    let mut found_dd: Option<(usize, Option<[u8; 4]>)> = None;

                    // Fast bulk path when no `PK` signature byte can start in `local_ring` or `chunk`.
                    let mut fast_handled = false;
                    if chunk.len() > window_cap
                        && !local_ring.contains(&b'P')
                        && !contains_subslice(chunk, b"PK\x07\x08")
                        && !contains_subslice(chunk, b"PK\x03\x04")
                        && !contains_subslice(chunk, b"PK\x01\x02")
                        && !contains_subslice(chunk, b"PK\x05\x06")
                        && !contains_subslice(chunk, b"PK\x06\x06")
                    {
                        if !local_ring.is_empty() {
                            cur_bytes += local_ring.len() as u64;
                            self.feed_entry_byte_or_slice(
                                &local_ring,
                                enc,
                                &mut local_sample,
                            );
                            local_ring.clear();
                            if self.violation.is_some() {
                                return;
                            }
                        }
                        let safe_len = chunk.len() - window_cap;
                        cur_bytes += safe_len as u64;
                        self.feed_entry_byte_or_slice(
                            &chunk[..safe_len],
                            enc,
                            &mut local_sample,
                        );
                        if self.violation.is_some() {
                            return;
                        }
                        local_ring.extend_from_slice(&chunk[safe_len..]);
                        fast_handled = true;
                    }

                    if !fast_handled {
                        for (idx, &b) in chunk.iter().enumerate() {
                            if local_ring.len() == window_cap {
                                let flushed = local_ring.remove(0);
                                cur_bytes += 1;
                                self.feed_entry_byte_or_slice(
                                    &[flushed],
                                    enc,
                                    &mut local_sample,
                                );
                                if self.violation.is_some() {
                                    return;
                                }
                            }
                            local_ring.push(b);
                            if local_ring.len() == window_cap {
                                if local_ring
                                    .starts_with(&[0x50, 0x4B, 0x07, 0x08])
                                {
                                    let (dd_comp, dd_uncomp) = if z64 {
                                        (
                                            u64::from_le_bytes(
                                                local_ring[8..16]
                                                    .try_into()
                                                    .unwrap_or([0; 8]),
                                            ),
                                            u64::from_le_bytes(
                                                local_ring[16..24]
                                                    .try_into()
                                                    .unwrap_or([0; 8]),
                                            ),
                                        )
                                    } else {
                                        (
                                            u64::from(u32::from_le_bytes([
                                                local_ring[8],
                                                local_ring[9],
                                                local_ring[10],
                                                local_ring[11],
                                            ])),
                                            u64::from(u32::from_le_bytes([
                                                local_ring[12],
                                                local_ring[13],
                                                local_ring[14],
                                                local_ring[15],
                                            ])),
                                        )
                                    };
                                    if dd_comp == cur_bytes
                                        && (dd_comp > 0 || dd_uncomp == 0)
                                    {
                                        found_dd = Some((idx + 1, None));
                                        break;
                                    }
                                } else {
                                    let next_sig: [u8; 4] = [
                                        local_ring[window_cap - 4],
                                        local_ring[window_cap - 3],
                                        local_ring[window_cap - 2],
                                        local_ring[window_cap - 1],
                                    ];
                                    if matches!(
                                        next_sig,
                                        [0x50, 0x4B, 0x03, 0x04]
                                            | [0x50, 0x4B, 0x01, 0x02]
                                            | [0x50, 0x4B, 0x05, 0x06]
                                            | [0x50, 0x4B, 0x06, 0x06]
                                    ) {
                                        let (dd_comp, dd_uncomp) = if z64 {
                                            (
                                                u64::from_le_bytes(
                                                    local_ring[4..12]
                                                        .try_into()
                                                        .unwrap_or([0; 8]),
                                                ),
                                                u64::from_le_bytes(
                                                    local_ring[12..20]
                                                        .try_into()
                                                        .unwrap_or([0; 8]),
                                                ),
                                            )
                                        } else {
                                            (
                                                u64::from(u32::from_le_bytes(
                                                    [
                                                        local_ring[4],
                                                        local_ring[5],
                                                        local_ring[6],
                                                        local_ring[7],
                                                    ],
                                                )),
                                                u64::from(u32::from_le_bytes(
                                                    [
                                                        local_ring[8],
                                                        local_ring[9],
                                                        local_ring[10],
                                                        local_ring[11],
                                                    ],
                                                )),
                                            )
                                        };
                                        if dd_comp == cur_bytes
                                            && (dd_comp > 0 || dd_uncomp == 0)
                                        {
                                            found_dd =
                                                Some((idx + 1, Some(next_sig)));
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some((end_idx, trailing_sig)) = found_dd {
                        chunk = &chunk[end_idx..];
                        self.note_framing(window_cap as u64);
                        if !self.finish_entry_sample(
                            enc,
                            false,
                            meta,
                            &local_sample,
                        ) {
                            self.violation = Some(
                                super::super::BlockViolation::UnencryptedPlaintext(
                                    "Unencrypted Zip Archive",
                                ),
                            );
                            return;
                        }
                        if let Some(sig) = trailing_sig {
                            if sig == ZIP_LFH_SIG {
                                let mut next_buf = Vec::with_capacity(30);
                                next_buf.extend_from_slice(&sig);
                                self.phase =
                                    ZipStreamPhase::LfhFixed { buf: next_buf };
                            } else {
                                let mut cd_buf = Vec::with_capacity(4_096);
                                cd_buf.extend_from_slice(&sig);
                                self.phase =
                                    ZipStreamPhase::CentralDirAndEocd {
                                        buf: cd_buf,
                                    };
                            }
                        } else {
                            self.phase = ZipStreamPhase::ExpectSig {
                                buf: Vec::with_capacity(4),
                            };
                        }
                    } else {
                        chunk = &[];
                        if let ZipStreamPhase::DataDescriptorScan {
                            ref mut entry_bytes,
                            ref mut sample,
                            ref mut ring,
                            ..
                        } = self.phase
                        {
                            *entry_bytes = cur_bytes;
                            *sample = local_sample;
                            *ring = local_ring;
                        }
                    }
                }
                ZipStreamPhase::CentralDirAndEocd { buf } => {
                    let entry_bound = 4_096usize
                        .saturating_add(self.entry_index.saturating_mul(384));
                    let max_cd = 1_048_576usize
                        .min((131_072 + self.total_bytes / 10) as usize)
                        .min(entry_bound);
                    if buf.len().saturating_add(chunk.len()) > max_cd {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "Unencrypted Zip Archive",
                            ),
                        );
                        return;
                    }
                    buf.extend_from_slice(chunk);
                    self.note_framing(chunk.len() as u64);
                    chunk = &[];
                }
            }
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        self.violation.or_else(|| self.verifier.violation())
    }

    pub(in crate::gateway::inspection) fn is_valid_eof(&self) -> bool {
        if self.streaming_violation().is_some() || self.encrypted_entries == 0 {
            return false;
        }
        if (self.used_odf_unencrypted_exemption || self.meta_inf_seen_mask != 0)
            && !self.saw_verified_odf_encryption_manifest
        {
            return false;
        }
        let cd_ok = match &self.phase {
            ZipStreamPhase::CentralDirAndEocd { buf } => {
                validate_zip_central_directory_and_eocd_ext(
                    buf,
                    0,
                    self.saw_verified_odf_encryption_manifest,
                    false,
                    Some(self.entry_index),
                )
            }
            _ => false,
        };
        cd_ok && self.verifier.evaluate_eof(false, 16).is_ok()
    }

    pub(in crate::gateway::inspection) fn is_valid_multipart_part1_prefix(
        &self,
    ) -> bool {
        self.streaming_violation().is_none()
            && self.encrypted_entries >= 1
            && self.verifier.total_bytes() >= 4_096
            && self.verifier.evaluate_eof(false, 16).is_ok()
    }
}

/// Streaming continuation inspector for `Part 2..N` of a multi-part (`> 5 MiB`) encrypted
/// `ZIP` / `7z` / `RAR` upload. Evaluates every interior `64 KiB` block continuously via
/// `BlockCipherVerifier` while holding back up to `TAIL_RING_BYTES` (`64 KiB`) so a verified
/// trailing ZIP Central Directory + EOCD, `7z` `NextHeader`, or `RAR` `ENDARC` footer at the
/// end of the final part is stripped before `evaluate_eof` (with `CompleteMultipartUpload`
/// subsequently running the full `ArchiveStreamInspector` end-to-end across `Part 1..N`).
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct ArchiveContinuationInspector {
    verifier: super::super::BlockCipherVerifier,
    holdback: Vec<u8>,
    total_bytes: u64,
}

impl ArchiveContinuationInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            verifier: super::super::BlockCipherVerifier::new(),
            holdback: Vec::new(),
            total_bytes: 0,
        }
    }

    pub(in crate::gateway::inspection) fn push_bytes(&mut self, chunk: &[u8]) {
        if chunk.is_empty() || self.verifier.violation().is_some() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        let cap = super::super::TAIL_RING_BYTES;
        if self.holdback.len().saturating_add(chunk.len()) <= cap {
            self.holdback.extend_from_slice(chunk);
            return;
        }
        if chunk.len() >= cap {
            if !self.holdback.is_empty() {
                self.verifier.push_bytes(&self.holdback);
                self.holdback.clear();
            }
            let flush_len = chunk.len() - cap;
            if flush_len > 0 {
                self.verifier.push_bytes(&chunk[..flush_len]);
            }
            self.holdback.extend_from_slice(&chunk[flush_len..]);
            return;
        }
        let overflow = (self.holdback.len() + chunk.len()) - cap;
        self.verifier.push_bytes(&self.holdback[..overflow]);
        self.holdback.drain(..overflow);
        self.holdback.extend_from_slice(chunk);
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        if let Some(v) = self.verifier.violation() {
            return Some(v);
        }
        if let Some(fmt) =
            super::super::signatures::scan_interior_unaligned_magics(
                &self.holdback,
                &[],
            )
        {
            return Some(super::super::BlockViolation::UnencryptedPlaintext(
                fmt,
            ));
        }
        if self.holdback.len() >= 1_024
            && self
                .holdback
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            return Some(super::super::BlockViolation::LowEntropy);
        }
        None
    }

    fn strip_verified_trailing_footer(tail: &[u8]) -> usize {
        if tail.is_empty() {
            return 0;
        }
        // 1. Trailing ZIP Central Directory (`PK\x01\x02` / `PK\x06\x06` / `PK\x05\x06`) ending in EOCD.
        if contains_subslice(tail, &[0x50, 0x4B, 0x05, 0x06]) {
            for off in 0..tail.len().saturating_sub(21) {
                if matches!(
                    tail.get(off..off + 4),
                    Some(
                        [0x50, 0x4B, 0x01, 0x02]
                            | [0x50, 0x4B, 0x06, 0x06]
                            | [0x50, 0x4B, 0x05, 0x06]
                    )
                ) && validate_zip_central_directory_and_eocd_ext(
                    tail, off, true, false, None,
                ) {
                    return off;
                }
            }
        }
        // 2. Trailing 7z `NextHeader` (`0x17` `<= 256 B` or `0x01` `<= 1,024 B`) with `7zAES` coder ID.
        let nh_scan_start = tail.len().saturating_sub(1_024);
        for off in nh_scan_start..tail.len().saturating_sub(7) {
            if is_valid_7z_encrypted_next_header(&tail[off..]) {
                return off;
            }
        }
        // 3. Trailing RAR4 (`0xC4 0x3D 0x7B 0x00 0x40 0x07 0x00`) or RAR5 (`type == 5`) ENDARC (`<= 24 B`).
        if tail.ends_with(&[0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00]) {
            return tail.len() - 7;
        }
        let rar5_scan = tail.len().saturating_sub(24);
        for off in rar5_scan..tail.len().saturating_sub(6) {
            let rem = &tail[off..];
            if rem.len() >= 7
                && rem[4] == (rem.len() as u8).saturating_sub(5)
                && rem[5] == 0x05
            {
                return off;
            }
        }
        tail.len()
    }

    pub(in crate::gateway::inspection) fn is_valid_continuation_eof(
        &self,
    ) -> bool {
        if self.streaming_violation().is_some() || self.total_bytes == 0 {
            return false;
        }
        let cipher_end = Self::strip_verified_trailing_footer(&self.holdback);
        let mut v = self.verifier.clone();
        if cipher_end > 0 {
            v.push_bytes(&self.holdback[..cipher_end]);
        }
        if v.total_bytes() == 0 {
            return cipher_end < self.holdback.len();
        }
        let min_b = if cipher_end < self.holdback.len() {
            1
        } else {
            16
        };
        v.evaluate_eof(false, min_b).is_ok()
    }
}

/// Unified streaming Track B inspector for structured encrypted archive containers (`7z`, `RAR4/5`, `ZIP`).
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) enum ArchiveStreamInspector {
    SevenZ(Box<SevenZStreamInspector>),
    Rar(Box<RarStreamInspector>),
    Zip(Box<ZipStreamInspector>),
}

impl ArchiveStreamInspector {
    pub(in crate::gateway::inspection) fn push_bytes(&mut self, chunk: &[u8]) {
        match self {
            Self::SevenZ(s) => s.push_bytes(chunk),
            Self::Rar(r) => r.push_bytes(chunk),
            Self::Zip(z) => z.push_bytes(chunk),
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        match self {
            Self::SevenZ(s) => s.streaming_violation(),
            Self::Rar(r) => r.streaming_violation(),
            Self::Zip(z) => z.streaming_violation(),
        }
    }

    pub(in crate::gateway::inspection) fn is_valid_eof(&self) -> bool {
        match self {
            Self::SevenZ(s) => s.is_valid_eof(),
            Self::Rar(r) => r.is_valid_eof(),
            Self::Zip(z) => z.is_valid_eof(),
        }
    }

    pub(in crate::gateway::inspection) fn is_valid_multipart_part1_prefix(
        &self,
    ) -> bool {
        match self {
            Self::SevenZ(s) => s.is_valid_multipart_part1_prefix(),
            Self::Rar(r) => r.is_valid_multipart_part1_prefix(),
            Self::Zip(z) => z.is_valid_multipart_part1_prefix(),
        }
    }
}
