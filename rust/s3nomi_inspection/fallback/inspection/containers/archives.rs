//! Encrypted archive container inspectors: 7z, RAR4/RAR5, PKZIP, WinZip-AES, and ODF/EPUB.

use std::borrow::Cow;

use super::{ContainerVerdict, contains_subslice};
use crate::gateway::inspection::entropy::{
    calculate_entropy_slice, has_long_ascii_prose_run,
    is_plausible_encrypted_substream,
};

const SEVEN_Z_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const ZIP_LFH_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_SPANNED_LFH_SIG: [u8; 8] =
    [0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04];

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
        if has_long_ascii_prose_run(nh_bytes, 64) {
            return None;
        }
        let header_has_aes =
            contains_subslice(nh_bytes, &[0x06, 0xF1, 0x07, 0x01]);
        if matches!(slice[nh_pos], 0x01 | 0x17) && header_has_aes {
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
        } else if next_pos + 12 <= slice.len()
            && (next_pos + 12 == slice.len()
                || is_zip_record_sig(&slice[next_pos + 12..]))
        {
            next_pos += 12;
        } else if slice.len() >= 65_536 && slice.len() - next_pos < 16 {
            next_pos = slice.len();
        } else {
            return None;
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

/// Validates Central Directory (`PK\x01\x02`) entries starting at `start`, returning `Ok(next_offset)` or `Err(early_verdict)`.
fn scan_zip_central_directory_entries(
    slice: &[u8],
    start: usize,
    has_odf_epub_manifest_enc: bool,
    window_truncated: bool,
) -> Result<usize, bool> {
    let mut cpos = start;
    while cpos + 4 <= slice.len()
        && slice[cpos..cpos + 4] == [0x50, 0x4B, 0x01, 0x02]
    {
        if cpos + 46 > slice.len() {
            return Err(window_truncated);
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
        if cd_name_len > 1024 || cd_extra_len > 1024 || cd_comment_len > 256 {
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
        let cd_name = &slice[cpos + 46..cpos + 46 + cd_name_len];
        let cd_extra = &slice
            [cpos + 46 + cd_name_len..cpos + 46 + cd_name_len + cd_extra_len];
        let is_cd_dir = cd_name.ends_with(b"/")
            || (cd_comp_size == 0 && cd_uncomp_size == 0 && cd_method == 0);
        let is_cd_allowed_meta = cd_name == b"mimetype"
            || (has_odf_epub_manifest_enc
                && matches!(
                    cd_name,
                    b"META-INF/manifest.xml"
                        | b"META-INF/encryption.xml"
                        | b"META-INF/container.xml"
                ));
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
    Ok(cpos)
}

/// Validates the trailing Central Directory (`PK\x01\x02`), optional Zip64 EOCD (`PK\x06\x06` / `PK\x06\x07`),
/// and End of Central Directory (`PK\x05\x06`) records following all Local File Headers in `slice`.
pub(in crate::gateway::inspection) fn validate_zip_central_directory_and_eocd(
    slice: &[u8],
    start: usize,
    has_odf_epub_manifest_enc: bool,
) -> bool {
    let window_truncated = slice.len() >= 65_536;
    if start >= slice.len() {
        return true;
    }
    if window_truncated && slice.len() - start < 4 {
        let rem = &slice[start..];
        return ZIP_LFH_SIG.starts_with(rem)
            || [0x50u8, 0x4B, 0x01, 0x02].starts_with(rem)
            || [0x50u8, 0x4B, 0x05, 0x06].starts_with(rem)
            || [0x50u8, 0x4B, 0x06, 0x06].starts_with(rem);
    }

    let mut cpos = match scan_zip_central_directory_entries(
        slice,
        start,
        has_odf_epub_manifest_enc,
        window_truncated,
    ) {
        Ok(next) => next,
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
        let is_first_mimetype =
            pos == 0 && name == b"mimetype" && comp_size <= 128;
        if is_first_mimetype {
            saw_leading_mimetype = true;
        }
        let is_dir_name = name.ends_with(b"/");
        let has_pkzip_or_aes_enc = (flags & 0x0001) != 0
            || (method == 99 && has_winzip_aes_extra(extra));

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
            } else if slice.len() < 65_536 {
                found_unencrypted_file = true;
                break;
            } else {
                nominal.min(slice.len())
            }
        } else {
            next_sig.unwrap_or(slice.len())
        };

        let entry_body = &slice[header_end..data_end];
        let is_meta_inf_xml = saw_leading_mimetype
            && has_odf_epub_manifest_enc
            && entry_body.len() <= 16_384
            && starts_with_plaintext_xml_or_html(entry_body)
            && matches!(
                name,
                b"META-INF/manifest.xml"
                    | b"META-INF/encryption.xml"
                    | b"META-INF/container.xml"
            );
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

        let Some(next_pos) =
            advance_past_zip_data_descriptor_strict(slice, data_end)
        else {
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
