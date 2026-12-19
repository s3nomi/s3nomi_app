//! Encrypted MS Office OLE2 Compound Document (`EncryptedPackage` / BIFF8 `FILEPASS`) and ASN.1 DER PKCS#7 / CMS inspectors.

use std::borrow::Cow;

use super::{ContainerVerdict, contains_subslice};
use crate::gateway::inspection::entropy::has_long_ascii_prose_run;

/// Checks whether a 128-byte OLE2 directory entry matches `utf16_name` (`UTF-16LE` characters without trailing null).
pub(in crate::gateway::inspection) fn is_ole2_dir_entry_named(
    entry: &[u8],
    utf16_name: &[u8],
) -> bool {
    if entry.len() != 128
        || utf16_name.is_empty()
        || utf16_name.len() + 2 > 64
        || !entry.starts_with(utf16_name)
    {
        return false;
    }
    if !entry[utf16_name.len()..64].iter().all(|&b| b == 0) {
        return false;
    }
    let name_cb = u16::from_le_bytes([entry[64], entry[65]]) as usize;
    let valid_cb = name_cb == 0 || name_cb == utf16_name.len() + 2;
    let obj_type = entry[66];
    let color_flag = entry[67];
    valid_cb && matches!(obj_type, 0..=2 | 5) && color_flag <= 1
}

/// Checks whether a 512-byte BIFF8 Workbook sector starts with `BOF` (`0x0809`) and contains a `FILEPASS` (`0x002F`) record.
pub(in crate::gateway::inspection) fn has_biff8_filepass_record(
    sector: &[u8],
) -> bool {
    if sector.len() < 20
        || sector[0..4] != [0x09, 0x08, 0x10, 0x00]
        || sector[4..6] != [0x00, 0x06]
    {
        return false;
    }
    let mut pos = 0usize;
    while pos + 4 <= sector.len() {
        let rec_id = u16::from_le_bytes([sector[pos], sector[pos + 1]]);
        let rec_len =
            usize::from(u16::from_le_bytes([sector[pos + 2], sector[pos + 3]]));
        if rec_id == 0x002F {
            return rec_len >= 6 && pos + 4 + rec_len <= sector.len();
        }
        if rec_id == 0x000A || rec_len == 0 && rec_id == 0 {
            break;
        }
        pos = pos.saturating_add(4).saturating_add(rec_len);
    }
    false
}

/// Resolves the effective CFB sector size (`512` for v3, `4096` for v4 when the 512..4096 header padding is valid).
pub(in crate::gateway::inspection) fn ole2_effective_sector_size(
    slice: &[u8],
) -> usize {
    if slice.len() > 4096
        && slice[26..28] == [0x04, 0x00]
        && slice[512..4096].iter().all(|&b| b == 0 || b == 0xFF)
    {
        4096
    } else {
        512
    }
}

/// Checks whether an OLE2 Compound Document contains structural Office encryption directory entries and stream headers.
pub(in crate::gateway::inspection) fn is_encrypted_ole2(slice: &[u8]) -> bool {
    let sector_size = ole2_effective_sector_size(slice);
    if slice.len() <= sector_size
        || !slice.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    {
        return false;
    }

    const ENC_INFO_NAME: &[u8] = b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0";
    const ENC_PKG_NAME: &[u8] =
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0";
    const ENC_SUMMARY_NAME: &[u8] =
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0S\0u\0m\0m\0a\0r\0y\0";
    const WORD_DOC_NAME: &[u8] = b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0";
    const WORKBOOK_NAME: &[u8] = b"W\0o\0r\0k\0b\0o\0o\0k\0";
    const BOOK_NAME: &[u8] = b"B\0o\0o\0k\0";
    const CURRENT_USER_NAME: &[u8] = b"C\0u\0r\0r\0e\0n\0t\0 \0U\0s\0e\0r\0";

    let body = &slice[sector_size..];
    let mut has_enc_info = false;
    let mut has_enc_pkg = false;
    let mut has_enc_summary = false;
    let mut has_word_doc = false;
    let mut has_workbook = false;
    let mut has_current_user = false;

    for entry in body.chunks_exact(128) {
        if is_ole2_dir_entry_named(entry, ENC_INFO_NAME) {
            has_enc_info = true;
        } else if is_ole2_dir_entry_named(entry, ENC_PKG_NAME) {
            has_enc_pkg = true;
        } else if is_ole2_dir_entry_named(entry, ENC_SUMMARY_NAME) {
            has_enc_summary = true;
        } else if is_ole2_dir_entry_named(entry, WORD_DOC_NAME) {
            has_word_doc = true;
        } else if is_ole2_dir_entry_named(entry, WORKBOOK_NAME)
            || is_ole2_dir_entry_named(entry, BOOK_NAME)
        {
            has_workbook = true;
        } else if is_ole2_dir_entry_named(entry, CURRENT_USER_NAME) {
            has_current_user = true;
        }
    }

    if (has_enc_info && has_enc_pkg)
        || (has_enc_summary
            && !has_word_doc
            && !has_workbook
            && !has_current_user)
    {
        return true;
    }

    for sector in body.chunks(sector_size) {
        if has_word_doc
            && sector.len() >= 68
            && sector[0..2] == [0xEC, 0xA5]
            && matches!(
                u16::from_le_bytes([sector[2], sector[3]]),
                0x0065..=0x0200
            )
            && (sector[11] & 0x01) != 0
        {
            return true;
        }
        if has_workbook && has_biff8_filepass_record(sector) {
            return true;
        }
        if has_current_user
            && sector.len() >= 20
            && sector[2..4] == [0xF6, 0x0F]
            && sector[12..16] == [0xDF, 0xC4, 0xD1, 0xF3]
        {
            return true;
        }
    }

    false
}

/// Checks whether a 128-byte OLE2 directory entry is either all-zero or a valid CFB directory entry.
pub(in crate::gateway::inspection) fn is_valid_or_empty_ole2_dir_entry(
    entry: &[u8],
) -> bool {
    if entry.len() != 128 {
        return false;
    }
    if entry.iter().all(|&b| b == 0) {
        return true;
    }
    if entry[..68].iter().all(|&b| b == 0)
        && entry[68..80]
            .chunks_exact(4)
            .all(|c| c == [0, 0, 0, 0] || c == [0xFF, 0xFF, 0xFF, 0xFF])
        && entry[80..128].iter().all(|&b| b == 0)
    {
        return true;
    }
    let mut char_count = 0usize;
    while char_count < 31 {
        let code_unit = u16::from_le_bytes([
            entry[char_count * 2],
            entry[char_count * 2 + 1],
        ]);
        if code_unit == 0 {
            break;
        }
        if matches!(
            code_unit,
            0x0007..=0x001F
                | 0x007F
                | 0xD800..=0xDFFF
                | 0xFFFE..=0xFFFF
        ) {
            return false;
        }
        char_count += 1;
    }
    if char_count == 0 || !entry[char_count * 2..64].iter().all(|&b| b == 0) {
        return false;
    }
    let name_cb = u16::from_le_bytes([entry[64], entry[65]]) as usize;
    if name_cb == 0 {
        return entry[66..128].iter().all(|&b| b == 0);
    }
    name_cb == char_count * 2 + 2
        && matches!(entry[66], 1 | 2 | 5)
        && entry[67] <= 1
}

/// Checks whether a 512-byte or 4096-byte sector is a valid CFB directory sector containing at least one known OLE2 entry.
pub(in crate::gateway::inspection) fn is_ole2_directory_sector(
    sector: &[u8],
) -> bool {
    if !matches!(sector.len(), 512 | 4096) {
        return false;
    }
    const KNOWN_NAMES: &[&[u8]] = &[
        b"R\0o\0o\0t\0 \0E\0n\0t\0r\0y\0",
        b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0",
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0",
        b"E\0n\0c\0r\0y\0p\0t\0e\0d\0S\0u\0m\0m\0a\0r\0y\0",
        b"\x06\0D\0a\0t\0a\0S\0p\0a\0c\0e\0s\0",
        b"D\0a\0t\0a\0S\0p\0a\0c\0e\0M\0a\0p\0",
        b"D\0a\0t\0a\0S\0p\0a\0c\0e\0I\0n\0f\0o\0",
        b"S\0t\0r\0o\0n\0g\0E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0D\0a\0t\0a\0S\0p\0a\0c\0e\0",
        b"T\0r\0a\0n\0s\0f\0o\0r\0m\0I\0n\0f\0o\0",
        b"S\0t\0r\0o\0n\0g\0E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0T\0r\0a\0n\0s\0f\0o\0r\0m\0",
        b"\x06\0P\0r\0i\0m\0a\0r\0y\0",
        b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0",
        b"W\0o\0r\0k\0b\0o\0o\0k\0",
        b"B\0o\0o\0k\0",
        b"C\0u\0r\0r\0e\0n\0t\0 \0U\0s\0e\0r\0",
    ];
    let mut has_known = false;
    for entry in sector.chunks_exact(128) {
        if !is_valid_or_empty_ole2_dir_entry(entry) {
            return false;
        }
        if KNOWN_NAMES
            .iter()
            .any(|name| is_ole2_dir_entry_named(entry, name))
        {
            has_known = true;
        }
    }
    has_known
}

/// Returns `true` if `xml` consists purely of well-bounded XML markup without long runs of free-form text outside tags.
pub(in crate::gateway::inspection) fn is_well_bounded_encryption_xml(
    xml: &[u8],
) -> bool {
    let trimmed = xml.trim_ascii();
    if trimmed.is_empty()
        || trimmed.len() > 2_048
        || !trimmed.starts_with(b"<")
        || !trimmed.ends_with(b">")
    {
        return false;
    }
    let mut in_tag = false;
    let mut outside_tag_len = 0usize;
    for &b in trimmed {
        if !(b.is_ascii_graphic() || b.is_ascii_whitespace()) {
            return false;
        }
        if b == b'<' {
            if in_tag {
                return false;
            }
            in_tag = true;
        } else if b == b'>' {
            if !in_tag {
                return false;
            }
            in_tag = false;
        } else if !in_tag && !b.is_ascii_whitespace() {
            if !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) {
                return false;
            }
            outside_tag_len += 1;
            if outside_tag_len > 256 {
                return false;
            }
        } else if !in_tag && outside_tag_len > 0 {
            return false;
        }
    }
    !in_tag
}

/// Checks whether a 512-byte or 4096-byte sector is an Office Agile `EncryptionInfo` XML descriptor sector.
pub(in crate::gateway::inspection) fn is_ole2_agile_encryption_xml_sector(
    sector: &[u8],
) -> bool {
    if !matches!(sector.len(), 512 | 4096) {
        return false;
    }
    let xml_body =
        if sector.starts_with(b"<?xml") || sector.starts_with(b"<encryption") {
            sector
        } else if sector.len() > 8
            && (sector[8..].starts_with(b"<?xml")
                || sector[8..].starts_with(b"<encryption"))
        {
            &sector[8..]
        } else {
            return false;
        };
    let active = match xml_body.iter().position(|&b| b == 0) {
        Some(zero_pos) => {
            if !xml_body[zero_pos..].iter().all(|&b| b == 0) {
                return false;
            }
            &xml_body[..zero_pos]
        }
        None => xml_body,
    };
    is_well_bounded_encryption_xml(active)
        && contains_subslice(active, b"<encryption")
        && contains_subslice(
            active,
            b"schemas.microsoft.com/office/2006/encryption",
        )
}

/// Validates a `[MS-CFB]` §2.3 / §2.6 FAT, Mini-FAT, or DIFAT sector (`512 B` in v3, `4,096 B` in v4),
/// including partially-populated FAT/Mini-FAT sectors in real MS Office / LibreOffice encrypted `.docx`/`.xlsx`/`.pptx`
/// files where `0xFFFF_FFFF` (`FREESECT`) entries occupy `< 90%` of the sector.
///
/// Every `u32_le` entry must be either a reserved CFB marker (`0xFFFF_FFFC..=0xFFFF_FFFF`) or a unique
/// bounded sector index `< 0x0010_0000` (`byte[3] == 0x00 && byte[2] <= 0x0F`, structurally forbidding
/// ASCII, UTF-8, and UTF-16LE text words), with at most one pointer to sector `0`, at least one special
/// marker (`ENDOFCHAIN`/`FATSECT`/`FREESECT`), and zero interior magic signatures.
fn is_ole2_fat_or_minifat_sector(sector: &[u8], sector_size: usize) -> bool {
    if sector.len() != sector_size || !matches!(sector_size, 512 | 4096) {
        return false;
    }
    let ff_count = sector.iter().filter(|&&b| b == 0xFF).count();
    if ff_count == sector.len() {
        return true;
    }
    if super::super::entropy::has_long_ascii_prose_run(sector, 16)
        || super::super::entropy::has_utf8_prose_span(sector, 24)
        || super::super::signatures::scan_interior_unaligned_magics(sector, &[])
            .is_some()
    {
        return false;
    }
    let mut zero_words = 0usize;
    let mut special_words = 0usize;
    let mut freesect_words = 0usize;
    let mut allocated = Vec::with_capacity(64);
    for chunk in sector.chunks_exact(4) {
        let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if w >= 0xFFFF_FFFC {
            special_words += 1;
            if w == 0xFFFF_FFFF {
                freesect_words += 1;
            }
        } else if w < 0x0010_0000 {
            if w == 0 {
                zero_words += 1;
                if zero_words > 1 {
                    return false;
                }
            }
            allocated.push(w);
        } else {
            return false;
        }
    }
    if special_words == 0 || freesect_words == 0 {
        return false;
    }
    allocated.sort_unstable();
    allocated.windows(2).all(|pair| pair[0] != pair[1])
}

/// Validates a bounded `[MS-OFFCRYPTO]` §2.2 / §2.3 `\x06DataSpaces` or Standard `EncryptionInfo`
/// Mini-Stream sector (`512 B` or `4,096 B`) inside a verified encrypted Office Compound Document.
fn is_ole2_offcrypto_dataspaces_sector(
    sector: &[u8],
    sector_size: usize,
) -> bool {
    if sector.len() != sector_size || !matches!(sector_size, 512 | 4096) {
        return false;
    }
    if super::super::signatures::scan_interior_unaligned_magics(sector, &[])
        .is_some()
    {
        return false;
    }
    const MARKERS: &[&[u8]] = &[
        b"D\0a\0t\0a\0S\0p\0a\0c\0e\0M\0a\0p\0",
        b"S\0t\0r\0o\0n\0g\0E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0D\0a\0t\0a\0S\0p\0a\0c\0e\0",
        b"S\0t\0r\0o\0n\0g\0E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0T\0r\0a\0n\0s\0f\0o\0r\0m\0",
        b"M\0i\0c\0r\0o\0s\0o\0f\0t\0.\0C\0o\0n\0t\0a\0i\0n\0e\0r\0.\0E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0T\0r\0a\0n\0s\0f\0o\0r\0m\0",
        b"M\0i\0c\0r\0o\0s\0o\0f\0t\0 \0E\0n\0h\0a\0n\0c\0e\0d\0 \0R\0S\0A\0 \0a\0n\0d\0 \0A\0E\0S\0",
    ];
    let has_offcrypto_marker =
        MARKERS.iter().any(|m| contains_subslice(sector, m));
    has_offcrypto_marker
        && !super::super::entropy::has_long_ascii_prose_run(sector, 48)
        && !super::super::entropy::has_utf8_prose_span(sector, 48)
        && !super::super::entropy::has_utf16_ascii_prose_run(sector, 48)
}

/// Extracts non-metadata encrypted sectors from an encrypted OLE2 Compound Document.
pub(in crate::gateway::inspection) fn extract_ole2_ciphertext(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    let sector_size = ole2_effective_sector_size(slice);
    if !is_encrypted_ole2(slice) || slice.len() <= sector_size {
        return None;
    }
    let body = &slice[sector_size..];
    let mut filtered = Vec::new();
    let mut dir_sectors = 0usize;
    let mut fat_sectors = 0usize;
    let mut xml_sectors = 0usize;
    let mut ds_sectors = 0usize;
    for sector in body.chunks(sector_size) {
        if dir_sectors < 4 && is_ole2_directory_sector(sector) {
            dir_sectors += 1;
            continue;
        }
        if xml_sectors < 2 && is_ole2_agile_encryption_xml_sector(sector) {
            xml_sectors += 1;
            continue;
        }
        if fat_sectors < 6 && is_ole2_fat_or_minifat_sector(sector, sector_size)
        {
            fat_sectors += 1;
            continue;
        }
        if ds_sectors < 4
            && is_ole2_offcrypto_dataspaces_sector(sector, sector_size)
        {
            ds_sectors += 1;
            continue;
        }
        filtered.extend_from_slice(sector);
    }
    (filtered.len() >= sector_size).then_some(Cow::Owned(filtered))
}

/// Inspects a candidate OLE2 Compound Document under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_ole2_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    match extract_ole2_ciphertext(slice) {
        Some(payload) => ContainerVerdict::EncryptedPayload(payload),
        None => ContainerVerdict::NotMatched,
    }
}

/// Parses an ASN.1 DER/BER tag and length header at `pos`, returning `(tag, length, body_start)`.
pub(in crate::gateway::inspection) fn parse_der_header(
    slice: &[u8],
    pos: usize,
) -> Option<(u8, usize, usize)> {
    let tag = *slice.get(pos)?;
    let len_byte = *slice.get(pos + 1)?;
    if (len_byte & 0x80) == 0 {
        Some((tag, usize::from(len_byte), pos + 2))
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 {
            // Indefinite length (BER)
            Some((tag, slice.len().saturating_sub(pos + 2), pos + 2))
        } else if num_octets > 4 || pos + 2 + num_octets > slice.len() {
            None
        } else {
            let mut len = 0usize;
            for &b in &slice[pos + 2..pos + 2 + num_octets] {
                len = (len << 8) | usize::from(b);
            }
            Some((tag, len, pos + 2 + num_octets))
        }
    }
}

/// Validates an outer DER/BER PKCS#7 / CMS `ContentInfo` header with an encrypted `contentType` OID and returns the inner content offset.
pub(in crate::gateway::inspection) fn parse_cms_encrypted_content_info_start(
    slice: &[u8],
) -> Option<usize> {
    const CMS_ENCRYPTED_CONTENT_TYPE_OIDS: [&[u8]; 4] = [
        // 1.2.840.113549.1.7.3 = envelopedData
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03,
        ],
        // 1.2.840.113549.1.7.4 = signedAndEnvelopedData
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x04,
        ],
        // 1.2.840.113549.1.7.6 = encryptedData
        &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06,
        ],
        // 1.2.840.113549.1.9.16.1.23 = id-ct-authEnvelopedData
        &[
            0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10,
            0x01, 0x17,
        ],
    ];

    let (0x30, outer_len, outer_body_start) = parse_der_header(slice, 0)?
    else {
        return None;
    };
    if outer_len < 16 || outer_body_start >= slice.len() {
        return None;
    }
    let body = &slice[outer_body_start..];
    let oid = CMS_ENCRYPTED_CONTENT_TYPE_OIDS
        .iter()
        .copied()
        .find(|oid| body.starts_with(oid))?;

    let ctx_pos = outer_body_start + oid.len();
    let (0xA0, _, inner_seq_pos) = parse_der_header(slice, ctx_pos)? else {
        return None;
    };
    let (0x30, _, version_pos) = parse_der_header(slice, inner_seq_pos)? else {
        return None;
    };
    let (0x02, ver_len, ver_body_start) = parse_der_header(slice, version_pos)?
    else {
        return None;
    };
    if !(1..=4).contains(&ver_len) || ver_body_start + ver_len > slice.len() {
        return None;
    }
    Some(ver_body_start + ver_len)
}

/// Checks whether `slice` is a valid DER-encoded PKCS#7 / CMS encrypted container with an `EncryptedContentInfo` payload.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::gateway::inspection) fn is_encrypted_cms(slice: &[u8]) -> bool {
    extract_cms_ciphertext(slice).is_some()
}

/// Returns the byte length of a valid inner CMS `EncryptedContentInfo.contentType` OID at the start of `slice`.
pub(in crate::gateway::inspection) fn match_cms_inner_content_type_oid(
    slice: &[u8],
) -> Option<usize> {
    const PKCS7_OID_PREFIX: [u8; 10] =
        [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07];
    const CMS_CT_OID_PREFIX: [u8; 12] = [
        0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01,
    ];

    if slice.len() >= 11
        && slice.starts_with(&PKCS7_OID_PREFIX)
        && matches!(slice[10], 0x01..=0x06)
    {
        return Some(11);
    }
    if slice.len() >= 13
        && slice.starts_with(&CMS_CT_OID_PREFIX)
        && slice[12] >= 0x01
        && (slice[12] & 0x80) == 0
    {
        return Some(13);
    }
    None
}

/// Verifies that the bytes between `ver_end` (end of `version INTEGER`) and `oid_pos` (start of
/// `EncryptedContentInfo.contentType` OID) form valid DER CMS `OriginatorInfo` / `RecipientInfos`
/// elements followed by the `EncryptedContentInfo` `SEQUENCE` header, preventing raw plaintext stuffing.
pub(in crate::gateway::inspection) fn cms_prefix_to_inner_oid_is_valid_der(
    slice: &[u8],
    ver_end: usize,
    oid_pos: usize,
) -> bool {
    if oid_pos == ver_end {
        return true;
    }
    let mut pos = ver_end;
    let mut steps = 0usize;
    while pos < oid_pos && steps < 8 {
        steps += 1;
        let Some((tag, elem_len, body_start)) = parse_der_header(slice, pos)
        else {
            return false;
        };
        if tag == 0x30 && body_start == oid_pos {
            return true;
        }
        if !matches!(tag, 0x31 | 0xA0) {
            return false;
        }
        let next = body_start.saturating_add(elem_len);
        if next > oid_pos {
            return false;
        }
        if elem_len >= 64
            && has_long_ascii_prose_run(&slice[body_start..next], 48)
        {
            return false;
        }
        pos = next;
    }
    pos == oid_pos
}

/// Extracts the inner encrypted content octets from a DER-encoded PKCS#7 / CMS container.
pub(in crate::gateway::inspection) fn extract_cms_ciphertext(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    let ver_end = parse_cms_encrypted_content_info_start(slice)?;
    let mut search_pos = ver_end;
    let search_limit = slice.len().min(2048);
    while search_pos + 11 <= search_limit {
        let Some(rel_pos) = slice[search_pos..search_limit]
            .iter()
            .position(|&b| b == 0x06)
        else {
            break;
        };
        let oid_pos = search_pos + rel_pos;
        if let Some(oid_len) =
            match_cms_inner_content_type_oid(&slice[oid_pos..])
            && cms_prefix_to_inner_oid_is_valid_der(slice, ver_end, oid_pos)
        {
            let alg_pos = oid_pos + oid_len;
            if let Some((0x30, alg_len, alg_body_start)) =
                parse_der_header(slice, alg_pos)
                && alg_len >= 2
                && slice.get(alg_body_start) == Some(&0x06)
            {
                let enc_pos = alg_body_start.saturating_add(alg_len);
                if let Some((tag, mut enc_len, mut cipher_start)) =
                    parse_der_header(slice, enc_pos)
                    && matches!(tag, 0x80 | 0xA0 | 0x04)
                {
                    if tag == 0xA0
                        && let Some((0x04, inner_len, inner_start)) =
                            parse_der_header(slice, cipher_start)
                    {
                        cipher_start = inner_start;
                        enc_len = inner_len;
                    }
                    if cipher_start > 2048 {
                        return None;
                    }
                    let raw_cipher_end = cipher_start.saturating_add(enc_len);
                    if raw_cipher_end > slice.len() && slice.len() < 65_536 {
                        return None;
                    }
                    let cipher_end = raw_cipher_end.min(slice.len());
                    let cipher_len = cipher_end.saturating_sub(cipher_start);
                    let trailing = slice.len().saturating_sub(cipher_end);
                    let valid_trailing = trailing == 0
                        || (trailing <= 64
                            && matches!(
                                parse_der_header(slice, cipher_end),
                                Some((0xA1, attr_len, attr_start))
                                    if attr_start.saturating_add(attr_len) == slice.len()
                            ));
                    if cipher_len >= 16
                        && cipher_start <= cipher_len.saturating_mul(2).max(512)
                        && valid_trailing
                    {
                        return Some(Cow::Borrowed(
                            &slice[cipher_start..cipher_end],
                        ));
                    }
                }
            }
        }
        search_pos = oid_pos + 1;
    }
    None
}

/// Inspects a candidate DER PKCS#7 / CMS container under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_cms_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    match extract_cms_ciphertext(slice) {
        Some(payload) => ContainerVerdict::EncryptedPayload(payload),
        None => ContainerVerdict::NotMatched,
    }
}

/// Resolves the verified inner ciphertext byte offset (`<= 2_048`) inside a streaming DER PKCS#7 / CMS
/// `EnvelopedData` / `AuthEnvelopedData` / `EncryptedData` container even when the first chunk is `< 64 KiB`
/// and `raw_cipher_end > slice.len()`.
pub(in crate::gateway::inspection) fn find_cms_streaming_ciphertext_start(
    slice: &[u8],
) -> Option<usize> {
    let ver_end = parse_cms_encrypted_content_info_start(slice)?;
    let mut search_pos = ver_end;
    let search_limit = slice.len().min(2048);
    while search_pos + 11 <= search_limit {
        let Some(rel_pos) = slice[search_pos..search_limit]
            .iter()
            .position(|&b| b == 0x06)
        else {
            break;
        };
        let oid_pos = search_pos + rel_pos;
        if let Some(oid_len) =
            match_cms_inner_content_type_oid(&slice[oid_pos..])
            && cms_prefix_to_inner_oid_is_valid_der(slice, ver_end, oid_pos)
        {
            let alg_pos = oid_pos + oid_len;
            if let Some((0x30, alg_len, alg_body_start)) =
                parse_der_header(slice, alg_pos)
                && alg_len >= 2
                && slice.get(alg_body_start) == Some(&0x06)
            {
                let enc_pos = alg_body_start.saturating_add(alg_len);
                if let Some((tag, mut enc_len, mut cipher_start)) =
                    parse_der_header(slice, enc_pos)
                    && matches!(tag, 0x80 | 0xA0 | 0x04)
                {
                    if tag == 0xA0
                        && let Some((0x04, inner_len, inner_start)) =
                            parse_der_header(slice, cipher_start)
                    {
                        cipher_start = inner_start;
                        enc_len = inner_len;
                    }
                    if cipher_start <= 2048 && enc_len >= 16 {
                        let avail = slice.len().saturating_sub(cipher_start);
                        if avail >= 32 {
                            let head = &slice
                                [cipher_start..cipher_start + avail.min(512)];
                            if super::super::entropy::is_plausible_encrypted_substream(
                                head,
                            ) && !super::super::entropy::has_long_ascii_prose_run(
                                head, 32,
                            ) {
                                return Some(cipher_start);
                            }
                        }
                    }
                }
            }
        }
        search_pos = oid_pos + 1;
    }
    None
}

/// Streaming Track B inspector for OLE2 Compound Documents (`EncryptedPackage` / Word / Excel / PPT encryption),
/// permitting bounded CFB header, directory, FAT, and Agile `EncryptionInfo` XML sectors while checking
/// all payload sectors continuously in `64 KiB` Q32.32 `7.9` blocks.
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct Ole2StreamInspector {
    sector_size: usize,
    buf: Vec<u8>,
    header_done: bool,
    saw_enc_info: bool,
    saw_enc_pkg: bool,
    saw_enc_summary: bool,
    saw_word_doc: bool,
    saw_workbook: bool,
    saw_current_user: bool,
    saw_stream_enc_flag: bool,
    dir_sectors: usize,
    xml_sectors: usize,
    fat_sectors: usize,
    ds_sectors: usize,
    total_sectors: usize,
    total_bytes: u64,
    verifier: super::super::BlockCipherVerifier,
    violation: Option<super::super::BlockViolation>,
}

impl Ole2StreamInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            sector_size: 0,
            buf: Vec::with_capacity(4_096),
            header_done: false,
            saw_enc_info: false,
            saw_enc_pkg: false,
            saw_enc_summary: false,
            saw_word_doc: false,
            saw_workbook: false,
            saw_current_user: false,
            saw_stream_enc_flag: false,
            dir_sectors: 0,
            xml_sectors: 0,
            fat_sectors: 0,
            ds_sectors: 0,
            total_sectors: 0,
            total_bytes: 0,
            verifier: super::super::BlockCipherVerifier::new(),
            violation: None,
        }
    }

    fn has_encryption_indicator(&self) -> bool {
        (self.saw_enc_info && self.saw_enc_pkg)
            || (self.saw_enc_summary
                && !self.saw_word_doc
                && !self.saw_workbook
                && !self.saw_current_user)
            || self.saw_stream_enc_flag
    }

    fn process_body_sector(&mut self, sector: &[u8]) {
        const ENC_INFO_NAME: &[u8] =
            b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o\0";
        const ENC_PKG_NAME: &[u8] =
            b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e\0";
        const ENC_SUMMARY_NAME: &[u8] =
            b"E\0n\0c\0r\0y\0p\0t\0e\0d\0S\0u\0m\0m\0a\0r\0y\0";
        const WORD_DOC_NAME: &[u8] = b"W\0o\0r\0d\0D\0o\0c\0u\0m\0e\0n\0t\0";
        const WORKBOOK_NAME: &[u8] = b"W\0o\0r\0k\0b\0o\0o\0k\0";
        const BOOK_NAME: &[u8] = b"B\0o\0o\0k\0";
        const CURRENT_USER_NAME: &[u8] =
            b"C\0u\0r\0r\0e\0n\0t\0 \0U\0s\0e\0r\0";

        self.total_sectors += 1;
        if sector.len() == self.sector_size {
            for entry in sector.chunks_exact(128) {
                if is_ole2_dir_entry_named(entry, ENC_INFO_NAME) {
                    self.saw_enc_info = true;
                } else if is_ole2_dir_entry_named(entry, ENC_PKG_NAME) {
                    self.saw_enc_pkg = true;
                } else if is_ole2_dir_entry_named(entry, ENC_SUMMARY_NAME) {
                    self.saw_enc_summary = true;
                } else if is_ole2_dir_entry_named(entry, WORD_DOC_NAME) {
                    self.saw_word_doc = true;
                } else if is_ole2_dir_entry_named(entry, WORKBOOK_NAME)
                    || is_ole2_dir_entry_named(entry, BOOK_NAME)
                {
                    self.saw_workbook = true;
                } else if is_ole2_dir_entry_named(entry, CURRENT_USER_NAME) {
                    self.saw_current_user = true;
                }
            }
            if self.saw_word_doc
                && sector.len() >= 68
                && sector[0..2] == [0xEC, 0xA5]
                && matches!(
                    u16::from_le_bytes([sector[2], sector[3]]),
                    0x0065..=0x0200
                )
                && (sector[11] & 0x01) != 0
            {
                self.saw_stream_enc_flag = true;
            }
            if self.saw_workbook && has_biff8_filepass_record(sector) {
                self.saw_stream_enc_flag = true;
            }
            if self.saw_current_user
                && sector.len() >= 20
                && sector[2..4] == [0xF6, 0x0F]
                && sector[12..16] == [0xDF, 0xC4, 0xD1, 0xF3]
            {
                self.saw_stream_enc_flag = true;
            }
        }

        if self.dir_sectors < 8 && is_ole2_directory_sector(sector) {
            self.dir_sectors += 1;
            return;
        }
        if self.xml_sectors < 2 && is_ole2_agile_encryption_xml_sector(sector) {
            self.xml_sectors += 1;
            return;
        }
        let max_fat = 8 + self.total_sectors / 64;
        if self.fat_sectors < max_fat
            && is_ole2_fat_or_minifat_sector(sector, self.sector_size)
        {
            self.fat_sectors += 1;
            return;
        }
        if self.ds_sectors < 4
            && self.saw_enc_info
            && self.saw_enc_pkg
            && is_ole2_offcrypto_dataspaces_sector(sector, self.sector_size)
        {
            self.ds_sectors += 1;
            return;
        }

        self.verifier.push_bytes(sector);
        if let Some(v) = self.verifier.violation() {
            self.violation = Some(v);
        }
    }

    pub(in crate::gateway::inspection) fn push_bytes(&mut self, chunk: &[u8]) {
        if self.violation.is_some() || chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        self.buf.extend_from_slice(chunk);

        if !self.header_done {
            if self.buf.len() >= 28 {
                let is_v4 = self.buf[26..28] == [0x04, 0x00];
                let need = if is_v4 { 4_097 } else { 513 };
                if self.buf.len() < need {
                    return;
                }
                self.sector_size = ole2_effective_sector_size(&self.buf);
                if self.buf.len() < self.sector_size {
                    return;
                }
                self.buf.drain(..self.sector_size);
                self.header_done = true;
            } else {
                return;
            }
        }

        while self.buf.len() >= self.sector_size && self.violation.is_none() {
            let sector: Vec<u8> = self.buf.drain(..self.sector_size).collect();
            self.process_body_sector(&sector);
        }
        if self.total_bytes >= 262_144 && !self.has_encryption_indicator() {
            self.violation =
                Some(super::super::BlockViolation::UnencryptedPlaintext(
                    "Unencrypted OLE2 Compound Document",
                ));
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        self.violation.or_else(|| self.verifier.violation())
    }

    pub(in crate::gateway::inspection) fn is_valid_eof(&self) -> bool {
        if self.streaming_violation().is_some()
            || !self.header_done
            || !self.has_encryption_indicator()
        {
            return false;
        }
        let mut v_clone;
        let eval_v = if !self.buf.is_empty() {
            v_clone = self.verifier.clone();
            v_clone.push_bytes(&self.buf);
            &v_clone
        } else {
            &self.verifier
        };
        eval_v.evaluate_eof(false, self.sector_size as u64).is_ok()
    }

    pub(in crate::gateway::inspection) fn is_valid_multipart_part1_prefix(
        &self,
    ) -> bool {
        self.is_valid_eof()
    }
}

/// Streaming continuation inspector for `Part 2..N` of a multi-part encrypted `[MS-CFB]` `OLE2`
/// upload (`Part1ContainerKind::Ole2`), permitting bounded `0xFFFF_FFFF`-padded FAT/DIFAT sectors
/// (including across non-512-aligned multipart cuts) while enforcing `64 KiB` Q32.32 ciphertext
/// entropy and interior magic/prose checks on all payload bytes; `CompleteMultipartUpload` also
/// re-verifies the assembled `Part 1..N` stream end-to-end through [`Ole2StreamInspector`].
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct Ole2ContinuationInspector {
    buf: Vec<u8>,
    fat_slices_skipped: usize,
    total_bytes: u64,
    verifier: super::super::BlockCipherVerifier,
    violation: Option<super::super::BlockViolation>,
}

impl Ole2ContinuationInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self {
            buf: Vec::with_capacity(8_192),
            fat_slices_skipped: 0,
            total_bytes: 0,
            verifier: super::super::BlockCipherVerifier::new(),
            violation: None,
        }
    }

    fn drain_buffer(&mut self, flush_all: bool) {
        let min_keep = if flush_all { 0 } else { 1_024 };
        while self.buf.len() > min_keep && self.violation.is_none() {
            let max_fat = 16 + (self.total_bytes as usize) / 32_768;
            if self.buf.len() >= 512 && self.fat_slices_skipped < max_fat {
                if is_ole2_fat_or_minifat_sector(&self.buf[..512], 512)
                    || is_ole2_directory_sector(&self.buf[..512])
                {
                    self.buf.drain(..512);
                    self.fat_slices_skipped += 1;
                    continue;
                }
                // Handle non-512-aligned multipart part cuts where a `0xFFFF_FFFF`-padded FAT/DIFAT
                // sector begins inside `buf[1..512]`.
                let search_end = self.buf.len().saturating_sub(512).min(511);
                let mut found_unaligned = None;
                if search_end >= 1
                    && self.buf[..search_end + 512]
                        .windows(32)
                        .any(|w| w == [0xFF; 32])
                {
                    for off in 1..=search_end {
                        if is_ole2_fat_or_minifat_sector(
                            &self.buf[off..off + 512],
                            512,
                        ) {
                            found_unaligned = Some(off);
                            break;
                        }
                    }
                }
                if let Some(off) = found_unaligned {
                    self.verifier.push_bytes(&self.buf[..off]);
                    self.buf.drain(..off + 512);
                    self.fat_slices_skipped += 1;
                    if let Some(v) = self.verifier.violation() {
                        self.violation = Some(v);
                        return;
                    }
                    continue;
                }
            }
            let push_len = if flush_all {
                self.buf.len()
            } else {
                (self.buf.len() - min_keep).clamp(1, 4_096)
            };
            self.verifier.push_bytes(&self.buf[..push_len]);
            self.buf.drain(..push_len);
            if let Some(v) = self.verifier.violation() {
                self.violation = Some(v);
                return;
            }
        }
    }

    pub(in crate::gateway::inspection) fn push_bytes(&mut self, chunk: &[u8]) {
        if self.violation.is_some() || chunk.is_empty() {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);
        self.buf.extend_from_slice(chunk);
        if self.buf.len() >= 4_096 {
            self.drain_buffer(false);
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        self.violation.or_else(|| self.verifier.violation())
    }

    pub(in crate::gateway::inspection) fn is_valid_continuation_eof(
        &self,
    ) -> bool {
        if self.streaming_violation().is_some() || self.total_bytes == 0 {
            return false;
        }
        let mut cloned = self.clone();
        cloned.drain_buffer(true);
        if cloned.streaming_violation().is_some() {
            return false;
        }
        if cloned.verifier.total_bytes() == 0 {
            return cloned.fat_slices_skipped > 0
                && cloned.total_bytes <= 8_192;
        }
        cloned.verifier.evaluate_eof(false, 16).is_ok()
    }
}
