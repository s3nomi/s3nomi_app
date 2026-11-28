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
            0x0006..=0x001F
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
    for sector in body.chunks(sector_size) {
        if dir_sectors < 4 && is_ole2_directory_sector(sector) {
            dir_sectors += 1;
            continue;
        }
        if xml_sectors < 2 && is_ole2_agile_encryption_xml_sector(sector) {
            xml_sectors += 1;
            continue;
        }
        let ff_count = sector.iter().filter(|&&b| b == 0xFF).count();
        if fat_sectors < 4
            && sector.len() == sector_size
            && ff_count * 10 >= sector.len() * 9
        {
            fat_sectors += 1;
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
