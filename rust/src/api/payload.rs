use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;
use zeroize::{Zeroize, Zeroizing};

/// Envelope header and authentication tag constants for `[16B salt || 12B nonce || ciphertext || 16B tag]`.
pub const ENVELOPE_SALT_LEN: usize = 16;
pub const ENVELOPE_NONCE_LEN: usize = 12;
pub const ENVELOPE_HEADER_LEN: usize = ENVELOPE_SALT_LEN + ENVELOPE_NONCE_LEN;
pub const ENVELOPE_TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD_LEN: usize = ENVELOPE_HEADER_LEN + ENVELOPE_TAG_LEN;

/// Maximum number of leading bytes inspected for magic headers and Shannon entropy,
/// matching `s3nomi::gateway::MAX_INSPECTION_BYTES` (256 KiB).
pub const MAX_INSPECTION_BYTES: usize = 262_144;

/// In-memory payload buffer held entirely on the Rust heap (or WASM linear memory).
/// Wrapped as RustAutoOpaque so that large file chunks, ciphertexts, and buffers
/// never get duplicated or moved across the Web/WASM FFI boundary by value.
#[derive(Debug, Clone)]
#[frb(opaque)]
pub struct S3nomiPayload {
    data: Zeroizing<Vec<u8>>,
    encrypted: bool,
    envelope_encrypted: bool,
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        None
    } else {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}

fn starts_with_pdf_magic(slice: &[u8]) -> bool {
    let s = slice.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(slice);
    let s = s
        .strip_prefix(b"\r\n")
        .or_else(|| s.strip_prefix(b"\n"))
        .or_else(|| s.strip_prefix(b"\r"))
        .unwrap_or(s);
    s.starts_with(b"%PDF-")
}

fn parse_pdf_u32(token: &[u8]) -> Option<u32> {
    if token.is_empty() || token.len() > 10 || !token.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse::<u32>().ok()
}

fn has_pdf_encryption_filter(tokens: &[&[u8]]) -> bool {
    tokens.windows(2).any(|w| {
        (w[0] == b"/Filter" && matches!(w[1], b"/Standard" | b"/Adobe.PubSec"))
            || (w[0] == b"/SubFilter" && w[1].starts_with(b"/"))
    })
}

fn is_standalone_pdf_encrypt_obj_dict(tokens: &[&[u8]]) -> bool {
    if !has_pdf_encryption_filter(tokens) {
        return false;
    }
    const ENCRYPT_PARAM_KEYS: [&[u8]; 12] = [
        b"/V",
        b"/R",
        b"/O",
        b"/U",
        b"/P",
        b"/CF",
        b"/StmF",
        b"/StrF",
        b"/OE",
        b"/UE",
        b"/Perms",
        b"/Recipients",
    ];
    let param_count = ENCRYPT_PARAM_KEYS
        .iter()
        .filter(|&&k| tokens.contains(&k))
        .count();
    param_count >= 2
}

fn inspect_pdf_trailer_or_xref_dict(
    is_trailer_kw: bool,
    tokens: &[&[u8]],
    trailer_encrypt_refs: &mut Vec<(u32, u32)>,
    has_inline_encrypt_dict: &mut bool,
) {
    let is_xref_stream = tokens.windows(2).any(|w| w == [b"/Type", b"/XRef"]);
    let has_non_xref_type = tokens
        .windows(2)
        .any(|w| w[0] == b"/Type" && w[1] != b"/XRef");
    let has_root_or_size = tokens.windows(4).any(|w| {
        w[0] == b"/Root"
            && parse_pdf_u32(w[1]).is_some()
            && parse_pdf_u32(w[2]).is_some()
            && w[3] == b"R"
    }) || tokens
        .windows(2)
        .any(|w| w[0] == b"/Size" && parse_pdf_u32(w[1]).is_some());

    if has_non_xref_type || !(is_trailer_kw || is_xref_stream || has_root_or_size) {
        return;
    }

    let mut nesting = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        match tokens[i] {
            b"<<" => {
                nesting += 1;
                i += 1;
            }
            b">>" => {
                nesting = nesting.saturating_sub(1);
                i += 1;
            }
            b"/Encrypt" if nesting == 1 => {
                let prev_is_name_key = i > 0
                    && matches!(
                        tokens[i - 1],
                        b"/Type"
                            | b"/Subtype"
                            | b"/Filter"
                            | b"/S"
                            | b"/N"
                            | b"/StmF"
                            | b"/StrF"
                            | b"/EFF"
                    );
                if !prev_is_name_key {
                    if let (Some(&t1), Some(&t2), Some(&b"R")) =
                        (tokens.get(i + 1), tokens.get(i + 2), tokens.get(i + 3))
                    {
                        if let (Some(obj_num), Some(gen_num)) =
                            (parse_pdf_u32(t1), parse_pdf_u32(t2))
                        {
                            if obj_num > 0 {
                                trailer_encrypt_refs.push((obj_num, gen_num));
                                i += 4;
                                continue;
                            }
                        }
                    }
                    if tokens.get(i + 1) == Some(&b"<<".as_slice()) {
                        let mut sub_depth = 1usize;
                        let mut j = i + 2;
                        while j < tokens.len() && sub_depth > 0 {
                            if tokens[j] == b"<<" {
                                sub_depth += 1;
                            } else if tokens[j] == b">>" {
                                sub_depth -= 1;
                            }
                            j += 1;
                        }
                        if has_pdf_encryption_filter(&tokens[i + 1..j]) {
                            *has_inline_encrypt_dict = true;
                        }
                        i = j;
                        continue;
                    }
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
}

fn is_unencrypted_pdf_stream(stream_dict_tokens: &[&[u8]], stream_bytes: &[u8]) -> bool {
    if stream_dict_tokens.windows(2).any(|w| {
        (w[0] == b"/Type" && matches!(w[1], b"/XRef" | b"/Metadata"))
            || (w[0] == b"/Subtype" && w[1] == b"/XML")
            || (w[0] == b"/Name" && w[1] == b"/Identity")
    }) {
        return true;
    }
    if stream_bytes.starts_with(b"<?xpacket") || stream_bytes.starts_with(b"<x:xmpmeta") {
        return true;
    }
    if is_valid_jpeg_header(stream_bytes, true)
        || stream_bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        || stream_bytes.starts_with(b"GIF87a")
        || stream_bytes.starts_with(b"GIF89a")
    {
        return true;
    }
    if stream_dict_tokens.contains(&b"/FlateDecode".as_slice())
        && stream_bytes.len() >= 2
        && stream_bytes[0] == 0x78
        && (stream_bytes[1] & 0x20) == 0
        && u16::from_be_bytes([stream_bytes[0], stream_bytes[1]]).is_multiple_of(31)
    {
        return true;
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn evaluate_pdf_top_dict(
    dict_clean: &[u8],
    is_trailer_kw: bool,
    current_obj_id: Option<(u32, u32)>,
    obj_dicts: &mut std::collections::HashMap<(u32, u32), bool>,
    trailer_encrypt_refs: &mut Vec<(u32, u32)>,
    has_inline_encrypt_dict: &mut bool,
    has_standalone_encrypt_obj: &mut bool,
    has_identity_stream_filter: &mut bool,
    has_obj_stm: &mut bool,
) {
    let tokens: Vec<&[u8]> = dict_clean
        .split(|&b| b == b' ')
        .filter(|t| !t.is_empty())
        .collect();
    if tokens
        .windows(2)
        .any(|w| w[0] == b"/StmF" && w[1] == b"/Identity")
    {
        *has_identity_stream_filter = true;
    }
    if tokens
        .windows(2)
        .any(|w| w[0] == b"/Type" && w[1] == b"/ObjStm")
    {
        *has_obj_stm = true;
    }
    if let Some(obj_id) = current_obj_id {
        if has_pdf_encryption_filter(&tokens) {
            obj_dicts.insert(obj_id, true);
        }
        if is_standalone_pdf_encrypt_obj_dict(&tokens) {
            *has_standalone_encrypt_obj = true;
        }
    }
    inspect_pdf_trailer_or_xref_dict(
        is_trailer_kw,
        &tokens,
        trailer_encrypt_refs,
        has_inline_encrypt_dict,
    );
}

fn extract_pdf_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !starts_with_pdf_magic(slice) {
        return None;
    }

    let mut pos = find_subslice(slice, b"%PDF-").unwrap_or(0);
    let mut dict_depth = 0usize;
    let mut recent_top_tokens: Vec<Vec<u8>> = Vec::with_capacity(4);
    let mut active_obj_id: Option<(u32, u32)> = None;
    let mut current_dict_is_trailer = false;
    let mut current_dict_obj_id: Option<(u32, u32)> = None;
    let mut current_dict_clean: Vec<u8> = Vec::new();
    let mut last_closed_dict_clean: Option<Vec<u8>> = None;

    let mut obj_dicts: std::collections::HashMap<(u32, u32), bool> =
        std::collections::HashMap::new();
    let mut trailer_encrypt_refs: Vec<(u32, u32)> = Vec::new();
    let mut has_inline_encrypt_dict = false;
    let mut has_standalone_encrypt_obj = false;
    let mut has_identity_stream_filter = false;
    let mut has_obj_stm = false;
    let mut collected = Vec::new();

    while pos < slice.len() {
        let b = slice[pos];
        if b == b'%' {
            while pos < slice.len() && !matches!(slice[pos], b'\n' | b'\r') {
                pos += 1;
            }
            if dict_depth > 0 && current_dict_clean.last() != Some(&b' ') {
                current_dict_clean.push(b' ');
            }
            continue;
        }
        if b == b'(' {
            pos += 1;
            let mut p_depth = 1usize;
            while pos < slice.len() && p_depth > 0 {
                if slice[pos] == b'\\' {
                    pos = (pos + 2).min(slice.len());
                } else if slice[pos] == b'(' {
                    p_depth += 1;
                    pos += 1;
                } else if slice[pos] == b')' {
                    p_depth -= 1;
                    pos += 1;
                } else {
                    pos += 1;
                }
            }
            if dict_depth > 0 {
                current_dict_clean.extend_from_slice(b" () ");
            } else {
                last_closed_dict_clean = None;
                recent_top_tokens.clear();
            }
            continue;
        }
        if slice.get(pos..pos + 2) == Some(b"<<") {
            if dict_depth == 0 {
                current_dict_is_trailer =
                    recent_top_tokens.last().is_some_and(|t| t == b"trailer");
                current_dict_obj_id = if recent_top_tokens.last().is_some_and(|t| t == b"obj") {
                    active_obj_id
                } else {
                    None
                };
                current_dict_clean.clear();
                last_closed_dict_clean = None;
            }
            dict_depth += 1;
            current_dict_clean.extend_from_slice(b" << ");
            pos += 2;
            continue;
        }
        if slice.get(pos..pos + 2) == Some(b">>") {
            if dict_depth > 0 {
                current_dict_clean.extend_from_slice(b" >> ");
                dict_depth -= 1;
                if dict_depth == 0 {
                    evaluate_pdf_top_dict(
                        &current_dict_clean,
                        current_dict_is_trailer,
                        current_dict_obj_id,
                        &mut obj_dicts,
                        &mut trailer_encrypt_refs,
                        &mut has_inline_encrypt_dict,
                        &mut has_standalone_encrypt_obj,
                        &mut has_identity_stream_filter,
                        &mut has_obj_stm,
                    );
                    last_closed_dict_clean = Some(std::mem::take(&mut current_dict_clean));
                    recent_top_tokens.clear();
                }
            }
            pos += 2;
            continue;
        }
        if b == b'<' {
            pos += 1;
            while pos < slice.len() && slice[pos] != b'>' {
                pos += 1;
            }
            if pos < slice.len() {
                pos += 1;
            }
            if dict_depth > 0 {
                current_dict_clean.extend_from_slice(b" <> ");
            } else {
                last_closed_dict_clean = None;
                recent_top_tokens.clear();
            }
            continue;
        }
        if matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ') {
            if dict_depth > 0 && current_dict_clean.last() != Some(&b' ') {
                current_dict_clean.push(b' ');
            }
            pos += 1;
            continue;
        }
        if matches!(b, b'[' | b']' | b'{' | b'}' | b'/' | b')' | b'>') {
            if dict_depth > 0 {
                if b == b'/' {
                    current_dict_clean.push(b' ');
                    current_dict_clean.push(b'/');
                } else {
                    current_dict_clean.push(b' ');
                    current_dict_clean.push(b);
                    current_dict_clean.push(b' ');
                }
            } else {
                last_closed_dict_clean = None;
                recent_top_tokens.clear();
            }
            pos += 1;
            continue;
        }

        let mut tok_end = pos + 1;
        while tok_end < slice.len()
            && !matches!(
                slice[tok_end],
                0 | b'\t'
                    | b'\n'
                    | 0x0C
                    | b'\r'
                    | b' '
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'/'
                    | b'%'
            )
        {
            tok_end += 1;
        }
        let token = &slice[pos..tok_end];
        if dict_depth > 0 {
            current_dict_clean.extend_from_slice(token);
            pos = tok_end;
            continue;
        }

        if token == b"stream" && last_closed_dict_clean.is_some() {
            let mut after_stream = tok_end;
            while after_stream < slice.len() && matches!(slice[after_stream], b' ' | b'\t') {
                after_stream += 1;
            }
            let data_start = if slice.get(after_stream..after_stream + 2) == Some(b"\r\n") {
                Some(after_stream + 2)
            } else if matches!(slice.get(after_stream), Some(&b'\n' | &b'\r')) {
                Some(after_stream + 1)
            } else {
                None
            };
            if let Some(start) = data_start {
                let mut search_pos = start;
                let mut found_end = None;
                while let Some(rel) = find_subslice(&slice[search_pos..], b"endstream") {
                    let e = search_pos + rel;
                    let prev_ok =
                        e == start || matches!(slice[e - 1], b'\n' | b'\r' | b' ' | b'\t');
                    let after_e = e + 9;
                    let next_ok = after_e >= slice.len()
                        || matches!(
                            slice[after_e],
                            0 | b'\t'
                                | b'\n'
                                | 0x0C
                                | b'\r'
                                | b' '
                                | b'/'
                                | b'<'
                                | b'>'
                                | b'('
                                | b')'
                                | b'['
                                | b']'
                                | b'%'
                        );
                    if prev_ok && next_ok {
                        found_end = Some((e, after_e));
                        break;
                    }
                    search_pos = e + 1;
                }
                let (mut end, next_pos) = found_end.unwrap_or((slice.len(), slice.len()));
                if end >= start + 2 && &slice[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end > start && (slice[end - 1] == b'\n' || slice[end - 1] == b'\r') {
                    end -= 1;
                }
                if end > start {
                    let stream_bytes = &slice[start..end];
                    let stream_dict = last_closed_dict_clean.as_deref().unwrap_or(&[]);
                    let stream_dict_tokens: Vec<&[u8]> = stream_dict
                        .split(|&b| b == b' ')
                        .filter(|t| !t.is_empty())
                        .collect();
                    if !is_unencrypted_pdf_stream(&stream_dict_tokens, stream_bytes) {
                        collected.extend_from_slice(stream_bytes);
                    }
                }
                last_closed_dict_clean = None;
                recent_top_tokens.clear();
                pos = next_pos;
                continue;
            }
        }

        last_closed_dict_clean = None;
        if token == b"obj" && recent_top_tokens.len() >= 2 {
            let n = recent_top_tokens.len();
            if let (Some(obj_num), Some(gen_num)) = (
                parse_pdf_u32(&recent_top_tokens[n - 2]),
                parse_pdf_u32(&recent_top_tokens[n - 1]),
            ) {
                if obj_num > 0 {
                    active_obj_id = Some((obj_num, gen_num));
                    obj_dicts.entry((obj_num, gen_num)).or_insert(false);
                } else {
                    active_obj_id = None;
                }
            } else {
                active_obj_id = None;
            }
        } else if token == b"endobj" {
            active_obj_id = None;
        }
        if recent_top_tokens.len() == 4 {
            recent_top_tokens.remove(0);
        }
        recent_top_tokens.push(token.to_vec());
        pos = tok_end;
    }

    if dict_depth > 0 && !current_dict_clean.is_empty() {
        evaluate_pdf_top_dict(
            &current_dict_clean,
            current_dict_is_trailer,
            current_dict_obj_id,
            &mut obj_dicts,
            &mut trailer_encrypt_refs,
            &mut has_inline_encrypt_dict,
            &mut has_standalone_encrypt_obj,
            &mut has_identity_stream_filter,
            &mut has_obj_stm,
        );
    }

    if has_identity_stream_filter || collected.is_empty() {
        return None;
    }

    let allow_missing_ref = slice.len() >= 65_536 || has_obj_stm;
    let has_valid_encrypt = has_inline_encrypt_dict
        || has_standalone_encrypt_obj
        || trailer_encrypt_refs
            .iter()
            .any(|id| obj_dicts.get(id).copied().unwrap_or(allow_missing_ref));

    if !has_valid_encrypt {
        return None;
    }

    Some(std::borrow::Cow::Owned(collected))
}

fn extract_7z_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !slice.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) || slice.len() <= 32 {
        return None;
    }
    let next_header_offset = u64::from_le_bytes(slice[12..20].try_into().ok()?);
    let next_header_size = u64::from_le_bytes(slice[20..28].try_into().ok()?);
    let nh_pos_u64 = 32u64.saturating_add(next_header_offset);

    if next_header_offset > 0 && nh_pos_u64 < slice.len() as u64 {
        let nh_pos = nh_pos_u64 as usize;
        let nh_end = if next_header_size > 0 {
            nh_pos
                .saturating_add(next_header_size.min(slice.len() as u64) as usize)
                .min(slice.len())
        } else {
            slice.len()
        };
        let header_has_aes = contains_subslice(&slice[nh_pos..nh_end], &[0x06, 0xF1, 0x07, 0x01]);
        if matches!(slice[nh_pos], 0x01 | 0x17) && header_has_aes {
            return Some(std::borrow::Cow::Borrowed(&slice[32..nh_pos]));
        }
        return None;
    }

    if contains_subslice(&slice[32..], &[0x06, 0xF1, 0x07, 0x01]) {
        return Some(std::borrow::Cow::Borrowed(&slice[32..]));
    }

    None
}

fn read_rar5_vint(slice: &[u8], mut pos: usize) -> Option<(u64, usize)> {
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

fn extract_rar_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if slice.starts_with(b"Rar!\x1A\x07\x00") {
        if slice.len() < 14 {
            return None;
        }
        if slice[9] == 0x73 {
            let flags = u16::from_le_bytes([slice[10], slice[11]]);
            let head_size = usize::from(u16::from_le_bytes([slice[12], slice[13]])).max(7);
            if (flags & 0x0080) != 0 {
                let start = (7 + head_size).min(slice.len());
                let mut end = slice.len();
                if end >= start + 7
                    && slice[end - 7..] == [0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00]
                {
                    end -= 7;
                }
                return (end > start).then(|| std::borrow::Cow::Borrowed(&slice[start..end]));
            }
        }
        let mut pos = 7usize;
        let mut encrypted_data = Vec::new();
        while pos + 7 <= slice.len() {
            let head_type = slice[pos + 2];
            let head_flags = u16::from_le_bytes([slice[pos + 3], slice[pos + 4]]);
            let head_size = usize::from(u16::from_le_bytes([slice[pos + 5], slice[pos + 6]]));
            if head_size < 7 || pos + head_size > slice.len() {
                break;
            }
            let add_size = if (head_flags & 0x8000) != 0 || head_type == 0x74 {
                if pos + 11 <= slice.len() {
                    u32::from_le_bytes(slice[pos + 7..pos + 11].try_into().ok()?) as usize
                } else {
                    0
                }
            } else {
                0
            };
            let data_start = pos + head_size;
            let data_end = if add_size > 0 {
                data_start.saturating_add(add_size).min(slice.len())
            } else {
                slice.len()
            };
            if head_type == 0x74 {
                let is_dir = (head_flags & 0x00E0) == 0x00E0;
                if (head_flags & 0x0004) != 0 {
                    if data_end > data_start {
                        encrypted_data.extend_from_slice(&slice[data_start..data_end]);
                    }
                    if add_size == 0 {
                        break;
                    }
                } else if !is_dir && add_size > 0 {
                    return None;
                }
            }
            pos = pos.saturating_add(head_size).saturating_add(add_size);
        }
        return (!encrypted_data.is_empty()).then_some(std::borrow::Cow::Owned(encrypted_data));
    }

    if slice.starts_with(b"Rar!\x1A\x07\x01\x00") {
        let mut pos = 8usize;
        let mut encrypted_data = Vec::new();
        while pos + 7 <= slice.len() {
            let Some((header_size, h_start)) = read_rar5_vint(slice, pos + 4) else {
                break;
            };
            if header_size == 0 {
                break;
            }
            let header_end = h_start.saturating_add(header_size as usize);
            let Some((header_type, p1)) = read_rar5_vint(slice, h_start) else {
                break;
            };
            let Some((header_flags, mut p2)) = read_rar5_vint(slice, p1) else {
                break;
            };
            if header_type == 4 {
                let start = header_end.min(slice.len());
                return (slice.len() > start).then(|| std::borrow::Cow::Borrowed(&slice[start..]));
            }
            let extra_size = if (header_flags & 0x0001) != 0 {
                let Some((es, next)) = read_rar5_vint(slice, p2) else {
                    break;
                };
                p2 = next;
                es as usize
            } else {
                0
            };
            let data_size = if (header_flags & 0x0002) != 0 {
                let Some((ds, next)) = read_rar5_vint(slice, p2) else {
                    break;
                };
                p2 = next;
                ds as usize
            } else {
                0
            };
            if header_type == 2 {
                let file_flags = read_rar5_vint(slice, p2).map(|(f, _)| f).unwrap_or(0);
                let is_dir = (file_flags & 0x0001) != 0;
                let mut file_encrypted = false;
                if extra_size > 0
                    && header_end <= slice.len()
                    && extra_size <= header_end.saturating_sub(h_start)
                {
                    let mut epos = header_end - extra_size;
                    while epos < header_end {
                        let Some((rec_size, r_start)) = read_rar5_vint(slice, epos) else {
                            break;
                        };
                        if rec_size == 0 {
                            break;
                        }
                        if let Some((rec_type, _)) = read_rar5_vint(slice, r_start) {
                            if rec_type == 1 {
                                file_encrypted = true;
                                break;
                            }
                        }
                        epos = r_start.saturating_add(rec_size as usize);
                    }
                }
                let data_start = header_end.min(slice.len());
                let data_end = if data_size > 0 {
                    data_start.saturating_add(data_size).min(slice.len())
                } else {
                    slice.len()
                };
                if file_encrypted {
                    if data_end > data_start {
                        encrypted_data.extend_from_slice(&slice[data_start..data_end]);
                    }
                    if data_size == 0 {
                        break;
                    }
                } else if !is_dir && data_size > 0 {
                    return None;
                }
            }
            if header_end >= slice.len() {
                break;
            }
            pos = header_end.saturating_add(data_size);
        }
        return (!encrypted_data.is_empty()).then_some(std::borrow::Cow::Owned(encrypted_data));
    }

    None
}

fn is_encrypted_ole2(slice: &[u8]) -> bool {
    if !slice.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return false;
    }
    contains_subslice(slice, b"E\0n\0c\0r\0y\0p\0t\0i\0o\0n\0I\0n\0f\0o")
        || contains_subslice(slice, b"E\0n\0c\0r\0y\0p\0t\0e\0d\0P\0a\0c\0k\0a\0g\0e")
        || contains_subslice(slice, b"EncryptionInfo")
        || contains_subslice(slice, b"EncryptedPackage")
        || contains_subslice(
            slice,
            b"http://schemas.microsoft.com/office/2006/encryption",
        )
        || contains_subslice(slice, b"E\0n\0c\0r\0y\0p\0t\0e\0d\0S\0u\0m\0m\0a\0r\0y")
        || contains_subslice(slice, b"C\0r\0y\0p\0t\0")
        || contains_subslice(slice, &[0x2F, 0x00, 0x36, 0x00])
        || contains_subslice(slice, &[0x2F, 0x00, 0x06, 0x00])
        || contains_subslice(slice, &[0x2F, 0x00, 0x04, 0x01])
}

fn extract_ole2_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !is_encrypted_ole2(slice) || slice.len() <= 512 {
        return None;
    }
    let body = &slice[512..];
    let mut filtered = Vec::new();
    for sector in body.chunks(512) {
        if contains_subslice(sector, b"R\0o\0o\0t\0 \0E\0n\0t\0r\0y")
            || contains_subslice(sector, b"E\0n\0c\0r\0y\0p\0t\0")
            || contains_subslice(sector, b"EncryptionInfo")
            || contains_subslice(sector, b"EncryptedPackage")
            || contains_subslice(sector, b"<encryption")
            || contains_subslice(sector, b"<?xml")
        {
            continue;
        }
        let pad_count = sector.iter().filter(|&&b| b == 0x00 || b == 0xFF).count();
        if pad_count * 10 > sector.len() {
            continue;
        }
        filtered.extend_from_slice(sector);
    }
    if !filtered.is_empty() {
        Some(std::borrow::Cow::Owned(filtered))
    } else {
        Some(std::borrow::Cow::Borrowed(body))
    }
}

fn find_next_zip_sig(slice: &[u8], start: usize) -> Option<usize> {
    if start + 4 > slice.len() {
        return None;
    }
    for (off, w) in slice[start..].windows(4).enumerate() {
        if w == [0x50, 0x4B, 0x03, 0x04]
            || w == [0x50, 0x4B, 0x01, 0x02]
            || w == [0x50, 0x4B, 0x05, 0x06]
            || w == [0x50, 0x4B, 0x07, 0x08]
        {
            return Some(start + off);
        }
    }
    None
}

fn has_winzip_aes_extra(extra: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size = usize::from(u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]));
        if header_id == 0x9901 {
            return true;
        }
        pos = pos.saturating_add(4).saturating_add(data_size);
    }
    contains_subslice(extra, &[0x01, 0x99, 0x07, 0x00])
}

fn inspect_zip_container(slice: &[u8]) -> (bool, Option<std::borrow::Cow<'_, [u8]>>) {
    if !slice.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return (false, None);
    }
    if slice.len() < 30 {
        let flags = u16::from_le_bytes([slice[6], slice[7]]);
        let method = u16::from_le_bytes([slice[8], slice[9]]);
        let enc = (flags & 0x0001) != 0 || (flags & 0x0040) != 0 || method == 99;
        return (enc, None);
    }

    let has_odf_epub_manifest_enc = contains_subslice(slice, b"encryption-data")
        || contains_subslice(slice, b"META-INF/encryption.xml")
        || contains_subslice(slice, b"EncryptedData")
        || contains_subslice(slice, b"xmlenc#");

    let mut pos = 0usize;
    let mut saw_leading_mimetype = false;
    let mut found_encrypted = false;
    let mut found_unencrypted_file = false;
    let mut encrypted_payload = Vec::new();

    while pos + 30 <= slice.len() && slice[pos..].starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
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
        let name_len = usize::from(u16::from_le_bytes([slice[pos + 26], slice[pos + 27]]));
        let extra_len = usize::from(u16::from_le_bytes([slice[pos + 28], slice[pos + 29]]));
        let header_end = pos
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);

        if header_end > slice.len() {
            if (flags & 0x0001) != 0 || (flags & 0x0040) != 0 || method == 99 {
                found_encrypted = true;
            }
            break;
        }

        let name = &slice[pos + 30..pos + 30 + name_len];
        let extra = &slice[pos + 30 + name_len..header_end];
        let is_first_mimetype = pos == 0 && name == b"mimetype" && comp_size <= 128;
        if is_first_mimetype {
            saw_leading_mimetype = true;
        }
        let is_meta_inf_xml = saw_leading_mimetype
            && has_odf_epub_manifest_enc
            && name.starts_with(b"META-INF/")
            && name.ends_with(b".xml");
        let is_dir_name = name.ends_with(b"/");

        let entry_encrypted = (flags & 0x0001) != 0
            || (flags & 0x0040) != 0
            || method == 99
            || has_winzip_aes_extra(extra)
            || (saw_leading_mimetype
                && has_odf_epub_manifest_enc
                && !is_first_mimetype
                && !is_meta_inf_xml
                && !is_dir_name);

        let next_sig = find_next_zip_sig(slice, header_end);
        let data_end = if !entry_encrypted
            && comp_size == 0
            && (uncomp_size == 0 || is_dir_name)
            && (flags & 0x0008) == 0
        {
            header_end
        } else if comp_size > 0 && comp_size < 0xFFFF_FFFF {
            let nominal = header_end.saturating_add(comp_size);
            if nominal <= slice.len()
                && (nominal == slice.len() || slice[nominal..].starts_with(b"PK"))
            {
                nominal
            } else {
                next_sig.unwrap_or_else(|| nominal.min(slice.len()))
            }
        } else {
            next_sig.unwrap_or(slice.len())
        };

        let is_dir = is_dir_name
            || (comp_size == 0
                && uncomp_size == 0
                && data_end == header_end
                && !entry_encrypted);

        if entry_encrypted {
            found_encrypted = true;
            if data_end > header_end {
                encrypted_payload.extend_from_slice(&slice[header_end..data_end]);
            }
        } else if !is_dir && !is_first_mimetype && !is_meta_inf_xml {
            found_unencrypted_file = true;
            break;
        }

        let mut next_pos = data_end;
        if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08]) {
            if slice.get(next_pos + 16..next_pos + 18) == Some(b"PK") {
                next_pos += 16;
            } else if slice.get(next_pos + 12..next_pos + 14) == Some(b"PK") {
                next_pos += 12;
            } else {
                next_pos = find_next_zip_sig(slice, next_pos + 4).unwrap_or(slice.len());
            }
        }
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    if found_encrypted && !found_unencrypted_file {
        (
            true,
            (!encrypted_payload.is_empty()).then_some(std::borrow::Cow::Owned(encrypted_payload)),
        )
    } else {
        (false, None)
    }
}

fn parse_der_header(slice: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *slice.get(pos)?;
    let len_byte = *slice.get(pos + 1)?;
    if (len_byte & 0x80) == 0 {
        Some((tag, usize::from(len_byte), pos + 2))
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 {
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

fn is_encrypted_cms(slice: &[u8]) -> bool {
    let head = &slice[..slice.len().min(96)];
    contains_subslice(
        head,
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03],
    ) || contains_subslice(
        head,
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x04],
    ) || contains_subslice(
        head,
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06],
    ) || contains_subslice(
        head,
        &[
            0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17,
        ],
    )
}

fn extract_cms_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !is_encrypted_cms(slice) {
        return None;
    }
    let id_data_oid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
    if let Some(data_oid_pos) = find_subslice(slice, &id_data_oid) {
        let alg_pos = data_oid_pos + id_data_oid.len();
        if let Some((0x30, alg_len, alg_body_start)) = parse_der_header(slice, alg_pos) {
            let enc_pos = alg_body_start.saturating_add(alg_len);
            if let Some((tag, _enc_len, mut cipher_start)) = parse_der_header(slice, enc_pos) {
                if matches!(tag, 0x80 | 0xA0 | 0x04) {
                    if tag == 0xA0 {
                        if let Some((0x04, _, inner_start)) = parse_der_header(slice, cipher_start)
                        {
                            cipher_start = inner_start;
                        }
                    }
                    if cipher_start < slice.len() {
                        return Some(std::borrow::Cow::Borrowed(&slice[cipher_start..]));
                    }
                }
            }
            if enc_pos < slice.len() {
                return Some(std::borrow::Cow::Borrowed(&slice[enc_pos..]));
            }
        }
    }
    let head = &slice[..slice.len().min(96)];
    let cms_oids: [&[u8]; 4] = [
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03],
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x04],
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06],
        &[
            0x06, 0x0B, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x17,
        ],
    ];
    for oid in cms_oids {
        if let Some(pos) = find_subslice(head, oid) {
            let mut start = pos + oid.len();
            if let Some((tag, _, body_start)) = parse_der_header(slice, start) {
                if matches!(tag, 0xA0 | 0x80 | 0x04) {
                    start = body_start;
                }
            }
            if start < slice.len() {
                return Some(std::borrow::Cow::Borrowed(&slice[start..]));
            }
        }
    }
    None
}

fn extract_age_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !slice.starts_with(b"age-encryption.org/v1\n")
        && !slice.starts_with(b"age-encryption.org/v1\r\n")
    {
        return None;
    }
    let dash_pos = find_subslice(slice, b"\n---")?;
    let after_dash = dash_pos + 4;
    let rel_nl = slice.get(after_dash..)?.iter().position(|&b| b == b'\n')?;
    let body_start = after_dash + rel_nl + 1;
    (body_start < slice.len()).then(|| std::borrow::Cow::Borrowed(&slice[body_start..]))
}

pub fn extract_encrypted_container_payload(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if slice.len() < 10 {
        return None;
    }
    if starts_with_pdf_magic(slice) {
        return extract_pdf_ciphertext(slice);
    }
    match slice[0] {
        0x37 => extract_7z_ciphertext(slice),
        b'R' => extract_rar_ciphertext(slice),
        0xD0 => extract_ole2_ciphertext(slice),
        0x50 => inspect_zip_container(slice).1,
        0x30 => extract_cms_ciphertext(slice),
        b'a' => extract_age_ciphertext(slice),
        _ => None,
    }
}

fn is_valid_gzip_header(slice: &[u8]) -> bool {
    slice.len() >= 10
        && slice[0..2] == [0x1F, 0x8B]
        && slice[2] == 0x08
        && (slice[3] & 0xE0) == 0
        && matches!(slice[8], 0 | 2 | 4)
}

fn is_valid_jpeg_header(slice: &[u8], high_entropy: bool) -> bool {
    if slice.len() < 10 || !slice.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return false;
    }
    let marker = slice[3];
    let valid_marker = matches!(
        marker,
        0xC0..=0xC4 | 0xC9..=0xCB | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE
    );
    if !valid_marker {
        return false;
    }
    if !high_entropy {
        return true;
    }
    let seg_len = u16::from_be_bytes([slice[4], slice[5]]) as usize;
    if seg_len < 2 {
        return false;
    }
    match marker {
        0xE0 => slice.len() >= 11 && (&slice[6..11] == b"JFIF\0" || &slice[6..11] == b"JFXX\0"),
        0xE1 => {
            slice.len() >= 12
                && (&slice[6..12] == b"Exif\0\0" || slice[6..].starts_with(b"http://ns.adobe.com/"))
        }
        0xDB => seg_len >= 67 && matches!(slice[6] & 0xF0, 0x00 | 0x10) && (slice[6] & 0x0F) <= 3,
        0xDD => seg_len == 4,
        0xC0..=0xC4 | 0xC9..=0xCB => seg_len >= 8,
        0xEE => slice.len() >= 11 && &slice[6..11] == b"Adobe",
        _ => (2..=4096).contains(&seg_len),
    }
}

fn is_valid_id3_header(slice: &[u8], high_entropy: bool) -> bool {
    if slice.len() < 10 || !slice.starts_with(b"ID3") {
        return false;
    }
    let version_ok = if high_entropy {
        (2..=4).contains(&slice[3]) && slice[4] <= 9 && (slice[5] & 0x0F) == 0
    } else {
        slice[3] < 0xFF && slice[4] < 0xFF
    };
    version_ok && slice[6..10].iter().all(|&b| (b & 0x80) == 0)
}

fn is_valid_bzip2_header(slice: &[u8]) -> bool {
    slice.len() >= 10
        && slice.starts_with(b"BZh")
        && matches!(slice[3], b'1'..=b'9')
        && (&slice[4..10] == b"1AY&SY" || slice[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90])
}

fn is_valid_ftyp_header(slice: &[u8], high_entropy: bool) -> bool {
    if slice.len() < 12 || &slice[4..8] != b"ftyp" {
        return false;
    }
    let brand_ok = slice[8..12]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b' ' || b == b'-' || b == b'_');
    if !brand_ok {
        return false;
    }
    if !high_entropy {
        return true;
    }
    let box_size = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    (16..=4096).contains(&box_size) && box_size.is_multiple_of(4)
}

fn is_valid_swf_header(slice: &[u8]) -> bool {
    if slice.len() < 12 {
        return false;
    }
    let version = slice[3];
    let file_len = u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
    if !(21..=512 * 1024 * 1024).contains(&file_len) {
        return false;
    }
    if slice.starts_with(b"FWS") {
        (1..=50).contains(&version) && (file_len as usize) >= slice.len()
    } else if slice.starts_with(b"CWS") {
        (6..=50).contains(&version)
            && (slice[8] & 0x0F) == 0x08
            && (slice[8] >> 4) <= 7
            && u16::from_be_bytes([slice[8], slice[9]]).is_multiple_of(31)
    } else if slice.starts_with(b"ZWS") {
        slice.len() >= 17 && (13..=50).contains(&version) && slice[12] == 0x5D
    } else {
        false
    }
}

fn is_valid_marc21(slice: &[u8]) -> bool {
    slice.len() >= 24
        && &slice[20..24] == b"4500"
        && slice[..5].iter().all(|b| b.is_ascii_digit())
        && slice[12..17].iter().all(|b| b.is_ascii_digit())
        && slice[..2048.min(slice.len())].contains(&0x1E)
}

fn has_unencrypted_magic_header(slice: &[u8], entropy: f64, effective_threshold: f64) -> bool {
    if slice.len() < 10 {
        return false;
    }
    let high_entropy = entropy >= effective_threshold && (slice.len() >= 16 || entropy >= 4.0);

    if starts_with_pdf_magic(slice) {
        return extract_pdf_ciphertext(slice).is_none();
    }
    if slice.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return true;
    }
    if is_valid_jpeg_header(slice, high_entropy) {
        return true;
    }
    if slice.starts_with(b"GIF87a") || slice.starts_with(b"GIF89a") {
        return true;
    }
    if is_valid_ftyp_header(slice, high_entropy) {
        return true;
    }
    if is_valid_id3_header(slice, high_entropy)
        || (slice.starts_with(&[0xFF, 0xFB]) && !high_entropy)
    {
        return true;
    }
    if slice.starts_with(b"RIFF") {
        return true;
    }
    if slice.starts_with(&[0x1F, 0x8B]) && (!high_entropy || is_valid_gzip_header(slice)) {
        return true;
    }
    if is_valid_bzip2_header(slice) {
        return true;
    }
    if slice.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return true;
    }
    if slice.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return true;
    }
    if slice.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return extract_7z_ciphertext(slice).is_none();
    }
    if slice.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        let (is_encrypted_zip, _) = inspect_zip_container(slice);
        return !is_encrypted_zip;
    }
    if slice.starts_with(b"Rar!\x1A\x07\x00") || slice.starts_with(b"Rar!\x1A\x07\x01\x00") {
        return extract_rar_ciphertext(slice).is_none();
    }
    if slice.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return !is_encrypted_ole2(slice);
    }
    if is_encrypted_cms(slice) {
        return false;
    }
    if is_valid_marc21(slice) && !high_entropy {
        return true;
    }

    // Additional binary/archive/executable/media magic signatures matching s3nomi mimetype detection
    if slice.starts_with(b"\x7FELF")
        && matches!(slice[4], 1 | 2)
        && matches!(slice[5], 1 | 2)
        && slice[6] == 1
    {
        return true;
    }
    if slice.starts_with(b"MZ")
        && (!high_entropy || u16::from_le_bytes([slice[2], slice[3]]) <= 512)
        && slice.len() >= 64
    {
        let pe_off = u32::from_le_bytes([slice[60], slice[61], slice[62], slice[63]]) as usize;
        if (slice.get(pe_off..pe_off + 4) == Some(b"PE\0\0"))
            || contains_subslice(&slice[..slice.len().min(256)], b"This program")
        {
            return true;
        }
    }
    if slice.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || slice.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || slice.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || slice.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
        || slice.starts_with(b"\0asm\x01\x00\x00\x00")
        || slice.starts_with(b"SQLite format 3\0")
        || slice.starts_with(b"OggS")
        || slice.starts_with(b"fLaC")
        || slice.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
        || slice.starts_with(b"\x00\x00\x00\x0cJXL\x20\x0d\x0a\x87\x0a")
        || (slice.starts_with(b"BM") && (!high_entropy || slice[6..10] == [0, 0, 0, 0]))
        || is_valid_swf_header(slice)
        || (slice.len() >= 262 && &slice[257..262] == b"ustar")
    {
        return true;
    }

    false
}

fn calculate_entropy_slice(slice: &[u8]) -> f64 {
    if slice.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in slice {
        counts[b as usize] += 1;
    }
    let total = slice.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / total;
            entropy -= p * p.log2();
        }
    }
    entropy
}

impl S3nomiPayload {
    /// Create a new payload from raw bytes.
    #[frb(sync)]
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: Zeroizing::new(data),
            encrypted: false,
            envelope_encrypted: false,
        }
    }

    /// Create a new payload initialized with pseudo-random high-entropy bytes of specified length.
    #[frb(sync)]
    pub fn random_bytes(len: usize) -> Result<Self, String> {
        if len > 100 * 1024 * 1024 {
            return Err("Requested buffer exceeds maximum permitted allocation of 100 MB".to_string());
        }
        let mut buf = vec![0u8; len];
        getrandom::getrandom(&mut buf).map_err(|e| format!("Failed to generate random bytes: {e}"))?;
        Ok(Self {
            data: Zeroizing::new(buf),
            encrypted: true,
            envelope_encrypted: false,
        })
    }

    /// Return the length in bytes of the payload without moving data across the bridge.
    #[frb(sync)]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Check if the payload is empty.
    #[frb(sync)]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Computes the size-scaled effective Shannon entropy threshold (in bits/byte)
    /// matching `s3nomi::gateway::inspection::check_payload_security_status`.
    #[frb(ignore)]
    pub fn effective_entropy_threshold(eval_len: usize) -> f64 {
        if eval_len < 10 {
            7.9
        } else if eval_len < 256 {
            (eval_len as f64).log2() * 0.82
        } else if eval_len < 512 {
            6.6
        } else if eval_len < 1024 {
            7.1
        } else if eval_len < 2048 {
            7.5
        } else if eval_len < 4096 {
            7.75
        } else if eval_len < 8192 {
            7.85
        } else {
            7.9
        }
    }

    #[frb(ignore)]
    fn inspection_slice(&self) -> &[u8] {
        &self.data[..self.data.len().min(MAX_INSPECTION_BYTES)]
    }

    /// Calculates Shannon entropy of the payload in bits/byte,
    /// matching `s3nomi::gateway::inspection::calculate_content_entropy`.
    #[frb(sync)]
    pub fn compute_entropy(&self) -> f64 {
        let bytes = self.inspection_slice();
        if bytes.is_empty() {
            return 0.0;
        }

        if let Some(payload) = extract_encrypted_container_payload(bytes) {
            return calculate_entropy_slice(&payload);
        }

        // Inspection buffer strategy matching s3nomi/src/gateway/inspection.rs:
        // Skip first 512 bytes if >= 768 bytes (to ignore any headers).
        let slice = if bytes.len() >= 768 {
            &bytes[512..]
        } else {
            bytes
        };

        calculate_entropy_slice(slice)
    }

    #[frb(ignore)]
    pub fn is_entropy_valid_for_entropy(&self, entropy: f64) -> bool {
        let bytes = self.inspection_slice();
        if bytes.len() < 10 {
            return false;
        }

        let extracted_payload = extract_encrypted_container_payload(bytes);
        let eval_len = if let Some(ref payload) = extracted_payload {
            if payload.len() < 10 {
                return false;
            }
            payload.len()
        } else if bytes.len() < 768 {
            bytes.len()
        } else {
            bytes.len() - 512
        };

        let effective_threshold = Self::effective_entropy_threshold(eval_len);
        if has_unencrypted_magic_header(bytes, entropy, effective_threshold) {
            return false;
        }

        let ascii_check_slice = extracted_payload.as_deref().unwrap_or(bytes);
        if ascii_check_slice.len() < 256
            && ascii_check_slice
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            return false;
        }

        entropy >= effective_threshold
    }

    /// Returns whether this payload satisfies S3nomi's zero-knowledge encryption and entropy inspection rules.
    #[frb(sync)]
    pub fn is_entropy_valid(&self) -> bool {
        let bytes = self.inspection_slice();
        if bytes.len() < 10 {
            return false;
        }

        let extracted_payload = extract_encrypted_container_payload(bytes);
        let eval_len = if let Some(ref payload) = extracted_payload {
            if payload.len() < 10 {
                return false;
            }
            payload.len()
        } else if bytes.len() < 768 {
            bytes.len()
        } else {
            bytes.len() - 512
        };

        let effective_threshold = Self::effective_entropy_threshold(eval_len);
        let entropy = if let Some(ref payload) = extracted_payload {
            calculate_entropy_slice(payload)
        } else if bytes.len() < 768 {
            calculate_entropy_slice(bytes)
        } else {
            calculate_entropy_slice(&bytes[512..])
        };

        if has_unencrypted_magic_header(bytes, entropy, effective_threshold) {
            return false;
        }

        let ascii_check_slice = extracted_payload.as_deref().unwrap_or(bytes);
        if ascii_check_slice.len() < 256
            && ascii_check_slice
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        {
            return false;
        }

        entropy >= effective_threshold
    }

    /// Computes BLAKE3 cryptographic hash of the payload in hex format.
    #[frb(sync)]
    pub fn blake3_digest(&self) -> String {
        blake3::hash(&self.data).to_hex().to_string()
    }

    #[frb(ignore)]
    pub fn derive_argon2id_key(key_material: &[u8], salt: &[u8; 16]) -> [u8; 32] {
        const ARGON2ID_PARAMS: argon2::Params = match argon2::Params::new(4096, 2, 1, Some(32)) {
            Ok(params) => params,
            Err(_) => panic!("Invalid compile-time Argon2id parameters"),
        };
        let argon2 = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            ARGON2ID_PARAMS,
        );
        let mut derived = [0u8; 32];
        argon2
            .hash_password_into(key_material, salt, &mut derived)
            .expect("Argon2id key derivation with 16-byte salt and 32-byte output is infallible");
        derived
    }

    /// Derives a per-payload 256-bit AEAD subkey from a 256-bit Argon2id-stretched
    /// vault master key and a 16-byte CSPRNG envelope salt using BLAKE3 in keyed PRF mode.
    #[frb(ignore)]
    pub fn derive_payload_key(master_key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
        const SUBKEY_DOMAIN: &[u8] = b"s3nomi-v2-envelope-subkey:";
        let mut hasher = blake3::Hasher::new_keyed(master_key);
        hasher.update(SUBKEY_DOMAIN);
        hasher.update(salt);
        *hasher.finalize().as_bytes()
    }

    /// Generates a cryptographically secure 128-bit (16-byte) Argon2id salt using CSPRNG.
    #[frb(ignore)]
    pub fn generate_salt() -> Result<[u8; 16], String> {
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt)
            .map_err(|e| format!("Failed to generate CSPRNG salt: {e}"))?;
        Ok(salt)
    }

    /// Derives a per-payload 256-bit AEAD key from a passphrase and 16-byte salt
    /// (Argon2id passphrase stretching into a 256-bit master key + keyed BLAKE3 per-salt subkey).
    #[frb(ignore)]
    pub fn derive_key_with_salt(passphrase: &str, salt: [u8; 16]) -> Result<[u8; 32], String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let master_key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        Ok(Self::derive_payload_key(&master_key, &salt))
    }

    /// Derives a cryptographically secure 256-bit vault key from a passphrase using Argon2id.
    #[frb(sync)]
    pub fn derive_key_from_passphrase(passphrase: &str) -> [u8; 32] {
        const MASTER_SALT: &[u8; 16] = b"s3nomi-v2-master";
        Self::derive_argon2id_key(passphrase.as_bytes(), MASTER_SALT)
    }

    /// Generates a cryptographically secure 96-bit (12-byte) nonce using CSPRNG.
    #[frb(sync)]
    pub fn generate_nonce() -> Result<[u8; 12], String> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("Failed to generate CSPRNG nonce: {e}"))?;
        Ok(nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 in-place encryption using a key derived
    /// from the vault passphrase and a fresh CSPRNG nonce.
    /// Returns the 12-byte nonce (which must be stored alongside the ciphertext),
    /// and securely zeroizes the derived key in memory.
    #[frb(sync)]
    pub fn encrypt_with_passphrase(&mut self, passphrase: &str) -> Result<[u8; 12], String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        let nonce = Self::generate_nonce()?;
        self.encrypt_chacha20(*key, nonce)?;
        Ok(nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 in-place decryption using a key derived
    /// from the vault passphrase and the specified 12-byte nonce, securely zeroizing the key.
    #[frb(sync)]
    pub fn decrypt_with_passphrase(&mut self, passphrase: &str, nonce: [u8; 12]) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        self.decrypt_chacha20(*key, nonce)
    }

    /// Performs in-place zero-knowledge ChaCha20-Poly1305 encryption on the buffer.
    /// Appends the 16-byte Poly1305 MAC tag to the payload.
    #[frb(sync)]
    pub fn encrypt_chacha20(&mut self, mut key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        self.data.reserve_exact(ENVELOPE_TAG_LEN);
        let tag = cipher
            .encrypt_in_place_detached(nonce, b"", &mut *self.data)
            .map_err(|e| format!("Encryption failure: {e}"))?;
        self.data.extend_from_slice(tag.as_slice());

        self.encrypted = true;
        Ok(())
    }

    /// Performs in-place ChaCha20-Poly1305 decryption on the buffer.
    #[frb(sync)]
    pub fn decrypt_chacha20(&mut self, mut key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        if self.data.len() < ENVELOPE_TAG_LEN {
            key.zeroize();
            return Err("Decryption failure: ciphertext too short".to_string());
        }
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        let tag_offset = self.data.len() - ENVELOPE_TAG_LEN;
        let tag = chacha20poly1305::Tag::clone_from_slice(&self.data[tag_offset..]);
        cipher
            .decrypt_in_place_detached(nonce, b"", &mut self.data[..tag_offset], &tag)
            .map_err(|e| format!("Decryption failure: {e}"))?;
        self.data[tag_offset..].zeroize();
        self.data.truncate(tag_offset);

        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Slices a chunk out of the buffer, returning a new opaque S3nomiPayload
    /// without serializing or copying bytes over the Dart bridge.
    #[frb(sync)]
    pub fn slice_chunk(&self, offset: usize, length: usize) -> Result<S3nomiPayload, String> {
        if offset > self.data.len() {
            return Err(format!(
                "Offset {offset} is out of bounds (len: {})",
                self.data.len()
            ));
        }
        let end = offset.saturating_add(length).min(self.data.len());
        Ok(S3nomiPayload {
            data: Zeroizing::new(self.data[offset..end].to_vec()),
            encrypted: self.encrypted,
            envelope_encrypted: false,
        })
    }

    /// Encrypts a plaintext slice into a single pre-sized envelope `Vec<u8>`
    /// (`[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]`)
    /// using `AeadInPlace::encrypt_in_place_detached` with zero intermediate heap allocations.
    #[frb(ignore)]
    pub fn encrypt_slice_to_envelope_with_key(
        plaintext: &[u8],
        mut key: [u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let total_len = plaintext
            .len()
            .checked_add(ENVELOPE_OVERHEAD_LEN)
            .ok_or_else(|| {
                key.zeroize();
                "Payload size overflow".to_string()
            })?;
        let salt = match Self::generate_salt() {
            Ok(s) => s,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let nonce = match Self::generate_nonce() {
            Ok(n) => n,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let payload_key = Zeroizing::new(Self::derive_payload_key(&key, &salt));
        key.zeroize();

        let mut envelope = Zeroizing::new(Vec::with_capacity(total_len));
        envelope.extend_from_slice(&salt);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(plaintext);

        let cipher = ChaCha20Poly1305::new((&*payload_key).into());
        let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);
        let tag = cipher
            .encrypt_in_place_detached(nonce_ref, b"", &mut envelope[ENVELOPE_HEADER_LEN..])
            .map_err(|e| format!("Encryption failure: {e}"))?;
        envelope.extend_from_slice(tag.as_slice());
        Ok(envelope)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 envelope encryption using a 256-bit master key
    /// with a fresh 16-byte CSPRNG salt (keyed BLAKE3 per-payload subkey) and 12-byte CSPRNG nonce
    /// prepended to the ciphertext:
    /// `[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]` (44-byte overhead).
    ///
    /// If `self.data` already has reserved capacity for the 44-byte envelope overhead (e.g. from
    /// `S3nomiPayload::from_file`), encrypts and shifts the buffer completely in-place with zero
    /// additional heap allocations. Otherwise, allocates a single pre-sized `Vec<u8>` and encrypts
    /// in-place via `AeadInPlace::encrypt_in_place_detached`.
    #[frb(sync)]
    pub fn encrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), String> {
        if self.envelope_encrypted {
            key.zeroize();
            return Ok(());
        }
        let plaintext_len = self.data.len();
        let total_len = plaintext_len
            .checked_add(ENVELOPE_OVERHEAD_LEN)
            .ok_or_else(|| {
                key.zeroize();
                "Payload size overflow".to_string()
            })?;

        if self.data.capacity() >= total_len {
            let salt = match Self::generate_salt() {
                Ok(s) => s,
                Err(e) => {
                    key.zeroize();
                    return Err(e);
                }
            };
            let nonce = match Self::generate_nonce() {
                Ok(n) => n,
                Err(e) => {
                    key.zeroize();
                    return Err(e);
                }
            };
            let payload_key = Zeroizing::new(Self::derive_payload_key(&key, &salt));
            key.zeroize();

            let cipher = ChaCha20Poly1305::new((&*payload_key).into());
            let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);
            let tag = cipher
                .encrypt_in_place_detached(nonce_ref, b"", &mut self.data[..plaintext_len])
                .map_err(|e| format!("Encryption failure: {e}"))?;

            self.data.resize(total_len, 0);
            self.data.copy_within(0..plaintext_len, ENVELOPE_HEADER_LEN);
            self.data[..ENVELOPE_SALT_LEN].copy_from_slice(&salt);
            self.data[ENVELOPE_SALT_LEN..ENVELOPE_HEADER_LEN].copy_from_slice(&nonce);
            self.data[ENVELOPE_HEADER_LEN + plaintext_len..].copy_from_slice(tag.as_slice());
        } else {
            self.data = Self::encrypt_slice_to_envelope_with_key(&self.data, key)?;
        }

        self.encrypted = true;
        self.envelope_encrypted = true;
        Ok(())
    }

    /// Produces an envelope-encrypted `bytes::Bytes` buffer from a borrowed `&S3nomiPayload`
    /// in a single pre-sized allocation without cloning `self` first.
    #[frb(ignore)]
    pub fn to_envelope_bytes_with_key(&self, mut key: [u8; 32]) -> Result<bytes::Bytes, String> {
        if self.envelope_encrypted {
            key.zeroize();
            return Ok(bytes::Bytes::copy_from_slice(&self.data));
        }
        let mut envelope = Self::encrypt_slice_to_envelope_with_key(&self.data, key)?;
        let vec = std::mem::take(&mut *envelope);
        Ok(bytes::Bytes::from(vec))
    }

    /// Consumes `self`, encrypting in-place if not already envelope-encrypted, and converts
    /// the inner `Vec<u8>` directly into `bytes::Bytes` with zero extra copies.
    #[frb(ignore)]
    pub fn into_envelope_bytes_with_key(
        mut self,
        mut key: [u8; 32],
    ) -> Result<bytes::Bytes, String> {
        if self.envelope_encrypted {
            key.zeroize();
        } else {
            self.encrypt_envelope_with_key(key)?;
        }
        Ok(bytes::Bytes::from(self.into_bytes()))
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 envelope decryption using a 256-bit master key,
    /// extracting the prepended 16-byte salt (keyed BLAKE3 per-payload subkey) and 12-byte nonce from
    /// `[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]`.
    #[frb(sync)]
    pub fn decrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), String> {
        if self.data.len() < ENVELOPE_OVERHEAD_LEN {
            key.zeroize();
            return Err("Payload too short for ChaCha20-Poly1305 envelope".to_string());
        }
        let mut salt = [0u8; ENVELOPE_SALT_LEN];
        salt.copy_from_slice(&self.data[..ENVELOPE_SALT_LEN]);
        let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
        nonce.copy_from_slice(&self.data[ENVELOPE_SALT_LEN..ENVELOPE_HEADER_LEN]);
        let payload_key = Zeroizing::new(Self::derive_payload_key(&key, &salt));
        key.zeroize();

        let tag_offset = self.data.len() - ENVELOPE_TAG_LEN;
        let tag = chacha20poly1305::Tag::clone_from_slice(&self.data[tag_offset..]);
        let cipher = ChaCha20Poly1305::new((&*payload_key).into());
        let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);
        cipher
            .decrypt_in_place_detached(
                nonce_ref,
                b"",
                &mut self.data[ENVELOPE_HEADER_LEN..tag_offset],
                &tag,
            )
            .map_err(|e| format!("Decryption failure: {e}"))?;

        let plaintext_len = tag_offset - ENVELOPE_HEADER_LEN;
        self.data
            .copy_within(ENVELOPE_HEADER_LEN..tag_offset, 0);
        self.data[plaintext_len..].zeroize();
        self.data.truncate(plaintext_len);
        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption using Argon2id key derivation,
    /// prepending a 16-byte CSPRNG salt and 12-byte CSPRNG nonce (`[16B salt || 12B nonce || ciphertext || 16B tag]`).
    #[frb(sync)]
    pub fn encrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        if self.envelope_encrypted {
            return Ok(());
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        self.encrypt_envelope_with_key(*key)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 decryption using Argon2id key derivation,
    /// extracting the prepended 16-byte salt and 12-byte nonce (`[16B salt || 12B nonce || ciphertext || 16B tag]`).
    #[frb(sync)]
    pub fn decrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        if self.data.len() < ENVELOPE_OVERHEAD_LEN {
            return Err("Payload too short for ChaCha20-Poly1305 envelope".to_string());
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        self.decrypt_envelope_with_key(*key)
    }

    #[frb(ignore)]
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    #[frb(ignore)]
    pub fn is_envelope_encrypted(&self) -> bool {
        self.envelope_encrypted
    }

    /// Create a new payload by reading a file directly from the filesystem on the Rust side,
    /// avoiding moving any bytes across the Dart/FFI bridge.
    /// Pre-allocates `file_len + 44` bytes so subsequent in-place envelope encryption
    /// (`[16B salt || 12B nonce || ciphertext || 16B tag]`) requires zero additional allocations.
    #[frb(sync)]
    pub fn from_file(file_path: &str) -> Result<Self, String> {
        let trimmed = file_path.trim();
        if trimmed.is_empty() {
            return Err("File path cannot be empty".to_string());
        }
        if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("Path traversal error: file path cannot contain '..' segments".to_string());
        }
        if trimmed.contains('\0') {
            return Err("Path traversal error: file path cannot contain null bytes".to_string());
        }
        #[cfg(target_arch = "wasm32")]
        {
            return Err(format!(
                "Direct host filesystem path access is not supported in browser environments ({trimmed}); use the browser file picker"
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Read;
            use std::path::{Component, PathBuf};

            const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
            let path = std::path::Path::new(trimmed);

            let mut cur = PathBuf::new();
            let mut comps = path.components().peekable();
            while let Some(comp) = comps.next() {
                let is_last = comps.peek().is_none();
                match comp {
                    Component::Prefix(p) => cur.push(p.as_os_str()),
                    Component::RootDir => cur.push(comp.as_os_str()),
                    Component::CurDir => {
                        if cur.as_os_str().is_empty() {
                            cur.push(".");
                        }
                    }
                    Component::ParentDir => {
                        return Err(
                            "Path traversal error: file path cannot contain '..' segments"
                                .to_string(),
                        );
                    }
                    Component::Normal(part) => {
                        cur.push(part);
                        match std::fs::symlink_metadata(&cur) {
                            Ok(meta) => {
                                if meta.file_type().is_symlink() {
                                    return Err(format!(
                                        "Path traversal error: refusing to follow symlink at '{}'",
                                        cur.display()
                                    ));
                                }
                                if !is_last && !meta.file_type().is_dir() {
                                    return Err(format!(
                                        "File does not exist: {trimmed} (parent '{}' is not a directory)",
                                        cur.display()
                                    ));
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                return Err(format!("File does not exist: {trimmed}"));
                            }
                            Err(e) => {
                                return Err(format!("Failed to read metadata for {trimmed}: {e}"));
                            }
                        }
                    }
                }
            }

            let metadata = match std::fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!("File does not exist: {trimmed}"));
                }
                Err(e) => {
                    return Err(format!("Failed to read metadata for {trimmed}: {e}"));
                }
            };
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "Path traversal error: refusing to follow symlink at '{trimmed}'"
                ));
            }
            if !metadata.is_file() {
                return Err(format!("Path is not a regular file: {trimmed}"));
            }
            if metadata.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                    metadata.len() / (1024 * 1024)
                ));
            }

            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // O_NOFOLLOW rejects symlink swaps at the target; O_NONBLOCK prevents
                // blocking indefinitely if the path is swapped with a FIFO/pipe before fstat.
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) prevents following reparse points/symlinks.
                opts.custom_flags(0x0020_0000);
            }
            let file = opts
                .open(path)
                .map_err(|e| format!("Failed to read file {trimmed}: {e}"))?;

            let fd_meta = file
                .metadata()
                .map_err(|e| format!("Failed to read metadata for {trimmed}: {e}"))?;
            if fd_meta.file_type().is_symlink() {
                return Err(format!(
                    "Path traversal error: refusing to follow symlink at '{trimmed}'"
                ));
            }
            if !fd_meta.is_file() {
                return Err(format!("Path is not a regular file: {trimmed}"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if fd_meta.dev() != metadata.dev() || fd_meta.ino() != metadata.ino() {
                    return Err(format!(
                        "File changed concurrently during open (TOCTOU detected): {trimmed}"
                    ));
                }
            }
            if fd_meta.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                    fd_meta.len() / (1024 * 1024)
                ));
            }

            let file_len = fd_meta.len() as usize;
            let mut data = Vec::with_capacity(file_len.saturating_add(ENVELOPE_OVERHEAD_LEN));
            file.take(MAX_FILE_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(|e| format!("Failed to read file {trimmed}: {e}"))?;
            if (data.len() as u64) > MAX_FILE_BYTES {
                data.zeroize();
                return Err(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                    data.len() / (1024 * 1024)
                ));
            }
            Ok(Self {
                data: Zeroizing::new(data),
                encrypted: false,
                envelope_encrypted: false,
            })
        }
    }

    /// Read-only access to inner data for internal Rust engine usage.
    #[frb(ignore)]
    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    /// Extract raw bytes to Dart only when explicitly needed.
    #[frb(sync)]
    pub fn into_bytes(self) -> Vec<u8> {
        let mut d = self.data;
        std::mem::take(&mut *d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plaintext_entropy_rejection() {
        // Uniform plaintext has 0.0 entropy - S3nomi will reject this
        let low_entropy = vec![b'A'; 2048];
        let payload = S3nomiPayload::new(low_entropy);
        assert_eq!(payload.compute_entropy(), 0.0);
        assert!(!payload.is_entropy_valid());
    }

    #[test]
    fn test_random_bytes_high_entropy() {
        let payload = S3nomiPayload::random_bytes(4096).expect("random bytes");
        assert_eq!(payload.len(), 4096);
        assert!(!payload.is_empty());
        assert!(payload.compute_entropy() >= 7.9);
        assert!(payload.is_entropy_valid());
    }

    #[test]
    fn test_encryption_roundtrip_and_entropy_transformation() {
        let plaintext = b"Plaintext repeated sentence that would fail entropy check if unencrypted!".repeat(50);
        let mut payload = S3nomiPayload::new(plaintext.clone());

        // Initially low entropy
        assert!(payload.compute_entropy() < 7.9);
        assert!(!payload.is_entropy_valid());

        let key = [0x42u8; 32];
        let nonce = [0x19u8; 12];

        // Encrypt in-place
        payload.encrypt_chacha20(key, nonce).expect("encrypt");

        // Encrypted ciphertext must now pass S3nomi's Shannon entropy check
        assert!(payload.is_entropy_valid(), "Entropy was {}", payload.compute_entropy());

        // Decrypt in-place
        payload.decrypt_chacha20(key, nonce).expect("decrypt");
        assert_eq!(payload.into_bytes(), plaintext);
    }

    #[test]
    fn test_slice_chunk() {
        let data = (0..100u8).collect::<Vec<_>>();
        let payload = S3nomiPayload::new(data);

        let chunk1 = payload.slice_chunk(0, 40).expect("slice 1");
        assert_eq!(chunk1.len(), 40);

        let chunk2 = payload.slice_chunk(40, 40).expect("slice 2");
        assert_eq!(chunk2.len(), 40);

        let chunk3 = payload.slice_chunk(80, 50).expect("slice 3 capped at end");
        assert_eq!(chunk3.len(), 20);

        let err = payload.slice_chunk(200, 10);
        assert!(err.is_err());
    }

    #[test]
    fn test_blake3_digest() {
        let payload = S3nomiPayload::new(b"hello world".to_vec());
        let digest = payload.blake3_digest();
        assert_eq!(
            digest,
            "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"
        );
    }

    #[test]
    fn test_empty_payload_edge_cases() {
        let payload = S3nomiPayload::new(vec![]);
        assert_eq!(payload.len(), 0);
        assert!(payload.is_empty());
        assert_eq!(payload.compute_entropy(), 0.0);
        assert!(!payload.is_entropy_valid());

        let zero_random = S3nomiPayload::random_bytes(0).expect("zero len random");
        assert_eq!(zero_random.len(), 0);
        assert!(zero_random.is_empty());
        assert_eq!(zero_random.compute_entropy(), 0.0);
    }

    #[test]
    fn test_small_payload_entropy_branch() {
        // Less than 1024 bytes exercises the &self.data[..] branch
        let small = vec![0x12u8; 100];
        let payload = S3nomiPayload::new(small);
        assert_eq!(payload.len(), 100);
        assert_eq!(payload.compute_entropy(), 0.0);
    }

    #[test]
    fn test_decryption_failure_branch() {
        let mut payload = S3nomiPayload::new(b"secret payload".to_vec());
        let key = [0x55u8; 32];
        let nonce = [0x77u8; 12];
        payload.encrypt_chacha20(key, nonce).expect("encrypt");

        // Attempt decrypt with corrupted key
        let wrong_key = [0x99u8; 32];
        let err = payload.decrypt_chacha20(wrong_key, nonce);
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Decryption failure"));
    }

    #[test]
    fn test_allocation_cap_and_safe_slicing() {
        let excessive = S3nomiPayload::random_bytes(101 * 1024 * 1024);
        assert!(excessive.is_err());
        assert!(excessive.unwrap_err().contains("exceeds maximum"));

        let payload = S3nomiPayload::new(vec![1, 2, 3, 4, 5]);
        // Out of bounds offset
        let oob = payload.slice_chunk(10, 2);
        assert!(oob.is_err());

        // Saturating addition near usize::MAX
        let huge_slice = payload.slice_chunk(2, usize::MAX);
        assert!(huge_slice.is_ok());
        assert_eq!(huge_slice.unwrap().len(), 3);
    }

    #[test]
    fn test_passphrase_encryption_and_csprng_nonce() {
        let plaintext = b"Confidential customer records to be stored zero-knowledge on Autonomi via S3nomi";
        let mut payload = S3nomiPayload::new(plaintext.to_vec());
        let passphrase = "CorrectHorseBatteryStaple!2026";

        // Encrypt using key derived from passphrase + fresh CSPRNG nonce
        let nonce = payload.encrypt_with_passphrase(passphrase).expect("encrypt with passphrase");
        assert_eq!(nonce.len(), 12);
        let ciphertext = payload.into_bytes();
        assert_ne!(ciphertext, plaintext);

        // Recreate payload from ciphertext and decrypt with matching passphrase and nonce
        let mut ciphertext_payload = S3nomiPayload::new(ciphertext);
        ciphertext_payload
            .decrypt_with_passphrase(passphrase, nonce)
            .expect("decrypt with passphrase");
        assert_eq!(ciphertext_payload.into_bytes(), plaintext);
    }

    #[test]
    fn test_passphrase_decryption_failure_with_wrong_passphrase() {
        let mut payload = S3nomiPayload::new(b"Top secret vault data".to_vec());
        let nonce = payload
            .encrypt_with_passphrase("CorrectPassphrase123")
            .expect("encrypt");

        // Attempt decryption with incorrect passphrase
        let err = payload.decrypt_with_passphrase("WrongPassphrase456", nonce);
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Decryption failure"));
    }

    #[test]
    fn test_derive_key_and_nonce_properties() {
        let key1 = S3nomiPayload::derive_key_from_passphrase("VaultPassword");
        let key2 = S3nomiPayload::derive_key_from_passphrase("VaultPassword");
        let key3 = S3nomiPayload::derive_key_from_passphrase("DifferentPassword");
        assert_eq!(key1, key2);
        assert_ne!(key1, key3);

        let salt1 = S3nomiPayload::generate_salt().expect("salt 1");
        let salt2 = S3nomiPayload::generate_salt().expect("salt 2");
        assert_ne!(salt1, salt2, "CSPRNG salts must be uniquely generated");

        // Same passphrase with different 16-byte salts must produce distinct 32-byte keys via Argon2id
        let salted_key_1a = S3nomiPayload::derive_key_with_salt("VaultPassword", salt1).expect("k1a");
        let salted_key_1b = S3nomiPayload::derive_key_with_salt("VaultPassword", salt1).expect("k1b");
        let salted_key_2 = S3nomiPayload::derive_key_with_salt("VaultPassword", salt2).expect("k2");
        let salted_key_3 = S3nomiPayload::derive_key_with_salt("DifferentPassword", salt1).expect("k3");
        assert_eq!(salted_key_1a, salted_key_1b);
        assert_ne!(salted_key_1a, salted_key_2, "Per-payload random salt must diversify derived keys");
        assert_ne!(salted_key_1a, salted_key_3);
        assert!(S3nomiPayload::derive_key_with_salt("   ", salt1).is_err());

        let nonce1 = S3nomiPayload::generate_nonce().expect("nonce 1");
        let nonce2 = S3nomiPayload::generate_nonce().expect("nonce 2");
        assert_ne!(nonce1, nonce2, "CSPRNG nonces must be uniquely generated");
    }

    #[test]
    fn test_envelope_encryption_roundtrip() {
        let plaintext = b"Hello Autonomi zero-knowledge network envelope test!";
        let mut payload = S3nomiPayload::new(plaintext.to_vec());
        let pass = "SecurePassphrase!2026";

        payload.encrypt_envelope(pass).expect("envelope encryption");
        assert!(
            payload.is_entropy_valid(),
            "Envelope-encrypted small payload must satisfy entropy requirement: {}",
            payload.compute_entropy()
        );
        let encrypted = payload.into_bytes();
        // [16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag] = plaintext + 44 bytes
        assert_eq!(encrypted.len(), 16 + 12 + plaintext.len() + 16);

        // Verify envelope wire layout: [16B salt || 12B nonce || ciphertext || 16B tag]
        let salt: [u8; 16] = encrypted[..16].try_into().unwrap();
        let nonce: [u8; 12] = encrypted[16..28].try_into().unwrap();
        let derived_per_payload_key = S3nomiPayload::derive_key_with_salt(pass, salt).unwrap();
        let mut manual_ct = S3nomiPayload::new(encrypted[28..].to_vec());
        manual_ct
            .decrypt_chacha20(derived_per_payload_key, nonce)
            .expect("manual ChaCha20-Poly1305 decrypt with Argon2id salted key must succeed");
        assert_eq!(manual_ct.into_bytes(), plaintext);

        // Encrypting identical plaintext with identical passphrase a second time must produce a
        // distinct 16-byte random salt, distinct 12-byte nonce, distinct Argon2id key, and distinct ciphertext
        let mut second_payload = S3nomiPayload::new(plaintext.to_vec());
        second_payload.encrypt_envelope(pass).expect("second envelope encryption");
        let encrypted2 = second_payload.into_bytes();
        let salt2: [u8; 16] = encrypted2[..16].try_into().unwrap();
        let nonce2: [u8; 12] = encrypted2[16..28].try_into().unwrap();
        assert_ne!(salt, salt2, "Each envelope must have a fresh 16-byte CSPRNG salt");
        assert_ne!(nonce, nonce2, "Each envelope must have a fresh 12-byte CSPRNG nonce");
        assert_ne!(
            derived_per_payload_key,
            S3nomiPayload::derive_key_with_salt(pass, salt2).unwrap()
        );
        assert_ne!(&encrypted[28..], &encrypted2[28..]);

        // 0-byte payload envelope encryption and decryption roundtrip
        let mut empty_payload = S3nomiPayload::new(vec![]);
        empty_payload.encrypt_envelope(pass).expect("empty envelope encryption");
        assert_eq!(empty_payload.len(), 44);
        assert!(empty_payload.is_entropy_valid());
        empty_payload.decrypt_envelope(pass).expect("empty envelope decryption");
        assert!(empty_payload.is_empty());

        // >= 4096-byte payload envelope encryption exercises the direct buffer branch
        let mut large_payload = S3nomiPayload::new(vec![b'X'; 4096]);
        large_payload.encrypt_envelope(pass).expect("large envelope encryption");
        assert_eq!(large_payload.len(), 4096 + 44);
        assert!(large_payload.is_entropy_valid());
        large_payload.decrypt_envelope(pass).expect("large envelope decryption");
        assert_eq!(large_payload.len(), 4096);

        let mut dec_payload = S3nomiPayload::new(encrypted.clone());
        dec_payload.decrypt_envelope(pass).expect("envelope decryption");
        assert_eq!(dec_payload.into_bytes(), plaintext);

        // Wrong passphrase must not corrupt the envelope so a retry with the right passphrase succeeds
        let mut bad_pass_payload = S3nomiPayload::new(encrypted.clone());
        assert!(bad_pass_payload.decrypt_envelope("WrongPassphrase").is_err());
        assert_eq!(bad_pass_payload.get_data(), encrypted.as_slice());
        bad_pass_payload
            .decrypt_envelope(pass)
            .expect("retry envelope decryption after wrong passphrase");
        assert_eq!(bad_pass_payload.into_bytes(), plaintext);

        // Payload too short (< 44 bytes, including legacy 28-byte v1 envelope size) must be rejected
        // with zero legacy v1 fallback
        for short_len in [0usize, 3, 28, 43] {
            let mut too_short = S3nomiPayload::new(vec![0xAAu8; short_len]);
            let err = too_short.decrypt_envelope(pass).unwrap_err();
            assert_eq!(err, "Payload too short for ChaCha20-Poly1305 envelope");
        }

        // Empty or whitespace-only passphrases must be rejected across all passphrase crypto methods
        let mut unenc = S3nomiPayload::new(plaintext.to_vec());
        for empty_pass in ["", "   ", "\t\n"] {
            let err_enc_env = unenc.encrypt_envelope(empty_pass).unwrap_err();
            assert_eq!(
                err_enc_env,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
            assert!(!unenc.is_encrypted());
            assert!(!unenc.is_envelope_encrypted());
            assert_eq!(unenc.get_data(), plaintext);

            let err_enc_pass = unenc.encrypt_with_passphrase(empty_pass).unwrap_err();
            assert_eq!(
                err_enc_pass,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
            assert!(!unenc.is_encrypted());
            assert_eq!(unenc.get_data(), plaintext);

            let mut env_copy = S3nomiPayload::new(encrypted.clone());
            let err_dec_env = env_copy.decrypt_envelope(empty_pass).unwrap_err();
            assert_eq!(
                err_dec_env,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
            assert_eq!(env_copy.get_data(), encrypted.as_slice());

            let err_dec_pass = env_copy
                .decrypt_with_passphrase(empty_pass, [0u8; 12])
                .unwrap_err();
            assert_eq!(
                err_dec_pass,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
        }
    }

    #[test]
    fn test_from_file_and_get_data_branches() {
        // 1. Empty path
        assert!(S3nomiPayload::from_file("   ").is_err());

        // 2. Path traversal '..'
        assert!(S3nomiPayload::from_file("../secret.txt").is_err());
        assert!(S3nomiPayload::from_file("/tmp/../etc/passwd").is_err());

        // 3. Null byte
        assert!(S3nomiPayload::from_file("file\0.txt").is_err());

        // 4. Nonexistent file or directory path
        assert!(S3nomiPayload::from_file("/tmp/nonexistent_file_s3nomi_test_xyz123.bin").is_err());
        let temp_dir = std::env::temp_dir();
        let dir_err = S3nomiPayload::from_file(&temp_dir.to_string_lossy());
        assert!(dir_err.is_err());
        assert!(dir_err.unwrap_err().contains("not a regular file"));

        // 5. Valid file (including filename with '..' that is not a parent dir segment)
        let test_file = temp_dir.join("s3nomi_zero_copy..test.txt");
        let content = b"Zero copy FFI payload test data 2026!";
        std::fs::write(&test_file, content).expect("write test file");

        let payload = S3nomiPayload::from_file(&test_file.to_string_lossy()).expect("from_file");
        assert_eq!(payload.len(), content.len());
        assert_eq!(payload.get_data(), content);
        assert!(!payload.is_encrypted());
        assert_eq!(payload.into_bytes(), content.to_vec());

        // 6. Symlinked file and symlinked parent directory must be rejected
        #[cfg(unix)]
        {
            let link_file = temp_dir.join("s3nomi_zero_copy_symlink_file.txt");
            let _ = std::fs::remove_file(&link_file);
            std::os::unix::fs::symlink(&test_file, &link_file).expect("create file symlink");
            let link_err = S3nomiPayload::from_file(&link_file.to_string_lossy())
                .expect_err("symlinked file must be rejected");
            assert!(
                link_err.contains("refusing to follow symlink"),
                "Unexpected symlink error: {link_err}"
            );
            let _ = std::fs::remove_file(&link_file);

            let real_dir = temp_dir.join("s3nomi_real_dir_for_symlink_test");
            let _ = std::fs::remove_dir_all(&real_dir);
            std::fs::create_dir_all(&real_dir).expect("create real_dir");
            let nested_file = real_dir.join("nested.bin");
            std::fs::write(&nested_file, content).expect("write nested_file");
            let link_dir = temp_dir.join("s3nomi_symlink_dir_test");
            let _ = std::fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create dir symlink");
            let via_dir_link = link_dir.join("nested.bin");
            let dir_link_err = S3nomiPayload::from_file(&via_dir_link.to_string_lossy())
                .expect_err("file inside symlinked parent directory must be rejected");
            assert!(
                dir_link_err.contains("refusing to follow symlink"),
                "Unexpected dir symlink error: {dir_link_err}"
            );
            let _ = std::fs::remove_file(&link_dir);
            let _ = std::fs::remove_dir_all(&real_dir);
        }

        let _ = std::fs::remove_file(&test_file);
    }

    #[test]
    fn test_small_encrypted_envelopes_vs_unencrypted_ascii_plaintexts() {
        let pass = "VaultPassphrase!2026";
        let master_key = S3nomiPayload::derive_key_from_passphrase(pass);

        // 1. 1..=35 byte plaintexts encrypted via encrypt_envelope_with_key / encrypt_envelope
        //    (45..=79 bytes with 16-byte Argon2id salt + 12-byte nonce + 16-byte tag) must compute
        //    real Shannon entropy (> 0.0 and < 7.9, without synthetic BLAKE3 XOF inflation)
        //    and pass is_entropy_valid().
        for pt_len in 1..=35usize {
            let plaintext: Vec<u8> = (0..pt_len)
                .map(|i| b'a' + (i % 26) as u8)
                .collect();
            let mut payload = S3nomiPayload::new(plaintext.clone());
            assert!(!payload.is_encrypted());
            assert!(!payload.is_entropy_valid(), "Unencrypted {pt_len}B plaintext must be rejected");

            payload.encrypt_envelope_with_key(master_key).expect("encrypt_envelope_with_key");
            assert!(payload.is_encrypted());
            assert!(payload.is_envelope_encrypted());
            assert_eq!(payload.len(), pt_len + 44);
            assert!((45..=79).contains(&payload.len()));
            let entropy = payload.compute_entropy();
            let threshold = S3nomiPayload::effective_entropy_threshold(payload.len());
            assert!(
                entropy >= threshold && entropy < 7.9,
                "Encrypted {pt_len}B envelope (len {}) entropy {entropy} must be in [{threshold}, 7.9)",
                payload.len()
            );
            assert!(
                payload.is_entropy_valid(),
                "Encrypted {pt_len}B envelope (len {}) must pass is_entropy_valid()",
                payload.len()
            );
        }

        // 2. 70..=500 byte (and up to 4095 byte) unencrypted ASCII plaintexts with 19+ distinct
        //    characters (slice entropy >= 4.2) must NOT be inflated by BLAKE3 XOF and must be rejected.
        let sample_sentence =
            b"The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA.\n";
        for target_len in [70usize, 85, 128, 255, 256, 384, 500, 1024, 2048, 4000] {
            let ascii_plaintext: Vec<u8> = sample_sentence
                .iter()
                .copied()
                .cycle()
                .take(target_len)
                .collect();
            let payload = S3nomiPayload::new(ascii_plaintext);
            let entropy = payload.compute_entropy();
            assert!(
                entropy >= 4.2 && entropy < 6.0,
                "Unencrypted {target_len}B ASCII text must report real entropy (got {entropy})"
            );
            assert!(
                !payload.is_entropy_valid(),
                "Unencrypted {target_len}B ASCII text must fail is_entropy_valid()"
            );
        }

        // 3. Printable-ASCII-only buffer < 256 bytes using all 95 printable ASCII characters
        //    (raw entropy log2(95) ~= 6.57 > log2(95)*0.82 ~= 5.39) must still be rejected as plaintext.
        let all_printable_ascii: Vec<u8> = (0x20u8..=0x7Eu8).collect();
        let ascii_95 = S3nomiPayload::new(all_printable_ascii);
        assert!(ascii_95.compute_entropy() > 6.5);
        assert!(!ascii_95.is_entropy_valid());
    }

    #[test]
    fn test_magic_headers_size_scaled_thresholds_and_skip_header_boundary() {
        // 1. Verify effective_entropy_threshold across all s3nomi size tiers
        assert_eq!(S3nomiPayload::effective_entropy_threshold(0), 7.9);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(9), 7.9);
        assert!((S3nomiPayload::effective_entropy_threshold(64) - 6.0 * 0.82).abs() < 1e-9);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(256), 6.6);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(511), 6.6);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(512), 7.1);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(1023), 7.1);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(1024), 7.5);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(2047), 7.5);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(2048), 7.75);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(4095), 7.75);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(4096), 7.85);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(8191), 7.85);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(8192), 7.9);

        // 2. Verify 512-byte skip boundary at 768 bytes
        //    A 768-byte buffer with 512 zero bytes followed by 256 distinct bytes (0..=255)
        //    must skip the first 512 bytes and compute entropy 8.0 on the trailing 256 bytes.
        let mut header_plus_cipher = vec![0u8; 512];
        header_plus_cipher.extend(0u8..=255u8);
        assert_eq!(header_plus_cipher.len(), 768);
        let boundary_payload = S3nomiPayload::new(header_plus_cipher);
        assert!((boundary_payload.compute_entropy() - 8.0).abs() < 1e-9);
        assert!(boundary_payload.is_entropy_valid());

        // At 767 bytes (< 768), the 512 zero bytes are NOT skipped, so entropy is low.
        let mut below_boundary = vec![0u8; 512];
        below_boundary.extend(0u8..255u8);
        assert_eq!(below_boundary.len(), 767);
        let below_payload = S3nomiPayload::new(below_boundary);
        assert!(below_payload.compute_entropy() < 4.0);
        assert!(!below_payload.is_entropy_valid());

        // 3. Unencrypted magic headers followed by high-entropy bytes must be rejected until encrypted
        let high_entropy_tail: Vec<u8> = (0..1024usize).map(|i| (i & 0xFF) as u8).collect();
        let magic_key = S3nomiPayload::derive_key_from_passphrase("MagicEncryptPass!2026");
        let magic_prefixes: &[&[u8]] = &[
            b"%PDF-1.7\n",
            b"\xEF\xBB\xBF\n%PDF-1.7\n",
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00],
            &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'],
            b"GIF87a\x01\x00\x01\x00",
            b"GIF89a\x01\x00\x01\x00",
            b"RIFF\x24\x00\x00\x00WAVE",
            b"ID3\x04\x00\x00\x00\x00\x00\x00",
            &[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03],
            b"BZh91AY&SY",
            &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00],
            &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0x00, 0x00],
            &[0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00],
            b"\x00\x00\x00\x18ftypmp42",
        ];

        for prefix in magic_prefixes {
            let mut buf = prefix.to_vec();
            buf.extend_from_slice(&high_entropy_tail);
            let mut magic_payload = S3nomiPayload::new(buf);
            assert!(
                !magic_payload.is_entropy_valid(),
                "Unencrypted magic header {:?} must be rejected by is_entropy_valid()",
                &prefix[..prefix.len().min(8)]
            );
            magic_payload
                .encrypt_envelope_with_key(magic_key)
                .expect("encrypt magic payload");
            assert!(
                magic_payload.is_entropy_valid(),
                "Encrypted magic payload must be accepted by is_entropy_valid()"
            );
        }
    }

    #[test]
    fn test_encrypt_and_decrypt_envelope_with_prederived_key() {
        let key = S3nomiPayload::derive_key_from_passphrase("WorkerIsolateVaultKey!2026");
        let plaintext = b"Secret file uploaded by worker isolate using pre-derived 32-byte key".to_vec();
        let mut payload = S3nomiPayload::new(plaintext.clone());

        payload
            .encrypt_envelope_with_key(key)
            .expect("encrypt_envelope_with_key should succeed");
        assert!(payload.is_envelope_encrypted());
        assert_eq!(payload.len(), plaintext.len() + 44);

        // Idempotent when already envelope-encrypted
        let encrypted_snapshot = payload.data.clone();
        payload
            .encrypt_envelope_with_key(key)
            .expect("idempotent encrypt_envelope_with_key");
        assert_eq!(payload.data, encrypted_snapshot);

        // Wrong key fails authentication and preserves 16-byte salt + 12-byte nonce prefix
        let wrong_key = S3nomiPayload::derive_key_from_passphrase("WrongVaultKey!2026");
        assert!(payload.decrypt_envelope_with_key(wrong_key).is_err());
        assert_eq!(payload.data, encrypted_snapshot);

        // Matching pre-derived key decrypts back to exact plaintext
        payload
            .decrypt_envelope_with_key(key)
            .expect("decrypt_envelope_with_key should succeed");
        assert_eq!(payload.into_bytes(), plaintext);

        // Short buffers (< 44 bytes, including 28-byte legacy v1 size) fail cleanly
        for short_len in [3usize, 28, 43] {
            let mut short = S3nomiPayload::new(vec![1u8; short_len]);
            assert!(short.decrypt_envelope_with_key(key).is_err());
        }
    }

    #[test]
    fn test_single_allocation_in_place_envelope_and_zero_copy_bytes_pipeline() {
        let key = S3nomiPayload::derive_key_from_passphrase("ZeroCopyPipelineKey!2026");
        let plaintext: Vec<u8> = (0..8192usize)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
            .collect();

        // 1. S3nomiPayload::from_file pre-allocates file_len + ENVELOPE_OVERHEAD_LEN (44) bytes.
        //    In-place envelope encryption + into_envelope_bytes_with_key preserves the exact
        //    heap buffer pointer from disk read all the way into `bytes::Bytes`.
        let temp_file = std::env::temp_dir().join(format!(
            "s3nomi_zero_copy_alloc_{}.bin",
            std::process::id()
        ));
        std::fs::write(&temp_file, &plaintext).expect("write temp file");

        let file_payload = S3nomiPayload::from_file(&temp_file.to_string_lossy())
            .expect("from_file should succeed");
        assert_eq!(file_payload.len(), plaintext.len());
        assert_eq!(
            file_payload.data.capacity(),
            plaintext.len() + ENVELOPE_OVERHEAD_LEN
        );
        let initial_ptr = file_payload.get_data().as_ptr();

        let bytes_out = file_payload
            .into_envelope_bytes_with_key(key)
            .expect("into_envelope_bytes_with_key should succeed");
        assert_eq!(bytes_out.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(
            bytes_out.as_ptr(),
            initial_ptr,
            "In-place envelope encryption and Bytes conversion must preserve the exact heap allocation pointer"
        );

        let mut verify_file_env = S3nomiPayload::new(bytes_out.to_vec());
        verify_file_env
            .decrypt_envelope_with_key(key)
            .expect("decrypt in-place file envelope");
        assert_eq!(verify_file_env.get_data(), plaintext.as_slice());

        // 2. Also verify `encrypt_envelope_with_key` directly on a `from_file` payload preserves pointer
        let mut file_payload2 = S3nomiPayload::from_file(&temp_file.to_string_lossy())
            .expect("from_file 2");
        let ptr2 = file_payload2.get_data().as_ptr();
        file_payload2
            .encrypt_envelope_with_key(key)
            .expect("in-place encrypt_envelope_with_key");
        assert_eq!(file_payload2.get_data().as_ptr(), ptr2);
        // Calling into_envelope_bytes_with_key on an already-envelope-encrypted payload preserves pointer
        let bytes_out2 = file_payload2
            .into_envelope_bytes_with_key(key)
            .expect("into_envelope_bytes_with_key on already-encrypted payload");
        assert_eq!(bytes_out2.as_ptr(), ptr2);
        let _ = std::fs::remove_file(&temp_file);

        // 3. `encrypt_slice_to_envelope_with_key` and `to_envelope_bytes_with_key` allocate a single
        //    pre-sized Vec<u8> of exact capacity `plaintext.len() + 44` without cloning S3nomiPayload.
        let slice_env = S3nomiPayload::encrypt_slice_to_envelope_with_key(&plaintext, key)
            .expect("encrypt_slice_to_envelope_with_key");
        assert_eq!(slice_env.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(
            slice_env.capacity(),
            plaintext.len() + ENVELOPE_OVERHEAD_LEN
        );

        let borrowed_payload = S3nomiPayload::new(plaintext.clone());
        let borrowed_bytes = borrowed_payload
            .to_envelope_bytes_with_key(key)
            .expect("to_envelope_bytes_with_key on unencrypted payload");
        assert_eq!(borrowed_bytes.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        assert!(!borrowed_payload.is_envelope_encrypted());

        let mut verify_borrowed = S3nomiPayload::new(borrowed_bytes.to_vec());
        let decrypt_ptr = verify_borrowed.get_data().as_ptr();
        // Wrong key fails authentication in-place without reallocating or mutating the buffer
        let wrong_key = S3nomiPayload::derive_key_from_passphrase("WrongKey!2026");
        assert!(verify_borrowed.decrypt_envelope_with_key(wrong_key).is_err());
        assert_eq!(verify_borrowed.get_data().as_ptr(), decrypt_ptr);
        assert_eq!(verify_borrowed.get_data(), &borrowed_bytes[..]);

        verify_borrowed
            .decrypt_envelope_with_key(key)
            .expect("decrypt borrowed envelope");
        assert_eq!(verify_borrowed.get_data().as_ptr(), decrypt_ptr);
        assert_eq!(verify_borrowed.get_data(), plaintext.as_slice());

        // `to_envelope_bytes_with_key` on an already-encrypted payload returns exact bytes without double-encrypting
        let mut pre_enc = S3nomiPayload::new(plaintext.clone());
        pre_enc.encrypt_envelope_with_key(key).unwrap();
        let pre_enc_bytes = pre_enc.to_envelope_bytes_with_key(key).unwrap();
        assert_eq!(&pre_enc_bytes[..], pre_enc.get_data());

        // 4. `encrypt_chacha20` reserves exact 16-byte tag capacity (no 2x exponential growth)
        //    and `decrypt_chacha20` rejects ciphertexts shorter than 16 bytes.
        let mut exact_vec = Vec::with_capacity(1024);
        exact_vec.extend_from_slice(&plaintext[..1024]);
        assert_eq!(exact_vec.capacity(), 1024);
        let mut chacha_payload = S3nomiPayload::new(exact_vec);
        chacha_payload
            .encrypt_chacha20(key, [0x11u8; 12])
            .expect("encrypt_chacha20");
        assert_eq!(chacha_payload.len(), 1024 + ENVELOPE_TAG_LEN);
        assert_eq!(chacha_payload.data.capacity(), 1024 + ENVELOPE_TAG_LEN);

        let mut short_ct = S3nomiPayload::new(vec![0xAAu8; 15]);
        let short_err = short_ct
            .decrypt_chacha20(key, [0x11u8; 12])
            .unwrap_err();
        assert!(short_err.contains("ciphertext too short"));
    }

    #[test]
    fn test_derive_payload_key_and_entropy_reuse() {
        let master1 = S3nomiPayload::derive_key_from_passphrase("MasterPass-Alpha!2026");
        let master2 = S3nomiPayload::derive_key_from_passphrase("MasterPass-Beta!2026");
        let salt1 = [0x11u8; 16];
        let salt2 = [0x22u8; 16];

        let sub1 = S3nomiPayload::derive_payload_key(&master1, &salt1);
        let sub1_repeat = S3nomiPayload::derive_payload_key(&master1, &salt1);
        let sub_diff_salt = S3nomiPayload::derive_payload_key(&master1, &salt2);
        let sub_diff_master = S3nomiPayload::derive_payload_key(&master2, &salt1);

        assert_eq!(sub1, sub1_repeat);
        assert_ne!(sub1, master1);
        assert_ne!(sub1, sub_diff_salt);
        assert_ne!(sub1, sub_diff_master);
        assert_eq!(
            S3nomiPayload::derive_key_with_salt("MasterPass-Alpha!2026", salt1).unwrap(),
            sub1
        );

        // Verify is_entropy_valid_for_entropy matches is_entropy_valid without recomputing entropy
        let rand_payload = S3nomiPayload::random_bytes(4096).unwrap();
        let ent = rand_payload.compute_entropy();
        assert_eq!(
            rand_payload.is_entropy_valid_for_entropy(ent),
            rand_payload.is_entropy_valid()
        );
        assert!(rand_payload.is_entropy_valid_for_entropy(ent));

        let ascii_payload = S3nomiPayload::new(b"plaintext ascii content".to_vec());
        let ascii_ent = ascii_payload.compute_entropy();
        assert!(!ascii_payload.is_entropy_valid_for_entropy(ascii_ent));
        assert_eq!(
            ascii_payload.is_entropy_valid_for_entropy(ascii_ent),
            ascii_payload.is_entropy_valid()
        );
    }

    #[test]
    fn test_from_file_rejects_wasm_write_rpc_uris() {
        let res = S3nomiPayload::from_file("wasm-write:///tmp/evil.bin?hex=414243");
        assert!(
            res.is_err(),
            "from_file must reject wasm-write:// test RPC URIs"
        );
    }

    #[test]
    fn test_inspection_256kib_window_container_extraction_and_magic_headers() {
        let high_entropy_block: Vec<u8> = (0..4096usize)
            .map(|i| ((i.wrapping_mul(197).wrapping_add(53)) & 0xFF) as u8)
            .collect();

        // 1. 256 KiB (MAX_INSPECTION_BYTES) window cap:
        //    High entropy in first 256 KiB + low-entropy tail passes, while low entropy in first 256 KiB fails.
        let mut high_head_low_tail = Vec::with_capacity(MAX_INSPECTION_BYTES + 65_536);
        while high_head_low_tail.len() < MAX_INSPECTION_BYTES {
            let mut blk = high_entropy_block.clone();
            let seed = (high_head_low_tail.len() / 4096) as u8;
            for b in &mut blk {
                *b ^= seed;
            }
            high_head_low_tail.extend_from_slice(&blk);
        }
        high_head_low_tail.extend(std::iter::repeat_n(0u8, 65_536));
        let p_high_head = S3nomiPayload::new(high_head_low_tail);
        assert!(p_high_head.is_entropy_valid());

        let mut low_head_high_tail = vec![0u8; MAX_INSPECTION_BYTES];
        low_head_high_tail.extend_from_slice(&high_entropy_block);
        let p_low_head = S3nomiPayload::new(low_head_high_tail);
        assert!(!p_low_head.is_entropy_valid());

        // 2. Encrypted vs unencrypted containers (ZIP, 7z, age)
        // Encrypted ZIP (general purpose bit 0 = 0x0001, method = 99 WinZip AES)
        let mut enc_zip = vec![
            0x50, 0x4B, 0x03, 0x04, // Local file header signature
            0x33, 0x00, // Version needed
            0x01, 0x00, // Flags: bit 0 (encrypted)
            0x63, 0x00, // Compression method: 99 (WinZip AES)
            0x00, 0x00, 0x00, 0x00, // Mod time/date
            0x00, 0x00, 0x00, 0x00, // CRC32
        ];
        let comp_len = (high_entropy_block.len() as u32).to_le_bytes();
        enc_zip.extend_from_slice(&comp_len);
        enc_zip.extend_from_slice(&comp_len);
        enc_zip.extend_from_slice(&[0x05, 0x00, 0x00, 0x00]); // file name len = 5, extra len = 0
        enc_zip.extend_from_slice(b"a.bin");
        enc_zip.extend_from_slice(&high_entropy_block);
        let p_enc_zip = S3nomiPayload::new(enc_zip);
        assert!(p_enc_zip.is_entropy_valid(), "Encrypted ZIP must pass inspection");

        //Encrypted age container
        let mut age_buf =
            b"age-encryption.org/v1\n-> X25519 abc\ndef\n--- mac123\n".to_vec();
        age_buf.extend_from_slice(&high_entropy_block);
        let p_age = S3nomiPayload::new(age_buf);
        assert!(p_age.is_entropy_valid(), "age encrypted container must pass inspection");

        // 3. Additional unencrypted magic headers (ELF, WASM, SQLite, Ogg, FLAC, WebM, JXL) must be rejected
        let extra_magics: &[&[u8]] = &[
            b"\x7FELF\x02\x01\x01\x00\x00\x00",
            b"\0asm\x01\x00\x00\x00\x00\x00",
            b"SQLite format 3\0",
            b"OggS\x00\x02\x00\x00\x00\x00",
            b"fLaC\x00\x00\x00\x22\x10\x00",
            &[0x1A, 0x45, 0xDF, 0xA3, 0x93, 0x42, 0x82, 0x88, b'm', b'a'],
            b"\x00\x00\x00\x0cJXL\x20\x0d\x0a\x87\x0a",
        ];
        for magic in extra_magics {
            let mut buf = magic.to_vec();
            buf.extend_from_slice(&high_entropy_block);
            let p = S3nomiPayload::new(buf);
            assert!(
                !p.is_entropy_valid(),
                "Unencrypted magic {:?} must be rejected",
                &magic[..magic.len().min(8)]
            );
        }
    }
}



