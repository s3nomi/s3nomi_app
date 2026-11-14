//! Payload security inspection, magic-byte format detection, and Shannon entropy evaluation.

/// Inspection buffer used for payload magic byte detection and Shannon entropy calculations.
#[derive(Clone, Default, Debug)]
pub struct InspectionBuffer {
    data: Vec<u8>,
}

impl InspectionBuffer {
    /// Creates an empty `InspectionBuffer`.
    pub fn new() -> Self {
        Self { data: Vec::new() }
    }

    /// Returns the number of bytes buffered for inspection.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Returns `true` if the inspection buffer contains no bytes.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Returns the buffered bytes as a `&[u8]` slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Appends a byte chunk to the inspection buffer.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }

    /// Extends the inspection buffer with bytes from `chunk`.
    pub fn extend_from_slice(&mut self, chunk: &[u8]) {
        self.data.extend_from_slice(chunk);
    }

    /// Returns `true` if the buffered data begins with `prefix`.
    pub fn starts_with(&self, prefix: &[u8]) -> bool {
        self.data.starts_with(prefix)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadSecurityStatus {
    UnencryptedPlaintext(&'static str),
    EncryptedBlob,
    LowEntropyUnencrypted,
}

/// Interns a dynamic MIME string into a `'static` string reference.
fn intern_mime_str(mime: &str) -> &'static str {
    static INTERNED_MIMES: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashSet<&'static str>>,
    > = std::sync::LazyLock::new(|| {
        std::sync::Mutex::new(std::collections::HashSet::new())
    });

    let mut set = INTERNED_MIMES.lock().unwrap();
    if let Some(&existing) = set.get(mime) {
        return existing;
    }
    let leaked: &'static str = Box::leak(mime.to_string().into_boxed_str());
    set.insert(leaked);
    leaked
}

/// Returns `true` if `haystack` contains `needle` as a contiguous subslice.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns the starting byte offset of the first occurrence of `needle` in `haystack`.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        None
    } else {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}

/// Returns `true` if `slice` begins with a `%PDF-` header (optionally preceded by a UTF-8 BOM and/or newline).
fn starts_with_pdf_magic(slice: &[u8]) -> bool {
    let s = slice.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(slice);
    let s = s
        .strip_prefix(b"\r\n")
        .or_else(|| s.strip_prefix(b"\n"))
        .or_else(|| s.strip_prefix(b"\r"))
        .unwrap_or(s);
    s.starts_with(b"%PDF-")
}

/// Parses a non-empty ASCII decimal token into a `u32`.
fn parse_pdf_u32(token: &[u8]) -> Option<u32> {
    if token.is_empty()
        || token.len() > 10
        || !token.iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse::<u32>().ok()
}

/// Returns `true` if `tokens` contains a recognized PDF encryption `/Filter` or `/SubFilter`.
fn has_pdf_encryption_filter(tokens: &[&[u8]]) -> bool {
    tokens.windows(2).any(|w| {
        (w[0] == b"/Filter" && matches!(w[1], b"/Standard" | b"/Adobe.PubSec"))
            || (w[0] == b"/SubFilter" && w[1].starts_with(b"/"))
    })
}

/// Returns `true` if `tokens` represents a standalone PDF encryption dictionary object (`<< /Filter /Standard ... >>`).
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

/// Inspects a top-level PDF trailer or Cross-Reference (`XRef`) dictionary for a valid `/Encrypt` entry.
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

    if has_non_xref_type
        || !(is_trailer_kw || is_xref_stream || has_root_or_size)
    {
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
                    if let (Some(&t1), Some(&t2), Some(&b"R")) = (
                        tokens.get(i + 1),
                        tokens.get(i + 2),
                        tokens.get(i + 3),
                    ) && let (Some(obj_num), Some(gen_num)) =
                        (parse_pdf_u32(t1), parse_pdf_u32(t2))
                        && obj_num > 0
                    {
                        trailer_encrypt_refs.push((obj_num, gen_num));
                        i += 4;
                        continue;
                    } else if tokens.get(i + 1) == Some(&b"<<".as_slice()) {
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

/// Returns `true` if a PDF stream is unencrypted metadata, an XRef stream, or an unencrypted FlateDecode/image stream.
fn is_unencrypted_pdf_stream(
    stream_dict_tokens: &[&[u8]],
    stream_bytes: &[u8],
) -> bool {
    if stream_dict_tokens.windows(2).any(|w| {
        (w[0] == b"/Type" && matches!(w[1], b"/XRef" | b"/Metadata"))
            || (w[0] == b"/Subtype" && w[1] == b"/XML")
            || (w[0] == b"/Name" && w[1] == b"/Identity")
    }) {
        return true;
    }
    if stream_bytes.starts_with(b"<?xpacket")
        || stream_bytes.starts_with(b"<x:xmpmeta")
    {
        return true;
    }
    if is_valid_jpeg_header(stream_bytes, true)
        || stream_bytes
            .starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        || stream_bytes.starts_with(b"GIF87a")
        || stream_bytes.starts_with(b"GIF89a")
    {
        return true;
    }
    if stream_dict_tokens.contains(&b"/FlateDecode".as_slice())
        && stream_bytes.len() >= 2
        && stream_bytes[0] == 0x78
        && (stream_bytes[1] & 0x20) == 0
        && u16::from_be_bytes([stream_bytes[0], stream_bytes[1]])
            .is_multiple_of(31)
    {
        return true;
    }
    false
}

/// Evaluates a sanitized top-level PDF dictionary token list and updates encryption tracking state.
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

/// Extracts encrypted stream payloads from an encrypted PDF document.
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
                current_dict_obj_id =
                    if recent_top_tokens.last().is_some_and(|t| t == b"obj") {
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
                    last_closed_dict_clean =
                        Some(std::mem::take(&mut current_dict_clean));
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
            while after_stream < slice.len()
                && matches!(slice[after_stream], b' ' | b'\t')
            {
                after_stream += 1;
            }
            let data_start = if slice.get(after_stream..after_stream + 2)
                == Some(b"\r\n")
            {
                Some(after_stream + 2)
            } else if matches!(slice.get(after_stream), Some(&b'\n' | &b'\r')) {
                Some(after_stream + 1)
            } else {
                None
            };
            if let Some(start) = data_start {
                let mut search_pos = start;
                let mut found_end = None;
                while let Some(rel) =
                    find_subslice(&slice[search_pos..], b"endstream")
                {
                    let e = search_pos + rel;
                    let prev_ok = e == start
                        || matches!(slice[e - 1], b'\n' | b'\r' | b' ' | b'\t');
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
                let (mut end, next_pos) =
                    found_end.unwrap_or((slice.len(), slice.len()));
                if end >= start + 2 && &slice[end - 2..end] == b"\r\n" {
                    end -= 2;
                } else if end > start
                    && (slice[end - 1] == b'\n' || slice[end - 1] == b'\r')
                {
                    end -= 1;
                }
                if end > start {
                    let stream_bytes = &slice[start..end];
                    let stream_dict =
                        last_closed_dict_clean.as_deref().unwrap_or(&[]);
                    let stream_dict_tokens: Vec<&[u8]> = stream_dict
                        .split(|&b| b == b' ')
                        .filter(|t| !t.is_empty())
                        .collect();
                    if !is_unencrypted_pdf_stream(
                        &stream_dict_tokens,
                        stream_bytes,
                    ) {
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
            ) && obj_num > 0
            {
                active_obj_id = Some((obj_num, gen_num));
                obj_dicts.entry((obj_num, gen_num)).or_insert(false);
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

/// Extracts encrypted payload bytes from a 7z archive if AES encryption is detected.
fn extract_7z_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !slice.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || slice.len() <= 32
    {
        return None;
    }
    let next_header_offset = u64::from_le_bytes(slice[12..20].try_into().ok()?);
    let next_header_size = u64::from_le_bytes(slice[20..28].try_into().ok()?);
    let nh_pos_u64 = 32u64.saturating_add(next_header_offset);

    if next_header_offset > 0 && nh_pos_u64 < slice.len() as u64 {
        let nh_pos = nh_pos_u64 as usize;
        let nh_end = if next_header_size > 0 {
            nh_pos
                .saturating_add(
                    next_header_size.min(slice.len() as u64) as usize
                )
                .min(slice.len())
        } else {
            slice.len()
        };
        let header_has_aes = contains_subslice(
            &slice[nh_pos..nh_end],
            &[0x06, 0xF1, 0x07, 0x01],
        );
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

/// Decodes a RAR5 variable-length integer starting at `pos`, returning `(value, next_pos)`.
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

/// Extracts encrypted payload bytes from a RAR4 or RAR5 archive if all file entries are encrypted.
fn extract_rar_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if slice.starts_with(b"Rar!\x1A\x07\x00") {
        if slice.len() < 14 {
            return None;
        }
        if slice[9] == 0x73 {
            let flags = u16::from_le_bytes([slice[10], slice[11]]);
            let head_size =
                usize::from(u16::from_le_bytes([slice[12], slice[13]])).max(7);
            if (flags & 0x0080) != 0 {
                let start = (7 + head_size).min(slice.len());
                let mut end = slice.len();
                if end >= start + 7
                    && slice[end - 7..]
                        == [0xC4, 0x3D, 0x7B, 0x00, 0x40, 0x07, 0x00]
                {
                    end -= 7;
                }
                return (end > start)
                    .then(|| std::borrow::Cow::Borrowed(&slice[start..end]));
            }
        }
        let mut pos = 7usize;
        let mut encrypted_data = Vec::new();
        while pos + 7 <= slice.len() {
            let head_type = slice[pos + 2];
            let head_flags =
                u16::from_le_bytes([slice[pos + 3], slice[pos + 4]]);
            let head_size = usize::from(u16::from_le_bytes([
                slice[pos + 5],
                slice[pos + 6],
            ]));
            if head_size < 7 || pos + head_size > slice.len() {
                break;
            }
            let add_size = if (head_flags & 0x8000) != 0 || head_type == 0x74 {
                if head_size >= 11 && pos + 11 <= slice.len() {
                    let low_pack = u64::from(u32::from_le_bytes(
                        slice[pos + 7..pos + 11].try_into().ok()?,
                    ));
                    let high_pack = if head_type == 0x74
                        && (head_flags & 0x0100) != 0
                        && head_size >= 36
                        && pos + 36 <= slice.len()
                    {
                        u64::from(u32::from_le_bytes(
                            slice[pos + 32..pos + 36].try_into().ok()?,
                        ))
                    } else {
                        0
                    };
                    ((high_pack << 32) | low_pack).min(usize::MAX as u64)
                        as usize
                } else {
                    break;
                }
            } else {
                0
            };
            let data_start = pos + head_size;
            let data_end = data_start.saturating_add(add_size).min(slice.len());
            if head_type == 0x74 {
                let is_dir = (head_flags & 0x00E0) == 0x00E0;
                if (head_flags & 0x0004) != 0 {
                    if data_end > data_start {
                        encrypted_data
                            .extend_from_slice(&slice[data_start..data_end]);
                    }
                } else if !is_dir {
                    return None;
                }
            }
            pos = pos.saturating_add(head_size).saturating_add(add_size);
        }
        return (!encrypted_data.is_empty())
            .then_some(std::borrow::Cow::Owned(encrypted_data));
    }

    if slice.starts_with(b"Rar!\x1A\x07\x01\x00") {
        let mut pos = 8usize;
        let mut encrypted_data = Vec::new();
        while pos + 7 <= slice.len() {
            let Some((header_size, h_start)) = read_rar5_vint(slice, pos + 4)
            else {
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
                return (slice.len() > start)
                    .then(|| std::borrow::Cow::Borrowed(&slice[start..]));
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
                let file_flags =
                    read_rar5_vint(slice, p2).map(|(f, _)| f).unwrap_or(0);
                let is_dir = (file_flags & 0x0001) != 0;
                let mut file_encrypted = false;
                if extra_size > 0
                    && header_end <= slice.len()
                    && extra_size <= header_end.saturating_sub(h_start)
                {
                    let mut epos = header_end - extra_size;
                    while epos < header_end {
                        let Some((rec_size, r_start)) =
                            read_rar5_vint(slice, epos)
                        else {
                            break;
                        };
                        if rec_size == 0 {
                            break;
                        }
                        if let Some((rec_type, _)) =
                            read_rar5_vint(slice, r_start)
                            && rec_type == 1
                        {
                            file_encrypted = true;
                            break;
                        }
                        epos = r_start.saturating_add(rec_size as usize);
                    }
                }
                let data_start = header_end.min(slice.len());
                let data_end =
                    data_start.saturating_add(data_size).min(slice.len());
                if file_encrypted {
                    if data_end > data_start {
                        encrypted_data
                            .extend_from_slice(&slice[data_start..data_end]);
                    }
                } else if !is_dir {
                    return None;
                }
            }
            if header_end >= slice.len() {
                break;
            }
            pos = header_end.saturating_add(data_size);
        }
        return (!encrypted_data.is_empty())
            .then_some(std::borrow::Cow::Owned(encrypted_data));
    }

    None
}

/// Checks whether a 128-byte OLE2 directory entry matches `utf16_name` (`UTF-16LE` characters without trailing null).
fn is_ole2_dir_entry_named(entry: &[u8], utf16_name: &[u8]) -> bool {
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
fn has_biff8_filepass_record(sector: &[u8]) -> bool {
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

/// Checks whether an OLE2 Compound Document contains structural Office encryption directory entries and stream headers.
fn is_encrypted_ole2(slice: &[u8]) -> bool {
    if slice.len() <= 512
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

    let body = &slice[512..];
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

    if (has_enc_info && has_enc_pkg) || has_enc_summary {
        return true;
    }

    for sector in body.chunks(512) {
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

/// Extracts non-metadata encrypted sectors from an encrypted OLE2 Compound Document.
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
        let pad_count =
            sector.iter().filter(|&&b| b == 0x00 || b == 0xFF).count();
        if pad_count * 10 > sector.len() {
            continue;
        }
        filtered.extend_from_slice(sector);
    }
    (!filtered.is_empty()).then_some(std::borrow::Cow::Owned(filtered))
}

/// Finds the next PKZIP header signature offset in `slice` starting from `start`.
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

/// Checks whether a ZIP extra field block contains a WinZip AES (`0x9901`) header.
fn has_winzip_aes_extra(extra: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let header_id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let data_size =
            usize::from(u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]));
        if header_id == 0x9901 {
            return true;
        }
        pos = pos.saturating_add(4).saturating_add(data_size);
    }
    contains_subslice(extra, &[0x01, 0x99, 0x07, 0x00])
}

/// Returns `true` if `data` begins with a plaintext XML or HTML header after leading ASCII whitespace/BOM.
fn starts_with_plaintext_xml_or_html(data: &[u8]) -> bool {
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

/// Scans PKZIP Local File Headers in `slice` to verify a valid ODF or EPUB `mimetype` entry and `META-INF/*.xml` encryption manifest.
fn has_odf_or_epub_encryption_manifest(slice: &[u8]) -> bool {
    if slice.len() < 38 || !slice.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return false;
    }
    let mut pos = 0usize;
    let mut valid_leading_mimetype = false;

    while pos + 30 <= slice.len()
        && slice[pos..].starts_with(&[0x50, 0x4B, 0x03, 0x04])
    {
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
        let header_end = pos
            .saturating_add(30)
            .saturating_add(name_len)
            .saturating_add(extra_len);
        if header_end > slice.len() {
            break;
        }
        let name = &slice[pos + 30..pos + 30 + name_len];
        let next_sig = find_next_zip_sig(slice, header_end);
        let data_end = if comp_size == 0
            && (uncomp_size == 0 || name.ends_with(b"/"))
            && (flags & 0x0008) == 0
        {
            header_end
        } else if comp_size > 0 && comp_size < 0xFFFF_FFFF {
            let nominal = header_end.saturating_add(comp_size);
            if nominal <= slice.len()
                && (nominal == slice.len()
                    || slice[nominal..].starts_with(b"PK"))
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
            && matches!(
                name,
                b"META-INF/manifest.xml" | b"META-INF/encryption.xml"
            )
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

        let mut next_pos = data_end;
        if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08])
        {
            if slice.get(next_pos + 16..next_pos + 18) == Some(b"PK") {
                next_pos += 16;
            } else if slice.get(next_pos + 12..next_pos + 14) == Some(b"PK") {
                next_pos += 12;
            } else {
                next_pos = find_next_zip_sig(slice, next_pos + 4)
                    .unwrap_or(slice.len());
            }
        }
        if next_pos <= pos {
            break;
        }
        pos = next_pos;
    }

    false
}

/// Inspects a ZIP container to determine if all file entries are encrypted and extracts their ciphertext.
fn inspect_zip_container(
    slice: &[u8],
) -> (bool, Option<std::borrow::Cow<'_, [u8]>>) {
    if !slice.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return (false, None);
    }
    if slice.len() < 30 {
        let flags = u16::from_le_bytes([slice[6], slice[7]]);
        let method = u16::from_le_bytes([slice[8], slice[9]]);
        let enc =
            (flags & 0x0001) != 0 || (flags & 0x0040) != 0 || method == 99;
        return (enc, None);
    }

    let has_odf_epub_manifest_enc = has_odf_or_epub_encryption_manifest(slice);

    let mut pos = 0usize;
    let mut saw_leading_mimetype = false;
    let mut found_encrypted = false;
    let mut found_unencrypted_file = false;
    let mut encrypted_payload = Vec::new();

    while pos + 30 <= slice.len()
        && slice[pos..].starts_with(&[0x50, 0x4B, 0x03, 0x04])
    {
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
        let is_first_mimetype =
            pos == 0 && name == b"mimetype" && comp_size <= 128;
        if is_first_mimetype {
            saw_leading_mimetype = true;
        }
        let is_meta_inf_xml = saw_leading_mimetype
            && has_odf_epub_manifest_enc
            && matches!(
                name,
                b"META-INF/manifest.xml"
                    | b"META-INF/encryption.xml"
                    | b"META-INF/container.xml"
            );
        let is_dir_name = name.ends_with(b"/");
        let has_pkzip_or_aes_enc = (flags & 0x0001) != 0
            || (flags & 0x0040) != 0
            || method == 99
            || has_winzip_aes_extra(extra);

        let next_sig = find_next_zip_sig(slice, header_end);
        let data_end = if !has_pkzip_or_aes_enc
            && comp_size == 0
            && (uncomp_size == 0 || is_dir_name)
            && (flags & 0x0008) == 0
        {
            header_end
        } else if comp_size > 0 && comp_size < 0xFFFF_FFFF {
            let nominal = header_end.saturating_add(comp_size);
            if nominal <= slice.len()
                && (nominal == slice.len()
                    || slice[nominal..].starts_with(b"PK"))
            {
                nominal
            } else {
                next_sig.unwrap_or_else(|| nominal.min(slice.len()))
            }
        } else {
            next_sig.unwrap_or(slice.len())
        };

        let entry_body = &slice[header_end..data_end];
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
            found_encrypted = true;
            if data_end > header_end {
                encrypted_payload.extend_from_slice(entry_body);
            }
        } else if !is_dir && !is_first_mimetype && !is_meta_inf_xml {
            found_unencrypted_file = true;
            break;
        }

        let mut next_pos = data_end;
        if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08])
        {
            if slice.get(next_pos + 16..next_pos + 18) == Some(b"PK") {
                next_pos += 16;
            } else if slice.get(next_pos + 12..next_pos + 14) == Some(b"PK") {
                next_pos += 12;
            } else {
                next_pos = find_next_zip_sig(slice, next_pos + 4)
                    .unwrap_or(slice.len());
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
            (!encrypted_payload.is_empty())
                .then_some(std::borrow::Cow::Owned(encrypted_payload)),
        )
    } else {
        (false, None)
    }
}

/// Parses an ASN.1 DER/BER tag and length header at `pos`, returning `(tag, length, body_start)`.
fn parse_der_header(slice: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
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
fn parse_cms_encrypted_content_info_start(slice: &[u8]) -> Option<usize> {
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
fn is_encrypted_cms(slice: &[u8]) -> bool {
    extract_cms_ciphertext(slice).is_some()
}

/// Extracts the inner encrypted content octets from a DER-encoded PKCS#7 / CMS container.
fn extract_cms_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    let mut search_pos = parse_cms_encrypted_content_info_start(slice)?;
    let id_data_oid = [
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
    ];
    while let Some(rel_pos) = find_subslice(&slice[search_pos..], &id_data_oid)
    {
        let data_oid_pos = search_pos + rel_pos;
        let alg_pos = data_oid_pos + id_data_oid.len();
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
                let cipher_end =
                    cipher_start.saturating_add(enc_len).min(slice.len());
                if cipher_end > cipher_start {
                    return Some(std::borrow::Cow::Borrowed(
                        &slice[cipher_start..cipher_end],
                    ));
                }
            }
        }
        search_pos = data_oid_pos + 1;
    }
    None
}

/// Extracts the binary ciphertext payload following an `age-encryption.org/v1` header.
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
    (body_start < slice.len())
        .then(|| std::borrow::Cow::Borrowed(&slice[body_start..]))
}

/// Extracts the inner ciphertext payload from known encrypted container formats (PDF, 7z, RAR, OLE2, ZIP, CMS, age).
pub fn extract_encrypted_container_payload(
    slice: &[u8],
) -> Option<std::borrow::Cow<'_, [u8]>> {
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

/// Validates that `slice` starts with a well-formed 10-byte GZIP header.
fn is_valid_gzip_header(slice: &[u8]) -> bool {
    slice.len() >= 10
        && slice[0..2] == [0x1F, 0x8B]
        && slice[2] == 0x08
        && (slice[3] & 0xE0) == 0
        && matches!(slice[8], 0 | 2 | 4)
}

/// Validates that `slice` starts with a well-formed JPEG SOI marker and initial segment.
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
        0xE0 => {
            slice.len() >= 11
                && (&slice[6..11] == b"JFIF\0" || &slice[6..11] == b"JFXX\0")
        }
        0xE1 => {
            slice.len() >= 12
                && (&slice[6..12] == b"Exif\0\0"
                    || slice[6..].starts_with(b"http://ns.adobe.com/"))
        }
        0xDB => {
            seg_len >= 67
                && matches!(slice[6] & 0xF0, 0x00 | 0x10)
                && (slice[6] & 0x0F) <= 3
        }
        0xDD => seg_len == 4,
        0xC0..=0xC4 | 0xC9..=0xCB => seg_len >= 8,
        0xEE => slice.len() >= 11 && &slice[6..11] == b"Adobe",
        _ => (2..=4096).contains(&seg_len),
    }
}

/// Validates that `slice` starts with a well-formed ID3v2 tag header.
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

/// Validates that `slice` starts with a well-formed BZIP2 stream header and block magic.
fn is_valid_bzip2_header(slice: &[u8]) -> bool {
    slice.len() >= 10
        && slice.starts_with(b"BZh")
        && matches!(slice[3], b'1'..=b'9')
        && (&slice[4..10] == b"1AY&SY"
            || slice[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90])
}

/// Validates that `slice` starts with a well-formed ISO BMFF (`ftyp`) box header.
fn is_valid_ftyp_header(slice: &[u8], high_entropy: bool) -> bool {
    if slice.len() < 12 || &slice[4..8] != b"ftyp" {
        return false;
    }
    let brand_ok = slice[8..12].iter().all(|&b| {
        b.is_ascii_alphanumeric() || b == b' ' || b == b'-' || b == b'_'
    });
    if !brand_ok {
        return false;
    }
    if !high_entropy {
        return true;
    }
    let box_size = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    (16..=4096).contains(&box_size) && box_size.is_multiple_of(4)
}

/// Validates that `slice` starts with a well-formed SWF (`FWS`, `CWS`, or `ZWS`) header.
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

/// Validates that `slice` matches the MARC21 24-byte leader structure and record terminator.
fn is_valid_marc21(slice: &[u8]) -> bool {
    slice.len() >= 24
        && &slice[20..24] == b"4500"
        && slice[..5].iter().all(|b| b.is_ascii_digit())
        && slice[12..17].iter().all(|b| b.is_ascii_digit())
        && slice[..2048.min(slice.len())].contains(&0x1E)
}

/// Returns `true` if `mime` is a text-based MIME type prone to false positives on random ciphertext.
fn is_text_child_mime(mime: &str) -> bool {
    mime.starts_with("text/")
        || matches!(
            mime,
            "image/svg+xml"
                | "application/javascript"
                | "application/x-javascript"
                | "application/json"
                | "application/geo+json"
                | "application/rtf"
        )
}

/// Checks whether the first 3 KiB of `slice` contain control bytes classified as binary by WHATWG MIME sniffing.
fn has_whatwg_binary_bytes(slice: &[u8]) -> bool {
    let check_len = slice.len().min(3072);
    let body = if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &slice[3..check_len]
    } else {
        &slice[..check_len]
    };
    body.iter().any(|&b| {
        b <= 0x08
            || b == 0x0B
            || (0x0E..=0x1A).contains(&b)
            || (0x1C..=0x1F).contains(&b)
    })
}

/// Checks if a payload buffer matches known unencrypted magic bytes or MIME signatures.
/// Returns `Some(format_description)` if an unencrypted format is detected, or `None` if unknown/encrypted.
pub fn detect_unencrypted_format(
    buffer: &InspectionBuffer,
    entropy: f64,
    effective_threshold: f64,
) -> Option<&'static str> {
    let slice = buffer.as_slice();
    if slice.len() < 10 {
        return None;
    }
    let high_entropy =
        entropy >= effective_threshold && (slice.len() >= 16 || entropy >= 4.0);

    // 1. Explicit magic byte checks for common media/document/archive formats
    if starts_with_pdf_magic(slice) {
        if extract_pdf_ciphertext(slice).is_some() {
            return None;
        }
        return Some("PDF Document");
    }
    if buffer.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("PNG Image");
    }
    if is_valid_jpeg_header(slice, high_entropy) {
        return Some("JPEG Image");
    }
    if buffer.starts_with(b"GIF87a") || buffer.starts_with(b"GIF89a") {
        return Some("GIF Image");
    }
    if is_valid_ftyp_header(slice, high_entropy) {
        return Some("MP4/MOV Video");
    }
    if is_valid_id3_header(slice, high_entropy)
        || (buffer.starts_with(&[0xFF, 0xFB]) && !high_entropy)
    {
        return Some("MP3 Audio");
    }
    if buffer.starts_with(b"RIFF") {
        return Some("RIFF/WAVE Container");
    }

    // Unencrypted Archives
    if buffer.starts_with(&[0x1F, 0x8B])
        && (!high_entropy || is_valid_gzip_header(slice))
    {
        return Some("GZIP Archive");
    }
    if is_valid_bzip2_header(slice) {
        return Some("BZIP2 Archive");
    }
    if buffer.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some("ZSTD Archive");
    }
    if buffer.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some("XZ Archive");
    }
    if buffer.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        if extract_7z_ciphertext(slice).is_some() {
            return None;
        }
        return Some("Bare 7z Archive");
    }

    // Zip Archives (including multi-entry directory zips, WinZip AES, and encrypted ODF/EPUB)
    if buffer.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        let (is_encrypted_zip, _) = inspect_zip_container(slice);
        if !is_encrypted_zip {
            return Some("Unencrypted Zip Archive");
        }
        // Encrypted Zip archive: do not flag as unencrypted via generic mimetype zip detector
        return None;
    }

    // Encrypted RAR4 / RAR5, encrypted OLE2 / MS Office, and DER PKCS#7 / CMS encrypted containers
    if extract_rar_ciphertext(slice).is_some()
        || extract_ole2_ciphertext(slice).is_some()
        || is_encrypted_cms(slice)
    {
        return None;
    }

    if is_valid_marc21(slice) && !high_entropy {
        return Some("application/marc");
    }

    // 2. Comprehensive MIME type signature detection via the `mimetype` crate
    let detected = mimetype::detect(slice);
    let mime = detected.mime.as_str();
    if mime != "application/octet-stream" && !mime.starts_with("text/plain") {
        // Guard against short prefix collisions and buggy `mimetype-0.1.6` detectors on binary/high-entropy ciphertext
        let is_false_positive = (mime == "application/marc"
            && !is_valid_marc21(slice))
            || mime == "application/x-bzip2"
            || (is_text_child_mime(mime)
                && (high_entropy || has_whatwg_binary_bytes(slice)))
            || (high_entropy
                && ((mime == "image/bmp" && slice[6..10] != [0, 0, 0, 0])
                    || (mime
                        == "application/vnd.microsoft.portable-executable"
                        && u16::from_le_bytes([slice[2], slice[3]]) > 512)
                    || mime == "audio/aac"
                    || mime == "audio/mpeg"
                    || (mime == "image/jxl"
                        && !buffer.starts_with(
                            b"\x00\x00\x00\x0cJXL\x20\x0d\x0a\x87\x0a",
                        ))
                    || mime == "application/gzip"
                    || mime == "image/jpeg"
                    || (mime == "application/x-shockwave-flash"
                        && !is_valid_swf_header(slice))
                    || (&slice[4..8] == b"ftyp"
                        && !is_valid_ftyp_header(slice, high_entropy))));

        if !is_false_positive {
            return Some(intern_mime_str(mime));
        }
    }

    None
}

/// Evaluates an `InspectionBuffer` using magic-byte detection and Shannon entropy to classify payload encryption status.
pub fn check_payload_security_status(
    buffer: &InspectionBuffer,
    entropy_threshold: f64,
) -> PayloadSecurityStatus {
    if buffer.len() < 10 {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    let extracted_payload =
        extract_encrypted_container_payload(buffer.as_slice());

    // Calculate content entropy (using extracted container ciphertext when present,
    // or skipping first 512 bytes of file header metadata for buffers >= 768)
    let eval_len = if let Some(ref payload) = extracted_payload {
        if payload.len() < 10 {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
        payload.len()
    } else if buffer.len() < 768 {
        buffer.len()
    } else {
        buffer.len() - 512
    };
    let effective_threshold = if eval_len < 256 {
        (eval_len as f64).log2() * 0.82
    } else if eval_len < 512 {
        entropy_threshold.min(6.6)
    } else if eval_len < 1024 {
        entropy_threshold.min(7.1)
    } else if eval_len < 2048 {
        entropy_threshold.min(7.5)
    } else if eval_len < 4096 {
        entropy_threshold.min(7.75)
    } else if eval_len < 8192 {
        entropy_threshold.min(7.85)
    } else {
        entropy_threshold
    };

    let entropy = if let Some(ref payload) = extracted_payload {
        calculate_entropy_slice(payload)
    } else {
        calculate_content_entropy(buffer)
    };

    // 1. Magic byte & `mimetype` crate detection across all known file types
    if let Some(format_name) =
        detect_unencrypted_format(buffer, entropy, effective_threshold)
    {
        return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
    }

    // 1b. Small buffers (< 256 bytes) composed entirely of printable ASCII / whitespace are plaintext
    let ascii_check_slice = extracted_payload
        .as_deref()
        .unwrap_or_else(|| buffer.as_slice());
    if ascii_check_slice.len() < 256
        && ascii_check_slice
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    // 2. Content Entropy Evaluation
    tracing::info!(
        "Calculated content entropy: {} (effective threshold: {})",
        entropy,
        effective_threshold
    );

    if entropy >= effective_threshold {
        PayloadSecurityStatus::EncryptedBlob
    } else {
        PayloadSecurityStatus::LowEntropyUnencrypted
    }
}

/// Computes the Shannon entropy of an `InspectionBuffer`, using extracted container ciphertext or skipping leading header bytes.
pub fn calculate_content_entropy(buffer: &InspectionBuffer) -> f64 {
    let bytes = buffer.as_slice();
    if let Some(payload) = extract_encrypted_container_payload(bytes) {
        return calculate_entropy_slice(&payload);
    }
    if bytes.len() < 768 {
        return calculate_entropy_slice(bytes);
    }
    calculate_entropy_slice(&bytes[512..])
}

/// Computes the Shannon entropy (in bits per byte, `0.0..=8.0`) of a byte slice.
pub fn calculate_entropy_slice(slice: &[u8]) -> f64 {
    if slice.is_empty() {
        return 0.0;
    }

    let mut frequencies = [0usize; 256];
    for &byte in slice {
        frequencies[byte as usize] += 1;
    }

    let mut entropy = 0.0;
    let len = slice.len() as f64;

    for &count in frequencies.iter() {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}
