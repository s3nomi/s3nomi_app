//! Encrypted PDF container inspector: trailer/`XRef` scanner, `/Encrypt` dictionary validator, and stream ciphertext extractor.

use std::borrow::Cow;
use std::collections::HashMap;

use super::{ContainerVerdict, contains_subslice, find_subslice};
use crate::gateway::inspection::entropy::{
    calculate_entropy_slice, is_plausible_encrypted_substream,
};
use crate::gateway::inspection::signatures::is_valid_jpeg_header;

/// Returns `true` if `slice` begins with a `%PDF-` header (optionally preceded by a UTF-8 BOM and/or newline).
pub(in crate::gateway::inspection) fn starts_with_pdf_magic(
    slice: &[u8],
) -> bool {
    let s = slice.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(slice);
    let s = s
        .strip_prefix(b"\r\n")
        .or_else(|| s.strip_prefix(b"\n"))
        .or_else(|| s.strip_prefix(b"\r"))
        .unwrap_or(s);
    s.starts_with(b"%PDF-")
}

/// Parses a non-empty ASCII decimal token into a `u32`.
pub(in crate::gateway::inspection) fn parse_pdf_u32(
    token: &[u8],
) -> Option<u32> {
    if token.is_empty()
        || token.len() > 10
        || !token.iter().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    std::str::from_utf8(token).ok()?.parse::<u32>().ok()
}

/// Returns `true` if `tokens` contains a recognized PDF encryption `/Filter` or `/SubFilter`.
pub(in crate::gateway::inspection) fn has_pdf_encryption_filter(
    tokens: &[&[u8]],
) -> bool {
    tokens.windows(2).any(|w| {
        (w[0] == b"/Filter" && matches!(w[1], b"/Standard" | b"/Adobe.PubSec"))
            || (w[0] == b"/SubFilter" && w[1].starts_with(b"/"))
    })
}

/// Returns `true` if `tokens` represents a standalone PDF encryption dictionary object (`<< /Filter /Standard ... >>`).
pub(in crate::gateway::inspection) fn is_standalone_pdf_encrypt_obj_dict(
    tokens: &[&[u8]],
) -> bool {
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
pub(in crate::gateway::inspection) fn inspect_pdf_trailer_or_xref_dict(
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

/// Decodes ASCII hexadecimal pairs from `hex_bytes` (ignoring PDF whitespace) into raw bytes.
pub(in crate::gateway::inspection) fn decode_pdf_hex_string(
    hex_bytes: &[u8],
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(hex_bytes.len() / 2 + 1);
    let mut high: Option<u8> = None;
    for &b in hex_bytes {
        if matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ') {
            continue;
        }
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if let Some(h) = high.take() {
            out.push((h << 4) | nibble);
        } else {
            high = Some(nibble);
        }
    }
    if let Some(h) = high {
        out.push(h << 4);
    }
    Some(out)
}

/// Returns `true` if `stream_bytes` begins with an XMP/XML packet header after optional UTF-8 BOM and whitespace.
pub(in crate::gateway::inspection) fn starts_with_xmp_or_xml_packet(
    stream_bytes: &[u8],
) -> bool {
    let s = stream_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(stream_bytes)
        .trim_ascii_start();
    s.starts_with(b"<?xpacket")
        || s.starts_with(b"<x:xmpmeta")
        || s.starts_with(b"<?xml")
}

/// Returns `true` if an inner PDF stream slice matches any known unencrypted archive, media,
/// image, executable, or document magic signature (rejecting `%PDF-` upfront to prevent recursion).
fn has_unencrypted_inner_format_signature(bytes: &[u8]) -> bool {
    if bytes.len() < 10 {
        return false;
    }
    if starts_with_pdf_magic(bytes) {
        return true;
    }
    let window = &bytes[..bytes
        .len()
        .min(crate::gateway::inspection::HEAD_INSPECTION_BYTES)];
    let ent = calculate_entropy_slice(window);
    let thresh = crate::gateway::inspection::effective_entropy_threshold(
        window.len(),
        7.5,
    );
    super::super::signatures::detect_unencrypted_format_slice(
        window, ent, thresh,
    )
    .is_some()
}

/// Validates a bounded (`<= 16,384 B`) PDF 1.5+ `/Type /XRef` cross-reference stream payload,
/// rejecting ASCII/UTF-8/UTF-16 prose, zero/identical-byte padding tunnels, interior unaligned
/// magics, shifted 151-format inner payloads, and zlib-compressed plaintext/contraband.
pub(in crate::gateway::inspection) fn inspect_pdf_xref_stream_payload(
    stream_bytes: &[u8],
) -> Result<(), &'static str> {
    if stream_bytes.is_empty() || stream_bytes.len() > 16_384 {
        return Err("PDF Document");
    }
    if let Some(fmt) = super::super::signatures::scan_interior_unaligned_magics(
        stream_bytes,
        &[],
    ) {
        return Err(fmt);
    }
    if stream_bytes
        .iter()
        .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
        || super::super::entropy::has_long_ascii_prose_run(stream_bytes, 64)
        || super::super::entropy::has_utf8_prose_span(stream_bytes, 64)
        || super::super::entropy::has_utf16_ascii_prose_run(stream_bytes, 20)
        || super::super::has_zero_byte_run(stream_bytes, 64)
        || super::super::has_identical_byte_run(stream_bytes, 96)
        || has_unencrypted_inner_format_signature(stream_bytes)
    {
        return Err("PDF Document");
    }
    let mut probe_offsets = Vec::with_capacity(48);
    for off in 0..=16usize.min(stream_bytes.len().saturating_sub(1)) {
        probe_offsets.push(off);
    }
    let mut stride_off = 32usize;
    while stride_off + 10 <= stream_bytes.len() {
        probe_offsets.push(stride_off);
        stride_off += 32;
    }
    for off in probe_offsets {
        let sub = &stream_bytes[off..];
        if sub.len() < 10 {
            continue;
        }
        let ent = calculate_entropy_slice(sub);
        let thr = super::super::effective_entropy_threshold(sub.len(), 7.9);
        if let Some(fmt) =
            super::super::signatures::detect_unencrypted_format_slice(
                sub, ent, thr,
            )
        {
            if off == 0
                && matches!(fmt, "Zlib Compressed Stream" | "application/zlib")
            {
                continue;
            }
            return Err(fmt);
        }
    }
    if let Some(inflated) =
        super::super::zlib::try_inflate_zlib_prefix(stream_bytes, 32_768)
    {
        if let Some(fmt) =
            super::super::signatures::scan_interior_unaligned_magics(
                &inflated,
                &[],
            )
        {
            return Err(fmt);
        }
        if super::super::entropy::has_long_ascii_prose_run(&inflated, 64)
            || super::super::entropy::has_utf8_prose_span(&inflated, 64)
            || super::super::entropy::has_utf16_ascii_prose_run(&inflated, 20)
            || has_unencrypted_inner_format_signature(&inflated)
        {
            return Err("PDF Document");
        }
    }
    Ok(())
}

/// Returns `true` if a PDF stream is an unencrypted XRef or XMP metadata stream that is permitted in an encrypted PDF.
pub(in crate::gateway::inspection) fn is_skippable_pdf_meta_or_xref_stream(
    stream_dict_tokens: &[&[u8]],
    stream_bytes: &[u8],
) -> bool {
    if stream_dict_tokens
        .windows(2)
        .any(|w| w[0] == b"/Name" && w[1] == b"/Identity")
    {
        return false;
    }
    if stream_dict_tokens
        .windows(2)
        .any(|w| w == [b"/Type", b"/XRef"])
    {
        return inspect_pdf_xref_stream_payload(stream_bytes).is_ok();
    }
    let is_meta_dict = stream_dict_tokens.windows(2).any(|w| {
        (w[0] == b"/Type" && w[1] == b"/Metadata")
            || (w[0] == b"/Subtype" && w[1] == b"/XML")
    });
    if is_meta_dict || starts_with_xmp_or_xml_packet(stream_bytes) {
        return stream_bytes.len() <= 8_192
            && starts_with_xmp_or_xml_packet(stream_bytes)
            && super::find_non_xml_interior_magic(stream_bytes).is_none();
    }
    false
}

/// Returns `true` if a non-XRef, non-Metadata PDF stream is an unencrypted content or image stream, disqualifying the PDF as encrypted.
pub(in crate::gateway::inspection) fn is_disqualifying_unencrypted_pdf_stream(
    stream_dict_tokens: &[&[u8]],
    stream_bytes: &[u8],
) -> bool {
    if stream_dict_tokens
        .windows(2)
        .any(|w| w[0] == b"/Name" && w[1] == b"/Identity")
    {
        return true;
    }
    if stream_dict_tokens
        .windows(2)
        .any(|w| w == [b"/Type", b"/XRef"])
        && inspect_pdf_xref_stream_payload(stream_bytes).is_err()
    {
        return true;
    }
    if starts_with_xmp_or_xml_packet(stream_bytes)
        || !is_plausible_encrypted_substream(stream_bytes)
        || super::super::entropy::has_utf8_prose_span(stream_bytes, 64)
    {
        return true;
    }
    if stream_bytes.len() < 16
        && stream_bytes
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return true;
    }
    if stream_bytes.len() >= 1_024
        && !is_valid_leading_pdf_stream_tail(stream_bytes)
    {
        return true;
    }
    if has_unencrypted_inner_format_signature(stream_bytes)
        || is_valid_jpeg_header(stream_bytes, true)
        || stream_bytes
            .starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        || stream_bytes.starts_with(b"GIF87a")
        || stream_bytes.starts_with(b"GIF89a")
    {
        return true;
    }
    if (stream_dict_tokens.contains(&b"/FlateDecode".as_slice())
        || stream_dict_tokens.contains(&b"/Fl".as_slice()))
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

/// Returns `true` if `token` is a valid top-level PDF structural keyword or numeric literal outside dictionaries and streams.
pub(in crate::gateway::inspection) fn is_valid_pdf_top_token(
    token: &[u8],
    prev_was_slash: bool,
    array_depth: usize,
) -> bool {
    if prev_was_slash {
        return !token.is_empty() && token.len() <= 64;
    }
    if matches!(
        token,
        b"obj"
            | b"endobj"
            | b"stream"
            | b"endstream"
            | b"xref"
            | b"trailer"
            | b"startxref"
            | b"true"
            | b"false"
            | b"null"
            | b"R"
            | b"n"
            | b"f"
    ) {
        return true;
    }
    let max_num_len = if array_depth > 0 { 64 } else { 20 };
    !token.is_empty()
        && token.len() <= max_num_len
        && token
            .iter()
            .all(|&c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.'))
}

/// Unescapes PDF backslash sequences (`\n`, `\r`, `\t`, `\b`, `\f`, `\(`, `\)`, `\\`, line continuations, and `\ddd` octal) inside a literal string.
fn unescape_pdf_literal_string(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        if i + 1 >= raw.len() {
            break;
        }
        match raw[i + 1] {
            b'n' => {
                out.push(b'\n');
                i += 2;
            }
            b'r' => {
                out.push(b'\r');
                i += 2;
            }
            b't' => {
                out.push(b'\t');
                i += 2;
            }
            b'b' => {
                out.push(0x08);
                i += 2;
            }
            b'f' => {
                out.push(0x0C);
                i += 2;
            }
            b'\r' => {
                i = if raw.get(i + 2) == Some(&b'\n') {
                    i + 3
                } else {
                    i + 2
                };
            }
            b'\n' => {
                i += 2;
            }
            d0 @ b'0'..=b'7' => {
                let mut val: u16 = (d0 - b'0') as u16;
                let mut consumed = 2usize;
                for _ in 0..2 {
                    if let Some(&d) = raw.get(i + consumed)
                        && (b'0'..=b'7').contains(&d)
                    {
                        val = (val << 3) | ((d - b'0') as u16);
                        consumed += 1;
                    } else {
                        break;
                    }
                }
                out.push((val & 0xFF) as u8);
                i += consumed;
            }
            other => {
                out.push(other);
                i += 2;
            }
        }
    }
    out
}

/// Locates the stream payload bounds `(start, trimmed_end, next_pos)` following a top-level `stream` keyword.
/// Returns `None` if `stream` is not followed by a PDF line break; returns `Some(Err(()))` if `require_endstream` (or `< 64 KiB`) and missing `endstream`.
fn locate_pdf_stream_bounds(
    slice: &[u8],
    tok_end: usize,
    require_endstream: bool,
) -> Option<Result<(usize, usize, usize), ()>> {
    let mut after_stream = tok_end;
    while after_stream < slice.len()
        && matches!(slice[after_stream], b' ' | b'\t')
    {
        after_stream += 1;
    }
    let start = if slice.get(after_stream..after_stream + 2) == Some(b"\r\n") {
        after_stream + 2
    } else if matches!(slice.get(after_stream), Some(&b'\n' | &b'\r')) {
        after_stream + 1
    } else {
        return None;
    };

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
    if found_end.is_none() && require_endstream {
        return Some(Err(()));
    }
    let (mut end, next_pos) = found_end.unwrap_or((slice.len(), slice.len()));
    if end >= start + 2 && &slice[end - 2..end] == b"\r\n" {
        end -= 2;
    } else if end > start
        && (slice[end - 1] == b'\n' || slice[end - 1] == b'\r')
    {
        end -= 1;
    }
    Some(Ok((start, end, next_pos)))
}

/// Returns `true` if `name` (without leading `/`) is a standard ISO 32000 PDF structural dictionary/enum
/// name or a compact resource identifier (`F1`, `Im0`, `GS1`, `TT2`, etc., containing at least one digit).
fn is_standard_or_resource_pdf_name(name: &[u8]) -> bool {
    if name.len() <= 5
        && name[0].is_ascii_alphabetic()
        && name.iter().any(|b| b.is_ascii_digit())
        && name.iter().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    matches!(
        name,
        b"Type"
            | b"Subtype"
            | b"S"
            | b"Page"
            | b"Pages"
            | b"Catalog"
            | b"Parent"
            | b"Kids"
            | b"Count"
            | b"MediaBox"
            | b"CropBox"
            | b"BleedBox"
            | b"TrimBox"
            | b"ArtBox"
            | b"Resources"
            | b"Font"
            | b"XObject"
            | b"ExtGState"
            | b"ColorSpace"
            | b"Pattern"
            | b"Shading"
            | b"Properties"
            | b"ProcSet"
            | b"PDF"
            | b"Text"
            | b"ImageB"
            | b"ImageC"
            | b"ImageI"
            | b"Contents"
            | b"Rotate"
            | b"Thumb"
            | b"Annots"
            | b"AA"
            | b"Metadata"
            | b"PieceInfo"
            | b"StructParents"
            | b"StructParent"
            | b"ID"
            | b"PZ"
            | b"Tabs"
            | b"UserUnit"
            | b"Group"
            | b"Transparency"
            | b"CS"
            | b"I"
            | b"K"
            | b"Filter"
            | b"Standard"
            | b"Adobe.PubSec"
            | b"SubFilter"
            | b"adbe.pkcs7.s3"
            | b"adbe.pkcs7.s4"
            | b"adbe.pkcs7.s5"
            | b"ETSI.CAdES.detached"
            | b"adbe.pkcs7.detached"
            | b"V"
            | b"R"
            | b"Length"
            | b"O"
            | b"U"
            | b"OE"
            | b"UE"
            | b"P"
            | b"Perms"
            | b"CF"
            | b"StdCF"
            | b"DefaultCryptFilter"
            | b"CFM"
            | b"AESV2"
            | b"AESV3"
            | b"V2"
            | b"None"
            | b"AuthEvent"
            | b"DocOpen"
            | b"EFOpen"
            | b"StmF"
            | b"StrF"
            | b"EFF"
            | b"EncryptMetadata"
            | b"Recipients"
            | b"Size"
            | b"Root"
            | b"Encrypt"
            | b"Info"
            | b"Prev"
            | b"XRef"
            | b"XRefStm"
            | b"W"
            | b"Index"
            | b"DecodeParms"
            | b"Columns"
            | b"Predictor"
            | b"Colors"
            | b"EarlyChange"
            | b"FlateDecode"
            | b"Fl"
            | b"DCTDecode"
            | b"DCT"
            | b"JPXDecode"
            | b"JBIG2Decode"
            | b"CCITTFaxDecode"
            | b"CCF"
            | b"ASCII85Decode"
            | b"A85"
            | b"ASCIIHexDecode"
            | b"AHx"
            | b"LZWDecode"
            | b"LZW"
            | b"RunLengthDecode"
            | b"RL"
            | b"Crypt"
            | b"ObjStm"
            | b"N"
            | b"First"
            | b"Extends"
            | b"Linearized"
            | b"L"
            | b"H"
            | b"E"
            | b"T"
            | b"XML"
            | b"Image"
            | b"Form"
            | b"BBox"
            | b"Matrix"
            | b"Type1"
            | b"TrueType"
            | b"Type0"
            | b"Type3"
            | b"MMType1"
            | b"CIDFontType0"
            | b"CIDFontType2"
            | b"OpenType"
            | b"BaseFont"
            | b"FontName"
            | b"Encoding"
            | b"WinAnsiEncoding"
            | b"MacRomanEncoding"
            | b"StandardEncoding"
            | b"Identity-H"
            | b"Identity-V"
            | b"ToUnicode"
            | b"FontDescriptor"
            | b"FontBBox"
            | b"ItalicAngle"
            | b"Ascent"
            | b"Descent"
            | b"Leading"
            | b"CapHeight"
            | b"XHeight"
            | b"StemV"
            | b"StemH"
            | b"Flags"
            | b"Widths"
            | b"FirstChar"
            | b"LastChar"
            | b"MissingWidth"
            | b"DW"
            | b"FontFile"
            | b"FontFile2"
            | b"FontFile3"
            | b"DescendantFonts"
            | b"CIDSystemInfo"
            | b"CIDToGIDMap"
            | b"Registry"
            | b"Ordering"
            | b"Supplement"
            | b"BitsPerComponent"
            | b"Width"
            | b"Height"
            | b"SMask"
            | b"Mask"
            | b"Interpolate"
            | b"ColorTransform"
            | b"DeviceRGB"
            | b"DeviceCMYK"
            | b"DeviceGray"
            | b"ICCBased"
            | b"Indexed"
            | b"Separation"
            | b"DeviceN"
            | b"CalRGB"
            | b"CalGray"
            | b"Lab"
            | b"Alternate"
            | b"Title"
            | b"Author"
            | b"Subject"
            | b"Keywords"
            | b"Creator"
            | b"Producer"
            | b"CreationDate"
            | b"ModDate"
            | b"Trapped"
            | b"Unknown"
            | b"True"
            | b"False"
            | b"Outlines"
            | b"Next"
            | b"Last"
            | b"Dest"
            | b"D"
            | b"Fit"
            | b"FitH"
            | b"FitV"
            | b"XYZ"
            | b"A"
            | b"URI"
            | b"GoTo"
            | b"Named"
            | b"Names"
            | b"Dests"
            | b"EmbeddedFiles"
            | b"Filespec"
            | b"EF"
            | b"UF"
            | b"F"
            | b"ViewerPreferences"
            | b"PageLayout"
            | b"PageMode"
            | b"OneColumn"
            | b"SinglePage"
            | b"UseOutlines"
            | b"UseNone"
            | b"AcroForm"
            | b"Fields"
            | b"NeedAppearances"
            | b"SigFlags"
            | b"DR"
            | b"DA"
            | b"Q"
            | b"FT"
            | b"Tx"
            | b"Btn"
            | b"Ch"
            | b"Sig"
            | b"Ff"
            | b"DV"
            | b"Annot"
            | b"Widget"
            | b"Link"
            | b"Popup"
            | b"Rect"
            | b"AP"
            | b"AS"
            | b"MK"
            | b"BS"
            | b"Border"
            | b"C"
            | b"M"
            | b"NM"
            | b"BM"
            | b"Normal"
            | b"CA"
            | b"ca"
            | b"AIS"
            | b"LW"
            | b"LC"
            | b"LJ"
            | b"StructTreeRoot"
            | b"Pg"
            | b"RoleMap"
            | b"ParentTree"
            | b"MarkInfo"
            | b"Marked"
            | b"Lang"
            | b"Version"
            | b"OutputIntents"
            | b"GTS_PDFA1"
            | b"GTS_PDFX"
            | b"OutputConditionIdentifier"
            | b"DestOutputProfile"
            | b"Name"
    )
}

/// Returns `true` if `token` is a valid non-slash value token inside a PDF `<< ... >>` dictionary.
fn is_valid_pdf_dict_value_token(token: &[u8]) -> bool {
    if matches!(token, b"true" | b"false" | b"null" | b"R") {
        return true;
    }
    !token.is_empty()
        && token.len() <= 32
        && token
            .iter()
            .all(|&c| c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.'))
}

/// Returns `true` if a decoded PDF literal or hex string slice is individually high-entropy
/// encrypted string data rather than plaintext metadata or prose padded with binary bytes.
fn is_individually_encrypted_pdf_string(bytes: &[u8]) -> bool {
    if bytes.len() < 16
        || super::super::entropy::has_long_ascii_prose_run(bytes, 24)
        || super::super::entropy::has_utf8_prose_span(bytes, 36)
        || std::str::from_utf8(bytes).is_ok_and(|s| {
            s.chars()
                .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        })
        || !is_plausible_encrypted_substream(bytes)
    {
        return false;
    }
    if bytes.len() >= 64 {
        calculate_entropy_slice(bytes) >= 5.8
    } else if bytes.len() >= 32 {
        calculate_entropy_slice(bytes) >= 4.35
    } else {
        calculate_entropy_slice(bytes) >= 3.2
    }
}

/// Zero-allocation 2-slot stack ring tracking the last two top-level PDF word tokens (`N G` before `obj`, or `trailer`/`obj` before `<<`).
#[derive(Clone, Copy)]
struct RecentTopTokens {
    slots: [[u8; 16]; 2],
    lens: [u8; 2],
    count: u8,
}

impl RecentTopTokens {
    fn new() -> Self {
        Self {
            slots: [[0u8; 16]; 2],
            lens: [0u8; 2],
            count: 0,
        }
    }

    fn clear(&mut self) {
        self.count = 0;
    }

    fn push(&mut self, tok: &[u8]) {
        let mut slot = [0u8; 16];
        let enc_len = if tok.len() <= 16 {
            slot[..tok.len()].copy_from_slice(tok);
            tok.len() as u8
        } else {
            0xFF
        };
        if self.count == 0 {
            self.slots[0] = slot;
            self.lens[0] = enc_len;
            self.count = 1;
        } else if self.count == 1 {
            self.slots[1] = slot;
            self.lens[1] = enc_len;
            self.count = 2;
        } else {
            self.slots[0] = self.slots[1];
            self.lens[0] = self.lens[1];
            self.slots[1] = slot;
            self.lens[1] = enc_len;
        }
    }

    fn slot_slice(&self, idx: usize) -> &[u8] {
        let l = self.lens[idx];
        if l <= 16 {
            &self.slots[idx][..l as usize]
        } else {
            &[]
        }
    }

    fn last(&self) -> Option<&[u8]> {
        match self.count {
            0 => None,
            1 => Some(self.slot_slice(0)),
            _ => Some(self.slot_slice(1)),
        }
    }

    fn last_two(&self) -> Option<(&[u8], &[u8])> {
        (self.count >= 2).then(|| (self.slot_slice(0), self.slot_slice(1)))
    }
}

/// Stateful scanner for PDF lexical structure, `/Encrypt` dictionary resolution, and ciphertext stream collection.
struct PdfScanState {
    pos: usize,
    require_endstream: bool,
    dict_depth: usize,
    array_depth: usize,
    prev_top_was_slash: bool,
    prev_dict_was_slash: bool,
    comment_bytes: usize,
    string_bytes: usize,
    low_entropy_string_bytes: usize,
    custom_name_bytes: usize,
    string_bytes_buf: Vec<u8>,
    last_eof_end: Option<usize>,
    recent_top_tokens: RecentTopTokens,
    active_obj_id: Option<(u32, u32)>,
    current_dict_is_trailer: bool,
    current_dict_obj_id: Option<(u32, u32)>,
    current_dict_clean: Vec<u8>,
    last_closed_dict_clean: Option<Vec<u8>>,
    obj_dicts: HashMap<(u32, u32), bool>,
    trailer_encrypt_refs: Vec<(u32, u32)>,
    has_inline_encrypt_dict: bool,
    has_standalone_encrypt_obj: bool,
    has_linearized_dict: bool,
    has_linearized_prev_trailer: bool,
    has_annex_f_main_trailer: bool,
    has_any_size_trailer: bool,
    has_identity_stream_filter: bool,
    has_obj_stm: bool,
    ended_in_open_xref_stream: bool,
    skipped_meta_xref_bytes: usize,
    collected: Vec<u8>,
}

impl PdfScanState {
    fn new(pdf_start: usize, require_endstream: bool) -> Self {
        Self {
            pos: pdf_start,
            require_endstream,
            dict_depth: 0,
            array_depth: 0,
            prev_top_was_slash: false,
            prev_dict_was_slash: false,
            comment_bytes: 0,
            string_bytes: 0,
            low_entropy_string_bytes: 0,
            custom_name_bytes: 0,
            string_bytes_buf: Vec::new(),
            last_eof_end: None,
            recent_top_tokens: RecentTopTokens::new(),
            active_obj_id: None,
            current_dict_is_trailer: false,
            current_dict_obj_id: None,
            current_dict_clean: Vec::new(),
            last_closed_dict_clean: None,
            obj_dicts: HashMap::new(),
            trailer_encrypt_refs: Vec::new(),
            has_inline_encrypt_dict: false,
            has_standalone_encrypt_obj: false,
            has_linearized_dict: false,
            has_linearized_prev_trailer: false,
            has_annex_f_main_trailer: false,
            has_any_size_trailer: false,
            has_identity_stream_filter: false,
            has_obj_stm: false,
            ended_in_open_xref_stream: false,
            skipped_meta_xref_bytes: 0,
            collected: Vec::new(),
        }
    }

    /// Evaluates a sanitized top-level PDF dictionary token list and updates `/Encrypt` tracking state.
    fn evaluate_top_dict(
        &mut self,
        dict_clean: &[u8],
        is_trailer_kw: bool,
        current_obj_id: Option<(u32, u32)>,
    ) {
        let tokens: Vec<&[u8]> = dict_clean
            .split(|&b| b == b' ')
            .filter(|t| !t.is_empty())
            .collect();
        if tokens.windows(2).any(|w| {
            matches!(w[0], b"/StmF" | b"/StrF" | b"/EFF")
                && w[1] == b"/Identity"
        }) {
            self.has_identity_stream_filter = true;
        }
        if tokens
            .windows(2)
            .any(|w| w[0] == b"/Type" && w[1] == b"/ObjStm")
        {
            self.has_obj_stm = true;
        }
        if let Some(obj_id) = current_obj_id {
            if has_pdf_encryption_filter(&tokens) {
                self.obj_dicts.insert(obj_id, true);
            }
            if is_standalone_pdf_encrypt_obj_dict(&tokens) {
                self.has_standalone_encrypt_obj = true;
            }
            if tokens.windows(2).any(|w| {
                w[0] == b"/Linearized"
                    && is_valid_pdf_dict_value_token(w[1])
                    && w[1].iter().any(|&b| b.is_ascii_digit() && b != b'0')
            }) {
                self.has_linearized_dict = true;
            }
        }
        inspect_pdf_trailer_or_xref_dict(
            is_trailer_kw,
            &tokens,
            &mut self.trailer_encrypt_refs,
            &mut self.has_inline_encrypt_dict,
        );
        let is_trailer_or_xref = is_trailer_kw
            || tokens.windows(2).any(|w| w == [b"/Type", b"/XRef"]);
        let has_valid_size = tokens
            .windows(2)
            .any(|w| w[0] == b"/Size" && parse_pdf_u32(w[1]).is_some());
        if is_trailer_or_xref && has_valid_size {
            self.has_any_size_trailer = true;
            if !tokens.contains(&b"/Root".as_slice()) {
                self.has_annex_f_main_trailer = true;
            }
            if tokens
                .windows(2)
                .any(|w| w[0] == b"/Prev" && parse_pdf_u32(w[1]).is_some())
            {
                self.has_linearized_prev_trailer = true;
            }
        }
    }

    fn scan_comment(&mut self, slice: &[u8], pdf_start: usize) -> bool {
        let comment_start = self.pos;
        while self.pos < slice.len()
            && !matches!(slice[self.pos], b'\n' | b'\r')
        {
            self.pos += 1;
        }
        let comment = &slice[comment_start..self.pos];
        if comment_start == pdf_start && comment.starts_with(b"%PDF-") {
            if comment.len() > 32 {
                return false;
            }
        } else if comment.trim_ascii_end() == b"%%EOF" {
            self.last_eof_end = Some(self.pos);
        } else {
            self.comment_bytes =
                self.comment_bytes.saturating_add(comment.len());
            if self.comment_bytes > 256 {
                return false;
            }
        }
        if self.dict_depth > 0 && self.current_dict_clean.last() != Some(&b' ')
        {
            self.current_dict_clean.push(b' ');
        }
        self.prev_top_was_slash = false;
        self.prev_dict_was_slash = false;
        true
    }

    fn scan_literal_string(&mut self, slice: &[u8]) -> bool {
        self.pos += 1;
        let lit_start = self.pos;
        let mut p_depth = 1usize;
        while self.pos < slice.len() && p_depth > 0 {
            if slice[self.pos] == b'\\' {
                self.pos = (self.pos + 2).min(slice.len());
            } else if slice[self.pos] == b'(' {
                p_depth += 1;
                self.pos += 1;
            } else if slice[self.pos] == b')' {
                p_depth -= 1;
                self.pos += 1;
            } else {
                self.pos += 1;
            }
        }
        let lit_end = if p_depth == 0 {
            self.pos.saturating_sub(1)
        } else {
            self.pos
        };
        let lit_slice = &slice[lit_start..lit_end];
        let unescaped = unescape_pdf_literal_string(lit_slice);
        self.string_bytes = self.string_bytes.saturating_add(unescaped.len());
        if self.string_bytes > 65_536 {
            return false;
        }
        if unescaped.len() > 64
            && unescaped
                .iter()
                .all(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        {
            return false;
        }
        if unescaped.len() > 96 && calculate_entropy_slice(&unescaped) < 5.5 {
            return false;
        }
        if is_individually_encrypted_pdf_string(&unescaped) {
            self.string_bytes_buf.extend_from_slice(&unescaped);
        } else {
            self.low_entropy_string_bytes = self
                .low_entropy_string_bytes
                .saturating_add(unescaped.len());
            if self.low_entropy_string_bytes > 2_048 {
                return false;
            }
        }
        if self.dict_depth > 0 {
            self.current_dict_clean.extend_from_slice(b" () ");
        } else {
            self.last_closed_dict_clean = None;
            self.recent_top_tokens.clear();
        }
        self.prev_top_was_slash = false;
        self.prev_dict_was_slash = false;
        true
    }

    fn scan_hex_string(&mut self, slice: &[u8]) -> bool {
        self.pos += 1;
        let hex_start = self.pos;
        while self.pos < slice.len() && slice[self.pos] != b'>' {
            self.pos += 1;
        }
        let hex_slice = &slice[hex_start..self.pos];
        if self.pos < slice.len() {
            self.pos += 1;
        }
        let Some(decoded) = decode_pdf_hex_string(hex_slice) else {
            return false;
        };
        self.string_bytes = self.string_bytes.saturating_add(decoded.len());
        if self.string_bytes > 65_536 {
            return false;
        }
        if decoded.len() > 64
            && decoded
                .iter()
                .all(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        {
            return false;
        }
        if decoded.len() > 128 && calculate_entropy_slice(&decoded) < 5.5 {
            return false;
        }
        if is_individually_encrypted_pdf_string(&decoded) {
            self.string_bytes_buf.extend_from_slice(&decoded);
        } else {
            self.low_entropy_string_bytes =
                self.low_entropy_string_bytes.saturating_add(decoded.len());
            if self.low_entropy_string_bytes > 2_048 {
                return false;
            }
        }
        if self.dict_depth > 0 {
            self.current_dict_clean.extend_from_slice(b" <> ");
        } else {
            self.last_closed_dict_clean = None;
            self.recent_top_tokens.clear();
        }
        self.prev_top_was_slash = false;
        self.prev_dict_was_slash = false;
        true
    }

    fn open_dict(&mut self) -> bool {
        if self.dict_depth > 0 && self.prev_dict_was_slash {
            return false;
        }
        if self.dict_depth == 0 {
            self.current_dict_is_trailer = self
                .recent_top_tokens
                .last()
                .is_some_and(|t| t == b"trailer");
            self.current_dict_obj_id =
                if self.recent_top_tokens.last().is_some_and(|t| t == b"obj") {
                    self.active_obj_id
                } else {
                    None
                };
            self.current_dict_clean.clear();
            self.last_closed_dict_clean = None;
        }
        self.dict_depth += 1;
        self.current_dict_clean.extend_from_slice(b" << ");
        self.pos += 2;
        self.prev_top_was_slash = false;
        self.prev_dict_was_slash = false;
        true
    }

    fn close_dict(&mut self) -> bool {
        if self.dict_depth == 0 || self.prev_dict_was_slash {
            return false;
        }
        self.current_dict_clean.extend_from_slice(b" >> ");
        self.dict_depth -= 1;
        if self.dict_depth == 0 {
            let closed = std::mem::take(&mut self.current_dict_clean);
            self.evaluate_top_dict(
                &closed,
                self.current_dict_is_trailer,
                self.current_dict_obj_id,
            );
            self.last_closed_dict_clean = Some(closed);
            self.recent_top_tokens.clear();
        }
        self.pos += 2;
        self.prev_top_was_slash = false;
        self.prev_dict_was_slash = false;
        true
    }

    fn scan_single_delimiter(&mut self, b: u8) -> bool {
        if self.dict_depth > 0 {
            if b == b'/' {
                self.current_dict_clean.push(b' ');
                self.current_dict_clean.push(b'/');
                self.prev_dict_was_slash = true;
            } else if matches!(b, b'[' | b']') {
                self.current_dict_clean.push(b' ');
                self.current_dict_clean.push(b);
                self.current_dict_clean.push(b' ');
                self.prev_dict_was_slash = false;
            } else {
                return false;
            }
            if self.current_dict_clean.len() > 8_192 {
                return false;
            }
            self.prev_top_was_slash = false;
        } else {
            if b == b'[' {
                self.array_depth += 1;
            } else if b == b']' {
                self.array_depth = self.array_depth.saturating_sub(1);
            } else if matches!(b, b'{' | b'}' | b')' | b'>') {
                return false;
            }
            self.prev_top_was_slash = b == b'/';
            self.last_closed_dict_clean = None;
            self.recent_top_tokens.clear();
        }
        self.pos += 1;
        true
    }

    /// Attempts to consume a PDF `stream ... endstream` block starting at `tok_end`.
    /// Returns `Ok(true)` if consumed, `Ok(false)` if `stream` had no valid EOL delimiter, or `Err(())` on disqualifying stream data.
    fn try_consume_stream(
        &mut self,
        slice: &[u8],
        tok_end: usize,
    ) -> Result<bool, ()> {
        let Some(bounds_res) =
            locate_pdf_stream_bounds(slice, tok_end, self.require_endstream)
        else {
            return Ok(false);
        };
        let (start, end, next_pos) = bounds_res?;
        let stream_dict = self.last_closed_dict_clean.as_deref().unwrap_or(&[]);
        let stream_dict_tokens: Vec<&[u8]> = stream_dict
            .split(|&b| b == b' ')
            .filter(|t| !t.is_empty())
            .collect();
        if !self.require_endstream
            && next_pos == slice.len()
            && stream_dict_tokens
                .windows(2)
                .any(|w| w == [b"/Type", b"/XRef"])
        {
            self.ended_in_open_xref_stream = true;
        }
        if end > start {
            let stream_bytes = &slice[start..end];
            if is_skippable_pdf_meta_or_xref_stream(
                &stream_dict_tokens,
                stream_bytes,
            ) {
                self.skipped_meta_xref_bytes = self
                    .skipped_meta_xref_bytes
                    .saturating_add(stream_bytes.len());
                if self.skipped_meta_xref_bytes > 16_384 {
                    return Err(());
                }
            } else if is_disqualifying_unencrypted_pdf_stream(
                &stream_dict_tokens,
                stream_bytes,
            ) {
                return Err(());
            } else {
                self.collected.extend_from_slice(stream_bytes);
            }
        }
        self.last_closed_dict_clean = None;
        self.recent_top_tokens.clear();
        self.pos = next_pos;
        Ok(true)
    }

    fn record_name_token(&mut self, token: &[u8]) -> bool {
        if token.is_empty()
            || token.len() > 64
            || !token.iter().all(|&c| (0x21..=0x7E).contains(&c))
        {
            return false;
        }
        if !is_standard_or_resource_pdf_name(token) {
            self.custom_name_bytes =
                self.custom_name_bytes.saturating_add(token.len());
            self.low_entropy_string_bytes =
                self.low_entropy_string_bytes.saturating_add(token.len());
            if self.custom_name_bytes > 1_024
                || self.low_entropy_string_bytes > 2_048
            {
                return false;
            }
        }
        true
    }

    fn scan_word_token(&mut self, slice: &[u8]) -> bool {
        let mut tok_end = self.pos + 1;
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
        let token = &slice[self.pos..tok_end];
        let at_truncated_head_eof =
            !self.require_endstream && tok_end == slice.len();
        if self.dict_depth > 0 {
            let dict_was_slash = self.prev_dict_was_slash;
            self.prev_dict_was_slash = false;
            if dict_was_slash {
                if at_truncated_head_eof && b"Identity".starts_with(token) {
                    self.has_identity_stream_filter = true;
                }
                if !self.record_name_token(token) {
                    return false;
                }
            } else if !is_valid_pdf_dict_value_token(token)
                && !(at_truncated_head_eof
                    && (b"true".starts_with(token)
                        || b"false".starts_with(token)
                        || b"null".starts_with(token)
                        || matches!(token, b"+" | b"-" | b"." | b"+." | b"-.")))
            {
                return false;
            }
            self.current_dict_clean.extend_from_slice(token);
            if self.current_dict_clean.len() > 8_192 {
                return false;
            }
            self.pos = tok_end;
            return true;
        }

        if !is_valid_pdf_top_token(
            token,
            self.prev_top_was_slash,
            self.array_depth,
        ) {
            if at_truncated_head_eof
                && !self.prev_top_was_slash
                && ([
                    b"obj".as_slice(),
                    b"endobj",
                    b"stream",
                    b"endstream",
                    b"xref",
                    b"trailer",
                    b"startxref",
                    b"true",
                    b"false",
                    b"null",
                ]
                .iter()
                .any(|kw| kw.starts_with(token))
                    || matches!(token, b"+" | b"-" | b"." | b"+." | b"-."))
            {
                self.pos = tok_end;
                return true;
            }
            return false;
        }
        let was_slash = self.prev_top_was_slash;
        self.prev_top_was_slash = false;
        if was_slash && !self.record_name_token(token) {
            return false;
        }

        if !was_slash
            && token == b"stream"
            && self.last_closed_dict_clean.is_some()
        {
            match self.try_consume_stream(slice, tok_end) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(()) => return false,
            }
        }

        self.last_closed_dict_clean = None;
        if !was_slash {
            if token == b"obj"
                && let Some((prev2, prev1)) = self.recent_top_tokens.last_two()
            {
                if let (Some(obj_num), Some(gen_num)) =
                    (parse_pdf_u32(prev2), parse_pdf_u32(prev1))
                    && obj_num > 0
                {
                    self.active_obj_id = Some((obj_num, gen_num));
                    self.obj_dicts.entry((obj_num, gen_num)).or_insert(false);
                } else {
                    self.active_obj_id = None;
                }
            } else if token == b"obj" || token == b"endobj" {
                self.active_obj_id = None;
            }
            self.recent_top_tokens.push(token);
        } else {
            self.recent_top_tokens.clear();
        }
        self.pos = tok_end;
        true
    }

    /// Validates accumulated literal/hex string bytes, enforcing `low_entropy_string_bytes <= 2_048`
    /// unconditionally and relaxing `string_bytes > 2_048` only when `/StrF /Identity` is absent and
    /// every window of encrypted string bytes is high-entropy ciphertext.
    fn validate_accumulated_strings(&self) -> Option<usize> {
        if self.low_entropy_string_bytes > 2_048 {
            return None;
        }
        if self.string_bytes <= 2_048 {
            return Some(0);
        }
        if self.has_identity_stream_filter
            || self.string_bytes_buf.is_empty()
            || !is_plausible_encrypted_substream(&self.string_bytes_buf)
            || super::super::entropy::has_utf8_prose_span(
                &self.string_bytes_buf,
                64,
            )
            || calculate_entropy_slice(&self.string_bytes_buf) < 6.5
        {
            return None;
        }
        for chunk in self.string_bytes_buf.chunks(2_048) {
            if chunk.len() >= 32 && !is_plausible_encrypted_substream(chunk) {
                return None;
            }
            if chunk.len() >= 64
                && super::super::entropy::has_utf8_prose_span(chunk, 64)
            {
                return None;
            }
            if chunk.len() == 2_048
                && (calculate_entropy_slice(chunk) < 7.0
                    || super::super::entropy::has_long_ascii_prose_run(
                        chunk, 48,
                    ))
            {
                return None;
            }
        }
        Some(self.string_bytes_buf.len())
    }

    /// Drives the lexical scan over `slice` from `self.pos` to `slice.len()`.
    fn scan_all(&mut self, slice: &[u8], pdf_start: usize) -> bool {
        while self.pos < slice.len() {
            let b = slice[self.pos];
            if b == b'%' {
                if !self.scan_comment(slice, pdf_start) {
                    return false;
                }
            } else if b == b'(' {
                if !self.scan_literal_string(slice) {
                    return false;
                }
            } else if slice.get(self.pos..self.pos + 2) == Some(b"<<") {
                if !self.open_dict() {
                    return false;
                }
            } else if slice.get(self.pos..self.pos + 2) == Some(b">>") {
                if !self.close_dict() {
                    return false;
                }
            } else if !self.require_endstream
                && b == b'>'
                && self.pos + 1 == slice.len()
                && self.dict_depth > 0
            {
                self.pos = slice.len();
                break;
            } else if b == b'<' {
                if !self.scan_hex_string(slice) {
                    return false;
                }
            } else if matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ') {
                if self.dict_depth > 0
                    && self.current_dict_clean.last() != Some(&b' ')
                {
                    self.current_dict_clean.push(b' ');
                }
                self.prev_top_was_slash = false;
                self.prev_dict_was_slash = false;
                self.pos += 1;
            } else if matches!(
                b,
                b'[' | b']' | b'{' | b'}' | b'/' | b')' | b'>'
            ) {
                if !self.scan_single_delimiter(b) {
                    return false;
                }
            } else if !self.scan_word_token(slice) {
                return false;
            }
        }
        true
    }

    fn finalize(mut self, slice: &[u8]) -> Option<Vec<u8>> {
        if self.dict_depth > 0 {
            if slice.len() < 65_536 {
                return None;
            }
            if !self.current_dict_clean.is_empty() {
                let trailing_dict =
                    std::mem::take(&mut self.current_dict_clean);
                self.evaluate_top_dict(
                    &trailing_dict,
                    self.current_dict_is_trailer,
                    self.current_dict_obj_id,
                );
            }
        }

        if slice.len() < 65_536 {
            let eof_end = self.last_eof_end?;
            if slice.len() - eof_end > 32
                || !slice[eof_end..].iter().all(|&b| {
                    matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
                })
            {
                return None;
            }
        }

        if self.has_identity_stream_filter || self.collected.is_empty() {
            return None;
        }
        let verified_enc_str_bytes = self.validate_accumulated_strings()?;

        let cipher_total =
            self.collected.len().saturating_add(verified_enc_str_bytes);
        let non_stream_bytes = slice.len().saturating_sub(cipher_total);
        let max_structural = if slice.len() >= 65_536 {
            49_152
        } else {
            24_576
        };
        if non_stream_bytes > cipher_total.saturating_mul(2).max(1_024)
            || non_stream_bytes > max_structural
        {
            return None;
        }

        let is_truncated_without_eof =
            slice.len() >= 65_536 && self.last_eof_end.is_none();
        let allow_unreferenced_standalone = is_truncated_without_eof
            && slice.len() < crate::gateway::inspection::HEAD_INSPECTION_BYTES;
        let allow_missing_ref = is_truncated_without_eof || self.has_obj_stm;
        let has_valid_encrypt = self.has_inline_encrypt_dict
            || (allow_unreferenced_standalone
                && self.trailer_encrypt_refs.is_empty()
                && self.has_standalone_encrypt_obj)
            || self.trailer_encrypt_refs.iter().any(|id| {
                self.obj_dicts.get(id).copied().unwrap_or(allow_missing_ref)
            });
        if !has_valid_encrypt {
            return None;
        }
        if verified_enc_str_bytes > 0 {
            self.collected.extend_from_slice(&self.string_bytes_buf);
        }
        Some(self.collected)
    }
}

/// Extracts encrypted stream payloads from an encrypted PDF document while rejecting comment, string, dictionary, or post-`%%EOF` plaintext stuffing.
pub(in crate::gateway::inspection) fn extract_pdf_ciphertext(
    slice: &[u8],
) -> Option<Cow<'_, [u8]>> {
    if !starts_with_pdf_magic(slice) {
        return None;
    }

    let pdf_start = find_subslice(slice, b"%PDF-")?;
    let mut state = PdfScanState::new(pdf_start, slice.len() < 65_536);
    if !state.scan_all(slice, pdf_start) {
        return None;
    }
    state.finalize(slice).map(Cow::Owned)
}

/// Returns `true` if `tail` ends with a valid `%%EOF` marker followed by at most 32 PDF whitespace bytes.
pub(in crate::gateway::inspection) fn verify_pdf_tail_eof_clean(
    tail: &[u8],
) -> bool {
    let Some(eof_pos) = tail.windows(5).rposition(|w| w == b"%%EOF") else {
        return false;
    };
    let prev_ok = eof_pos == 0
        || matches!(tail[eof_pos - 1], 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ');
    let after = &tail[eof_pos + 5..];
    prev_ok
        && after.len() <= 32
        && after
            .iter()
            .all(|&b| matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' '))
}

/// Returns `true` if `prefix` consists solely of classic PDF `xref` subsection headers and 20-byte
/// `offset gen n/f` lines (allowing a truncated leading partial `xref` row `<= 22` bytes when `tail[0]`
/// lands mid-row inside a `> 64 KiB` cross-reference table).
fn is_pdf_xref_rows_prefix(prefix: &[u8]) -> bool {
    let body = if let Some(first_nl) = prefix.iter().position(|&b| b == b'\n') {
        let first_line = prefix[..first_nl].trim_ascii_end();
        if first_line.len() > 22
            || !(first_line == b"xref"
                || first_line.iter().all(|&c| {
                    c.is_ascii_digit() || matches!(c, b' ' | b'n' | b'f')
                }))
        {
            return false;
        }
        &prefix[first_nl + 1..]
    } else {
        prefix
    };

    for raw_line in body.split(|&b| b == b'\n') {
        let line = raw_line.trim_ascii();
        if line.is_empty() || line == b"xref" {
            continue;
        }
        let toks: Vec<&[u8]> = line
            .split(|&b| b == b' ')
            .filter(|t| !t.is_empty())
            .collect();
        let valid = match toks.as_slice() {
            [a, b] => {
                a.len() <= 10
                    && b.len() <= 10
                    && a.iter().all(|c| c.is_ascii_digit())
                    && b.iter().all(|c| c.is_ascii_digit())
            }
            [off, gen_num, flag] => {
                off.len() == 10
                    && gen_num.len() == 5
                    && matches!(*flag, b"n" | b"f")
                    && off.iter().all(|c| c.is_ascii_digit())
                    && gen_num.iter().all(|c| c.is_ascii_digit())
            }
            _ => false,
        };
        if !valid {
            return false;
        }
    }
    true
}

/// Validates a bounded (`<= 16 KiB`) partial indirect-object tail fragment `tail[..pos]` preceding the
/// first `N G obj` / `endobj` boundary when `tail[0]` lands inside top-level PDF object dictionaries.
///
/// Explicitly rejects `stream`, `endstream`, and `/Identity` tokens so `ObjectBoundary` resynchronization
/// can never skip over an unencrypted stream or `/StmF /Identity` / `/StrF /Identity` filter.
#[derive(Clone, Copy)]
enum PrefixLeadMode {
    /// Leading token (or optional truncated partial name/keyword `<= 32 B`) followed by PDF tokens.
    Normal,
    /// `tail[0]` landed mid-hex-string (`...hex...>`).
    MidHex,
    /// `tail[0]` landed mid-literal-string (`...bytes...)`).
    MidLiteral,
}

fn is_valid_partial_pdf_object_prefix_with_mode(
    prefix: &[u8],
    mode: PrefixLeadMode,
) -> bool {
    if prefix.len() > 16_384 {
        return false;
    }
    let mut i = 0usize;
    let mut enc_str_buf = Vec::new();
    let mut low_ent_str_bytes = 0usize;
    let mut prev_slash = false;

    let mut record_prefix_str = |dec: &[u8], max_low_ent_len: usize| -> bool {
        if (dec.len() > 64
            && dec
                .iter()
                .all(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace()))
            || (dec.len() > max_low_ent_len
                && calculate_entropy_slice(dec) < 5.5)
        {
            return false;
        }
        if is_individually_encrypted_pdf_string(dec) {
            enc_str_buf.extend_from_slice(dec);
            enc_str_buf.len() <= 16_384
        } else {
            low_ent_str_bytes = low_ent_str_bytes.saturating_add(dec.len());
            low_ent_str_bytes <= 512
        }
    };

    match mode {
        PrefixLeadMode::MidHex => {
            let first_open_angle = prefix.iter().position(|&b| b == b'<');
            let Some(ca) = prefix.iter().position(|&b| b == b'>') else {
                return false;
            };
            if first_open_angle.is_some_and(|oa| oa < ca)
                || (prefix.get(ca + 1) == Some(&b'>')
                    && prefix.get(ca + 2) != Some(&b'>'))
            {
                return false;
            }
            let Some(dec) = decode_pdf_hex_string(&prefix[..ca]) else {
                return false;
            };
            if !record_prefix_str(&dec, 128) {
                return false;
            }
            i = ca + 1;
        }
        PrefixLeadMode::MidLiteral => {
            let mut scan_p = 0usize;
            let mut unescaped_close = None;
            while scan_p < prefix.len() {
                if prefix[scan_p] == b'\\' {
                    scan_p = (scan_p + 2).min(prefix.len());
                } else if prefix[scan_p] == b'(' {
                    return false;
                } else if prefix[scan_p] == b')' {
                    unescaped_close = Some(scan_p);
                    break;
                } else {
                    scan_p += 1;
                }
            }
            let Some(cp) = unescaped_close else {
                return false;
            };
            let dec = unescape_pdf_literal_string(&prefix[..cp]);
            if !record_prefix_str(&dec, 96) {
                return false;
            }
            i = cp + 1;
        }
        PrefixLeadMode::Normal => {
            if let Some(&b0) = prefix.first()
                && !matches!(
                    b0,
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
                let mut end0 = 1usize;
                while end0 < prefix.len()
                    && !matches!(
                        prefix[end0],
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
                    end0 += 1;
                }
                let partial_tok = &prefix[..end0];
                if partial_tok.len() > 32
                    || !partial_tok.iter().all(|&c| (0x21..=0x7E).contains(&c))
                    || matches!(
                        partial_tok,
                        b"stream" | b"endstream" | b"Identity"
                    )
                    || b"Identity".ends_with(partial_tok)
                {
                    return false;
                }
                i = end0;
            }
        }
    }

    while i < prefix.len() {
        let b = prefix[i];
        if matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ') {
            prev_slash = false;
            i += 1;
        } else if b == b'%' {
            return false;
        } else if prefix.get(i..i + 2) == Some(b"<<")
            || prefix.get(i..i + 2) == Some(b">>")
        {
            prev_slash = false;
            i += 2;
        } else if matches!(b, b'[' | b']') {
            prev_slash = false;
            i += 1;
        } else if b == b'/' {
            prev_slash = true;
            i += 1;
        } else if b == b'(' {
            prev_slash = false;
            i += 1;
            let start = i;
            let mut depth = 1usize;
            while i < prefix.len() && depth > 0 {
                if prefix[i] == b'\\' {
                    i = (i + 2).min(prefix.len());
                } else if prefix[i] == b'(' {
                    depth += 1;
                    i += 1;
                } else if prefix[i] == b')' {
                    depth -= 1;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return false;
            }
            let dec = unescape_pdf_literal_string(&prefix[start..i - 1]);
            if !record_prefix_str(&dec, 96) {
                return false;
            }
        } else if b == b'<' {
            prev_slash = false;
            i += 1;
            let start = i;
            while i < prefix.len() && prefix[i] != b'>' {
                i += 1;
            }
            if i >= prefix.len() {
                return false;
            }
            let Some(dec) = decode_pdf_hex_string(&prefix[start..i]) else {
                return false;
            };
            i += 1;
            if !record_prefix_str(&dec, 128) {
                return false;
            }
        } else if matches!(b, b')' | b'>' | b'{' | b'}') {
            return false;
        } else {
            let mut end = i + 1;
            while end < prefix.len()
                && !matches!(
                    prefix[end],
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
                end += 1;
            }
            let tok = &prefix[i..end];
            if prev_slash {
                if tok == b"Identity"
                    || tok.len() > 64
                    || !tok.iter().all(|&c| (0x21..=0x7E).contains(&c))
                {
                    return false;
                }
                if !is_standard_or_resource_pdf_name(tok)
                    && !record_prefix_str(tok, 96)
                {
                    return false;
                }
            } else if matches!(tok, b"stream" | b"endstream")
                || !is_valid_pdf_top_token(tok, false, 1)
            {
                return false;
            }
            prev_slash = false;
            i = end;
        }
    }
    if super::super::entropy::has_utf8_prose_span(&enc_str_buf, 64) {
        return false;
    }
    if enc_str_buf.len() > 1_024
        && (!is_plausible_encrypted_substream(&enc_str_buf)
            || calculate_entropy_slice(&enc_str_buf) < 6.5)
    {
        return false;
    }
    for chunk in enc_str_buf.chunks(2_048) {
        if chunk.len() >= 32 && !is_plausible_encrypted_substream(chunk) {
            return false;
        }
        if chunk.len() >= 64
            && super::super::entropy::has_utf8_prose_span(chunk, 64)
        {
            return false;
        }
        if chunk.len() == 2_048
            && (calculate_entropy_slice(chunk) < 7.0
                || super::super::entropy::has_long_ascii_prose_run(chunk, 48))
        {
            return false;
        }
    }
    true
}

/// Validates `tail[..pos]` across normal, mid-hex-string (`...>`), and mid-literal-string (`...)`)
/// ring-buffer cuts (including a split 2-byte escape `\(`, `\)`, `\\`, or `>>` at `tail[-1]|tail[0]`).
fn is_valid_partial_pdf_object_prefix(prefix: &[u8]) -> bool {
    if is_valid_partial_pdf_object_prefix_with_mode(
        prefix,
        PrefixLeadMode::Normal,
    ) || is_valid_partial_pdf_object_prefix_with_mode(
        prefix,
        PrefixLeadMode::MidLiteral,
    ) || is_valid_partial_pdf_object_prefix_with_mode(
        prefix,
        PrefixLeadMode::MidHex,
    ) {
        return true;
    }
    if prefix.len() >= 2 {
        let rest = &prefix[1..];
        return is_valid_partial_pdf_object_prefix_with_mode(
            rest,
            PrefixLeadMode::Normal,
        ) || is_valid_partial_pdf_object_prefix_with_mode(
            rest,
            PrefixLeadMode::MidLiteral,
        );
    }
    false
}

#[derive(Clone, Copy)]
enum PdfTailResyncKind {
    /// Resync right after the first `endstream ... endobj` boundary whose stream started before `tail[0]`.
    AfterLeadingStream {
        stream_end_pos: usize,
        resync_pos: usize,
    },
    /// Resync at `xref` or `trailer` preceded only by `xref` table rows.
    XrefBoundary { resync_pos: usize },
    /// Resync at an indirect object boundary (`N G obj` or `endobj` within `<= 16 KiB` of `tail[0]`).
    ObjectBoundary { resync_pos: usize },
}

/// Collects candidate top-level resynchronization boundaries in a rolling `64 KiB` PDF tail buffer,
/// sorted in ascending offset order so the earliest valid structural boundary is evaluated first.
fn collect_pdf_tail_resync_candidates(tail: &[u8]) -> Vec<PdfTailResyncKind> {
    let mut out = Vec::new();

    // 1. At most ONE `endstream ... endobj` boundary: strictly the very first whitespace-delimited
    //    `endstream` in `tail` (so a rejected first stream can never be skipped to a later `endstream`).
    let mut search = 0usize;
    while let Some(rel) = find_subslice(&tail[search..], b"endstream") {
        let e = search + rel;
        let prev_ok =
            e == 0 || matches!(tail[e - 1], b'\n' | b'\r' | b' ' | b'\t');
        let mut cur = e + 9;
        while cur < tail.len()
            && matches!(tail[cur], 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
        {
            cur += 1;
        }
        if prev_ok
            && tail.get(cur..cur + 6) == Some(b"endobj")
            && tail.get(cur + 6).is_none_or(|&b| {
                matches!(
                    b,
                    0 | b'\t'
                        | b'\n'
                        | 0x0C
                        | b'\r'
                        | b' '
                        | b'/'
                        | b'<'
                        | b'%'
                )
            })
        {
            out.push(PdfTailResyncKind::AfterLeadingStream {
                stream_end_pos: e,
                resync_pos: cur + 6,
            });
            break;
        }
        search = e + 1;
    }

    // 2. Line-start `xref`, `trailer`, `endobj`, and `N G obj` boundaries.
    //    At most ONE `XrefBoundary` (the very first `xref` or `trailer` line) is ever needed: if
    //    `is_pdf_xref_rows_prefix(&tail[..pos1])` is false, it remains false for every `pos2 > pos1`;
    //    if true, `PdfScanState::scan_all(&tail[pos1..])` scans all subsequent subsections/trailers in O(N).
    let mut pos = 0usize;
    let mut obj_cands = 0usize;
    let mut saw_xref_cand = false;
    while pos < tail.len() {
        if saw_xref_cand && (pos > 16_384 || obj_cands >= 4) {
            break;
        }
        let line_end = tail[pos..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .map(|r| pos + r)
            .unwrap_or(tail.len());
        let trimmed = tail[pos..line_end].trim_ascii();
        if trimmed == b"xref" || trimmed.starts_with(b"trailer") {
            if !saw_xref_cand {
                out.push(PdfTailResyncKind::XrefBoundary { resync_pos: pos });
                saw_xref_cand = true;
            }
        } else if pos <= 16_384 && obj_cands < 4 {
            if trimmed == b"endobj" {
                out.push(PdfTailResyncKind::ObjectBoundary {
                    resync_pos: line_end,
                });
                obj_cands += 1;
            } else {
                let mut parts =
                    trimmed.split(|&b| b == b' ').filter(|t| !t.is_empty());
                if matches!(
                    (parts.next(), parts.next(), parts.next()),
                    (Some(a), Some(b), Some(b"obj"))
                        if parse_pdf_u32(a).is_some_and(|n| n > 0)
                            && parse_pdf_u32(b).is_some()
                ) {
                    out.push(PdfTailResyncKind::ObjectBoundary {
                        resync_pos: pos,
                    });
                    obj_cands += 1;
                }
            }
        }
        pos = line_end + 1;
        while pos < tail.len() && matches!(tail[pos], b'\n' | b'\r') {
            pos += 1;
        }
    }

    out.sort_by_key(|c| match *c {
        PdfTailResyncKind::AfterLeadingStream { resync_pos, .. }
        | PdfTailResyncKind::XrefBoundary { resync_pos }
        | PdfTailResyncKind::ObjectBoundary { resync_pos } => resync_pos,
    });
    out
}

/// Validates that a leading stream fragment `tail[..stm_end]` preceding `endstream` is uniformly
/// encrypted across both the whole slice and every `4 KiB` window (blocking partial-tail dilution).
fn is_valid_leading_pdf_stream_tail(stm_bytes: &[u8]) -> bool {
    if stm_bytes.is_empty() {
        return true;
    }
    if !is_plausible_encrypted_substream(stm_bytes)
        || super::super::entropy::has_long_ascii_prose_run(stm_bytes, 64)
        || super::super::entropy::has_utf8_prose_span(stm_bytes, 64)
        || has_unencrypted_inner_format_signature(stm_bytes)
        || is_valid_jpeg_header(stm_bytes, true)
    {
        return false;
    }
    for chunk in stm_bytes.chunks(4_096) {
        if !is_plausible_encrypted_substream(chunk)
            || super::super::entropy::has_long_ascii_prose_run(chunk, 48)
            || super::super::entropy::has_utf8_prose_span(chunk, 64)
        {
            return false;
        }
        if chunk.len() >= 1_024 && calculate_entropy_slice(chunk) < 7.0 {
            return false;
        }
    }
    true
}

/// Validates `tail[..stm_end]` preceding the first `endstream` in `tail`, handling cuts that land:
/// 1. Directly inside encrypted stream bytes,
/// 2. Mid-`stream\r\n` keyword (`<= 8` bytes), or
/// 3. Inside the stream object's dictionary (`<= 8 KiB` validated PDF object/dictionary tokens before `>> ... stream\n`).
fn is_valid_pre_endstream_tail_prefix(prefix: &[u8]) -> bool {
    if is_valid_leading_pdf_stream_tail(prefix) {
        return true;
    }
    for kw in [b"stream\r\n".as_slice(), b"stream\n".as_slice()] {
        for suf_len in 1..=kw.len() {
            let suf = &kw[kw.len() - suf_len..];
            if let Some(stm_body) = prefix.strip_prefix(suf)
                && stm_body.len() >= 64
                && is_valid_leading_pdf_stream_tail(stm_body)
                && calculate_entropy_slice(stm_body) >= 7.0
            {
                return true;
            }
        }
    }
    let search_cap = prefix.len().min(8_192);
    let mut s_from = 0usize;
    while let Some(rel) = find_subslice(&prefix[s_from..search_cap], b"stream")
    {
        let s_pos = s_from + rel;
        let prev_ok = s_pos == 0
            || matches!(
                prefix[s_pos - 1],
                0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ' | b'>'
            );
        let data_start = if prefix.get(s_pos + 6..s_pos + 8) == Some(b"\r\n") {
            Some(s_pos + 8)
        } else if prefix.get(s_pos + 6) == Some(&b'\n') {
            Some(s_pos + 7)
        } else {
            None
        };
        if prev_ok && let Some(ds) = data_start {
            let hdr_prefix = &prefix[..s_pos];
            let stm_body = &prefix[ds..];
            let hdr_trimmed = hdr_prefix.trim_ascii();
            let has_dict_close = super::contains_subslice(hdr_prefix, b">>")
                || hdr_trimmed.is_empty()
                || hdr_trimmed == b">";
            if has_dict_close
                && !super::contains_subslice(hdr_prefix, b"/Identity")
                && is_valid_partial_pdf_object_prefix(hdr_prefix)
                && !stm_body.is_empty()
                && !(stm_body.len() < 16
                    && stm_body.iter().all(|&b| {
                        b.is_ascii_graphic() || b.is_ascii_whitespace()
                    }))
                && is_valid_leading_pdf_stream_tail(stm_body)
            {
                return true;
            }
        }
        s_from = s_pos + 1;
    }
    false
}

/// Scans and validates `tail` from a structural resync point through `%%EOF`, returning the parsed
/// `PdfScanState` if both the pre-resync prefix and the post-resync PDF grammar/streams are clean.
fn parse_verified_pdf_tail_state(tail: &[u8]) -> Option<PdfScanState> {
    if tail.len() < 5 || !verify_pdf_tail_eof_clean(tail) {
        return None;
    }
    for cand in collect_pdf_tail_resync_candidates(tail) {
        let resync_pos = match cand {
            PdfTailResyncKind::AfterLeadingStream {
                stream_end_pos,
                resync_pos,
            } => {
                let mut stm_end = stream_end_pos;
                if stm_end >= 2 && &tail[stm_end - 2..stm_end] == b"\r\n" {
                    stm_end -= 2;
                } else if stm_end > 0
                    && matches!(tail[stm_end - 1], b'\n' | b'\r')
                {
                    stm_end -= 1;
                }
                if !is_valid_pre_endstream_tail_prefix(&tail[..stm_end]) {
                    continue;
                }
                resync_pos
            }
            PdfTailResyncKind::XrefBoundary { resync_pos } => {
                if !is_pdf_xref_rows_prefix(&tail[..resync_pos]) {
                    continue;
                }
                resync_pos
            }
            PdfTailResyncKind::ObjectBoundary { resync_pos } => {
                if !is_valid_partial_pdf_object_prefix(&tail[..resync_pos]) {
                    continue;
                }
                resync_pos
            }
        };

        let suffix = &tail[resync_pos..];
        let mut tail_state = PdfScanState::new(0, true);
        if !tail_state.scan_all(suffix, usize::MAX)
            || tail_state.dict_depth != 0
            || tail_state.has_identity_stream_filter
            || tail_state.validate_accumulated_strings().is_none()
        {
            continue;
        }
        if !tail_state.collected.is_empty() {
            if !is_valid_leading_pdf_stream_tail(&tail_state.collected)
                || has_unencrypted_inner_format_signature(&tail_state.collected)
            {
                continue;
            }
            if tail_state.collected.len() < 16
                && tail_state
                    .collected
                    .iter()
                    .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            {
                continue;
            }
            let min_tail_cipher_ent =
                crate::gateway::inspection::effective_entropy_threshold(
                    tail_state.collected.len().max(10),
                    7.5,
                );
            if calculate_entropy_slice(&tail_state.collected)
                < min_tail_cipher_ent
            {
                continue;
            }
        }
        let Some(eof_end) = tail_state.last_eof_end else {
            continue;
        };
        if suffix.len() - eof_end > 32
            || !suffix[eof_end..]
                .iter()
                .all(|&b| matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' '))
        {
            continue;
        }
        return Some(tail_state);
    }
    None
}

/// Verifies that `head` (`%PDF-` prefix) passes lexical scanning, has zero `/Identity` or unencrypted
/// streams, and is dominated by high-entropy ciphertext streams (`>= 50%` of `head`, `<= 48 KiB` structure).
fn scan_verified_large_pdf_head(
    head: &[u8],
    entropy_threshold: f64,
) -> Option<PdfScanState> {
    if !starts_with_pdf_magic(head) {
        return None;
    }
    let pdf_start = find_subslice(head, b"%PDF-")?;
    let mut head_state = PdfScanState::new(pdf_start, false);
    if !head_state.scan_all(head, pdf_start) {
        return None;
    }
    if head_state.dict_depth > 0 && !head_state.current_dict_clean.is_empty() {
        let trailing = std::mem::take(&mut head_state.current_dict_clean);
        head_state.evaluate_top_dict(
            &trailing,
            head_state.current_dict_is_trailer,
            head_state.current_dict_obj_id,
        );
    }
    if head_state.has_identity_stream_filter {
        return None;
    }
    let head_enc_str_bytes = head_state.validate_accumulated_strings()?;
    let head_cipher_total = head_state
        .collected
        .len()
        .saturating_add(head_enc_str_bytes);
    if head_state.collected.len() < head.len() / 2
        || head.len().saturating_sub(head_cipher_total) > 49_152
    {
        return None;
    }
    let eff_thresh = crate::gateway::inspection::effective_entropy_threshold(
        head_state.collected.len(),
        entropy_threshold,
    );
    if calculate_entropy_slice(&head_state.collected) < eff_thresh
        || has_unencrypted_inner_format_signature(&head_state.collected)
    {
        return None;
    }
    Some(head_state)
}

/// Verifies `part_number == 1` (`>= 256 KiB`) of a provisional multi-part encrypted PDF upload
/// (whose EOF `trailer` / `/XRef` `/Encrypt` dictionary will be verified across the assembled stream).
pub(in crate::gateway::inspection) fn verify_pdf_head_stream_dominance(
    head: &[u8],
    entropy_threshold: f64,
) -> bool {
    scan_verified_large_pdf_head(head, entropy_threshold).is_some()
}

fn state_has_plausible_encrypt_ref(st: &PdfScanState) -> bool {
    st.has_inline_encrypt_dict
        || st
            .trailer_encrypt_refs
            .iter()
            .any(|id| st.obj_dicts.get(id).copied().unwrap_or(true))
}

/// Inspects the trailing `<= 64 KiB` of a preceding multipart PDF part (`Part N-1`), returning
/// `(has_tail_encrypt, ended_in_open_xref_stream)` so fixed-size part splits landing inside
/// `startxref ... %%EOF` or a PDF 1.5+ `/Type /XRef` stream are recognized without losing security.
pub(in crate::gateway::inspection) fn inspect_prev_pdf_tail_info(
    prev_tail: &[u8],
) -> (bool, bool) {
    if prev_tail.is_empty() {
        return (false, false);
    }
    let scan_from = |start_pos: usize| -> Option<(bool, bool)> {
        let suffix = prev_tail.get(start_pos..)?;
        let mut st = PdfScanState::new(0, false);
        if !st.scan_all(suffix, if start_pos == 0 { 0 } else { usize::MAX }) {
            return None;
        }
        if st.dict_depth > 0 && !st.current_dict_clean.is_empty() {
            let trailing = std::mem::take(&mut st.current_dict_clean);
            st.evaluate_top_dict(
                &trailing,
                st.current_dict_is_trailer,
                st.current_dict_obj_id,
            );
        }
        if st.has_identity_stream_filter
            || st.validate_accumulated_strings().is_none()
        {
            return None;
        }
        let has_enc = state_has_plausible_encrypt_ref(&st);
        Some((has_enc, st.ended_in_open_xref_stream))
    };

    if starts_with_pdf_magic(prev_tail)
        && let Some(pdf_start) = find_subslice(prev_tail, b"%PDF-")
        && let Some(res) = scan_from(pdf_start)
    {
        return res;
    }
    for cand in collect_pdf_tail_resync_candidates(prev_tail) {
        let resync_pos = match cand {
            PdfTailResyncKind::AfterLeadingStream {
                stream_end_pos,
                resync_pos,
            } => {
                let mut stm_end = stream_end_pos;
                if stm_end >= 2 && &prev_tail[stm_end - 2..stm_end] == b"\r\n" {
                    stm_end -= 2;
                } else if stm_end > 0
                    && matches!(prev_tail[stm_end - 1], b'\n' | b'\r')
                {
                    stm_end -= 1;
                }
                if !is_valid_pre_endstream_tail_prefix(&prev_tail[..stm_end]) {
                    continue;
                }
                resync_pos
            }
            PdfTailResyncKind::XrefBoundary { resync_pos } => {
                if !is_pdf_xref_rows_prefix(&prev_tail[..resync_pos]) {
                    continue;
                }
                resync_pos
            }
            PdfTailResyncKind::ObjectBoundary { resync_pos } => {
                if !is_valid_partial_pdf_object_prefix(&prev_tail[..resync_pos])
                {
                    continue;
                }
                resync_pos
            }
        };
        if let Some(res) = scan_from(resync_pos) {
            return res;
        }
    }
    (false, false)
}

/// Returns `true` if `tail` (`<= 160` bytes ending in `%%EOF`) consists solely of post-trailer PDF
/// structural keywords (`>>`, `>`, `endstream`, `endobj`, `startxref`), ASCII byte-offset digits, and `%%EOF`
/// (zero comments, strings, names, or arbitrary words).
fn is_pure_pdf_post_trailer_eof_stub(tail: &[u8]) -> bool {
    if tail.len() > 160 || !verify_pdf_tail_eof_clean(tail) {
        return false;
    }
    let Some(eof_pos) = (0..=tail.len().saturating_sub(5))
        .rev()
        .find(|&i| tail[i..].starts_with(b"%%EOF"))
    else {
        return false;
    };
    let before_eof = &tail[..eof_pos];
    if before_eof.iter().any(|&b| {
        matches!(
            b,
            b'%' | b'(' | b')' | b'<' | b'/' | b'[' | b']' | b'{' | b'}'
        )
    }) {
        return false;
    }
    for tok in before_eof
        .split(|&b| matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ' | b'>'))
        .filter(|t| !t.is_empty())
    {
        let valid_kw_or_num =
            matches!(tok, b"endstream" | b"endobj" | b"startxref")
                || (tok.len() <= 20 && tok.iter().all(u8::is_ascii_digit));
        if !valid_kw_or_num {
            return false;
        }
    }
    true
}

/// Returns `true` if `tail` completes an unclosed `/Type /XRef` stream (`<= 16 KiB` binary XRef data
/// passing anti-prose/anti-magic checks, followed by `endstream ... %%EOF`).
fn is_valid_open_xref_stream_eof_tail(tail: &[u8]) -> bool {
    if tail.len() > 16_512 || !verify_pdf_tail_eof_clean(tail) {
        return false;
    }
    let mut search = 0usize;
    while let Some(rel) = find_subslice(&tail[search..], b"endstream") {
        let e = search + rel;
        let prev_ok =
            e == 0 || matches!(tail[e - 1], b'\n' | b'\r' | b' ' | b'\t');
        if prev_ok && is_pure_pdf_post_trailer_eof_stub(&tail[e..]) {
            let mut stm_end = e;
            if stm_end >= 2 && &tail[stm_end - 2..stm_end] == b"\r\n" {
                stm_end -= 2;
            } else if stm_end > 0 && matches!(tail[stm_end - 1], b'\n' | b'\r')
            {
                stm_end -= 1;
            }
            let stm_rem = &tail[..stm_end];
            return stm_rem.len() <= 16_384
                && (stm_rem.is_empty()
                    || (!stm_rem.iter().all(|&b| {
                        b.is_ascii_graphic() || b.is_ascii_whitespace()
                    })
                        && !super::super::entropy::has_long_ascii_prose_run(
                            stm_rem, 64,
                        )
                        && !super::super::entropy::has_utf8_prose_span(
                            stm_rem, 64,
                        )
                        && !has_unencrypted_inner_format_signature(stm_rem)));
        }
        search = e + 1;
    }
    false
}

/// Classifies a PDF `Part 1` head slice into `PdfLinearizedEncrypted` (ISO 32000-1 Annex F `/Linearized`
/// with First-Page `/Encrypt`), `PdfEncryptedWithHeadTrailer` (verified `/Encrypt` in `Part 1` without
/// `/Linearized`, e.g. incremental update base), or `PdfNonLinearized`.
pub(in crate::gateway::inspection) fn classify_pdf_part1_head(
    head: &[u8],
) -> crate::gateway::inspection::PdfPart1Subkind {
    use crate::gateway::inspection::PdfPart1Subkind;

    let Some(pdf_start) = find_subslice(head, b"%PDF-") else {
        return PdfPart1Subkind::NonLinearized;
    };
    let mut probe = PdfScanState::new(pdf_start, false);
    let scanned_ok = probe.scan_all(head, pdf_start);
    if scanned_ok
        && probe.dict_depth > 0
        && !probe.current_dict_clean.is_empty()
    {
        let trailing = std::mem::take(&mut probe.current_dict_clean);
        probe.evaluate_top_dict(
            &trailing,
            probe.current_dict_is_trailer,
            probe.current_dict_obj_id,
        );
    }
    if extract_pdf_ciphertext(head).is_some() {
        return if probe.has_linearized_dict {
            PdfPart1Subkind::LinearizedEncrypted
        } else {
            PdfPart1Subkind::EncryptedWithHeadTrailer
        };
    }
    if head.len() >= crate::gateway::inspection::HEAD_INSPECTION_BYTES
        && let Some(head_state) = scan_verified_large_pdf_head(head, 7.5)
        && head_state.has_linearized_dict
        && state_has_plausible_encrypt_ref(&head_state)
    {
        return PdfPart1Subkind::LinearizedEncrypted;
    }
    PdfPart1Subkind::NonLinearized
}

fn tail_state_satisfies_multipart_encrypt(
    tail_state: &PdfScanState,
    head_kind: Option<crate::gateway::inspection::PdfPart1Subkind>,
    prev_tail_has_encrypt: bool,
) -> bool {
    use crate::gateway::inspection::PdfPart1Subkind;

    if state_has_plausible_encrypt_ref(tail_state) || prev_tail_has_encrypt {
        return true;
    }
    match head_kind {
        Some(PdfPart1Subkind::NonLinearized) => false,
        Some(PdfPart1Subkind::EncryptedWithHeadTrailer) => {
            tail_state.has_linearized_prev_trailer
        }
        Some(PdfPart1Subkind::LinearizedEncrypted) => {
            tail_state.has_linearized_prev_trailer
                || tail_state.has_any_size_trailer
        }
        None => {
            tail_state.has_linearized_prev_trailer
                || tail_state.has_annex_f_main_trailer
        }
    }
}

/// Context describing `Part 1`'s PDF subkind and the trailing `<= 64 KiB` of `Part N-1`
/// when evaluating the final part (`part_number >= 2`) of a multipart PDF upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::gateway::inspection) struct PdfFinalPartContext<'a> {
    pub head_kind: Option<crate::gateway::inspection::PdfPart1Subkind>,
    pub prev_pdf_tail: Option<&'a [u8]>,
}

/// Verifies a final multipart PDF part (`part_number >= 2`) across all part-size regimes
/// (`<= 64 KiB`, `64..=256 KiB`, `256..=320 KiB` contiguous `head+tail`, and `> 320 KiB`),
/// supporting non-linearized PDFs (including arbitrary fixed-chunk splits across `xref`, `trailer`,
/// `/Type /XRef` streams, and `startxref ... %%EOF`), incrementally updated PDFs, and ISO 32000-1 Annex F linearized PDFs.
pub(in crate::gateway::inspection) fn is_valid_pdf_multipart_final_part(
    head: &[u8],
    tail: &[u8],
    total_bytes: u64,
    status: &crate::gateway::inspection::PayloadSecurityStatus,
    meets_bin_tail_entropy: bool,
    ctx: PdfFinalPartContext<'_>,
) -> bool {
    use crate::gateway::inspection::PdfPart1Subkind;

    if matches!(
        status,
        crate::gateway::inspection::PayloadSecurityStatus::UnencryptedPlaintext(
            _
        )
    ) {
        return false;
    }
    let head_cap = crate::gateway::inspection::HEAD_INSPECTION_BYTES as u64;
    let tail_cap = crate::gateway::inspection::TAIL_RING_BYTES as u64;
    let mut reconstructed;
    let tail_to_parse: &[u8] = if total_bytes <= head_cap
        && head.len() as u64 == total_bytes
    {
        head
    } else if total_bytes > head_cap
        && total_bytes <= head_cap + tail_cap
        && head.len() == crate::gateway::inspection::HEAD_INSPECTION_BYTES
        && tail.len() == crate::gateway::inspection::TAIL_RING_BYTES
    {
        let non_overlap = (total_bytes as usize) - tail.len();
        reconstructed = Vec::with_capacity(total_bytes as usize);
        reconstructed.extend_from_slice(&head[..non_overlap]);
        reconstructed.extend_from_slice(tail);
        &reconstructed
    } else if total_bytes > head_cap + tail_cap
        && *status
            == crate::gateway::inspection::PayloadSecurityStatus::EncryptedBlob
        && meets_bin_tail_entropy
    {
        tail
    } else {
        return false;
    };

    let (prev_tail_has_encrypt, prev_in_open_xref_stream) = ctx
        .prev_pdf_tail
        .map(inspect_prev_pdf_tail_info)
        .unwrap_or((false, false));

    if let Some(prev_tail) = ctx.prev_pdf_tail.filter(|p| !p.is_empty())
        && tail_to_parse.len() < crate::gateway::inspection::TAIL_RING_BYTES
    {
        let keep_prev = prev_tail.len().min(
            crate::gateway::inspection::TAIL_RING_BYTES - tail_to_parse.len(),
        );
        let prev_slice = &prev_tail[prev_tail.len() - keep_prev..];
        let mut joined =
            Vec::with_capacity(prev_slice.len() + tail_to_parse.len());
        joined.extend_from_slice(prev_slice);
        joined.extend_from_slice(tail_to_parse);
        if starts_with_pdf_magic(&joined)
            && extract_pdf_ciphertext(&joined).is_some()
        {
            return true;
        }
        if let Some(joined_state) = parse_verified_pdf_tail_state(&joined)
            && tail_state_satisfies_multipart_encrypt(
                &joined_state,
                ctx.head_kind,
                prev_tail_has_encrypt,
            )
        {
            return true;
        }
    }

    let prev_supplied_encrypt = prev_tail_has_encrypt
        || matches!(
            ctx.head_kind,
            Some(
                PdfPart1Subkind::LinearizedEncrypted
                    | PdfPart1Subkind::EncryptedWithHeadTrailer
            )
        );
    if (prev_supplied_encrypt || ctx.head_kind.is_none())
        && is_pure_pdf_post_trailer_eof_stub(tail_to_parse)
    {
        return true;
    }
    if prev_in_open_xref_stream
        && prev_supplied_encrypt
        && is_valid_open_xref_stream_eof_tail(tail_to_parse)
    {
        return true;
    }

    let Some(tail_state) = parse_verified_pdf_tail_state(tail_to_parse) else {
        return false;
    };
    tail_state_satisfies_multipart_encrypt(
        &tail_state,
        ctx.head_kind,
        prev_tail_has_encrypt,
    )
}

/// Verifies a `> 256 KiB` encrypted PDF across its `256 KiB` `head` and `64 KiB` EOF `tail`,
/// requiring at least one `trailer` or `/Type /XRef` dictionary in `head` or `tail` to reference `/Encrypt`.
pub(in crate::gateway::inspection) fn verify_large_encrypted_pdf_head_and_tail(
    head: &[u8],
    tail: &[u8],
    total_bytes: u64,
    entropy_threshold: f64,
) -> bool {
    let Some(head_state) =
        scan_verified_large_pdf_head(head, entropy_threshold)
    else {
        return false;
    };
    let Some(tail_state) = parse_verified_pdf_tail_state(tail) else {
        return false;
    };

    let has_middle_gap =
        total_bytes > (head.len() as u64).saturating_add(tail.len() as u64);
    let allow_missing_ref =
        has_middle_gap || head_state.has_obj_stm || tail_state.has_obj_stm;
    let refs_iter = tail_state
        .trailer_encrypt_refs
        .iter()
        .chain(head_state.trailer_encrypt_refs.iter());
    let resolved_ref = refs_iter.clone().any(|id| {
        tail_state
            .obj_dicts
            .get(id)
            .or_else(|| head_state.obj_dicts.get(id))
            .copied()
            .unwrap_or(allow_missing_ref)
    });
    tail_state.has_inline_encrypt_dict
        || head_state.has_inline_encrypt_dict
        || resolved_ref
}

/// Inspects a candidate PDF slice under the unified [`ContainerVerdict`] contract.
pub(in crate::gateway::inspection) fn inspect_pdf_container(
    slice: &[u8],
) -> ContainerVerdict<'_> {
    if !starts_with_pdf_magic(slice) {
        return ContainerVerdict::NotMatched;
    }
    match extract_pdf_ciphertext(slice) {
        Some(payload) => ContainerVerdict::EncryptedPayload(payload),
        None => ContainerVerdict::Unencrypted("PDF Document"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PdfStreamPhase {
    InContinuationProbe {
        buf: Vec<u8>,
    },
    Outside,
    AwaitStreamEol {
        pending_cr: bool,
    },
    InStream {
        is_xmp: bool,
        is_xref_stream: bool,
        cur_stream_len: u64,
        sample: Vec<u8>,
        dict_tokens_joined: Vec<u8>,
    },
}

/// Streaming Track B inspector for encrypted PDF documents (`Part 1`, single-stream, or `Part 2..N`),
/// verifying every inner `stream ... endstream` payload at `64 KiB` Q32.32 `7.9` + interior magic checks,
/// bounding unencrypted XMP metadata (`<= 8 KiB`), dicts/`xref` tables, and blocking hollow non-stream gaps.
#[derive(Clone, Debug)]
pub(in crate::gateway::inspection) struct PdfStreamInspector {
    phase: PdfStreamPhase,
    outside_line: Vec<u8>,
    outside_magic_window: Vec<u8>,
    outside_non_dict_prose_window: Vec<u8>,
    outside_prev_byte: u8,
    outside_dict_depth: usize,
    outside_array_depth: usize,
    outside_paren_depth: usize,
    outside_paren_escape: bool,
    outside_in_hex_string: bool,
    outside_pending_lt: bool,
    outside_string_buf: Vec<u8>,
    outside_string_bytes: usize,
    outside_low_entropy_string_bytes: usize,
    current_dict_raw_len: usize,
    dict_bare_alpha_words: usize,
    dict_slash_names: usize,
    outside_bare_alpha_words: usize,
    word_was_slash_prefixed: bool,
    in_pdf_comment: bool,
    comment_len: u64,
    last_dict_bytes: Vec<u8>,
    current_dict_bytes: Vec<u8>,
    word_buf: Vec<u8>,
    stream_tail_ring: Vec<u8>,
    in_xref_section: bool,
    contiguous_non_xref_outside: u64,
    total_non_xref_outside: u64,
    total_xref_outside: u64,
    xmp_bytes_total: u64,
    xref_stream_total: u64,
    total_bytes: u64,
    is_continuation: bool,
    started_in_cipher_stream: bool,
    saw_pdf_header: bool,
    verifier: super::super::BlockCipherVerifier,
    violation: Option<super::super::BlockViolation>,
}

impl PdfStreamInspector {
    pub(in crate::gateway::inspection) fn new() -> Self {
        Self::with_mode(false)
    }

    pub(in crate::gateway::inspection) fn new_continuation() -> Self {
        Self::with_mode(true)
    }

    fn with_mode(is_continuation: bool) -> Self {
        Self {
            phase: if is_continuation {
                PdfStreamPhase::InContinuationProbe { buf: Vec::new() }
            } else {
                PdfStreamPhase::Outside
            },
            outside_line: Vec::with_capacity(128),
            outside_magic_window: Vec::with_capacity(4_096),
            outside_non_dict_prose_window: Vec::with_capacity(1_024),
            outside_prev_byte: 0,
            outside_dict_depth: 0,
            outside_array_depth: 0,
            outside_paren_depth: 0,
            outside_paren_escape: false,
            outside_in_hex_string: false,
            outside_pending_lt: false,
            outside_string_buf: Vec::new(),
            outside_string_bytes: 0,
            outside_low_entropy_string_bytes: 0,
            current_dict_raw_len: 0,
            dict_bare_alpha_words: 0,
            dict_slash_names: 0,
            outside_bare_alpha_words: 0,
            word_was_slash_prefixed: false,
            in_pdf_comment: false,
            comment_len: 0,
            last_dict_bytes: Vec::new(),
            current_dict_bytes: Vec::new(),
            word_buf: Vec::with_capacity(32),
            stream_tail_ring: Vec::with_capacity(16),
            in_xref_section: false,
            contiguous_non_xref_outside: 0,
            total_non_xref_outside: 0,
            total_xref_outside: 0,
            xmp_bytes_total: 0,
            xref_stream_total: 0,
            total_bytes: 0,
            is_continuation,
            started_in_cipher_stream: false,
            saw_pdf_header: !is_continuation,
            verifier: super::super::BlockCipherVerifier::new(),
            violation: None,
        }
    }

    fn validate_outside_decoded_string(
        &mut self,
        decoded: &[u8],
        is_hex: bool,
    ) -> bool {
        self.outside_string_bytes =
            self.outside_string_bytes.saturating_add(decoded.len());
        if self.outside_string_bytes > 65_536 {
            return false;
        }
        if decoded.len() > 64
            && decoded
                .iter()
                .all(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
        {
            return false;
        }
        let min_ent_len = if is_hex { 128 } else { 96 };
        if decoded.len() > min_ent_len && calculate_entropy_slice(decoded) < 5.5
        {
            return false;
        }
        if !is_individually_encrypted_pdf_string(decoded) {
            self.outside_low_entropy_string_bytes = self
                .outside_low_entropy_string_bytes
                .saturating_add(decoded.len());
            if self.outside_low_entropy_string_bytes > 2_048 {
                return false;
            }
        }
        true
    }

    fn flush_outside_magic_window(&mut self) -> bool {
        if !self.outside_magic_window.is_empty()
            && let Some(fmt) =
                super::super::signatures::scan_interior_unaligned_magics(
                    &self.outside_magic_window,
                    &[],
                )
        {
            self.violation =
                Some(super::super::BlockViolation::UnencryptedPlaintext(fmt));
            return false;
        }
        true
    }

    fn is_likely_xref_line(line: &[u8]) -> bool {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() || trimmed == b"xref" {
            return true;
        }
        let mut parts = trimmed.split(|&b| b == b' ').filter(|p| !p.is_empty());
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(a), Some(b), None, None) => {
                a.len() <= 10
                    && b.len() <= 10
                    && a.iter().all(|c| c.is_ascii_digit())
                    && b.iter().all(|c| c.is_ascii_digit())
            }
            (Some(off), Some(gen_num), Some(flag), None) => {
                off.len() == 10
                    && gen_num.len() == 5
                    && matches!(flag, b"n" | b"f")
                    && off.iter().all(|c| c.is_ascii_digit())
                    && gen_num.iter().all(|c| c.is_ascii_digit())
            }
            _ => false,
        }
    }

    fn process_outside_byte(&mut self, b: u8) {
        if self.outside_line.len() < 512 {
            self.outside_line.push(b);
        }
        if b == b'\n' || b == b'\r' {
            let line = std::mem::take(&mut self.outside_line);
            let trimmed = line.trim_ascii();
            if trimmed == b"xref" {
                self.in_xref_section = true;
                self.outside_non_dict_prose_window.clear();
            } else if trimmed == b"trailer"
                || trimmed.starts_with(b"trailer<<")
                || trimmed.starts_with(b"trailer ")
                || trimmed == b"startxref"
            {
                self.in_xref_section = false;
            }
            if self.in_xref_section && Self::is_likely_xref_line(&line) {
                self.total_xref_outside =
                    self.total_xref_outside.saturating_add(line.len() as u64);
                self.contiguous_non_xref_outside = 0;
            } else {
                if self.in_xref_section && !Self::is_likely_xref_line(&line) {
                    self.in_xref_section = false;
                }
                self.contiguous_non_xref_outside = self
                    .contiguous_non_xref_outside
                    .saturating_add(line.len() as u64);
                self.total_non_xref_outside = self
                    .total_non_xref_outside
                    .saturating_add(line.len() as u64);
            }
        } else if self.outside_line.len() == 512 {
            self.in_xref_section = false;
            self.contiguous_non_xref_outside =
                self.contiguous_non_xref_outside.saturating_add(1);
            self.total_non_xref_outside =
                self.total_non_xref_outside.saturating_add(1);
        }

        // Ignore the initial `%PDF-` magic header at bytes 0..16, then scan outside gaps
        // for any smuggled PNG/ZIP/7z/RAR/embedded PDF/prose payload.
        if self.total_bytes > 16 || !self.saw_pdf_header {
            self.outside_magic_window.push(b);
            if self.outside_magic_window.len() >= 4_096 {
                if let Some(fmt) =
                    super::super::signatures::scan_interior_unaligned_magics(
                        &self.outside_magic_window,
                        &[],
                    )
                {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(fmt),
                    );
                    return;
                }
                let keep_from =
                    self.outside_magic_window.len().saturating_sub(320);
                self.outside_magic_window.drain(..keep_from);
            }
            if self.outside_dict_depth == 0
                && self.outside_paren_depth == 0
                && !self.outside_in_hex_string
                && !self.in_xref_section
            {
                self.outside_non_dict_prose_window.push(b);
                if self.outside_non_dict_prose_window.len() >= 1_024 {
                    if !self.is_outside_non_dict_prose_clean() {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return;
                    }
                    let keep_from = self
                        .outside_non_dict_prose_window
                        .len()
                        .saturating_sub(512);
                    self.outside_non_dict_prose_window.drain(..keep_from);
                }
            }
        }

        if self.contiguous_non_xref_outside > 65_536
            || (self.total_bytes > 262_144
                && self.total_non_xref_outside > 131_072 + self.total_bytes / 6)
            || self.total_xref_outside > 524_288 + self.total_bytes / 2
        {
            self.violation =
                Some(super::super::BlockViolation::UnencryptedPlaintext(
                    "PDF Document",
                ));
            return;
        }

        if self.in_pdf_comment {
            if b == b'\n' || b == b'\r' {
                self.in_pdf_comment = false;
            } else {
                self.comment_len += 1;
                if self.comment_len > 256 {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                }
            }
            self.outside_prev_byte = 0;
            return;
        }

        if self.outside_paren_depth > 0 {
            if self.outside_dict_depth > 0 {
                self.current_dict_raw_len += 1;
                if self.current_dict_raw_len > 32_768 {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                    return;
                }
            }
            if self.outside_paren_escape {
                self.outside_string_buf.push(b);
                self.outside_paren_escape = false;
            } else if b == b'\\' {
                self.outside_string_buf.push(b);
                self.outside_paren_escape = true;
            } else if b == b'(' {
                self.outside_paren_depth += 1;
                self.outside_string_buf.push(b);
            } else if b == b')' {
                self.outside_paren_depth -= 1;
                if self.outside_paren_depth == 0 {
                    let raw = std::mem::take(&mut self.outside_string_buf);
                    let unescaped = unescape_pdf_literal_string(&raw);
                    if !self.validate_outside_decoded_string(&unescaped, false)
                    {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return;
                    }
                    if self.outside_dict_depth > 0
                        && self.current_dict_bytes.len() < 8_192
                    {
                        self.current_dict_bytes.extend_from_slice(b" () ");
                    }
                } else {
                    self.outside_string_buf.push(b);
                }
            } else {
                self.outside_string_buf.push(b);
            }
            if self.outside_string_buf.len() > 16_384 {
                self.violation =
                    Some(super::super::BlockViolation::UnencryptedPlaintext(
                        "PDF Document",
                    ));
            }
            self.outside_prev_byte = 0;
            return;
        }

        if self.outside_in_hex_string {
            if self.outside_dict_depth > 0 {
                self.current_dict_raw_len += 1;
                if self.current_dict_raw_len > 32_768 {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                    return;
                }
            }
            if b == b'>' {
                self.outside_in_hex_string = false;
                let raw = std::mem::take(&mut self.outside_string_buf);
                let Some(decoded) = decode_pdf_hex_string(&raw) else {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                    return;
                };
                if !self.validate_outside_decoded_string(&decoded, true) {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                    return;
                }
                if self.outside_dict_depth > 0
                    && self.current_dict_bytes.len() < 8_192
                {
                    self.current_dict_bytes.extend_from_slice(b" <> ");
                }
            } else {
                self.outside_string_buf.push(b);
                if self.outside_string_buf.len() > 32_768 {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                }
            }
            self.outside_prev_byte = 0;
            return;
        }

        if self.outside_pending_lt {
            self.outside_pending_lt = false;
            if b == b'<' {
                self.outside_dict_depth += 1;
                if !self.is_outside_non_dict_prose_clean() {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                    return;
                }
                self.outside_non_dict_prose_window.clear();
                self.dict_bare_alpha_words = 0;
                self.outside_bare_alpha_words = 0;
                if self.outside_dict_depth == 1 {
                    self.dict_slash_names = 0;
                    self.current_dict_bytes.clear();
                    self.current_dict_raw_len = 2;
                } else {
                    self.current_dict_raw_len += 2;
                }
                if self.current_dict_bytes.len() < 8_192 {
                    self.current_dict_bytes.extend_from_slice(b"<<");
                }
                self.outside_prev_byte = 0;
                return;
            } else if b == b'>' {
                if self.outside_dict_depth > 0
                    && self.current_dict_bytes.len() < 8_192
                {
                    self.current_dict_bytes.extend_from_slice(b" <> ");
                }
                self.outside_prev_byte = 0;
                return;
            } else {
                self.outside_in_hex_string = true;
                self.outside_string_buf.clear();
                self.outside_string_buf.push(b);
                if self.outside_dict_depth > 0 {
                    self.current_dict_raw_len += 2;
                }
                self.outside_prev_byte = 0;
                return;
            }
        }

        let finish_word = |this: &mut Self| -> bool {
            if this.word_buf.is_empty() {
                return false;
            }
            if this.outside_dict_depth > 0 {
                if this.word_was_slash_prefixed {
                    this.dict_slash_names += 1;
                    if this.word_buf.len() > 96 || this.dict_slash_names > 96 {
                        this.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return true;
                    }
                    this.dict_bare_alpha_words = 0;
                } else if this.word_buf.iter().all(|c| c.is_ascii_alphabetic())
                    && !matches!(
                        this.word_buf.as_slice(),
                        b"R" | b"true" | b"false" | b"null"
                    )
                {
                    this.dict_bare_alpha_words += 1;
                    if this.word_buf.len() > 24
                        || this.dict_bare_alpha_words >= 4
                    {
                        this.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return true;
                    }
                } else {
                    this.dict_bare_alpha_words = 0;
                }
            } else if !this.in_xref_section {
                if this.word_was_slash_prefixed {
                    this.dict_slash_names += 1;
                    if this.word_buf.len() > 96 || this.dict_slash_names > 32 {
                        this.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return true;
                    }
                } else if this.word_buf.iter().all(|c| c.is_ascii_alphabetic())
                    && !matches!(
                        this.word_buf.as_slice(),
                        b"obj"
                            | b"endobj"
                            | b"stream"
                            | b"endstream"
                            | b"xref"
                            | b"trailer"
                            | b"startxref"
                            | b"true"
                            | b"false"
                            | b"null"
                            | b"R"
                            | b"n"
                            | b"f"
                    )
                {
                    this.outside_bare_alpha_words += 1;
                    if this.word_buf.len() > 24
                        || this.outside_bare_alpha_words >= 4
                    {
                        this.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return true;
                    }
                }
            }
            false
        };

        if b == b'%' {
            if finish_word(self) {
                return;
            }
            self.word_buf.clear();
            self.word_was_slash_prefixed = false;
            self.in_pdf_comment = true;
            self.comment_len = 0;
            self.outside_prev_byte = 0;
            return;
        }
        if b == b'(' {
            if finish_word(self) {
                return;
            }
            self.word_buf.clear();
            self.word_was_slash_prefixed = false;
            self.dict_bare_alpha_words = 0;
            self.outside_paren_depth = 1;
            self.outside_paren_escape = false;
            self.outside_string_buf.clear();
            self.outside_prev_byte = 0;
            return;
        }
        if b == b'<' {
            if finish_word(self) {
                return;
            }
            self.word_buf.clear();
            self.word_was_slash_prefixed = false;
            self.dict_bare_alpha_words = 0;
            self.outside_pending_lt = true;
            self.outside_prev_byte = 0;
            return;
        }

        if self.outside_prev_byte == b'>'
            && b == b'>'
            && self.outside_dict_depth > 0
        {
            self.outside_dict_depth -= 1;
            self.dict_bare_alpha_words = 0;
            if self.outside_dict_depth == 0 {
                self.dict_slash_names = 0;
                self.outside_bare_alpha_words = 0;
                self.outside_non_dict_prose_window.clear();
                self.current_dict_raw_len = 0;
                self.last_dict_bytes =
                    std::mem::take(&mut self.current_dict_bytes);
                if contains_subslice(&self.last_dict_bytes, b"/Identity") {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                    return;
                }
            }
            self.outside_prev_byte = 0;
            return;
        } else if self.outside_dict_depth == 0 {
            if b == b'[' {
                if finish_word(self) {
                    return;
                }
                self.word_buf.clear();
                self.word_was_slash_prefixed = false;
                self.outside_array_depth += 1;
            } else if b == b']' && self.outside_array_depth > 0 {
                if finish_word(self) {
                    return;
                }
                self.word_buf.clear();
                self.word_was_slash_prefixed = false;
                self.outside_array_depth -= 1;
                if self.outside_array_depth == 0 {
                    self.dict_slash_names = 0;
                }
            }
        }
        if self.outside_dict_depth > 0 {
            self.current_dict_raw_len += 1;
            if self.current_dict_raw_len > 16_384 {
                self.violation =
                    Some(super::super::BlockViolation::UnencryptedPlaintext(
                        "PDF Document",
                    ));
                return;
            }
            if self.current_dict_bytes.len() < 8_192 {
                self.current_dict_bytes.push(if b.is_ascii_whitespace() {
                    b' '
                } else {
                    b
                });
            }
        }
        self.outside_prev_byte = b;

        let is_delim = matches!(
            b,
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
        );
        if is_delim {
            if self.outside_dict_depth == 0 && self.word_buf == b"stream" {
                self.word_buf.clear();
                self.word_was_slash_prefixed = false;
                match b {
                    b'\r' => {
                        self.phase =
                            PdfStreamPhase::AwaitStreamEol { pending_cr: true };
                        return;
                    }
                    b'\n' => {
                        self.enter_in_stream();
                        return;
                    }
                    _ => {}
                }
            }
            if finish_word(self) {
                return;
            }
            self.word_buf.clear();
            self.word_was_slash_prefixed = b == b'/';
        } else if self.word_buf.len() < 130 {
            self.word_buf.push(b);
        }
    }

    fn is_outside_non_dict_prose_clean(&self) -> bool {
        let w = &self.outside_non_dict_prose_window;
        if w.is_empty() {
            return true;
        }
        !(super::super::entropy::has_long_ascii_prose_run(w, 384)
            || super::super::entropy::has_utf8_prose_span(w, 384)
            || super::super::entropy::has_utf16_ascii_prose_run(w, 32)
            || super::super::has_zero_byte_run(w, 64)
            || super::super::has_identical_byte_run(w, 96))
    }

    fn enter_in_stream(&mut self) {
        if !self.is_outside_non_dict_prose_clean() {
            self.violation =
                Some(super::super::BlockViolation::UnencryptedPlaintext(
                    "PDF Document",
                ));
            return;
        }
        self.outside_non_dict_prose_window.clear();
        self.dict_slash_names = 0;
        self.outside_bare_alpha_words = 0;
        if !self.flush_outside_magic_window() {
            return;
        }
        self.outside_magic_window.clear();
        let dict = self.last_dict_bytes.clone();
        let has_dict_tok =
            |target: &[u8]| dict.split(|&c| c == b' ').any(|tok| tok == target);
        let is_xmp = has_dict_tok(b"/Metadata") && has_dict_tok(b"/XML");
        let is_xref_stream = has_dict_tok(b"/XRef")
            || (self.is_continuation
                && (has_dict_tok(b"/Root")
                    || has_dict_tok(b"/Encrypt")
                    || has_dict_tok(b"/Size")
                    || has_dict_tok(b"/W")));
        self.contiguous_non_xref_outside = 0;
        self.in_xref_section = false;
        self.outside_line.clear();
        self.outside_non_dict_prose_window.clear();
        self.stream_tail_ring.clear();
        self.phase = PdfStreamPhase::InStream {
            is_xmp,
            is_xref_stream,
            cur_stream_len: 0,
            sample: Vec::new(),
            dict_tokens_joined: dict,
        };
    }

    fn flush_stream_payload_byte(&mut self, b: u8) {
        let (is_xmp, is_xref_stream, overflow_to_cipher) = match &mut self.phase
        {
            PdfStreamPhase::InStream {
                is_xmp,
                is_xref_stream,
                cur_stream_len,
                sample,
                ..
            } => {
                *cur_stream_len += 1;
                let sample_cap = if *is_xmp || *is_xref_stream {
                    16_384
                } else {
                    4_096
                };
                if sample.len() < sample_cap {
                    sample.push(b);
                }
                if *is_xmp {
                    self.xmp_bytes_total += 1;
                    if self.xmp_bytes_total > 8_192 {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return;
                    }
                    (true, false, false)
                } else if *is_xref_stream {
                    self.xref_stream_total += 1;
                    if self.xref_stream_total > 16_384 {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                "PDF Document",
                            ),
                        );
                        return;
                    }
                    if (*cur_stream_len).is_multiple_of(4_096)
                        && let Err(fmt) =
                            inspect_pdf_xref_stream_payload(sample)
                    {
                        self.violation = Some(
                            super::super::BlockViolation::UnencryptedPlaintext(
                                fmt,
                            ),
                        );
                        return;
                    }
                    (false, true, false)
                } else {
                    (false, false, true)
                }
            }
            _ => return,
        };
        let _ = (is_xmp, is_xref_stream);
        if overflow_to_cipher {
            self.verifier.push_byte(b);
            if let Some(v) = self.verifier.violation() {
                self.violation = Some(v);
            }
        }
    }

    fn close_in_stream(&mut self) {
        if let PdfStreamPhase::InStream {
            is_xmp,
            is_xref_stream,
            sample,
            dict_tokens_joined,
            ..
        } = std::mem::replace(&mut self.phase, PdfStreamPhase::Outside)
        {
            let tokens: Vec<&[u8]> = dict_tokens_joined
                .split(|&c| c == b' ')
                .filter(|t| !t.is_empty())
                .collect();
            if !sample.is_empty() && !(is_xmp || is_xref_stream) {
                let disqual = (!self.is_continuation
                    && is_disqualifying_unencrypted_pdf_stream(
                        &tokens, &sample,
                    ))
                    || (self.is_continuation
                        && sample.len() >= 64
                        && !is_plausible_encrypted_substream(&sample)
                        && !is_skippable_pdf_meta_or_xref_stream(
                            &tokens, &sample,
                        ));
                if disqual {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                }
            } else if is_xmp && !sample.is_empty() {
                if !starts_with_xmp_or_xml_packet(&sample) {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(
                            "PDF Document",
                        ),
                    );
                } else if let Some(fmt) =
                    super::find_non_xml_interior_magic(&sample)
                {
                    self.violation = Some(
                        super::super::BlockViolation::UnencryptedPlaintext(fmt),
                    );
                }
            } else if is_xref_stream
                && !sample.is_empty()
                && let Err(fmt) = inspect_pdf_xref_stream_payload(&sample)
            {
                self.violation = Some(
                    super::super::BlockViolation::UnencryptedPlaintext(fmt),
                );
            }
        }
        self.stream_tail_ring.clear();
        self.outside_non_dict_prose_window.clear();
        self.outside_line.clear();
        self.word_buf.clear();
        self.word_was_slash_prefixed = false;
    }

    fn find_outside_marker_before_endstream(buf: &[u8]) -> Option<usize> {
        let endstream_pos = find_subslice(buf, b"endstream");
        let limit = endstream_pos.unwrap_or(buf.len());
        let prefix = &buf[..limit];
        let mut earliest: Option<usize> = None;
        let mut note = |pos: usize| {
            earliest = Some(earliest.map_or(pos, |cur| cur.min(pos)));
        };

        for kw in [
            b"stream\n".as_slice(),
            b"stream\r\n".as_slice(),
            b"endobj".as_slice(),
            b"startxref".as_slice(),
            b"trailer<<".as_slice(),
            b"trailer ".as_slice(),
            b"trailer\n".as_slice(),
            b"trailer\r".as_slice(),
            b"%%EOF".as_slice(),
        ] {
            if let Some(pos) = find_subslice(prefix, kw) {
                let valid_start = pos == 0
                    || matches!(
                        prefix[pos - 1],
                        b'\n' | b'\r' | b' ' | b'\t' | b'>' | b']'
                    );
                if valid_start {
                    note(pos);
                }
            }
        }
        if prefix.starts_with(b"xref\n") || prefix.starts_with(b"xref\r") {
            note(0);
        }
        if let Some(pos) = find_subslice(prefix, b"\nxref\n") {
            note(pos);
        }
        if let Some(pos) = find_subslice(prefix, b"\nxref\r") {
            note(pos);
        }

        let marker_pos = earliest?;
        // Only treat as `Outside` if bytes preceding the marker are printable ASCII / PDF whitespace
        // (never arbitrary binary control chars inside an encrypted PDF stream).
        let has_binary_ctrl = prefix[..marker_pos]
            .iter()
            .any(|&b| b < 9 || (b > 13 && b < 32 && b != 27) || b == 127);
        (!has_binary_ctrl).then_some(marker_pos)
    }

    fn resolve_continuation_probe(
        &mut self,
        incoming: &[u8],
    ) -> Option<Vec<u8>> {
        let PdfStreamPhase::InContinuationProbe { ref mut buf } = self.phase
        else {
            return None;
        };
        buf.extend_from_slice(incoming);
        if Self::find_outside_marker_before_endstream(buf).is_some() {
            let mut taken = std::mem::take(buf);
            let close_pos = find_subslice(&taken, b">>");
            let open_pos = find_subslice(&taken, b"<<");
            if let Some(c) = close_pos
                && open_pos.is_none_or(|o| c < o)
            {
                self.outside_dict_depth = 1;
                self.current_dict_bytes.clear();
            }
            self.phase = PdfStreamPhase::Outside;
            return Some(std::mem::take(&mut taken));
        }
        if let Some(end_pos) = find_subslice(buf, b"endstream")
            && (buf.len() >= 4_096
                || buf.len() >= end_pos + 256
                || contains_subslice_local(&buf[end_pos + 9..], b"%%EOF"))
        {
            let taken = std::mem::take(buf);
            let after_end = &taken[end_pos + 9..];
            let looks_like_xref_tail = end_pos <= 16_384
                && !super::super::entropy::has_long_ascii_prose_run(
                    &taken[..end_pos],
                    64,
                )
                && !super::super::entropy::has_utf8_prose_span(
                    &taken[..end_pos],
                    64,
                )
                && super::super::signatures::scan_interior_unaligned_magics(
                    &taken[..end_pos],
                    &[],
                )
                .is_none()
                && (contains_subslice_local(after_end, b"startxref")
                    || contains_subslice_local(after_end, b"%%EOF")
                    || contains_subslice_local(after_end, b"trailer"));
            self.started_in_cipher_stream = !looks_like_xref_tail;
            self.phase = PdfStreamPhase::InStream {
                is_xmp: false,
                is_xref_stream: looks_like_xref_tail,
                cur_stream_len: 0,
                sample: Vec::new(),
                dict_tokens_joined: Vec::new(),
            };
            return Some(taken);
        }
        if buf.len() >= 4_096 {
            let taken = std::mem::take(buf);
            self.started_in_cipher_stream = true;
            self.phase = PdfStreamPhase::InStream {
                is_xmp: false,
                is_xref_stream: false,
                cur_stream_len: 0,
                sample: Vec::new(),
                dict_tokens_joined: Vec::new(),
            };
            return Some(taken);
        }
        None
    }

    pub(in crate::gateway::inspection) fn push_bytes(&mut self, chunk: &[u8]) {
        if self.violation.is_some() || chunk.is_empty() {
            return;
        }
        if matches!(self.phase, PdfStreamPhase::InContinuationProbe { .. }) {
            if let Some(replay) = self.resolve_continuation_probe(chunk) {
                self.push_bytes_resolved(&replay);
            }
            return;
        }
        self.push_bytes_resolved(chunk);
    }

    fn push_bytes_resolved(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() && self.violation.is_none() {
            if let PdfStreamPhase::InStream {
                is_xmp,
                is_xref_stream,
                ref mut cur_stream_len,
                ref mut sample,
                ..
            } = self.phase
                && !is_xmp
                && !is_xref_stream
            {
                if chunk.len() <= 14 {
                    let tail_take = chunk.len();
                    let mut stepped = 0usize;
                    for &b in &chunk[..tail_take] {
                        stepped += 1;
                        self.total_bytes = self.total_bytes.saturating_add(1);
                        self.push_stream_ring_byte(b);
                        if self.violation.is_some() {
                            return;
                        }
                        if !matches!(
                            self.phase,
                            PdfStreamPhase::InStream { .. }
                        ) {
                            break;
                        }
                    }
                    chunk = &chunk[stepped..];
                    continue;
                }

                // Check whether `endstream` (with up to 2 preceding CR/LF bytes) straddles `stream_tail_ring ++ chunk[..16]`.
                let carry_len = self.stream_tail_ring.len();
                if carry_len > 0 {
                    let probe_len = chunk.len().min(16);
                    let mut seam = [0u8; 32];
                    let c_copy = carry_len.min(16);
                    seam[..c_copy].copy_from_slice(
                        &self.stream_tail_ring[carry_len - c_copy..],
                    );
                    seam[c_copy..c_copy + probe_len]
                        .copy_from_slice(&chunk[..probe_len]);
                    if let Some(seam_pos) =
                        find_subslice(&seam[..c_copy + probe_len], b"endstream")
                        && seam_pos < c_copy + 2
                    {
                        let mut stepped = 0usize;
                        for &b in &chunk[..probe_len] {
                            stepped += 1;
                            self.total_bytes =
                                self.total_bytes.saturating_add(1);
                            self.push_stream_ring_byte(b);
                            if self.violation.is_some() {
                                return;
                            }
                            if !matches!(
                                self.phase,
                                PdfStreamPhase::InStream { .. }
                            ) {
                                break;
                            }
                        }
                        chunk = &chunk[stepped..];
                        continue;
                    }
                    // Safe seam: all bytes currently in `stream_tail_ring` are stream payload.
                    let flushed = std::mem::take(&mut self.stream_tail_ring);
                    let n = flushed.len();
                    *cur_stream_len += n as u64;
                    if sample.len() < 4_096 {
                        let k = (4_096 - sample.len()).min(n);
                        sample.extend_from_slice(&flushed[..k]);
                    }
                    self.verifier.push_bytes(&flushed);
                    if let Some(v) = self.verifier.violation() {
                        self.violation = Some(v);
                        return;
                    }
                }

                // Now `stream_tail_ring` is empty and `chunk.len() > 14`; run `find_subslice` once per chunk.
                if let Some(rel_end) = find_subslice(chunk, b"endstream") {
                    let safe_end = rel_end.saturating_sub(2);
                    if safe_end > 0 {
                        let bulk = &chunk[..safe_end];
                        self.total_bytes =
                            self.total_bytes.saturating_add(bulk.len() as u64);
                        *cur_stream_len += bulk.len() as u64;
                        if sample.len() < 4_096 {
                            let k = (4_096 - sample.len()).min(bulk.len());
                            sample.extend_from_slice(&bulk[..k]);
                        }
                        self.verifier.push_bytes(bulk);
                        if let Some(v) = self.verifier.violation() {
                            self.violation = Some(v);
                            return;
                        }
                        chunk = &chunk[safe_end..];
                    }
                    let tail_take = chunk.len().min(16);
                    let mut stepped = 0usize;
                    for &b in &chunk[..tail_take] {
                        stepped += 1;
                        self.total_bytes = self.total_bytes.saturating_add(1);
                        self.push_stream_ring_byte(b);
                        if self.violation.is_some() {
                            return;
                        }
                        if !matches!(
                            self.phase,
                            PdfStreamPhase::InStream { .. }
                        ) {
                            break;
                        }
                    }
                    chunk = &chunk[stepped..];
                    continue;
                } else {
                    let safe_len = chunk.len() - 14;
                    let bulk = &chunk[..safe_len];
                    self.total_bytes =
                        self.total_bytes.saturating_add(bulk.len() as u64);
                    *cur_stream_len += bulk.len() as u64;
                    if sample.len() < 4_096 {
                        let k = (4_096 - sample.len()).min(bulk.len());
                        sample.extend_from_slice(&bulk[..k]);
                    }
                    self.verifier.push_bytes(bulk);
                    if let Some(v) = self.verifier.violation() {
                        self.violation = Some(v);
                        return;
                    }
                    self.stream_tail_ring.extend_from_slice(&chunk[safe_len..]);
                    self.total_bytes = self.total_bytes.saturating_add(14);
                    return;
                }
            }

            let b = chunk[0];
            chunk = &chunk[1..];
            self.total_bytes = self.total_bytes.saturating_add(1);
            match self.phase {
                PdfStreamPhase::InContinuationProbe { .. } => {}
                PdfStreamPhase::Outside => self.process_outside_byte(b),
                PdfStreamPhase::AwaitStreamEol { pending_cr } => {
                    if pending_cr && b == b'\n' {
                        self.enter_in_stream();
                    } else if pending_cr {
                        self.enter_in_stream();
                        self.push_stream_ring_byte(b);
                    } else {
                        self.phase = PdfStreamPhase::Outside;
                        self.process_outside_byte(b);
                    }
                }
                PdfStreamPhase::InStream { .. } => {
                    self.push_stream_ring_byte(b);
                }
            }
        }
    }

    fn push_stream_ring_byte(&mut self, b: u8) {
        self.stream_tail_ring.push(b);
        if self.stream_tail_ring.ends_with(b"endstream") {
            let prefix_len = self.stream_tail_ring.len() - 9;
            // Only treat as PDF `endstream` keyword if preceded by PDF EOL/delimiter or start of stream.
            let prev_is_boundary = prefix_len == 0
                || matches!(
                    self.stream_tail_ring[prefix_len - 1],
                    b'\n' | b'\r' | b' ' | b'\t' | b'>' | b']'
                );
            if prev_is_boundary {
                // Strip single optional CR/LF preceding `endstream`.
                let flush_end = if prefix_len >= 2
                    && self.stream_tail_ring[prefix_len - 2] == b'\r'
                    && self.stream_tail_ring[prefix_len - 1] == b'\n'
                {
                    prefix_len - 2
                } else if prefix_len >= 1
                    && matches!(
                        self.stream_tail_ring[prefix_len - 1],
                        b'\n' | b'\r'
                    )
                {
                    prefix_len - 1
                } else {
                    prefix_len
                };
                for i in 0..flush_end {
                    let byte = self.stream_tail_ring[i];
                    self.flush_stream_payload_byte(byte);
                    if self.violation.is_some() {
                        return;
                    }
                }
                self.close_in_stream();
                return;
            }
        }
        if self.stream_tail_ring.len() > 14 {
            let out = self.stream_tail_ring.remove(0);
            self.flush_stream_payload_byte(out);
        }
    }

    pub(in crate::gateway::inspection) fn streaming_violation(
        &self,
    ) -> Option<super::super::BlockViolation> {
        if !self.outside_magic_window.is_empty()
            && let Some(fmt) =
                super::super::signatures::scan_interior_unaligned_magics(
                    &self.outside_magic_window,
                    &[],
                )
        {
            return Some(super::super::BlockViolation::UnencryptedPlaintext(
                fmt,
            ));
        }
        if let PdfStreamPhase::InContinuationProbe { ref buf } = self.phase {
            if let Some(fmt) =
                super::super::signatures::scan_interior_unaligned_magics(
                    buf,
                    &[],
                )
            {
                return Some(
                    super::super::BlockViolation::UnencryptedPlaintext(fmt),
                );
            }
            if !contains_xref_or_trailer_fragment(buf)
                && super::super::entropy::has_long_ascii_prose_run(buf, 128)
            {
                return Some(
                    super::super::BlockViolation::UnencryptedPlaintext(
                        "PDF Document",
                    ),
                );
            }
        }
        self.violation
            .or_else(|| self.verifier.violation())
            .map(|v| match v {
                super::super::BlockViolation::LowEntropy => {
                    super::super::BlockViolation::UnencryptedPlaintext(
                        "PDF Document",
                    )
                }
                other => other,
            })
    }

    pub(in crate::gateway::inspection) fn is_stream_tail_encrypted(
        &self,
    ) -> bool {
        if self.streaming_violation().is_some() {
            return false;
        }
        if (self.outside_paren_depth > 0 || self.outside_in_hex_string)
            && (self.outside_string_buf.len() > 64
                || super::super::entropy::has_long_ascii_prose_run(
                    &self.outside_string_buf,
                    48,
                ))
        {
            return false;
        }
        if !self.is_outside_non_dict_prose_clean() {
            return false;
        }
        if let PdfStreamPhase::InStream {
            is_xmp,
            is_xref_stream,
            ref sample,
            ..
        } = self.phase
            && (is_xmp || is_xref_stream)
        {
            let mut combined = sample.clone();
            if combined.len() < 16_384 && !self.stream_tail_ring.is_empty() {
                let take =
                    (16_384 - combined.len()).min(self.stream_tail_ring.len());
                combined.extend_from_slice(&self.stream_tail_ring[..take]);
            }
            if !combined.is_empty() {
                if is_xmp
                    && (!starts_with_xmp_or_xml_packet(&combined)
                        || super::find_non_xml_interior_magic(&combined)
                            .is_some())
                {
                    return false;
                }
                if is_xref_stream
                    && inspect_pdf_xref_stream_payload(&combined).is_err()
                {
                    return false;
                }
            }
        }
        if let PdfStreamPhase::InContinuationProbe { ref buf } = self.phase {
            if let Some(end_pos) = find_subslice(buf, b"endstream") {
                let after_end = &buf[end_pos + 9..];
                let looks_like_xref_tail = end_pos <= 16_384
                    && !super::super::entropy::has_long_ascii_prose_run(
                        &buf[..end_pos],
                        64,
                    )
                    && !super::super::entropy::has_utf8_prose_span(
                        &buf[..end_pos],
                        64,
                    )
                    && super::super::signatures::scan_interior_unaligned_magics(
                        &buf[..end_pos],
                        &[],
                    )
                    .is_none()
                    && (contains_subslice_local(after_end, b"startxref")
                        || contains_subslice_local(after_end, b"%%EOF")
                        || contains_subslice_local(after_end, b"trailer"));
                if looks_like_xref_tail {
                    return true;
                }
            } else if (contains_xref_or_trailer_fragment(buf)
                && (is_pdf_xref_rows_prefix(buf)
                    || !super::super::entropy::has_long_ascii_prose_run(
                        buf, 256,
                    )))
                || buf.len() < 16
            {
                return true;
            }
            let mut v = super::super::BlockCipherVerifier::new();
            v.push_bytes(buf);
            return v.evaluate_eof(false, 16).is_ok();
        }
        if self.verifier.total_bytes()
            >= super::super::CIPHERTEXT_WINDOW_BYTES as u64
        {
            self.verifier
                .evaluate_eof(
                    false,
                    super::super::CIPHERTEXT_WINDOW_BYTES as u64,
                )
                .is_ok()
        } else if self.verifier.total_bytes() >= 16 {
            self.verifier.evaluate_eof(false, 16).is_ok()
        } else {
            true
        }
    }

    pub(in crate::gateway::inspection) fn xmp_bytes_total(&self) -> u64 {
        self.xmp_bytes_total
    }

    pub(in crate::gateway::inspection) fn xref_stream_total(&self) -> u64 {
        self.xref_stream_total
    }

    pub(in crate::gateway::inspection) fn outside_low_entropy_string_bytes(
        &self,
    ) -> u64 {
        self.outside_low_entropy_string_bytes as u64
    }

    pub(in crate::gateway::inspection) fn started_in_cipher_stream(
        &self,
    ) -> bool {
        if self.started_in_cipher_stream {
            return true;
        }
        if let PdfStreamPhase::InContinuationProbe { ref buf } = self.phase {
            return !buf.is_empty() && !contains_xref_or_trailer_fragment(buf);
        }
        false
    }

    pub(in crate::gateway::inspection) fn ended_in_cipher_stream(
        &self,
    ) -> bool {
        match self.phase {
            PdfStreamPhase::InStream {
                is_xmp: false,
                is_xref_stream: false,
                ..
            } => true,
            PdfStreamPhase::InContinuationProbe { ref buf } => {
                !buf.is_empty() && !contains_xref_or_trailer_fragment(buf)
            }
            _ => false,
        }
    }

    pub(in crate::gateway::inspection) fn eof_unencrypted_format(
        &self,
    ) -> Option<&'static str> {
        if self.verifier.total_bytes() >= 16
            && let Err(super::super::BlockViolation::UnencryptedPlaintext(fmt)) =
                self.verifier.evaluate_eof(false, 16)
        {
            return Some(fmt);
        }
        None
    }
}

/// Returns `true` if `tail` looks like a PDF cross-reference table or trailer/`%%EOF` fragment
/// (used to avoid false mid-stream aborts on `< 4 KiB` out-of-order `Part 2..N` PDF tail probes).
pub(in crate::gateway::inspection) fn contains_xref_or_trailer_fragment(
    tail: &[u8],
) -> bool {
    contains_subslice_local(tail, b"\nxref\n")
        || contains_subslice_local(tail, b"\nxref\r\n")
        || contains_subslice_local(tail, b"\ntrailer")
        || contains_subslice_local(tail, b"\rtrailer")
        || contains_subslice_local(tail, b"startxref")
        || is_pdf_xref_rows_prefix(tail)
}

fn contains_subslice_local(haystack: &[u8], needle: &[u8]) -> bool {
    find_subslice(haystack, needle).is_some()
}
