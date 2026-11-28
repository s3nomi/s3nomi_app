//! Magic-byte format detection, `mimetype` 146-signature mapping, and high-entropy false-positive guards.

use super::InspectionBuffer;
use super::containers::{
    ContainerVerdict, archives, envelopes, has_encrypted_secondary_container,
    pdf,
};
use super::entropy::has_whatwg_binary_bytes;

/// Maps a detected MIME string to a compile-time `'static` string literal without heap allocation or leaking.
pub(crate) fn static_mime_str(mime: &str) -> &'static str {
    let base = mime.split(';').next().unwrap_or(mime).trim();
    match base {
        "application/dicom" => "application/dicom",
        "application/epub+zip" => "application/epub+zip",
        "application/fits" => "application/fits",
        "application/geo+json" => "application/geo+json",
        "application/gzip" => "application/gzip",
        "application/jar" => "application/jar",
        "application/javascript" => "application/javascript",
        "application/json" => "application/json",
        "application/lzip" => "application/lzip",
        "application/marc" => "application/marc",
        "application/msword" => "application/msword",
        "application/octet-stream" => "application/octet-stream",
        "application/ogg" => "application/ogg",
        "application/pdf" => "application/pdf",
        "application/pkcs7-signature" => "application/pkcs7-signature",
        "application/postscript" => "application/postscript",
        "application/tzif" => "application/tzif",
        "application/vnd.apple.mpegurl" => "application/vnd.apple.mpegurl",
        "application/vnd.debian.binary-package" => {
            "application/vnd.debian.binary-package"
        }
        "application/vnd.fdf" => "application/vnd.fdf",
        "application/vnd.microsoft.portable-executable" => {
            "application/vnd.microsoft.portable-executable"
        }
        "application/vnd.ms-cab-compressed" => {
            "application/vnd.ms-cab-compressed"
        }
        "application/vnd.ms-excel" => "application/vnd.ms-excel",
        "application/vnd.ms-fontobject" => "application/vnd.ms-fontobject",
        "application/vnd.ms-outlook" => "application/vnd.ms-outlook",
        "application/vnd.ms-powerpoint" => "application/vnd.ms-powerpoint",
        "application/vnd.ms-publisher" => "application/vnd.ms-publisher",
        "application/vnd.nintendo.snes.rom" => {
            "application/vnd.nintendo.snes.rom"
        }
        "application/vnd.oasis.opendocument.chart" => {
            "application/vnd.oasis.opendocument.chart"
        }
        "application/vnd.oasis.opendocument.formula" => {
            "application/vnd.oasis.opendocument.formula"
        }
        "application/vnd.oasis.opendocument.graphics" => {
            "application/vnd.oasis.opendocument.graphics"
        }
        "application/vnd.oasis.opendocument.graphics-template" => {
            "application/vnd.oasis.opendocument.graphics-template"
        }
        "application/vnd.oasis.opendocument.presentation" => {
            "application/vnd.oasis.opendocument.presentation"
        }
        "application/vnd.oasis.opendocument.presentation-template" => {
            "application/vnd.oasis.opendocument.presentation-template"
        }
        "application/vnd.oasis.opendocument.spreadsheet" => {
            "application/vnd.oasis.opendocument.spreadsheet"
        }
        "application/vnd.oasis.opendocument.spreadsheet-template" => {
            "application/vnd.oasis.opendocument.spreadsheet-template"
        }
        "application/vnd.oasis.opendocument.text" => {
            "application/vnd.oasis.opendocument.text"
        }
        "application/vnd.oasis.opendocument.text-template" => {
            "application/vnd.oasis.opendocument.text-template"
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation"
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        }
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        }
        "application/vnd.rn-realmedia-vbr" => {
            "application/vnd.rn-realmedia-vbr"
        }
        "application/vnd.shp" => "application/vnd.shp",
        "application/vnd.shx" => "application/vnd.shx",
        "application/vnd.sqlite3" => "application/vnd.sqlite3",
        "application/vnd.sun.xml.calc" => "application/vnd.sun.xml.calc",
        "application/wasm" => "application/wasm",
        "application/x-7z-compressed" => "application/x-7z-compressed",
        "application/x-archive" => "application/x-archive",
        "application/x-bittorrent" => "application/x-bittorrent",
        "application/x-bzip2" => "application/x-bzip2",
        "application/x-chrome-extension" => "application/x-chrome-extension",
        "application/x-coredump" => "application/x-coredump",
        "application/x-cpio" => "application/x-cpio",
        "application/x-dbf" => "application/x-dbf",
        "application/x-elf" => "application/x-elf",
        "application/x-executable" => "application/x-executable",
        "application/x-installshield" => "application/x-installshield",
        "application/x-java-applet" => "application/x-java-applet",
        "application/x-mach-binary" => "application/x-mach-binary",
        "application/x-mobipocket-ebook" => "application/x-mobipocket-ebook",
        "application/x-ms-installer" => "application/x-ms-installer",
        "application/x-ms-reader" => "application/x-ms-reader",
        "application/x-ms-shortcut" => "application/x-ms-shortcut",
        "application/x-msaccess" => "application/x-msaccess",
        "application/x-object" => "application/x-object",
        "application/x-ole-storage" => "application/x-ole-storage",
        "application/x-rar-compressed" => "application/x-rar-compressed",
        "application/x-rpm" => "application/x-rpm",
        "application/x-sharedlib" => "application/x-sharedlib",
        "application/x-shockwave-flash" => "application/x-shockwave-flash",
        "application/x-tar" => "application/x-tar",
        "application/x-xar" => "application/x-xar",
        "application/x-xz" => "application/x-xz",
        "application/zip" => "application/zip",
        "application/zstd" => "application/zstd",
        "audio/aac" => "audio/aac",
        "audio/aiff" => "audio/aiff",
        "audio/amr" => "audio/amr",
        "audio/ape" => "audio/ape",
        "audio/basic" => "audio/basic",
        "audio/flac" => "audio/flac",
        "audio/midi" => "audio/midi",
        "audio/mp4" => "audio/mp4",
        "audio/mpeg" => "audio/mpeg",
        "audio/musepack" => "audio/musepack",
        "audio/ogg" => "audio/ogg",
        "audio/qcelp" => "audio/qcelp",
        "audio/wav" => "audio/wav",
        "audio/x-m4a" => "audio/x-m4a",
        "audio/x-unknown" => "audio/x-unknown",
        "font/collection" => "font/collection",
        "font/otf" => "font/otf",
        "font/ttf" => "font/ttf",
        "font/woff" => "font/woff",
        "font/woff2" => "font/woff2",
        "image/avif" => "image/avif",
        "image/bmp" => "image/bmp",
        "image/bpg" => "image/bpg",
        "image/gif" => "image/gif",
        "image/heic" => "image/heic",
        "image/heic-sequence" => "image/heic-sequence",
        "image/heif" => "image/heif",
        "image/heif-sequence" => "image/heif-sequence",
        "image/jp2" => "image/jp2",
        "image/jpeg" => "image/jpeg",
        "image/jpm" => "image/jpm",
        "image/jpx" => "image/jpx",
        "image/jxl" => "image/jxl",
        "image/jxr" => "image/jxr",
        "image/jxs" => "image/jxs",
        "image/png" => "image/png",
        "image/svg+xml" => "image/svg+xml",
        "image/tiff" => "image/tiff",
        "image/vnd.adobe.photoshop" => "image/vnd.adobe.photoshop",
        "image/vnd.djvu" => "image/vnd.djvu",
        "image/vnd.dwg" => "image/vnd.dwg",
        "image/vnd.mozilla.apng" => "image/vnd.mozilla.apng",
        "image/vnd.radiance" => "image/vnd.radiance",
        "image/webp" => "image/webp",
        "image/x-gimp-gbr" => "image/x-gimp-gbr",
        "image/x-gimp-pat" => "image/x-gimp-pat",
        "image/x-icns" => "image/x-icns",
        "image/x-icon" => "image/x-icon",
        "image/x-xcf" => "image/x-xcf",
        "image/x-xpixmap" => "image/x-xpixmap",
        "model/gltf-binary" => "model/gltf-binary",
        "text/html" => "text/html",
        "text/plain" => "text/plain",
        "text/rtf" => "text/rtf",
        "text/x-lua" => "text/x-lua",
        "text/x-perl" => "text/x-perl",
        "text/x-php" => "text/x-php",
        "text/x-python" => "text/x-python",
        "text/xml" => "text/xml",
        "video/3gpp" => "video/3gpp",
        "video/3gpp2" => "video/3gpp2",
        "video/mp4" => "video/mp4",
        "video/mpeg" => "video/mpeg",
        "video/ogg" => "video/ogg",
        "video/quicktime" => "video/quicktime",
        "video/webm" => "video/webm",
        "video/x-flv" => "video/x-flv",
        "video/x-m4v" => "video/x-m4v",
        "video/x-matroska" => "video/x-matroska",
        "video/x-ms-asf" => "video/x-ms-asf",
        "video/x-msvideo" => "video/x-msvideo",
        _ => "Unencrypted File",
    }
}

/// Validates that `slice` starts with a well-formed 10-byte GZIP header.
pub(in crate::gateway::inspection) fn is_valid_gzip_header(
    slice: &[u8],
) -> bool {
    slice.len() >= 10
        && slice[0..2] == [0x1F, 0x8B]
        && slice[2] == 0x08
        && (slice[3] & 0xE0) == 0
        && matches!(slice[8], 0 | 2 | 4)
}

/// Validates that `slice` starts with a well-formed JPEG SOI marker and initial segment.
pub(in crate::gateway::inspection) fn is_valid_jpeg_header(
    slice: &[u8],
    high_entropy: bool,
) -> bool {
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
pub(in crate::gateway::inspection) fn is_valid_id3_header(
    slice: &[u8],
    high_entropy: bool,
) -> bool {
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
pub(in crate::gateway::inspection) fn is_valid_bzip2_header(
    slice: &[u8],
) -> bool {
    slice.len() >= 10
        && slice.starts_with(b"BZh")
        && matches!(slice[3], b'1'..=b'9')
        && (&slice[4..10] == b"1AY&SY"
            || slice[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90])
}

/// Validates that `slice` starts with a well-formed ISO BMFF (`ftyp`) box header.
pub(in crate::gateway::inspection) fn is_valid_ftyp_header(
    slice: &[u8],
    high_entropy: bool,
) -> bool {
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

/// Validates that `slice` starts with a well-formed QuickTime atom header (`ftyp`, `moov`, `wide`, `mdat`, `free`, `skip`, `pnot`).
pub(in crate::gateway::inspection) fn is_valid_quicktime_header(
    slice: &[u8],
    high_entropy: bool,
) -> bool {
    if slice.len() < 12 {
        return false;
    }
    if &slice[4..8] == b"ftyp" {
        return is_valid_ftyp_header(slice, high_entropy);
    }
    let atom_size =
        u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    if atom_size < 8 {
        return false;
    }
    if !high_entropy {
        return true;
    }
    if &slice[..8] == b"\x00\x00\x00\x08wide" {
        if slice.len() < 16 {
            return false;
        }
        let next_size =
            u32::from_be_bytes([slice[8], slice[9], slice[10], slice[11]]);
        return (next_size >= 8 || next_size == 1)
            && matches!(
                &slice[12..16],
                b"mdat" | b"moov" | b"free" | b"skip" | b"pnot"
            );
    }
    if &slice[4..8] == b"moov" {
        if slice.len() < 16 || slice[0] != 0x00 || atom_size < 16 {
            return false;
        }
        let child_size =
            u32::from_be_bytes([slice[8], slice[9], slice[10], slice[11]]);
        return child_size >= 8
            && child_size <= atom_size.saturating_sub(8)
            && matches!(
                &slice[12..16],
                b"mvhd"
                    | b"cmov"
                    | b"trak"
                    | b"udta"
                    | b"clip"
                    | b"ctab"
                    | b"free"
                    | b"skip"
                    | b"wide"
            );
    }
    if matches!(&slice[4..8], b"free" | b"skip" | b"pnot" | b"mdat") {
        let next_off = atom_size as usize;
        if next_off >= 8 && next_off.saturating_add(8) <= slice.len() {
            let next_size = u32::from_be_bytes([
                slice[next_off],
                slice[next_off + 1],
                slice[next_off + 2],
                slice[next_off + 3],
            ]);
            let next_type = &slice[next_off + 4..next_off + 8];
            return (next_size >= 8 || next_size == 1)
                && matches!(
                    next_type,
                    b"moov"
                        | b"mdat"
                        | b"ftyp"
                        | b"wide"
                        | b"free"
                        | b"skip"
                        | b"pnot"
                );
        }
    }
    false
}

/// Returns `true` if `suffix` is empty or a valid interpreter version suffix (e.g. `8`, `8.2`).
fn is_valid_php_interp_suffix(suffix: &[u8]) -> bool {
    suffix.is_empty()
        || (suffix[0].is_ascii_digit()
            && suffix
                .iter()
                .all(|&b| b.is_ascii_digit() || b == b'.' || b == b'-'))
}

/// Returns `true` if `slice` begins with an explicit `<?php` tag or PHP `#!` shebang.
pub(in crate::gateway::inspection) fn starts_with_explicit_php_signature(
    slice: &[u8],
) -> bool {
    if slice.len() >= 6
        && slice[..5].eq_ignore_ascii_case(b"<?php")
        && (slice[5].is_ascii_whitespace() || matches!(slice[5], b'/' | b'*'))
    {
        return true;
    }
    if slice.starts_with(b"#!") {
        let line_end = slice
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(slice.len());
        let first_line = slice[2..line_end].trim_ascii();
        if first_line.is_empty() {
            return false;
        }
        if let Some(after_env) = first_line.strip_prefix(b"/usr/bin/env") {
            if after_env.is_empty() || !after_env[0].is_ascii_whitespace() {
                return false;
            }
            let mut tokens = after_env
                .split(|b| b.is_ascii_whitespace())
                .filter(|t| !t.is_empty());
            while let Some(tok) = tokens.next() {
                if matches!(tok, b"-u" | b"--unset" | b"-C" | b"--chdir") {
                    let _ = tokens.next();
                    continue;
                }
                if tok.starts_with(b"-") || tok.contains(&b'=') {
                    continue;
                }
                let cmd_base = tok.rsplit(|&b| b == b'/').next().unwrap_or(tok);
                return cmd_base
                    .strip_prefix(b"php")
                    .is_some_and(is_valid_php_interp_suffix);
            }
            return false;
        }
        let Some(cmd) = first_line
            .split(|b| b.is_ascii_whitespace())
            .find(|t| !t.is_empty())
        else {
            return false;
        };
        for prefix in [
            &b"/usr/local/bin/php"[..],
            &b"/usr/bin/php"[..],
            &b"/bin/php"[..],
        ] {
            if let Some(suffix) = cmd.strip_prefix(prefix)
                && is_valid_php_interp_suffix(suffix)
            {
                return true;
            }
        }
    }
    false
}

/// Validates that `slice` starts with a well-formed SWF (`FWS`, `CWS`, or `ZWS`) header.
pub(in crate::gateway::inspection) fn is_valid_swf_header(
    slice: &[u8],
) -> bool {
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
pub(in crate::gateway::inspection) fn is_valid_marc21(slice: &[u8]) -> bool {
    slice.len() >= 24
        && &slice[20..24] == b"4500"
        && slice[..5].iter().all(|b| b.is_ascii_digit())
        && slice[12..17].iter().all(|b| b.is_ascii_digit())
        && slice[..2048.min(slice.len())].contains(&0x1E)
}

/// Returns `true` if `mime` is a text-based MIME type prone to false positives on random ciphertext.
pub(in crate::gateway::inspection) fn is_text_child_mime(mime: &str) -> bool {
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

/// Guards against short prefix collisions and `mimetype-0.1.6` false positives on binary/high-entropy ciphertext.
#[cfg(test)]
pub(in crate::gateway::inspection) fn is_mimetype_false_positive(
    mime: &str,
    buffer: &InspectionBuffer,
    high_entropy: bool,
) -> bool {
    is_mimetype_false_positive_slice(mime, buffer.as_slice(), high_entropy)
}

fn is_mimetype_false_positive_slice(
    mime: &str,
    slice: &[u8],
    high_entropy: bool,
) -> bool {
    (mime == "application/marc" && !is_valid_marc21(slice))
        || mime == "application/x-bzip2"
        || (is_text_child_mime(mime)
            && (high_entropy || has_whatwg_binary_bytes(slice)))
        || (high_entropy
            && ((mime == "image/bmp"
                && slice.get(6..10) != Some(&[0, 0, 0, 0]))
                || (mime == "application/vnd.microsoft.portable-executable"
                    && slice.get(2..4).is_none_or(|b| {
                        u16::from_le_bytes([b[0], b[1]]) > 512
                    }))
                || mime == "audio/aac"
                || mime == "audio/mpeg"
                || (mime == "image/jxl"
                    && !slice.starts_with(
                        b"\x00\x00\x00\x0cJXL\x20\x0d\x0a\x87\x0a",
                    ))
                || mime == "application/gzip"
                || mime == "application/zip"
                || mime == "image/jpeg"
                || (mime == "application/x-shockwave-flash"
                    && !is_valid_swf_header(slice))
                || (mime == "video/quicktime"
                    && !is_valid_quicktime_header(slice, high_entropy))
                || (slice.get(4..8) == Some(b"ftyp".as_slice())
                    && !is_valid_ftyp_header(slice, high_entropy))))
}

/// Zero-copy slice implementation of [`detect_unencrypted_format`].
pub(in crate::gateway::inspection) fn detect_unencrypted_format_slice(
    slice: &[u8],
    entropy: f64,
    effective_threshold: f64,
) -> Option<&'static str> {
    if slice.len() < 10 {
        return None;
    }
    let high_entropy =
        entropy >= effective_threshold && (slice.len() >= 16 || entropy >= 4.0);

    // 1. Explicit magic byte checks for common media/document/archive formats
    match pdf::inspect_pdf_container(slice) {
        ContainerVerdict::EncryptedHeaderOnly
        | ContainerVerdict::EncryptedPayload(_) => return None,
        ContainerVerdict::Unencrypted(label) => return Some(label),
        ContainerVerdict::NotMatched => {}
    }
    if slice.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("PNG Image");
    }
    if is_valid_jpeg_header(slice, high_entropy) {
        return Some("JPEG Image");
    }
    if slice.starts_with(b"GIF87a") || slice.starts_with(b"GIF89a") {
        return Some("GIF Image");
    }
    if is_valid_ftyp_header(slice, high_entropy) {
        return Some("MP4/MOV Video");
    }
    if is_valid_id3_header(slice, high_entropy)
        || (slice.starts_with(&[0xFF, 0xFB]) && !high_entropy)
    {
        return Some("MP3 Audio");
    }
    if slice.starts_with(b"RIFF") {
        return Some("RIFF/WAVE Container");
    }

    // Unencrypted Archives
    if slice.starts_with(&[0x1F, 0x8B])
        && (!high_entropy || is_valid_gzip_header(slice))
    {
        return Some("GZIP Archive");
    }
    if is_valid_bzip2_header(slice) {
        return Some("BZIP2 Archive");
    }
    if slice.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some("ZSTD Archive");
    }
    if slice.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some("XZ Archive");
    }
    match archives::inspect_7z_container(slice) {
        ContainerVerdict::EncryptedHeaderOnly
        | ContainerVerdict::EncryptedPayload(_) => return None,
        ContainerVerdict::Unencrypted(label) => return Some(label),
        ContainerVerdict::NotMatched => {}
    }

    // Zip Archives (including multi-entry directory zips, WinZip AES, encrypted ODF/EPUB, and spanned PK\x07\x08 zips)
    match archives::inspect_zip_container(slice) {
        ContainerVerdict::EncryptedHeaderOnly
        | ContainerVerdict::EncryptedPayload(_) => return None,
        ContainerVerdict::Unencrypted(label) => return Some(label),
        ContainerVerdict::NotMatched => {}
    }

    // Encrypted RAR4 / RAR5, encrypted OLE2 / MS Office, DER PKCS#7 / CMS, and age/OpenPGP/KDF envelopes
    match envelopes::inspect_envelope_container(slice) {
        ContainerVerdict::EncryptedHeaderOnly
        | ContainerVerdict::EncryptedPayload(_) => return None,
        ContainerVerdict::Unencrypted(label) => return Some(label),
        ContainerVerdict::NotMatched => {}
    }
    if has_encrypted_secondary_container(slice) {
        return None;
    }

    if is_valid_marc21(slice) && !high_entropy {
        return Some("application/marc");
    }
    if starts_with_explicit_php_signature(slice) {
        return Some("text/x-php");
    }

    // 2. Comprehensive MIME type signature detection via the `mimetype` crate
    let detected = mimetype::detect(slice);
    let mime = detected.mime.as_str();
    if mime != "application/octet-stream"
        && !mime.starts_with("text/plain")
        && !is_mimetype_false_positive_slice(mime, slice, high_entropy)
    {
        return Some(static_mime_str(mime));
    }

    None
}

/// Checks if a payload buffer matches known unencrypted magic bytes or MIME signatures.
/// Returns `Some(format_description)` if an unencrypted format is detected, or `None` if unknown/encrypted.
pub fn detect_unencrypted_format(
    buffer: &InspectionBuffer,
    entropy: f64,
    effective_threshold: f64,
) -> Option<&'static str> {
    detect_unencrypted_format_slice(
        buffer.as_slice(),
        entropy,
        effective_threshold,
    )
}
