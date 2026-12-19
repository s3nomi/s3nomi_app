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

/// Parses an RFC 1952 GZIP header (including optional `FEXTRA`, `FNAME`, `FCOMMENT`, and `FHCRC` CRC16),
/// returning the byte offset where the raw RFC 1951 DEFLATE stream begins.
fn parse_gzip_header_end(slice: &[u8]) -> Option<usize> {
    if slice.len() < 10 || slice[0..2] != [0x1F, 0x8B] || slice[2] != 0x08 {
        return None;
    }
    let flg = slice[3];
    if (flg & 0xE0) != 0
        || !matches!(slice[8], 0 | 2 | 4)
        || !matches!(slice[9], 0..=19 | 255)
    {
        return None;
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        let lb = slice.get(pos..pos + 2)?;
        let xlen = usize::from(u16::from_le_bytes([lb[0], lb[1]]));
        pos = pos.checked_add(2)?.checked_add(xlen)?;
        if pos > slice.len() {
            return None;
        }
    }
    if (flg & 0x08) != 0 {
        let rest = slice.get(pos..)?;
        let nul = rest.iter().position(|&b| b == 0)?;
        let fname = &rest[..nul];
        if fname.len() > 1_024 || !fname.iter().all(|&b| b >= 0x20 && b != 0x7F)
        {
            return None;
        }
        pos += nul + 1;
    }
    if (flg & 0x10) != 0 {
        let rest = slice.get(pos..)?;
        let nul = rest.iter().position(|&b| b == 0)?;
        let fcomment = &rest[..nul];
        if fcomment.len() > 4_096
            || !fcomment
                .iter()
                .all(|&b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
        {
            return None;
        }
        pos += nul + 1;
    }
    if (flg & 0x02) != 0 {
        let cb = slice.get(pos..pos + 2)?;
        let expected_crc16 = u16::from_le_bytes([cb[0], cb[1]]);
        if (super::zlib::crc32_ieee(&slice[..pos]) as u16) != expected_crc16 {
            return None;
        }
        pos += 2;
    }
    Some(pos)
}

fn is_valid_gzip_header_with_depth(
    slice: &[u8],
    high_entropy: bool,
    zlib_depth: u8,
) -> bool {
    let Some(hdr_end) = parse_gzip_header_end(slice) else {
        return false;
    };
    if !high_entropy {
        return true;
    }
    super::zlib::is_unencrypted_raw_deflate_prefix(
        &slice[hdr_end..],
        usize::from(zlib_depth),
    )
}

/// Validates that `slice` starts with a well-formed RFC 1952 GZIP header and, on high-entropy slices,
/// a valid RFC 1951 DEFLATE stream immediately following the header.
#[cfg(test)]
pub(in crate::gateway::inspection) fn is_valid_gzip_header(
    slice: &[u8],
    high_entropy: bool,
) -> bool {
    is_valid_gzip_header_with_depth(slice, high_entropy, 0)
}

fn parse_jpeg_marker_at(
    slice: &[u8],
    off: usize,
) -> Option<(u8, usize, usize)> {
    if slice.get(off) != Some(&0xFF) {
        return None;
    }
    let mut m_pos = off + 1;
    for _ in 0..4 {
        if slice.get(m_pos) == Some(&0xFF) {
            m_pos += 1;
        } else {
            break;
        }
    }
    let &m = slice.get(m_pos)?;
    if !matches!(
        m,
        0xC0..=0xC7 | 0xC9..=0xCF | 0xDA | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE
    ) {
        return None;
    }
    let lb = slice.get(m_pos + 1..m_pos + 3)?;
    let seg_len = usize::from(u16::from_be_bytes([lb[0], lb[1]]));
    if seg_len < 2 {
        return None;
    }
    let ok = match m {
        0xDD => seg_len == 4,
        0xDA => matches!(seg_len, 8 | 10 | 12 | 14),
        0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
            matches!(seg_len, 11 | 14 | 17 | 20)
                && slice
                    .get(m_pos + 3)
                    .is_none_or(|&p| matches!(p, 8 | 12 | 16))
        }
        0xDB => {
            (67..=518).contains(&seg_len)
                && slice
                    .get(m_pos + 3)
                    .is_none_or(|&q| (q >> 4) <= 1 && (q & 0x0F) <= 3)
        }
        0xC4 => (19..=1024).contains(&seg_len),
        _ => seg_len <= 16_384,
    };
    if !ok {
        return None;
    }
    Some((m, seg_len, m_pos + 1 + seg_len))
}

fn is_valid_jpeg_dqt_segment(slice: &[u8], seg_len: usize) -> bool {
    if !(67..=518).contains(&seg_len) {
        return false;
    }
    let Some(end) = 4usize.checked_add(seg_len) else {
        return false;
    };
    if end > slice.len() {
        return false;
    }
    let mut q_pos = 6usize;
    while q_pos < end {
        let pq_tq = slice[q_pos];
        let pq = pq_tq >> 4;
        let tq = pq_tq & 0x0F;
        if pq > 1 || tq > 3 {
            return false;
        }
        let step = 1 + if pq == 0 { 64 } else { 128 };
        q_pos += step;
    }
    q_pos == end
}

/// Validates that `slice` starts with a well-formed JPEG SOI marker and initial segment (`>= 56` bits on high entropy).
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
        0xC0..=0xC7 | 0xC9..=0xCF | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE
    );
    if !valid_marker {
        return false;
    }
    if !high_entropy {
        return true;
    }
    let seg_len = usize::from(u16::from_be_bytes([slice[4], slice[5]]));
    if seg_len < 2 {
        return false;
    }
    let next_off = 4 + seg_len;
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
        0xE2 => {
            (slice.len() >= 18 && &slice[6..18] == b"ICC_PROFILE\0")
                || (slice.len() >= 10 && &slice[6..10] == b"MPF\0")
                || (seg_len <= 16_384
                    && parse_jpeg_marker_at(slice, next_off).is_some_and(
                        |(_, _, off3)| {
                            parse_jpeg_marker_at(slice, off3).is_some()
                        },
                    ))
        }
        0xEE => slice.len() >= 11 && &slice[6..11] == b"Adobe",
        0xDB => {
            is_valid_jpeg_dqt_segment(slice, seg_len)
                && parse_jpeg_marker_at(slice, next_off).is_some()
        }
        0xC4 => {
            if !(19..=1024).contains(&seg_len) || slice.len() < 23 {
                return false;
            }
            let tc_th = slice[6];
            let counts_sum: usize =
                slice[7..23].iter().map(|&b| usize::from(b)).sum();
            (tc_th >> 4) <= 1
                && (tc_th & 0x0F) <= 3
                && counts_sum <= 256
                && 19 + counts_sum <= seg_len
                && parse_jpeg_marker_at(slice, next_off).is_some()
        }
        0xDD => {
            seg_len == 4
                && parse_jpeg_marker_at(slice, next_off).is_some_and(
                    |(_, _, off3)| parse_jpeg_marker_at(slice, off3).is_some(),
                )
        }
        0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
            if slice.len() < 12 {
                return false;
            }
            let precision = slice[6];
            let height = u16::from_be_bytes([slice[7], slice[8]]);
            let width = u16::from_be_bytes([slice[9], slice[10]]);
            let ncomp = slice[11];
            matches!(precision, 8 | 12 | 16)
                && height > 0
                && width > 0
                && (1..=4).contains(&ncomp)
                && seg_len == 8 + 3 * usize::from(ncomp)
                && parse_jpeg_marker_at(slice, next_off).is_some()
        }
        _ => {
            (2..=16_384).contains(&seg_len)
                && parse_jpeg_marker_at(slice, next_off).is_some_and(
                    |(_, _, off3)| parse_jpeg_marker_at(slice, off3).is_some(),
                )
        }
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

/// Computes the 32-bit `xxHash32` digest (`seed` = `0` for LZ4 frame header descriptors).
pub(in crate::gateway::inspection) fn xxh32(input: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    let mut idx = 0usize;
    let mut acc = if input.len() >= 16 {
        let mut v1 = seed.wrapping_add(P1).wrapping_add(P2);
        let mut v2 = seed.wrapping_add(P2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(P1);
        while idx + 16 <= input.len() {
            let l1 = u32::from_le_bytes([
                input[idx],
                input[idx + 1],
                input[idx + 2],
                input[idx + 3],
            ]);
            let l2 = u32::from_le_bytes([
                input[idx + 4],
                input[idx + 5],
                input[idx + 6],
                input[idx + 7],
            ]);
            let l3 = u32::from_le_bytes([
                input[idx + 8],
                input[idx + 9],
                input[idx + 10],
                input[idx + 11],
            ]);
            let l4 = u32::from_le_bytes([
                input[idx + 12],
                input[idx + 13],
                input[idx + 14],
                input[idx + 15],
            ]);
            v1 = v1
                .wrapping_add(l1.wrapping_mul(P2))
                .rotate_left(13)
                .wrapping_mul(P1);
            v2 = v2
                .wrapping_add(l2.wrapping_mul(P2))
                .rotate_left(13)
                .wrapping_mul(P1);
            v3 = v3
                .wrapping_add(l3.wrapping_mul(P2))
                .rotate_left(13)
                .wrapping_mul(P1);
            v4 = v4
                .wrapping_add(l4.wrapping_mul(P2))
                .rotate_left(13)
                .wrapping_mul(P1);
            idx += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        seed.wrapping_add(P5)
    };

    acc = acc.wrapping_add(input.len() as u32);
    while idx + 4 <= input.len() {
        let lane = u32::from_le_bytes([
            input[idx],
            input[idx + 1],
            input[idx + 2],
            input[idx + 3],
        ]);
        acc = acc
            .wrapping_add(lane.wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        idx += 4;
    }
    while idx < input.len() {
        acc = acc
            .wrapping_add(u32::from(input[idx]).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        idx += 1;
    }
    acc ^= acc >> 15;
    acc = acc.wrapping_mul(P2);
    acc ^= acc >> 13;
    acc = acc.wrapping_mul(P3);
    acc ^= acc >> 16;
    acc
}

/// Validates an LZ4 Frame header (`04 22 4D 18`), `FLG`/`BD` reserved bits, 1-byte `xxHash32` descriptor checksum, and first block bound (`>= 58` bits).
pub(in crate::gateway::inspection) fn is_valid_lz4_frame(slice: &[u8]) -> bool {
    if slice.len() < 11 || slice[0..4] != [0x04, 0x22, 0x4D, 0x18] {
        return false;
    }
    let flg = slice[4];
    let bd = slice[5];
    if (flg >> 6) != 0b01 || (flg & 0x02) != 0 || (bd & 0x8F) != 0 {
        return false;
    }
    let block_max_id = (bd >> 4) & 0x07;
    let max_block_bytes = match block_max_id {
        4 => 65_536u32,
        5 => 262_144,
        6 => 1_048_576,
        7 => 4_194_304,
        _ => return false,
    };
    let desc_len = 2usize
        + if (flg & 0x08) != 0 { 8 } else { 0 }
        + if (flg & 0x01) != 0 { 4 } else { 0 };
    if slice.len() < 4 + desc_len + 5 {
        return false;
    }
    let expected_hc = ((xxh32(&slice[4..4 + desc_len], 0) >> 8) & 0xFF) as u8;
    if slice[4 + desc_len] != expected_hc {
        return false;
    }
    let bs_off = 5 + desc_len;
    let block_size_raw = u32::from_le_bytes([
        slice[bs_off],
        slice[bs_off + 1],
        slice[bs_off + 2],
        slice[bs_off + 3],
    ]);
    if block_size_raw == 0 {
        return true;
    }
    let block_len = block_size_raw & 0x7FFF_FFFF;
    block_len > 0 && block_len <= max_block_bytes
}

fn read_thrift_u32_varint(buf: &[u8]) -> Option<(u32, usize)> {
    let mut val = 0u32;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().take(5).enumerate() {
        if idx == 4 && (b & 0xF0) != 0 {
            return None;
        }
        val |= u32::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
        shift += 7;
    }
    None
}

fn has_valid_parquet_page_header_at_4(slice: &[u8]) -> bool {
    if slice.len() < 12 || slice.get(4) != Some(&0x15) {
        return false;
    }
    let page_type_zz = slice[5];
    if !matches!(page_type_zz, 0x00 | 0x02 | 0x04 | 0x06) {
        return false;
    }
    let page_type = page_type_zz >> 1;
    let mut pos = 6usize;
    if slice.get(pos) != Some(&0x15) {
        return false;
    }
    pos += 1;
    let Some((uncomp_zz, n1)) =
        slice.get(pos..).and_then(read_thrift_u32_varint)
    else {
        return false;
    };
    pos += n1;
    if (uncomp_zz & 1) != 0 || (uncomp_zz >> 1) > 512 * 1024 * 1024 {
        return false;
    }
    if slice.get(pos) != Some(&0x15) {
        return false;
    }
    pos += 1;
    let Some((comp_zz, n2)) = slice.get(pos..).and_then(read_thrift_u32_varint)
    else {
        return false;
    };
    pos += n2;
    if (comp_zz & 1) != 0 || (comp_zz >> 1) > 512 * 1024 * 1024 {
        return false;
    }
    let mut prev_field = 3u8;
    if slice.get(pos) == Some(&0x15) {
        pos += 1;
        let Some((_, nc)) = slice.get(pos..).and_then(read_thrift_u32_varint)
        else {
            return false;
        };
        pos += nc;
        prev_field = 4;
    }
    let target_field = 5 + page_type;
    let expected_sub_tag = ((target_field - prev_field) << 4) | 0x0C;
    if slice.get(pos) != Some(&expected_sub_tag) {
        return false;
    }
    // DataPage, DictionaryPage, and DataPageV2 sub-headers all begin with `1: required i32 num_values` (`0x15`).
    if matches!(page_type, 0 | 2 | 3) {
        slice.get(pos + 1) == Some(&0x15)
    } else {
        slice.len() > pos + 1
    }
}

/// Validates an Apache Parquet (`PAR1`) payload via Thrift Compact footer or leading `PageHeader` / `FileMetaData` / `SBBF` invariants (`>= 59–88` bits).
pub(in crate::gateway::inspection) fn is_valid_parquet(slice: &[u8]) -> bool {
    if slice.len() < 12 || !slice.starts_with(b"PAR1") {
        return false;
    }
    // 1. Complete Parquet buffer with trailing `[FileMetaData][footer_len: u32 LE]["PAR1"]`
    if slice[slice.len() - 4..] == *b"PAR1" {
        let footer_len = u32::from_le_bytes([
            slice[slice.len() - 8],
            slice[slice.len() - 7],
            slice[slice.len() - 6],
            slice[slice.len() - 5],
        ]) as usize;
        if footer_len >= 6
            && 4usize.saturating_add(footer_len).saturating_add(8)
                <= slice.len()
        {
            let meta_start = slice.len() - 8 - footer_len;
            let meta_end = slice.len() - 8;
            if slice[meta_start] == 0x15
                && matches!(slice[meta_start + 1], 0x02 | 0x04 | 0x06 | 0x08)
                && slice[meta_end - 1] == 0x00
            {
                return true;
            }
        }
    }
    // 2. Leading Thrift Compact `PageHeader` at offset 4 (`> 256 KiB` head window or page start)
    if has_valid_parquet_page_header_at_4(slice) {
        return true;
    }
    // 3. Leading Thrift Compact `FileMetaData` (`version` 1|2 + non-empty `schema` struct list) or Split-Block Bloom Filter (`SBBF`)
    if slice.len() >= 8
        && slice[4] == 0x15
        && matches!(slice[5], 0x02 | 0x04)
        && slice[6] == 0x19
        && (slice[7] & 0x0F) == 0x0C
        && slice[7] != 0x0C
    {
        return true;
    }
    if slice.len() >= 13 && &slice[4..8] == b"SBBF" {
        let sbbf_hdr_len =
            u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
        if (4..=65_536).contains(&sbbf_hdr_len) && slice[12] == 0x15 {
            return true;
        }
    }
    false
}

/// Validates a Git v2/v3 packfile (`"PACK"` + BE version `2|3` + plausible object count and first entry zlib header, `>= 63–77` bits).
pub(in crate::gateway::inspection) fn is_valid_git_packfile(
    slice: &[u8],
) -> bool {
    if slice.len() < 12 || &slice[0..4] != b"PACK" {
        return false;
    }
    let version = u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]);
    if version != 2 && version != 3 {
        return false;
    }
    let num_objects =
        u32::from_be_bytes([slice[8], slice[9], slice[10], slice[11]]);
    if num_objects == 0 {
        return matches!(slice.len(), 32 | 44);
    }
    if num_objects > 0x3FFF_FFFF || slice.len() < 15 {
        return false;
    }
    let obj_type = (slice[12] >> 4) & 0x07;
    if !matches!(obj_type, 1..=4 | 6 | 7) {
        return false;
    }
    let mut pos = 12usize;
    let mut steps = 0usize;
    while slice.get(pos).is_some_and(|&b| (b & 0x80) != 0) {
        pos += 1;
        steps += 1;
        if steps > 9 {
            return false;
        }
    }
    pos += 1;
    match obj_type {
        1..=4 => {
            pos + 2 <= slice.len()
                && super::zlib::has_valid_zlib_header(&slice[pos..])
        }
        6 => {
            let mut ofs_steps = 0usize;
            while slice.get(pos).is_some_and(|&b| (b & 0x80) != 0) {
                pos += 1;
                ofs_steps += 1;
                if ofs_steps > 9 {
                    return false;
                }
            }
            pos += 1;
            pos + 2 <= slice.len()
                && super::zlib::has_valid_zlib_header(&slice[pos..])
        }
        7 => {
            (pos + 22 <= slice.len()
                && super::zlib::has_valid_zlib_header(&slice[pos + 20..]))
                || (pos + 34 <= slice.len()
                    && super::zlib::has_valid_zlib_header(&slice[pos + 32..]))
        }
        _ => false,
    }
}

/// Validates a multi-field RIFF container header (`"RIFF"` + non-zero LE size + recognized 4CC form type + subchunk 4CC).
pub(in crate::gateway::inspection) fn is_valid_riff_header(
    slice: &[u8],
) -> bool {
    if slice.len() < 12 || &slice[0..4] != b"RIFF" {
        return false;
    }
    let riff_size =
        u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
    if !(4..0xFFFF_FFFF).contains(&riff_size) {
        return false;
    }
    let form = &slice[8..12];
    let recognized_form = matches!(
        form,
        b"WAVE"
            | b"AVI "
            | b"WEBP"
            | b"ACON"
            | b"RMID"
            | b"QLCM"
            | b"PAL "
            | b"RDIB"
            | b"RMMP"
            | b"RMP3"
            | b"AMV "
            | b"CDDA"
    ) || (&form[..3] == b"CDR"
        && form[3].is_ascii_alphanumeric());
    if !recognized_form {
        return false;
    }
    if slice.len() >= 16 {
        slice[12].is_ascii_alphanumeric()
            && slice[12..16].iter().all(|&b| (0x20..=0x7E).contains(&b))
    } else {
        true
    }
}

fn validate_zstd_compressed_block_internals(
    cur: &[u8],
    block_data_start: usize,
    block_size: usize,
    is_first_block: bool,
    forbid_repeat_tables: bool,
) -> bool {
    if block_data_start >= cur.len() {
        return !is_first_block;
    }
    let l0 = cur[block_data_start];
    let lit_type = l0 & 0x03;
    let size_fmt = (l0 >> 2) & 0x03;
    if forbid_repeat_tables && lit_type == 3 {
        return false;
    }
    match lit_type {
        0 | 1 => {
            let (lit_hdr_len, regen_size) = match size_fmt {
                0 | 2 => (1usize, usize::from(l0 >> 3)),
                1 => {
                    let Some(&l1) = cur.get(block_data_start + 1) else {
                        return !is_first_block;
                    };
                    (2, usize::from(l0 >> 4) | (usize::from(l1) << 4))
                }
                _ => {
                    let Some(hdr) =
                        cur.get(block_data_start + 1..block_data_start + 3)
                    else {
                        return !is_first_block;
                    };
                    (
                        3,
                        usize::from(l0 >> 4)
                            | (usize::from(hdr[0]) << 4)
                            | (usize::from(hdr[1]) << 12),
                    )
                }
            };
            if regen_size > 131_072 {
                return false;
            }
            let lit_wire = if lit_type == 0 { regen_size } else { 1 };
            if lit_hdr_len + lit_wire >= block_size {
                return false;
            }
            let seq_pos = block_data_start + lit_hdr_len + lit_wire;
            validate_zstd_sequences_header_at(
                cur,
                seq_pos,
                block_data_start + block_size,
                is_first_block,
                forbid_repeat_tables,
                false,
            )
        }
        2 | 3 => {
            let (lit_hdr_len, regen_size, comp_size) = match size_fmt {
                0 | 1 => {
                    let Some(hdr) =
                        cur.get(block_data_start..block_data_start + 3)
                    else {
                        return !is_first_block;
                    };
                    let v = u32::from(hdr[0])
                        | (u32::from(hdr[1]) << 8)
                        | (u32::from(hdr[2]) << 16);
                    (
                        3usize,
                        ((v >> 4) & 0x3FF) as usize,
                        ((v >> 14) & 0x3FF) as usize,
                    )
                }
                2 => {
                    let Some(hdr) =
                        cur.get(block_data_start..block_data_start + 4)
                    else {
                        return !is_first_block;
                    };
                    let v =
                        u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                    (
                        4,
                        ((v >> 4) & 0x3FFF) as usize,
                        ((v >> 18) & 0x3FFF) as usize,
                    )
                }
                _ => {
                    let Some(hdr) =
                        cur.get(block_data_start..block_data_start + 5)
                    else {
                        return !is_first_block;
                    };
                    let v = u64::from(hdr[0])
                        | (u64::from(hdr[1]) << 8)
                        | (u64::from(hdr[2]) << 16)
                        | (u64::from(hdr[3]) << 24)
                        | (u64::from(hdr[4]) << 32);
                    (
                        5,
                        ((v >> 4) & 0x3_FFFF) as usize,
                        ((v >> 22) & 0x3_FFFF) as usize,
                    )
                }
            };
            if regen_size > 131_072
                || comp_size < 2
                || comp_size >= regen_size
                || lit_hdr_len + comp_size >= block_size
            {
                return false;
            }
            let mut huffman_kraft_verified = false;
            if lit_type == 2 {
                let h_pos = block_data_start + lit_hdr_len;
                let Some(&hb) = cur.get(h_pos) else {
                    return !is_first_block;
                };
                if hb < 128 {
                    if hb < 2 || usize::from(hb) >= comp_size {
                        return false;
                    }
                    let Some(&fse_hdr) = cur.get(h_pos + 1) else {
                        return !is_first_block;
                    };
                    if (fse_hdr & 0x0F) > 2 {
                        return false;
                    }
                } else {
                    let num_weights = usize::from(hb - 127);
                    let weight_bytes = num_weights.div_ceil(2);
                    if 1 + weight_bytes >= comp_size {
                        return false;
                    }
                    if let Some(w_slice) =
                        cur.get(h_pos + 1..h_pos + 1 + weight_bytes)
                    {
                        let mut weight_sum = 0u32;
                        for idx in 0..num_weights {
                            let byte = w_slice[idx / 2];
                            let w = if idx % 2 == 0 {
                                byte >> 4
                            } else {
                                byte & 0x0F
                            };
                            if w > 11 {
                                return false;
                            }
                            if w > 0 {
                                weight_sum =
                                    weight_sum.saturating_add(1u32 << (w - 1));
                            }
                        }
                        if weight_sum == 0 {
                            return false;
                        }
                        let target = if weight_sum.is_power_of_two() {
                            weight_sum << 1
                        } else {
                            weight_sum.next_power_of_two()
                        };
                        let rem = target - weight_sum;
                        if !rem.is_power_of_two() {
                            return false;
                        }
                        if num_weights >= 16 && target >= 128 {
                            huffman_kraft_verified = true;
                        }
                    } else if is_first_block {
                        return false;
                    }
                }
            }
            let seq_pos = block_data_start + lit_hdr_len + comp_size;
            validate_zstd_sequences_header_at(
                cur,
                seq_pos,
                block_data_start + block_size,
                is_first_block,
                forbid_repeat_tables,
                huffman_kraft_verified,
            )
        }
        _ => false,
    }
}

fn validate_zstd_sequences_header_at(
    cur: &[u8],
    seq_pos: usize,
    block_end: usize,
    is_first_block: bool,
    forbid_repeat_tables: bool,
    huffman_kraft_verified: bool,
) -> bool {
    let Some(&s0) = cur.get(seq_pos) else {
        return cur.len() >= 64 && (!is_first_block || huffman_kraft_verified);
    };
    if s0 == 0 {
        return seq_pos + 1 == block_end;
    }
    let modes_pos = if s0 < 128 {
        seq_pos + 1
    } else if s0 < 255 {
        seq_pos + 2
    } else {
        seq_pos + 3
    };
    if modes_pos >= block_end {
        return false;
    }
    let Some(&modes) = cur.get(modes_pos) else {
        return cur.len() >= 64 && (!is_first_block || huffman_kraft_verified);
    };
    if (modes & 0x03) != 0 {
        return false;
    }
    let ll_mode = modes >> 6;
    let off_mode = (modes >> 4) & 0x03;
    let ml_mode = (modes >> 2) & 0x03;
    if forbid_repeat_tables && (ll_mode == 3 || off_mode == 3 || ml_mode == 3) {
        return false;
    }
    if modes_pos + 1 < block_end
        && let Some(&tb) = cur.get(modes_pos + 1)
    {
        for (mode, max_rle, max_fse_log_minus_5) in
            [(ll_mode, 35u8, 4u8), (off_mode, 31, 3), (ml_mode, 52, 4)]
        {
            if mode == 1 {
                return tb <= max_rle;
            }
            if mode == 2 {
                return (tb & 0x0F) <= max_fse_log_minus_5;
            }
        }
    }
    true
}

/// Validates an RFC 8878 Zstandard data frame (`28 B5 2F FD`) or skippable frame chain (`50..=5F 2A 4D 18`).
pub(in crate::gateway::inspection) fn is_valid_zstd_frame(
    slice: &[u8],
) -> bool {
    let mut cur = slice;
    let mut skip_hops = 0usize;
    while cur.len() >= 8
        && (0x50..=0x5F).contains(&cur[0])
        && cur[1..4] == [0x2A, 0x4D, 0x18]
        && skip_hops < 8
    {
        let skip_len =
            u32::from_le_bytes([cur[4], cur[5], cur[6], cur[7]]) as usize;
        let Some(next_off) = 8usize.checked_add(skip_len) else {
            return false;
        };
        if next_off >= cur.len() {
            return false;
        }
        cur = &cur[next_off..];
        skip_hops += 1;
    }
    if cur.len() < 8 || !cur.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return false;
    }
    let fhd = cur[4];
    if (fhd & 0x18) != 0 {
        return false;
    }
    let single_segment = (fhd & 0x20) != 0;
    let checksum_flag = (fhd & 0x04) != 0;
    let did_size = match fhd & 0x03 {
        0 => 0usize,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let fcs_size = match (fhd >> 6, single_segment) {
        (0, false) => 0usize,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        _ => 8,
    };
    let mut pos = 5usize;
    let mut window_size = if !single_segment {
        let Some(&wd) = cur.get(pos) else {
            return false;
        };
        pos += 1;
        let exp = u32::from(wd >> 3);
        if exp > 21 {
            return false;
        }
        let base = 1u64 << (10 + exp);
        base + (base / 8) * u64::from(wd & 0x07)
    } else {
        0
    };
    pos += did_size;
    if pos + fcs_size + 3 > cur.len() {
        return false;
    }
    let fcs = match fcs_size {
        0 => 0u64,
        1 => u64::from(cur[pos]),
        2 => u64::from(u16::from_le_bytes([cur[pos], cur[pos + 1]])) + 256,
        4 => u64::from(u32::from_le_bytes([
            cur[pos],
            cur[pos + 1],
            cur[pos + 2],
            cur[pos + 3],
        ])),
        _ => {
            let v = u64::from_le_bytes([
                cur[pos],
                cur[pos + 1],
                cur[pos + 2],
                cur[pos + 3],
                cur[pos + 4],
                cur[pos + 5],
                cur[pos + 6],
                cur[pos + 7],
            ]);
            if v > (1u64 << 48) {
                return false;
            }
            v
        }
    };
    pos += fcs_size;
    if single_segment {
        window_size = fcs;
    }
    let max_block = window_size.min(131_072);

    let mut saw_compressed_block = false;
    let mut forbid_repeat_tables = did_size == 0;

    for block_idx in 0..256usize {
        if pos + 3 > cur.len() {
            return saw_compressed_block || block_idx >= 3;
        }
        let bh = u32::from(cur[pos])
            | (u32::from(cur[pos + 1]) << 8)
            | (u32::from(cur[pos + 2]) << 16);
        let last_block = (bh & 1) != 0;
        let block_type = (bh >> 1) & 0x03;
        let block_size = u64::from(bh >> 3);
        if block_type == 3 || block_size > max_block {
            return false;
        }
        if block_type == 2
            && (block_size < 2
                || !validate_zstd_compressed_block_internals(
                    cur,
                    pos + 3,
                    block_size as usize,
                    block_idx == 0,
                    forbid_repeat_tables,
                ))
        {
            return false;
        }
        let wire_len = if block_type == 1 {
            1usize
        } else {
            block_size as usize
        };
        let after_block = pos + 3 + wire_len;
        if after_block > cur.len() {
            if block_type == 0 {
                let raw_slice = &cur[pos + 3..];
                return cur.len() >= 4_096
                    && raw_slice.len() >= 64
                    && (!super::entropy::is_plausible_encrypted_substream(
                        raw_slice,
                    ) || super::calculate_entropy_slice(raw_slice)
                        < super::effective_entropy_threshold(
                            raw_slice.len(),
                            7.75,
                        ));
            }
            if block_type == 1 {
                return saw_compressed_block || block_idx >= 3;
            }
            if block_idx == 0 {
                let lit_type = cur[pos + 3] & 0x03;
                return cur.len() >= 64
                    && (lit_type == 2 || cur.len() >= 16_384);
            }
            return true;
        }
        if block_type == 0 && !saw_compressed_block {
            if block_idx > 0 && wire_len >= 32 {
                let raw_slice = &cur[pos + 3..after_block];
                if super::entropy::is_plausible_encrypted_substream(raw_slice)
                    && super::calculate_entropy_slice(raw_slice)
                        >= super::effective_entropy_threshold(
                            raw_slice.len(),
                            7.75,
                        )
                {
                    return false;
                }
            } else if block_idx == 0 && wire_len < 256 && last_block {
                if fcs_size > 0 && block_size != fcs {
                    return false;
                }
                let frame_end = after_block + if checksum_flag { 4 } else { 0 };
                if fcs_size == 0
                    && !checksum_flag
                    && frame_end == cur.len()
                    && wire_len >= 16
                {
                    let raw_slice = &cur[pos + 3..after_block];
                    if super::entropy::is_plausible_encrypted_substream(
                        raw_slice,
                    ) && super::calculate_entropy_slice(raw_slice)
                        >= super::effective_entropy_threshold(
                            raw_slice.len(),
                            7.75,
                        )
                    {
                        return false;
                    }
                }
            }
        }
        if block_type == 2 {
            saw_compressed_block = true;
            forbid_repeat_tables = false;
        }
        if last_block {
            let frame_end = after_block + if checksum_flag { 4 } else { 0 };
            if frame_end == cur.len() {
                return true;
            }
            if frame_end > cur.len() {
                return cur.len() >= super::HEAD_INSPECTION_BYTES;
            }
            return cur.get(frame_end..frame_end + 4).is_some_and(|m| {
                m == [0x28, 0xB5, 0x2F, 0xFD]
                    || ((0x50..=0x5F).contains(&m[0])
                        && m[1..4] == [0x2A, 0x4D, 0x18])
            });
        }
        pos = after_block;
    }
    true
}

/// Validates MPEG-1/2 Video Sequence (`00 00 01 B3`), Program Stream Pack (`00 00 01 BA`), or MPEG-4 Visual (`00 00 01 B0`) headers (`>= 64` bits).
pub(in crate::gateway::inspection) fn is_valid_mpeg_stream(
    slice: &[u8],
) -> bool {
    if slice.len() < 12 || !slice.starts_with(&[0x00, 0x00, 0x01]) {
        return false;
    }
    match slice[3] {
        0xB3 => {
            let h_size = (u16::from(slice[4]) << 4) | u16::from(slice[5] >> 4);
            let v_size =
                (u16::from(slice[5] & 0x0F) << 8) | u16::from(slice[6]);
            let aspect = slice[7] >> 4;
            let fps = slice[7] & 0x0F;
            let bitrate = (u32::from(slice[8]) << 10)
                | (u32::from(slice[9]) << 2)
                | u32::from(slice[10] >> 6);
            let marker = (slice[10] & 0x20) != 0;
            if !(h_size >= 16
                && v_size >= 16
                && (1..=14).contains(&aspect)
                && (1..=8).contains(&fps)
                && bitrate > 0
                && marker)
            {
                return false;
            }
            let next_off = if (slice[11] & 0x02) == 0 {
                if (slice[11] & 0x01) == 0 { 12usize } else { 76 }
            } else if let Some(&flag_byte) = slice.get(75) {
                if (flag_byte & 0x01) == 0 { 76 } else { 140 }
            } else {
                return false;
            };
            if let Some(next_sc) = slice.get(next_off..next_off + 4) {
                next_sc[..3] == [0x00, 0x00, 0x01]
                    && matches!(next_sc[3], 0x00 | 0xB2 | 0xB5 | 0xB8)
            } else {
                false
            }
        }
        0xBA => {
            if (slice[4] & 0xF0) == 0x20 {
                let ok = (slice[4] & 0xF1) == 0x21
                    && (slice[6] & 0x01) == 1
                    && (slice[8] & 0x01) == 1
                    && (slice[9] & 0x80) != 0
                    && (slice[11] & 0x01) == 1;
                if !ok {
                    return false;
                }
                if let Some(next_sc) = slice.get(12..16) {
                    next_sc[..3] == [0x00, 0x00, 0x01] && next_sc[3] >= 0xB9
                } else {
                    false
                }
            } else if (slice[4] & 0xC0) == 0x40 {
                if slice.len() < 14 {
                    return false;
                }
                let ok = (slice[4] & 0xC4) == 0x44
                    && (slice[6] & 0x04) != 0
                    && (slice[8] & 0x04) != 0
                    && (slice[9] & 0x01) == 1
                    && (slice[12] & 0x03) == 0x03
                    && (slice[13] & 0xF8) == 0xF8;
                if !ok {
                    return false;
                }
                let next_off = 14 + usize::from(slice[13] & 0x07);
                if let Some(next_sc) = slice.get(next_off..next_off + 4) {
                    next_sc[..3] == [0x00, 0x00, 0x01] && next_sc[3] >= 0xB9
                } else {
                    false
                }
            } else {
                false
            }
        }
        0xB0 => slice[4] != 0 && slice[5..9] == [0x00, 0x00, 0x01, 0xB5],
        _ => false,
    }
}

/// Validates Windows ICO/CUR `ICONDIR` + first `ICONDIRENTRY` structural bounds (`>= 85` bits).
pub(in crate::gateway::inspection) fn is_valid_ico_header(
    slice: &[u8],
) -> bool {
    if slice.len() < 22 || slice[0..2] != [0x00, 0x00] || slice[3] != 0x00 {
        return false;
    }
    let icon_type = slice[2];
    if icon_type != 1 && icon_type != 2 {
        return false;
    }
    let id_count = u16::from_le_bytes([slice[4], slice[5]]);
    if !(1..=256).contains(&id_count) || slice[9] != 0 {
        return false;
    }
    let planes = u16::from_le_bytes([slice[10], slice[11]]);
    let bit_count = u16::from_le_bytes([slice[12], slice[13]]);
    if icon_type == 1 {
        if planes > 1 || !matches!(bit_count, 0 | 1 | 2 | 4 | 8 | 16 | 24 | 32)
        {
            return false;
        }
    } else if planes > 256 || bit_count > 256 {
        return false;
    }
    let bytes_in_res =
        u32::from_le_bytes([slice[14], slice[15], slice[16], slice[17]]);
    let image_offset =
        u32::from_le_bytes([slice[18], slice[19], slice[20], slice[21]])
            as usize;
    let min_offset = 6 + 16 * usize::from(id_count);
    if !(16..=16 * 1024 * 1024).contains(&bytes_in_res)
        || !(min_offset..=16 * 1024 * 1024).contains(&image_offset)
    {
        return false;
    }
    if let Some(img_hdr) = slice.get(image_offset..image_offset + 8) {
        img_hdr == [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
            || matches!(
                u32::from_le_bytes([
                    img_hdr[0], img_hdr[1], img_hdr[2], img_hdr[3]
                ]),
                12 | 40 | 52 | 56 | 108 | 124
            )
    } else {
        slice.len() >= super::HEAD_INSPECTION_BYTES
            || image_offset < slice.len()
    }
}

/// Validates TrueType (`00 01 00 00`) or OpenType (`OTTO`) Offset Subtable algebraic invariants (`>= 98` bits).
pub(in crate::gateway::inspection) fn is_valid_sfnt_font_header(
    slice: &[u8],
) -> bool {
    if slice.len() < 16
        || !(slice.starts_with(&[0x00, 0x01, 0x00, 0x00])
            || slice.starts_with(b"OTTO"))
    {
        return false;
    }
    let num_tables = u16::from_be_bytes([slice[4], slice[5]]);
    if !(1..=128).contains(&num_tables) {
        return false;
    }
    let entry_selector = num_tables.ilog2() as u16;
    let expected_search_range = (1u16 << entry_selector) * 16;
    let expected_range_shift = num_tables * 16 - expected_search_range;
    u16::from_be_bytes([slice[6], slice[7]]) == expected_search_range
        && u16::from_be_bytes([slice[8], slice[9]]) == entry_selector
        && u16::from_be_bytes([slice[10], slice[11]]) == expected_range_shift
        && slice[12..16].iter().all(|&b| (0x20..=0x7E).contains(&b))
}

fn is_valid_pe_or_dos_header(slice: &[u8]) -> bool {
    if slice.len() < 64 || !slice.starts_with(b"MZ") {
        return false;
    }
    let cblp = u16::from_le_bytes([slice[2], slice[3]]);
    if cblp > 512 {
        return false;
    }
    let lfanew =
        u32::from_le_bytes([slice[60], slice[61], slice[62], slice[63]])
            as usize;
    if (4..=16 * 1024 * 1024).contains(&lfanew)
        && let Some(sig) = slice.get(lfanew..lfanew + 4)
        && (sig == b"PE\0\0"
            || sig.starts_with(b"NE")
            || sig.starts_with(b"LE")
            || sig.starts_with(b"LX"))
    {
        return true;
    }
    let cp = u16::from_le_bytes([slice[4], slice[5]]);
    let cparhdr = u16::from_le_bytes([slice[8], slice[9]]);
    (1..=32_768).contains(&cp)
        && (2..=512).contains(&cparhdr)
        && slice[28..36] == [0; 8]
}

fn is_valid_tiff_or_jxr_ifd(slice: &[u8], little_endian: bool) -> bool {
    if slice.len() < 26 {
        return false;
    }
    let read_u16 = |b: &[u8]| -> u16 {
        if little_endian {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        }
    };
    let read_u32 = |b: &[u8]| -> u32 {
        if little_endian {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        }
    };
    let valid_ftype = |t: u16| matches!(t, 1..=12 | 16..=18);

    let ifd_off = read_u32(&slice[4..8]) as usize;
    if ifd_off < 8 || !ifd_off.is_multiple_of(2) {
        return false;
    }
    let Some(hdr_cnt) = slice.get(ifd_off..ifd_off + 2) else {
        return super::zlib::is_unencrypted_zlib_stream_with_depth(
            &slice[8..],
            1,
        ) || is_valid_jpeg_header(&slice[8..], true);
    };
    let count = read_u16(hdr_cnt);
    if !(1..=512).contains(&count) {
        return false;
    }
    if count == 1 {
        let Some(ent) = slice.get(ifd_off + 2..ifd_off + 18) else {
            return false;
        };
        let tag0 = read_u16(&ent[0..2]);
        let ftype0 = read_u16(&ent[2..4]);
        let vcnt0 = read_u32(&ent[4..8]);
        let next_ifd = read_u32(&ent[12..16]);
        tag0 > 0
            && valid_ftype(ftype0)
            && (1..=16_777_216).contains(&vcnt0)
            && next_ifd == 0
    } else {
        let Some(ents) = slice.get(ifd_off + 2..ifd_off + 26) else {
            return false;
        };
        let tag0 = read_u16(&ents[0..2]);
        let ftype0 = read_u16(&ents[2..4]);
        let vcnt0 = read_u32(&ents[4..8]);
        let tag1 = read_u16(&ents[12..14]);
        let ftype1 = read_u16(&ents[14..16]);
        let vcnt1 = read_u32(&ents[16..20]);
        tag0 > 0
            && tag0 < tag1
            && valid_ftype(ftype0)
            && valid_ftype(ftype1)
            && (1..=67_108_864).contains(&vcnt0)
            && (1..=67_108_864).contains(&vcnt1)
    }
}

fn is_valid_eot_header(slice: &[u8]) -> bool {
    if slice.len() < 82
        || slice[34..36] != [0x4C, 0x50]
        || slice[26] > 1
        || slice[64..82] != [0u8; 18]
    {
        return false;
    }
    let eot_size = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let font_data_size =
        u32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]);
    let version =
        u32::from_le_bytes([slice[8], slice[9], slice[10], slice[11]]);
    eot_size >= 82
        && font_data_size > 0
        && font_data_size <= eot_size - 82
        && matches!(version, 0x0001_0000 | 0x0002_0001 | 0x0002_0002)
}

fn read_bpg_ue7(slice: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *slice.get(*pos)?;
    if first == 0x80 {
        return None;
    }
    let mut val = 0u64;
    for _ in 0..5 {
        let b = *slice.get(*pos)?;
        *pos += 1;
        val = (val << 7) | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Some(val);
        }
    }
    None
}

fn is_valid_bpg_header(slice: &[u8]) -> bool {
    if slice.len() < 16 || !slice.starts_with(&[0x42, 0x50, 0x47, 0xFB]) {
        return false;
    }
    let pf = slice[4] >> 5;
    let alpha1 = (slice[4] >> 4) & 1;
    let bit_depth_m8 = slice[4] & 0x0F;
    let color_space = slice[5] >> 4;
    let ext_present = (slice[5] >> 3) & 1;
    let alpha2 = (slice[5] >> 2) & 1;
    if pf > 5
        || bit_depth_m8 > 6
        || color_space > 5
        || (alpha2 == 1 && alpha1 == 0)
    {
        return false;
    }
    let mut pos = 6usize;
    let Some(w) = read_bpg_ue7(slice, &mut pos) else {
        return false;
    };
    let Some(h) = read_bpg_ue7(slice, &mut pos) else {
        return false;
    };
    let Some(pic_len) = read_bpg_ue7(slice, &mut pos) else {
        return false;
    };
    if !(1..=65_536).contains(&w) || !(1..=65_536).contains(&h) {
        return false;
    }
    if ext_present == 1 {
        let Some(ext_len) = read_bpg_ue7(slice, &mut pos) else {
            return false;
        };
        let Some(next) = pos.checked_add(ext_len as usize) else {
            return false;
        };
        if next >= slice.len() {
            return false;
        }
        pos = next;
    }
    if slice.len() < super::HEAD_INSPECTION_BYTES
        && pic_len > 0
        && pos.checked_add(pic_len as usize) != Some(slice.len())
    {
        return false;
    }
    let Some(hevc_hdr_len) = read_bpg_ue7(slice, &mut pos) else {
        return false;
    };
    if !(4..=512).contains(&hevc_hdr_len) {
        return false;
    }
    let nal_pos = pos + hevc_hdr_len as usize;
    slice.get(nal_pos..nal_pos + 4).is_some_and(|nal| {
        nal[..3] == [0x00, 0x00, 0x01] || nal == [0x00, 0x00, 0x00, 0x01]
    })
}

fn is_valid_macho_header(slice: &[u8]) -> bool {
    if slice.len() < 28 {
        return false;
    }
    if slice.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let nfat = u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]);
        if !(1..=20).contains(&nfat) {
            return false;
        }
        let cputype =
            u32::from_be_bytes([slice[8], slice[9], slice[10], slice[11]])
                & !0x0100_0000;
        return (1..=26).contains(&cputype);
    }
    let magic_be = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let little = match magic_be {
        0xFEED_FACE | 0xFEED_FACF => false,
        0xCEFA_EDFE | 0xCFFAEDFE => true,
        _ => return false,
    };
    let read_u32 = |off: usize| -> u32 {
        let b = [slice[off], slice[off + 1], slice[off + 2], slice[off + 3]];
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let cputype = read_u32(4) & !0x0100_0000;
    let filetype = read_u32(12);
    let ncmds = read_u32(16);
    (1..=26).contains(&cputype)
        && (1..=12).contains(&filetype)
        && ncmds <= 16_384
}

fn is_short_magic_false_positive_on_high_entropy(
    mime: &str,
    slice: &[u8],
) -> bool {
    match mime {
        "video/mpeg" => !is_valid_mpeg_stream(slice),
        "application/zstd" => !is_valid_zstd_frame(slice),
        "image/x-icon" => !is_valid_ico_header(slice),
        "font/ttf" | "font/otf" => !is_valid_sfnt_font_header(slice),
        "application/vnd.ms-fontobject" => !is_valid_eot_header(slice),
        "application/x-installshield" => {
            if slice.len() < 20
                || &slice[0..4] != b"ISc("
                || slice[6] != 0
                || !matches!(slice[7], 1 | 2 | 4)
                || slice[8..12] != [0u8; 4]
            {
                true
            } else {
                let cab_off = u32::from_le_bytes([
                    slice[12], slice[13], slice[14], slice[15],
                ]);
                let cab_sz = u32::from_le_bytes([
                    slice[16], slice[17], slice[18], slice[19],
                ]);
                !(512..64 * 1024 * 1024).contains(&cab_off)
                    || cab_sz > 64 * 1024 * 1024
            }
        }
        "image/vnd.dwg" => {
            slice.len() < 25
                || slice[6..11] != [0u8; 5]
                || u16::from_le_bytes([slice[19], slice[20]]) > 60
        }
        "audio/wav" | "image/webp" | "audio/qcelp" | "video/x-msvideo" => {
            !is_valid_riff_header(slice)
        }
        "application/vnd.microsoft.portable-executable" => {
            !is_valid_pe_or_dos_header(slice)
        }
        "application/x-elf"
        | "application/x-object"
        | "application/x-executable"
        | "application/x-sharedlib"
        | "application/x-coredump" => {
            slice.len() < 16
                || !matches!(slice[4], 1 | 2)
                || !matches!(slice[5], 1 | 2)
                || slice[6] != 1
                || slice[9..16] != [0; 7]
        }
        "application/vnd.fdf" => {
            !(slice.starts_with(b"%FDF-1.") || slice.starts_with(b"%FDF-2."))
        }
        "image/vnd.adobe.photoshop" => {
            slice.len() < 14
                || !matches!(&slice[4..6], [0x00, 0x01] | [0x00, 0x02])
                || slice[6..12] != [0; 6]
                || !(1..=56)
                    .contains(&u16::from_be_bytes([slice[12], slice[13]]))
        }
        "application/ogg" | "audio/ogg" | "video/ogg" => {
            slice.len() < 27
                || &slice[0..5] != b"OggS\x00"
                || (slice[5] & 0xF8) != 0
                || u32::from_le_bytes([
                    slice[18], slice[19], slice[20], slice[21],
                ]) > 16
        }
        "application/x-xar" => {
            slice.len() < 8
                || !(28..=64)
                    .contains(&u16::from_be_bytes([slice[4], slice[5]]))
                || !matches!(u16::from_be_bytes([slice[6], slice[7]]), 1..=2)
        }
        "image/tiff" => {
            if slice.starts_with(&[0x49, 0x49, 0x2A, 0x00]) {
                !is_valid_tiff_or_jxr_ifd(slice, true)
            } else if slice.starts_with(&[0x4D, 0x4D, 0x00, 0x2A]) {
                !is_valid_tiff_or_jxr_ifd(slice, false)
            } else {
                true
            }
        }
        "image/jxr" => !is_valid_tiff_or_jxr_ifd(slice, true),
        "audio/midi" => !slice.starts_with(b"MThd\x00\x00\x00\x06"),
        "audio/musepack" => {
            slice.len() < 12
                || &slice[4..6] != b"SH"
                || !(11..=32).contains(&slice[6])
                || slice[11] != 8
        }
        "audio/amr" => {
            !(slice.starts_with(b"#!AMR-WB\n")
                || slice.starts_with(b"#!AMR_MC")
                || (slice.len() >= 7
                    && slice.starts_with(b"#!AMR\n")
                    && (slice[6] & 0x83) == 0))
        }
        "audio/basic" => {
            slice.len() < 24
                || !(24..=65_536).contains(&u32::from_be_bytes([
                    slice[4], slice[5], slice[6], slice[7],
                ]))
                || !(1..=27).contains(&u32::from_be_bytes([
                    slice[12], slice[13], slice[14], slice[15],
                ]))
                || !(1_000..=384_000).contains(&u32::from_be_bytes([
                    slice[16], slice[17], slice[18], slice[19],
                ]))
                || !(1..=64).contains(&u32::from_be_bytes([
                    slice[20], slice[21], slice[22], slice[23],
                ]))
        }
        "video/x-flv" => {
            slice.len() < 13
                || (slice[4] & 0xFA) != 0
                || slice[5..9] != [0x00, 0x00, 0x00, 0x09]
                || slice[9..13] != [0x00, 0x00, 0x00, 0x00]
        }
        "application/vnd.rn-realmedia-vbr" => {
            slice.len() < 10
                || !(16..=64).contains(&u32::from_be_bytes([
                    slice[4], slice[5], slice[6], slice[7],
                ]))
                || u16::from_be_bytes([slice[8], slice[9]]) > 1
        }
        "application/x-java-applet" => {
            slice.len() < 11
                || !matches!(
                    u16::from_be_bytes([slice[4], slice[5]]),
                    0..=3 | 0xFFFF
                )
                || !(45..=95)
                    .contains(&u16::from_be_bytes([slice[6], slice[7]]))
                || u16::from_be_bytes([slice[8], slice[9]]) < 2
                || !matches!(slice[10], 1 | 3..=12 | 15..=20)
        }
        "font/woff" | "font/woff2" => {
            slice.len() < 16
                || !matches!(
                    &slice[4..8],
                    [0x00, 0x01, 0x00, 0x00]
                        | b"OTTO"
                        | b"true"
                        | b"typ1"
                        | b"ttcf"
                )
                || !(1..=256)
                    .contains(&u16::from_be_bytes([slice[12], slice[13]]))
                || slice[14..16] != [0x00, 0x00]
        }
        "application/wasm" => {
            slice.len() < 8
                || !matches!(
                    &slice[4..8],
                    [0x01, 0x00, 0x00, 0x00] | [0x0D, 0x00, 0x01, 0x00]
                )
        }
        "application/vnd.shx" => {
            slice.len() < 32
                || slice[4..24] != [0; 20]
                || slice[28..32] != 1000u32.to_le_bytes()
        }
        "application/dicom" => {
            slice.len() < 138
                || slice[132..134] != [0x02, 0x00]
                || slice[135] > 0x01
                || !slice[136..138].iter().all(|b| b.is_ascii_uppercase())
        }
        "image/bpg" => !is_valid_bpg_header(slice),
        "application/vnd.nintendo.snes.rom" => {
            slice.len() < 16
                || slice[4] == 0
                || if (slice[7] & 0x0C) == 0x08 {
                    (slice[9] & 0x0F) > 0x0E
                        || (slice[10] & 0x0F) > 11
                        || (slice[10] >> 4) > 11
                        || (slice[11] & 0x0F) > 11
                        || (slice[11] >> 4) > 11
                        || slice[12] > 3
                        || slice[13] > 0x0F
                        || slice[14] > 3
                        || slice[15] > 0x3A
                } else {
                    slice[12..16] != [0; 4]
                }
        }
        "application/x-mach-binary" => !is_valid_macho_header(slice),
        "image/x-icns" => {
            if slice.len() < 16 {
                return true;
            }
            let total =
                u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]]);
            let elem = u32::from_be_bytes([
                slice[12], slice[13], slice[14], slice[15],
            ]);
            !(16..=64 * 1024 * 1024).contains(&total)
                || !(8..=total).contains(&elem)
                || !slice[8..12].iter().all(|&b| (0x20..=0x7E).contains(&b))
        }
        "application/x-rpm" => {
            if slice.starts_with(b"drpm") {
                slice.len() < 8
                    || !matches!(&slice[4..8], b"0001" | b"0002" | b"0003")
            } else {
                slice.len() < 96
                    || !(3..=6).contains(&slice[4])
                    || slice[5] != 0
                    || u16::from_be_bytes([slice[6], slice[7]]) > 1
                    || slice[80..96] != [0; 16]
            }
        }
        "application/lzip" => {
            if slice.len() < 36 || slice[4] != 1 {
                return true;
            }
            let base = slice[5] & 0x1F;
            let ds_bad = !(12..=29).contains(&base)
                || ((base == 12 || base == 29) && (slice[5] >> 5) != 0)
                || slice[6] != 0
                || (slice[7] & 0x80) != 0;
            if ds_bad {
                return true;
            }
            if slice.len() < super::HEAD_INSPECTION_BYTES {
                let n = slice.len();
                let msize = u64::from_le_bytes([
                    slice[n - 8],
                    slice[n - 7],
                    slice[n - 6],
                    slice[n - 5],
                    slice[n - 4],
                    slice[n - 3],
                    slice[n - 2],
                    slice[n - 1],
                ]);
                !(36..=n as u64).contains(&msize)
                    || (msize < n as u64
                        && !slice[n - msize as usize..].starts_with(b"LZIP"))
            } else {
                false
            }
        }
        "application/x-cpio" => {
            slice.len() < 14
                || !slice[6..14].iter().all(|b| b.is_ascii_hexdigit())
        }
        "application/tzif" => slice.len() < 44 || slice[5..20] != [0; 15],
        "image/x-gimp-pat" => {
            slice.len() < 24
                || !(24..=4096).contains(&u32::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ]))
                || u32::from_be_bytes([slice[4], slice[5], slice[6], slice[7]])
                    != 1
                || !(1..=4).contains(&u32::from_be_bytes([
                    slice[16], slice[17], slice[18], slice[19],
                ]))
        }
        "image/x-gimp-gbr" => {
            slice.len() < 28
                || !(28..=4096).contains(&u32::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ]))
                || !matches!(
                    u32::from_be_bytes([
                        slice[4], slice[5], slice[6], slice[7]
                    ]),
                    2 | 3
                )
                || !(1..=4).contains(&u32::from_be_bytes([
                    slice[16], slice[17], slice[18], slice[19],
                ]))
        }
        _ => false,
    }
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
                    && !is_valid_ftyp_header(slice, high_entropy))
                || is_short_magic_false_positive_on_high_entropy(mime, slice)))
}

/// Validates whether `slice` starting at `PK\x03\x04` looks like a genuine unencrypted PKZIP Local File Header
/// rather than a 4-byte collision inside random ciphertext (`P_false < 2^-75`).
pub(in crate::gateway::inspection) fn is_plausible_unencrypted_zip_lfh_at(
    slice: &[u8],
) -> bool {
    if slice.len() < 31 || slice[..4] != [0x50, 0x4B, 0x03, 0x04] {
        return false;
    }
    let ver = u16::from_le_bytes([slice[4], slice[5]]);
    let flags = u16::from_le_bytes([slice[6], slice[7]]);
    let method = u16::from_le_bytes([slice[8], slice[9]]);
    let name_len = usize::from(u16::from_le_bytes([slice[26], slice[27]]));
    let extra_len = usize::from(u16::from_le_bytes([slice[28], slice[29]]));
    if (ver & 0xFF) > 63
        || (ver >> 8) > 20
        || (flags & 0x0001) != 0
        || (flags & 0xF000) != 0
        || !matches!(method, 0 | 8 | 9 | 12 | 14 | 93)
        || !(1..=256).contains(&name_len)
        || extra_len > 512
        || 30 + name_len > slice.len()
    {
        return false;
    }
    let name = &slice[30..30 + name_len];
    std::str::from_utf8(name).is_ok_and(|s| {
        s.bytes().all(|b| (0x20..=0x7E).contains(&b) || b >= 0x80)
    })
}

/// Checks an interior `high_entropy = true` ciphertext sub-slice (`offset 0` or jittered interior offset)
/// for unencrypted format signatures while guarding 4-byte `PK\x03\x04` and truncated-7z false positives.
pub(in crate::gateway::inspection) fn detect_interior_unencrypted_format_slice(
    slice: &[u8],
) -> Option<&'static str> {
    if slice.len() < 16 {
        return None;
    }
    if slice.starts_with(b"PK\x03\x04") {
        return is_plausible_unencrypted_zip_lfh_at(slice)
            .then_some("Unencrypted Zip Archive");
    }
    if slice.starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04]) {
        return is_plausible_unencrypted_zip_lfh_at(&slice[4..])
            .then_some("Unencrypted Zip Archive");
    }
    if slice.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        let valid_ver =
            slice.get(6) == Some(&0) && slice.get(7).is_some_and(|&v| v <= 5);
        if valid_ver
            && matches!(
                archives::inspect_7z_container(slice),
                ContainerVerdict::Unencrypted(_)
            )
        {
            return Some("Bare 7z Archive");
        }
        return None;
    }
    if slice.starts_with(b"%PDF-")
        && !(slice.get(5).is_some_and(|&v| v == b'1' || v == b'2')
            && slice.get(6) == Some(&b'.')
            && slice.get(7).is_some_and(|b| b.is_ascii_digit()))
    {
        return None;
    }
    detect_unencrypted_format_with_depth(slice, 7.95, 7.9, 0)
}

#[inline]
fn check_unaligned_magic_at(slice: &[u8]) -> Option<&'static str> {
    if slice.len() < 10 {
        return None;
    }
    match slice[0] {
        0x89 if slice
            .starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
            && (slice.len() < 16 || &slice[12..16] == b"IHDR") =>
        {
            Some("PNG Image")
        }
        b'%' if slice.starts_with(b"%PDF-")
            && matches!(slice[5], b'1' | b'2')
            && slice[6] == b'.'
            && slice.get(7).is_some_and(|b| b.is_ascii_digit())
            && !matches!(
                pdf::inspect_pdf_container(slice),
                ContainerVerdict::EncryptedHeaderOnly
                    | ContainerVerdict::EncryptedPayload(_)
            ) =>
        {
            Some("PDF Document")
        }
        b'P' if slice.starts_with(b"PK\x03\x04")
            && is_plausible_unencrypted_zip_lfh_at(slice) =>
        {
            Some("Unencrypted Zip Archive")
        }
        0x37 if slice.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
            && slice.get(6) == Some(&0)
            && slice.get(7).is_some_and(|&v| v <= 5)
            && matches!(
                archives::inspect_7z_container(slice),
                ContainerVerdict::Unencrypted(_)
            ) =>
        {
            Some("Bare 7z Archive")
        }
        b'R' if (slice.starts_with(b"Rar!\x1A\x07\x00")
            || slice.starts_with(b"Rar!\x1A\x07\x01\x00"))
            && slice.len() >= 14
            && !archives::inspect_rar_container(slice).is_encrypted() =>
        {
            Some("Unencrypted RAR Archive")
        }
        b'G' if (slice.starts_with(b"GIF87a")
            || slice.starts_with(b"GIF89a"))
            && slice.len() >= 14
            && u16::from_le_bytes([slice[6], slice[7]]) > 0
            && u16::from_le_bytes([slice[8], slice[9]]) > 0
            && {
                let has_gct = (slice[10] & 0x80) != 0;
                let gct_len = if has_gct {
                    3usize << ((slice[10] & 0x07) + 1)
                } else {
                    0usize
                };
                (has_gct || slice[11] == 0)
                    && if 13 + gct_len < slice.len() {
                        matches!(slice[13 + gct_len], 0x21 | 0x2C | 0x3B)
                    } else {
                        has_gct && slice[12] == 0
                    }
            } =>
        {
            Some("GIF Image")
        }
        0xFF if is_valid_jpeg_header(slice, true) => Some("JPEG Image"),
        b'<' if slice.starts_with(b"<?xml version=") => Some("text/xml"),
        b'<' if slice.starts_with(b"<!DOCTYPE html")
            || slice.starts_with(b"<!doctype html") =>
        {
            Some("text/html")
        }
        _ => None,
    }
}

const INTERIOR_MAGIC_FIRST: [u8; 256] = {
    let mut t = [0u8; 256];
    t[0x89] = 1 << 0; // \x89 P (PNG)
    t[b'%' as usize] = 1 << 1; // % P (PDF)
    t[b'P' as usize] = 1 << 2; // P K (ZIP)
    t[0x37] = 1 << 3; // 7 z (7z)
    t[b'R' as usize] = 1 << 4; // R a (RAR)
    t[b'G' as usize] = 1 << 5; // G I (GIF)
    t[0xFF] = 1 << 6; // FF D8 (JPEG)
    t[b'<' as usize] = 1 << 7; // < ? or < ! (XML / HTML)
    t
};

const INTERIOR_MAGIC_SECOND: [u8; 256] = {
    let mut t = [0u8; 256];
    t[b'P' as usize] = (1 << 0) | (1 << 1);
    t[b'K' as usize] = 1 << 2;
    t[b'z' as usize] = 1 << 3;
    t[b'a' as usize] = 1 << 4;
    t[b'I' as usize] = 1 << 5;
    t[0xD8] = 1 << 6;
    t[b'?' as usize] = 1 << 7;
    t[b'!' as usize] = 1 << 7;
    t
};

/// Single-pass 2-byte pair-mask scanner for unaligned unencrypted container/media magics
/// across an entire `<= 64 KiB` ciphertext block and the seam overlap from the prior block.
pub(in crate::gateway::inspection) fn scan_interior_unaligned_magics(
    block: &[u8],
    seam_prev: &[u8],
) -> Option<&'static str> {
    if !seam_prev.is_empty() && !block.is_empty() {
        let prev_keep = seam_prev.len().min(320);
        let head_keep = block.len().min(320);
        let mut seam = [0u8; 640];
        let p = &seam_prev[seam_prev.len() - prev_keep..];
        let h = &block[..head_keep];
        seam[..prev_keep].copy_from_slice(p);
        seam[prev_keep..prev_keep + head_keep].copy_from_slice(h);
        let total = prev_keep + head_keep;
        let scan_start = prev_keep.saturating_sub(32);
        let scan_end = prev_keep.min(total.saturating_sub(10));
        for pos in scan_start..scan_end {
            if (INTERIOR_MAGIC_FIRST[seam[pos] as usize]
                & INTERIOR_MAGIC_SECOND[seam[pos + 1] as usize])
                != 0
                && let Some(fmt) = check_unaligned_magic_at(&seam[pos..total])
            {
                return Some(fmt);
            }
        }
    }

    if block.len() < 10 {
        return None;
    }
    let limit = block.len() - 9;
    let mut prev = block[0];
    let mut i = 1usize;
    while i <= limit {
        let cur = block[i];
        if (INTERIOR_MAGIC_FIRST[prev as usize]
            & INTERIOR_MAGIC_SECOND[cur as usize])
            != 0
            && let Some(fmt) = check_unaligned_magic_at(&block[i - 1..])
        {
            return Some(fmt);
        }
        prev = cur;
        i += 1;
    }
    None
}

/// Zero-copy slice implementation of [`detect_unencrypted_format`].
pub(in crate::gateway::inspection) fn detect_unencrypted_format_slice(
    slice: &[u8],
    entropy: f64,
    effective_threshold: f64,
) -> Option<&'static str> {
    detect_unencrypted_format_with_depth(slice, entropy, effective_threshold, 0)
}

pub(in crate::gateway::inspection) fn detect_unencrypted_format_with_depth(
    slice: &[u8],
    entropy: f64,
    effective_threshold: f64,
    zlib_depth: u8,
) -> Option<&'static str> {
    if slice.len() < 10 {
        return None;
    }
    let high_entropy = entropy >= effective_threshold
        && (slice.len() >= 16 || entropy >= 4.0)
        && (entropy >= 4.5
            || !slice
                .iter()
                .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace()));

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
    if slice.starts_with(b"RIFF")
        && (!high_entropy || is_valid_riff_header(slice))
    {
        return Some("RIFF/WAVE Container");
    }

    // Unencrypted Archives & Compressed Columnar / Pack Formats
    if slice.starts_with(&[0x1F, 0x8B])
        && (!high_entropy
            || is_valid_gzip_header_with_depth(slice, true, zlib_depth))
    {
        return Some("GZIP Archive");
    }
    if is_valid_bzip2_header(slice) {
        return Some("BZIP2 Archive");
    }
    if (slice.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) && !high_entropy)
        || is_valid_zstd_frame(slice)
    {
        return Some("ZSTD Archive");
    }
    if slice.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some("XZ Archive");
    }
    if is_valid_lz4_frame(slice) {
        return Some("LZ4 Archive");
    }
    if is_valid_parquet(slice) {
        return Some("Apache Parquet");
    }
    if is_valid_git_packfile(slice) {
        return Some("Git Packfile");
    }
    if super::zlib::is_unencrypted_zlib_stream_with_depth(slice, zlib_depth) {
        return Some("ZLIB Compressed Stream");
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
