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

/// Number of leading bytes captured into `InspectionBuffer` for header/container inspection.
pub const HEAD_INSPECTION_BYTES: usize = 262_144;

/// Streaming O(1)-memory entropy scanner for payload bytes beyond `HEAD_INSPECTION_BYTES` (`256 KiB`),
/// preventing post-window plaintext stuffing on `PutObject`, `UploadPart`, `UploadPartCopy`,
/// `CompleteMultipartUpload`, and `CopyObject`.
#[derive(Clone, Debug)]
pub struct TailEntropyScanner {
    total_bytes: u64,
    total_counts: [u64; 256],
    window_counts: [u32; 256],
    window_len: usize,
    min_full_window_entropy: f64,
    rem_ascii_only: bool,
}

impl Default for TailEntropyScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl TailEntropyScanner {
    /// Creates an empty `TailEntropyScanner`.
    pub fn new() -> Self {
        Self {
            total_bytes: 0,
            total_counts: [0u64; 256],
            window_counts: [0u32; 256],
            window_len: 0,
            min_full_window_entropy: 8.0,
            rem_ascii_only: true,
        }
    }

    /// Feeds the next sequential byte chunk of the payload stream into the scanner.
    pub fn push_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        for &b in chunk {
            self.total_counts[b as usize] += 1;
        }
        let start_offset = self.total_bytes;
        self.total_bytes = self.total_bytes.saturating_add(chunk.len() as u64);

        let tail_slice = if start_offset < HEAD_INSPECTION_BYTES as u64 {
            let skip = (HEAD_INSPECTION_BYTES as u64 - start_offset) as usize;
            if skip >= chunk.len() {
                return;
            }
            &chunk[skip..]
        } else {
            chunk
        };

        let mut rest = tail_slice;
        while !rest.is_empty() {
            let space = HEAD_INSPECTION_BYTES - self.window_len;
            let take = rest.len().min(space);
            let sub = &rest[..take];
            for &b in sub {
                self.window_counts[b as usize] += 1;
                if self.rem_ascii_only
                    && !(b.is_ascii_graphic() || b.is_ascii_whitespace())
                {
                    self.rem_ascii_only = false;
                }
            }
            self.window_len += take;
            rest = &rest[take..];

            if self.window_len == HEAD_INSPECTION_BYTES {
                let ent = entropy_from_u32_counts(
                    &self.window_counts,
                    self.window_len,
                );
                if ent < self.min_full_window_entropy {
                    self.min_full_window_entropy = ent;
                }
                self.window_counts = [0u32; 256];
                self.window_len = 0;
                self.rem_ascii_only = true;
            }
        }
    }

    /// Returns `true` if the bytes beyond `HEAD_INSPECTION_BYTES` remain consistent with an encrypted payload.
    pub fn is_tail_encrypted(&self, head: &InspectionBuffer) -> bool {
        if self.total_bytes <= HEAD_INSPECTION_BYTES as u64 {
            return true;
        }
        let whole_entropy =
            entropy_from_u64_counts(&self.total_counts, self.total_bytes);
        let is_container =
            extract_encrypted_container_payload(head.as_slice()).is_some();
        if is_container {
            whole_entropy >= 7.5 && self.min_full_window_entropy >= 6.5
        } else {
            if whole_entropy < 7.8 || self.min_full_window_entropy < 7.5 {
                return false;
            }
            if self.window_len >= 4_096 {
                let rem_ent = entropy_from_u32_counts(
                    &self.window_counts,
                    self.window_len,
                );
                if rem_ent < 7.0 {
                    return false;
                }
            } else if self.window_len >= 256 && self.rem_ascii_only {
                return false;
            }
            true
        }
    }
}

fn entropy_from_u32_counts(counts: &[u32; 256], total: usize) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let inv = 1.0 / (total as f64);
    let mut ent = 0.0;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) * inv;
            ent -= p * p.log2();
        }
    }
    ent
}

fn entropy_from_u64_counts(counts: &[u64; 256], total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let inv = 1.0 / (total as f64);
    let mut ent = 0.0;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) * inv;
            ent -= p * p.log2();
        }
    }
    ent
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadSecurityStatus {
    UnencryptedPlaintext(&'static str),
    EncryptedBlob,
    LowEntropyUnencrypted,
}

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

/// Decodes ASCII hexadecimal pairs from `hex_bytes` (ignoring PDF whitespace) into raw bytes.
fn decode_pdf_hex_string(hex_bytes: &[u8]) -> Option<Vec<u8>> {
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
fn starts_with_xmp_or_xml_packet(stream_bytes: &[u8]) -> bool {
    let s = stream_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(stream_bytes)
        .trim_ascii_start();
    s.starts_with(b"<?xpacket")
        || s.starts_with(b"<x:xmpmeta")
        || s.starts_with(b"<?xml")
}

/// Returns `true` if a PDF stream is an unencrypted XRef or XMP metadata stream that is permitted in an encrypted PDF.
fn is_skippable_pdf_meta_or_xref_stream(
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
        return stream_bytes.len() <= 16_384;
    }
    let is_meta_dict = stream_dict_tokens.windows(2).any(|w| {
        (w[0] == b"/Type" && w[1] == b"/Metadata")
            || (w[0] == b"/Subtype" && w[1] == b"/XML")
    });
    if is_meta_dict || starts_with_xmp_or_xml_packet(stream_bytes) {
        return stream_bytes.len() <= 8_192
            && starts_with_xmp_or_xml_packet(stream_bytes);
    }
    false
}

/// Verifies that an individual stream or archive entry claimed to be encrypted does not contain
/// plaintext or low-entropy data that could otherwise be diluted by larger high-entropy entries.
fn is_plausible_encrypted_substream(bytes: &[u8]) -> bool {
    if bytes.len() < 16 {
        return true;
    }
    if bytes
        .iter()
        .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return false;
    }
    if bytes.len() >= 96 && has_long_ascii_prose_run(bytes, 64) {
        return false;
    }
    let min_entropy = if bytes.len() < 32 {
        2.5
    } else if bytes.len() < 256 {
        (bytes.len() as f64).log2() * 0.78
    } else if bytes.len() < 512 {
        6.4
    } else if bytes.len() < 1024 {
        6.9
    } else {
        7.3
    };
    calculate_entropy_slice(bytes) >= min_entropy
}

/// Returns `true` if a non-XRef, non-Metadata PDF stream is an unencrypted content or image stream, disqualifying the PDF as encrypted.
fn is_disqualifying_unencrypted_pdf_stream(
    stream_dict_tokens: &[&[u8]],
    stream_bytes: &[u8],
) -> bool {
    if stream_dict_tokens
        .windows(2)
        .any(|w| w[0] == b"/Name" && w[1] == b"/Identity")
    {
        return true;
    }
    if starts_with_xmp_or_xml_packet(stream_bytes)
        || !is_plausible_encrypted_substream(stream_bytes)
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
    if tokens.windows(2).any(|w| {
        matches!(w[0], b"/StmF" | b"/StrF" | b"/EFF") && w[1] == b"/Identity"
    }) {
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

/// Returns `true` if `token` is a valid top-level PDF structural keyword or numeric literal outside dictionaries and streams.
fn is_valid_pdf_top_token(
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

/// Extracts encrypted stream payloads from an encrypted PDF document while rejecting comment, string, dictionary, or post-`%%EOF` plaintext stuffing.
fn extract_pdf_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if !starts_with_pdf_magic(slice) {
        return None;
    }

    let pdf_start = find_subslice(slice, b"%PDF-")?;
    let mut pos = pdf_start;
    let mut dict_depth = 0usize;
    let mut array_depth = 0usize;
    let mut prev_top_was_slash = false;
    let mut comment_bytes = 0usize;
    let mut string_bytes = 0usize;
    let mut last_eof_end: Option<usize> = None;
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
            let comment_start = pos;
            while pos < slice.len() && !matches!(slice[pos], b'\n' | b'\r') {
                pos += 1;
            }
            let comment = &slice[comment_start..pos];
            if comment_start == pdf_start && comment.starts_with(b"%PDF-") {
                if comment.len() > 32 {
                    return None;
                }
            } else if comment.trim_ascii_end() == b"%%EOF" {
                last_eof_end = Some(pos);
            } else {
                comment_bytes = comment_bytes.saturating_add(comment.len());
                if comment_bytes > 256 {
                    return None;
                }
            }
            if dict_depth > 0 && current_dict_clean.last() != Some(&b' ') {
                current_dict_clean.push(b' ');
            }
            prev_top_was_slash = false;
            continue;
        }
        if b == b'(' {
            pos += 1;
            let lit_start = pos;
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
            let lit_end = if p_depth == 0 {
                pos.saturating_sub(1)
            } else {
                pos
            };
            let lit_slice = &slice[lit_start..lit_end];
            string_bytes = string_bytes.saturating_add(lit_slice.len());
            if string_bytes > 2_048 {
                return None;
            }
            if lit_slice.len() > 64
                && lit_slice
                    .iter()
                    .all(|&c| c.is_ascii_graphic() || c.is_ascii_whitespace())
            {
                return None;
            }
            if lit_slice.len() > 96 && calculate_entropy_slice(lit_slice) < 5.5
            {
                return None;
            }
            if dict_depth > 0 {
                current_dict_clean.extend_from_slice(b" () ");
            } else {
                last_closed_dict_clean = None;
                recent_top_tokens.clear();
            }
            prev_top_was_slash = false;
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
            prev_top_was_slash = false;
            continue;
        }
        if slice.get(pos..pos + 2) == Some(b">>") {
            if dict_depth == 0 {
                return None;
            }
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
            pos += 2;
            prev_top_was_slash = false;
            continue;
        }
        if b == b'<' {
            pos += 1;
            let hex_start = pos;
            while pos < slice.len() && slice[pos] != b'>' {
                pos += 1;
            }
            let hex_slice = &slice[hex_start..pos];
            if pos < slice.len() {
                pos += 1;
            }
            let decoded = decode_pdf_hex_string(hex_slice)?;
            string_bytes = string_bytes.saturating_add(decoded.len());
            if string_bytes > 2_048 {
                return None;
            }
            if decoded.len() > 128 && calculate_entropy_slice(&decoded) < 5.5 {
                return None;
            }
            if dict_depth > 0 {
                current_dict_clean.extend_from_slice(b" <> ");
            } else {
                last_closed_dict_clean = None;
                recent_top_tokens.clear();
            }
            prev_top_was_slash = false;
            continue;
        }
        if matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ') {
            if dict_depth > 0 && current_dict_clean.last() != Some(&b' ') {
                current_dict_clean.push(b' ');
            }
            prev_top_was_slash = false;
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
                if current_dict_clean.len() > 8_192 {
                    return None;
                }
                prev_top_was_slash = false;
            } else {
                if b == b'[' {
                    array_depth += 1;
                } else if b == b']' {
                    array_depth = array_depth.saturating_sub(1);
                } else if matches!(b, b'{' | b'}' | b')' | b'>') {
                    return None;
                }
                prev_top_was_slash = b == b'/';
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
            if current_dict_clean.len() > 8_192 {
                return None;
            }
            pos = tok_end;
            continue;
        }

        if !is_valid_pdf_top_token(token, prev_top_was_slash, array_depth) {
            return None;
        }
        let was_slash = prev_top_was_slash;
        prev_top_was_slash = false;

        if !was_slash && token == b"stream" && last_closed_dict_clean.is_some()
        {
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
                if found_end.is_none() && slice.len() < 65_536 {
                    return None;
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
                    if is_skippable_pdf_meta_or_xref_stream(
                        &stream_dict_tokens,
                        stream_bytes,
                    ) {
                        // Unencrypted XRef or XMP metadata stream permitted in an encrypted PDF
                    } else if is_disqualifying_unencrypted_pdf_stream(
                        &stream_dict_tokens,
                        stream_bytes,
                    ) {
                        return None;
                    } else {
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
        if !was_slash {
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
        } else {
            recent_top_tokens.clear();
        }
        pos = tok_end;
    }

    if dict_depth > 0 {
        if slice.len() < 65_536 {
            return None;
        }
        if !current_dict_clean.is_empty() {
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
    }

    if slice.len() < 65_536 {
        let eof_end = last_eof_end?;
        if slice.len() - eof_end > 32
            || !slice[eof_end..]
                .iter()
                .all(|&b| matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' '))
        {
            return None;
        }
    }

    if has_identity_stream_filter || collected.is_empty() {
        return None;
    }

    let non_stream_bytes = slice.len().saturating_sub(collected.len());
    if non_stream_bytes > collected.len().saturating_mul(2).max(1_024)
        || non_stream_bytes > 24_576
    {
        return None;
    }

    let allow_missing_ref = slice.len() >= 65_536 || has_obj_stm;
    let has_valid_encrypt = has_inline_encrypt_dict
        || (slice.len() >= 65_536
            && trailer_encrypt_refs.is_empty()
            && has_standalone_encrypt_obj)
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
            return Some(std::borrow::Cow::Borrowed(&slice[32..nh_pos]));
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
            return Some(std::borrow::Cow::Borrowed(stream));
        }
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

/// Returns `true` if `data` contains `min_run` or more consecutive printable ASCII / whitespace bytes without binary control/NUL bytes.
fn has_long_ascii_prose_run(data: &[u8], min_run: usize) -> bool {
    let mut run = 0usize;
    for &b in data {
        if b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            run += 1;
            if run >= min_run {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Extracts encrypted payload bytes from a RAR4 or RAR5 archive if all file entries are encrypted.
fn extract_rar_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    if slice.starts_with(b"Rar!\x1A\x07\x00") {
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
                let high_pack =
                    if head_type == 0x74 && (head_flags & 0x0100) != 0 {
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
                    if pos != 7
                        || !(13..=32).contains(&head_size)
                        || add_size != 0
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
                    if add_size != 0
                        || head_size > 64
                        || data_start != slice.len()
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
        return Some(std::borrow::Cow::Owned(encrypted_data));
    }

    if slice.starts_with(b"Rar!\x1A\x07\x01\x00") {
        let mut pos = 8usize;
        let mut encrypted_data = Vec::new();
        while pos + 7 <= slice.len() {
            let (header_size, h_start) = read_rar5_vint(slice, pos + 4)?;
            if !(3..=4096).contains(&header_size) {
                return None;
            };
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
                    .then(|| std::borrow::Cow::Borrowed(&slice[header_end..]));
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
        return Some(std::borrow::Cow::Owned(encrypted_data));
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

/// Resolves the effective CFB sector size (`512` for v3, `4096` for v4 when the 512..4096 header padding is valid).
fn ole2_effective_sector_size(slice: &[u8]) -> usize {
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
fn is_encrypted_ole2(slice: &[u8]) -> bool {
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
fn is_valid_or_empty_ole2_dir_entry(entry: &[u8]) -> bool {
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
fn is_ole2_directory_sector(sector: &[u8]) -> bool {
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
fn is_well_bounded_encryption_xml(xml: &[u8]) -> bool {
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
fn is_ole2_agile_encryption_xml_sector(sector: &[u8]) -> bool {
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
fn extract_ole2_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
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
    (filtered.len() >= sector_size).then_some(std::borrow::Cow::Owned(filtered))
}

/// Returns `true` if `s` starts with a recognized 4-byte PKZIP record signature.
fn is_zip_record_sig(s: &[u8]) -> bool {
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
fn find_next_zip_sig(slice: &[u8], start: usize) -> Option<usize> {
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
fn has_winzip_aes_extra(extra: &[u8]) -> bool {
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
    let slice = if slice
        .starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04])
    {
        &slice[4..]
    } else {
        slice
    };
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

        let mut next_pos = data_end;
        if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08])
        {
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

/// Validates the trailing Central Directory (`PK\x01\x02`), optional Zip64 EOCD (`PK\x06\x06` / `PK\x06\x07`),
/// and End of Central Directory (`PK\x05\x06`) records following all Local File Headers in `slice`.
fn validate_zip_central_directory_and_eocd(
    slice: &[u8],
    start: usize,
    has_odf_epub_manifest_enc: bool,
) -> bool {
    let window_truncated = slice.len() >= 65_536;
    let mut cpos = start;

    if cpos >= slice.len() {
        return true;
    }
    if window_truncated && slice.len() - cpos < 4 {
        let rem = &slice[cpos..];
        return [0x50u8, 0x4B, 0x03, 0x04].starts_with(rem)
            || [0x50u8, 0x4B, 0x01, 0x02].starts_with(rem)
            || [0x50u8, 0x4B, 0x05, 0x06].starts_with(rem)
            || [0x50u8, 0x4B, 0x06, 0x06].starts_with(rem);
    }

    while cpos + 4 <= slice.len()
        && slice[cpos..cpos + 4] == [0x50, 0x4B, 0x01, 0x02]
    {
        if cpos + 46 > slice.len() {
            return window_truncated;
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
            return false;
        }
        let cd_end = cpos
            .saturating_add(46)
            .saturating_add(cd_name_len)
            .saturating_add(cd_extra_len)
            .saturating_add(cd_comment_len);
        if cd_end > slice.len() {
            return window_truncated;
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
            return false;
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

/// Inspects a ZIP container to determine if all file entries are encrypted and extracts their ciphertext.
fn inspect_zip_container(
    slice: &[u8],
) -> (bool, Option<std::borrow::Cow<'_, [u8]>>) {
    let slice = if slice
        .starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04])
    {
        &slice[4..]
    } else {
        slice
    };
    if slice.len() < 10 || !slice.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return (false, None);
    }
    if slice.len() < 30 {
        let flags = u16::from_le_bytes([slice[6], slice[7]]);
        let method = u16::from_le_bytes([slice[8], slice[9]]);
        let enc = (flags & 0x0001) != 0 || method == 99;
        return (enc, None);
    }

    let has_odf_epub_manifest_enc = has_odf_or_epub_encryption_manifest(slice);

    let mut pos = 0usize;
    let mut saw_leading_mimetype = false;
    let mut found_encrypted = false;
    let mut found_unencrypted_file = false;
    let mut truncated_lfh = false;
    let mut encrypted_payload = Vec::new();

    while pos < slice.len()
        && slice.get(pos..pos + 4) == Some(&[0x50, 0x4B, 0x03, 0x04])
    {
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

        let mut next_pos = data_end;
        if slice.get(next_pos..next_pos + 4) == Some(&[0x50, 0x4B, 0x07, 0x08])
        {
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
                found_unencrypted_file = true;
                break;
            }
        }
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
        (true, Some(std::borrow::Cow::Owned(encrypted_payload)))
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

/// Returns the byte length of a valid inner CMS `EncryptedContentInfo.contentType` OID at the start of `slice`.
fn match_cms_inner_content_type_oid(slice: &[u8]) -> Option<usize> {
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
fn cms_prefix_to_inner_oid_is_valid_der(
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
fn extract_cms_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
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
                        return Some(std::borrow::Cow::Borrowed(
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

/// Extracts the binary ciphertext payload following an `age-encryption.org/v1` header.
fn extract_age_ciphertext(slice: &[u8]) -> Option<std::borrow::Cow<'_, [u8]>> {
    let first_nl = if slice.starts_with(b"age-encryption.org/v1\n") {
        21
    } else if slice.starts_with(b"age-encryption.org/v1\r\n") {
        22
    } else {
        return None;
    };
    let search_limit = slice.len().min(4096);
    let header_window = &slice[..search_limit];
    let dash_pos = find_subslice(header_window, b"\n--- ")?;
    if dash_pos <= first_nl {
        return None;
    }
    let stanza_region = slice
        .get(first_nl + 1..dash_pos)?
        .strip_suffix(b"\r")
        .unwrap_or(&slice[first_nl + 1..dash_pos]);
    let mut stanza_count = 0usize;
    let mut last_was_stanza_header = false;
    let mut cur_stanza_body_chars = 0usize;
    for raw_line in stanza_region.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.starts_with(b"-> ") {
            if last_was_stanza_header
                || (stanza_count > 0 && cur_stanza_body_chars < 16)
                || !(4..=128).contains(&line.len())
            {
                return None;
            }
            let args_part = &line[3..];
            if args_part.starts_with(b" ")
                || args_part.ends_with(b" ")
                || contains_subslice(args_part, b"  ")
                || !args_part.iter().all(|&b| (0x20..=0x7E).contains(&b))
            {
                return None;
            }
            let arg_count = args_part.split(|&b| b == b' ').count();
            if !(1..=6).contains(&arg_count) {
                return None;
            }
            stanza_count += 1;
            if stanza_count > 8 {
                return None;
            }
            cur_stanza_body_chars = 0;
            last_was_stanza_header = true;
        } else {
            if stanza_count == 0
                || line.len() > 76
                || !line.iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
                })
            {
                return None;
            }
            cur_stanza_body_chars += line.len();
            last_was_stanza_header = false;
        }
    }
    if stanza_count == 0 || last_was_stanza_header || cur_stanza_body_chars < 16
    {
        return None;
    }
    let after_dash = dash_pos + 5;
    let rel_nl = header_window
        .get(after_dash..)?
        .iter()
        .position(|&b| b == b'\n')?;
    let raw_mac = &header_window[after_dash..after_dash + rel_nl];
    let mac = raw_mac.strip_suffix(b"\r").unwrap_or(raw_mac);
    if !(mac.len() == 43 || (mac.len() == 44 && mac.ends_with(b"=")))
        || !mac.iter().all(|&b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')
        })
    {
        return None;
    }
    let body_start = after_dash + rel_nl + 1;
    let cipher_len = slice.len().saturating_sub(body_start);
    (cipher_len >= 32 && body_start <= cipher_len.saturating_mul(3).max(256))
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

/// Validates that `slice` starts with a well-formed QuickTime atom header (`ftyp`, `moov`, `wide`, `mdat`, `free`, `skip`, `pnot`).
fn is_valid_quicktime_header(slice: &[u8], high_entropy: bool) -> bool {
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
fn starts_with_explicit_php_signature(slice: &[u8]) -> bool {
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

    // Zip Archives (including multi-entry directory zips, WinZip AES, encrypted ODF/EPUB, and spanned PK\x07\x08 zips)
    if buffer.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || buffer.starts_with(&[0x50, 0x4B, 0x07, 0x08, 0x50, 0x4B, 0x03, 0x04])
    {
        let (is_encrypted_zip, _) = inspect_zip_container(slice);
        if !is_encrypted_zip {
            return Some("Unencrypted Zip Archive");
        }
        // Encrypted Zip archive: do not flag as unencrypted via generic mimetype zip detector
        return None;
    }

    // Encrypted RAR4 / RAR5, encrypted OLE2 / MS Office, DER PKCS#7 / CMS, and age encrypted containers
    if extract_rar_ciphertext(slice).is_some()
        || extract_ole2_ciphertext(slice).is_some()
        || is_encrypted_cms(slice)
        || extract_age_ciphertext(slice).is_some()
    {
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
                    || mime == "application/zip"
                    || mime == "image/jpeg"
                    || (mime == "application/x-shockwave-flash"
                        && !is_valid_swf_header(slice))
                    || (mime == "video/quicktime"
                        && !is_valid_quicktime_header(slice, high_entropy))
                    || (&slice[4..8] == b"ftyp"
                        && !is_valid_ftyp_header(slice, high_entropy))));

        if !is_false_positive {
            return Some(static_mime_str(mime));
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
        entropy_threshold.min((eval_len as f64).log2() * 0.82)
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

    if let Some(ref payload) = extracted_payload {
        let mut inner_buf = InspectionBuffer::new();
        inner_buf.push_chunk(payload);
        if let Some(format_name) =
            detect_unencrypted_format(&inner_buf, entropy, effective_threshold)
        {
            return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
        }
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

    // 1c. Guard the 512-byte non-container header skip (`buffer.len() >= 768`) against plaintext smuggling:
    // reject payloads whose skipped 512-byte prefix is unencrypted UTF-8/ASCII text or dominates a < 2 KiB buffer with low entropy.
    if extracted_payload.is_none() && buffer.len() >= 768 {
        let prefix = &buffer.as_slice()[..512];
        let prefix_is_plaintext_text = !prefix.starts_with(b"Salted__")
            && !has_whatwg_binary_bytes(prefix)
            && std::str::from_utf8(prefix).is_ok();
        let prefix_dominates_small_buf =
            buffer.len() < 2_048 && calculate_entropy_slice(prefix) < 5.0;
        if prefix_is_plaintext_text || prefix_dominates_small_buf {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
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
