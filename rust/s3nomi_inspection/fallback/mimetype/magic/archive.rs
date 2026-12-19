use std::vec;

use byteorder::{ByteOrder, LittleEndian};

use crate::mime::MimeDetector;

use super::base::BytesExt;

// zip matches a zip archive.
pub(crate) struct ZipDetector;

impl MimeDetector for ZipDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        matches!(
            content.get(..4),
            Some(
                [0x50, 0x4B, 0x03, 0x04]
                    | [0x50, 0x4B, 0x05, 0x06]
                    | [0x50, 0x4B, 0x07, 0x08]
            )
        )
    }
}

// Tar matches a (t)ape (ar)chive file.
// Tar files are divided into 512 bytes records. First record contains a 257
// bytes header padded with NUL.
pub(crate) struct TarDetector;

impl MimeDetector for TarDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        let mut content = content;

        if content.len() < 512 {
            return false;
        }
        content = &content[..512];

        // First 100 bytes of the header represent the file name.
        // Check if file looks like Gentoo GLEP binary package.
        let s = b"/gpkg-1\x00";
        if content[..100].index(s).is_some() {
            return true;
        }

        // Get the checksum recorded into the file.
        let recsum = tar_parse_octal(&content[148..156]);
        if recsum == -1 {
            return false;
        }
        let (sum1, sum2) = tar_chksum(content);
        recsum == sum1 || recsum == sum2
    }
}

// tarChksum computes the checksum for the header block b.
// The actual checksum is written to same b block after it has been calculated.
// Before calculation the bytes from b reserved for checksum have placeholder
// value of ASCII space 0x20.
// POSIX specifies a sum of the unsigned byte values, but the Sun tar used
// signed byte values. We compute and return both.
fn tar_chksum(b: &[u8]) -> (i64, i64) {
    let mut unsigned = 0i64;
    let mut signed = 0i64;
    for (i, c) in b.iter().enumerate() {
        let mut cc = *c;
        if (148..156).contains(&i) {
            cc = b' '
        }
        unsigned += cc as i64;
        signed += cc as i8 as i64;
    }
    (unsigned, signed)
}

// tarParseOctal converts octal string to decimal int.
fn tar_parse_octal(bs: &[u8]) -> i64 {
    // Because unused fields are filled with NULs, we need to skip leading NULs.
    // Fields may also be padded with spaces or NULs.
    // So we remove leading and trailing NULs and spaces to be sure.
    let start = bs
        .iter()
        .position(|&b| b != 0 && !b.is_ascii_whitespace())
        .unwrap_or(bs.len());
    let end = bs
        .iter()
        .rposition(|&b| b != 0 && !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    let bs = &bs[start..end];
    if bs.is_empty() {
        return -1;
    }

    let mut ret = 0i64;
    for &b in bs {
        if !(b'0'..=b'7').contains(&b) {
            return -1;
        }
        ret = (ret << 3) | (b - b'0') as i64;
    }
    ret
}

// Xlsx matches a Microsoft Excel 2007 file.
pub(crate) struct XlsxDetector;

impl MimeDetector for XlsxDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        zip_contains(
            content,
            vec![
                b"xl/worksheets/",
                b"xl/drawings/",
                b"xl/theme/",
                b"xl/_rels/",
                b"xl/styles.xml",
                b"xl/workbook.xml",
                b"xl/sharedStrings.xml",
            ],
        )
    }
}

// Pub matches a Microsoft Publisher file.
pub(crate) struct PubDetector;

impl MimeDetector for PubDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        match_ole_clsid(
            content,
            &[
                0x01, 0x12, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ],
        )
    }
}

// Ppt matches a Microsoft PowerPoint 97-2003 file or a PowerPoint 95 presentation.
pub(crate) struct PptDetector;

impl MimeDetector for PptDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        // Root CLSID test is the safest way to detect identify OLE, however, the format
        // often places the root CLSID at the end of the file.
        if match_ole_clsid(
            content,
            &[
                0x10, 0x8d, 0x81, 0x64, 0x9b, 0x4f, 0xcf, 0x11, 0x86, 0xea,
                0x00, 0xaa, 0x00, 0xb9, 0x29, 0xe8,
            ],
        ) || match_ole_clsid(
            content,
            &[
                0x70, 0xae, 0x7b, 0xea, 0x3b, 0xfb, 0xcd, 0x11, 0xa9, 0x03,
                0x00, 0xaa, 0x00, 0x51, 0x0e, 0xa3,
            ],
        ) {
            return true;
        }

        let lin = content.len();
        if lin < 520 {
            return false;
        }
        let sector_offset = if content[26] == 0x04 && content[27] == 0x00 {
            4096usize
        } else {
            512usize
        };
        let ppt_sub_headers = vec![
            &[0xA0, 0x46, 0x1D, 0xF0],
            &[0x00, 0x6E, 0x1E, 0xF0],
            &[0x0F, 0x00, 0xE8, 0x03],
        ];
        for h in ppt_sub_headers {
            if content[512..].starts_with(h)
                || (sector_offset == 4096
                    && lin >= 4104
                    && content[4096..].starts_with(h))
            {
                return true;
            }
        }

        if (content[512..].starts_with(&[0xFD, 0xFF, 0xFF, 0xFF])
            && content[518] == 0x00
            && content[519] == 0x00)
            || (sector_offset == 4096
                && lin >= 4104
                && content[4096..].starts_with(&[0xFD, 0xFF, 0xFF, 0xFF])
                && content[4102] == 0x00
                && content[4103] == 0x00)
        {
            return true;
        }

        let search_limit = if sector_offset == 4096 { 8192 } else { 4096 };
        lin > 1152
            && content[1152..search_limit.min(lin)]
                .index(b"P\x00o\x00w\x00e\x00r\x00P\x00o\x00i\x00n\x00t\x00 D\x00o\x00c\x00u\x00m\x00e\x00n\x00t")
                .is_some()
    }
}

// Doc matches a Microsoft Word 97-2003 file.
// See: https://github.com/decalage2/oletools/blob/412ee36ae45e70f42123e835871bac956d958461/oletools/common/clsid.py
pub(crate) struct DocDetector;

impl MimeDetector for DocDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        let clsids = vec![
            // Microsoft Word 97-2003 Document (Word.Document.8)
            &[
                0x06, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ],
            // Microsoft Word 6.0-7.0 Document (Word.Document.6)
            &[
                0x00, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ],
            // Microsoft Word Picture (Word.Picture.8)
            &[
                0x07, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ],
        ];

        for clsid in clsids {
            if match_ole_clsid(content, clsid) {
                return true;
            }
        }

        false
    }
}

// Docx matches a Microsoft Word 2007 file.
pub(crate) struct DocxDetector;

impl MimeDetector for DocxDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        zip_contains(
            content,
            vec![
                b"word/media/",
                b"word/_rels/document.xml.rels",
                b"word/document.xml",
                b"word/styles.xml",
                b"word/fontTable.xml",
                b"word/settings.xml",
                b"word/numbering.xml",
                b"word/header",
                b"word/footer",
            ],
        )
    }
}

// Pptx matches a Microsoft PowerPoint 2007 file.
pub(crate) struct PptxDetector;

impl MimeDetector for PptxDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        zip_contains(
            content,
            vec![
                b"ppt/slides/",
                b"ppt/media/",
                b"ppt/slideLayouts/",
                b"ppt/theme/",
                b"ppt/slideMasters/",
                b"ppt/tags/",
                b"ppt/notesMasters/",
                b"ppt/_rels/",
                b"ppt/handoutMasters/",
                b"ppt/notesSlides/",
                b"ppt/presentation.xml",
                b"ppt/tableStyles.xml",
                b"ppt/presProps.xml",
                b"ppt/viewProps.xml",
            ],
        )
    }
}

// Msi matches a Microsoft Windows Installer file.
// http://fileformats.archiveteam.org/wiki/Microsoft_Compound_File
pub(crate) struct MsiDetector;

impl MimeDetector for MsiDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        match_ole_clsid(
            content,
            &[
                0x84, 0x10, 0x0C, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ],
        )
    }
}

// Msg matches a Microsoft Outlook email file.
pub(crate) struct MsgDetector;

impl MimeDetector for MsgDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        match_ole_clsid(
            content,
            &[
                0x0B, 0x0D, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ],
        )
    }
}

// Aaf matches an Advanced Authoring Format file.
// See: https://pyaaf.readthedocs.io/en/latest/about.html
// See: https://en.wikipedia.org/wiki/Advanced_Authoring_Format
pub(crate) struct AafDetector;

impl MimeDetector for AafDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 31 {
            return false;
        }
        content[8..]
            .starts_with(&[0x41, 0x41, 0x46, 0x42, 0x0D, 0x00, 0x4F, 0x4D])
            && (content[30] == 0x09 || content[30] == 0x0C)
    }
}

// Xls matches a Microsoft Excel 97-2003 file.
pub(crate) struct XlsDetector;

impl MimeDetector for XlsDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        // Root CLSID test is the safest way to detect identify OLE, however, the format
        // often places the root CLSID at the end of the file.
        if match_ole_clsid(
            content,
            &[0x10, 0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
        ) || match_ole_clsid(
            content,
            &[0x20, 0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
        ) {
            return true;
        }

        let lin = content.len();
        if lin < 520 {
            return false;
        }
        let sector_offset = if content[26] == 0x04 && content[27] == 0x00 {
            4096usize
        } else {
            512usize
        };
        let xls_sub_headers: Vec<&[u8]> = vec![
            &[0x09, 0x08, 0x10, 0x00, 0x00, 0x06, 0x05, 0x00],
            &[0xFD, 0xFF, 0xFF, 0xFF, 0x10],
            &[0xFD, 0xFF, 0xFF, 0xFF, 0x1F],
            &[0xFD, 0xFF, 0xFF, 0xFF, 0x22],
            &[0xFD, 0xFF, 0xFF, 0xFF, 0x23],
            &[0xFD, 0xFF, 0xFF, 0xFF, 0x28],
            &[0xFD, 0xFF, 0xFF, 0xFF, 0x29],
        ];
        for h in xls_sub_headers {
            if content[512..].starts_with(h)
                || (sector_offset == 4096
                    && lin >= 4104
                    && content[4096..].starts_with(h))
            {
                return true;
            }
        }

        let search_limit = if sector_offset == 4096 { 8192 } else { 4096 };
        lin > 1152
            && content[1152..search_limit.min(lin)]
                .index(b"W\x00k\x00s\x00S\x00S\x00W\x00o\x00r\x00k\x00B\x00o\x00o\x00k")
                .is_some()
    }
}

fn match_ole_clsid(content: &[u8], clsid: &[u8]) -> bool {
    // Microsoft Compound files v3 have a sector length of 512, while v4 has 4096.
    // Change sector offset depending on file version.
    // https://www.loc.gov/preservation/digital/formats/fdd/fdd000392.shtml
    if content.len() < 512 {
        return false;
    }
    let sector_length: usize = if content[26] == 0x04 && content[27] == 0x00 {
        4096
    } else {
        512
    };
    if content.len() < sector_length {
        return false;
    }
    // SecID of first sector of the directory stream (0x00000000..=0xFFFFFFFA are regular sectors).
    let first_sec_id = LittleEndian::read_u32(&content[48..52]);
    if first_sec_id > 0xFFFF_FFFA {
        return false;
    }

    // Expected offset of CLSID for root storage object.
    let Some(clsid_offset) = (first_sec_id as usize)
        .checked_add(1)
        .and_then(|sec| sec.checked_mul(sector_length))
        .and_then(|off| off.checked_add(80))
    else {
        return false;
    };

    let Some(end_offset) = clsid_offset.checked_add(clsid.len().max(16)) else {
        return false;
    };
    if content.len() < end_offset {
        return false;
    }

    content[clsid_offset..].starts_with(clsid)
}

// Jar matches a Java archive file.
pub(crate) struct JarDetector;

impl MimeDetector for JarDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        zip_contains(content, vec![b"META-INF/MANIFEST.MF"])
    }
}

// zipTokenizer holds the source zip file and scanned index.
struct ZipTokenizer<'a> {
    content: &'a [u8],
    index: usize,
}

impl<'a> ZipTokenizer<'a> {
    // next returns the next file name from the zip headers.
    // https://web.archive.org/web/20191129114319/https://users.cs.jmu.edu/buchhofp/forensics/formats/pkzip.html
    fn next(&mut self) -> Option<&'a [u8]> {
        while self.index + 30 <= self.content.len() {
            let rem = &self.content[self.index..];
            // pk_sig is the signature of the zip local file header.
            let pk_rel = rem.index(b"PK\x03\x04")?;
            let pk_pos = self.index + pk_rel;
            if pk_pos + 30 > self.content.len() {
                self.index = self.content.len();
                return None;
            }

            let hdr = &self.content[pk_pos..pk_pos + 30];
            let flags = LittleEndian::read_u16(&hdr[6..8]);
            let comp_size = LittleEndian::read_u32(&hdr[18..22]) as usize;
            let file_name_len = LittleEndian::read_u16(&hdr[26..28]) as usize;
            let extra_len = LittleEndian::read_u16(&hdr[28..30]) as usize;
            let name_start = pk_pos + 30;
            let Some(name_end) = name_start.checked_add(file_name_len) else {
                self.index = pk_pos + 4;
                continue;
            };
            if name_end > self.content.len() {
                self.index = pk_pos + 4;
                continue;
            }

            let header_end = name_end.saturating_add(extra_len);
            let next_index = if header_end <= self.content.len() {
                if comp_size > 0 && comp_size < 0xFFFF_FFFF {
                    let nominal = header_end.saturating_add(comp_size);
                    if nominal <= self.content.len()
                        && (nominal == self.content.len()
                            || self.content[nominal..].starts_with(b"PK"))
                    {
                        let mut after = nominal;
                        if self.content.get(after..after + 4)
                            == Some(b"PK\x07\x08")
                        {
                            if self.content.get(after + 16..after + 18)
                                == Some(b"PK")
                            {
                                after += 16;
                            } else if self.content.get(after + 12..after + 14)
                                == Some(b"PK")
                            {
                                after += 12;
                            }
                        }
                        after
                    } else if (flags & 0x0008) == 0 {
                        nominal.min(self.content.len())
                    } else {
                        header_end
                    }
                } else {
                    header_end
                }
            } else {
                name_end
            };

            self.index = next_index.max(pk_pos + 4);
            if file_name_len == 0 {
                continue;
            }
            return Some(&self.content[name_start..name_end]);
        }
        None
    }
}

// zipContains returns true if the zip file headers from in contain any of the paths.
pub(crate) fn zip_contains(content: &[u8], paths: Vec<&[u8]>) -> bool {
    let content = if content.starts_with(b"PK\x07\x08PK\x03\x04") {
        &content[4..]
    } else {
        content
    };
    let mut tokenizer = ZipTokenizer { content, index: 0 };
    while let Some(token) = tokenizer.next() {
        for p in &paths {
            if token.starts_with(p) {
                return true;
            }
        }
    }
    false
}

// CRX matches a Chrome extension file: a zip archive prepended by a package header.
pub(crate) struct CrxDetector;

impl MimeDetector for CrxDetector {
    fn detect(&self, content: &[u8], limit: usize) -> bool {
        const MIN_HEADER_LEN: usize = 16;
        if content.len() < MIN_HEADER_LEN || !content.starts_with(b"Cr24") {
            return false;
        }
        let pubkey_len = LittleEndian::read_u32(&content[8..12]) as usize;
        let sig_len = LittleEndian::read_u32(&content[12..16]) as usize;
        let Some(zip_offset) = MIN_HEADER_LEN
            .checked_add(pubkey_len)
            .and_then(|off| off.checked_add(sig_len))
        else {
            return false;
        };
        if content.len() < zip_offset {
            return false;
        }
        ZipDetector {}.detect(&content[zip_offset..], limit)
    }
}

// InstallShieldCab matches an InstallShield Cabinet archive file (`ISCABHeader` >= 20 bytes).
pub(crate) struct InstallShieldCabDetector;

impl MimeDetector for InstallShieldCabDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 20
            || &content[0..4] != b"ISc("
            || content[6] != 0
            || !matches!(content[7], 1 | 2 | 4)
            || content[8..12] != [0u8; 4]
        {
            return false;
        }
        let cab_desc_off = LittleEndian::read_u32(&content[12..16]);
        let cab_desc_size = LittleEndian::read_u32(&content[16..20]);
        (512..64 * 1024 * 1024).contains(&cab_desc_off)
            && cab_desc_size <= 64 * 1024 * 1024
    }
}
