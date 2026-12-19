use byteorder::{BigEndian, ByteOrder, LittleEndian, ReadBytesExt};

use crate::mime::MimeDetector;

fn class_or_mach_ofat(content: &[u8]) -> bool {
    if content.len() < 8 {
        return false;
    }

    content.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
}

// Class matches a java class file.
pub(crate) struct ClassDetector;

impl MimeDetector for ClassDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        class_or_mach_ofat(content)
            && content[6] == 0
            && (45..=95).contains(&content[7])
    }
}

// MachO matches Mach-O binaries format.
pub(crate) struct MachODetector;

impl MimeDetector for MachODetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if class_or_mach_ofat(content)
            && content[4..7] == [0, 0, 0]
            && (1..=20).contains(&content[7])
        {
            return true;
        }

        if content.len() < 4 {
            return false;
        }

        let Ok(be) = std::io::Cursor::new(&content).read_u32::<BigEndian>()
        else {
            return false;
        };
        let Ok(le) = std::io::Cursor::new(&content).read_u32::<LittleEndian>()
        else {
            return false;
        };

        be == 0xfeedface
            || le == 0xfeedface
            || be == 0xfeedfacf
            || le == 0xfeedfacf
    }
}

// ElfObj matches an object file.
pub(crate) struct ElfObjDetector;

impl MimeDetector for ElfObjDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.len() > 17
            && ((content[16] == 0x01 && content[17] == 0x00)
                || (content[16] == 0x00 && content[17] == 0x01))
    }
}

// ElfExe matches an executable file.
pub(crate) struct ElfExeDetector;

impl MimeDetector for ElfExeDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.len() > 17
            && ((content[16] == 0x02 && content[17] == 0x00)
                || (content[16] == 0x00 && content[17] == 0x02))
    }
}

// ElfLib matches a shared library file.
pub(crate) struct ElfLibDetector;

impl MimeDetector for ElfLibDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.len() > 17
            && ((content[16] == 0x03 && content[17] == 0x00)
                || (content[16] == 0x00 && content[17] == 0x03))
    }
}

// ElfDump matches a core dump file.
pub(crate) struct ElfDumpDetector;

impl MimeDetector for ElfDumpDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.len() > 17
            && ((content[16] == 0x04 && content[17] == 0x00)
                || (content[16] == 0x00 && content[17] == 0x04))
    }
}

// Ttf matches a TrueType font file.
pub(crate) struct TtfDetector;

impl MimeDetector for TtfDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        if content.len() < 16 || !content.starts_with(&[0x00, 0x01, 0x00, 0x00])
        {
            return false;
        }
        if content[4..].starts_with(b"Standard ACE DB")
            || content[4..].starts_with(b"Standard Jet DB")
        {
            return false;
        }
        let num_tables = BigEndian::read_u16(&content[4..6]);
        if !(1..=128).contains(&num_tables) {
            return false;
        }
        let entry_selector = num_tables.ilog2() as u16;
        let expected_search_range = (1u16 << entry_selector) * 16;
        let expected_range_shift = num_tables * 16 - expected_search_range;
        BigEndian::read_u16(&content[6..8]) == expected_search_range
            && BigEndian::read_u16(&content[8..10]) == entry_selector
            && BigEndian::read_u16(&content[10..12]) == expected_range_shift
            && content[12..16].iter().all(|&b| (0x20..=0x7E).contains(&b))
    }
}

// Ttc matches a TrueType Collection font file.
pub(crate) struct TtcDetector;

impl MimeDetector for TtcDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        content.len() >= 8
            && content.starts_with(b"ttcf")
            && (content[4..8] == [0x00, 0x01, 0x00, 0x00]
                || content[4..8] == [0x00, 0x02, 0x00, 0x00])
    }
}

// Eot matches an Embedded OpenType font file (W3C EOT 82-byte fixed header).
pub(crate) struct EotDetector;

impl MimeDetector for EotDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 82
            || content[34..36] != [0x4C, 0x50]
            || content[26] > 1
        {
            return false;
        }
        let eot_size = LittleEndian::read_u32(&content[0..4]);
        let font_data_size = LittleEndian::read_u32(&content[4..8]);
        let version = LittleEndian::read_u32(&content[8..12]);
        eot_size >= 82
            && font_data_size > 0
            && font_data_size <= eot_size - 82
            && matches!(version, 0x0001_0000 | 0x0002_0001 | 0x0002_0002)
            && content[64..82] == [0u8; 18]
    }
}

// Dbf matches a dBase file.
// https://www.dbase.com/Knowledgebase/INT/db7_file_fmt.htm
pub(crate) struct DbfDetector;

impl MimeDetector for DbfDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 68 {
            return false;
        }

        // 3rd and 4th bytes contain the last update month and day of month.
        if !(0 < content[2]
            && content[2] < 13
            && 0 < content[3]
            && content[3] < 32)
        {
            return false;
        }

        // 12, 13, 30, 31 are reserved bytes and always filled with 0x00.
        if content[12] != 0x00
            || content[13] != 0x00
            || content[30] != 0x00
            || content[31] != 0x00
        {
            return false;
        }
        // Production MDX flag;
        // 0x01 if a production .MDX file exists for this table;
        // 0x00 if no .MDX file exists.
        if content[28] > 0x01 {
            return false;
        }

        // dbf type is dictated by the first byte.
        let dbf_types = &[
            0x02, 0x03, 0x04, 0x05, 0x30, 0x31, 0x32, 0x42, 0x62, 0x7B, 0x82,
            0x83, 0x87, 0x8A, 0x8B, 0x8E, 0xB3, 0xCB, 0xE5, 0xF5, 0xF4, 0xFB,
        ];
        for &b in dbf_types {
            if content[0] == b {
                return true;
            }
        }

        false
    }
}

// Dcm matches a DICOM medical format file.
pub(crate) struct DcmDetector;

impl MimeDetector for DcmDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.len() >= 132 && content[128..132] == [0x44, 0x49, 0x43, 0x4D]
    }
}

// DjVu matches a DjVu file.
pub(crate) struct DjVuDetector;

impl MimeDetector for DjVuDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 16 {
            return false;
        }
        if !content
            .starts_with(&[0x41, 0x54, 0x26, 0x54, 0x46, 0x4F, 0x52, 0x4D])
        {
            return false;
        }
        &content[12..16] == b"DJVM"
            || &content[12..16] == b"DJVU"
            || &content[12..16] == b"DJVI"
            || &content[12..16] == b"THUM"
    }
}

// Marc matches a MARC21 (MAchine-Readable Cataloging) file.
pub(crate) struct MarcDetector;

impl MimeDetector for MarcDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        // File is at least 24 bytes ("leader" field size).
        if content.len() < 24 {
            return false;
        }

        // Fixed bytes at offset 20.
        if &content[20..24] != b"4500" {
            return false;
        }

        // First 5 bytes and base address bytes (12..17) are ASCII digits.
        for &b in content.iter().take(5) {
            if !b.is_ascii_digit() {
                return false;
            }
        }
        for &b in &content[12..17] {
            if !b.is_ascii_digit() {
                return false;
            }
        }

        // Field terminator is present in first 2048 bytes.
        content[..2048.min(content.len())].contains(&0x1E)
    }
}

// Zstd matches an RFC 8878 Zstandard archive file.
pub(crate) struct ZstdDetector;

fn is_valid_rfc8878_zstd_header(slice: &[u8]) -> bool {
    if slice.len() < 8 || !slice.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return false;
    }
    let fhd = slice[4];
    if (fhd & 0x18) != 0 {
        return false;
    }
    let single_segment = (fhd & 0x20) != 0;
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
        if pos >= slice.len() {
            return false;
        }
        let wd = slice[pos];
        pos += 1;
        let exp = (wd >> 3) as u32;
        if exp > 21 {
            return false;
        }
        let base = 1u64 << (10 + exp);
        base + (base / 8) * u64::from(wd & 0x07)
    } else {
        0
    };
    pos += did_size;
    if pos + fcs_size + 3 > slice.len() {
        return false;
    }
    let fcs = match fcs_size {
        0 => 0u64,
        1 => u64::from(slice[pos]),
        2 => u64::from(LittleEndian::read_u16(&slice[pos..pos + 2])) + 256,
        4 => u64::from(LittleEndian::read_u32(&slice[pos..pos + 4])),
        _ => LittleEndian::read_u64(&slice[pos..pos + 8]),
    };
    pos += fcs_size;
    if single_segment {
        window_size = fcs;
    }
    let bh = u32::from(slice[pos])
        | (u32::from(slice[pos + 1]) << 8)
        | (u32::from(slice[pos + 2]) << 16);
    let block_type = (bh >> 1) & 0x03;
    let block_size = u64::from(bh >> 3);
    block_type != 3 && block_size <= window_size.min(131_072)
}

impl MimeDetector for ZstdDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        let mut cur = content;
        let mut hops = 0usize;
        while cur.len() >= 8
            && (0x50..=0x5F).contains(&cur[0])
            && cur[1..4] == [0x2A, 0x4D, 0x18]
            && hops < 8
        {
            let skip_len = LittleEndian::read_u32(&cur[4..8]) as usize;
            let Some(next) = 8usize.checked_add(skip_len) else {
                return false;
            };
            if next >= cur.len() {
                return false;
            }
            cur = &cur[next..];
            hops += 1;
        }
        is_valid_rfc8878_zstd_header(cur)
    }
}

// TzIf matches a Time Zone Information Format (TZif) file.
// See more: https://tools.ietf.org/id/draft-murchison-tzdist-tzif-00.html#rfc.section.3
// Its header structure is shown below:
// 	+---------------+---+
// 	|  magic    (4) | <-+-- version (1)
// 	+---------------+---+---------------------------------------+
// 	|           [unused - reserved for future use] (15)         |
// 	+---------------+---------------+---------------+-----------+
// 	|  isutccnt (4) |  isstdcnt (4) |  leapcnt  (4) |
// 	+---------------+---------------+---------------+
// 	|  timecnt  (4) |  typecnt  (4) |  charcnt  (4) |
pub(crate) struct TzIfDetector;

impl MimeDetector for TzIfDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        // File is at least 44 bytes (header size).
        if content.len() < 44 {
            return false;
        }

        if !content.starts_with(b"TZif") {
            return false;
        }

        // Field "typecnt" MUST not be zero.
        if BigEndian::read_u32(&content[36..40]) == 0 {
            return false;
        }

        // Version has to be NUL (0x00), '2' (0x32) or '3' (0x33).
        content[4] == 0x00 || content[4] == 0x32 || content[4] == 0x33
    }
}
