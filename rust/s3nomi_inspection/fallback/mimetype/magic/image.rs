use crate::mime::MimeDetector;

pub(crate) struct Jpeg2kDetector {
    pub sig: &'static [u8],
}

impl MimeDetector for Jpeg2kDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        if content.len() < 24 {
            return false;
        }
        if content[4..8] != [0x6A, 0x50, 0x20, 0x20]
            && content[4..8] != [0x6A, 0x50, 0x32, 0x20]
        {
            return false;
        }
        &content[20..24] == self.sig
    }
}

// Webp matches a WebP file.
pub(crate) struct WebpDetector;

impl MimeDetector for WebpDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.len() >= 12
            && &content[0..4] == b"RIFF"
            && content[8..12] == [0x57, 0x45, 0x42, 0x50]
    }
}

// Dwg matches an AutoCAD drawing file (`AC10xx` + 5 reserved zero bytes + codepage <= 60).
pub(crate) struct DwgDetector;

impl MimeDetector for DwgDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 25
            || content[0] != 0x41
            || content[1] != 0x43
            || content[6..11] != [0u8; 5]
            || u16::from_le_bytes([content[19], content[20]]) > 60
        {
            return false;
        }
        const DWG_VERSIONS: [&[u8; 4]; 15] = [
            b"1.40", b"1.50", b"2.10", b"1002", b"1003", b"1004", b"1006",
            b"1009", b"1012", b"1014", b"1015", b"1018", b"1021", b"1024",
            b"1032",
        ];
        DWG_VERSIONS.iter().any(|&d| &content[2..6] == d)
    }
}

// Jxl matches JPEG XL image file.
pub(crate) struct JxlDetector;

impl MimeDetector for JxlDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        content.starts_with(&[0xFF, 0x0A])
            || content.starts_with(b"\x00\x00\x00\x0cJXL\x20\x0d\x0a\x87\x0a")
    }
}

// Ico matches a Windows ICO or CUR icon directory file.
pub(crate) struct IcoDetector;

impl MimeDetector for IcoDetector {
    fn detect(&self, content: &[u8], _: usize) -> bool {
        if content.len() < 22
            || content[0..2] != [0x00, 0x00]
            || content[3] != 0x00
        {
            return false;
        }
        let icon_type = content[2];
        if icon_type != 1 && icon_type != 2 {
            return false;
        }
        let id_count = u16::from_le_bytes([content[4], content[5]]);
        if !(1..=256).contains(&id_count) || content[9] != 0 {
            return false;
        }
        let planes = u16::from_le_bytes([content[10], content[11]]);
        let bit_count = u16::from_le_bytes([content[12], content[13]]);
        if icon_type == 1 {
            if planes > 1
                || !matches!(bit_count, 0 | 1 | 2 | 4 | 8 | 16 | 24 | 32)
            {
                return false;
            }
        } else if planes > 256 || bit_count > 256 {
            return false;
        }
        let bytes_in_res = u32::from_le_bytes([
            content[14],
            content[15],
            content[16],
            content[17],
        ]);
        let image_offset = u32::from_le_bytes([
            content[18],
            content[19],
            content[20],
            content[21],
        ]) as usize;
        let min_offset = 6 + 16 * usize::from(id_count);
        (16..=16 * 1024 * 1024).contains(&bytes_in_res)
            && (min_offset..=16 * 1024 * 1024).contains(&image_offset)
    }
}
