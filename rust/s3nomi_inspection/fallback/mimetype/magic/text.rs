use std::sync::LazyLock;

use serde_json::Value;

use crate::mime::MimeDetector;

use super::base::{trim_left_ws, BytesExt, CiPrefixDetector, SheBangDetector};

#[derive(Debug)]
struct Bom {
    bom: Vec<u8>,
    enc: &'static str,
}

static BOMS: LazyLock<Vec<Bom>> = LazyLock::new(|| {
    vec![
        // Check 4-byte UTF-32 BOMs before 2-byte UTF-16 BOMs so `[0xFF, 0xFE, 0x00, 0x00]`
        // is not shadowed by `[0xFF, 0xFE]`.
        Bom {
            bom: vec![0x00, 0x00, 0xFE, 0xFF],
            enc: "UTF-32BE",
        },
        Bom {
            bom: vec![0xFF, 0xFE, 0x00, 0x00],
            enc: "UTF-32LE",
        },
        Bom {
            bom: vec![0xEF, 0xBB, 0xBF],
            enc: "UTF-8",
        },
        Bom {
            bom: vec![0xFE, 0xFF],
            enc: "UTF-16BE",
        },
        Bom {
            bom: vec![0xFF, 0xFE],
            enc: "UTF-16LE",
        },
    ]
});
pub(crate) fn from_boom(content: &[u8]) -> Option<&str> {
    for bom in &*BOMS {
        if content.starts_with(&bom.bom) {
            return Some(bom.enc);
        }
    }
    None
}

#[inline]
fn is_whatwg_binary_codepoint(cp: u32) -> bool {
    cp <= 0x08
        || cp == 0x0B
        || (0x0E..=0x1A).contains(&cp)
        || (0x1C..=0x1F).contains(&cp)
        || cp == 0xFFFE
        || cp == 0xFFFF
}

fn is_valid_bom_text(content: &[u8], enc: &str, truncated: bool) -> bool {
    match enc {
        "UTF-8" => {
            let body = &content[3..];
            if body.is_empty() {
                return false;
            }
            let valid_str = match std::str::from_utf8(body) {
                Ok(s) => s,
                Err(e)
                    if truncated
                        && e.error_len().is_none()
                        && e.valid_up_to() > 0 =>
                {
                    match std::str::from_utf8(&body[..e.valid_up_to()]) {
                        Ok(s) => s,
                        Err(_) => return false,
                    }
                }
                Err(_) => return false,
            };
            !valid_str
                .chars()
                .any(|ch| is_whatwg_binary_codepoint(ch as u32))
        }
        "UTF-16BE" | "UTF-16LE" => {
            let big_endian = enc == "UTF-16BE";
            let body = &content[2..];
            if body.len() < 2 {
                return false;
            }
            if body.len() % 2 != 0 && !truncated {
                return false;
            }
            let even_body = &body[..body.len() - (body.len() % 2)];
            let total_units = even_body.len() / 2;
            let mut idx = 0usize;
            let mut decoded_any = false;
            while idx < total_units {
                let b0 = even_body[idx * 2];
                let b1 = even_body[idx * 2 + 1];
                let unit = if big_endian {
                    u16::from_be_bytes([b0, b1])
                } else {
                    u16::from_le_bytes([b0, b1])
                };
                idx += 1;
                if (0xD800..=0xDBFF).contains(&unit) {
                    if idx >= total_units {
                        return truncated && decoded_any;
                    }
                    let l0 = even_body[idx * 2];
                    let l1 = even_body[idx * 2 + 1];
                    let low = if big_endian {
                        u16::from_be_bytes([l0, l1])
                    } else {
                        u16::from_le_bytes([l0, l1])
                    };
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return false;
                    }
                    idx += 1;
                    let cp = 0x10000
                        + (((unit as u32 - 0xD800) << 10)
                            | (low as u32 - 0xDC00));
                    if is_whatwg_binary_codepoint(cp) {
                        return false;
                    }
                    decoded_any = true;
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    return false;
                } else {
                    let cp = unit as u32;
                    if is_whatwg_binary_codepoint(cp) {
                        return false;
                    }
                    decoded_any = true;
                }
            }
            decoded_any
        }
        "UTF-32BE" | "UTF-32LE" => {
            let big_endian = enc == "UTF-32BE";
            let body = &content[4..];
            if body.len() < 4 {
                return false;
            }
            if body.len() % 4 != 0 && !truncated {
                return false;
            }
            let aligned = &body[..body.len() - (body.len() % 4)];
            for chunk in aligned.chunks_exact(4) {
                let bytes = [chunk[0], chunk[1], chunk[2], chunk[3]];
                let cp = if big_endian {
                    u32::from_be_bytes(bytes)
                } else {
                    u32::from_le_bytes(bytes)
                };
                if char::from_u32(cp).is_none()
                    || is_whatwg_binary_codepoint(cp)
                {
                    return false;
                }
            }
            !aligned.is_empty()
        }
        _ => false,
    }
}

// Text matches a plain text file.
//
// TODO: This function does not parse BOM-less UTF16 and UTF32 files. Not really
// sure it should. Linux file utility also requires a BOM for UTF16 and UTF32.
pub(crate) struct TextDetector;

impl MimeDetector for TextDetector {
    fn detect(&self, content: &[u8], limit: usize) -> bool {
        let truncated = limit > 0 && content.len() >= limit;
        if let Some(enc) = from_boom(content) {
            return is_valid_bom_text(content, enc, truncated);
        }
        // Binary data bytes as defined here: https://mimesniff.spec.whatwg.org/#binary-data-byte
        for &b in content {
            if b <= 0x08
                || b == 0x0B
                || (0x0E..=0x1A).contains(&b)
                || (0x1C..=0x1F).contains(&b)
            {
                return false;
            }
        }
        true
    }
}

// Php matches a PHP: Hypertext Preprocessor file.
pub(crate) struct PhpDetector;

impl MimeDetector for PhpDetector {
    fn detect(&self, content: &[u8], limit: usize) -> bool {
        let php_page_f = SheBangDetector {
            sigs: vec![
                b"/usr/local/bin/php",
                b"/usr/bin/php",
                b"/usr/bin/env php",
            ],
        };
        if php_page_f.detect(content, limit) {
            return true;
        }
        let php_script_f = CiPrefixDetector {
            sigs: vec![b"<?PHP", b"<?\n", b"<?\r", b"<? "],
        };
        php_script_f.detect(content, limit)
    }
}

// JSON matches a JavaScript Object Notation file.
pub(crate) struct JsonDetector;

impl MimeDetector for JsonDetector {
    fn detect(&self, content: &[u8], limit: usize) -> bool {
        const JSON_PARSE_WINDOW: usize = 3072;
        let eff_limit = if limit > 0 {
            limit.min(JSON_PARSE_WINDOW)
        } else {
            0
        };
        let raw_len = content.len();
        let sample = if eff_limit > 0 && raw_len > eff_limit {
            &content[..eff_limit]
        } else {
            content
        };
        let sample = trim_left_ws(sample);
        // #175 A single JSON string, number or bool is not considered JSON.
        // JSON objects and arrays are reported as JSON.
        if sample.len() < 2 || (sample[0] != b'[' && sample[0] != b'{') {
            return false;
        }

        let parsed = serde_json::from_slice::<Value>(sample);
        if eff_limit == 0 || raw_len < eff_limit {
            return parsed.is_ok();
        }

        match parsed {
            Ok(_) => true,
            Err(e) => {
                // If a section of the file was provided, check if all of it was parsed.
                e.is_eof() && !trim_left_ws(&sample[1..]).is_empty()
            }
        }
    }
}

// GeoJSON matches a RFC 7946 GeoJSON file.
//
// GeoJSON detection implies searching for key:value pairs like: `"type": "Feature"`
// in the input.
// BUG(gabriel-vasile): The "type" key should be searched for in the root object.
pub(crate) struct GeoJsonDetector;

impl MimeDetector for GeoJsonDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        let mut content = trim_left_ws(content);
        if content.is_empty() {
            return false;
        }
        // GeoJSON is always a JSON object, not a JSON array or any other JSON value.
        if content[0] != b'{' {
            return false;
        }
        let s = br#""type""#;
        let (si, sl) = (content.index(s), s.len());
        let Some(si) = si else {
            return false;
        };
        // If the "type" string is the suffix of the input,
        // there is no need to search for the value of the key.
        if si + sl == content.len() {
            return false;
        }
        // Skip the "type" part.
        content = &content[si + sl..];
        // Skip any whitespace before the colon.
        content = trim_left_ws(content);
        // Check for colon.
        if content.is_empty() || content[0] != b':' {
            return false;
        }

        // Skip any whitespace after the colon.
        content = trim_left_ws(&content[1..]);

        let geo_jsontypes: Vec<&[u8]> = vec![
            br#""Feature""#,
            br#""FeatureCollection""#,
            br#""Point""#,
            br#""LineString""#,
            br#""Polygon""#,
            br#""MultiPoint""#,
            br#""MultiLineString""#,
            br#""MultiPolygon""#,
            br#""GeometryCollection""#,
        ];
        for t in geo_jsontypes {
            if content.starts_with(t) {
                return true;
            }
        }
        false
    }
}

// HAR matches a HAR Spec file.
// Spec: http://www.softwareishard.com/blog/har-12-spec/
pub(crate) struct HarDetector;

impl MimeDetector for HarDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        let s = br#""log""#;
        let (si, sl) = (content.index(s), s.len());

        let Some(si) = si else {
            return false;
        };
        // If the "log" string is the suffix of the input,
        // there is no need to search for the value of the key.
        if si + sl == content.len() {
            return false;
        }
        // Skip the "log" part.
        let mut content = &content[si + sl..];
        // Skip any whitespace before the colon.
        content = trim_left_ws(content);
        // Check for colon.
        if content.is_empty() || content[0] != b':' {
            return false;
        }
        // Skip any whitespace after the colon.
        content = trim_left_ws(&content[1..]);

        let har_jsontypes: Vec<&[u8]> =
            vec![br#""version""#, br#""creator""#, br#""entries""#];
        for t in har_jsontypes {
            let si = content.index(t);
            if si.is_some() {
                return true;
            }
        }

        false
    }
}

// Svg matches a SVG file.
pub(crate) struct SvgDetector;

impl MimeDetector for SvgDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        let s = b"<svg";
        return content.windows(s.len()).any(|window| window == s);
    }
}

// P7s matches an .p7s signature File (PEM, Base64).
pub(crate) struct P7sDetector;

impl MimeDetector for P7sDetector {
    fn detect(&self, content: &[u8], _limit: usize) -> bool {
        // Check for PEM Encoding.
        if content.starts_with(b"-----BEGIN PKCS7") {
            return true;
        }
        // Check if DER Encoding is long enough.
        if content.len() < 20 {
            return false;
        }
        // Magic Bytes for the signedData ASN.1 encoding.
        let start_header: Vec<&[u8]> = vec![
            &[0x30, 0x80],
            &[0x30, 0x81],
            &[0x30, 0x82],
            &[0x30, 0x83],
            &[0x30, 0x84],
        ];
        let signed_data_match = &[
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
        ];
        if content[0] == 0x30
            && content[1] < 0x80
            && content[2..].starts_with(signed_data_match)
        {
            return true;
        }
        // Check if Header is correct. There are multiple valid headers.
        for (i, m) in start_header.iter().enumerate() {
            // If first bytes match, then check for ASN.1 Object Type.
            if content.starts_with(m)
                && content[i + 2..].starts_with(signed_data_match)
            {
                return true;
            }
        }

        false
    }
}
