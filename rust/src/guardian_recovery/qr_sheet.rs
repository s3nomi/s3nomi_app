//! Pure-Rust ISO/IEC 18004 Alphanumeric QR Code encoder (ECC Level `M`, Versions `1..=20`)
//! and WCAG 2.1 AAA (`21:1` `#000000` on `#ffffff`) printable SVG Fridge Safety Sheet renderer (`40.1`).
//!
//! Zero external QR crates are required. Note that QR Reed-Solomon coding uses GF(2^8)
//! polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`), kept clearly isolated inside
//! `qr_gf256_mul_0x11d` so it is never confused with Shamir's `0x11B` field in `gf256.rs`.

use super::codec::{decode_guardian_share_input, GuardianShareCardV1};
use super::manifest_bundle::GuardianKitFileV1;
use crate::errors::S3nomiError;
use std::fmt::Write as _;
use zeroize::{Zeroize, Zeroizing};

/// Standard ISO/IEC 18004 45-character Alphanumeric QR alphabet (`0-9A-Z $%*+-./:`).
pub const QR_ALPHANUMERIC_ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

/// Mandatory ISO/IEC 18004 quiet-zone width (`>= 4` modules on every side).
pub const QR_QUIET_ZONE_MODULES: usize = 4;

/// Printed SVG page width (`180mm`) and height (`240mm`).
pub const SVG_SHEET_WIDTH_MM: u32 = 180;
pub const SVG_SHEET_HEIGHT_MM: u32 = 240;

/// Printed QR code footprint (`160x160 mm`, including quiet zone, centered on the card).
pub const SVG_QR_BOX_MM: f64 = 160.0;

/// QR Reed-Solomon GF(2^8) irreducible reduction byte (`0x1D` for `0x11D`, distinct from Shamir `0x11B`).
const QR_RS_POLY_0X11D: u8 = 0x1D;

/// ISO/IEC 18004 Table 9 ECC Level `M` geometry for Versions `1..=20`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QrVersionEccMSpec {
    pub(crate) version: u8,
    pub(crate) total_codewords: usize,
    pub(crate) ecc_per_block: usize,
    pub(crate) g1_blocks: usize,
    pub(crate) g1_data_cw: usize,
    pub(crate) g2_blocks: usize,
    pub(crate) g2_data_cw: usize,
    pub(crate) alignment_centers: &'static [usize],
}

impl QrVersionEccMSpec {
    pub(crate) const fn total_data_codewords(self) -> usize {
        self.g1_blocks * self.g1_data_cw + self.g2_blocks * self.g2_data_cw
    }

    pub(crate) const fn total_blocks(self) -> usize {
        self.g1_blocks + self.g2_blocks
    }

    pub(crate) const fn char_count_bits(self) -> usize {
        if self.version <= 9 {
            9
        } else {
            11
        }
    }

    pub(crate) const fn byte_count_bits(self) -> usize {
        if self.version <= 9 {
            8
        } else {
            16
        }
    }
}

const ALIGN_V1: &[usize] = &[];
const ALIGN_V2: &[usize] = &[6, 18];
const ALIGN_V3: &[usize] = &[6, 22];
const ALIGN_V4: &[usize] = &[6, 26];
const ALIGN_V5: &[usize] = &[6, 30];
const ALIGN_V6: &[usize] = &[6, 34];
const ALIGN_V7: &[usize] = &[6, 22, 38];
const ALIGN_V8: &[usize] = &[6, 24, 42];
const ALIGN_V9: &[usize] = &[6, 26, 46];
const ALIGN_V10: &[usize] = &[6, 28, 50];
const ALIGN_V11: &[usize] = &[6, 30, 54];
const ALIGN_V12: &[usize] = &[6, 32, 58];
const ALIGN_V13: &[usize] = &[6, 34, 62];
const ALIGN_V14: &[usize] = &[6, 26, 46, 66];
const ALIGN_V15: &[usize] = &[6, 26, 48, 70];
const ALIGN_V16: &[usize] = &[6, 26, 50, 74];
const ALIGN_V17: &[usize] = &[6, 30, 54, 78];
const ALIGN_V18: &[usize] = &[6, 30, 56, 82];
const ALIGN_V19: &[usize] = &[6, 30, 58, 86];
const ALIGN_V20: &[usize] = &[6, 34, 62, 90];

pub(crate) const QR_ECC_M_SPECS: [QrVersionEccMSpec; 20] = [
    QrVersionEccMSpec {
        version: 1,
        total_codewords: 26,
        ecc_per_block: 10,
        g1_blocks: 1,
        g1_data_cw: 16,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V1,
    },
    QrVersionEccMSpec {
        version: 2,
        total_codewords: 44,
        ecc_per_block: 16,
        g1_blocks: 1,
        g1_data_cw: 28,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V2,
    },
    QrVersionEccMSpec {
        version: 3,
        total_codewords: 70,
        ecc_per_block: 26,
        g1_blocks: 1,
        g1_data_cw: 44,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V3,
    },
    QrVersionEccMSpec {
        version: 4,
        total_codewords: 100,
        ecc_per_block: 18,
        g1_blocks: 2,
        g1_data_cw: 32,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V4,
    },
    QrVersionEccMSpec {
        version: 5,
        total_codewords: 134,
        ecc_per_block: 24,
        g1_blocks: 2,
        g1_data_cw: 43,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V5,
    },
    QrVersionEccMSpec {
        version: 6,
        total_codewords: 172,
        ecc_per_block: 16,
        g1_blocks: 4,
        g1_data_cw: 27,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V6,
    },
    QrVersionEccMSpec {
        version: 7,
        total_codewords: 196,
        ecc_per_block: 18,
        g1_blocks: 4,
        g1_data_cw: 31,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: ALIGN_V7,
    },
    QrVersionEccMSpec {
        version: 8,
        total_codewords: 242,
        ecc_per_block: 22,
        g1_blocks: 2,
        g1_data_cw: 38,
        g2_blocks: 2,
        g2_data_cw: 39,
        alignment_centers: ALIGN_V8,
    },
    QrVersionEccMSpec {
        version: 9,
        total_codewords: 292,
        ecc_per_block: 22,
        g1_blocks: 3,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment_centers: ALIGN_V9,
    },
    QrVersionEccMSpec {
        version: 10,
        total_codewords: 346,
        ecc_per_block: 26,
        g1_blocks: 4,
        g1_data_cw: 43,
        g2_blocks: 1,
        g2_data_cw: 44,
        alignment_centers: ALIGN_V10,
    },
    QrVersionEccMSpec {
        version: 11,
        total_codewords: 404,
        ecc_per_block: 30,
        g1_blocks: 1,
        g1_data_cw: 50,
        g2_blocks: 4,
        g2_data_cw: 51,
        alignment_centers: ALIGN_V11,
    },
    QrVersionEccMSpec {
        version: 12,
        total_codewords: 466,
        ecc_per_block: 22,
        g1_blocks: 6,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment_centers: ALIGN_V12,
    },
    QrVersionEccMSpec {
        version: 13,
        total_codewords: 532,
        ecc_per_block: 22,
        g1_blocks: 8,
        g1_data_cw: 37,
        g2_blocks: 1,
        g2_data_cw: 38,
        alignment_centers: ALIGN_V13,
    },
    QrVersionEccMSpec {
        version: 14,
        total_codewords: 581,
        ecc_per_block: 24,
        g1_blocks: 4,
        g1_data_cw: 40,
        g2_blocks: 5,
        g2_data_cw: 41,
        alignment_centers: ALIGN_V14,
    },
    QrVersionEccMSpec {
        version: 15,
        total_codewords: 655,
        ecc_per_block: 24,
        g1_blocks: 5,
        g1_data_cw: 41,
        g2_blocks: 5,
        g2_data_cw: 42,
        alignment_centers: ALIGN_V15,
    },
    QrVersionEccMSpec {
        version: 16,
        total_codewords: 733,
        ecc_per_block: 28,
        g1_blocks: 7,
        g1_data_cw: 45,
        g2_blocks: 3,
        g2_data_cw: 46,
        alignment_centers: ALIGN_V16,
    },
    QrVersionEccMSpec {
        version: 17,
        total_codewords: 815,
        ecc_per_block: 28,
        g1_blocks: 10,
        g1_data_cw: 46,
        g2_blocks: 1,
        g2_data_cw: 47,
        alignment_centers: ALIGN_V17,
    },
    QrVersionEccMSpec {
        version: 18,
        total_codewords: 901,
        ecc_per_block: 26,
        g1_blocks: 9,
        g1_data_cw: 43,
        g2_blocks: 4,
        g2_data_cw: 44,
        alignment_centers: ALIGN_V18,
    },
    QrVersionEccMSpec {
        version: 19,
        total_codewords: 991,
        ecc_per_block: 26,
        g1_blocks: 3,
        g1_data_cw: 44,
        g2_blocks: 11,
        g2_data_cw: 45,
        alignment_centers: ALIGN_V19,
    },
    QrVersionEccMSpec {
        version: 20,
        total_codewords: 1085,
        ecc_per_block: 26,
        g1_blocks: 3,
        g1_data_cw: 41,
        g2_blocks: 13,
        g2_data_cw: 42,
        alignment_centers: ALIGN_V20,
    },
];

/// Generated ISO/IEC 18004 QR Code matrix (`true` = dark module `#000000`, `false` = light `#ffffff`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCodeMatrix {
    pub version: u8,
    pub size: usize,
    pub mask_id: u8,
    pub modules: Vec<bool>,
}

impl QrCodeMatrix {
    #[inline]
    pub fn get(&self, row: usize, col: usize) -> bool {
        self.modules[row * self.size + col]
    }
}

/// Maps an ASCII byte to its ISO/IEC 18004 45-character Alphanumeric table index (`0..=44`).
#[inline]
pub fn qr_alphanumeric_index(byte: u8) -> Option<u16> {
    match byte {
        b'0'..=b'9' => Some((byte - b'0') as u16),
        b'A'..=b'Z' => Some((byte - b'A' + 10) as u16),
        b' ' => Some(36),
        b'$' => Some(37),
        b'%' => Some(38),
        b'*' => Some(39),
        b'+' => Some(40),
        b'-' => Some(41),
        b'.' => Some(42),
        b'/' => Some(43),
        b':' => Some(44),
        _ => None,
    }
}

/// QR Reed-Solomon GF(2^8) multiplication modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
///
/// Distinct from `gf256.rs`'s `0x11B` AES/Shamir polynomial!
#[inline]
pub(crate) fn qr_gf256_mul_0x11d(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let lsb_mask = 0u8.wrapping_sub(b & 1);
        p ^= a & lsb_mask;
        let carry_mask = 0u8.wrapping_sub((a >> 7) & 1) & QR_RS_POLY_0X11D;
        a = (a << 1) ^ carry_mask;
        b >>= 1;
    }
    p
}

/// Computes the monic Reed-Solomon generator polynomial of degree `n_ecc` in `GF(2^8)[0x11D]`:
/// `prod_{k=0..n_ecc} (x - alpha^k)`. Returns the `n_ecc` low-order coefficients `[c_0, ..., c_{n-1}]`
/// where `g(x) = x^n + c_{n-1}*x^{n-1} + ... + c_0`.
pub(crate) fn build_rs_generator_poly_0x11d(n_ecc: usize) -> Vec<u8> {
    // Store full polynomial high-to-low: `[1, c_{deg-1}, ..., c_0]`.
    let mut poly = Vec::with_capacity(n_ecc + 1);
    poly.push(1u8);
    let mut alpha_pow: u8 = 1;
    for _ in 0..n_ecc {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &coeff) in poly.iter().enumerate() {
            next[i] ^= coeff; // * x
            next[i + 1] ^= qr_gf256_mul_0x11d(coeff, alpha_pow); // * alpha^k
        }
        poly = next;
        alpha_pow = qr_gf256_mul_0x11d(alpha_pow, 2);
    }
    poly[1..].to_vec()
}

/// Computes `n_ecc` Reed-Solomon parity bytes for `data` under generator `gen_tail` (`0x11D`).
pub(crate) fn compute_rs_ecc_block(data: &[u8], gen_tail: &[u8]) -> Vec<u8> {
    let n_ecc = gen_tail.len();
    let mut rem = vec![0u8; n_ecc];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1..n_ecc, 0);
        rem[n_ecc - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen_tail.iter()) {
            *r ^= qr_gf256_mul_0x11d(g, factor);
        }
    }
    rem
}

pub(crate) struct BitWriter {
    pub(crate) bytes: Zeroizing<Vec<u8>>,
    pub(crate) bit_pos: u8,
}

impl BitWriter {
    pub(crate) fn new(cap_bytes: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::with_capacity(cap_bytes)),
            bit_pos: 0,
        }
    }

    pub(crate) fn total_bits(&self) -> usize {
        if self.bit_pos == 0 {
            self.bytes.len() * 8
        } else {
            (self.bytes.len() - 1) * 8 + (self.bit_pos as usize)
        }
    }

    pub(crate) fn push_bits(&mut self, val: u32, count: usize) {
        for shift in (0..count).rev() {
            let bit = ((val >> shift) & 1) as u8;
            if self.bit_pos == 0 {
                self.bytes.push(bit << 7);
                self.bit_pos = 1;
            } else {
                if let Some(last) = self.bytes.last_mut() {
                    *last |= bit << (7 - self.bit_pos);
                }
                self.bit_pos = (self.bit_pos + 1) % 8;
            }
        }
    }
}

pub(crate) fn pad_qr_data_codewords(bw: &mut BitWriter, data_cw: usize) {
    let cap_bits = data_cw * 8;
    // Terminator (`<= 4` zero bits).
    let term_bits = (cap_bits - bw.total_bits()).min(4);
    if term_bits > 0 {
        bw.push_bits(0, term_bits);
    }

    // Pad to byte boundary.
    if bw.bit_pos != 0 {
        bw.push_bits(0, (8 - bw.bit_pos) as usize);
    }

    // Pad alternating 0xEC / 0x11 codewords.
    let mut pad_toggle = false;
    while bw.bytes.len() < data_cw {
        bw.bytes.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
}

fn encode_alphanumeric_data_codewords(
    values: &[u16],
    spec: QrVersionEccMSpec,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let data_cw = spec.total_data_codewords();
    let cap_bits = data_cw * 8;
    let mut bw = BitWriter::new(data_cw);

    // Mode indicator: Alphanumeric (`0010`).
    bw.push_bits(0b0010, 4);
    // Character count indicator (`9` bits for v1..=9, `11` bits for v10..=20).
    bw.push_bits(values.len() as u32, spec.char_count_bits());

    let mut i = 0usize;
    while i + 1 < values.len() {
        let pair = (values[i] as u32) * 45 + (values[i + 1] as u32);
        bw.push_bits(pair, 11);
        i += 2;
    }
    if i < values.len() {
        bw.push_bits(values[i] as u32, 6);
    }

    if bw.total_bits() > cap_bits {
        return Err(S3nomiError::internal(
            "Alphanumeric QR bit stream exceeded version capacity",
        ));
    }

    pad_qr_data_codewords(&mut bw, data_cw);
    Ok(std::mem::take(&mut bw.bytes))
}

fn place_finder_and_separator(
    modules: &mut [bool],
    is_func: &mut [bool],
    size: usize,
    top: usize,
    left: usize,
) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let rr = top as isize + dr;
            let cc = left as isize + dc;
            if rr < 0 || cc < 0 || rr >= size as isize || cc >= size as isize {
                continue;
            }
            let r = rr as usize;
            let c = cc as usize;
            let dark = if dr == -1 || dr == 7 || dc == -1 || dc == 7 {
                false
            } else {
                dr == 0
                    || dr == 6
                    || dc == 0
                    || dc == 6
                    || ((2..=4).contains(&dr) && (2..=4).contains(&dc))
            };
            modules[r * size + c] = dark;
            is_func[r * size + c] = true;
        }
    }
}

fn overlaps_finder(size: usize, r: usize, c: usize) -> bool {
    (r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8)
}

fn place_alignment_pattern(
    modules: &mut [bool],
    is_func: &mut [bool],
    size: usize,
    center_r: usize,
    center_c: usize,
) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let r = (center_r as isize + dr) as usize;
            let c = (center_c as isize + dc) as usize;
            let dist = dr.abs().max(dc.abs());
            modules[r * size + c] = dist == 0 || dist == 2;
            is_func[r * size + c] = true;
        }
    }
}

fn reserve_format_and_version_areas(is_func: &mut [bool], size: usize, version: u8) {
    // Top-left format strip (`15` modules) + dark module `(size - 8, 8)`.
    for i in 0..=8 {
        if i != 6 {
            is_func[8 * size + i] = true;
            is_func[i * size + 8] = true;
        }
    }
    // Bottom-left and top-right format strips (`7 + 8 = 15` modules).
    for i in (size - 8)..size {
        is_func[8 * size + i] = true;
    }
    for i in (size - 8)..size {
        is_func[i * size + 8] = true;
    }

    // Version info (`6x3` and `3x6` blocks) for Version >= 7.
    if version >= 7 {
        for r in 0..6 {
            for c in (size - 11)..(size - 8) {
                is_func[r * size + c] = true;
                is_func[c * size + r] = true;
            }
        }
    }
}

fn write_format_bits(modules: &mut [bool], size: usize, mask_id: u8) {
    // ECC Level M (`0b00`) -> 5-bit data = mask_id (`0..=7`).
    let data = u32::from(mask_id & 0x07);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    let format_bits = ((data << 10) | rem) ^ 0x5412;

    // Dark module `(size - 8, 8)` is always dark.
    modules[(size - 8) * size + 8] = true;

    let bit = |idx: u32| -> bool { ((format_bits >> idx) & 1) != 0 };

    // Copy 1 (top-left): bits 14..=9 -> (8,0..=5), bit 8 -> (8,7), bit 7 -> (8,8),
    // bit 6 -> (7,8), bits 5..=0 -> (5..=0, 8).
    for c in 0..=5 {
        modules[8 * size + c] = bit(14 - c as u32);
    }
    modules[8 * size + 7] = bit(8);
    modules[8 * size + 8] = bit(7);
    modules[7 * size + 8] = bit(6);
    for r in 0..=5 {
        modules[r * size + 8] = bit(r as u32);
    }

    // Copy 2: bits 14..=8 -> (size-1..=size-7, 8); bits 7..=0 -> (8, size-8..=size-1).
    for k in 0..7 {
        modules[(size - 1 - k) * size + 8] = bit(14 - k as u32);
    }
    for k in 0..8 {
        modules[8 * size + (size - 8 + k)] = bit(7 - k as u32);
    }
}

fn write_version_bits(modules: &mut [bool], size: usize, version: u8) {
    if version < 7 {
        return;
    }
    let mut rem = u32::from(version) << 12;
    for shift in (0..=5).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    let version_bits = (u32::from(version) << 12) | rem;

    for k in 0..18usize {
        let dark = ((version_bits >> k) & 1) != 0;
        let a = k / 3;
        let b = k % 3;
        // Top-right 6x3 block (`row = k / 3`, `col = size - 11 + (k % 3)`).
        modules[a * size + (size - 11 + b)] = dark;
        // Bottom-left 3x6 block (`row = size - 11 + (k % 3)`, `col = k / 3`).
        modules[(size - 11 + b) * size + a] = dark;
    }
}

#[inline]
pub(crate) fn mask_bit(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => ((r / 2) + (c / 3)).is_multiple_of(2),
        5 => ((r * c) % 2 + (r * c) % 3) == 0,
        6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
        7 => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
        _ => false,
    }
}

/// ISO/IEC 18004 §7.8.3.1 penalty score (N1 + N2 + N3 + N4).
fn evaluate_mask_penalty(modules: &[bool], size: usize) -> u32 {
    let mut penalty: u32 = 0;

    // N1: 5+ consecutive same-color modules in rows & columns, plus N3: finder-like 1:1:3:1:1 patterns.
    for r in 0..size {
        let mut run_len = 0u32;
        let mut prev = false;
        let mut c_run_len = 0u32;
        let mut c_prev = false;
        for c in 0..size {
            let cur = modules[r * size + c];
            if c == 0 || cur != prev {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                prev = cur;
                run_len = 1;
            } else {
                run_len += 1;
            }

            let c_cur = modules[c * size + r];
            if c == 0 || c_cur != c_prev {
                if c_run_len >= 5 {
                    penalty += 3 + (c_run_len - 5);
                }
                c_prev = c_cur;
                c_run_len = 1;
            } else {
                c_run_len += 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
        if c_run_len >= 5 {
            penalty += 3 + (c_run_len - 5);
        }

        // N3 along row `r` and column `r` (11-module sliding window).
        if size >= 11 {
            for k in 0..=(size - 11) {
                let row_match = [
                    true, false, true, true, true, false, true, false, false, false, false,
                ];
                let row_match_rev = [
                    false, false, false, false, true, false, true, true, true, false, true,
                ];
                let mut h1 = true;
                let mut h2 = true;
                let mut v1 = true;
                let mut v2 = true;
                for d in 0..11 {
                    let hm = modules[r * size + (k + d)];
                    let vm = modules[(k + d) * size + r];
                    h1 &= hm == row_match[d];
                    h2 &= hm == row_match_rev[d];
                    v1 &= vm == row_match[d];
                    v2 &= vm == row_match_rev[d];
                }
                if h1 || h2 {
                    penalty += 40;
                }
                if v1 || v2 {
                    penalty += 40;
                }
            }
        }
    }

    // N2: 2x2 same-color blocks.
    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                penalty += 3;
            }
        }
    }

    // N4: dark module balance deviation from 50%.
    let dark_count = modules.iter().filter(|&&b| b).count();
    let total = modules.len();
    let pct = (dark_count * 100) / total;
    let prev_five = (pct / 5) * 5;
    let next_five = prev_five + 5;
    let d1 = prev_five.abs_diff(50) / 5;
    let d2 = next_five.abs_diff(50) / 5;
    penalty += (d1.min(d2) as u32) * 10;

    penalty
}

pub(crate) fn build_qr_function_skeleton(spec: QrVersionEccMSpec) -> (usize, Vec<bool>, Vec<bool>) {
    let size = 17 + 4 * (spec.version as usize);
    let mut base_modules = vec![false; size * size];
    let mut is_func = vec![false; size * size];

    place_finder_and_separator(&mut base_modules, &mut is_func, size, 0, 0);
    place_finder_and_separator(&mut base_modules, &mut is_func, size, 0, size - 7);
    place_finder_and_separator(&mut base_modules, &mut is_func, size, size - 7, 0);

    // Timing patterns (row 6 & col 6 between separators).
    for i in 8..(size - 8) {
        let dark = i.is_multiple_of(2);
        base_modules[6 * size + i] = dark;
        is_func[6 * size + i] = true;
        base_modules[i * size + 6] = dark;
        is_func[i * size + 6] = true;
    }

    // Alignment patterns.
    for &ar in spec.alignment_centers {
        for &ac in spec.alignment_centers {
            if !overlaps_finder(size, ar, ac) {
                place_alignment_pattern(&mut base_modules, &mut is_func, size, ar, ac);
            }
        }
    }

    reserve_format_and_version_areas(&mut is_func, size, spec.version);
    write_version_bits(&mut base_modules, size, spec.version);
    (size, base_modules, is_func)
}

pub(crate) fn finalize_qr_matrix_from_data_codewords(
    data_cw: &[u8],
    spec: QrVersionEccMSpec,
) -> Result<QrCodeMatrix, S3nomiError> {
    if data_cw.len() != spec.total_data_codewords() {
        return Err(S3nomiError::internal(
            "QR data codeword count does not match version capacity",
        ));
    }

    // Split data_cw into Group 1 & Group 2 blocks and generate Reed-Solomon ECC per block.
    let gen_poly = build_rs_generator_poly_0x11d(spec.ecc_per_block);
    let total_blocks = spec.total_blocks();
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(total_blocks);
    let mut ecc_blocks: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(total_blocks);

    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let blk = &data_cw[offset..offset + spec.g1_data_cw];
        ecc_blocks.push(Zeroizing::new(compute_rs_ecc_block(blk, &gen_poly)));
        data_blocks.push(blk);
        offset += spec.g1_data_cw;
    }
    for _ in 0..spec.g2_blocks {
        let blk = &data_cw[offset..offset + spec.g2_data_cw];
        ecc_blocks.push(Zeroizing::new(compute_rs_ecc_block(blk, &gen_poly)));
        data_blocks.push(blk);
        offset += spec.g2_data_cw;
    }

    // Interleave data codewords followed by ECC codewords.
    let mut interleaved = Zeroizing::new(Vec::with_capacity(spec.total_codewords));
    let max_data_blk_len = spec.g1_data_cw.max(spec.g2_data_cw);
    for col in 0..max_data_blk_len {
        for blk in &data_blocks {
            if col < blk.len() {
                interleaved.push(blk[col]);
            }
        }
    }
    for col in 0..spec.ecc_per_block {
        for ecc in &ecc_blocks {
            interleaved.push(ecc[col]);
        }
    }
    if interleaved.len() != spec.total_codewords {
        return Err(S3nomiError::internal(
            "Internal QR codeword interleaving length mismatch",
        ));
    }

    // Build function-pattern skeleton matrix.
    let (size, mut base_modules, is_func) = build_qr_function_skeleton(spec);

    // Verify matrix free-module count matches ISO/IEC 18004 codeword capacity.
    let free_modules = is_func.iter().filter(|&&f| !f).count();
    if free_modules / 8 != spec.total_codewords {
        return Err(S3nomiError::internal(format!(
            "QR matrix free module count ({free_modules}) disagrees with total_codewords ({})",
            spec.total_codewords
        )));
    }

    // Place data + ECC bits in standard zigzag order (leaving any trailing remainder modules = false).
    let total_data_ecc_bits = interleaved.len() * 8;
    let mut bit_idx = 0usize;
    let mut col_is_right = size as isize - 1;
    let mut going_up = true;

    while col_is_right > 0 {
        if col_is_right == 6 {
            col_is_right -= 1;
        }
        for step in 0..size {
            let row = if going_up { size - 1 - step } else { step };
            for dc in 0..=1usize {
                let col = (col_is_right - dc as isize) as usize;
                if !is_func[row * size + col] {
                    let bit = if bit_idx < total_data_ecc_bits {
                        let byte = interleaved[bit_idx / 8];
                        let shift = 7 - (bit_idx % 8);
                        bit_idx += 1;
                        ((byte >> shift) & 1) != 0
                    } else {
                        false
                    };
                    base_modules[row * size + col] = bit;
                }
            }
        }
        col_is_right -= 2;
        going_up = !going_up;
    }

    // Evaluate all 8 mask patterns and pick the lowest ISO/IEC 18004 penalty matrix.
    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_modules = Vec::new();

    for candidate_mask in 0..8u8 {
        let mut candidate = base_modules.clone();
        for r in 0..size {
            for c in 0..size {
                if !is_func[r * size + c] && mask_bit(candidate_mask, r, c) {
                    candidate[r * size + c] = !candidate[r * size + c];
                }
            }
        }
        write_format_bits(&mut candidate, size, candidate_mask);
        let penalty = evaluate_mask_penalty(&candidate, size);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = candidate_mask;
            best_modules = candidate;
        }
    }

    Ok(QrCodeMatrix {
        version: spec.version,
        size,
        mask_id: best_mask,
        modules: best_modules,
    })
}

/// Encodes an ISO/IEC 18004 Alphanumeric string (`0-9A-Z $%*+-./:`) at ECC Level `M` into a
/// [`QrCodeMatrix`] (`Versions 1..=20`, up to `97x97` modules).
pub fn encode_qr_alphanumeric_m(text: &str) -> Result<QrCodeMatrix, S3nomiError> {
    if text.is_empty() {
        return Err(S3nomiError::guardian_share_corrupt(
            "Cannot encode empty string into QR code",
        ));
    }

    let mut values = Vec::with_capacity(text.len());
    for &b in text.as_bytes() {
        let idx = qr_alphanumeric_index(b).ok_or_else(|| {
            S3nomiError::guardian_share_corrupt(
                "QR payload contains character outside ISO/IEC 18004 Alphanumeric alphabet",
            )
        })?;
        values.push(idx);
    }

    // Select smallest Version 1..=20 whose ECC-M data bit budget fits header + Alphanumeric bits.
    let data_bits_needed = 4usize + (values.len() / 2) * 11 + (values.len() % 2) * 6;
    let spec = QR_ECC_M_SPECS
        .iter()
        .copied()
        .find(|s| s.total_data_codewords() * 8 >= data_bits_needed + s.char_count_bits())
        .ok_or_else(|| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Alphanumeric QR payload ({} chars) exceeds Version 20-M capacity",
                values.len()
            ))
        })?;

    let data_cw = encode_alphanumeric_data_codewords(&values, spec)?;
    finalize_qr_matrix_from_data_codewords(&data_cw, spec)
}

pub(crate) fn escape_xml_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn append_qr_svg_path_runs(qr: &QrCodeMatrix, path_data: &mut String) {
    for r in 0..qr.size {
        let gy = r + QR_QUIET_ZONE_MODULES;
        let mut c = 0usize;
        while c < qr.size {
            if qr.get(r, c) {
                let start_c = c;
                while c < qr.size && qr.get(r, c) {
                    c += 1;
                }
                let run = c - start_c;
                let gx = start_c + QR_QUIET_ZONE_MODULES;
                let _ = write!(path_data, "M{gx} {gy}h{run}v1h-{run}z");
            } else {
                c += 1;
            }
        }
    }
}

/// Renders a printable `21:1` (`#000000` on `#ffffff`) WCAG 2.1 AAA SVG Safety Card for a single
/// `S3G\x01` Guardian share (`180mm x 240mm`, `>= 160x160 mm` Alphanumeric QR with `>= 4`-module
/// quiet zone).
///
/// Prints **zero** plaintext `tid`, `bkt`, `ep`, `ak`, `sk`, or `vk` anywhere in the SVG so a
/// single printed Fridge / Binder card reveals zero vault identity or secret material.
pub fn render_guardian_fridge_sheet_svg(card: &GuardianShareCardV1) -> Result<String, S3nomiError> {
    let qr = encode_qr_alphanumeric_m(&card.qr_uri)?;
    let helpers_needed = card.threshold.saturating_sub(1);
    let helper_noun = if helpers_needed == 1 {
        "Family Helper"
    } else {
        "Family Helpers"
    };
    let title = format!(
        "Family Cloud Safety Card \u{2014} Set {} (Needs {} {} to Unlock)",
        card.set_badge, helpers_needed, helper_noun
    );
    let subtitle = format!(
        "Share #{} of {} ({}-of-{} Guardian Recovery) \u{2022} Keep on fridge or in binder",
        card.share_index, card.total, card.threshold, card.total
    );
    let footer_line1a =
        "To recover after device loss: Open s3nomi \u{2192} Recover Vault with Family";
    let footer_line1b = format!(
        "Scan this card + {} helper card(s) from Set {}.",
        helpers_needed, card.set_badge
    );
    let footer_line2 =
        "Security guarantee: This single card contains zero readable account names, buckets, or keys.";

    // Encode all dark modules into one crisp horizontal-run SVG `<path>` inside a `total_mods` grid
    // (including 4-module quiet zone around the QR matrix) scaled to `160x160 mm`.
    let total_mods = qr.size + 2 * QR_QUIET_ZONE_MODULES;
    let scale = SVG_QR_BOX_MM / (total_mods as f64);
    let qr_x_mm = ((SVG_SHEET_WIDTH_MM as f64) - SVG_QR_BOX_MM) / 2.0;
    let qr_y_mm = 42.0f64;

    let mut path_data = String::with_capacity(qr.size * qr.size / 2);
    append_qr_svg_path_runs(&qr, &mut path_data);

    let mut svg = String::with_capacity(path_data.len() + 2048);
    let _ = writeln!(svg, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_SHEET_WIDTH_MM}mm" height="{SVG_SHEET_HEIGHT_MM}mm" viewBox="0 0 {SVG_SHEET_WIDTH_MM} {SVG_SHEET_HEIGHT_MM}" role="img" aria-label="{}">"#,
        escape_xml_text(&title)
    );
    let _ = writeln!(svg, r#"  <title>{}</title>"#, escape_xml_text(&title));
    let _ = writeln!(
        svg,
        r##"  <rect x="0" y="0" width="{SVG_SHEET_WIDTH_MM}" height="{SVG_SHEET_HEIGHT_MM}" fill="#ffffff"/>"##
    );
    let _ = writeln!(
        svg,
        r##"  <rect x="6" y="6" width="{}" height="{}" rx="4" ry="4" fill="#ffffff" stroke="#000000" stroke-width="0.6"/>"##,
        SVG_SHEET_WIDTH_MM - 12,
        SVG_SHEET_HEIGHT_MM - 12
    );
    let _ = writeln!(
        svg,
        r##"  <text x="90" y="21" text-anchor="middle" font-family="sans-serif" font-size="5.2" font-weight="700" fill="#000000">{}</text>"##,
        escape_xml_text(&title)
    );
    let _ = writeln!(
        svg,
        r##"  <text x="90" y="30" text-anchor="middle" font-family="sans-serif" font-size="3.6" font-weight="500" fill="#000000">{}</text>"##,
        escape_xml_text(&subtitle)
    );
    let _ = writeln!(
        svg,
        r##"  <rect x="{qr_x_mm:.2}" y="{qr_y_mm:.2}" width="{SVG_QR_BOX_MM:.2}" height="{SVG_QR_BOX_MM:.2}" fill="#ffffff" stroke="#000000" stroke-width="0.4"/>"##
    );
    let _ = writeln!(
        svg,
        r#"  <g transform="translate({qr_x_mm:.4},{qr_y_mm:.4}) scale({scale:.8})">"#
    );
    let _ = writeln!(
        svg,
        r##"    <path fill="#000000" shape-rendering="crispEdges" d="{path_data}"/>"##
    );
    let _ = writeln!(svg, r#"  </g>"#);
    let _ = writeln!(
        svg,
        r##"  <text x="90" y="211" text-anchor="middle" font-family="sans-serif" font-size="3.1" font-weight="600" fill="#000000">{}</text>"##,
        escape_xml_text(footer_line1a)
    );
    let _ = writeln!(
        svg,
        r##"  <text x="90" y="217" text-anchor="middle" font-family="sans-serif" font-size="3.1" font-weight="600" fill="#000000">{}</text>"##,
        escape_xml_text(&footer_line1b)
    );
    let _ = writeln!(
        svg,
        r##"  <text x="90" y="223" text-anchor="middle" font-family="sans-serif" font-size="2.9" fill="#000000">{}</text>"##,
        escape_xml_text(footer_line2)
    );
    let _ = writeln!(
        svg,
        r##"  <text x="90" y="229" text-anchor="middle" font-family="monospace" font-size="3.2" font-weight="700" fill="#000000">SET {} • SHARE {}/{} • QR V{}-M ({}x{})</text>"##,
        escape_xml_text(&card.set_badge),
        card.share_index,
        card.total,
        qr.version,
        qr.size,
        qr.size
    );
    let _ = writeln!(svg, "</svg>");

    Ok(svg)
}

/// Renders an unbranded `"Wall Art / Plain Matrix"` printable `21:1` (`#000000` on `#ffffff`)
/// WCAG 2.1 AAA SVG sheet (`180mm x 240mm`, `160x160 mm` centered Alphanumeric QR with
/// `4`-module quiet zone) containing **zero** titles, text lines, URLs, product names, or
/// recovery metadata anywhere in the document.
pub fn render_guardian_plain_matrix_svg(card: &GuardianShareCardV1) -> Result<String, S3nomiError> {
    let qr = encode_qr_alphanumeric_m(&card.qr_uri)?;
    let total_mods = qr.size + 2 * QR_QUIET_ZONE_MODULES;
    let scale = SVG_QR_BOX_MM / (total_mods as f64);
    let qr_x_mm = ((SVG_SHEET_WIDTH_MM as f64) - SVG_QR_BOX_MM) / 2.0;
    let qr_y_mm = ((SVG_SHEET_HEIGHT_MM as f64) - SVG_QR_BOX_MM) / 2.0;

    let mut path_data = String::with_capacity(qr.size * qr.size / 2);
    append_qr_svg_path_runs(&qr, &mut path_data);

    let mut svg = String::with_capacity(path_data.len() + 512);
    let _ = writeln!(svg, r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{SVG_SHEET_WIDTH_MM}mm" height="{SVG_SHEET_HEIGHT_MM}mm" viewBox="0 0 {SVG_SHEET_WIDTH_MM} {SVG_SHEET_HEIGHT_MM}" role="img" aria-label="QR Code">"#
    );
    let _ = writeln!(
        svg,
        r##"  <rect x="0" y="0" width="{SVG_SHEET_WIDTH_MM}" height="{SVG_SHEET_HEIGHT_MM}" fill="#ffffff"/>"##
    );
    let _ = writeln!(
        svg,
        r#"  <g transform="translate({qr_x_mm:.4},{qr_y_mm:.4}) scale({scale:.8})">"#
    );
    let _ = writeln!(
        svg,
        r##"    <path fill="#000000" shape-rendering="crispEdges" d="{path_data}"/>"##
    );
    let _ = writeln!(svg, r#"  </g>"#);
    let _ = writeln!(svg, "</svg>");

    Ok(svg)
}

/// Decoded Guardian share card paired with an optional `K_rec`-sealed offline manifest sidecar.
pub type DecodedGuardianShareWithManifest = (GuardianShareCardV1, Option<Zeroizing<Vec<u8>>>);

/// Decodes a `S3G\x01` Guardian share card from raw binary, QR URI, fragment URI, or
/// `.s3nomi-guardian-kit` JSON, returning any attached `K_rec`-sealed offline manifest sidecar
/// wrapped in `Zeroizing`.
fn decode_guardian_share_or_kit_raw(
    raw: &[u8],
) -> Result<DecodedGuardianShareWithManifest, S3nomiError> {
    if let Ok(card) = decode_guardian_share_input(raw) {
        return Ok((card, None));
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        if text.trim_start().starts_with('{') {
            let kit = GuardianKitFileV1::from_json_bytes(raw)?;
            let (card, opt_manifest) = kit.decode_and_verify()?;
            let manifest_guard = opt_manifest.filter(|m| !m.is_empty()).map(Zeroizing::new);
            return Ok((card, manifest_guard));
        }
    }
    decode_guardian_share_input(raw).map(|card| (card, None))
}

/// Parses a printable WCAG 2.1 AAA Fridge Safety Card SVG's single-`<path>` horizontal-run QR
/// geometry back into a `GuardianShareCardV1`.
pub fn try_decode_guardian_fridge_svg(svg: &str) -> Option<GuardianShareCardV1> {
    const MAX_SVG_BYTES: usize = 512 * 1024;
    const MAX_COORD: usize = 4096;
    if svg.len() > MAX_SVG_BYTES {
        return None;
    }

    fn parse_uint(bytes: &[u8]) -> Option<(usize, &[u8])> {
        let mut val = 0usize;
        let mut digits = 0usize;
        let mut rest = bytes;
        while let Some(&b) = rest.first() {
            if b.is_ascii_digit() {
                val = val.checked_mul(10)?.checked_add(usize::from(b - b'0'))?;
                if val > MAX_COORD {
                    return None;
                }
                digits += 1;
                rest = &rest[1..];
            } else {
                break;
            }
        }
        (digits > 0).then_some((val, rest))
    }

    fn skip_sep(mut bytes: &[u8]) -> &[u8] {
        while let Some(&b) = bytes.first() {
            if b.is_ascii_whitespace() || b == b',' {
                bytes = &bytes[1..];
            } else {
                break;
            }
        }
        bytes
    }

    let mut search_from = 0usize;
    while let Some(rel) = svg[search_from..].find("<path") {
        let tag_start = search_from + rel;
        let after_kw = &svg[tag_start + 5..];
        let Some(tag_end_rel) = after_kw.find('>') else {
            break;
        };
        let tag = &after_kw[..tag_end_rel];
        search_from = tag_start + 5 + tag_end_rel + 1;

        let mut attr_pos = 0usize;
        let mut d_val: Option<&str> = None;
        while let Some(d_rel) = tag[attr_pos..].find('d') {
            let idx = attr_pos + d_rel;
            let boundary_ok = idx == 0 || tag.as_bytes()[idx - 1].is_ascii_whitespace();
            if boundary_ok {
                let rest = tag[idx + 1..].trim_start();
                if let Some(eq_rest) = rest.strip_prefix('=') {
                    let val_start = eq_rest.trim_start();
                    if let Some(q) = val_start.chars().next().filter(|&c| c == '"' || c == '\'') {
                        let inner = &val_start[1..];
                        if let Some(end_q) = inner.find(q) {
                            d_val = Some(&inner[..end_q]);
                            break;
                        }
                    }
                }
            }
            attr_pos = idx + 1;
        }
        let Some(d_attr) = d_val else {
            continue;
        };

        let quiet = QR_QUIET_ZONE_MODULES;
        let mut runs: Vec<(usize, usize, usize)> = Vec::new();
        let mut max_r = 0usize;
        let mut max_c_end = 0usize;
        let mut bytes = d_attr.as_bytes();
        let mut valid_path = true;

        while !bytes.is_empty() {
            bytes = skip_sep(bytes);
            if bytes.is_empty() {
                break;
            }
            if bytes[0] != b'M' {
                valid_path = false;
                break;
            }
            let Some((gx, r1)) = parse_uint(skip_sep(&bytes[1..])) else {
                valid_path = false;
                break;
            };
            let Some((gy, r2)) = parse_uint(skip_sep(r1)) else {
                valid_path = false;
                break;
            };
            let Some(after_h) = skip_sep(r2).strip_prefix(b"h") else {
                valid_path = false;
                break;
            };
            let Some((run, r3)) = parse_uint(skip_sep(after_h)) else {
                valid_path = false;
                break;
            };
            if run == 0 || gx < quiet || gy < quiet {
                valid_path = false;
                break;
            }
            let r3 = skip_sep(r3);
            let after_v = if let Some(v_tail) = r3.strip_prefix(b"v") {
                let Some((dy, r4)) = parse_uint(skip_sep(v_tail)) else {
                    valid_path = false;
                    break;
                };
                if dy != 1 {
                    valid_path = false;
                    break;
                }
                let r4 = skip_sep(r4);
                if let Some(neg_h) = r4.strip_prefix(b"h-") {
                    let Some((back_run, r5)) = parse_uint(neg_h) else {
                        valid_path = false;
                        break;
                    };
                    if back_run != run {
                        valid_path = false;
                        break;
                    }
                    skip_sep(r5)
                } else {
                    r4
                }
            } else {
                r3
            };
            let Some((&cmd_z, after_z)) = after_v.split_first() else {
                valid_path = false;
                break;
            };
            if cmd_z != b'z' && cmd_z != b'Z' {
                valid_path = false;
                break;
            }
            bytes = after_z;
            let row = gy - quiet;
            let col_start = gx - quiet;
            let Some(col_end) = col_start.checked_add(run) else {
                valid_path = false;
                break;
            };
            max_r = max_r.max(row);
            max_c_end = max_c_end.max(col_end);
            runs.push((row, col_start, run));
        }

        if !valid_path || runs.is_empty() {
            continue;
        }
        let size = (max_r + 1).max(max_c_end);
        let Some(size_minus_17) = size.checked_sub(17) else {
            continue;
        };
        if !size_minus_17.is_multiple_of(4) {
            continue;
        }
        let version_usize = size_minus_17 / 4;
        if !(1..=20).contains(&version_usize) {
            continue;
        }
        let Some(mod_count) = size.checked_mul(size) else {
            continue;
        };
        let mut modules = vec![false; mod_count];
        for (row, col_start, run) in runs {
            let row_off = row * size;
            for c in col_start..(col_start + run) {
                modules[row_off + c] = true;
            }
        }
        let mut matrix = QrCodeMatrix {
            version: version_usize as u8,
            size,
            mask_id: 0,
            modules,
        };
        let decode_res = crate::claim_pairing::decode_qr_matrix(&matrix);
        matrix.modules.zeroize();
        if let Ok(decoded_uri) = decode_res {
            if let Ok(card) = decode_guardian_share_input(decoded_uri.as_bytes()) {
                return Some(card);
            }
        }
    }
    None
}

/// Decodes a `S3G\x01` Guardian share from raw binary, QR URI, fragment URI,
/// `.s3nomi-guardian-kit` JSON, `data-s3nomi-qr` SVG, or printable Fridge Safety Card `.svg`.
pub fn decode_guardian_share_or_kit_or_svg_input(
    raw: &[u8],
) -> Result<DecodedGuardianShareWithManifest, S3nomiError> {
    match decode_guardian_share_or_kit_raw(raw) {
        Ok(res) => Ok(res),
        Err(orig_err) => {
            if let Ok(text) = std::str::from_utf8(raw) {
                let trimmed = text.trim();
                if trimmed.starts_with('<') {
                    if let Ok(extracted) =
                        crate::claim_pairing::extract_claim_or_guardian_qr_payload(trimmed)
                    {
                        if let Ok(card) = decode_guardian_share_input(extracted.as_bytes()) {
                            return Ok((card, None));
                        }
                    }
                    if let Some(card) = try_decode_guardian_fridge_svg(trimmed) {
                        return Ok((card, None));
                    }
                }
            }
            Err(orig_err)
        }
    }
}
