//! Pure-Rust zero-network ISO/IEC 18004 Byte & Alphanumeric QR Code encoder/decoder
//! (`Versions 1..=20`, ECC Level `M`), single-`<path>` WCAG 2.1 AAA SVG renderer, and QR payload
//! extractor (`33.2.2`).

use crate::errors::S3nomiError;
use crate::guardian_recovery::qr_sheet::{
    append_qr_svg_path_runs, build_qr_function_skeleton, build_rs_generator_poly_0x11d,
    compute_rs_ecc_block, escape_xml_text, finalize_qr_matrix_from_data_codewords, mask_bit,
    pad_qr_data_codewords, qr_alphanumeric_index, qr_gf256_mul_0x11d, BitWriter,
    QR_ALPHANUMERIC_ALPHABET, QR_ECC_M_SPECS, QR_QUIET_ZONE_MODULES,
};
use crate::guardian_recovery::{
    decode_guardian_share_input, encode_qr_alphanumeric_m, QrCodeMatrix,
    GUARDIAN_FRAGMENT_URI_PREFIX, GUARDIAN_QR_URI_PREFIX,
};
use crate::local_profile::{
    is_opaque_qr_base32_token_shape, is_strict_rfc4648_base32_token_ci, ParsedRecoveryKitV1,
    KIT_QR_URI_PREFIX_V1, KIT_TOKEN_PREFIX_V1,
};
use std::fmt::Write as _;
use zeroize::{Zeroize, Zeroizing};

const MAX_QR_INPUT_TEXT_BYTES: usize = 512 * 1024;
const MAX_SVG_COORD_VALUE: usize = 65_536;
const MIN_QR_FRAME_DIM: u32 = 21;
const MAX_QR_FRAME_DIM: u32 = 4096;

/// Encodes arbitrary bytes in ISO/IEC 18004 **Byte Mode (`0b0100`)** at ECC Level `M`
/// (`Versions 1..=20`, `8`-bit length for `V1..=9`, `16`-bit length for `V10..=20`) inside
/// `Zeroizing` memory buffers.
pub fn encode_qr_byte_m(bytes: &[u8]) -> Result<QrCodeMatrix, S3nomiError> {
    if bytes.is_empty() {
        return Err(S3nomiError::internal(
            "Cannot encode empty payload into QR code",
        ));
    }

    let payload_bits = bytes
        .len()
        .checked_mul(8)
        .ok_or_else(|| S3nomiError::object_too_large_for_buffer("QR payload length overflow"))?;

    let spec = QR_ECC_M_SPECS
        .iter()
        .copied()
        .find(|s| {
            let Some(cap_bits) = s.total_data_codewords().checked_mul(8) else {
                return false;
            };
            let Some(needed_bits) = 4usize
                .checked_add(s.byte_count_bits())
                .and_then(|hdr| hdr.checked_add(payload_bits))
            else {
                return false;
            };
            cap_bits >= needed_bits
        })
        .ok_or_else(|| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Byte-mode QR payload ({} bytes) exceeds Version 20-M capacity",
                bytes.len()
            ))
        })?;

    let data_cw = spec.total_data_codewords();
    let mut bw = BitWriter::new(data_cw);
    bw.push_bits(0b0100, 4);
    bw.push_bits(bytes.len() as u32, spec.byte_count_bits());
    for &b in bytes {
        bw.push_bits(u32::from(b), 8);
    }
    pad_qr_data_codewords(&mut bw, data_cw);
    finalize_qr_matrix_from_data_codewords(&bw.bytes, spec)
}

/// Encodes `text` into the smallest fitting ECC Level `M` [`QrCodeMatrix`] (`Versions 1..=20`),
/// selecting Alphanumeric Mode (`0b0010`) when every byte belongs to the 45-char QR Alphanumeric
/// alphabet and Byte Mode (`0b0100`) otherwise.
pub fn encode_qr_matrix(text: &str) -> Result<QrCodeMatrix, S3nomiError> {
    if text.is_empty() {
        return Err(S3nomiError::internal(
            "Cannot encode empty text into QR code",
        ));
    }
    if text
        .as_bytes()
        .iter()
        .all(|&b| qr_alphanumeric_index(b).is_some())
    {
        encode_qr_alphanumeric_m(text)
    } else {
        encode_qr_byte_m(text.as_bytes())
    }
}

/// Renders a WCAG 2.1 AAA (`21:1` `#000000` on `#ffffff`) accessible inline `<svg>` containing
/// a single compound `<path d="..." fill="#000000" />` with a 4-module quiet zone (`33.2.2`).
pub fn render_qr_svg_from_matrix(qr: &QrCodeMatrix, aria_label: &str) -> String {
    let label = if aria_label.trim().is_empty() {
        "QR Code"
    } else {
        aria_label.trim()
    };
    let total_mods = qr
        .size
        .saturating_add(QR_QUIET_ZONE_MODULES.saturating_mul(2));

    let mut path_data = String::with_capacity(qr.size.saturating_mul(qr.size) / 2);
    append_qr_svg_path_runs(qr, &mut path_data);

    let mut svg = String::with_capacity(path_data.len() + 256);
    let _ = write!(
        svg,
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_mods} {total_mods}" role="img" aria-label="{}"><rect x="0" y="0" width="{total_mods}" height="{total_mods}" fill="#ffffff"/><path d="{path_data}" fill="#000000" shape-rendering="crispEdges"/></svg>"##,
        escape_xml_text(label)
    );
    svg
}

/// Encodes `payload_uri` into a Version `1..=20` ECC-M QR matrix and renders it as a WCAG 2.1 AAA
/// single-`<path>` inline SVG inside `Zeroizing<String>`.
pub fn render_claim_qr_svg(
    payload_uri: &str,
    aria_label: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    let trimmed = payload_uri.trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::internal(
            "Cannot render empty payload into claim QR SVG",
        ));
    }
    let qr = encode_qr_matrix(trimmed)?;
    Ok(Zeroizing::new(render_qr_svg_from_matrix(&qr, aria_label)))
}

fn expected_format_bits_ecc_m(mask_id: u8) -> u16 {
    let data = u32::from(mask_id & 0x07);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    (((data << 10) | rem) ^ 0x5412) as u16
}

fn expected_version_bits(version: u8) -> u32 {
    let mut rem = u32::from(version) << 12;
    for shift in (0..=5).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    (u32::from(version) << 12) | rem
}

struct BitReader<'a> {
    bytes: &'a [u8],
    bit_offset: usize,
}

impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            bit_offset: 0,
        }
    }

    fn bits_remaining(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(8)
            .saturating_sub(self.bit_offset)
    }

    fn read_bits(&mut self, count: usize) -> Option<u32> {
        if count > 32 || self.bits_remaining() < count {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            let byte = self.bytes[self.bit_offset / 8];
            let shift = 7 - (self.bit_offset % 8);
            let bit = u32::from((byte >> shift) & 1);
            val = (val << 1) | bit;
            self.bit_offset += 1;
        }
        Some(val)
    }
}

const MAX_FUNCTION_MODULE_MISMATCH_PCT: usize = 12;

fn build_gf256_tables_0x11d() -> ([u8; 256], [u8; 256]) {
    let mut exp = [0u8; 256];
    let mut log = [0u8; 256];
    let mut x = 1u8;
    for (i, slot) in exp.iter_mut().enumerate().take(255) {
        *slot = x;
        log[usize::from(x)] = i as u8;
        x = qr_gf256_mul_0x11d(x, 2);
    }
    exp[255] = exp[0];
    (exp, log)
}

#[inline]
fn gf256_div_0x11d(a: u8, b: u8, exp: &[u8; 256], log: &[u8; 256]) -> Result<u8, S3nomiError> {
    if b == 0 {
        return Err(S3nomiError::internal(
            "QR Reed-Solomon division by zero in GF(2^8)",
        ));
    }
    if a == 0 {
        return Ok(0);
    }
    let idx = (usize::from(log[usize::from(a)]) + 255 - usize::from(log[usize::from(b)])) % 255;
    Ok(exp[idx])
}

#[inline]
fn gf256_eval_low_to_high(poly: &[u8], x: u8) -> u8 {
    let mut acc = 0u8;
    for &coeff in poly.iter().rev() {
        acc = qr_gf256_mul_0x11d(acc, x) ^ coeff;
    }
    acc
}

/// Pure-Rust ISO/IEC 18004 `GF(2^8)[0x11D]` Reed-Solomon block decoder using
/// syndromes -> Berlekamp-Massey -> Chien search -> Forney magnitudes (`fcr = 0`),
/// re-verifying that every syndrome is zero after correction.
///
/// All intermediate codeword and polynomial buffers are wrapped in `Zeroizing`.
fn decode_rs_block_0x11d(
    data: &mut [u8],
    ecc: &mut [u8],
    gen_poly: &[u8],
) -> Result<usize, S3nomiError> {
    let n_ecc = ecc.len();
    if n_ecc == 0 || n_ecc != gen_poly.len() {
        return Err(S3nomiError::internal(
            "QR Reed-Solomon block ECC length mismatch",
        ));
    }
    let data_len = data.len();
    let total_len = data_len
        .checked_add(n_ecc)
        .ok_or_else(|| S3nomiError::internal("QR Reed-Solomon codeword length overflow"))?;
    if total_len > 255 {
        return Err(S3nomiError::internal(
            "QR Reed-Solomon codeword exceeds GF(2^8) block length 255",
        ));
    }

    let (exp, log) = build_gf256_tables_0x11d();
    let mut cw = Zeroizing::new(Vec::with_capacity(total_len));
    cw.extend_from_slice(data);
    cw.extend_from_slice(ecc);

    // 1. Syndromes S_j = R(alpha^j) for j = 0..n_ecc.
    let mut syndromes = Zeroizing::new(vec![0u8; n_ecc]);
    let mut has_error = false;
    for (j, syn) in syndromes.iter_mut().enumerate() {
        let root = exp[j % 255];
        let mut acc = 0u8;
        for &byte in cw.iter() {
            acc = qr_gf256_mul_0x11d(acc, root) ^ byte;
        }
        *syn = acc;
        if acc != 0 {
            has_error = true;
        }
    }
    if !has_error {
        return Ok(0);
    }

    // 2. Berlekamp-Massey for error locator polynomial Lambda(x) = 1 + sum_{i=1..L} Lambda_i x^i.
    let mut c = Zeroizing::new(vec![1u8]);
    let mut b = Zeroizing::new(vec![1u8]);
    let mut l = 0usize;
    let mut m = 1usize;
    let mut bb = 1u8;

    for n in 0..n_ecc {
        let mut d = syndromes[n];
        for i in 1..=l {
            if i < c.len() {
                d ^= qr_gf256_mul_0x11d(c[i], syndromes[n - i]);
            }
        }
        if d == 0 {
            m += 1;
        } else {
            let t = Zeroizing::new(c.to_vec());
            let coef = gf256_div_0x11d(d, bb, &exp, &log)?;
            let needed = b.len() + m;
            if c.len() < needed {
                c.resize(needed, 0);
            }
            for (i, &bi) in b.iter().enumerate() {
                c[i + m] ^= qr_gf256_mul_0x11d(coef, bi);
            }
            if 2 * l <= n {
                l = n + 1 - l;
                b = t;
                bb = d;
                m = 1;
            } else {
                m += 1;
            }
        }
    }

    while c.len() > 1 && c.last() == Some(&0) {
        c.pop();
    }
    let lambda_deg = c.len().saturating_sub(1);
    if l == 0 || l > n_ecc / 2 || lambda_deg != l {
        return Err(S3nomiError::internal(
            "QR Reed-Solomon uncorrectable error count",
        ));
    }

    // 3. Error evaluator polynomial Omega(x) = S(x) * Lambda(x) mod x^{n_ecc}.
    let mut omega = Zeroizing::new(vec![0u8; n_ecc]);
    for (i, &si) in syndromes.iter().enumerate() {
        for (j, &lj) in c.iter().enumerate() {
            if i + j < n_ecc {
                omega[i + j] ^= qr_gf256_mul_0x11d(si, lj);
            }
        }
    }

    // Formal derivative Lambda'(x) in GF(2^8): odd-degree terms shifted down by 1.
    let mut lambda_deriv = Zeroizing::new(vec![0u8; l]);
    for i in (1..c.len()).step_by(2) {
        lambda_deriv[i - 1] = c[i];
    }

    // 4. Chien search over all codeword byte positions (0..total_len).
    let mut error_positions: Zeroizing<Vec<(usize, u8, u8)>> =
        Zeroizing::new(Vec::with_capacity(l));
    for idx in 0..total_len {
        let power = (total_len - 1 - idx) % 255;
        let x_k = exp[power];
        let x_inv = exp[(255 - power) % 255];
        if gf256_eval_low_to_high(&c, x_inv) == 0 {
            error_positions.push((idx, x_k, x_inv));
        }
    }
    if error_positions.len() != l {
        return Err(S3nomiError::internal(
            "QR Reed-Solomon Chien search root count mismatch",
        ));
    }

    // 5. Forney error magnitudes for fcr = 0: e_k = X_k * Omega(X_k^-1) / Lambda'(X_k^-1).
    for &(idx, x_k, x_inv) in error_positions.iter() {
        let num = gf256_eval_low_to_high(&omega, x_inv);
        let den = gf256_eval_low_to_high(&lambda_deriv, x_inv);
        if den == 0 {
            return Err(S3nomiError::internal(
                "QR Reed-Solomon Forney derivative vanished",
            ));
        }
        let mag = qr_gf256_mul_0x11d(x_k, gf256_div_0x11d(num, den, &exp, &log)?);
        cw[idx] ^= mag;
    }

    // 6. Strict post-correction syndrome verification (all syndromes must equal 0).
    for j in 0..n_ecc {
        let root = exp[j % 255];
        let mut acc = 0u8;
        for &byte in cw.iter() {
            acc = qr_gf256_mul_0x11d(acc, root) ^ byte;
        }
        if acc != 0 {
            return Err(S3nomiError::internal(
                "QR Reed-Solomon post-correction syndrome verification failed",
            ));
        }
    }

    let computed = Zeroizing::new(compute_rs_ecc_block(&cw[..data_len], gen_poly));
    if computed.as_slice() != &cw[data_len..] {
        return Err(S3nomiError::internal(
            "QR Reed-Solomon ECC verification failed",
        ));
    }

    data.copy_from_slice(&cw[..data_len]);
    ecc.copy_from_slice(&cw[data_len..]);
    Ok(l)
}

fn match_format_mask_bch(fmt: u16) -> Option<(u8, u32)> {
    (0..8u8)
        .map(|m| (m, (fmt ^ expected_format_bits_ecc_m(m)).count_ones()))
        .min_by_key(|&(_, d)| d)
        .filter(|&(_, d)| d <= 3)
}

fn candidate_format_masks_bch(fmt1: u16, fmt2: u16) -> Result<Vec<u8>, S3nomiError> {
    let m1 = match_format_mask_bch(fmt1);
    let m2 = match_format_mask_bch(fmt2);
    let mut candidates = Vec::with_capacity(2);
    match (m1, m2) {
        (Some((a, _)), Some((b, _))) if a == b => candidates.push(a),
        (Some((a, da)), Some((b, db))) if da <= db => {
            candidates.push(a);
            candidates.push(b);
        }
        (Some((a, _)), Some((b, _))) => {
            candidates.push(b);
            candidates.push(a);
        }
        (Some((a, _)), None) => candidates.push(a),
        (None, Some((b, _))) => candidates.push(b),
        (None, None) => {
            return Err(S3nomiError::internal(
                "QR format information BCH(15,5) decoding failed or not ECC Level M",
            ));
        }
    }
    Ok(candidates)
}

/// Pure-Rust ISO/IEC 18004 QR bit-matrix decoder for `Versions 1..=20` (ECC Level `M`,
/// Byte `0b0100` & Alphanumeric `0b0010` modes), applying BCH(15,5) format error correction,
/// Golay(18,6) version error correction, bounded function-pattern noise tolerance, and full
/// `GF(2^8)[0x11D]` Reed-Solomon codeword error correction with post-correction verification.
pub fn decode_qr_matrix(matrix: &QrCodeMatrix) -> Result<Zeroizing<String>, S3nomiError> {
    let size = matrix.size;
    if size < 21 || !(size - 17).is_multiple_of(4) {
        return Err(S3nomiError::internal("Invalid QR matrix dimensions"));
    }
    let version = (size - 17) / 4;
    if !(1..=20).contains(&version) {
        return Err(S3nomiError::internal(format!(
            "Unsupported QR version {version} (expected 1..=20)"
        )));
    }
    let Some(expected_modules) = size.checked_mul(size) else {
        return Err(S3nomiError::internal("QR matrix dimensions overflow"));
    };
    if matrix.modules.len() != expected_modules {
        return Err(S3nomiError::internal(
            "QR matrix module buffer length does not match size^2",
        ));
    }

    let spec = QR_ECC_M_SPECS[version - 1];

    // Read Format Information Copy 1 & Copy 2 and decode ECC-M mask_id via BCH(15,5) (distance <= 3).
    let mut fmt1 = 0u16;
    for c in 0..=5 {
        if matrix.get(8, c) {
            fmt1 |= 1 << (14 - c);
        }
    }
    if matrix.get(8, 7) {
        fmt1 |= 1 << 8;
    }
    if matrix.get(8, 8) {
        fmt1 |= 1 << 7;
    }
    if matrix.get(7, 8) {
        fmt1 |= 1 << 6;
    }
    for r in 0..=5 {
        if matrix.get(r, 8) {
            fmt1 |= 1 << r;
        }
    }

    let mut fmt2 = 0u16;
    for k in 0..7 {
        if matrix.get(size - 1 - k, 8) {
            fmt2 |= 1 << (14 - k);
        }
    }
    for k in 0..8 {
        if matrix.get(8, size - 8 + k) {
            fmt2 |= 1 << (7 - k);
        }
    }

    let mask_candidates = candidate_format_masks_bch(fmt1, fmt2)?;

    // Verify Version Information for Version >= 7 via Golay(18,6) (distance <= 3).
    if spec.version >= 7 {
        let mut ver1 = 0u32;
        let mut ver2 = 0u32;
        for k in 0..18usize {
            let a = k / 3;
            let b = k % 3;
            if matrix.get(a, size - 11 + b) {
                ver1 |= 1 << k;
            }
            if matrix.get(size - 11 + b, a) {
                ver2 |= 1 << k;
            }
        }
        let expected_ver = expected_version_bits(spec.version);
        let d1 = (ver1 ^ expected_ver).count_ones();
        let d2 = (ver2 ^ expected_ver).count_ones();
        if d1.min(d2) > 3 {
            return Err(S3nomiError::internal(
                "QR version information verification failed",
            ));
        }
    }

    // Check function/alignment/timing/dark modules with bounded noise tolerance (<= 12%).
    // Reed-Solomon parity + application checksum strictly validate integrity.
    let (_, base_modules, is_func) = build_qr_function_skeleton(spec);
    let mut total_func = 1usize; // Include mandatory dark module (size - 8, 8).
    let mut mismatched_func = usize::from(!matrix.get(size - 8, 8));
    for r in 0..size {
        for c in 0..size {
            let is_format_strip =
                (r == 8 && (c <= 8 || c >= size - 8)) || (c == 8 && (r <= 8 || r >= size - 8));
            let is_version_block = spec.version >= 7
                && ((r < 6 && c >= size - 11 && c < size - 8)
                    || (c < 6 && r >= size - 11 && r < size - 8));
            if is_func[r * size + c] && !is_format_strip && !is_version_block {
                total_func += 1;
                if matrix.get(r, c) != base_modules[r * size + c] {
                    mismatched_func += 1;
                }
            }
        }
    }
    if mismatched_func * 100 > total_func * MAX_FUNCTION_MODULE_MISMATCH_PCT {
        return Err(S3nomiError::internal(
            "QR function/alignment/timing pattern verification failed",
        ));
    }

    let mut last_err = S3nomiError::internal("QR decoding failed");
    for mask_id in mask_candidates {
        match decode_qr_matrix_with_mask(matrix, spec, &is_func, mask_id) {
            Ok(decoded) => return Ok(decoded),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

fn decode_qr_matrix_with_mask(
    matrix: &QrCodeMatrix,
    spec: crate::guardian_recovery::qr_sheet::QrVersionEccMSpec,
    is_func: &[bool],
    mask_id: u8,
) -> Result<Zeroizing<String>, S3nomiError> {
    let size = matrix.size;
    // Extract interleaved data + ECC codewords in standard zigzag order.
    let total_data_ecc_bits = spec.total_codewords * 8;
    let mut interleaved = Zeroizing::new(vec![0u8; spec.total_codewords]);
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
                if !is_func[row * size + col] && bit_idx < total_data_ecc_bits {
                    let unmasked = matrix.get(row, col) ^ mask_bit(mask_id, row, col);
                    if unmasked {
                        interleaved[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
                    }
                    bit_idx += 1;
                }
            }
        }
        col_is_right -= 2;
        going_up = !going_up;
    }

    if bit_idx != total_data_ecc_bits {
        return Err(S3nomiError::internal(
            "QR matrix codeword bit count mismatch",
        ));
    }

    // De-interleave data blocks and ECC blocks.
    let total_blocks = spec.total_blocks();
    let mut data_blocks: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(total_blocks);
    for _ in 0..spec.g1_blocks {
        data_blocks.push(Zeroizing::new(Vec::with_capacity(spec.g1_data_cw)));
    }
    for _ in 0..spec.g2_blocks {
        data_blocks.push(Zeroizing::new(Vec::with_capacity(spec.g2_data_cw)));
    }

    let mut pos = 0usize;
    let max_data_blk_len = spec.g1_data_cw.max(spec.g2_data_cw);
    for col in 0..max_data_blk_len {
        for (blk_idx, blk) in data_blocks.iter_mut().enumerate() {
            let target_len = if blk_idx < spec.g1_blocks {
                spec.g1_data_cw
            } else {
                spec.g2_data_cw
            };
            if col < target_len {
                blk.push(interleaved[pos]);
                pos += 1;
            }
        }
    }

    let mut ecc_blocks: Vec<Zeroizing<Vec<u8>>> = (0..total_blocks)
        .map(|_| Zeroizing::new(Vec::with_capacity(spec.ecc_per_block)))
        .collect();
    for _col in 0..spec.ecc_per_block {
        for ecc in &mut ecc_blocks {
            ecc.push(interleaved[pos]);
            pos += 1;
        }
    }

    let gen_poly = build_rs_generator_poly_0x11d(spec.ecc_per_block);
    let mut data_cw = Zeroizing::new(Vec::with_capacity(spec.total_data_codewords()));
    for (blk, ecc) in data_blocks.iter_mut().zip(ecc_blocks.iter_mut()) {
        let _corrected = decode_rs_block_0x11d(blk, ecc, &gen_poly)?;
        data_cw.extend_from_slice(blk);
    }

    // Decode QR bitstream segments (Alphanumeric & Byte modes).
    let mut reader = BitReader::new(&data_cw);
    let mut out_bytes = Zeroizing::new(Vec::new());

    while reader.bits_remaining() >= 4 {
        let Some(mode) = reader.read_bits(4) else {
            break;
        };
        match mode {
            0b0000 => break, // Terminator
            0b0010 => {
                let count = reader
                    .read_bits(spec.char_count_bits())
                    .ok_or_else(|| S3nomiError::internal("Truncated QR alphanumeric count"))?
                    as usize;
                let pairs = count / 2;
                for _ in 0..pairs {
                    let pair = reader
                        .read_bits(11)
                        .ok_or_else(|| S3nomiError::internal("Truncated QR alphanumeric pair"))?
                        as usize;
                    if pair >= 45 * 45 {
                        return Err(S3nomiError::internal("Invalid QR alphanumeric pair value"));
                    }
                    out_bytes.push(QR_ALPHANUMERIC_ALPHABET[pair / 45]);
                    out_bytes.push(QR_ALPHANUMERIC_ALPHABET[pair % 45]);
                }
                if count % 2 == 1 {
                    let single = reader
                        .read_bits(6)
                        .ok_or_else(|| S3nomiError::internal("Truncated QR alphanumeric char"))?
                        as usize;
                    if single >= 45 {
                        return Err(S3nomiError::internal("Invalid QR alphanumeric char value"));
                    }
                    out_bytes.push(QR_ALPHANUMERIC_ALPHABET[single]);
                }
            }
            0b0100 => {
                let count = reader
                    .read_bits(spec.byte_count_bits())
                    .ok_or_else(|| S3nomiError::internal("Truncated QR byte count"))?
                    as usize;
                for _ in 0..count {
                    let b = reader
                        .read_bits(8)
                        .ok_or_else(|| S3nomiError::internal("Truncated QR byte payload"))?
                        as u8;
                    out_bytes.push(b);
                }
            }
            _ => {
                return Err(S3nomiError::internal(format!(
                    "Unsupported QR mode indicator 0b{mode:04b}"
                )));
            }
        }
    }

    let raw_vec = std::mem::take(&mut *out_bytes);
    let s = String::from_utf8(raw_vec)
        .map_err(|_| S3nomiError::internal("Decoded QR payload is not valid UTF-8"))?;
    Ok(Zeroizing::new(s))
}

fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    hb.windows(nb.len())
        .position(|w| w.eq_ignore_ascii_case(nb))
}

fn validate_extracted_qr_candidate(candidate: &str) -> Result<Zeroizing<String>, S3nomiError> {
    let trimmed = candidate.trim();
    if find_ascii_ci(trimmed, KIT_QR_URI_PREFIX_V1) == Some(0)
        || find_ascii_ci(trimmed, KIT_TOKEN_PREFIX_V1) == Some(0)
    {
        let _kit = ParsedRecoveryKitV1::parse_str(trimmed)?;
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    if find_ascii_ci(trimmed, GUARDIAN_QR_URI_PREFIX) == Some(0)
        || find_ascii_ci(trimmed, GUARDIAN_FRAGMENT_URI_PREFIX) == Some(0)
    {
        let _card = decode_guardian_share_input(trimmed.as_bytes())?;
        return Ok(Zeroizing::new(trimmed.to_string()));
    }
    if is_strict_rfc4648_base32_token_ci(trimmed) {
        if decode_guardian_share_input(trimmed.as_bytes()).is_ok() {
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
        if ParsedRecoveryKitV1::parse_str(trimmed).is_ok() {
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
        return Err(S3nomiError::internal(
            "Opaque Base32 QR payload failed authentication or format validation",
        ));
    }
    Err(S3nomiError::internal(
        "QR payload does not match scheme-free Base32 token, s3nomi://claim/v1#, s3nomi-kit-v1:, or S3NOMI://GUARDIAN/V1/",
    ))
}

fn unescape_xml_entities(raw: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(raw.len()));
    let mut rest = raw;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx..];
        if let Some(tail) = after.strip_prefix("&amp;") {
            out.push('&');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&lt;") {
            out.push('<');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&gt;") {
            out.push('>');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&quot;") {
            out.push('"');
            rest = tail;
        } else if let Some(tail) = after.strip_prefix("&apos;") {
            out.push('\'');
            rest = tail;
        } else {
            out.push('&');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

fn extract_attr_value<'a>(xml: &'a str, attr_name: &str) -> Option<&'a str> {
    let mut search_from = 0usize;
    while let Some(rel_idx) = find_ascii_ci(&xml[search_from..], attr_name) {
        let start = search_from + rel_idx;
        let boundary_ok = start == 0 || xml.as_bytes()[start - 1].is_ascii_whitespace();
        if boundary_ok {
            let after = &xml[start + attr_name.len()..];
            let trimmed = after.trim_start();
            if let Some(eq_rest) = trimmed.strip_prefix('=') {
                let val_start = eq_rest.trim_start();
                if let Some(quote) = val_start.chars().next().filter(|&c| c == '"' || c == '\'') {
                    let inner = &val_start[1..];
                    if let Some(end_q) = inner.find(quote) {
                        return Some(&inner[..end_q]);
                    }
                }
            }
        }
        search_from = start + attr_name.len();
    }
    None
}

fn parse_bounded_svg_usize(token: &str) -> Option<usize> {
    let (val, rest) = parse_usize_prefix(token.as_bytes())?;
    if !rest.is_empty() {
        return None;
    }
    Some(val)
}

fn try_decode_svg_path_qr(svg: &str) -> Option<Result<Zeroizing<String>, S3nomiError>> {
    let vb = extract_attr_value(svg, "viewBox")?;
    let mut vb_parts = vb.split_whitespace();
    let vb_x = parse_bounded_svg_usize(vb_parts.next()?)?;
    let vb_y = parse_bounded_svg_usize(vb_parts.next()?)?;
    let vb_w = parse_bounded_svg_usize(vb_parts.next()?)?;
    let vb_h = parse_bounded_svg_usize(vb_parts.next()?)?;
    if vb_parts.next().is_some() || vb_x != 0 || vb_y != 0 || vb_w != vb_h {
        return None;
    }
    let total_mods = vb_w;
    let quiet_twice = QR_QUIET_ZONE_MODULES.checked_mul(2)?;
    let min_mods = 21usize.checked_add(quiet_twice)?;
    let max_mods = 97usize.checked_add(quiet_twice)?;
    if total_mods < min_mods || total_mods > max_mods {
        return None;
    }
    let size = total_mods.checked_sub(quiet_twice)?;
    let size_minus_17 = size.checked_sub(17)?;
    if !size_minus_17.is_multiple_of(4) {
        return None;
    }
    let version = u8::try_from(size_minus_17 / 4).ok()?;
    let module_count = size.checked_mul(size)?;

    let d_attr = extract_attr_value(svg, "d")?;
    let mut modules = vec![false; module_count];
    let mut bytes = d_attr.as_bytes();

    // Parse compound horizontal runs `M<gx> <gy>h<run>v1h-<run>z` emitted by `render_qr_svg_from_matrix`.
    while !bytes.is_empty() {
        while let Some(&b) = bytes.first() {
            if b.is_ascii_whitespace() {
                bytes = &bytes[1..];
            } else {
                break;
            }
        }
        if bytes.is_empty() {
            break;
        }
        if bytes[0] != b'M' {
            return None;
        }
        bytes = skip_ws_or_comma(&bytes[1..]);
        let (gx, rest1) = parse_usize_prefix(bytes)?;
        let rest1 = skip_ws_or_comma(rest1);
        let (gy, rest2) = parse_usize_prefix(rest1)?;
        let rest2 = skip_ws_or_comma(rest2);
        let after_h = skip_ws_or_comma(rest2.strip_prefix(b"h")?);
        let (run, rest3) = parse_usize_prefix(after_h)?;
        let rest3 = skip_ws_or_comma(rest3);
        // Validate & consume `v1` / optional `h-<run>` before closing `z`/`Z`.
        let after_v = if let Some(after_v_kw) = rest3.strip_prefix(b"v") {
            let (dy, rest4) = parse_usize_prefix(skip_ws_or_comma(after_v_kw))?;
            if dy != 1 {
                return None;
            }
            let rest4 = skip_ws_or_comma(rest4);
            if let Some(after_h_neg) = rest4.strip_prefix(b"h-") {
                let (back_run, rest5) = parse_usize_prefix(after_h_neg)?;
                if back_run != run {
                    return None;
                }
                skip_ws_or_comma(rest5)
            } else {
                rest4
            }
        } else {
            rest3
        };
        let (&cmd_z, after_z) = after_v.split_first()?;
        if cmd_z != b'z' && cmd_z != b'Z' {
            return None;
        }
        bytes = after_z;

        let r = gy.checked_sub(QR_QUIET_ZONE_MODULES)?;
        let start_c = gx.checked_sub(QR_QUIET_ZONE_MODULES)?;
        let end_c = start_c.checked_add(run)?;
        if r >= size || end_c > size {
            return None;
        }
        let row_offset = r.checked_mul(size)?;
        for c in start_c..end_c {
            let cell_idx = row_offset.checked_add(c)?;
            let cell = modules.get_mut(cell_idx)?;
            *cell = true;
        }
    }

    let matrix = QrCodeMatrix {
        version,
        size,
        mask_id: 0,
        modules,
    };
    Some(decode_qr_matrix(&matrix))
}

fn parse_usize_prefix(mut bytes: &[u8]) -> Option<(usize, &[u8])> {
    let mut val = 0usize;
    let mut digits = 0usize;
    while let Some(&b) = bytes.first() {
        if b.is_ascii_digit() {
            let digit = usize::from(b - b'0');
            val = val.checked_mul(10)?.checked_add(digit)?;
            if val > MAX_SVG_COORD_VALUE {
                return None;
            }
            digits = digits.checked_add(1)?;
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    if digits == 0 {
        None
    } else {
        Some((val, bytes))
    }
}

fn skip_ws_or_comma(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b.is_ascii_whitespace() || b == b',' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

/// Extracts and validates a `s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`,
/// `S3NOMI://GUARDIAN/V1/...`, or `s3nomi://guardian/v1#...` payload from camera QR scan strings,
/// SVG `data-s3nomi-qr` attributes, inline single-`<path>` QR SVGs, or embedded URI text (`33.2.2`).
pub fn extract_claim_or_guardian_qr_payload(
    raw_input: &str,
) -> Result<Zeroizing<String>, S3nomiError> {
    if raw_input.len() > MAX_QR_INPUT_TEXT_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "QR input ({} bytes) exceeds {MAX_QR_INPUT_TEXT_BYTES}-byte limit",
            raw_input.len()
        )));
    }
    let trimmed = raw_input.trim().trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return Err(S3nomiError::internal("QR payload input cannot be empty"));
    }

    // 1. Direct `data-s3nomi-qr="..."` SVG/HTML attribute.
    if let Some(attr_val) = extract_attr_value(trimmed, "data-s3nomi-qr") {
        let unescaped = unescape_xml_entities(attr_val);
        return validate_extracted_qr_candidate(&unescaped);
    }

    // 2. Scanned camera string or inline URI text.
    for prefix in [
        KIT_QR_URI_PREFIX_V1,
        KIT_TOKEN_PREFIX_V1,
        GUARDIAN_QR_URI_PREFIX,
        GUARDIAN_FRAGMENT_URI_PREFIX,
    ] {
        if let Some(idx) = find_ascii_ci(trimmed, prefix) {
            let tail = &trimmed[idx..];
            let end = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>'))
                .unwrap_or(tail.len());
            let candidate = unescape_xml_entities(&tail[..end]);
            return validate_extracted_qr_candidate(&candidate);
        }
    }

    // 3. Rendered single-`<path>` inline QR SVG geometry.
    if let Some(decoded_res) = try_decode_svg_path_qr(trimmed) {
        let decoded = decoded_res?;
        return validate_extracted_qr_candidate(&decoded);
    }

    // 4. Scheme-free opaque RFC 4648 Base32 QR token (direct or whitespace/delimiter-separated).
    if is_opaque_qr_base32_token_shape(trimmed) {
        return validate_extracted_qr_candidate(trimmed);
    }
    for tok in trimmed.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',' | '=' | ':' | ';')
    }) {
        if is_opaque_qr_base32_token_shape(tok) {
            if let Ok(valid) = validate_extracted_qr_candidate(tok) {
                return Ok(valid);
            }
        }
    }

    Err(S3nomiError::internal(
        "Unrecognized QR payload (expected scheme-free Base32 token, s3nomi://claim/v1#, s3nomi-kit-v1:, or S3NOMI://GUARDIAN/V1/)",
    ))
}

/// Decodes a [`QrCodeMatrix`] and validates its extracted claim, setup token, or Guardian URI.
pub fn extract_payload_from_qr_matrix(
    matrix: &QrCodeMatrix,
) -> Result<Zeroizing<String>, S3nomiError> {
    let decoded = decode_qr_matrix(matrix)?;
    extract_claim_or_guardian_qr_payload(&decoded)
}

#[derive(Clone, Copy, Debug)]
struct Point2D {
    x: f64,
    y: f64,
}

#[derive(Clone, Copy, Debug)]
struct FinderCluster {
    x: f64,
    y: f64,
    unit: f64,
    votes: usize,
}

enum GridSampler {
    Affine {
        origin: Point2D,
        u: Point2D,
        v: Point2D,
    },
    Perspective([f64; 8]),
}

impl GridSampler {
    fn map_point(&self, qx: f64, qy: f64) -> Option<Point2D> {
        match *self {
            Self::Affine { origin, u, v } => Some(Point2D {
                x: origin.x + qx * u.x + qy * v.x,
                y: origin.y + qx * u.y + qy * v.y,
            }),
            Self::Perspective(h) => {
                let denom = h[6] * qx + h[7] * qy + 1.0;
                if denom.abs() < 1e-9 || !denom.is_finite() {
                    return None;
                }
                let x = (h[0] * qx + h[1] * qy + h[2]) / denom;
                let y = (h[3] * qx + h[4] * qy + h[5]) / denom;
                if x.is_finite() && y.is_finite() {
                    Some(Point2D { x, y })
                } else {
                    None
                }
            }
        }
    }
}

fn validate_qr_frame_dims(
    luma: &[u8],
    width: u32,
    height: u32,
) -> Result<(usize, usize), S3nomiError> {
    if !(MIN_QR_FRAME_DIM..=MAX_QR_FRAME_DIM).contains(&width)
        || !(MIN_QR_FRAME_DIM..=MAX_QR_FRAME_DIM).contains(&height)
    {
        return Err(S3nomiError::internal(format!(
            "QR frame dimensions ({width}x{height}) must be within {MIN_QR_FRAME_DIM}..={MAX_QR_FRAME_DIM}"
        )));
    }
    let w = width as usize;
    let h = height as usize;
    let Some(expected_len) = w.checked_mul(h) else {
        return Err(S3nomiError::internal("QR frame dimensions overflow"));
    };
    if luma.len() != expected_len {
        return Err(S3nomiError::internal(format!(
            "QR frame luma buffer length ({}) does not match {width}x{height} ({expected_len})",
            luma.len()
        )));
    }
    Ok((w, h))
}

fn try_decode_luma_orientation(
    luma: &[u8],
    w: usize,
    h: usize,
    otsu_thresh: u8,
    require_s3nomi_payload: bool,
) -> Result<Option<Zeroizing<String>>, S3nomiError> {
    let mut fallback_non_s3nomi: Option<Zeroizing<String>> = None;

    // Primary pass: local adaptive 8x8 tile thresholding (handles uneven camera lighting).
    let adaptive_grid = binarize_luma_adaptive(luma, w, h, otsu_thresh);
    match try_decode_binary_grid_inner(&adaptive_grid, w, h, require_s3nomi_payload) {
        GridDecodeOutcome::DecodedS3nomi(payload) => return Ok(Some(payload)),
        GridDecodeOutcome::DecodedAny(raw) => {
            if fallback_non_s3nomi.is_none() {
                fallback_non_s3nomi = Some(raw);
            }
        }
        GridDecodeOutcome::NoQr => {}
    }

    // Fallback pass: global Otsu binarization handles edge-case ultra-small or extreme-scale frames.
    let otsu_grid = binarize_luma_global(luma, otsu_thresh);
    match try_decode_binary_grid_inner(&otsu_grid, w, h, require_s3nomi_payload) {
        GridDecodeOutcome::DecodedS3nomi(payload) => return Ok(Some(payload)),
        GridDecodeOutcome::DecodedAny(raw) => {
            if fallback_non_s3nomi.is_none() {
                fallback_non_s3nomi = Some(raw);
            }
        }
        GridDecodeOutcome::NoQr => {}
    }

    Ok(fallback_non_s3nomi)
}

/// Attempts to decode any Reed-Solomon-verified QR code (normal or dark-mode inverted) from an
/// 8-bit grayscale camera frame inside `Zeroizing` memory.
///
/// Returns `Err` ONLY on invalid frame dimensions or buffer length mismatch; returns `Ok(None)`
/// when no valid QR code is detected in this video frame, and `Ok(Some(payload))` when a QR code
/// decoded cleanly (even if its payload is non-`s3nomi`, so callers can reject invalid QR codes
/// explicitly without mistaking them for empty frames).
pub fn try_decode_qr_from_grayscale_frame(
    luma: &[u8],
    width: u32,
    height: u32,
) -> Result<Option<Zeroizing<String>>, S3nomiError> {
    let (w, h) = validate_qr_frame_dims(luma, width, height)?;
    let (otsu_thresh, min_luma, max_luma) = compute_otsu_threshold(luma);
    if max_luma.saturating_sub(min_luma) < 8 {
        return Ok(None);
    }

    let mut non_s3nomi_fallback: Option<Zeroizing<String>> = None;
    if let Some(payload) = try_decode_luma_orientation(luma, w, h, otsu_thresh, false)? {
        if extract_claim_or_guardian_qr_payload(&payload).is_ok() {
            return Ok(Some(payload));
        }
        non_s3nomi_fallback = Some(payload);
    }

    // Dark-mode inverted-contrast retry (`255 - px`) inside `Zeroizing` memory.
    // Even if normal polarity matched a non-s3nomi QR, still check inverted polarity in case a
    // dark-mode s3nomi QR shares the camera frame.
    let inverted = Zeroizing::new(
        luma.iter()
            .map(|&px| 255u8.wrapping_sub(px))
            .collect::<Vec<_>>(),
    );
    let (inv_otsu, _, _) = compute_otsu_threshold(&inverted);
    if let Some(inv_payload) =
        try_decode_luma_orientation(&inverted, w, h, inv_otsu, non_s3nomi_fallback.is_some())?
    {
        return Ok(Some(inv_payload));
    }
    Ok(non_s3nomi_fallback)
}

/// Decodes a `s3nomi://claim/v1#...`, `s3nomi-kit-v1:...`, `S3NOMI://GUARDIAN/V1/...`, or
/// `s3nomi://guardian/v1#...` QR code directly from an 8-bit grayscale camera frame (`luma`) inside
/// `Zeroizing` memory (`33.2.2`), retrying with inverted contrast for dark-mode displays.
pub fn decode_qr_from_grayscale_frame(
    luma: &[u8],
    width: u32,
    height: u32,
) -> Result<Zeroizing<String>, S3nomiError> {
    let (w, h) = validate_qr_frame_dims(luma, width, height)?;

    let (otsu_thresh, min_luma, max_luma) = compute_otsu_threshold(luma);
    if max_luma.saturating_sub(min_luma) < 8 {
        return Err(S3nomiError::internal(
            "QR frame does not contain enough contrast to detect modules",
        ));
    }

    if let Some(payload) = try_decode_luma_orientation(luma, w, h, otsu_thresh, true)? {
        return Ok(payload);
    }

    // Dark-mode inverted-contrast retry (`255 - px`) inside `Zeroizing` memory.
    let inverted = Zeroizing::new(
        luma.iter()
            .map(|&px| 255u8.wrapping_sub(px))
            .collect::<Vec<_>>(),
    );
    let (inv_otsu, _, _) = compute_otsu_threshold(&inverted);
    if let Some(payload) = try_decode_luma_orientation(&inverted, w, h, inv_otsu, true)? {
        return Ok(payload);
    }

    Err(S3nomiError::internal(
        "Detected QR finder patterns but failed to decode valid s3nomi Claim or Guardian payload",
    ))
}

fn compute_otsu_threshold(luma: &[u8]) -> (u8, u8, u8) {
    let mut hist = [0u64; 256];
    let mut min_val = u8::MAX;
    let mut max_val = u8::MIN;
    let mut total_sum = 0f64;
    for &px in luma {
        hist[usize::from(px)] += 1;
        min_val = min_val.min(px);
        max_val = max_val.max(px);
        total_sum += f64::from(px);
    }
    let total = luma.len() as f64;
    if total <= 0.0 {
        return (127, min_val, max_val);
    }

    let mut sum_bg = 0.0f64;
    let mut weight_bg = 0.0f64;
    let mut best_var = -1.0f64;
    let mut best_t = 127u8;
    for (t, &cnt) in hist.iter().enumerate() {
        weight_bg += cnt as f64;
        if weight_bg <= 0.0 {
            continue;
        }
        let weight_fg = total - weight_bg;
        if weight_fg <= 0.0 {
            break;
        }
        sum_bg += (t as f64) * (cnt as f64);
        let mean_bg = sum_bg / weight_bg;
        let mean_fg = (total_sum - sum_bg) / weight_fg;
        let diff = mean_bg - mean_fg;
        let between_var = weight_bg * weight_fg * diff * diff;
        if between_var > best_var {
            best_var = between_var;
            best_t = t as u8;
        }
    }
    (best_t, min_val, max_val)
}

fn binarize_luma_global(luma: &[u8], thresh: u8) -> Zeroizing<Vec<u8>> {
    let mut grid = Zeroizing::new(vec![0u8; luma.len()]);
    for (dst, &px) in grid.iter_mut().zip(luma.iter()) {
        *dst = u8::from(px < thresh);
    }
    grid
}

fn binarize_luma_adaptive(
    luma: &[u8],
    w: usize,
    h: usize,
    fallback_thresh: u8,
) -> Zeroizing<Vec<u8>> {
    const TILE: usize = 8;
    let tw = w.div_ceil(TILE);
    let th = h.div_ceil(TILE);
    let tile_count = tw.saturating_mul(th);

    let mut tile_low = vec![0u8; tile_count];
    let mut tile_high = vec![0u8; tile_count];
    let mut tile_buf = [0u8; TILE * TILE];

    for ty in 0..th {
        let y0 = ty * TILE;
        let y1 = (y0 + TILE).min(h);
        for tx in 0..tw {
            let x0 = tx * TILE;
            let x1 = (x0 + TILE).min(w);
            let mut n = 0usize;
            for y in y0..y1 {
                let row_off = y * w;
                for x in x0..x1 {
                    if n < tile_buf.len() {
                        tile_buf[n] = luma[row_off + x];
                        n += 1;
                    }
                }
            }
            if n > 0 {
                tile_buf[..n].sort_unstable();
                let lo_idx = n / 16;
                let hi_idx = (n * 15 / 16).min(n - 1);
                tile_low[ty * tw + tx] = tile_buf[lo_idx];
                tile_high[ty * tw + tx] = tile_buf[hi_idx];
            }
        }
    }
    tile_buf.zeroize();

    let mut thresh_opt = vec![None::<u8>; tile_count];
    let mut any_confident = false;
    for ty in 0..th {
        let y_min = ty.saturating_sub(2);
        let y_max = (ty + 2).min(th - 1);
        for tx in 0..tw {
            let x_min = tx.saturating_sub(2);
            let x_max = (tx + 2).min(tw - 1);
            let mut w_lo = u8::MAX;
            let mut w_hi = u8::MIN;
            for ny in y_min..=y_max {
                for nx in x_min..=x_max {
                    let idx = ny * tw + nx;
                    w_lo = w_lo.min(tile_low[idx]);
                    w_hi = w_hi.max(tile_high[idx]);
                }
            }
            if w_hi.saturating_sub(w_lo) >= 24 {
                let mid = ((u16::from(w_lo) + u16::from(w_hi)) / 2) as u8;
                thresh_opt[ty * tw + tx] = Some(mid);
                any_confident = true;
            }
        }
    }

    let mut tile_thresh = vec![fallback_thresh; tile_count];
    if any_confident {
        let mut dist = vec![u32::MAX / 4; tile_count];
        for i in 0..tile_count {
            if let Some(t) = thresh_opt[i] {
                tile_thresh[i] = t;
                dist[i] = 0;
            }
        }
        // Two-pass Chamfer propagation distributes active QR edge thresholds into flat quiet zones
        // and large solid finder cores without drifting toward bright/dark page backgrounds.
        for _ in 0..2 {
            for ty in 0..th {
                for tx in 0..tw {
                    let idx = ty * tw + tx;
                    let mut best_d = dist[idx];
                    let mut best_t = tile_thresh[idx];
                    if tx > 0 && dist[idx - 1] + 1 < best_d {
                        best_d = dist[idx - 1] + 1;
                        best_t = tile_thresh[idx - 1];
                    }
                    if ty > 0 && dist[idx - tw] + 1 < best_d {
                        best_d = dist[idx - tw] + 1;
                        best_t = tile_thresh[idx - tw];
                    }
                    dist[idx] = best_d;
                    tile_thresh[idx] = best_t;
                }
            }
            for ty in (0..th).rev() {
                for tx in (0..tw).rev() {
                    let idx = ty * tw + tx;
                    let mut best_d = dist[idx];
                    let mut best_t = tile_thresh[idx];
                    if tx + 1 < tw && dist[idx + 1] + 1 < best_d {
                        best_d = dist[idx + 1] + 1;
                        best_t = tile_thresh[idx + 1];
                    }
                    if ty + 1 < th && dist[idx + tw] + 1 < best_d {
                        best_d = dist[idx + tw] + 1;
                        best_t = tile_thresh[idx + tw];
                    }
                    dist[idx] = best_d;
                    tile_thresh[idx] = best_t;
                }
            }
        }
    }

    let mut smooth_thresh = vec![fallback_thresh; tile_count];
    for ty in 0..th {
        let y_min = ty.saturating_sub(1);
        let y_max = (ty + 1).min(th - 1);
        for tx in 0..tw {
            let x_min = tx.saturating_sub(1);
            let x_max = (tx + 1).min(tw - 1);
            let mut sum = 0u32;
            let mut cnt = 0u32;
            for ny in y_min..=y_max {
                for nx in x_min..=x_max {
                    sum += u32::from(tile_thresh[ny * tw + nx]);
                    cnt += 1;
                }
            }
            if let Some(avg) = sum.checked_div(cnt) {
                smooth_thresh[ty * tw + tx] = avg as u8;
            }
        }
    }

    let mut grid = Zeroizing::new(vec![0u8; w * h]);
    for y in 0..h {
        let ty = y / TILE;
        let row_off = y * w;
        for x in 0..w {
            let tx = x / TILE;
            let thresh = smooth_thresh[ty * tw + tx];
            grid[row_off + x] = u8::from(luma[row_off + x] < thresh);
        }
    }
    grid
}

#[derive(Clone, Copy)]
struct BinaryGrid<'a> {
    data: &'a [u8],
    w: usize,
    h: usize,
}

impl<'a> BinaryGrid<'a> {
    #[inline]
    fn is_dark(&self, x: isize, y: isize) -> Option<bool> {
        if x < 0 || y < 0 {
            return None;
        }
        let ux = x as usize;
        let uy = y as usize;
        if ux >= self.w || uy >= self.h {
            return None;
        }
        Some(self.data[uy * self.w + ux] == 1)
    }
}

fn check_finder_ratios(counts: &[usize; 5]) -> Option<f64> {
    let total: usize = counts.iter().sum();
    if total < 7 || counts.contains(&0) {
        return None;
    }
    let unit = (total as f64) / 7.0;
    let max_var = (unit * 0.55).max(0.55);
    if (counts[0] as f64 - unit).abs() < max_var
        && (counts[1] as f64 - unit).abs() < max_var
        && (counts[2] as f64 - 3.0 * unit).abs() < 3.0 * max_var
        && (counts[3] as f64 - unit).abs() < max_var
        && (counts[4] as f64 - unit).abs() < max_var
    {
        Some(unit)
    } else {
        None
    }
}

/// Walks a 1D ray (`(dx, dy)`) across `(start_x, start_y)` verifying the `1:1:3:1:1` finder profile
/// and returning `(center_x, center_y, unit)`.
fn cross_check_finder_ray(
    bgrid: BinaryGrid<'_>,
    start_x: isize,
    start_y: isize,
    dx: isize,
    dy: isize,
    max_center_half: usize,
) -> Option<(f64, f64, f64)> {
    if bgrid.is_dark(start_x, start_y) != Some(true) {
        return None;
    }
    let mut c = [0usize; 5];
    let step_limit = max_center_half.saturating_mul(6).max(16);

    // Walk backward from start.
    let mut bx = start_x;
    let mut by = start_y;
    let mut steps = 0usize;
    while steps < step_limit && bgrid.is_dark(bx, by) == Some(true) {
        c[2] += 1;
        bx -= dx;
        by -= dy;
        steps += 1;
    }
    if c[2] == 0 {
        return None;
    }
    while steps < step_limit && bgrid.is_dark(bx, by) == Some(false) {
        c[1] += 1;
        bx -= dx;
        by -= dy;
        steps += 1;
    }
    while steps < step_limit && bgrid.is_dark(bx, by) == Some(true) {
        c[0] += 1;
        bx -= dx;
        by -= dy;
        steps += 1;
    }

    // Walk forward from start + (dx, dy).
    let mut fx = start_x + dx;
    let mut fy = start_y + dy;
    let mut fwd_steps = 0usize;
    while fwd_steps < step_limit && bgrid.is_dark(fx, fy) == Some(true) {
        c[2] += 1;
        fx += dx;
        fy += dy;
        fwd_steps += 1;
    }
    while fwd_steps < step_limit && bgrid.is_dark(fx, fy) == Some(false) {
        c[3] += 1;
        fx += dx;
        fy += dy;
        fwd_steps += 1;
    }
    while fwd_steps < step_limit && bgrid.is_dark(fx, fy) == Some(true) {
        c[4] += 1;
        fx += dx;
        fy += dy;
        fwd_steps += 1;
    }

    let unit = check_finder_ratios(&c)?;
    let offset_from_end = (c[4] + c[3]) as f64 + (c[2] as f64) * 0.5;
    let cx = (fx as f64) - (dx as f64) * offset_from_end;
    let cy = (fy as f64) - (dy as f64) * offset_from_end;
    Some((cx, cy, unit))
}

fn verify_and_record_finder_candidate(
    bgrid: BinaryGrid<'_>,
    x_end: usize,
    y: usize,
    h_counts: &[usize; 5],
    clusters: &mut Vec<FinderCluster>,
) {
    let Some(h_unit) = check_finder_ratios(h_counts) else {
        return;
    };
    let cx_init = (x_end as f64) - (h_counts[4] + h_counts[3]) as f64 - (h_counts[2] as f64) * 0.5;
    let ix = cx_init.floor() as isize;
    let iy = y as isize;
    let max_half = h_counts[2].max(3);

    let Some((_, cy_vert, v_unit)) = cross_check_finder_ray(bgrid, ix, iy, 0, 1, max_half) else {
        return;
    };
    if (v_unit - h_unit).abs() > h_unit.max(v_unit) * 0.55 {
        return;
    }
    let iy_refined = cy_vert.floor() as isize;
    let Some((cx_ref, _, h_unit_ref)) =
        cross_check_finder_ray(bgrid, ix, iy_refined, 1, 0, max_half)
    else {
        return;
    };
    let ix_refined = cx_ref.floor() as isize;

    let diag_ok = cross_check_finder_ray(bgrid, ix_refined, iy_refined, 1, 1, max_half)
        .or_else(|| cross_check_finder_ray(bgrid, ix_refined, iy_refined, 1, -1, max_half))
        .is_some_and(|(_, _, d_unit)| {
            let max_d = h_unit_ref.max(d_unit);
            (d_unit - h_unit_ref).abs() <= max_d * 0.65
        });
    if !diag_ok {
        return;
    }

    let avg_unit = (h_unit_ref + v_unit) * 0.5;
    for cl in clusters.iter_mut() {
        let thresh = cl.unit.max(avg_unit) * 2.5;
        if (cl.x - cx_ref).abs() <= thresh
            && (cl.y - cy_vert).abs() <= thresh
            && (cl.unit - avg_unit).abs() <= cl.unit.max(avg_unit) * 0.55
        {
            let n = cl.votes as f64;
            cl.x = (cl.x * n + cx_ref) / (n + 1.0);
            cl.y = (cl.y * n + cy_vert) / (n + 1.0);
            cl.unit = (cl.unit * n + avg_unit) / (n + 1.0);
            cl.votes += 1;
            return;
        }
    }
    clusters.push(FinderCluster {
        x: cx_ref,
        y: cy_vert,
        unit: avg_unit,
        votes: 1,
    });
}

fn detect_finder_clusters(bgrid: BinaryGrid<'_>) -> Vec<FinderCluster> {
    let mut clusters = Vec::new();
    for y in 0..bgrid.h {
        let row_off = y * bgrid.w;
        let mut counts = [0usize; 5];
        let mut state = 0usize;
        for x in 0..bgrid.w {
            let is_dark = bgrid.data[row_off + x] == 1;
            if is_dark {
                if !state.is_multiple_of(2) {
                    state += 1;
                }
                counts[state] += 1;
            } else if state.is_multiple_of(2) {
                if state == 4 {
                    verify_and_record_finder_candidate(bgrid, x, y, &counts, &mut clusters);
                    counts[0] = counts[2];
                    counts[1] = counts[3];
                    counts[2] = counts[4];
                    counts[3] = 1;
                    counts[4] = 0;
                    state = 3;
                } else if state == 0 && counts[0] == 0 {
                    // Skip leading light quiet-zone modules.
                } else {
                    state += 1;
                    counts[state] += 1;
                }
            } else {
                counts[state] += 1;
            }
        }
        if state == 4 {
            verify_and_record_finder_candidate(bgrid, bgrid.w, y, &counts, &mut clusters);
        }
    }
    clusters.sort_by_key(|b| std::cmp::Reverse(b.votes));
    clusters
}

fn dist2(a: Point2D, b: Point2D) -> f64 {
    let dx = a.x - b.x;
    let dy = a.y - b.y;
    dx * dx + dy * dy
}

/// Assigns `(TL, TR, BL)` from three candidate finder centers via longest-side hypotenuse and
/// positive 2D cross-product orientation `(TR - TL) x (BL - TL) > 0`.
fn order_finder_triple(
    a: FinderCluster,
    b: FinderCluster,
    c: FinderCluster,
) -> Option<(Point2D, Point2D, Point2D, f64)> {
    let pa = Point2D { x: a.x, y: a.y };
    let pb = Point2D { x: b.x, y: b.y };
    let pc = Point2D { x: c.x, y: c.y };
    let dab = dist2(pa, pb);
    let dbc = dist2(pb, pc);
    let dac = dist2(pa, pc);

    let (tl, cand1, cand2) = if dbc >= dab && dbc >= dac {
        (pa, pb, pc)
    } else if dac >= dab && dac >= dbc {
        (pb, pa, pc)
    } else {
        (pc, pa, pb)
    };

    let v1x = cand1.x - tl.x;
    let v1y = cand1.y - tl.y;
    let v2x = cand2.x - tl.x;
    let v2y = cand2.y - tl.y;
    let cross = v1x * v2y - v1y * v2x;
    if cross.abs() < 1.0 {
        return None;
    }
    let (tr, bl) = if cross > 0.0 {
        (cand1, cand2)
    } else {
        (cand2, cand1)
    };

    let d_top = dist2(tl, tr).sqrt();
    let d_left = dist2(tl, bl).sqrt();
    if d_top < 7.0 || d_left < 7.0 {
        return None;
    }
    let ratio = d_top / d_left;
    if !(0.45..=2.2).contains(&ratio) {
        return None;
    }
    let cos_angle =
        ((tr.x - tl.x) * (bl.x - tl.x) + (tr.y - tl.y) * (bl.y - tl.y)) / (d_top * d_left);
    if cos_angle.abs() > 0.65 {
        return None;
    }

    let avg_unit = (a.unit + b.unit + c.unit) / 3.0;
    let min_u = a.unit.min(b.unit).min(c.unit);
    let max_u = a.unit.max(b.unit).max(c.unit);
    if max_u > min_u * 2.0 || d_top < 10.0 * avg_unit || d_left < 10.0 * avg_unit {
        return None;
    }
    Some((tl, tr, bl, avg_unit))
}

fn check_111_white_black_white(c0: usize, c1: usize, c2: usize, est_unit: f64) -> bool {
    if c0 == 0 || c1 == 0 || c2 == 0 {
        return false;
    }
    let local_unit = ((c0 + c1 + c2) as f64) / 3.0;
    if (local_unit - est_unit).abs() > est_unit * 0.65 {
        return false;
    }
    let max_var = (local_unit * 0.6).max(0.6);
    (c0 as f64 - local_unit).abs() <= max_var
        && (c1 as f64 - local_unit).abs() <= max_var
        && (c2 as f64 - local_unit).abs() <= max_var
}

fn has_concentric_5x5_alignment_corners(
    bgrid: BinaryGrid<'_>,
    cx: f64,
    cy: f64,
    unit: f64,
) -> bool {
    for &(sx, sy) in &[(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
        let inner_x = (cx + sx * unit).floor() as isize;
        let inner_y = (cy + sy * unit).floor() as isize;
        let outer_x = (cx + sx * 2.0 * unit).floor() as isize;
        let outer_y = (cy + sy * 2.0 * unit).floor() as isize;
        if bgrid.is_dark(inner_x, inner_y) != Some(false) {
            return false;
        }
        if bgrid.is_dark(outer_x, outer_y) != Some(true) {
            return false;
        }
    }
    true
}

fn find_alignment_pattern_candidates(
    bgrid: BinaryGrid<'_>,
    pred: Point2D,
    est_unit: f64,
    qr_size: usize,
) -> Vec<Point2D> {
    let radius = ((qr_size as f64) * 0.25 * est_unit).max(est_unit * 6.0);
    let x_min = (pred.x - radius).floor().max(0.0) as usize;
    let x_max = (pred.x + radius)
        .ceil()
        .min((bgrid.w.saturating_sub(1)) as f64) as usize;
    let y_min = (pred.y - radius).floor().max(0.0) as usize;
    let y_max = (pred.y + radius)
        .ceil()
        .min((bgrid.h.saturating_sub(1)) as f64) as usize;
    if x_min >= x_max || y_min >= y_max {
        return Vec::new();
    }

    let mut found: Vec<(f64, Point2D)> = Vec::new();
    let step_limit = ((est_unit * 2.5).ceil() as usize).max(4);
    for y in y_min..=y_max {
        let row_off = y * bgrid.w;
        // Scan for `dark -> light(c0) -> dark(c1) -> light(c2) -> dark` inside search window.
        let mut x = x_min;
        while x <= x_max {
            if bgrid.data[row_off + x] == 0 {
                let mut c0 = 0usize;
                let xs0 = x;
                while x <= x_max && bgrid.data[row_off + x] == 0 && c0 < step_limit {
                    c0 += 1;
                    x += 1;
                }
                let has_left_dark = xs0 > 0 && bgrid.data[row_off + xs0 - 1] == 1;
                if has_left_dark && c0 > 0 && x <= x_max && bgrid.data[row_off + x] == 1 {
                    let mut c1 = 0usize;
                    while x <= x_max && bgrid.data[row_off + x] == 1 && c1 < step_limit {
                        c1 += 1;
                        x += 1;
                    }
                    if c1 > 0 && x <= x_max && bgrid.data[row_off + x] == 0 {
                        let mut c2 = 0usize;
                        let mut x2 = x;
                        while x2 <= x_max && bgrid.data[row_off + x2] == 0 && c2 < step_limit {
                            c2 += 1;
                            x2 += 1;
                        }
                        let has_right_dark = x2 < bgrid.w && bgrid.data[row_off + x2] == 1;
                        if has_right_dark && check_111_white_black_white(c0, c1, c2, est_unit) {
                            let local_u = ((c0 + c1 + c2) as f64) / 3.0;
                            let cx = (xs0 + c0) as f64 + (c1 as f64) * 0.5;
                            let ix = cx.floor() as isize;
                            if let Some(cy) = vertical_alignment_center(
                                bgrid, ix, y as isize, est_unit, step_limit,
                            ) {
                                if has_concentric_5x5_alignment_corners(bgrid, cx, cy, local_u) {
                                    let cand = Point2D { x: cx, y: cy };
                                    let d = dist2(cand, pred);
                                    if !found
                                        .iter()
                                        .any(|(_, p)| dist2(*p, cand) < local_u * local_u * 4.0)
                                    {
                                        found.push((d, cand));
                                    }
                                }
                            }
                        }
                    }
                }
            } else {
                x += 1;
            }
        }
    }
    found.sort_by(|a, b| a.0.total_cmp(&b.0));
    found.into_iter().take(4).map(|(_, p)| p).collect()
}

fn vertical_alignment_center(
    bgrid: BinaryGrid<'_>,
    x: isize,
    start_y: isize,
    est_unit: f64,
    step_limit: usize,
) -> Option<f64> {
    if bgrid.is_dark(x, start_y) != Some(true) {
        return None;
    }
    let mut c1 = 0usize;
    let mut ty = start_y;
    while c1 < step_limit && bgrid.is_dark(x, ty) == Some(true) {
        c1 += 1;
        ty -= 1;
    }
    let mut c0 = 0usize;
    while c0 < step_limit && bgrid.is_dark(x, ty) == Some(false) {
        c0 += 1;
        ty -= 1;
    }
    if bgrid.is_dark(x, ty) != Some(true) {
        return None;
    }

    let mut by = start_y + 1;
    while c1 < step_limit && bgrid.is_dark(x, by) == Some(true) {
        c1 += 1;
        by += 1;
    }
    let center_end = by;
    let mut c2 = 0usize;
    while c2 < step_limit && bgrid.is_dark(x, by) == Some(false) {
        c2 += 1;
        by += 1;
    }
    if bgrid.is_dark(x, by) != Some(true) {
        return None;
    }
    if !check_111_white_black_white(c0, c1, c2, est_unit) {
        return None;
    }
    Some((center_end as f64) - (c1 as f64) * 0.5)
}

fn solve_homography_4pt(src: [Point2D; 4], dst: [Point2D; 4]) -> Option<[f64; 8]> {
    let mut mat = [[0.0f64; 9]; 8];
    for i in 0..4 {
        let sx = src[i].x;
        let sy = src[i].y;
        let dx = dst[i].x;
        let dy = dst[i].y;
        let r0 = i * 2;
        mat[r0] = [sx, sy, 1.0, 0.0, 0.0, 0.0, -sx * dx, -sy * dx, dx];
        let r1 = r0 + 1;
        mat[r1] = [0.0, 0.0, 0.0, sx, sy, 1.0, -sx * dy, -sy * dy, dy];
    }

    for col in 0..8 {
        let mut pivot_row = col;
        let mut max_val = mat[col][col].abs();
        for (r, row) in mat.iter().enumerate().skip(col + 1) {
            let cand = row[col].abs();
            if cand > max_val {
                max_val = cand;
                pivot_row = r;
            }
        }
        if max_val < 1e-12 || !max_val.is_finite() {
            return None;
        }
        if pivot_row != col {
            mat.swap(col, pivot_row);
        }
        let inv = 1.0 / mat[col][col];
        for entry in &mut mat[col][col..9] {
            *entry *= inv;
        }
        let mut pivot_tail = [0.0f64; 9];
        pivot_tail[col..9].copy_from_slice(&mat[col][col..9]);
        for (r, row) in mat.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let factor = row[col];
            if factor == 0.0 {
                continue;
            }
            for (dst_cell, src_cell) in row[col..9].iter_mut().zip(&pivot_tail[col..9]) {
                *dst_cell -= factor * *src_cell;
            }
        }
    }

    let mut out = [0.0f64; 8];
    for i in 0..8 {
        if !mat[i][8].is_finite() {
            return None;
        }
        out[i] = mat[i][8];
    }
    Some(out)
}

fn sample_qr_matrix_from_grid(
    bgrid: BinaryGrid<'_>,
    version: u8,
    sampler: &GridSampler,
    pitch: f64,
) -> Option<QrCodeMatrix> {
    let size = 17usize + 4usize * usize::from(version);
    let total_mods = size.checked_mul(size)?;
    let mut modules = vec![false; total_mods];
    let use_majority = pitch >= 3.0;
    let delta = if use_majority {
        (pitch * 0.18).min(1.5)
    } else {
        0.0
    };

    for r in 0..size {
        let qy = (r as f64) + 0.5;
        for c in 0..size {
            let qx = (c as f64) + 0.5;
            let pt = sampler.map_point(qx, qy)?;
            if pt.x < 0.0 || pt.y < 0.0 || pt.x >= (bgrid.w as f64) || pt.y >= (bgrid.h as f64) {
                return None;
            }
            let is_dark = if use_majority {
                let offsets = [
                    (0.0, 0.0),
                    (-delta, 0.0),
                    (delta, 0.0),
                    (0.0, -delta),
                    (0.0, delta),
                ];
                let mut dark_votes = 0usize;
                let mut valid_samples = 0usize;
                for (ox, oy) in offsets {
                    let sx = (pt.x + ox - 0.5).round() as isize;
                    let sy = (pt.y + oy - 0.5).round() as isize;
                    if let Some(d) = bgrid.is_dark(sx, sy) {
                        valid_samples += 1;
                        if d {
                            dark_votes += 1;
                        }
                    }
                }
                valid_samples > 0 && dark_votes * 2 > valid_samples
            } else {
                let sx = (pt.x - 0.5).round() as isize;
                let sy = (pt.y - 0.5).round() as isize;
                bgrid.is_dark(sx, sy)?
            };
            modules[r * size + c] = is_dark;
        }
    }

    Some(QrCodeMatrix {
        version,
        size,
        mask_id: 0,
        modules,
    })
}

enum GridDecodeOutcome {
    NoQr,
    DecodedAny(Zeroizing<String>),
    DecodedS3nomi(Zeroizing<String>),
}

fn try_decode_sampled_matrix(
    bgrid: BinaryGrid<'_>,
    version: u8,
    sampler: &GridSampler,
    pitch: f64,
    require_s3nomi_payload: bool,
) -> GridDecodeOutcome {
    let Some(mut matrix) = sample_qr_matrix_from_grid(bgrid, version, sampler, pitch) else {
        return GridDecodeOutcome::NoQr;
    };
    let decoded_res = decode_qr_matrix(&matrix);
    matrix.modules.zeroize();
    let Ok(decoded) = decoded_res else {
        return GridDecodeOutcome::NoQr;
    };
    match extract_claim_or_guardian_qr_payload(&decoded) {
        Ok(valid) => GridDecodeOutcome::DecodedS3nomi(valid),
        Err(_) if !require_s3nomi_payload => GridDecodeOutcome::DecodedAny(decoded),
        Err(_) => GridDecodeOutcome::NoQr,
    }
}

fn try_decode_triple_version(
    bgrid: BinaryGrid<'_>,
    tl: Point2D,
    tr: Point2D,
    bl: Point2D,
    avg_unit: f64,
    version: u8,
    require_s3nomi_payload: bool,
) -> GridDecodeOutcome {
    let size = 17usize + 4usize * usize::from(version);
    let span = (size - 7) as f64;
    let u = Point2D {
        x: (tr.x - tl.x) / span,
        y: (tr.y - tl.y) / span,
    };
    let v = Point2D {
        x: (bl.x - tl.x) / span,
        y: (bl.y - tl.y) / span,
    };
    let pitch = ((u.x * u.x + u.y * u.y).sqrt() + (v.x * v.x + v.y * v.y).sqrt()) * 0.5;
    let origin = Point2D {
        x: tl.x - 3.5 * u.x - 3.5 * v.x,
        y: tl.y - 3.5 * u.y - 3.5 * v.y,
    };
    let mut fallback_any: Option<Zeroizing<String>> = None;

    if version >= 2 {
        let align_offset = (size - 10) as f64;
        let pred_align = Point2D {
            x: tl.x + align_offset * u.x + align_offset * v.x,
            y: tl.y + align_offset * u.y + align_offset * v.y,
        };
        let align_coord = (size as f64) - 6.5;
        let src = [
            Point2D { x: 3.5, y: 3.5 },
            Point2D {
                x: (size as f64) - 3.5,
                y: 3.5,
            },
            Point2D {
                x: 3.5,
                y: (size as f64) - 3.5,
            },
            Point2D {
                x: align_coord,
                y: align_coord,
            },
        ];
        for al in find_alignment_pattern_candidates(bgrid, pred_align, avg_unit, size) {
            if let Some(h_mat) = solve_homography_4pt(src, [tl, tr, bl, al]) {
                let sampler = GridSampler::Perspective(h_mat);
                match try_decode_sampled_matrix(
                    bgrid,
                    version,
                    &sampler,
                    pitch,
                    require_s3nomi_payload,
                ) {
                    GridDecodeOutcome::DecodedS3nomi(payload) => {
                        return GridDecodeOutcome::DecodedS3nomi(payload);
                    }
                    GridDecodeOutcome::DecodedAny(raw) => {
                        if fallback_any.is_none() {
                            fallback_any = Some(raw);
                        }
                    }
                    GridDecodeOutcome::NoQr => {}
                }
            }
        }
    }

    let affine = GridSampler::Affine { origin, u, v };
    match try_decode_sampled_matrix(bgrid, version, &affine, pitch, require_s3nomi_payload) {
        GridDecodeOutcome::DecodedS3nomi(payload) => GridDecodeOutcome::DecodedS3nomi(payload),
        GridDecodeOutcome::DecodedAny(raw) => {
            GridDecodeOutcome::DecodedAny(fallback_any.unwrap_or(raw))
        }
        GridDecodeOutcome::NoQr => match fallback_any {
            Some(raw) => GridDecodeOutcome::DecodedAny(raw),
            None => GridDecodeOutcome::NoQr,
        },
    }
}

fn try_decode_binary_grid_inner(
    grid: &[u8],
    w: usize,
    h: usize,
    require_s3nomi_payload: bool,
) -> GridDecodeOutcome {
    let bgrid = BinaryGrid { data: grid, w, h };
    let clusters = detect_finder_clusters(bgrid);
    if clusters.len() < 3 {
        return GridDecodeOutcome::NoQr;
    }

    let limit = clusters.len().min(10);
    let mut ranked_triples: Vec<(f64, Point2D, Point2D, Point2D, f64)> = Vec::new();
    for i in 0..limit {
        for j in (i + 1)..limit {
            for k in (j + 1)..limit {
                if let Some((tl, tr, bl, avg_unit)) =
                    order_finder_triple(clusters[i], clusters[j], clusters[k])
                {
                    let d_top = dist2(tl, tr).sqrt();
                    let d_left = dist2(tl, bl).sqrt();
                    let aspect_err = (d_top - d_left).abs() / d_top.max(d_left);
                    let cos_angle = (((tr.x - tl.x) * (bl.x - tl.x)
                        + (tr.y - tl.y) * (bl.y - tl.y))
                        / (d_top * d_left))
                        .abs();
                    let vote_bonus =
                        (clusters[i].votes + clusters[j].votes + clusters[k].votes) as f64 * 0.05;
                    let score = vote_bonus - aspect_err * 4.0 - cos_angle * 4.0;
                    ranked_triples.push((score, tl, tr, bl, avg_unit));
                }
            }
        }
    }
    ranked_triples.sort_by(|a, b| b.0.total_cmp(&a.0));

    let mut fallback_any: Option<Zeroizing<String>> = None;
    for (idx, (_, tl, tr, bl, avg_unit)) in ranked_triples.into_iter().take(6).enumerate() {
        let d_top = dist2(tl, tr).sqrt();
        let d_left = dist2(tl, bl).sqrt();
        let est_size = ((d_top + d_left) * 0.5) / avg_unit + 7.0;
        let est_v = (((est_size - 17.0) / 4.0).round() as isize).clamp(1, 20) as u8;

        let mut versions = Vec::with_capacity(20);
        for delta in [0isize, -1, 1, -2, 2] {
            let v_cand = isize::from(est_v) + delta;
            if (1..=20).contains(&v_cand) {
                let vu = v_cand as u8;
                if !versions.contains(&vu) {
                    versions.push(vu);
                }
            }
        }
        if idx == 0 {
            for vu in 1..=20u8 {
                if !versions.contains(&vu) {
                    versions.push(vu);
                }
            }
        }

        for version in versions {
            match try_decode_triple_version(
                bgrid,
                tl,
                tr,
                bl,
                avg_unit,
                version,
                require_s3nomi_payload,
            ) {
                GridDecodeOutcome::DecodedS3nomi(payload) => {
                    return GridDecodeOutcome::DecodedS3nomi(payload);
                }
                GridDecodeOutcome::DecodedAny(raw) => {
                    if fallback_any.is_none() {
                        fallback_any = Some(raw);
                    }
                }
                GridDecodeOutcome::NoQr => {}
            }
        }
    }

    match fallback_any {
        Some(raw) => GridDecodeOutcome::DecodedAny(raw),
        None => GridDecodeOutcome::NoQr,
    }
}
