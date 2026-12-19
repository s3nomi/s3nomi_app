//! Shannon entropy calculation, exact Q32.32 fixed-point integer entropy gating, ASCII prose-run guards, WHATWG binary sniffing, and substream plausibility checks.

use super::{InspectionBuffer, extract_encrypted_container_payload};

/// Exact Q32.32 representation of the `7.9` bits/byte minimum ciphertext threshold (`floor(7.9 * 2^32)`).
pub(crate) const TAU_7_9_Q32: u64 = 33_930_241_638;

/// Computes `floor(2^32 * log2(x))` without floating point or heap allocation using
/// bit-length normalization and 32-step Q1.63 integer mantissa squaring.
pub(crate) const fn ilog2_q32(x: u64) -> u64 {
    if x <= 1 {
        return 0;
    }
    let k = 63 - x.leading_zeros() as u64;
    if x.is_power_of_two() {
        return k << 32;
    }
    let mut y = if k >= 63 {
        x >> (k - 63)
    } else {
        x << (63 - k)
    };
    let mut frac = 0u64;
    let mut step = 0usize;
    while step < 32 {
        frac <<= 1;
        let y_sq = ((y as u128) * (y as u128)) >> 63;
        if y_sq >= (1u128 << 64) {
            frac |= 1;
            y = (y_sq >> 1) as u64;
        } else {
            y = y_sq as u64;
        }
        step += 1;
    }
    (k << 32) | frac
}

const ILOG2_Q32_LUT: [u64; 513] = {
    let mut lut = [0u64; 513];
    let mut i = 0usize;
    while i < 513 {
        lut[i] = ilog2_q32(i as u64);
        i += 1;
    }
    lut
};

#[inline(always)]
fn ilog2_q32_cached(x: u64) -> u64 {
    if (x as usize) < ILOG2_Q32_LUT.len() {
        ILOG2_Q32_LUT[x as usize]
    } else {
        ilog2_q32(x)
    }
}

/// Returns the canonical Q32.32 fixed-point Shannon entropy threshold `tau_q32(total_len)`
/// matching the 7-tier curve specified in `SPECIFICATION.md` §15.1.B.
pub(crate) const fn spec_tau_q32(total_len: usize) -> u64 {
    if total_len < 256 {
        let ilog2_len = ilog2_q32(total_len as u64);
        (ilog2_len * 82) / 100
    } else if total_len < 512 {
        28_346_784_154
    } else if total_len < 1024 {
        30_494_267_802
    } else if total_len < 2048 {
        32_212_254_720
    } else if total_len < 4096 {
        33_285_996_544
    } else if total_len < 8192 {
        33_715_493_274
    } else {
        TAU_7_9_Q32
    }
}

/// Converts a clamped `f64` entropy threshold (`0.0..=8.0`) to Q32.32 integer precision.
#[inline]
pub(crate) fn f64_threshold_to_q32(thresh: f64) -> u64 {
    if !thresh.is_finite() || thresh <= 0.0 {
        return 0;
    }
    if (thresh - 7.9).abs() <= f64::EPSILON * 8.0 {
        return TAU_7_9_Q32;
    }
    let scaled = (thresh.clamp(0.0, 8.0) * 4_294_967_296.0).floor();
    scaled as u64
}

/// Evaluates `H(counts) >= tau(eval_len)` via exact zero-allocation `u128` Q32.32 fixed-point arithmetic.
pub(crate) fn spec_entropy_passes_q32(
    counts: &[u32; 256],
    eval_len: usize,
) -> bool {
    spec_entropy_passes_q32_with_tau(counts, eval_len, TAU_7_9_Q32)
}

/// Evaluates `H(counts) >= min(tau(eval_len), tau_cap_q32)` via exact zero-allocation `u128` Q32.32 arithmetic.
pub(crate) fn spec_entropy_passes_q32_with_tau(
    counts: &[u32; 256],
    eval_len: usize,
    tau_cap_q32: u64,
) -> bool {
    if eval_len < 10 {
        return false;
    }
    let len_u64 = eval_len as u64;
    let ilog2_len = ilog2_q32_cached(len_u64);
    let tau = spec_tau_q32(eval_len).min(tau_cap_q32);
    if ilog2_len < tau {
        return false;
    }
    let mut sum_c_ilog2: u128 = 0;
    for &c in counts {
        if c > 1 {
            sum_c_ilog2 +=
                u128::from(c) * u128::from(ilog2_q32_cached(u64::from(c)));
        }
    }
    let rhs = u128::from(len_u64) * u128::from(ilog2_len - tau);
    sum_c_ilog2 <= rhs
}

/// Builds a stack-allocated 256-bin byte frequency histogram without heap allocation.
#[inline]
pub(crate) fn counts_from_slice(slice: &[u8]) -> [u32; 256] {
    let mut counts = [0u32; 256];
    for &b in slice {
        counts[b as usize] += 1;
    }
    counts
}

/// Evaluates Shannon entropy of `slice` against `spec_tau_q32(slice.len())` with zero heap allocation.
#[inline]
pub(crate) fn slice_entropy_passes_q32(slice: &[u8]) -> bool {
    if slice.len() < 10 {
        return false;
    }
    let counts = counts_from_slice(slice);
    spec_entropy_passes_q32(&counts, slice.len())
}

/// Evaluates Shannon entropy of a `u64` histogram against `spec_tau_q32(min(eval_len, usize::MAX))`.
pub(crate) fn u64_counts_entropy_passes_q32(
    counts: &[u64; 256],
    total: u64,
    tau_cap_q32: u64,
) -> bool {
    if total < 10 {
        return false;
    }
    let eval_len = total.min(usize::MAX as u64) as usize;
    let ilog2_len = ilog2_q32_cached(total);
    let tau = spec_tau_q32(eval_len).min(tau_cap_q32);
    if ilog2_len < tau {
        return false;
    }
    let mut sum_c_ilog2: u128 = 0;
    for &c in counts {
        if c > 1 {
            sum_c_ilog2 += u128::from(c) * u128::from(ilog2_q32_cached(c));
        }
    }
    let rhs = u128::from(total) * u128::from(ilog2_len - tau);
    sum_c_ilog2 <= rhs
}

/// Computes Shannon entropy from a 256-bin `u32` byte-frequency histogram.
pub(in crate::gateway::inspection) fn entropy_from_u32_counts(
    counts: &[u32; 256],
    total: usize,
) -> f64 {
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

/// Computes Shannon entropy from a 256-bin `u64` byte-frequency histogram.
pub(in crate::gateway::inspection) fn entropy_from_u64_counts(
    counts: &[u64; 256],
    total: u64,
) -> f64 {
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

/// Returns `true` if `data` contains `min_run` or more consecutive printable ASCII / whitespace bytes without binary control/NUL bytes.
pub(in crate::gateway::inspection) fn has_long_ascii_prose_run(
    data: &[u8],
    min_run: usize,
) -> bool {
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

/// Returns `true` if `data` contains `min_chars` or more consecutive UTF-16LE or UTF-16BE
/// printable-ASCII / whitespace code units (`min_chars * 2` bytes; `< 2^-223` random collision rate at `min_chars = 24`).
pub(in crate::gateway::inspection) fn has_utf16_ascii_prose_run(
    data: &[u8],
    min_chars: usize,
) -> bool {
    if min_chars == 0 {
        return true;
    }
    if data.len() < min_chars.saturating_mul(2) {
        return false;
    }
    let is_ascii_text = |b: u8| {
        b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')
    };
    for align in [0usize, 1usize] {
        let mut le_run = 0usize;
        let mut be_run = 0usize;
        for pair in data[align..].chunks_exact(2) {
            if is_ascii_text(pair[0]) && pair[1] == 0 {
                le_run += 1;
                if le_run >= min_chars {
                    return true;
                }
            } else {
                le_run = 0;
            }
            if pair[0] == 0 && is_ascii_text(pair[1]) {
                be_run += 1;
                if be_run >= min_chars {
                    return true;
                }
            } else {
                be_run = 0;
            }
        }
    }
    false
}

/// Returns `true` if `bytes` contains a contiguous valid UTF-8 text span of `min_bytes` or more
/// containing zero disallowed control characters (`c.is_control()` other than `\n`, `\r`, `\t`) and non-trivial variety (`H >= 2.5`).
pub(in crate::gateway::inspection) fn has_utf8_prose_span(
    bytes: &[u8],
    min_bytes: usize,
) -> bool {
    for chunk in bytes.utf8_chunks() {
        let valid_str = chunk.valid();
        if valid_str.len() < min_bytes {
            continue;
        }
        for span_str in valid_str
            .split(|c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            let span = span_str.as_bytes();
            if span.len() >= min_bytes && calculate_entropy_slice(span) >= 2.5 {
                return true;
            }
        }
    }
    false
}

/// Checks whether the first 3 KiB of `slice` contain control bytes classified as binary by WHATWG MIME sniffing.
pub(in crate::gateway::inspection) fn has_whatwg_binary_bytes(
    slice: &[u8],
) -> bool {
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

/// Verifies that an individual stream or archive entry claimed to be encrypted does not contain
/// plaintext or low-entropy data that could otherwise be diluted by larger high-entropy entries.
pub(in crate::gateway::inspection) fn is_plausible_encrypted_substream(
    bytes: &[u8],
) -> bool {
    if bytes.len() < 16 {
        return true;
    }
    if bytes
        .iter()
        .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return false;
    }
    if bytes.len() >= 96
        && (has_long_ascii_prose_run(bytes, 64)
            || has_utf8_prose_span(bytes, 64))
    {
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
