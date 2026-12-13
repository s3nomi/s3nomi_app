//! Post-quantum 256-bit CSPRNG passphrase generator and conservative offline
//! Grover entropy estimator (`37.2`).
//!
//! All passphrase intermediate buffers are wrapped in [`zeroize::Zeroizing`] and
//! wiped immediately on drop. Non-empty passphrases are never trimmed.

use zeroize::Zeroizing;

use crate::errors::S3nomiError;

/// Unambiguous Crockford Base32 alphabet (`0-9`, `A-Z` omitting `I`, `L`, `O`, `U`).
const CROCKFORD_BASE32_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Number of Base32 symbols required to encode 256 bits (`52 * 5 = 260 >= 256`).
pub const QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS: usize = 52;

/// Visual grouping size (`XXXX-XXXX-...`).
pub const QUANTUM_SAFE_PASSPHRASE_GROUP_LEN: usize = 4;

/// Total formatted ASCII length (`13 * 4 + 12 hyphens = 64`).
pub const QUANTUM_SAFE_PASSPHRASE_FORMATTED_LEN: usize = 64;

/// Upper bound on characters analyzed by [`estimate_passphrase_pq_bits`] for
/// bounded $O(1)$ sub-millisecond evaluation even on oversized inputs.
const MAX_ANALYZED_PASSPHRASE_CHARS: usize = 4096;

/// Conservative upper ceiling on reported post-quantum Grover security bits.
const MAX_CONSERVATIVE_PQ_BITS: u32 = 256;

/// Post-quantum Grover resistance tier for a vault passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropyPqMarginTier {
    Below80Bits,
    Moderate80To127Bits,
    QuantumSafe128Plus,
}

/// Estimated classical and post-quantum (Grover $\mathcal{O}(2^{H/2})$) security
/// margin for a candidate vault passphrase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropyPqMargin {
    pub classical_bits: u32,
    pub grover_pq_bits: u32,
    pub tier: EntropyPqMarginTier,
}

#[inline]
const fn classify_pq_tier(grover_pq_bits: u32) -> EntropyPqMarginTier {
    if grover_pq_bits < 80 {
        EntropyPqMarginTier::Below80Bits
    } else if grover_pq_bits < 128 {
        EntropyPqMarginTier::Moderate80To127Bits
    } else {
        EntropyPqMarginTier::QuantumSafe128Plus
    }
}

#[inline]
fn crockford_decode_byte(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(10 + (b - b'A')),
        b'J' | b'K' => Some(18 + (b - b'J')),
        b'M' | b'N' => Some(20 + (b - b'M')),
        b'P'..=b'T' => Some(22 + (b - b'P')),
        b'V'..=b'Z' => Some(27 + (b - b'V')),
        _ => None,
    }
}

/// Generates a 256-bit cryptographically random vault passphrase formatted as
/// 52 unambiguous Crockford Base32 characters in 13 hyphen-separated 4-char
/// blocks (`XXXX-XXXX-...`).
///
/// The encoding is a strict injective bijection over `[u8; 32]`, preserving the
/// full 256 bits of CSPRNG source entropy (`>= 128`-bit Grover PQ margin).
pub fn generate_quantum_safe_passphrase() -> Result<Zeroizing<String>, S3nomiError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    if let Err(e) = getrandom::getrandom(&mut *raw) {
        return Err(S3nomiError::internal(format!(
            "Failed to generate CSPRNG quantum-safe passphrase: {e}"
        )));
    }
    Ok(encode_canonical_quantum_safe_passphrase(&raw))
}

/// Losslessly encodes 256 bits (`[u8; 32]`) as 52 grouped Crockford Base32 symbols.
pub(crate) fn encode_canonical_quantum_safe_passphrase(raw: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(
        QUANTUM_SAFE_PASSPHRASE_FORMATTED_LEN,
    ));
    for sym_idx in 0..QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS {
        if sym_idx > 0 && sym_idx % QUANTUM_SAFE_PASSPHRASE_GROUP_LEN == 0 {
            out.push('-');
        }
        let bit_pos = sym_idx * 5;
        let byte_idx = bit_pos >> 3;
        let bit_in_byte = bit_pos & 7;
        let b0 = raw[byte_idx] as u16;
        let b1 = if byte_idx + 1 < raw.len() {
            raw[byte_idx + 1] as u16
        } else {
            0
        };
        let window = (b0 << 8) | b1;
        let shift = 11 - bit_in_byte;
        let code_idx = ((window >> shift) & 0x1F) as usize;
        out.push(CROCKFORD_BASE32_ALPHABET[code_idx] as char);
    }
    out
}

/// Losslessly decodes a canonical grouped 52-char Crockford Base32 passphrase back
/// into the underlying 32 bytes, verifying exact formatting and zero padding bits.
#[cfg(test)]
pub(crate) fn decode_canonical_quantum_safe_passphrase(
    passphrase: &str,
) -> Option<Zeroizing<[u8; 32]>> {
    let syms = extract_canonical_base32_indices(passphrase)?;
    let mut raw = Zeroizing::new([0u8; 32]);
    for (sym_idx, &val) in syms.iter().enumerate() {
        let bit_pos = sym_idx * 5;
        let byte_idx = bit_pos >> 3;
        let bit_in_byte = bit_pos & 7;
        let aligned = (val as u16) << (11 - bit_in_byte);
        raw[byte_idx] |= (aligned >> 8) as u8;
        if byte_idx + 1 < raw.len() {
            raw[byte_idx + 1] |= (aligned & 0xFF) as u8;
        }
    }
    Some(raw)
}

fn extract_canonical_base32_indices(passphrase: &str) -> Option<Zeroizing<[u8; 52]>> {
    let bytes = passphrase.as_bytes();
    if bytes.len() != QUANTUM_SAFE_PASSPHRASE_FORMATTED_LEN {
        return None;
    }
    let mut syms = Zeroizing::new([0u8; QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS]);
    let mut sym_pos = 0usize;
    for (i, &b) in bytes.iter().enumerate() {
        if i % (QUANTUM_SAFE_PASSPHRASE_GROUP_LEN + 1) == QUANTUM_SAFE_PASSPHRASE_GROUP_LEN {
            if b != b'-' {
                return None;
            }
        } else {
            let val = crockford_decode_byte(b)?;
            if sym_pos >= QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS {
                return None;
            }
            syms[sym_pos] = val;
            sym_pos += 1;
        }
    }
    if sym_pos != QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS {
        return None;
    }
    // 256 = 51 * 5 + 1, so the 52nd symbol carries 1 payload bit in bit 4 and 4 zero pad bits.
    if (syms[51] & 0x0F) != 0 {
        return None;
    }
    Some(syms)
}

fn is_non_degenerate_canonical_base32_256(passphrase: &str) -> bool {
    let Some(syms) = extract_canonical_base32_indices(passphrase) else {
        return false;
    };

    let mut counts = [0u32; 32];
    for &s in syms.iter() {
        counts[s as usize] += 1;
    }

    let mut unique_syms = 0usize;
    let mut max_freq = 0u32;
    let mut h1 = 0.0f64;
    let total = QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS as f64;
    for &cnt in &counts {
        if cnt > 0 {
            unique_syms += 1;
            if cnt > max_freq {
                max_freq = cnt;
            }
            let p = (cnt as f64) / total;
            h1 -= p * p.log2();
        }
    }
    if unique_syms < 16 || max_freq > 12 || h1 < 3.5 {
        return false;
    }

    // Check run lengths, bigram coverage, and mod-32 transition step diversity.
    let mut seen_bigrams = [false; 1024];
    let mut unique_bigrams = 0usize;
    let mut seen_steps = [false; 32];
    let mut unique_steps = 0usize;
    let mut cur_run = 1usize;
    let mut max_run = 1usize;

    for i in 1..QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS {
        let prev = syms[i - 1] as usize;
        let curr = syms[i] as usize;
        if curr == prev {
            cur_run += 1;
            if cur_run > max_run {
                max_run = cur_run;
            }
        } else {
            cur_run = 1;
        }
        let bg_idx = (prev << 5) | curr;
        if !seen_bigrams[bg_idx] {
            seen_bigrams[bg_idx] = true;
            unique_bigrams += 1;
        }
        let step = (curr + 32 - prev) & 31;
        if !seen_steps[step] {
            seen_steps[step] = true;
            unique_steps += 1;
        }
    }
    if max_run > 6 || unique_bigrams < 36 || unique_steps < 10 {
        return false;
    }

    // Reject periodic repeats (e.g., repeating 4..16 symbol motifs).
    for period in 1..=16usize {
        let mut matches = 0usize;
        for i in period..QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS {
            if syms[i] == syms[i - period] {
                matches += 1;
            }
        }
        if matches * 5 >= (QUANTUM_SAFE_PASSPHRASE_BASE32_CHARS - period) * 3 {
            return false;
        }
    }

    true
}

/// Estimates classical and post-quantum Grover security bits conservatively.
///
/// Only empty or whitespace-only passphrases (rejected by vault key derivation)
/// return `0` bits; non-empty passphrases are **never** trimmed and preserve
/// leading/trailing whitespace verbatim.
pub fn estimate_passphrase_pq_bits(passphrase: &str) -> EntropyPqMargin {
    if passphrase.trim().is_empty() {
        return EntropyPqMargin {
            classical_bits: 0,
            grover_pq_bits: 0,
            tier: EntropyPqMarginTier::Below80Bits,
        };
    }

    if is_non_degenerate_canonical_base32_256(passphrase) {
        return EntropyPqMargin {
            classical_bits: 256,
            grover_pq_bits: 128,
            tier: EntropyPqMarginTier::QuantumSafe128Plus,
        };
    }

    let codes = Zeroizing::new(
        passphrase
            .chars()
            .take(MAX_ANALYZED_PASSPHRASE_CHARS)
            .map(|c| c as u32)
            .collect::<Vec<u32>>(),
    );
    let n = codes.len();
    if n == 0 {
        return EntropyPqMargin {
            classical_bits: 0,
            grover_pq_bits: 0,
            tier: EntropyPqMarginTier::Below80Bits,
        };
    }

    // Sort a zeroizable copy of code points to compute unique count, empirical
    // Shannon entropy, and character-class diversity in one contiguous pass.
    let mut sorted_codes = Zeroizing::new(codes.to_vec());
    sorted_codes.sort_unstable();

    let mut unique_chars = 0usize;
    let mut h1 = 0.0f64;
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_ws = false;
    let mut unique_ascii_syms = 0usize;
    let mut unique_non_ascii = 0usize;
    let mut all_lower_hex = n >= 8;
    let mut all_upper_hex = n >= 8;

    let n_f64 = n as f64;
    let mut idx = 0usize;
    while idx < n {
        let code = sorted_codes[idx];
        let mut run_end = idx + 1;
        while run_end < n && sorted_codes[run_end] == code {
            run_end += 1;
        }
        let cnt = (run_end - idx) as f64;
        unique_chars += 1;
        let p = cnt / n_f64;
        h1 -= p * p.log2();

        if let Some(ch) = char::from_u32(code) {
            if !matches!(ch, '0'..='9' | 'a'..='f') {
                all_lower_hex = false;
            }
            if !matches!(ch, '0'..='9' | 'A'..='F') {
                all_upper_hex = false;
            }
            if ch.is_ascii_lowercase() {
                has_lower = true;
            } else if ch.is_ascii_uppercase() {
                has_upper = true;
            } else if ch.is_ascii_digit() {
                has_digit = true;
            } else if ch.is_whitespace() {
                has_ws = true;
            } else if ch.is_ascii() {
                unique_ascii_syms += 1;
            } else {
                unique_non_ascii += 1;
            }
        }
        idx = run_end;
    }

    let pool: usize = if all_lower_hex || all_upper_hex {
        16
    } else {
        let mut p = 0usize;
        if has_lower {
            p += 26;
        }
        if has_upper {
            p += 26;
        }
        if has_digit {
            p += 10;
        }
        if has_ws {
            p += 2;
        }
        p += match unique_ascii_syms {
            0 => 0,
            1 => 4,
            2..=3 => 12,
            _ => 32,
        };
        p += match unique_non_ascii {
            0 => 0,
            1 => 6,
            2..=3 => 16,
            _ => 64,
        };
        p.max(unique_chars)
    };

    let pool_bits_per_char = if pool > 1 { (pool as f64).log2() } else { 0.0 };

    // Count distinct adjacent bigrams over zeroizable u64 pairs.
    let unique_bigrams = if n >= 2 {
        let mut bigrams = Zeroizing::new(Vec::with_capacity(n - 1));
        for i in 0..(n - 1) {
            bigrams.push(((codes[i] as u64) << 32) | (codes[i + 1] as u64));
        }
        bigrams.sort_unstable();
        bigrams.dedup();
        bigrams.len()
    } else {
        0
    };

    // Discount repeated runs and constant-step arithmetic sequences.
    let mut eff = 1.0f64;
    let mut same_run = 1usize;
    let mut seq_run = 1usize;
    let mut pair_repeats = 0usize;
    let mut unit_steps = 0usize;
    let allowed_pairs = ((n / pool.max(2)) + 3).max(1);

    for i in 1..n {
        let d = (codes[i] as i64) - (codes[i - 1] as i64);
        if d.abs() == 1 {
            unit_steps += 1;
        }
        if d == 0 {
            same_run += 1;
            seq_run = 1;
            if same_run == 2 && pool >= 16 && unique_chars >= 6 && pair_repeats < allowed_pairs {
                pair_repeats += 1;
                eff += 1.0;
            } else {
                eff += 0.05;
            }
        } else {
            same_run = 1;
            if i >= 2 && d == ((codes[i - 1] as i64) - (codes[i - 2] as i64)) {
                seq_run += 1;
                if seq_run == 2
                    && pool >= 16
                    && unique_chars >= 6
                    && pair_repeats < allowed_pairs
                {
                    eff += 0.85;
                } else {
                    eff += 0.10;
                }
            } else {
                seq_run = 1;
                eff += 1.0;
            }
        }
    }

    if n >= 16 {
        let unit_frac = (unit_steps as f64) / ((n - 1) as f64);
        if unit_frac > 0.55 {
            eff *= (1.0 - unit_frac).max(0.15);
        }
    }

    if n >= 2 && pool > 1 {
        let p2 = (pool as f64) * (pool as f64);
        let exp_b = p2 * (1.0 - ((p2 - 1.0) / p2).powi((n - 1) as i32));
        if (unique_bigrams as f64) < exp_b * 0.75 {
            eff = eff.min((unique_bigrams as f64) * 1.15 + 2.0);
        }
    }

    let exp_u = if pool > 1 {
        let pf = pool as f64;
        pf * (1.0 - ((pf - 1.0) / pf).powi(n as i32))
    } else {
        1.0
    };
    let u_ratio = if exp_u > 0.0 {
        ((unique_chars as f64) / (exp_u * 0.72)).min(1.0)
    } else {
        0.0
    };

    let h_ratio = if n >= 16 && pool > 1 {
        let expected_h1 = (pool.min(n) as f64).log2() * 0.78;
        if expected_h1 > 0.0 {
            (h1 / expected_h1).min(1.0)
        } else {
            1.0
        }
    } else {
        1.0
    };

    let mut bits_per_char = pool_bits_per_char;
    if !has_upper
        && !has_digit
        && unique_ascii_syms <= 1
        && unique_non_ascii == 0
        && !all_lower_hex
    {
        if n >= 20 && ((unique_bigrams as f64) / ((n - 1) as f64)) < 0.85 {
            bits_per_char = bits_per_char.min(2.75);
        } else {
            bits_per_char = bits_per_char.min(4.7);
        }
    }

    let diversity_factor = (0.25 + 0.75 * u_ratio) * (0.25 + 0.75 * h_ratio);
    let max_classical = (MAX_CONSERVATIVE_PQ_BITS * 2) as f64;
    let raw_bits = (eff * bits_per_char * diversity_factor).clamp(0.0, max_classical);
    let classical_bits = raw_bits.round() as u32;
    let grover_pq_bits = classical_bits / 2;

    EntropyPqMargin {
        classical_bits,
        grover_pq_bits,
        tier: classify_pq_tier(grover_pq_bits),
    }
}
