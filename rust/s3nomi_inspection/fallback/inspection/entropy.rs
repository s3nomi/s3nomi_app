//! Shannon entropy calculation, ASCII prose-run guards, WHATWG binary sniffing, and substream plausibility checks.

use super::{InspectionBuffer, extract_encrypted_container_payload};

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

/// Returns `true` if `bytes` contains a contiguous valid UTF-8 text span of `min_bytes` or more
/// composed predominantly (`>= 75%` by byte length) of non-control Unicode text characters with non-trivial variety (`H >= 2.5`).
pub(in crate::gateway::inspection) fn has_utf8_prose_span(
    bytes: &[u8],
    min_bytes: usize,
) -> bool {
    for chunk in bytes.utf8_chunks() {
        let valid_str = chunk.valid();
        let valid = valid_str.as_bytes();
        if valid.len() >= min_bytes {
            let text_bytes: usize = valid_str
                .chars()
                .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
                .map(char::len_utf8)
                .sum();
            if text_bytes * 4 >= valid.len() * 3
                && calculate_entropy_slice(valid) >= 2.5
            {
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
