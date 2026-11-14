//! Shared zero-knowledge payload entropy, container ciphertext extraction, and magic-byte
//! inspection engine used by both `s3nomi` (`s3nomi::gateway::inspection`) and `s3nomi_app`.

pub(crate) mod tracing {
    macro_rules! info {
        ($($tt:tt)*) => {};
    }
    pub(crate) use info;
}

include!(concat!(env!("OUT_DIR"), "/inspection.rs"));

/// Maximum number of leading bytes inspected for magic headers and Shannon entropy,
/// matching `s3nomi::gateway::MAX_INSPECTION_BYTES` (256 KiB).
pub const MAX_INSPECTION_BYTES: usize = 262_144;

/// Default S3nomi gateway Shannon entropy threshold (in bits/byte) for payloads >= 8 KiB.
pub const DEFAULT_ENTROPY_THRESHOLD: f64 = 7.9;

/// Computes the size-scaled effective Shannon entropy threshold (in bits/byte) capped by
/// `entropy_threshold`, matching `check_payload_security_status`.
#[inline]
pub fn effective_entropy_threshold_with_cap(eval_len: usize, entropy_threshold: f64) -> f64 {
    if eval_len < 10 {
        entropy_threshold
    } else if eval_len < 256 {
        ((eval_len as f64).log2() * 0.82).min(entropy_threshold)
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
    }
}

/// Computes the size-scaled effective Shannon entropy threshold (in bits/byte) for the default
/// 7.9 bits/byte gateway requirement.
#[inline]
pub fn effective_entropy_threshold(eval_len: usize) -> f64 {
    effective_entropy_threshold_with_cap(eval_len, DEFAULT_ENTROPY_THRESHOLD)
}

/// Returns `true` if `slice` (capped at [`MAX_INSPECTION_BYTES`]) matches any known unencrypted
/// magic header or MIME format signature.
#[inline]
pub fn has_unencrypted_magic_header(
    slice: &[u8],
    entropy: f64,
    effective_threshold: f64,
) -> bool {
    let bytes = &slice[..slice.len().min(MAX_INSPECTION_BYTES)];
    detect_unencrypted_format_slice(bytes, entropy, effective_threshold).is_some()
}

/// Computes the Shannon entropy (in bits/byte) of `slice` (capped at [`MAX_INSPECTION_BYTES`]),
/// extracting inner container ciphertext when present or skipping the first 512 header bytes
/// for buffers >= 768 bytes, matching `calculate_content_entropy`.
pub fn compute_slice_entropy(slice: &[u8]) -> f64 {
    let bytes = &slice[..slice.len().min(MAX_INSPECTION_BYTES)];
    if bytes.is_empty() {
        return 0.0;
    }
    if let Some(payload) = extract_encrypted_container_payload(bytes) {
        return calculate_entropy_slice(&payload);
    }
    if bytes.len() < 768 {
        calculate_entropy_slice(bytes)
    } else {
        calculate_entropy_slice(&bytes[512..])
    }
}

/// Evaluates a byte slice using a pre-computed `entropy` value against `entropy_threshold`.
pub fn check_slice_security_status_for_entropy(
    slice: &[u8],
    entropy: f64,
    entropy_threshold: f64,
) -> PayloadSecurityStatus {
    let bytes = &slice[..slice.len().min(MAX_INSPECTION_BYTES)];
    if bytes.len() < 10 {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    let extracted_payload = extract_encrypted_container_payload(bytes);
    let eval_len = if let Some(ref payload) = extracted_payload {
        if payload.len() < 10 {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
        payload.len()
    } else if bytes.len() < 768 {
        bytes.len()
    } else {
        bytes.len() - 512
    };

    let effective_threshold = effective_entropy_threshold_with_cap(eval_len, entropy_threshold);

    if let Some(format_name) =
        detect_unencrypted_format_slice(bytes, entropy, effective_threshold)
    {
        return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
    }

    let ascii_check_slice = extracted_payload.as_deref().unwrap_or(bytes);
    if ascii_check_slice.len() < 256
        && ascii_check_slice
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    if entropy >= effective_threshold {
        PayloadSecurityStatus::EncryptedBlob
    } else {
        PayloadSecurityStatus::LowEntropyUnencrypted
    }
}

/// Evaluates a byte slice (capped at [`MAX_INSPECTION_BYTES`]) using magic-byte detection and
/// Shannon entropy to classify payload encryption status, matching `check_payload_security_status`.
pub fn check_slice_security_status(
    slice: &[u8],
    entropy_threshold: f64,
) -> PayloadSecurityStatus {
    let bytes = &slice[..slice.len().min(MAX_INSPECTION_BYTES)];
    if bytes.len() < 10 {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    let extracted_payload = extract_encrypted_container_payload(bytes);
    let eval_len = if let Some(ref payload) = extracted_payload {
        if payload.len() < 10 {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
        payload.len()
    } else if bytes.len() < 768 {
        bytes.len()
    } else {
        bytes.len() - 512
    };

    let effective_threshold = effective_entropy_threshold_with_cap(eval_len, entropy_threshold);
    let entropy = if let Some(ref payload) = extracted_payload {
        calculate_entropy_slice(payload)
    } else if bytes.len() < 768 {
        calculate_entropy_slice(bytes)
    } else {
        calculate_entropy_slice(&bytes[512..])
    };

    if let Some(format_name) =
        detect_unencrypted_format_slice(bytes, entropy, effective_threshold)
    {
        return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
    }

    let ascii_check_slice = extracted_payload.as_deref().unwrap_or(bytes);
    if ascii_check_slice.len() < 256
        && ascii_check_slice
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    if entropy >= effective_threshold {
        PayloadSecurityStatus::EncryptedBlob
    } else {
        PayloadSecurityStatus::LowEntropyUnencrypted
    }
}

/// Returns `true` if `slice` satisfies S3nomi's zero-knowledge encryption and entropy inspection rules.
#[inline]
pub fn is_slice_entropy_valid(slice: &[u8]) -> bool {
    matches!(
        check_slice_security_status(slice, DEFAULT_ENTROPY_THRESHOLD),
        PayloadSecurityStatus::EncryptedBlob
    )
}

/// Returns `true` if `slice` satisfies S3nomi's zero-knowledge encryption and entropy inspection rules
/// using a pre-computed `entropy` value.
#[inline]
pub fn is_slice_entropy_valid_for_entropy(slice: &[u8], entropy: f64) -> bool {
    matches!(
        check_slice_security_status_for_entropy(slice, entropy, DEFAULT_ENTROPY_THRESHOLD),
        PayloadSecurityStatus::EncryptedBlob
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn collect_relative_rs_files(
        dir: &Path,
        base: &Path,
        out: &mut std::collections::BTreeMap<String, String>,
    ) {
        let entries = std::fs::read_dir(dir).unwrap();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_relative_rs_files(&path, base, out);
            } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                let content = std::fs::read_to_string(&path).unwrap();
                out.insert(rel, content);
            }
        }
    }

    #[test]
    fn test_fallback_sources_match_s3nomi_gateway_inspection() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let s3nomi_inspection = manifest_dir.join("../../../s3nomi/src/gateway/inspection.rs");
        if s3nomi_inspection.is_file() {
            let live = std::fs::read_to_string(&s3nomi_inspection).unwrap();
            let fallback =
                std::fs::read_to_string(manifest_dir.join("fallback/inspection.rs")).unwrap();
            assert_eq!(
                live, fallback,
                "fallback/inspection.rs must stay in sync with s3nomi/src/gateway/inspection.rs"
            );
        }

        let s3nomi_mimetype_dir = manifest_dir.join("../../../s3nomi/patches/mimetype/src");
        let fallback_mimetype_dir = manifest_dir.join("fallback/mimetype");
        if s3nomi_mimetype_dir.is_dir() {
            let mut live_files = std::collections::BTreeMap::new();
            let mut fallback_files = std::collections::BTreeMap::new();
            collect_relative_rs_files(&s3nomi_mimetype_dir, &s3nomi_mimetype_dir, &mut live_files);
            collect_relative_rs_files(
                &fallback_mimetype_dir,
                &fallback_mimetype_dir,
                &mut fallback_files,
            );
            assert_eq!(
                live_files.keys().collect::<Vec<_>>(),
                fallback_files.keys().collect::<Vec<_>>(),
                "fallback/mimetype file tree must match s3nomi/patches/mimetype/src"
            );
            for (rel_path, live_src) in &live_files {
                let fallback_src = &fallback_files[rel_path];
                assert_eq!(
                    live_src, fallback_src,
                    "fallback/mimetype/{rel_path} must stay in sync with s3nomi/patches/mimetype/src/{rel_path}"
                );
            }
        }
    }

    #[test]
    fn test_slice_and_buffer_inspection_equivalence() {
        let mut cipher = Vec::with_capacity(1024);
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for i in 0..1024usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            cipher.push(((state as usize).wrapping_add(i * 131) & 0xFF) as u8);
        }

        let mut buf = InspectionBuffer::new();
        buf.extend_from_slice(&cipher);
        assert_eq!(
            calculate_content_entropy(&buf),
            compute_slice_entropy(&cipher)
        );
        assert_eq!(
            check_payload_security_status(&buf, DEFAULT_ENTROPY_THRESHOLD),
            check_slice_security_status(&cipher, DEFAULT_ENTROPY_THRESHOLD)
        );
        assert!(is_slice_entropy_valid(&cipher));

        // effective_entropy_threshold_with_cap caps the < 256 branch at entropy_threshold
        assert_eq!(effective_entropy_threshold_with_cap(128, 3.0), 3.0);

        // Multi-chunk slice (> MAX_INSPECTION_BYTES) caps inspection to MAX_INSPECTION_BYTES
        let mut large_slice = cipher.repeat(300); // 307_200 bytes > 262_144
        large_slice.extend_from_slice(b"{\"unencrypted_tail_after_256k\": true}");
        let mut large_buf = InspectionBuffer::new();
        large_buf.extend_from_slice(&large_slice);
        let ent = calculate_content_entropy(&large_buf);
        let thr = effective_entropy_threshold(MAX_INSPECTION_BYTES - 512);
        assert_eq!(
            detect_unencrypted_format(&large_buf, ent, thr),
            detect_unencrypted_format_slice(&large_slice, ent, thr)
        );
        assert!(!has_unencrypted_magic_header(&large_slice, ent, thr));
    }
}
