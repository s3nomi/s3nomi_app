//! Shared zero-knowledge payload entropy, container ciphertext extraction, and magic-byte
//! inspection engine used by both `s3nomi` (`s3nomi::gateway::inspection`) and `s3nomi_app`.

pub(crate) mod tracing {
    macro_rules! info {
        ($($tt:tt)*) => {};
    }
    pub(crate) use info;
}

/// Minimal standalone mirrors of server-only `s3nomi::db` multipart summary types referenced by
/// the synced `fallback/inspection/` sources so `s3nomi_inspection` compiles 100% hermetically.
#[allow(dead_code)]
pub(crate) mod db {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ArmorPartSummary {
        pub is_part1_banner: bool,
        pub is_pgp: Option<bool>,
        pub saw_end_footer: bool,
        pub exit_quad_len: u8,
        pub candidate_phase_blocks_ok: [bool; 4],
        pub candidate_phase_decoded_bytes: [u64; 4],
        pub pinned_phase: Option<u8>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct MultipartPartInspectionSummary {
        pub total_bytes: u64,
        pub total_counts: Vec<u64>,
        pub min_full_window_entropy_micro: u64,
        pub rem_window_len: usize,
        pub rem_ascii_only: bool,
        pub rem_window_counts: Vec<u64>,
        pub leading_sample: Vec<u8>,
        pub trailing_sample: Vec<u8>,
        pub streamed_unencrypted_format: Option<String>,
        pub streamed_is_encrypted_blob: bool,
        pub streamed_tail_ok: bool,
        pub binary_container_tail_entropy_ok: bool,
        pub starts_with_pdf_magic: bool,
        pub pdf_head_stream_dominance_ok: bool,
        pub pdf_tail_eof_clean: bool,
        pub armor_part1_prefix_ok: bool,
        pub armor_cont_any_ok: bool,
        pub had_block_violation: bool,
        pub block_violation_format: Option<String>,
        pub armor_part_summary: Option<ArmorPartSummary>,
        pub pdf_xmp_bytes: u64,
        pub pdf_xref_stream_bytes: u64,
        pub pdf_low_entropy_string_bytes: u64,
        pub pdf_started_in_cipher_stream: bool,
        pub pdf_ended_in_cipher_stream: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct MultipartPartRecord {
        pub upload_id: String,
        pub part_number: i64,
        pub part_path: String,
        pub etag: String,
        pub size_bytes: i64,
        pub created_at: String,
        pub sort_timestamp_ns: u64,
        pub inspection_summary: Option<MultipartPartInspectionSummary>,
    }
}

include!(concat!(env!("OUT_DIR"), "/inspection.rs"));

/// Maximum number of leading bytes inspected for magic headers and Shannon entropy,
/// matching `s3nomi::gateway::MAX_INSPECTION_BYTES` (`HEAD_INSPECTION_BYTES` = 256 KiB).
pub const MAX_INSPECTION_BYTES: usize = 262_144;

/// Default s3nomi gateway Shannon entropy threshold (in bits/byte) for payloads >= 8 KiB.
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
pub fn has_unencrypted_magic_header(slice: &[u8], entropy: f64, effective_threshold: f64) -> bool {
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

fn evaluate_slice_security_status(
    slice: &[u8],
    precomputed_entropy: Option<f64>,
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
    let entropy = precomputed_entropy.unwrap_or_else(|| {
        if let Some(ref payload) = extracted_payload {
            calculate_entropy_slice(payload)
        } else if bytes.len() < 768 {
            calculate_entropy_slice(bytes)
        } else {
            calculate_entropy_slice(&bytes[512..])
        }
    });

    // 1. Magic byte & `mimetype` detection on outer slice and extracted container payload
    if let Some(format_name) = detect_unencrypted_format_slice(bytes, entropy, effective_threshold)
    {
        return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
    }
    if let Some(ref payload) = extracted_payload
        && let Some(format_name) =
            detect_unencrypted_format_slice(payload, entropy, effective_threshold)
    {
        return PayloadSecurityStatus::UnencryptedPlaintext(format_name);
    }

    // 1b. Small buffers (< 256 bytes) composed entirely of printable ASCII / whitespace are plaintext
    let ascii_check_slice = extracted_payload.as_deref().unwrap_or(bytes);
    if ascii_check_slice.len() < 256
        && ascii_check_slice
            .iter()
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
    {
        return PayloadSecurityStatus::LowEntropyUnencrypted;
    }

    // 1c. Guard the 512-byte non-container header skip (`bytes.len() >= 768`) against plaintext smuggling
    if extracted_payload.is_none() && bytes.len() >= 768 {
        let prefix = &bytes[..512];
        let prefix_is_plaintext_text = !prefix.starts_with(b"Salted__")
            && !has_whatwg_binary_bytes(prefix)
            && std::str::from_utf8(prefix).is_ok();
        let prefix_dominates_small_buf =
            bytes.len() < 2_048 && calculate_entropy_slice(prefix) < 5.0;
        if prefix_is_plaintext_text || prefix_dominates_small_buf {
            return PayloadSecurityStatus::LowEntropyUnencrypted;
        }
    }

    if entropy >= effective_threshold {
        PayloadSecurityStatus::EncryptedBlob
    } else {
        PayloadSecurityStatus::LowEntropyUnencrypted
    }
}

/// Evaluates a byte slice using a pre-computed `entropy` value against `entropy_threshold`.
#[inline]
pub fn check_slice_security_status_for_entropy(
    slice: &[u8],
    entropy: f64,
    entropy_threshold: f64,
) -> PayloadSecurityStatus {
    evaluate_slice_security_status(slice, Some(entropy), entropy_threshold)
}

/// Evaluates a byte slice (capped at [`MAX_INSPECTION_BYTES`]) using magic-byte detection and
/// Shannon entropy to classify payload encryption status, matching `check_payload_security_status`.
#[inline]
pub fn check_slice_security_status(slice: &[u8], entropy_threshold: f64) -> PayloadSecurityStatus {
    evaluate_slice_security_status(slice, None, entropy_threshold)
}

/// Returns `true` if `slice` satisfies s3nomi's zero-knowledge encryption and entropy inspection rules.
#[inline]
pub fn is_slice_entropy_valid(slice: &[u8]) -> bool {
    matches!(
        check_slice_security_status(slice, DEFAULT_ENTROPY_THRESHOLD),
        PayloadSecurityStatus::EncryptedBlob
    )
}

/// Returns `true` if `slice` satisfies s3nomi's zero-knowledge encryption and entropy inspection rules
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

    fn resolve_s3nomi_root(override_val: Option<&str>, manifest_dir: &Path) -> std::path::PathBuf {
        override_val
            .filter(|s| !s.trim().is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| manifest_dir.join("../../../s3nomi"))
    }

    #[test]
    fn test_resolve_s3nomi_root_honors_nonempty_override() {
        let manifest_dir = Path::new("/workspace/rust/s3nomi_inspection");
        assert_eq!(
            resolve_s3nomi_root(None, manifest_dir),
            manifest_dir.join("../../../s3nomi")
        );
        assert_eq!(
            resolve_s3nomi_root(Some(""), manifest_dir),
            manifest_dir.join("../../../s3nomi")
        );
        assert_eq!(
            resolve_s3nomi_root(Some("   \t"), manifest_dir),
            manifest_dir.join("../../../s3nomi")
        );
        assert_eq!(
            resolve_s3nomi_root(Some("/nonexistent/s3nomi"), manifest_dir),
            std::path::PathBuf::from("/nonexistent/s3nomi")
        );
    }

    #[test]
    fn test_committed_fallback_mirror_is_complete_and_legacy_free() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(
            !manifest_dir.join("fallback/inspection.rs").exists(),
            "legacy single-file fallback/inspection.rs must be removed in favor of fallback/inspection/"
        );

        let fallback_inspection_dir = manifest_dir.join("fallback/inspection");
        let fallback_mimetype_dir = manifest_dir.join("fallback/mimetype");
        assert!(
            fallback_inspection_dir.join("mod.rs").is_file(),
            "committed fallback/inspection/mod.rs must exist for standalone builds"
        );
        assert!(
            fallback_mimetype_dir.join("mime.rs").is_file(),
            "committed fallback/mimetype/mime.rs must exist for standalone builds"
        );

        let mut fallback_inspection_files = std::collections::BTreeMap::new();
        collect_relative_rs_files(
            &fallback_inspection_dir,
            &fallback_inspection_dir,
            &mut fallback_inspection_files,
        );
        assert!(
            !fallback_inspection_files.is_empty(),
            "fallback/inspection must contain mirrored Rust source files"
        );

        let mut fallback_mimetype_files = std::collections::BTreeMap::new();
        collect_relative_rs_files(
            &fallback_mimetype_dir,
            &fallback_mimetype_dir,
            &mut fallback_mimetype_files,
        );
        assert!(
            !fallback_mimetype_files.is_empty(),
            "fallback/mimetype must contain mirrored Rust source files"
        );

        let verify_upstream = std::env::var("S3NOMI_VERIFY_UPSTREAM_SYNC")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
        if verify_upstream {
            let s3nomi_root =
                resolve_s3nomi_root(std::env::var("S3NOMI_DIR").ok().as_deref(), manifest_dir);
            let s3nomi_inspection_dir = s3nomi_root.join("src/gateway/inspection");
            let mut live_files = std::collections::BTreeMap::new();
            collect_relative_rs_files(
                &s3nomi_inspection_dir,
                &s3nomi_inspection_dir,
                &mut live_files,
            );
            assert_eq!(
                live_files.keys().collect::<Vec<_>>(),
                fallback_inspection_files.keys().collect::<Vec<_>>(),
                "fallback/inspection file tree must match s3nomi/src/gateway/inspection \
                 (run ./tool/sync_inspection_fallback.sh)"
            );
            for (rel_path, live_src) in &live_files {
                let fallback_src = &fallback_inspection_files[rel_path];
                assert_eq!(
                    live_src, fallback_src,
                    "fallback/inspection/{rel_path} must stay in sync with s3nomi/src/gateway/inspection/{rel_path} \
                     (run ./tool/sync_inspection_fallback.sh)"
                );
            }

            let s3nomi_mimetype_dir = s3nomi_root.join("patches/mimetype/src");
            let mut live_mime_files = std::collections::BTreeMap::new();
            collect_relative_rs_files(
                &s3nomi_mimetype_dir,
                &s3nomi_mimetype_dir,
                &mut live_mime_files,
            );
            assert_eq!(
                live_mime_files.keys().collect::<Vec<_>>(),
                fallback_mimetype_files.keys().collect::<Vec<_>>(),
                "fallback/mimetype file tree must match s3nomi/patches/mimetype/src \
                 (run ./tool/sync_inspection_fallback.sh)"
            );
            for (rel_path, live_src) in &live_mime_files {
                let fallback_src = &fallback_mimetype_files[rel_path];
                assert_eq!(
                    live_src, fallback_src,
                    "fallback/mimetype/{rel_path} must stay in sync with s3nomi/patches/mimetype/src/{rel_path}"
                );
            }
        }
    }

    fn make_pseudo_ciphertext(len: usize) -> Vec<u8> {
        let mut cipher = Vec::with_capacity(len);
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for i in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            cipher.push(((state as usize).wrapping_add(i * 131) & 0xFF) as u8);
        }
        cipher
    }

    fn assert_buffer_and_slice_parity(sample: &[u8]) {
        let mut buf = InspectionBuffer::new();
        buf.extend_from_slice(&sample[..sample.len().min(MAX_INSPECTION_BYTES)]);
        assert_eq!(
            calculate_content_entropy(&buf),
            compute_slice_entropy(sample),
            "Entropy mismatch on len={}",
            sample.len()
        );
        let buf_status = check_payload_security_status(&buf, DEFAULT_ENTROPY_THRESHOLD);
        let slice_status = check_slice_security_status(sample, DEFAULT_ENTROPY_THRESHOLD);
        let pre_ent = compute_slice_entropy(sample);
        let pre_status =
            check_slice_security_status_for_entropy(sample, pre_ent, DEFAULT_ENTROPY_THRESHOLD);
        assert_eq!(
            buf_status,
            slice_status,
            "Status mismatch on len={}",
            sample.len()
        );
        assert_eq!(
            buf_status,
            pre_status,
            "Precomputed-entropy status mismatch on len={}",
            sample.len()
        );
    }

    #[test]
    fn test_slice_and_buffer_inspection_equivalence() {
        let cipher = make_pseudo_ciphertext(1024);
        assert_buffer_and_slice_parity(&cipher);
        assert!(is_slice_entropy_valid(&cipher));

        // 1. 512-byte ASCII plaintext smuggling prefix + high-entropy tail (>= 768 bytes) -> rejected!
        let mut smuggled_ascii = vec![b'A'; 512];
        smuggled_ascii.extend_from_slice(&make_pseudo_ciphertext(4096));
        assert_buffer_and_slice_parity(&smuggled_ascii);
        assert_eq!(
            check_slice_security_status(&smuggled_ascii, DEFAULT_ENTROPY_THRESHOLD),
            PayloadSecurityStatus::LowEntropyUnencrypted
        );

        // 2. < 2048-byte buffer with low-entropy non-UTF-8 binary 512-byte prefix -> rejected!
        let mut low_ent_prefix = vec![0xFFu8; 512];
        low_ent_prefix.extend_from_slice(&make_pseudo_ciphertext(1024));
        assert_buffer_and_slice_parity(&low_ent_prefix);
        assert_eq!(
            check_slice_security_status(&low_ent_prefix, DEFAULT_ENTROPY_THRESHOLD),
            PayloadSecurityStatus::LowEntropyUnencrypted
        );

        // 3. OpenSSL `Salted__` prefix + high-entropy ciphertext -> accepted as EncryptedBlob
        let mut openssl_blob = b"Salted__".to_vec();
        openssl_blob.extend_from_slice(&make_pseudo_ciphertext(2048));
        assert_buffer_and_slice_parity(&openssl_blob);
        assert!(is_slice_entropy_valid(&openssl_blob));

        // 4. Unencrypted PDF magic header + high-entropy tail -> rejected as UnencryptedPlaintext
        let mut pdf_blob = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        pdf_blob.extend_from_slice(&make_pseudo_ciphertext(2048));
        assert_buffer_and_slice_parity(&pdf_blob);
        assert!(matches!(
            check_slice_security_status(&pdf_blob, DEFAULT_ENTROPY_THRESHOLD),
            PayloadSecurityStatus::UnencryptedPlaintext("PDF Document")
        ));

        // 5. Valid `age` header wrapping unencrypted PDF magic + high-entropy tail -> rejected via
        //    inner `extracted_payload` format re-inspection (`lib.rs:119-124`)
        let age_header = b"age-encryption.org/v1\n-> X25519 abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ==\n--- 0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n";
        let mut age_wrapped_pdf = age_header.to_vec();
        age_wrapped_pdf.extend_from_slice(&pdf_blob);
        assert!(extract_encrypted_container_payload(&age_wrapped_pdf).is_some());
        assert_buffer_and_slice_parity(&age_wrapped_pdf);
        assert!(matches!(
            check_slice_security_status(&age_wrapped_pdf, DEFAULT_ENTROPY_THRESHOLD),
            PayloadSecurityStatus::UnencryptedPlaintext("PDF Document")
        ));

        // effective_entropy_threshold_with_cap caps the < 256 branch at entropy_threshold
        assert_eq!(effective_entropy_threshold_with_cap(128, 3.0), 3.0);

        // Multi-chunk slice (> MAX_INSPECTION_BYTES) caps inspection to MAX_INSPECTION_BYTES
        let mut large_slice = cipher.repeat(300); // 307_200 bytes > 262_144
        large_slice.extend_from_slice(b"{\"unencrypted_tail_after_256k\": true}");
        let mut large_buf = InspectionBuffer::new();
        large_buf.extend_from_slice(&large_slice[..MAX_INSPECTION_BYTES]);
        let ent = calculate_content_entropy(&large_buf);
        let thr = effective_entropy_threshold(MAX_INSPECTION_BYTES - 512);
        assert_eq!(
            detect_unencrypted_format(&large_buf, ent, thr),
            detect_unencrypted_format_slice(&large_slice, ent, thr)
        );
        assert!(!has_unencrypted_magic_header(&large_slice, ent, thr));
    }
}
