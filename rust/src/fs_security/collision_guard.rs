//! Unicode NFC/NFD & case-folding path collision pre-check for multi-file downloads (`42.1.5`).

use crate::errors::S3nomiError;
use std::collections::HashMap;
use std::path::Path;
use unicode_normalization::UnicodeNormalization;

fn fold_segment_unicode_case(segment: &str) -> String {
    let mut folded = String::with_capacity(segment.len());
    for ch in segment.chars() {
        match ch {
            // Unicode full CaseFolding.txt (`Status = C | F`) expansions not covered by `char::to_lowercase`.
            'ß' | 'ẞ' => folded.push_str("ss"),
            'ς' => folded.push('σ'),
            'µ' => folded.push('μ'),
            'ſ' => folded.push('s'),
            'ﬀ' => folded.push_str("ff"),
            'ﬁ' => folded.push_str("fi"),
            'ﬂ' => folded.push_str("fl"),
            'ﬃ' => folded.push_str("ffi"),
            'ﬄ' => folded.push_str("ffl"),
            'ﬅ' | 'ﬆ' => folded.push_str("st"),
            other => {
                for lower in other.to_lowercase() {
                    folded.push(lower);
                }
            }
        }
    }
    folded.nfc().collect()
}

/// Normalizes path separators (`\` -> `/`), strips empty / `.` segments, canonicalizes every
/// path component under Unicode NFC, and when `case_insensitive` is `true`, applies full Unicode
/// case-folding (`ß` -> `ss`, final sigma, accented Latin/Cyrillic/Greek, ASCII).
pub fn canonicalize_rel_path_for_collision_check(rel_path: &str, case_insensitive: bool) -> String {
    let mut segments = Vec::<String>::new();
    for raw_seg in rel_path.split(['/', '\\']) {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        let nfc_seg: String = raw_seg.nfc().collect();
        let canonical = if case_insensitive {
            fold_segment_unicode_case(&nfc_seg)
        } else {
            nfc_seg
        };
        segments.push(canonical);
    }
    segments.join("/")
}

#[cfg(unix)]
fn flip_first_cased_char(name: &str) -> Option<String> {
    let mut out = String::with_capacity(name.len());
    let mut changed = false;
    for ch in name.chars() {
        if !changed {
            let lower: String = ch.to_lowercase().collect();
            let upper: String = ch.to_uppercase().collect();
            if lower != upper {
                if ch.is_lowercase() {
                    out.push_str(&upper);
                    changed = true;
                    continue;
                } else if ch.is_uppercase() {
                    out.push_str(&lower);
                    changed = true;
                    continue;
                }
            }
        }
        out.push(ch);
    }
    if changed {
        Some(out)
    } else {
        None
    }
}

/// Returns `true` when `dir` behaves case-insensitively (`true` by default on Windows, macOS,
/// and iOS; on Unix/Linux/Android, inspects existing cased entries via `(dev, ino)` aliasing or
/// falls back to a clean ephemeral probe file when `dir` has no cased entries and is writable).
pub fn probe_directory_case_insensitive(dir: &Path) -> bool {
    if cfg!(any(windows, target_os = "macos", target_os = "ios")) {
        return true;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry_res in rd.take(128) {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let name_os = entry.file_name();
                let Some(name_str) = name_os.to_str() else {
                    continue;
                };
                let Some(flipped) = flip_first_cased_char(name_str) else {
                    continue;
                };
                let orig_path = dir.join(name_str);
                let flip_path = dir.join(&flipped);
                let Ok(orig_meta) = std::fs::symlink_metadata(&orig_path) else {
                    continue;
                };
                match std::fs::symlink_metadata(&flip_path) {
                    Ok(flip_meta) => {
                        return (orig_meta.dev(), orig_meta.ino())
                            == (flip_meta.dev(), flip_meta.ino());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
                    Err(_) => continue,
                }
            }
        }

        // No cased entries found in `dir`; attempt a brief non-destructive probe file.
        for attempt in 0u32..4 {
            let mut rand_bytes = [0u8; 4];
            if getrandom::getrandom(&mut rand_bytes).is_err() {
                rand_bytes = attempt.to_le_bytes();
            }
            let suffix = u32::from_le_bytes(rand_bytes);
            let probe_lower = dir.join(format!(
                ".s3nomi_case_probe_{}_{:08x}_a",
                std::process::id(),
                suffix
            ));
            let probe_upper = dir.join(format!(
                ".s3nomi_case_probe_{}_{:08x}_A",
                std::process::id(),
                suffix
            ));
            if std::fs::symlink_metadata(&probe_lower).is_ok()
                || std::fs::symlink_metadata(&probe_upper).is_ok()
            {
                continue;
            }
            let Ok(file) = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe_lower)
            else {
                return false;
            };
            let result = match (file.metadata(), std::fs::symlink_metadata(&probe_upper)) {
                (Ok(lm), Ok(um)) => (lm.dev(), lm.ino()) == (um.dev(), um.ino()),
                _ => false,
            };
            drop(file);
            let _ = std::fs::remove_file(&probe_lower);
            return result;
        }
        false
    }

    #[cfg(not(unix))]
    {
        let _ = dir;
        false
    }
}

/// Validates that no two relative download paths in a batch collide under Unicode NFC/NFD
/// equivalence, case-folding (when `case_insensitive` is `true`), or file-vs-directory prefix
/// aliasing, failing closed with `S3nomiError::filesystem_security` naming both colliding keys
/// before any download begins.
pub fn ensure_no_batch_download_path_collisions<I, S>(
    rel_paths: I,
    case_insensitive: bool,
) -> Result<(), S3nomiError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen_files: HashMap<String, String> = HashMap::new();
    // Maps `canonical_dir_prefix -> (raw_dir_prefix, first_orig_key)`.
    let mut seen_dirs: HashMap<String, (String, String)> = HashMap::new();

    for raw in rel_paths {
        let orig = raw.as_ref();
        let mut raw_segs = Vec::<&str>::new();
        let mut canonical_segs = Vec::<String>::new();
        for raw_seg in orig.split(['/', '\\']) {
            if raw_seg.is_empty() || raw_seg == "." {
                continue;
            }
            let canonical_seg = if case_insensitive {
                let nfc_seg: String = raw_seg.nfc().collect();
                fold_segment_unicode_case(&nfc_seg)
            } else {
                raw_seg.nfc().collect()
            };
            raw_segs.push(raw_seg);
            canonical_segs.push(canonical_seg);
        }
        if canonical_segs.is_empty() {
            continue;
        }
        let canonical = canonical_segs.join("/");

        if let Some(existing) = seen_files.get(&canonical) {
            return Err(S3nomiError::filesystem_security(format!(
                "Batch download aborted: destination path collision between '{existing}' and '{orig}' (canonical '{canonical}')"
            )));
        }
        if let Some((_, existing_child)) = seen_dirs.get(&canonical) {
            return Err(S3nomiError::filesystem_security(format!(
                "Batch download aborted: file/directory path collision between '{existing_child}' and '{orig}' (canonical '{canonical}')"
            )));
        }

        // Check if any ancestor directory of `canonical` conflicts with an already-seen file
        // or collapses two distinct parent directory names onto one case-folded directory.
        let mut prefix = String::new();
        let mut raw_prefix = String::new();
        if canonical_segs.len() > 1 {
            for idx in 0..(canonical_segs.len() - 1) {
                if idx > 0 {
                    prefix.push('/');
                    raw_prefix.push('/');
                }
                prefix.push_str(&canonical_segs[idx]);
                raw_prefix.push_str(raw_segs[idx]);
                if let Some(existing_file) = seen_files.get(&prefix) {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Batch download aborted: file/directory path collision between '{existing_file}' and '{orig}' (canonical '{prefix}')"
                    )));
                }
                if let Some((existing_raw_dir, existing_key)) = seen_dirs.get(&prefix) {
                    if existing_raw_dir != &raw_prefix {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Batch download aborted: directory case/NFC collision between '{existing_key}' and '{orig}' (canonical '{prefix}')"
                        )));
                    }
                } else {
                    seen_dirs.insert(prefix.clone(), (raw_prefix.clone(), orig.to_string()));
                }
            }
        }

        seen_files.insert(canonical, orig.to_string());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errors::S3nomiErrorCode;

    #[test]
    fn canonicalize_rel_path_normalizes_nfc_nfd_and_unicode_case_folding() {
        assert_eq!(
            canonicalize_rel_path_for_collision_check("caf\u{00e9}.txt", true),
            canonicalize_rel_path_for_collision_check("cafe\u{0301}.txt", true)
        );
        assert_eq!(
            canonicalize_rel_path_for_collision_check("caf\u{00e9}.txt", false),
            canonicalize_rel_path_for_collision_check("cafe\u{0301}.txt", false)
        );
        assert_eq!(
            canonicalize_rel_path_for_collision_check("Docs\\Straße_ﬁle.TXT", true),
            canonicalize_rel_path_for_collision_check("docs/STRASSE_file.txt", true)
        );
        // Greek & Cyrillic full lowercasing + sigma folding
        assert_eq!(
            canonicalize_rel_path_for_collision_check("ΑΒΓΣ/Привет.bin", true),
            canonicalize_rel_path_for_collision_check("αβγς/привет.bin", true)
        );
    }

    #[test]
    fn batch_collision_guard_rejects_nfc_nfd_and_case_folding_collisions_with_both_keys() {
        let nfd_err = ensure_no_batch_download_path_collisions(
            ["caf\u{00e9}.txt", "cafe\u{0301}.txt"],
            false,
        )
        .expect_err("NFC/NFD collision must be rejected even on case-sensitive paths");
        assert_eq!(nfd_err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(nfd_err.message.contains("caf\u{00e9}.txt"));
        assert!(nfd_err.message.contains("cafe\u{0301}.txt"));

        // Case-only difference allowed when destination is case-sensitive.
        ensure_no_batch_download_path_collisions(
            [
                "Report.pdf",
                "report.pdf",
                "docs/Readme.md",
                "DOCS/readme.md",
            ],
            false,
        )
        .expect("case-sensitive destination should accept case-distinct keys");

        // Case-only difference rejected on case-insensitive destination.
        let flat_case_err =
            ensure_no_batch_download_path_collisions(["Report.pdf", "report.pdf"], true)
                .expect_err("Report.pdf vs report.pdf must fail closed on case-insensitive dst");
        assert_eq!(flat_case_err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(flat_case_err.message.contains("Report.pdf"));
        assert!(flat_case_err.message.contains("report.pdf"));

        let nested_case_err =
            ensure_no_batch_download_path_collisions(["docs/Readme.md", "DOCS/readme.md"], true)
                .expect_err("nested directory case collision must fail closed");
        assert_eq!(nested_case_err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(nested_case_err.message.contains("docs/Readme.md"));
        assert!(nested_case_err.message.contains("DOCS/readme.md"));

        // File vs directory prefix collision under case-folding.
        let file_dir_err =
            ensure_no_batch_download_path_collisions(["Docs", "docs/readme.md"], true)
                .expect_err("file vs directory collision must fail closed");
        assert_eq!(file_dir_err.code, S3nomiErrorCode::FilesystemSecurity);

        // Distinct S3 parent prefixes `Docs/` vs `docs/` with distinct filenames fail closed on
        // case-insensitive destinations while identical parent casing `Docs/a.txt` + `Docs/b.txt`
        // and case-sensitive Linux both pass (1:1 parity with Dart `PathCollisionGuard`).
        let dir_case_err =
            ensure_no_batch_download_path_collisions(["Docs/a.txt", "docs/b.txt"], true)
                .expect_err("differing-case parent directory merge must fail closed");
        assert_eq!(dir_case_err.code, S3nomiErrorCode::FilesystemSecurity);
        assert!(dir_case_err.message.contains("Docs/a.txt"));
        assert!(dir_case_err.message.contains("docs/b.txt"));
        ensure_no_batch_download_path_collisions(["Docs/a.txt", "Docs/b.txt"], true)
            .expect("matching parent directory casing must succeed");
        ensure_no_batch_download_path_collisions(["Docs/a.txt", "docs/b.txt"], false)
            .expect("case-sensitive destination must allow Docs/a.txt and docs/b.txt");
    }

    #[test]
    fn probe_directory_case_sensitivity_matches_platform_filesystem() {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_case_probe_dir_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create probe dir");
        std::fs::write(dir.join("ExistingFile.txt"), b"ok").expect("write probe file");

        let is_ci = probe_directory_case_insensitive(&dir);
        if cfg!(any(windows, target_os = "macos", target_os = "ios")) {
            assert!(is_ci);
        } else if cfg!(target_os = "linux") {
            assert!(!is_ci, "standard Linux tmp/ext4 mount is case-sensitive");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_collision_guard_rejects_nfc_nfd_parent_directory_merge_regardless_of_case_sensitivity()
    {
        for case_insensitive in [false, true] {
            for pair in [
                ["caf\u{00e9}/a.txt", "cafe\u{0301}/b.txt"],
                ["cafe\u{0301}/b.txt", "caf\u{00e9}/a.txt"],
            ] {
                let err = ensure_no_batch_download_path_collisions(pair, case_insensitive)
                    .expect_err(
                        "NFC vs NFD parent directory merge must fail closed under both case modes",
                    );
                assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
                assert!(err.message.contains("directory case/NFC collision"));
                assert!(err.message.contains(pair[0]));
                assert!(err.message.contains(pair[1]));
                assert!(err.message.contains("canonical 'caf\u{00e9}'"));
            }
        }
    }

    #[test]
    fn batch_collision_guard_rejects_nested_nfc_nfd_ancestor_directory_merge() {
        for case_insensitive in [false, true] {
            let pair = ["a/caf\u{00e9}/sub/x.txt", "a/cafe\u{0301}/sub/y.txt"];
            let err = ensure_no_batch_download_path_collisions(pair, case_insensitive)
                .expect_err("nested NFC vs NFD ancestor directory merge must fail closed");
            assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
            assert!(err.message.contains("directory case/NFC collision"));
            assert!(err.message.contains(pair[0]));
            assert!(err.message.contains(pair[1]));
            assert!(err.message.contains("canonical 'a/caf\u{00e9}'"));
        }
    }

    #[test]
    fn batch_collision_guard_allows_identical_raw_nfc_or_nfd_parent_dirs_and_mixed_separators() {
        for case_insensitive in [false, true] {
            ensure_no_batch_download_path_collisions(
                ["caf\u{00e9}/a.txt", "caf\u{00e9}/b.txt"],
                case_insensitive,
            )
            .expect("identical NFC parent directories must succeed");

            ensure_no_batch_download_path_collisions(
                ["cafe\u{0301}/a.txt", "cafe\u{0301}/b.txt"],
                case_insensitive,
            )
            .expect("identical NFD parent directories must succeed");

            ensure_no_batch_download_path_collisions(
                ["caf\u{00e9}\\a.txt", "caf\u{00e9}/b.txt"],
                case_insensitive,
            )
            .expect("mixed slash and backslash separators with identical NFC parent must succeed");

            ensure_no_batch_download_path_collisions(
                ["cafe\u{0301}\\a.txt", "cafe\u{0301}/b.txt"],
                case_insensitive,
            )
            .expect("mixed slash and backslash separators with identical NFD parent must succeed");

            ensure_no_batch_download_path_collisions(
                ["a\\caf\u{00e9}\\sub/x.txt", "a/caf\u{00e9}/sub\\y.txt"],
                case_insensitive,
            )
            .expect("nested mixed separators with identical raw segments must succeed");
        }
    }
}
