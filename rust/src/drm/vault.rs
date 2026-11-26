use crate::errors::S3nomiError;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use zeroize::Zeroizing;

include!(concat!(env!("OUT_DIR"), "/vault_data.rs"));

#[inline(never)]
fn vault_master_key() -> Zeroizing<[u8; 32]> {
    let s1 = Zeroizing::new(std::hint::black_box(vault_key_share_1()));
    let s2 = Zeroizing::new(std::hint::black_box(vault_key_share_2()));
    let s3 = Zeroizing::new(std::hint::black_box(vault_key_share_3()));
    let s4 = Zeroizing::new(std::hint::black_box(vault_key_share_4()));
    let mut key = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        key[i] = s1[i] ^ s2[i] ^ s3[i] ^ s4[i];
    }
    key
}

#[cfg(any(target_os = "linux", test))]
pub(crate) fn check_proc_status_tracer_pid(status_text: &str) -> Result<(), S3nomiError> {
    obfstr::obfstr!(let prefix = "TracerPid:";);
    for line in status_text.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let pid_str = rest.trim();
            if let Ok(pid) = pid_str.parse::<i64>() {
                if pid != 0 {
                    return Err(S3nomiError::auth_failed(
                        "DRM vault access denied: active debugger detected (TracerPid != 0)",
                    ));
                }
            }
            break;
        }
    }
    Ok(())
}

pub(crate) fn check_preload_env_vars(
    ld_preload: Option<&str>,
    dyld_insert: Option<&str>,
) -> Result<(), S3nomiError> {
    if let Some(val) = ld_preload {
        if !val.trim().is_empty() {
            return Err(S3nomiError::auth_failed(
                "DRM vault access denied: dynamic library preload hook (LD_PRELOAD) detected",
            ));
        }
    }
    if let Some(val) = dyld_insert {
        if !val.trim().is_empty() {
            return Err(S3nomiError::auth_failed(
                "DRM vault access denied: dynamic library injection hook (DYLD_INSERT_LIBRARIES) detected",
            ));
        }
    }
    Ok(())
}

pub fn verify_runtime_integrity() -> Result<(), S3nomiError> {
    let ld_preload = std::env::var(obfstr::obfstr!("LD_PRELOAD")).ok();
    let dyld_insert = std::env::var(obfstr::obfstr!("DYLD_INSERT_LIBRARIES")).ok();
    check_preload_env_vars(ld_preload.as_deref(), dyld_insert.as_deref())?;

    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string(obfstr::obfstr!("/proc/self/status")) {
            check_proc_status_tracer_pid(&status)?;
        }
    }

    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultFileMetadata {
    pub path: String,
    pub category: String,
    pub summary: String,
    pub line_count: usize,
    pub original_size: usize,
}

pub fn is_standalone_fallback_vault() -> bool {
    VAULT_IS_STANDALONE_FALLBACK
}

pub fn list_vault_files() -> Vec<VaultFileMetadata> {
    VAULT_FILES
        .iter()
        .map(|f| VaultFileMetadata {
            path: f.path.to_string(),
            category: f.category.to_string(),
            summary: f.summary.to_string(),
            line_count: f.line_count,
            original_size: f.original_size,
        })
        .collect()
}

fn decrypt_vault_entry_bytes(
    path: &str,
    nonce_bytes: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let master_key = vault_master_key();
    let mut hasher = blake3::Hasher::new_keyed(&master_key);
    hasher.update(obfstr::obfbytes!(b"s3nomi-drm-vault-aead-v2:"));
    hasher.update(nonce_bytes);
    hasher.update(path.as_bytes());
    let mut derived = hasher.finalize();
    zeroize::Zeroize::zeroize(&mut hasher);
    let file_key = Zeroizing::new(*derived.as_bytes());
    zeroize::Zeroize::zeroize(&mut derived);

    let key = Key::from_slice(&*file_key);
    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key);
    let decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: path.as_bytes(),
            },
        )
        .map_err(|_| {
            S3nomiError::aead_decryption_failed(format!(
                "Vault integrity verification failed for: {}",
                path
            ))
        })?;

    Ok(Zeroizing::new(decrypted))
}

pub fn decrypt_vault_file(path: &str) -> Result<Zeroizing<String>, S3nomiError> {
    verify_runtime_integrity()?;

    let normalized = crate::s3_utils::normalize_object_key(path.trim());
    let entry = VAULT_FILES
        .iter()
        .find(|f| f.path == normalized)
        .or_else(|| {
            if normalized.is_empty() {
                return None;
            }
            let suffix = format!("/{}", normalized);
            let mut matches = VAULT_FILES.iter().filter(|f| f.path.ends_with(&suffix));
            let first = matches.next()?;
            if matches.next().is_none() {
                Some(first)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            S3nomiError::not_found(format!("File not found in S3nomi DRM vault: {}", path))
        })?;

    let mut decrypted_bytes =
        decrypt_vault_entry_bytes(entry.path, &entry.nonce, entry.ciphertext)?;

    let raw_vec = std::mem::take(&mut *decrypted_bytes);
    match String::from_utf8(raw_vec) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(e) => {
            let err_msg = format!("Corrupt UTF-8 in decrypted vault file: {}", e.utf8_error());
            let _zeroized_bad = Zeroizing::new(e.into_bytes());
            Err(S3nomiError::internal(err_msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_list_vault_files_contains_s3nomi_source_and_tests() {
        let list = list_vault_files();
        assert!(!list.is_empty(), "Vault must contain files");
        if !is_standalone_fallback_vault() {
            assert!(
                list.iter().any(|f| f.path == "src/gateway.rs"),
                "Must contain gateway.rs"
            );
            assert!(
                list.iter().any(|f| f.path == "src/batcher.rs"),
                "Must contain batcher.rs"
            );
            assert!(
                list.iter().any(|f| f.path == "tests/integration_test.rs"),
                "Must contain integration_test.rs"
            );
            let db_entry = list
                .iter()
                .find(|f| f.path == "src/db.rs")
                .expect("Must contain src/db.rs");
            assert_eq!(
                db_entry.summary,
                "Fjall LSM-tree state database actor and metadata repository"
            );
        } else {
            assert!(
                list.iter().any(|f| f.path == "src/lib.rs"),
                "Standalone fallback vault must contain src/lib.rs"
            );
            assert!(
                list.iter().any(|f| f.path == "Cargo.toml"),
                "Standalone fallback vault must contain Cargo.toml"
            );
            assert!(
                !list.iter().any(|f| f.path.ends_with("frb_generated.rs")),
                "Standalone fallback vault must exclude generated FFI glue"
            );
            assert!(
                !list.iter().any(|f| {
                    f.path.ends_with("tests.rs")
                        || f.path.ends_with("_test.rs")
                        || f.path.ends_with("_tests.rs")
                        || f.path.starts_with("tests/")
                        || f.path.starts_with("benches/")
                        || f.path.starts_with("src/test_support/")
                        || f.path.contains("/tests/")
                }),
                "Standalone fallback vault must exclude test and benchmark files so test edits do not retrigger build.rs"
            );
        }
        let total_slice_bytes: usize = VAULT_FILES.iter().map(|f| f.ciphertext.len()).sum();
        assert_eq!(
            VAULT_CIPHERTEXT_BLOB.len(),
            total_slice_bytes,
            "Binary vault blob length must exactly match the sum of all per-file ciphertext slices"
        );
        for entry in &list {
            assert!(
                !entry.path.starts_with("patches/")
                    && !entry.path.starts_with("s3nomi_inspection/"),
                "Vault must not embed third-party patch or subcrate files: {}",
                entry.path
            );
            assert!(
                entry.path == "Cargo.toml"
                    || entry.path.starts_with("src/")
                    || entry.path.starts_with("tests/")
                    || entry.path.starts_with("benches/"),
                "Unexpected vault file path outside s3nomi source directories: {}",
                entry.path
            );
            assert!(
                !entry.summary.to_ascii_lowercase().contains("sqlite"),
                "Vault file summary for {} must not reference legacy SQLite: {}",
                entry.path,
                entry.summary
            );
        }
    }

    #[test]
    fn test_decrypt_vault_file_roundtrip() {
        let content = decrypt_vault_file("src/lib.rs").expect("Failed to decrypt src/lib.rs");
        if !is_standalone_fallback_vault() {
            assert!(
                content.contains("pub mod gateway;"),
                "Decrypted content must contain expected module declaration"
            );
        } else {
            assert!(
                content.contains("pub mod api;"),
                "Decrypted standalone fallback src/lib.rs must contain expected module declaration"
            );
        }

        // Leading slash / whitespace and unique basename resolution also succeed
        let normalized_content =
            decrypt_vault_file("  /src/lib.rs  ").expect("Failed to decrypt /src/lib.rs");
        assert_eq!(&*content, &*normalized_content);

        let lib_basename_content =
            decrypt_vault_file("lib.rs").expect("Failed to decrypt unique basename lib.rs");
        assert_eq!(&*content, &*lib_basename_content);

        if !is_standalone_fallback_vault() {
            let basename_content = decrypt_vault_file("gateway.rs")
                .expect("Failed to decrypt unique basename gateway.rs");
            assert!(basename_content.contains("use crate::"));
        } else {
            let basename_content = decrypt_vault_file("s3_utils.rs")
                .expect("Failed to decrypt unique basename s3_utils.rs");
            assert!(!basename_content.is_empty());
        }

        // Unknown / empty paths fail cleanly
        assert!(decrypt_vault_file("").is_err());
        assert!(decrypt_vault_file("completely_unknown_file.rs").is_err());

        // Tampered ciphertext, tampered per-file nonce, or mismatched AAD path fails ChaCha20-Poly1305 authentication
        let first_entry = &VAULT_FILES[0];
        let mut tampered = first_entry.ciphertext.to_vec();
        tampered[0] ^= 0x01;
        assert!(
            decrypt_vault_entry_bytes(first_entry.path, &first_entry.nonce, &tampered).is_err()
        );
        let mut wrong_nonce = first_entry.nonce;
        wrong_nonce[0] ^= 0x01;
        assert!(
            decrypt_vault_entry_bytes(first_entry.path, &wrong_nonce, first_entry.ciphertext)
                .is_err()
        );
        assert!(decrypt_vault_entry_bytes(
            "wrong/aad/path.rs",
            &first_entry.nonce,
            first_entry.ciphertext
        )
        .is_err());
    }

    #[test]
    fn test_split_xor_key_shares_and_per_file_unique_nonces() {
        let s1 = vault_key_share_1();
        let s2 = vault_key_share_2();
        let s3 = vault_key_share_3();
        let s4 = vault_key_share_4();
        let master = vault_master_key();

        assert_ne!(s1, [0u8; 32], "Share 1 must be non-zero");
        assert_ne!(s2, [0u8; 32], "Share 2 must be non-zero");
        assert_ne!(s3, [0u8; 32], "Share 3 must be non-zero");
        assert_ne!(s4, [0u8; 32], "Share 4 must be non-zero");
        assert_ne!(&*master, &[0u8; 32], "Master key must be non-zero");

        // Individual shares must be distinct from each other and from the reconstructed master key
        assert_ne!(s1, s2);
        assert_ne!(s2, s3);
        assert_ne!(s3, s4);
        assert_ne!(s1, *master);
        assert_ne!(s2, *master);
        assert_ne!(s3, *master);
        assert_ne!(s4, *master);

        // Partial 3-of-4 XOR must not reveal the master key
        let mut partial_123 = [0u8; 32];
        for i in 0..32 {
            partial_123[i] = s1[i] ^ s2[i] ^ s3[i];
        }
        assert_ne!(partial_123, *master);

        // Every vault file must have a unique, non-zero 12-byte random nonce and decrypt cleanly
        let mut nonces = HashSet::new();
        for entry in VAULT_FILES {
            assert_ne!(
                entry.nonce, [0u8; 12],
                "Per-file nonce for {} must be non-zero",
                entry.path
            );
            assert!(
                nonces.insert(entry.nonce),
                "Per-file nonce for {} must be unique across VAULT_FILES",
                entry.path
            );
            let decrypted = decrypt_vault_file(entry.path)
                .unwrap_or_else(|e| panic!("Failed to decrypt {}: {}", entry.path, e));
            assert_eq!(decrypted.len(), entry.original_size);
            assert_eq!(decrypted.lines().count(), entry.line_count);
        }
    }

    #[test]
    fn test_runtime_integrity_guards_detect_tracer_pid_and_preload_hooks() {
        assert!(verify_runtime_integrity().is_ok());

        // TracerPid checks
        assert!(check_proc_status_tracer_pid(
            "Name:\ts3nomi_app\nState:\tR (running)\nTracerPid:\t0\n"
        )
        .is_ok());
        assert!(check_proc_status_tracer_pid("Name:\ts3nomi_app\n").is_ok());

        let traced_err = check_proc_status_tracer_pid(
            "Name:\ts3nomi_app\nState:\tT (tracing stop)\nTracerPid:\t4192\n",
        )
        .expect_err("Non-zero TracerPid must be rejected");
        assert!(traced_err.contains("TracerPid != 0"));

        // LD_PRELOAD / DYLD_INSERT_LIBRARIES checks
        assert!(check_preload_env_vars(None, None).is_ok());
        assert!(check_preload_env_vars(Some(""), Some("   ")).is_ok());

        let ld_err = check_preload_env_vars(Some("/tmp/libhook.so"), None)
            .expect_err("Non-empty LD_PRELOAD must be rejected");
        assert!(ld_err.contains("LD_PRELOAD"));

        let dyld_err = check_preload_env_vars(None, Some("/tmp/libinject.dylib"))
            .expect_err("Non-empty DYLD_INSERT_LIBRARIES must be rejected");
        assert!(dyld_err.contains("DYLD_INSERT_LIBRARIES"));
    }
}
