use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use zeroize::Zeroizing;

include!(concat!(env!("OUT_DIR"), "/vault_data.rs"));

fn vault_master_key() -> Zeroizing<[u8; 32]> {
    Zeroizing::new(*obfstr::obfbytes!(b"S3NOMI_DRM_PROTECTED_VAULT_KEY__"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultFileMetadata {
    pub path: String,
    pub category: String,
    pub summary: String,
    pub line_count: usize,
    pub original_size: usize,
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

fn decrypt_vault_entry_bytes(path: &str, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let master_key = vault_master_key();
    let mut hasher = blake3::Hasher::new_keyed(&master_key);
    hasher.update(b"s3nomi-drm-vault-aead-v1:");
    hasher.update(path.as_bytes());
    let mut xof = hasher.finalize_xof();
    let mut key_and_nonce = Zeroizing::new([0u8; 44]);
    xof.fill(&mut *key_and_nonce);

    let key = Key::from_slice(&key_and_nonce[..32]);
    let nonce = Nonce::from_slice(&key_and_nonce[32..44]);
    let cipher = ChaCha20Poly1305::new(key);
    let decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: path.as_bytes(),
            },
        )
        .map_err(|_| format!("Vault integrity verification failed for: {}", path))?;

    Ok(Zeroizing::new(decrypted))
}

pub fn decrypt_vault_file(path: &str) -> Result<Zeroizing<String>, String> {
    let normalized = crate::s3_utils::normalize_object_key(path);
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
        .ok_or_else(|| format!("File not found in S3nomi DRM vault: {}", path))?;

    let mut decrypted_bytes = decrypt_vault_entry_bytes(entry.path, entry.ciphertext)?;

    std::str::from_utf8(&decrypted_bytes)
        .map_err(|e| format!("Corrupt UTF-8 in decrypted vault file: {}", e))?;
    let raw_vec = std::mem::take(&mut *decrypted_bytes);
    let text = String::from_utf8(raw_vec)
        .map_err(|e| format!("Corrupt UTF-8 in decrypted vault file: {}", e))?;

    Ok(Zeroizing::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_vault_files_contains_s3nomi_source_and_tests() {
        let list = list_vault_files();
        assert!(!list.is_empty(), "Vault must contain files");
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
        for entry in &list {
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
        assert!(
            content.contains("pub mod gateway;"),
            "Decrypted content must contain expected module declaration"
        );

        // Leading slash / whitespace and unique basename resolution also succeed
        let normalized_content =
            decrypt_vault_file("  /src/lib.rs  ").expect("Failed to decrypt /src/lib.rs");
        assert_eq!(&*content, &*normalized_content);

        let basename_content =
            decrypt_vault_file("gateway.rs").expect("Failed to decrypt unique basename gateway.rs");
        assert!(basename_content.contains("use crate::"));

        // Unknown / empty paths fail cleanly
        assert!(decrypt_vault_file("").is_err());
        assert!(decrypt_vault_file("completely_unknown_file.rs").is_err());

        // Tampered ciphertext or mismatched AAD path fails ChaCha20-Poly1305 authentication
        let first_entry = &VAULT_FILES[0];
        let mut tampered = first_entry.ciphertext.to_vec();
        tampered[0] ^= 0x01;
        assert!(decrypt_vault_entry_bytes(first_entry.path, &tampered).is_err());
        assert!(decrypt_vault_entry_bytes("wrong/aad/path.rs", first_entry.ciphertext).is_err());
    }
}
