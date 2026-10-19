use zeroize::{Zeroize, Zeroizing};

include!(concat!(env!("OUT_DIR"), "/vault_data.rs"));

const MASTER_KEY: &[u8; 32] = b"S3NOMI_DRM_PROTECTED_VAULT_KEY__";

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

pub fn decrypt_vault_file(path: &str) -> Result<Zeroizing<String>, String> {
    let normalized = path.trim().trim_start_matches('/');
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

    let mut hasher = blake3::Hasher::new_keyed(MASTER_KEY);
    hasher.update(entry.path.as_bytes());
    let mut xof = hasher.finalize_xof();

    let mut decrypted_bytes = Zeroizing::new(entry.ciphertext.to_vec());
    let mut stream_buf = [0u8; 4096];
    let mut offset = 0;
    while offset < decrypted_bytes.len() {
        let chunk_len = std::cmp::min(stream_buf.len(), decrypted_bytes.len() - offset);
        xof.fill(&mut stream_buf[..chunk_len]);
        for i in 0..chunk_len {
            decrypted_bytes[offset + i] ^= stream_buf[i];
        }
        offset += chunk_len;
    }
    stream_buf.zeroize();

    std::str::from_utf8(&decrypted_bytes)
        .map_err(|e| format!("Corrupt UTF-8 in decrypted vault file: {}", e))?;
    let raw_vec = std::mem::take(&mut *decrypted_bytes);
    // Safety: UTF-8 validity was verified on `decrypted_bytes` immediately above.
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
    }
}
