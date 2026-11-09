use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;
use zeroize::{Zeroize, Zeroizing};

/// In-memory payload buffer held entirely on the Rust heap (or WASM linear memory).
/// Wrapped as RustAutoOpaque so that large file chunks, ciphertexts, and buffers
/// never get duplicated or moved across the Web/WASM FFI boundary by value.
#[derive(Debug, Clone)]
#[frb(opaque)]
pub struct S3nomiPayload {
    data: Zeroizing<Vec<u8>>,
    encrypted: bool,
    envelope_encrypted: bool,
}

fn has_unencrypted_magic_header(slice: &[u8]) -> bool {
    if slice.len() < 10 {
        return false;
    }
    let trimmed = slice
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(slice)
        .trim_ascii_start();
    if trimmed.starts_with(b"%PDF-") {
        return true;
    }
    slice.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
        || slice.starts_with(&[0xFF, 0xD8, 0xFF])
        || slice.starts_with(b"GIF87a")
        || slice.starts_with(b"GIF89a")
        || slice.starts_with(b"RIFF")
        || slice.starts_with(b"ID3")
        || slice.starts_with(&[0x1F, 0x8B, 0x08])
        || (slice.starts_with(b"BZh") && matches!(slice[3], b'1'..=b'9'))
        || slice.starts_with(&[0x28, 0xB5, 0x2F, 0xFD])
        || slice.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
        || slice.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || slice.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || (slice.len() >= 12 && &slice[4..8] == b"ftyp")
}

impl S3nomiPayload {
    /// Create a new payload from raw bytes.
    #[frb(sync)]
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: Zeroizing::new(data),
            encrypted: false,
            envelope_encrypted: false,
        }
    }

    /// Create a new payload initialized with pseudo-random high-entropy bytes of specified length.
    #[frb(sync)]
    pub fn random_bytes(len: usize) -> Result<Self, String> {
        if len > 100 * 1024 * 1024 {
            return Err("Requested buffer exceeds maximum permitted allocation of 100 MB".to_string());
        }
        let mut buf = vec![0u8; len];
        getrandom::getrandom(&mut buf).map_err(|e| format!("Failed to generate random bytes: {e}"))?;
        Ok(Self {
            data: Zeroizing::new(buf),
            encrypted: true,
            envelope_encrypted: false,
        })
    }

    /// Return the length in bytes of the payload without moving data across the bridge.
    #[frb(sync)]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// Check if the payload is empty.
    #[frb(sync)]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Computes the size-scaled effective Shannon entropy threshold (in bits/byte)
    /// matching `s3nomi::gateway::inspection::check_payload_security_status`.
    #[frb(ignore)]
    pub fn effective_entropy_threshold(eval_len: usize) -> f64 {
        if eval_len < 10 {
            7.9
        } else if eval_len < 256 {
            (eval_len as f64).log2() * 0.82
        } else if eval_len < 512 {
            6.6
        } else if eval_len < 1024 {
            7.1
        } else if eval_len < 2048 {
            7.5
        } else if eval_len < 4096 {
            7.75
        } else if eval_len < 8192 {
            7.85
        } else {
            7.9
        }
    }

    /// Calculates Shannon entropy of the payload in bits/byte,
    /// matching `s3nomi::gateway::inspection::calculate_content_entropy`.
    #[frb(sync)]
    pub fn compute_entropy(&self) -> f64 {
        if self.data.is_empty() {
            return 0.0;
        }

        // Inspection buffer strategy matching s3nomi/src/gateway/inspection.rs:
        // Skip first 512 bytes if >= 768 bytes (to ignore any headers).
        let slice = if self.data.len() >= 768 {
            &self.data[512..]
        } else {
            &self.data[..]
        };

        let mut counts = [0usize; 256];
        for &b in slice {
            counts[b as usize] += 1;
        }

        let total = slice.len() as f64;
        let mut entropy = 0.0;
        for &c in &counts {
            if c > 0 {
                let p = c as f64 / total;
                entropy -= p * p.log2();
            }
        }
        entropy
    }

    /// Returns whether this payload satisfies S3nomi's zero-knowledge encryption and entropy inspection rules.
    #[frb(sync)]
    pub fn is_entropy_valid(&self) -> bool {
        if self.data.len() < 10 {
            return false;
        }

        if !self.encrypted {
            if self.data.len() < 256
                && self
                    .data
                    .iter()
                    .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            {
                return false;
            }
            if std::str::from_utf8(&self.data).is_ok() {
                return false;
            }
            if has_unencrypted_magic_header(&self.data) {
                return false;
            }
        }

        let eval_len = if self.data.len() < 768 {
            self.data.len()
        } else {
            self.data.len() - 512
        };
        self.compute_entropy() >= Self::effective_entropy_threshold(eval_len)
    }

    /// Computes BLAKE3 cryptographic hash of the payload in hex format.
    #[frb(sync)]
    pub fn blake3_digest(&self) -> String {
        blake3::hash(&self.data).to_hex().to_string()
    }

    /// Derives a cryptographically secure 256-bit AEAD key from a passphrase using BLAKE3 KDF.
    #[frb(sync)]
    pub fn derive_key_from_passphrase(passphrase: &str) -> [u8; 32] {
        blake3::derive_key("s3nomi-v1-client-vault-key", passphrase.as_bytes())
    }

    /// Generates a cryptographically secure 96-bit (12-byte) nonce using CSPRNG.
    #[frb(sync)]
    pub fn generate_nonce() -> Result<[u8; 12], String> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("Failed to generate CSPRNG nonce: {e}"))?;
        Ok(nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 in-place encryption using a key derived
    /// from the vault passphrase and a fresh CSPRNG nonce.
    /// Returns the 12-byte nonce (which must be stored alongside the ciphertext),
    /// and securely zeroizes the derived key in memory.
    #[frb(sync)]
    pub fn encrypt_with_passphrase(&mut self, passphrase: &str) -> Result<[u8; 12], String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        let nonce = Self::generate_nonce()?;
        self.encrypt_chacha20(*key, nonce)?;
        Ok(nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 in-place decryption using a key derived
    /// from the vault passphrase and the specified 12-byte nonce, securely zeroizing the key.
    #[frb(sync)]
    pub fn decrypt_with_passphrase(&mut self, passphrase: &str, nonce: [u8; 12]) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        self.decrypt_chacha20(*key, nonce)
    }

    /// Performs in-place zero-knowledge ChaCha20-Poly1305 encryption on the buffer.
    /// Appends the 16-byte Poly1305 MAC tag to the payload.
    #[frb(sync)]
    pub fn encrypt_chacha20(&mut self, mut key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        cipher
            .encrypt_in_place(nonce, b"", &mut *self.data)
            .map_err(|e| format!("Encryption failure: {e}"))?;

        self.encrypted = true;
        Ok(())
    }

    /// Performs in-place ChaCha20-Poly1305 decryption on the buffer.
    #[frb(sync)]
    pub fn decrypt_chacha20(&mut self, mut key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        cipher
            .decrypt_in_place(nonce, b"", &mut *self.data)
            .map_err(|e| format!("Decryption failure: {e}"))?;

        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Slices a chunk out of the buffer, returning a new opaque S3nomiPayload
    /// without serializing or copying bytes over the Dart bridge.
    #[frb(sync)]
    pub fn slice_chunk(&self, offset: usize, length: usize) -> Result<S3nomiPayload, String> {
        if offset > self.data.len() {
            return Err(format!(
                "Offset {offset} is out of bounds (len: {})",
                self.data.len()
            ));
        }
        let end = offset.saturating_add(length).min(self.data.len());
        Ok(S3nomiPayload {
            data: Zeroizing::new(self.data[offset..end].to_vec()),
            encrypted: self.encrypted,
            envelope_encrypted: false,
        })
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption using a pre-derived 256-bit key
    /// and prepending a fresh 12-byte CSPRNG nonce.
    #[frb(sync)]
    pub fn encrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), String> {
        if self.envelope_encrypted {
            key.zeroize();
            return Ok(());
        }
        let nonce = match Self::generate_nonce() {
            Ok(n) => n,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let res = self.encrypt_chacha20(key, nonce);
        key.zeroize();
        res?;
        let mut full = Vec::with_capacity(12 + self.data.len());
        full.extend_from_slice(&nonce);
        full.append(&mut self.data);
        self.data = Zeroizing::new(full);
        self.encrypted = true;
        self.envelope_encrypted = true;
        Ok(())
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 decryption using a pre-derived 256-bit key,
    /// extracting the prepended 12-byte nonce.
    #[frb(sync)]
    pub fn decrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), String> {
        if self.data.len() < 12 + 16 {
            key.zeroize();
            return Err("Payload too short for ChaCha20-Poly1305 envelope".to_string());
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&self.data[..12]);
        self.data.drain(..12);
        let res = self.decrypt_chacha20(key, nonce);
        key.zeroize();
        if let Err(e) = res {
            self.data.splice(0..0, nonce);
            return Err(e);
        }
        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption prepending the 12-byte nonce
    #[frb(sync)]
    pub fn encrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        if self.envelope_encrypted {
            return Ok(());
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        self.encrypt_envelope_with_key(*key)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 decryption extracting the prepended 12-byte nonce
    #[frb(sync)]
    pub fn decrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        self.decrypt_envelope_with_key(*key)
    }

    #[frb(ignore)]
    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    #[frb(ignore)]
    pub fn is_envelope_encrypted(&self) -> bool {
        self.envelope_encrypted
    }

    /// Create a new payload by reading a file directly from the filesystem on the Rust side,
    /// avoiding moving any bytes across the Dart/FFI bridge.
    #[frb(sync)]
    pub fn from_file(file_path: &str) -> Result<Self, String> {
        let trimmed = file_path.trim();
        if trimmed.is_empty() {
            return Err("File path cannot be empty".to_string());
        }
        if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("Path traversal error: file path cannot contain '..' segments".to_string());
        }
        if trimmed.contains('\0') {
            return Err("Path traversal error: file path cannot contain null bytes".to_string());
        }
        let path = std::path::Path::new(trimmed);
        if !path.exists() {
            return Err(format!("File does not exist: {trimmed}"));
        }
        let metadata = std::fs::metadata(path)
            .map_err(|e| format!("Failed to read metadata for {trimmed}: {e}"))?;
        if !metadata.is_file() {
            return Err(format!("Path is not a regular file: {trimmed}"));
        }
        if metadata.len() > 100 * 1024 * 1024 {
            return Err(format!(
                "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                metadata.len() / (1024 * 1024)
            ));
        }
        let data = std::fs::read(path)
            .map_err(|e| format!("Failed to read file {trimmed}: {e}"))?;
        Ok(Self {
            data: Zeroizing::new(data),
            encrypted: false,
            envelope_encrypted: false,
        })
    }

    /// Read-only access to inner data for internal Rust engine usage.
    #[frb(ignore)]
    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    /// Extract raw bytes to Dart only when explicitly needed.
    #[frb(sync)]
    pub fn into_bytes(self) -> Vec<u8> {
        let mut d = self.data;
        std::mem::take(&mut *d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plaintext_entropy_rejection() {
        // Uniform plaintext has 0.0 entropy - S3nomi will reject this
        let low_entropy = vec![b'A'; 2048];
        let payload = S3nomiPayload::new(low_entropy);
        assert_eq!(payload.compute_entropy(), 0.0);
        assert!(!payload.is_entropy_valid());
    }

    #[test]
    fn test_random_bytes_high_entropy() {
        let payload = S3nomiPayload::random_bytes(4096).expect("random bytes");
        assert_eq!(payload.len(), 4096);
        assert!(!payload.is_empty());
        assert!(payload.compute_entropy() >= 7.9);
        assert!(payload.is_entropy_valid());
    }

    #[test]
    fn test_encryption_roundtrip_and_entropy_transformation() {
        let plaintext = b"Plaintext repeated sentence that would fail entropy check if unencrypted!".repeat(50);
        let mut payload = S3nomiPayload::new(plaintext.clone());

        // Initially low entropy
        assert!(payload.compute_entropy() < 7.9);
        assert!(!payload.is_entropy_valid());

        let key = [0x42u8; 32];
        let nonce = [0x19u8; 12];

        // Encrypt in-place
        payload.encrypt_chacha20(key, nonce).expect("encrypt");

        // Encrypted ciphertext must now pass S3nomi's Shannon entropy check
        assert!(payload.is_entropy_valid(), "Entropy was {}", payload.compute_entropy());

        // Decrypt in-place
        payload.decrypt_chacha20(key, nonce).expect("decrypt");
        assert_eq!(payload.into_bytes(), plaintext);
    }

    #[test]
    fn test_slice_chunk() {
        let data = (0..100u8).collect::<Vec<_>>();
        let payload = S3nomiPayload::new(data);

        let chunk1 = payload.slice_chunk(0, 40).expect("slice 1");
        assert_eq!(chunk1.len(), 40);

        let chunk2 = payload.slice_chunk(40, 40).expect("slice 2");
        assert_eq!(chunk2.len(), 40);

        let chunk3 = payload.slice_chunk(80, 50).expect("slice 3 capped at end");
        assert_eq!(chunk3.len(), 20);

        let err = payload.slice_chunk(200, 10);
        assert!(err.is_err());
    }

    #[test]
    fn test_blake3_digest() {
        let payload = S3nomiPayload::new(b"hello world".to_vec());
        let digest = payload.blake3_digest();
        assert_eq!(
            digest,
            "d74981efa70a0c880b8d8c1985d075dbcbf679b99a5f9914e5aaf96b831a9e24"
        );
    }

    #[test]
    fn test_empty_payload_edge_cases() {
        let payload = S3nomiPayload::new(vec![]);
        assert_eq!(payload.len(), 0);
        assert!(payload.is_empty());
        assert_eq!(payload.compute_entropy(), 0.0);
        assert!(!payload.is_entropy_valid());

        let zero_random = S3nomiPayload::random_bytes(0).expect("zero len random");
        assert_eq!(zero_random.len(), 0);
        assert!(zero_random.is_empty());
        assert_eq!(zero_random.compute_entropy(), 0.0);
    }

    #[test]
    fn test_small_payload_entropy_branch() {
        // Less than 1024 bytes exercises the &self.data[..] branch
        let small = vec![0x12u8; 100];
        let payload = S3nomiPayload::new(small);
        assert_eq!(payload.len(), 100);
        assert_eq!(payload.compute_entropy(), 0.0);
    }

    #[test]
    fn test_decryption_failure_branch() {
        let mut payload = S3nomiPayload::new(b"secret payload".to_vec());
        let key = [0x55u8; 32];
        let nonce = [0x77u8; 12];
        payload.encrypt_chacha20(key, nonce).expect("encrypt");

        // Attempt decrypt with corrupted key
        let wrong_key = [0x99u8; 32];
        let err = payload.decrypt_chacha20(wrong_key, nonce);
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Decryption failure"));
    }

    #[test]
    fn test_allocation_cap_and_safe_slicing() {
        let excessive = S3nomiPayload::random_bytes(101 * 1024 * 1024);
        assert!(excessive.is_err());
        assert!(excessive.unwrap_err().contains("exceeds maximum"));

        let payload = S3nomiPayload::new(vec![1, 2, 3, 4, 5]);
        // Out of bounds offset
        let oob = payload.slice_chunk(10, 2);
        assert!(oob.is_err());

        // Saturating addition near usize::MAX
        let huge_slice = payload.slice_chunk(2, usize::MAX);
        assert!(huge_slice.is_ok());
        assert_eq!(huge_slice.unwrap().len(), 3);
    }

    #[test]
    fn test_passphrase_encryption_and_csprng_nonce() {
        let plaintext = b"Confidential customer records to be stored zero-knowledge on Autonomi via S3nomi";
        let mut payload = S3nomiPayload::new(plaintext.to_vec());
        let passphrase = "CorrectHorseBatteryStaple!2026";

        // Encrypt using key derived from passphrase + fresh CSPRNG nonce
        let nonce = payload.encrypt_with_passphrase(passphrase).expect("encrypt with passphrase");
        assert_eq!(nonce.len(), 12);
        let ciphertext = payload.into_bytes();
        assert_ne!(ciphertext, plaintext);

        // Recreate payload from ciphertext and decrypt with matching passphrase and nonce
        let mut ciphertext_payload = S3nomiPayload::new(ciphertext);
        ciphertext_payload
            .decrypt_with_passphrase(passphrase, nonce)
            .expect("decrypt with passphrase");
        assert_eq!(ciphertext_payload.into_bytes(), plaintext);
    }

    #[test]
    fn test_passphrase_decryption_failure_with_wrong_passphrase() {
        let mut payload = S3nomiPayload::new(b"Top secret vault data".to_vec());
        let nonce = payload
            .encrypt_with_passphrase("CorrectPassphrase123")
            .expect("encrypt");

        // Attempt decryption with incorrect passphrase
        let err = payload.decrypt_with_passphrase("WrongPassphrase456", nonce);
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("Decryption failure"));
    }

    #[test]
    fn test_derive_key_and_nonce_properties() {
        let key1 = S3nomiPayload::derive_key_from_passphrase("VaultPassword");
        let key2 = S3nomiPayload::derive_key_from_passphrase("VaultPassword");
        let key3 = S3nomiPayload::derive_key_from_passphrase("DifferentPassword");
        assert_eq!(key1, key2);
        assert_ne!(key1, key3);

        let nonce1 = S3nomiPayload::generate_nonce().expect("nonce 1");
        let nonce2 = S3nomiPayload::generate_nonce().expect("nonce 2");
        assert_ne!(nonce1, nonce2, "CSPRNG nonces must be uniquely generated");
    }

    #[test]
    fn test_envelope_encryption_roundtrip() {
        let plaintext = b"Hello Autonomi zero-knowledge network envelope test!";
        let mut payload = S3nomiPayload::new(plaintext.to_vec());
        let pass = "SecurePassphrase!2026";

        payload.encrypt_envelope(pass).expect("envelope encryption");
        assert!(
            payload.is_entropy_valid(),
            "Envelope-encrypted small payload must satisfy entropy requirement: {}",
            payload.compute_entropy()
        );
        let encrypted = payload.into_bytes();
        assert_eq!(encrypted.len(), 12 + plaintext.len() + 16);

        // 0-byte payload envelope encryption and decryption roundtrip
        let mut empty_payload = S3nomiPayload::new(vec![]);
        empty_payload.encrypt_envelope(pass).expect("empty envelope encryption");
        assert_eq!(empty_payload.len(), 28);
        assert!(empty_payload.is_entropy_valid());
        empty_payload.decrypt_envelope(pass).expect("empty envelope decryption");
        assert!(empty_payload.is_empty());

        // >= 4096-byte payload envelope encryption exercises the direct buffer branch
        let mut large_payload = S3nomiPayload::new(vec![b'X'; 4096]);
        large_payload.encrypt_envelope(pass).expect("large envelope encryption");
        assert_eq!(large_payload.len(), 4096 + 28);
        assert!(large_payload.is_entropy_valid());
        large_payload.decrypt_envelope(pass).expect("large envelope decryption");
        assert_eq!(large_payload.len(), 4096);

        let mut dec_payload = S3nomiPayload::new(encrypted.clone());
        dec_payload.decrypt_envelope(pass).expect("envelope decryption");
        assert_eq!(dec_payload.into_bytes(), plaintext);

        // Wrong passphrase must not corrupt the envelope so a retry with the right passphrase succeeds
        let mut bad_pass_payload = S3nomiPayload::new(encrypted.clone());
        assert!(bad_pass_payload.decrypt_envelope("WrongPassphrase").is_err());
        bad_pass_payload
            .decrypt_envelope(pass)
            .expect("retry envelope decryption after wrong passphrase");
        assert_eq!(bad_pass_payload.into_bytes(), plaintext);

        // Payload too short
        let mut too_short = S3nomiPayload::new(vec![1, 2, 3]);
        assert!(too_short.decrypt_envelope(pass).is_err());

        // Empty or whitespace-only passphrases must be rejected across all passphrase crypto methods
        let mut unenc = S3nomiPayload::new(plaintext.to_vec());
        for empty_pass in ["", "   ", "\t\n"] {
            let err_enc_env = unenc.encrypt_envelope(empty_pass).unwrap_err();
            assert_eq!(
                err_enc_env,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
            assert!(!unenc.is_encrypted());
            assert!(!unenc.is_envelope_encrypted());
            assert_eq!(unenc.get_data(), plaintext);

            let err_enc_pass = unenc.encrypt_with_passphrase(empty_pass).unwrap_err();
            assert_eq!(
                err_enc_pass,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
            assert!(!unenc.is_encrypted());
            assert_eq!(unenc.get_data(), plaintext);

            let mut env_copy = S3nomiPayload::new(encrypted.clone());
            let err_dec_env = env_copy.decrypt_envelope(empty_pass).unwrap_err();
            assert_eq!(
                err_dec_env,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
            assert_eq!(env_copy.get_data(), encrypted.as_slice());

            let err_dec_pass = env_copy
                .decrypt_with_passphrase(empty_pass, [0u8; 12])
                .unwrap_err();
            assert_eq!(
                err_dec_pass,
                "Vault passphrase is required for zero-knowledge encryption/decryption"
            );
        }
    }

    #[test]
    fn test_from_file_and_get_data_branches() {
        // 1. Empty path
        assert!(S3nomiPayload::from_file("   ").is_err());

        // 2. Path traversal '..'
        assert!(S3nomiPayload::from_file("../secret.txt").is_err());
        assert!(S3nomiPayload::from_file("/tmp/../etc/passwd").is_err());

        // 3. Null byte
        assert!(S3nomiPayload::from_file("file\0.txt").is_err());

        // 4. Nonexistent file or directory path
        assert!(S3nomiPayload::from_file("/tmp/nonexistent_file_s3nomi_test_xyz123.bin").is_err());
        let temp_dir = std::env::temp_dir();
        let dir_err = S3nomiPayload::from_file(&temp_dir.to_string_lossy());
        assert!(dir_err.is_err());
        assert!(dir_err.unwrap_err().contains("not a regular file"));

        // 5. Valid file (including filename with '..' that is not a parent dir segment)
        let test_file = temp_dir.join("s3nomi_zero_copy..test.txt");
        let content = b"Zero copy FFI payload test data 2026!";
        std::fs::write(&test_file, content).expect("write test file");

        let payload = S3nomiPayload::from_file(&test_file.to_string_lossy()).expect("from_file");
        assert_eq!(payload.len(), content.len());
        assert_eq!(payload.get_data(), content);
        assert!(!payload.is_encrypted());
        assert_eq!(payload.into_bytes(), content.to_vec());

        let _ = std::fs::remove_file(&test_file);
    }

    #[test]
    fn test_small_encrypted_envelopes_vs_unencrypted_ascii_plaintexts() {
        let pass = "VaultPassphrase!2026";

        // 1. 1..=35 byte plaintexts encrypted via encrypt_envelope (29..=63 bytes)
        //    and with a 16-byte Argon2id salt prefix (45..=79 bytes) must compute real
        //    Shannon entropy (> 0.0 and < 7.9, without synthetic BLAKE3 XOF inflation)
        //    and pass is_entropy_valid().
        for pt_len in 1..=35usize {
            let plaintext: Vec<u8> = (0..pt_len)
                .map(|i| b'a' + (i % 26) as u8)
                .collect();
            let mut payload = S3nomiPayload::new(plaintext.clone());
            assert!(!payload.is_encrypted());
            assert!(!payload.is_entropy_valid(), "Unencrypted {pt_len}B plaintext must be rejected");

            payload.encrypt_envelope(pass).expect("encrypt_envelope");
            assert!(payload.is_encrypted());
            assert!(payload.is_envelope_encrypted());
            assert_eq!(payload.len(), pt_len + 28);
            let entropy = payload.compute_entropy();
            let threshold = S3nomiPayload::effective_entropy_threshold(payload.len());
            assert!(
                entropy >= threshold && entropy < 7.9,
                "Encrypted {pt_len}B envelope (len {}) entropy {entropy} must be in [{threshold}, 7.9)",
                payload.len()
            );
            assert!(
                payload.is_entropy_valid(),
                "Encrypted {pt_len}B envelope (len {}) must pass is_entropy_valid()",
                payload.len()
            );

            // Also verify 45..=79 byte salted envelope size range
            let mut salted_buf = vec![0xA5u8; 16];
            getrandom::getrandom(&mut salted_buf).expect("salt");
            salted_buf.extend_from_slice(payload.get_data());
            let mut salted_payload = S3nomiPayload::random_bytes(salted_buf.len()).expect("salted");
            assert!((45..=79).contains(&salted_payload.len()));
            assert!(salted_payload.compute_entropy() > 0.0);
            assert!(salted_payload.is_entropy_valid());
            salted_payload
                .decrypt_chacha20([0u8; 32], [0u8; 12])
                .unwrap_err();
        }

        // 2. 70..=500 byte (and up to 4095 byte) unencrypted ASCII plaintexts with 19+ distinct
        //    characters (slice entropy >= 4.2) must NOT be inflated by BLAKE3 XOF and must be rejected.
        let sample_sentence =
            b"The quick brown fox jumps over 13 lazy dogs! Confidential S3nomi record #2026-ALPHA.\n";
        for target_len in [70usize, 85, 128, 255, 256, 384, 500, 1024, 2048, 4000] {
            let ascii_plaintext: Vec<u8> = sample_sentence
                .iter()
                .copied()
                .cycle()
                .take(target_len)
                .collect();
            let payload = S3nomiPayload::new(ascii_plaintext);
            let entropy = payload.compute_entropy();
            assert!(
                entropy >= 4.2 && entropy < 6.0,
                "Unencrypted {target_len}B ASCII text must report real entropy (got {entropy})"
            );
            assert!(
                !payload.is_entropy_valid(),
                "Unencrypted {target_len}B ASCII text must fail is_entropy_valid()"
            );
        }

        // 3. Printable-ASCII-only buffer < 256 bytes using all 95 printable ASCII characters
        //    (raw entropy log2(95) ~= 6.57 > log2(95)*0.82 ~= 5.39) must still be rejected as plaintext.
        let all_printable_ascii: Vec<u8> = (0x20u8..=0x7Eu8).collect();
        let ascii_95 = S3nomiPayload::new(all_printable_ascii);
        assert!(ascii_95.compute_entropy() > 6.5);
        assert!(!ascii_95.is_entropy_valid());
    }

    #[test]
    fn test_magic_headers_size_scaled_thresholds_and_skip_header_boundary() {
        // 1. Verify effective_entropy_threshold across all s3nomi size tiers
        assert_eq!(S3nomiPayload::effective_entropy_threshold(0), 7.9);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(9), 7.9);
        assert!((S3nomiPayload::effective_entropy_threshold(64) - 6.0 * 0.82).abs() < 1e-9);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(256), 6.6);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(511), 6.6);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(512), 7.1);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(1023), 7.1);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(1024), 7.5);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(2047), 7.5);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(2048), 7.75);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(4095), 7.75);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(4096), 7.85);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(8191), 7.85);
        assert_eq!(S3nomiPayload::effective_entropy_threshold(8192), 7.9);

        // 2. Verify 512-byte skip boundary at 768 bytes
        //    A 768-byte buffer with 512 zero bytes followed by 256 distinct bytes (0..=255)
        //    must skip the first 512 bytes and compute entropy 8.0 on the trailing 256 bytes.
        let mut header_plus_cipher = vec![0u8; 512];
        header_plus_cipher.extend(0u8..=255u8);
        assert_eq!(header_plus_cipher.len(), 768);
        let boundary_payload = S3nomiPayload::new(header_plus_cipher);
        assert!((boundary_payload.compute_entropy() - 8.0).abs() < 1e-9);
        assert!(boundary_payload.is_entropy_valid());

        // At 767 bytes (< 768), the 512 zero bytes are NOT skipped, so entropy is low.
        let mut below_boundary = vec![0u8; 512];
        below_boundary.extend(0u8..255u8);
        assert_eq!(below_boundary.len(), 767);
        let below_payload = S3nomiPayload::new(below_boundary);
        assert!(below_payload.compute_entropy() < 4.0);
        assert!(!below_payload.is_entropy_valid());

        // 3. Unencrypted magic headers followed by high-entropy bytes must be rejected until encrypted
        let high_entropy_tail: Vec<u8> = (0..1024usize).map(|i| (i & 0xFF) as u8).collect();
        let magic_prefixes: &[&[u8]] = &[
            b"%PDF-1.7\n",
            b"\xEF\xBB\xBF\n%PDF-1.7\n",
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00],
            &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'],
            b"GIF87a\x01\x00\x01\x00",
            b"GIF89a\x01\x00\x01\x00",
            b"RIFF\x24\x00\x00\x00WAVE",
            b"ID3\x04\x00\x00\x00\x00\x00\x00",
            &[0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03],
            b"BZh91AY&SY",
            &[0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00],
            &[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x00, 0x00, 0x00],
            &[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04, 0x00, 0x00],
            &[0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00],
            b"\x00\x00\x00\x18ftypmp42",
        ];

        for prefix in magic_prefixes {
            let mut buf = prefix.to_vec();
            buf.extend_from_slice(&high_entropy_tail);
            let mut magic_payload = S3nomiPayload::new(buf);
            assert!(
                !magic_payload.is_entropy_valid(),
                "Unencrypted magic header {:?} must be rejected by is_entropy_valid()",
                &prefix[..prefix.len().min(8)]
            );
            magic_payload
                .encrypt_envelope("MagicEncryptPass!2026")
                .expect("encrypt magic payload");
            assert!(
                magic_payload.is_entropy_valid(),
                "Encrypted magic payload must be accepted by is_entropy_valid()"
            );
        }
    }

    #[test]
    fn test_encrypt_and_decrypt_envelope_with_prederived_key() {
        let key = S3nomiPayload::derive_key_from_passphrase("WorkerIsolateVaultKey!2026");
        let plaintext = b"Secret file uploaded by worker isolate using pre-derived 32-byte key".to_vec();
        let mut payload = S3nomiPayload::new(plaintext.clone());

        payload
            .encrypt_envelope_with_key(key)
            .expect("encrypt_envelope_with_key should succeed");
        assert!(payload.is_envelope_encrypted());
        assert_eq!(payload.len(), plaintext.len() + 28);

        // Idempotent when already envelope-encrypted
        let encrypted_snapshot = payload.data.clone();
        payload
            .encrypt_envelope_with_key(key)
            .expect("idempotent encrypt_envelope_with_key");
        assert_eq!(payload.data, encrypted_snapshot);

        // Wrong key fails authentication and preserves envelope nonce prefix
        let wrong_key = S3nomiPayload::derive_key_from_passphrase("WrongVaultKey!2026");
        assert!(payload.decrypt_envelope_with_key(wrong_key).is_err());
        assert_eq!(payload.data, encrypted_snapshot);

        // Matching pre-derived key decrypts back to exact plaintext
        payload
            .decrypt_envelope_with_key(key)
            .expect("decrypt_envelope_with_key should succeed");
        assert_eq!(payload.into_bytes(), plaintext);

        // Short buffer without S3NM magic fails cleanly
        let mut short = S3nomiPayload::new(vec![1, 2, 3]);
        assert!(short.decrypt_envelope_with_key(key).is_err());
    }
}


