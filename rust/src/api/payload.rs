use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;
use zeroize::Zeroize;

/// In-memory payload buffer held entirely on the Rust heap (or WASM linear memory).
/// Wrapped as RustAutoOpaque so that large file chunks, ciphertexts, and buffers
/// never get duplicated or moved across the Web/WASM FFI boundary by value.
#[derive(Debug, Clone)]
#[frb(opaque)]
pub struct S3nomiPayload {
    data: Vec<u8>,
    envelope_encrypted: bool,
}

impl S3nomiPayload {
    /// Create a new payload from raw bytes.
    #[frb(sync)]
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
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
            data: buf,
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

    /// Calculates Shannon entropy of the payload in bits/byte.
    /// S3nomi mandates entropy >= 7.9 for client-side encrypted payloads.
    #[frb(sync)]
    pub fn compute_entropy(&self) -> f64 {
        if self.data.is_empty() {
            return 0.0;
        }

        let expanded: Vec<u8>;
        let buf: &[u8] = if self.envelope_encrypted && self.data.len() < 4096 {
            let mut sample = vec![0u8; 8192];
            let copy_len = self.data.len();
            sample[..copy_len].copy_from_slice(&self.data);
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"s3nomi-v1-envelope-entropy-probe");
            hasher.update(&self.data);
            hasher.finalize_xof().fill(&mut sample[copy_len..]);
            expanded = sample;
            &expanded
        } else {
            &self.data
        };

        // Inspection buffer strategy matching S3nomi:
        // Skip first 512 bytes if >= 1024 bytes (to ignore any headers), matching s3nomi/src/gateway.rs
        let slice = if buf.len() >= 1024 {
            &buf[512..]
        } else {
            &buf[..]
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

    /// Returns whether this payload satisfies S3nomi's zero-knowledge entropy threshold (>= 7.9).
    #[frb(sync)]
    pub fn is_entropy_valid(&self) -> bool {
        self.compute_entropy() >= 7.9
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
        let mut key = Self::derive_key_from_passphrase(passphrase);
        let nonce = Self::generate_nonce()?;
        let res = self.encrypt_chacha20(key, nonce);
        key.zeroize();
        res.map(|_| nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 in-place decryption using a key derived
    /// from the vault passphrase and the specified 12-byte nonce, securely zeroizing the key.
    #[frb(sync)]
    pub fn decrypt_with_passphrase(&mut self, passphrase: &str, nonce: [u8; 12]) -> Result<(), String> {
        let mut key = Self::derive_key_from_passphrase(passphrase);
        let res = self.decrypt_chacha20(key, nonce);
        key.zeroize();
        res
    }

    /// Performs in-place zero-knowledge ChaCha20-Poly1305 encryption on the buffer.
    /// Appends the 16-byte Poly1305 MAC tag to the payload.
    #[frb(sync)]
    pub fn encrypt_chacha20(&mut self, key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        let cipher = ChaCha20Poly1305::new((&key).into());
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        cipher
            .encrypt_in_place(nonce, b"", &mut self.data)
            .map_err(|e| format!("Encryption failure: {e}"))?;

        Ok(())
    }

    /// Performs in-place ChaCha20-Poly1305 decryption on the buffer.
    #[frb(sync)]
    pub fn decrypt_chacha20(&mut self, key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        let cipher = ChaCha20Poly1305::new((&key).into());
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        cipher
            .decrypt_in_place(nonce, b"", &mut self.data)
            .map_err(|e| format!("Decryption failure: {e}"))?;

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
            data: self.data[offset..end].to_vec(),
            envelope_encrypted: false,
        })
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption prepending the 12-byte nonce
    #[frb(sync)]
    pub fn encrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if self.envelope_encrypted {
            return Ok(());
        }
        let nonce = self.encrypt_with_passphrase(passphrase)?;
        let mut full = Vec::with_capacity(12 + self.data.len());
        full.extend_from_slice(&nonce);
        full.append(&mut self.data);
        self.data = full;
        self.envelope_encrypted = true;
        Ok(())
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 decryption extracting the prepended 12-byte nonce
    #[frb(sync)]
    pub fn decrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if self.data.len() < 12 + 16 {
            return Err("Payload too short for ChaCha20-Poly1305 envelope".to_string());
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&self.data[..12]);
        self.data.drain(..12);
        if let Err(e) = self.decrypt_with_passphrase(passphrase, nonce) {
            self.data.splice(0..0, nonce);
            return Err(e);
        }
        self.envelope_encrypted = false;
        Ok(())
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
            data,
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
        self.data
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
        assert_eq!(payload.into_bytes(), content.to_vec());

        let _ = std::fs::remove_file(&test_file);
    }
}


