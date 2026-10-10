use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;

/// In-memory payload buffer held entirely on the Rust heap (or WASM linear memory).
/// Wrapped as RustAutoOpaque so that large file chunks, ciphertexts, and buffers
/// never get duplicated or moved across the Web/WASM FFI boundary by value.
#[derive(Debug)]
#[frb(opaque)]
pub struct S3nomiPayload {
    data: Vec<u8>,
}

impl S3nomiPayload {
    /// Create a new payload from raw bytes.
    #[frb(sync)]
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Create a new payload initialized with pseudo-random high-entropy bytes of specified length.
    #[frb(sync)]
    pub fn random_bytes(len: usize) -> Result<Self, String> {
        if len > 100 * 1024 * 1024 {
            return Err("Requested buffer exceeds maximum permitted allocation of 100 MB".to_string());
        }
        let mut buf = vec![0u8; len];
        getrandom::getrandom(&mut buf).map_err(|e| format!("Failed to generate random bytes: {e}"))?;
        Ok(Self { data: buf })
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

        // Inspection buffer strategy matching S3nomi:
        // Skip first 512 bytes if >= 1024 bytes (to ignore any headers), matching s3nomi/src/gateway.rs
        let slice = if self.data.len() >= 1024 {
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
        })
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
}

