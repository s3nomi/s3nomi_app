use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;
use zeroize::{Zeroize, Zeroizing};

/// Envelope header and authentication tag constants for `[16B salt || 12B nonce || ciphertext || 16B tag]`.
pub const ENVELOPE_SALT_LEN: usize = 16;
pub const ENVELOPE_NONCE_LEN: usize = 12;
pub const ENVELOPE_HEADER_LEN: usize = ENVELOPE_SALT_LEN + ENVELOPE_NONCE_LEN;
pub const ENVELOPE_TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD_LEN: usize = ENVELOPE_HEADER_LEN + ENVELOPE_TAG_LEN;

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

    #[frb(ignore)]
    fn passes_pre_entropy_checks(&self) -> bool {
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
        true
    }

    #[frb(ignore)]
    pub fn is_entropy_valid_for_entropy(&self, entropy: f64) -> bool {
        if !self.passes_pre_entropy_checks() {
            return false;
        }
        let eval_len = if self.data.len() < 768 {
            self.data.len()
        } else {
            self.data.len() - 512
        };
        entropy >= Self::effective_entropy_threshold(eval_len)
    }

    /// Returns whether this payload satisfies S3nomi's zero-knowledge encryption and entropy inspection rules.
    #[frb(sync)]
    pub fn is_entropy_valid(&self) -> bool {
        if !self.passes_pre_entropy_checks() {
            return false;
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

    #[frb(ignore)]
    pub fn derive_argon2id_key(key_material: &[u8], salt: &[u8; 16]) -> [u8; 32] {
        const ARGON2ID_PARAMS: argon2::Params = match argon2::Params::new(4096, 2, 1, Some(32)) {
            Ok(params) => params,
            Err(_) => panic!("Invalid compile-time Argon2id parameters"),
        };
        let argon2 = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            ARGON2ID_PARAMS,
        );
        let mut derived = [0u8; 32];
        argon2
            .hash_password_into(key_material, salt, &mut derived)
            .expect("Argon2id key derivation with 16-byte salt and 32-byte output is infallible");
        derived
    }

    /// Derives a per-payload 256-bit AEAD subkey from a 256-bit Argon2id-stretched
    /// vault master key and a 16-byte CSPRNG envelope salt using BLAKE3 in keyed PRF mode.
    #[frb(ignore)]
    pub fn derive_payload_key(master_key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
        const SUBKEY_DOMAIN: &[u8] = b"s3nomi-v2-envelope-subkey:";
        let mut hasher = blake3::Hasher::new_keyed(master_key);
        hasher.update(SUBKEY_DOMAIN);
        hasher.update(salt);
        *hasher.finalize().as_bytes()
    }

    /// Generates a cryptographically secure 128-bit (16-byte) Argon2id salt using CSPRNG.
    #[frb(ignore)]
    pub fn generate_salt() -> Result<[u8; 16], String> {
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt)
            .map_err(|e| format!("Failed to generate CSPRNG salt: {e}"))?;
        Ok(salt)
    }

    /// Derives a per-payload 256-bit AEAD key from a passphrase and 16-byte salt
    /// (Argon2id passphrase stretching into a 256-bit master key + keyed BLAKE3 per-salt subkey).
    #[frb(ignore)]
    pub fn derive_key_with_salt(passphrase: &str, salt: [u8; 16]) -> Result<[u8; 32], String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        let master_key = Zeroizing::new(Self::derive_key_from_passphrase(passphrase));
        Ok(Self::derive_payload_key(&master_key, &salt))
    }

    /// Derives a cryptographically secure 256-bit vault key from a passphrase using Argon2id.
    #[frb(sync)]
    pub fn derive_key_from_passphrase(passphrase: &str) -> [u8; 32] {
        const MASTER_SALT: &[u8; 16] = b"s3nomi-v2-master";
        Self::derive_argon2id_key(passphrase.as_bytes(), MASTER_SALT)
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

        self.data.reserve_exact(ENVELOPE_TAG_LEN);
        let tag = cipher
            .encrypt_in_place_detached(nonce, b"", &mut *self.data)
            .map_err(|e| format!("Encryption failure: {e}"))?;
        self.data.extend_from_slice(tag.as_slice());

        self.encrypted = true;
        Ok(())
    }

    /// Performs in-place ChaCha20-Poly1305 decryption on the buffer.
    #[frb(sync)]
    pub fn decrypt_chacha20(&mut self, mut key: [u8; 32], nonce: [u8; 12]) -> Result<(), String> {
        if self.data.len() < ENVELOPE_TAG_LEN {
            key.zeroize();
            return Err("Decryption failure: ciphertext too short".to_string());
        }
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        let tag_offset = self.data.len() - ENVELOPE_TAG_LEN;
        let tag = chacha20poly1305::Tag::clone_from_slice(&self.data[tag_offset..]);
        cipher
            .decrypt_in_place_detached(nonce, b"", &mut self.data[..tag_offset], &tag)
            .map_err(|e| format!("Decryption failure: {e}"))?;
        self.data[tag_offset..].zeroize();
        self.data.truncate(tag_offset);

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

    /// Encrypts a plaintext slice into a single pre-sized envelope `Vec<u8>`
    /// (`[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]`)
    /// using `AeadInPlace::encrypt_in_place_detached` with zero intermediate heap allocations.
    #[frb(ignore)]
    pub fn encrypt_slice_to_envelope_with_key(
        plaintext: &[u8],
        mut key: [u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        let total_len = plaintext
            .len()
            .checked_add(ENVELOPE_OVERHEAD_LEN)
            .ok_or_else(|| {
                key.zeroize();
                "Payload size overflow".to_string()
            })?;
        let salt = match Self::generate_salt() {
            Ok(s) => s,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let nonce = match Self::generate_nonce() {
            Ok(n) => n,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let payload_key = Zeroizing::new(Self::derive_payload_key(&key, &salt));
        key.zeroize();

        let mut envelope = Zeroizing::new(Vec::with_capacity(total_len));
        envelope.extend_from_slice(&salt);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(plaintext);

        let cipher = ChaCha20Poly1305::new((&*payload_key).into());
        let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);
        let tag = cipher
            .encrypt_in_place_detached(nonce_ref, b"", &mut envelope[ENVELOPE_HEADER_LEN..])
            .map_err(|e| format!("Encryption failure: {e}"))?;
        envelope.extend_from_slice(tag.as_slice());
        Ok(envelope)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 envelope encryption using a 256-bit master key
    /// with a fresh 16-byte CSPRNG salt (keyed BLAKE3 per-payload subkey) and 12-byte CSPRNG nonce
    /// prepended to the ciphertext:
    /// `[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]` (44-byte overhead).
    ///
    /// If `self.data` already has reserved capacity for the 44-byte envelope overhead (e.g. from
    /// `S3nomiPayload::from_file`), encrypts and shifts the buffer completely in-place with zero
    /// additional heap allocations. Otherwise, allocates a single pre-sized `Vec<u8>` and encrypts
    /// in-place via `AeadInPlace::encrypt_in_place_detached`.
    #[frb(sync)]
    pub fn encrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), String> {
        if self.envelope_encrypted {
            key.zeroize();
            return Ok(());
        }
        let plaintext_len = self.data.len();
        let total_len = plaintext_len
            .checked_add(ENVELOPE_OVERHEAD_LEN)
            .ok_or_else(|| {
                key.zeroize();
                "Payload size overflow".to_string()
            })?;

        if self.data.capacity() >= total_len {
            let salt = match Self::generate_salt() {
                Ok(s) => s,
                Err(e) => {
                    key.zeroize();
                    return Err(e);
                }
            };
            let nonce = match Self::generate_nonce() {
                Ok(n) => n,
                Err(e) => {
                    key.zeroize();
                    return Err(e);
                }
            };
            let payload_key = Zeroizing::new(Self::derive_payload_key(&key, &salt));
            key.zeroize();

            let cipher = ChaCha20Poly1305::new((&*payload_key).into());
            let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);
            let tag = cipher
                .encrypt_in_place_detached(nonce_ref, b"", &mut self.data[..plaintext_len])
                .map_err(|e| format!("Encryption failure: {e}"))?;

            self.data.resize(total_len, 0);
            self.data.copy_within(0..plaintext_len, ENVELOPE_HEADER_LEN);
            self.data[..ENVELOPE_SALT_LEN].copy_from_slice(&salt);
            self.data[ENVELOPE_SALT_LEN..ENVELOPE_HEADER_LEN].copy_from_slice(&nonce);
            self.data[ENVELOPE_HEADER_LEN + plaintext_len..].copy_from_slice(tag.as_slice());
        } else {
            self.data = Self::encrypt_slice_to_envelope_with_key(&self.data, key)?;
        }

        self.encrypted = true;
        self.envelope_encrypted = true;
        Ok(())
    }

    /// Produces an envelope-encrypted `bytes::Bytes` buffer from a borrowed `&S3nomiPayload`
    /// in a single pre-sized allocation without cloning `self` first.
    #[frb(ignore)]
    pub fn to_envelope_bytes_with_key(&self, mut key: [u8; 32]) -> Result<bytes::Bytes, String> {
        if self.envelope_encrypted {
            key.zeroize();
            return Ok(bytes::Bytes::copy_from_slice(&self.data));
        }
        let mut envelope = Self::encrypt_slice_to_envelope_with_key(&self.data, key)?;
        let vec = std::mem::take(&mut *envelope);
        Ok(bytes::Bytes::from(vec))
    }

    /// Consumes `self`, encrypting in-place if not already envelope-encrypted, and converts
    /// the inner `Vec<u8>` directly into `bytes::Bytes` with zero extra copies.
    #[frb(ignore)]
    pub fn into_envelope_bytes_with_key(
        mut self,
        mut key: [u8; 32],
    ) -> Result<bytes::Bytes, String> {
        if self.envelope_encrypted {
            key.zeroize();
        } else {
            self.encrypt_envelope_with_key(key)?;
        }
        Ok(bytes::Bytes::from(self.into_bytes()))
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 envelope decryption using a 256-bit master key,
    /// extracting the prepended 16-byte salt (keyed BLAKE3 per-payload subkey) and 12-byte nonce from
    /// `[16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag]`.
    #[frb(sync)]
    pub fn decrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), String> {
        if self.data.len() < ENVELOPE_OVERHEAD_LEN {
            key.zeroize();
            return Err("Payload too short for ChaCha20-Poly1305 envelope".to_string());
        }
        let mut salt = [0u8; ENVELOPE_SALT_LEN];
        salt.copy_from_slice(&self.data[..ENVELOPE_SALT_LEN]);
        let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
        nonce.copy_from_slice(&self.data[ENVELOPE_SALT_LEN..ENVELOPE_HEADER_LEN]);
        let payload_key = Zeroizing::new(Self::derive_payload_key(&key, &salt));
        key.zeroize();

        let tag_offset = self.data.len() - ENVELOPE_TAG_LEN;
        let tag = chacha20poly1305::Tag::clone_from_slice(&self.data[tag_offset..]);
        let cipher = ChaCha20Poly1305::new((&*payload_key).into());
        let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce);
        cipher
            .decrypt_in_place_detached(
                nonce_ref,
                b"",
                &mut self.data[ENVELOPE_HEADER_LEN..tag_offset],
                &tag,
            )
            .map_err(|e| format!("Decryption failure: {e}"))?;

        let plaintext_len = tag_offset - ENVELOPE_HEADER_LEN;
        self.data
            .copy_within(ENVELOPE_HEADER_LEN..tag_offset, 0);
        self.data[plaintext_len..].zeroize();
        self.data.truncate(plaintext_len);
        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption using Argon2id key derivation,
    /// prepending a 16-byte CSPRNG salt and 12-byte CSPRNG nonce (`[16B salt || 12B nonce || ciphertext || 16B tag]`).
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

    /// Performs zero-knowledge ChaCha20-Poly1305 decryption using Argon2id key derivation,
    /// extracting the prepended 16-byte salt and 12-byte nonce (`[16B salt || 12B nonce || ciphertext || 16B tag]`).
    #[frb(sync)]
    pub fn decrypt_envelope(&mut self, passphrase: &str) -> Result<(), String> {
        if passphrase.trim().is_empty() {
            return Err(
                "Vault passphrase is required for zero-knowledge encryption/decryption".to_string(),
            );
        }
        if self.data.len() < ENVELOPE_OVERHEAD_LEN {
            return Err("Payload too short for ChaCha20-Poly1305 envelope".to_string());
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
    /// Pre-allocates `file_len + 44` bytes so subsequent in-place envelope encryption
    /// (`[16B salt || 12B nonce || ciphertext || 16B tag]`) requires zero additional allocations.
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
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(rest) = trimmed.strip_prefix("wasm-write://") {
                let (vpath, hex_str) = rest.split_once("?hex=").unwrap_or((rest, ""));
                let decoded = (0..hex_str.len())
                    .step_by(2)
                    .filter_map(|i| {
                        hex_str
                            .get(i..i + 2)
                            .and_then(|s| u8::from_str_radix(s, 16).ok())
                    })
                    .collect::<Vec<u8>>();
                crate::s3_client::wasm_http::with_test_state(|st| {
                    st.virtual_files.insert(vpath.to_string(), decoded.clone());
                });
                return Ok(Self::new(decoded));
            }
            let maybe_bytes = crate::s3_client::wasm_http::with_test_state(|st| {
                st.virtual_files.get(trimmed).cloned()
            });
            let Some(raw) = maybe_bytes else {
                return Err(format!("File does not exist: {trimmed}"));
            };
            let mut data = Vec::with_capacity(raw.len().saturating_add(ENVELOPE_OVERHEAD_LEN));
            data.extend_from_slice(&raw);
            return Ok(Self {
                data: Zeroizing::new(data),
                encrypted: false,
                envelope_encrypted: false,
            });
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::Read;
            use std::path::{Component, PathBuf};

            const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;
            let path = std::path::Path::new(trimmed);

            let mut cur = PathBuf::new();
            let mut comps = path.components().peekable();
            while let Some(comp) = comps.next() {
                let is_last = comps.peek().is_none();
                match comp {
                    Component::Prefix(p) => cur.push(p.as_os_str()),
                    Component::RootDir => cur.push(comp.as_os_str()),
                    Component::CurDir => {
                        if cur.as_os_str().is_empty() {
                            cur.push(".");
                        }
                    }
                    Component::ParentDir => {
                        return Err(
                            "Path traversal error: file path cannot contain '..' segments"
                                .to_string(),
                        );
                    }
                    Component::Normal(part) => {
                        cur.push(part);
                        match std::fs::symlink_metadata(&cur) {
                            Ok(meta) => {
                                if meta.file_type().is_symlink() {
                                    return Err(format!(
                                        "Path traversal error: refusing to follow symlink at '{}'",
                                        cur.display()
                                    ));
                                }
                                if !is_last && !meta.file_type().is_dir() {
                                    return Err(format!(
                                        "File does not exist: {trimmed} (parent '{}' is not a directory)",
                                        cur.display()
                                    ));
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                return Err(format!("File does not exist: {trimmed}"));
                            }
                            Err(e) => {
                                return Err(format!("Failed to read metadata for {trimmed}: {e}"));
                            }
                        }
                    }
                }
            }

            let metadata = match std::fs::symlink_metadata(path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!("File does not exist: {trimmed}"));
                }
                Err(e) => {
                    return Err(format!("Failed to read metadata for {trimmed}: {e}"));
                }
            };
            if metadata.file_type().is_symlink() {
                return Err(format!(
                    "Path traversal error: refusing to follow symlink at '{trimmed}'"
                ));
            }
            if !metadata.is_file() {
                return Err(format!("Path is not a regular file: {trimmed}"));
            }
            if metadata.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                    metadata.len() / (1024 * 1024)
                ));
            }

            let mut opts = std::fs::OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                // O_NOFOLLOW rejects symlink swaps at the target; O_NONBLOCK prevents
                // blocking indefinitely if the path is swapped with a FIFO/pipe before fstat.
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000) prevents following reparse points/symlinks.
                opts.custom_flags(0x0020_0000);
            }
            let file = opts
                .open(path)
                .map_err(|e| format!("Failed to read file {trimmed}: {e}"))?;

            let fd_meta = file
                .metadata()
                .map_err(|e| format!("Failed to read metadata for {trimmed}: {e}"))?;
            if fd_meta.file_type().is_symlink() {
                return Err(format!(
                    "Path traversal error: refusing to follow symlink at '{trimmed}'"
                ));
            }
            if !fd_meta.is_file() {
                return Err(format!("Path is not a regular file: {trimmed}"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if fd_meta.dev() != metadata.dev() || fd_meta.ino() != metadata.ino() {
                    return Err(format!(
                        "File changed concurrently during open (TOCTOU detected): {trimmed}"
                    ));
                }
            }
            if fd_meta.len() > MAX_FILE_BYTES {
                return Err(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                    fd_meta.len() / (1024 * 1024)
                ));
            }

            let file_len = fd_meta.len() as usize;
            let mut data = Vec::with_capacity(file_len.saturating_add(ENVELOPE_OVERHEAD_LEN));
            file.take(MAX_FILE_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(|e| format!("Failed to read file {trimmed}: {e}"))?;
            if (data.len() as u64) > MAX_FILE_BYTES {
                data.zeroize();
                return Err(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of 100 MB",
                    data.len() / (1024 * 1024)
                ));
            }
            Ok(Self {
                data: Zeroizing::new(data),
                encrypted: false,
                envelope_encrypted: false,
            })
        }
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

        let salt1 = S3nomiPayload::generate_salt().expect("salt 1");
        let salt2 = S3nomiPayload::generate_salt().expect("salt 2");
        assert_ne!(salt1, salt2, "CSPRNG salts must be uniquely generated");

        // Same passphrase with different 16-byte salts must produce distinct 32-byte keys via Argon2id
        let salted_key_1a = S3nomiPayload::derive_key_with_salt("VaultPassword", salt1).expect("k1a");
        let salted_key_1b = S3nomiPayload::derive_key_with_salt("VaultPassword", salt1).expect("k1b");
        let salted_key_2 = S3nomiPayload::derive_key_with_salt("VaultPassword", salt2).expect("k2");
        let salted_key_3 = S3nomiPayload::derive_key_with_salt("DifferentPassword", salt1).expect("k3");
        assert_eq!(salted_key_1a, salted_key_1b);
        assert_ne!(salted_key_1a, salted_key_2, "Per-payload random salt must diversify derived keys");
        assert_ne!(salted_key_1a, salted_key_3);
        assert!(S3nomiPayload::derive_key_with_salt("   ", salt1).is_err());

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
        // [16-byte salt || 12-byte nonce || ciphertext || 16-byte Poly1305 tag] = plaintext + 44 bytes
        assert_eq!(encrypted.len(), 16 + 12 + plaintext.len() + 16);

        // Verify envelope wire layout: [16B salt || 12B nonce || ciphertext || 16B tag]
        let salt: [u8; 16] = encrypted[..16].try_into().unwrap();
        let nonce: [u8; 12] = encrypted[16..28].try_into().unwrap();
        let derived_per_payload_key = S3nomiPayload::derive_key_with_salt(pass, salt).unwrap();
        let mut manual_ct = S3nomiPayload::new(encrypted[28..].to_vec());
        manual_ct
            .decrypt_chacha20(derived_per_payload_key, nonce)
            .expect("manual ChaCha20-Poly1305 decrypt with Argon2id salted key must succeed");
        assert_eq!(manual_ct.into_bytes(), plaintext);

        // Encrypting identical plaintext with identical passphrase a second time must produce a
        // distinct 16-byte random salt, distinct 12-byte nonce, distinct Argon2id key, and distinct ciphertext
        let mut second_payload = S3nomiPayload::new(plaintext.to_vec());
        second_payload.encrypt_envelope(pass).expect("second envelope encryption");
        let encrypted2 = second_payload.into_bytes();
        let salt2: [u8; 16] = encrypted2[..16].try_into().unwrap();
        let nonce2: [u8; 12] = encrypted2[16..28].try_into().unwrap();
        assert_ne!(salt, salt2, "Each envelope must have a fresh 16-byte CSPRNG salt");
        assert_ne!(nonce, nonce2, "Each envelope must have a fresh 12-byte CSPRNG nonce");
        assert_ne!(
            derived_per_payload_key,
            S3nomiPayload::derive_key_with_salt(pass, salt2).unwrap()
        );
        assert_ne!(&encrypted[28..], &encrypted2[28..]);

        // 0-byte payload envelope encryption and decryption roundtrip
        let mut empty_payload = S3nomiPayload::new(vec![]);
        empty_payload.encrypt_envelope(pass).expect("empty envelope encryption");
        assert_eq!(empty_payload.len(), 44);
        assert!(empty_payload.is_entropy_valid());
        empty_payload.decrypt_envelope(pass).expect("empty envelope decryption");
        assert!(empty_payload.is_empty());

        // >= 4096-byte payload envelope encryption exercises the direct buffer branch
        let mut large_payload = S3nomiPayload::new(vec![b'X'; 4096]);
        large_payload.encrypt_envelope(pass).expect("large envelope encryption");
        assert_eq!(large_payload.len(), 4096 + 44);
        assert!(large_payload.is_entropy_valid());
        large_payload.decrypt_envelope(pass).expect("large envelope decryption");
        assert_eq!(large_payload.len(), 4096);

        let mut dec_payload = S3nomiPayload::new(encrypted.clone());
        dec_payload.decrypt_envelope(pass).expect("envelope decryption");
        assert_eq!(dec_payload.into_bytes(), plaintext);

        // Wrong passphrase must not corrupt the envelope so a retry with the right passphrase succeeds
        let mut bad_pass_payload = S3nomiPayload::new(encrypted.clone());
        assert!(bad_pass_payload.decrypt_envelope("WrongPassphrase").is_err());
        assert_eq!(bad_pass_payload.get_data(), encrypted.as_slice());
        bad_pass_payload
            .decrypt_envelope(pass)
            .expect("retry envelope decryption after wrong passphrase");
        assert_eq!(bad_pass_payload.into_bytes(), plaintext);

        // Payload too short (< 44 bytes, including legacy 28-byte v1 envelope size) must be rejected
        // with zero legacy v1 fallback
        for short_len in [0usize, 3, 28, 43] {
            let mut too_short = S3nomiPayload::new(vec![0xAAu8; short_len]);
            let err = too_short.decrypt_envelope(pass).unwrap_err();
            assert_eq!(err, "Payload too short for ChaCha20-Poly1305 envelope");
        }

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

        // 6. Symlinked file and symlinked parent directory must be rejected
        #[cfg(unix)]
        {
            let link_file = temp_dir.join("s3nomi_zero_copy_symlink_file.txt");
            let _ = std::fs::remove_file(&link_file);
            std::os::unix::fs::symlink(&test_file, &link_file).expect("create file symlink");
            let link_err = S3nomiPayload::from_file(&link_file.to_string_lossy())
                .expect_err("symlinked file must be rejected");
            assert!(
                link_err.contains("refusing to follow symlink"),
                "Unexpected symlink error: {link_err}"
            );
            let _ = std::fs::remove_file(&link_file);

            let real_dir = temp_dir.join("s3nomi_real_dir_for_symlink_test");
            let _ = std::fs::remove_dir_all(&real_dir);
            std::fs::create_dir_all(&real_dir).expect("create real_dir");
            let nested_file = real_dir.join("nested.bin");
            std::fs::write(&nested_file, content).expect("write nested_file");
            let link_dir = temp_dir.join("s3nomi_symlink_dir_test");
            let _ = std::fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create dir symlink");
            let via_dir_link = link_dir.join("nested.bin");
            let dir_link_err = S3nomiPayload::from_file(&via_dir_link.to_string_lossy())
                .expect_err("file inside symlinked parent directory must be rejected");
            assert!(
                dir_link_err.contains("refusing to follow symlink"),
                "Unexpected dir symlink error: {dir_link_err}"
            );
            let _ = std::fs::remove_file(&link_dir);
            let _ = std::fs::remove_dir_all(&real_dir);
        }

        let _ = std::fs::remove_file(&test_file);
    }

    #[test]
    fn test_small_encrypted_envelopes_vs_unencrypted_ascii_plaintexts() {
        let pass = "VaultPassphrase!2026";
        let master_key = S3nomiPayload::derive_key_from_passphrase(pass);

        // 1. 1..=35 byte plaintexts encrypted via encrypt_envelope_with_key / encrypt_envelope
        //    (45..=79 bytes with 16-byte Argon2id salt + 12-byte nonce + 16-byte tag) must compute
        //    real Shannon entropy (> 0.0 and < 7.9, without synthetic BLAKE3 XOF inflation)
        //    and pass is_entropy_valid().
        for pt_len in 1..=35usize {
            let plaintext: Vec<u8> = (0..pt_len)
                .map(|i| b'a' + (i % 26) as u8)
                .collect();
            let mut payload = S3nomiPayload::new(plaintext.clone());
            assert!(!payload.is_encrypted());
            assert!(!payload.is_entropy_valid(), "Unencrypted {pt_len}B plaintext must be rejected");

            payload.encrypt_envelope_with_key(master_key).expect("encrypt_envelope_with_key");
            assert!(payload.is_encrypted());
            assert!(payload.is_envelope_encrypted());
            assert_eq!(payload.len(), pt_len + 44);
            assert!((45..=79).contains(&payload.len()));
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
        let magic_key = S3nomiPayload::derive_key_from_passphrase("MagicEncryptPass!2026");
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
                .encrypt_envelope_with_key(magic_key)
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
        assert_eq!(payload.len(), plaintext.len() + 44);

        // Idempotent when already envelope-encrypted
        let encrypted_snapshot = payload.data.clone();
        payload
            .encrypt_envelope_with_key(key)
            .expect("idempotent encrypt_envelope_with_key");
        assert_eq!(payload.data, encrypted_snapshot);

        // Wrong key fails authentication and preserves 16-byte salt + 12-byte nonce prefix
        let wrong_key = S3nomiPayload::derive_key_from_passphrase("WrongVaultKey!2026");
        assert!(payload.decrypt_envelope_with_key(wrong_key).is_err());
        assert_eq!(payload.data, encrypted_snapshot);

        // Matching pre-derived key decrypts back to exact plaintext
        payload
            .decrypt_envelope_with_key(key)
            .expect("decrypt_envelope_with_key should succeed");
        assert_eq!(payload.into_bytes(), plaintext);

        // Short buffers (< 44 bytes, including 28-byte legacy v1 size) fail cleanly
        for short_len in [3usize, 28, 43] {
            let mut short = S3nomiPayload::new(vec![1u8; short_len]);
            assert!(short.decrypt_envelope_with_key(key).is_err());
        }
    }

    #[test]
    fn test_single_allocation_in_place_envelope_and_zero_copy_bytes_pipeline() {
        let key = S3nomiPayload::derive_key_from_passphrase("ZeroCopyPipelineKey!2026");
        let plaintext: Vec<u8> = (0..8192usize)
            .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
            .collect();

        // 1. S3nomiPayload::from_file pre-allocates file_len + ENVELOPE_OVERHEAD_LEN (44) bytes.
        //    In-place envelope encryption + into_envelope_bytes_with_key preserves the exact
        //    heap buffer pointer from disk read all the way into `bytes::Bytes`.
        let temp_file = std::env::temp_dir().join(format!(
            "s3nomi_zero_copy_alloc_{}.bin",
            std::process::id()
        ));
        std::fs::write(&temp_file, &plaintext).expect("write temp file");

        let file_payload = S3nomiPayload::from_file(&temp_file.to_string_lossy())
            .expect("from_file should succeed");
        assert_eq!(file_payload.len(), plaintext.len());
        assert_eq!(
            file_payload.data.capacity(),
            plaintext.len() + ENVELOPE_OVERHEAD_LEN
        );
        let initial_ptr = file_payload.get_data().as_ptr();

        let bytes_out = file_payload
            .into_envelope_bytes_with_key(key)
            .expect("into_envelope_bytes_with_key should succeed");
        assert_eq!(bytes_out.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(
            bytes_out.as_ptr(),
            initial_ptr,
            "In-place envelope encryption and Bytes conversion must preserve the exact heap allocation pointer"
        );

        let mut verify_file_env = S3nomiPayload::new(bytes_out.to_vec());
        verify_file_env
            .decrypt_envelope_with_key(key)
            .expect("decrypt in-place file envelope");
        assert_eq!(verify_file_env.get_data(), plaintext.as_slice());

        // 2. Also verify `encrypt_envelope_with_key` directly on a `from_file` payload preserves pointer
        let mut file_payload2 = S3nomiPayload::from_file(&temp_file.to_string_lossy())
            .expect("from_file 2");
        let ptr2 = file_payload2.get_data().as_ptr();
        file_payload2
            .encrypt_envelope_with_key(key)
            .expect("in-place encrypt_envelope_with_key");
        assert_eq!(file_payload2.get_data().as_ptr(), ptr2);
        // Calling into_envelope_bytes_with_key on an already-envelope-encrypted payload preserves pointer
        let bytes_out2 = file_payload2
            .into_envelope_bytes_with_key(key)
            .expect("into_envelope_bytes_with_key on already-encrypted payload");
        assert_eq!(bytes_out2.as_ptr(), ptr2);
        let _ = std::fs::remove_file(&temp_file);

        // 3. `encrypt_slice_to_envelope_with_key` and `to_envelope_bytes_with_key` allocate a single
        //    pre-sized Vec<u8> of exact capacity `plaintext.len() + 44` without cloning S3nomiPayload.
        let slice_env = S3nomiPayload::encrypt_slice_to_envelope_with_key(&plaintext, key)
            .expect("encrypt_slice_to_envelope_with_key");
        assert_eq!(slice_env.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(
            slice_env.capacity(),
            plaintext.len() + ENVELOPE_OVERHEAD_LEN
        );

        let borrowed_payload = S3nomiPayload::new(plaintext.clone());
        let borrowed_bytes = borrowed_payload
            .to_envelope_bytes_with_key(key)
            .expect("to_envelope_bytes_with_key on unencrypted payload");
        assert_eq!(borrowed_bytes.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        assert!(!borrowed_payload.is_envelope_encrypted());

        let mut verify_borrowed = S3nomiPayload::new(borrowed_bytes.to_vec());
        let decrypt_ptr = verify_borrowed.get_data().as_ptr();
        // Wrong key fails authentication in-place without reallocating or mutating the buffer
        let wrong_key = S3nomiPayload::derive_key_from_passphrase("WrongKey!2026");
        assert!(verify_borrowed.decrypt_envelope_with_key(wrong_key).is_err());
        assert_eq!(verify_borrowed.get_data().as_ptr(), decrypt_ptr);
        assert_eq!(verify_borrowed.get_data(), &borrowed_bytes[..]);

        verify_borrowed
            .decrypt_envelope_with_key(key)
            .expect("decrypt borrowed envelope");
        assert_eq!(verify_borrowed.get_data().as_ptr(), decrypt_ptr);
        assert_eq!(verify_borrowed.get_data(), plaintext.as_slice());

        // `to_envelope_bytes_with_key` on an already-encrypted payload returns exact bytes without double-encrypting
        let mut pre_enc = S3nomiPayload::new(plaintext.clone());
        pre_enc.encrypt_envelope_with_key(key).unwrap();
        let pre_enc_bytes = pre_enc.to_envelope_bytes_with_key(key).unwrap();
        assert_eq!(&pre_enc_bytes[..], pre_enc.get_data());

        // 4. `encrypt_chacha20` reserves exact 16-byte tag capacity (no 2x exponential growth)
        //    and `decrypt_chacha20` rejects ciphertexts shorter than 16 bytes.
        let mut exact_vec = Vec::with_capacity(1024);
        exact_vec.extend_from_slice(&plaintext[..1024]);
        assert_eq!(exact_vec.capacity(), 1024);
        let mut chacha_payload = S3nomiPayload::new(exact_vec);
        chacha_payload
            .encrypt_chacha20(key, [0x11u8; 12])
            .expect("encrypt_chacha20");
        assert_eq!(chacha_payload.len(), 1024 + ENVELOPE_TAG_LEN);
        assert_eq!(chacha_payload.data.capacity(), 1024 + ENVELOPE_TAG_LEN);

        let mut short_ct = S3nomiPayload::new(vec![0xAAu8; 15]);
        let short_err = short_ct
            .decrypt_chacha20(key, [0x11u8; 12])
            .unwrap_err();
        assert!(short_err.contains("ciphertext too short"));
    }

    #[test]
    fn test_derive_payload_key_and_entropy_reuse() {
        let master1 = S3nomiPayload::derive_key_from_passphrase("MasterPass-Alpha!2026");
        let master2 = S3nomiPayload::derive_key_from_passphrase("MasterPass-Beta!2026");
        let salt1 = [0x11u8; 16];
        let salt2 = [0x22u8; 16];

        let sub1 = S3nomiPayload::derive_payload_key(&master1, &salt1);
        let sub1_repeat = S3nomiPayload::derive_payload_key(&master1, &salt1);
        let sub_diff_salt = S3nomiPayload::derive_payload_key(&master1, &salt2);
        let sub_diff_master = S3nomiPayload::derive_payload_key(&master2, &salt1);

        assert_eq!(sub1, sub1_repeat);
        assert_ne!(sub1, master1);
        assert_ne!(sub1, sub_diff_salt);
        assert_ne!(sub1, sub_diff_master);
        assert_eq!(
            S3nomiPayload::derive_key_with_salt("MasterPass-Alpha!2026", salt1).unwrap(),
            sub1
        );

        // Verify is_entropy_valid_for_entropy matches is_entropy_valid without recomputing entropy
        let rand_payload = S3nomiPayload::random_bytes(4096).unwrap();
        let ent = rand_payload.compute_entropy();
        assert_eq!(
            rand_payload.is_entropy_valid_for_entropy(ent),
            rand_payload.is_entropy_valid()
        );
        assert!(rand_payload.is_entropy_valid_for_entropy(ent));

        let ascii_payload = S3nomiPayload::new(b"plaintext ascii content".to_vec());
        let ascii_ent = ascii_payload.compute_entropy();
        assert!(!ascii_payload.is_entropy_valid_for_entropy(ascii_ent));
        assert_eq!(
            ascii_payload.is_entropy_valid_for_entropy(ascii_ent),
            ascii_payload.is_entropy_valid()
        );
    }
}



