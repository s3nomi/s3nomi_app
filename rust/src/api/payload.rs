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

/// Maximum number of leading bytes inspected for magic headers and Shannon entropy,
/// shared directly with `s3nomi::gateway::inspection::MAX_INSPECTION_BYTES` (256 KiB).
pub use s3nomi_inspection::MAX_INSPECTION_BYTES;

#[allow(unused_imports)]
pub(crate) use s3nomi_inspection::{
    detect_unencrypted_format_slice, extract_encrypted_container_payload,
    has_unencrypted_magic_header,
};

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
    /// delegating directly to `s3nomi_inspection::effective_entropy_threshold`.
    #[frb(ignore)]
    pub fn effective_entropy_threshold(eval_len: usize) -> f64 {
        s3nomi_inspection::effective_entropy_threshold(eval_len)
    }

    #[frb(ignore)]
    fn inspection_slice(&self) -> &[u8] {
        &self.data[..self.data.len().min(MAX_INSPECTION_BYTES)]
    }

    /// Calculates Shannon entropy of the payload in bits/byte,
    /// delegating directly to `s3nomi_inspection::compute_slice_entropy`.
    #[frb(sync)]
    pub fn compute_entropy(&self) -> f64 {
        s3nomi_inspection::compute_slice_entropy(self.inspection_slice())
    }

    #[frb(ignore)]
    pub fn is_entropy_valid_for_entropy(&self, entropy: f64) -> bool {
        s3nomi_inspection::is_slice_entropy_valid_for_entropy(self.inspection_slice(), entropy)
    }

    /// Returns whether this payload satisfies S3nomi's zero-knowledge encryption and entropy inspection rules,
    /// delegating directly to `s3nomi_inspection::is_slice_entropy_valid`.
    #[frb(sync)]
    pub fn is_entropy_valid(&self) -> bool {
        s3nomi_inspection::is_slice_entropy_valid(self.inspection_slice())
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
        let mut derived = hasher.finalize();
        hasher.zeroize();
        let out = *derived.as_bytes();
        derived.zeroize();
        out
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
        if file_path.trim().is_empty() {
            return Err("File path cannot be empty".to_string());
        }
        let trimmed = file_path;
        if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
            return Err("Path traversal error: file path cannot contain '..' segments".to_string());
        }
        if trimmed.contains('\0') {
            return Err("Path traversal error: file path cannot contain null bytes".to_string());
        }
        #[cfg(target_arch = "wasm32")]
        {
            return Err(format!(
                "Direct host filesystem path access is not supported in browser environments ({trimmed}); use the browser file picker"
            ));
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
mod tests;
