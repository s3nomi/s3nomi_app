#[cfg(not(target_arch = "wasm32"))]
use std::io::Read;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto_v3::{
    derive_key_from_passphrase_sync, generate_nonce as generate_csprng_nonce,
    open_first_chunk_v3_preview, open_v3_envelope_in_place, seal_single_chunk_v3_in_place,
    seal_v3_in_place, seal_v3_slice, ENVELOPE_OVERHEAD_LEN, ENVELOPE_TAG_LEN,
    STREAM_CHUNK_PLAIN_LEN,
};
use crate::errors::S3nomiError;

/// Maximum in-memory buffer size for `S3nomiPayload` studio/preview handles (64 MiB).
/// Larger files use streaming file/multipart APIs (`crate::crypto_v3::MAX_STREAM_UPLOAD_BYTES`).
pub const MAX_PAYLOAD_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// Fixed read window (`64 KiB`) for bounded, fallible file/stream reads in `S3nomiPayload`
/// (`32.1`), mirroring `crate::s3_client::retry::BOUNDED_READ_CHUNK_BYTES`.
#[cfg(not(target_arch = "wasm32"))]
const BOUNDED_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum number of leading bytes inspected for magic headers and Shannon entropy,
/// shared directly with `s3nomi::gateway::inspection::MAX_INSPECTION_BYTES` (256 KiB).
pub use s3nomi_inspection::MAX_INSPECTION_BYTES;

/// In-memory payload buffer held entirely on the Rust heap (or WASM linear memory).
/// Wrapped as RustAutoOpaque so that Payload Studio buffers and S3 preview frames
/// never get duplicated or moved across the Web/WASM FFI boundary by value.
#[derive(Debug, Clone)]
#[frb(opaque)]
pub struct S3nomiPayload {
    data: Zeroizing<Vec<u8>>,
    encrypted: bool,
    envelope_encrypted: bool,
}

impl S3nomiPayload {
    /// Returns the maximum permitted byte length (`64 MiB`) for in-memory `S3nomiPayload` handles.
    #[frb(sync)]
    pub fn max_buffer_bytes() -> usize {
        MAX_PAYLOAD_BUFFER_BYTES
    }

    /// Create a new payload from raw bytes.
    #[frb(sync)]
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data: Zeroizing::new(data),
            encrypted: false,
            envelope_encrypted: false,
        }
    }

    /// Creates a new payload from raw bytes after enforcing `MAX_PAYLOAD_BUFFER_BYTES` (`64 MiB`),
    /// zeroizing `data` immediately if the allocation ceiling is exceeded (`29.23`, `29.67`).
    #[frb(sync)]
    pub fn from_bytes_checked(mut data: Vec<u8>) -> Result<Self, S3nomiError> {
        if data.len() > MAX_PAYLOAD_BUFFER_BYTES {
            let actual_mb = data.len() / (1024 * 1024);
            data.zeroize();
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "File size ({actual_mb} MB) exceeds maximum permitted allocation of {} MB",
                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
            )));
        }
        Ok(Self {
            data: Zeroizing::new(data),
            encrypted: false,
            envelope_encrypted: false,
        })
    }

    /// Create a new payload initialized with pseudo-random high-entropy bytes of specified length.
    #[frb(sync)]
    pub fn random_bytes(len: usize) -> Result<Self, S3nomiError> {
        if len > MAX_PAYLOAD_BUFFER_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Requested buffer exceeds maximum permitted allocation of {} MB",
                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
            )));
        }
        // Fallible preallocation (`32.1`): on `wasm32` an infallible `vec![0u8; len]` OOM is a
        // `panic = "abort"` trap inside the Web Worker; surface `ObjectTooLargeForBuffer` instead.
        let mut buf: Vec<u8> = Vec::new();
        if len > 0 && buf.try_reserve_exact(len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {len} bytes for random payload buffer"
            )));
        }
        buf.resize(len, 0);
        getrandom::getrandom(&mut buf)
            .map_err(|e| S3nomiError::internal(format!("Failed to generate random bytes: {e}")))?;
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
    /// delegating directly to `s3nomi_inspection::is_slice_entropy_valid` and running a full-stream
    /// `64 KiB` `TailEntropyScanner` pass across payloads larger than `MAX_INSPECTION_BYTES` (`43.1`).
    #[frb(sync)]
    pub fn is_entropy_valid(&self) -> bool {
        if !s3nomi_inspection::is_slice_entropy_valid(self.inspection_slice()) {
            return false;
        }
        if self.data.len() <= MAX_INSPECTION_BYTES {
            return true;
        }
        let mut head = s3nomi_inspection::InspectionBuffer::new();
        head.extend_from_slice(self.inspection_slice());
        let mut scanner = s3nomi_inspection::TailEntropyScanner::new();
        for chunk in self.data.chunks(65_536) {
            scanner.push_chunk(chunk);
            if scanner.streaming_violation().is_some() {
                return false;
            }
        }
        scanner.is_tail_encrypted(&head)
    }

    /// Computes BLAKE3 cryptographic hash of the payload in hex format.
    #[frb(sync)]
    pub fn blake3_digest(&self) -> String {
        blake3::hash(&self.data).to_hex().to_string()
    }

    /// Derives a cryptographically secure 256-bit vault master key from `(passphrase, tenant_id)`
    /// using Argon2id (`m = 64 MiB`, `t = 3`, `p = 1`) off the main UI thread.
    pub fn derive_key_from_passphrase(
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<[u8; 32], S3nomiError> {
        derive_key_from_passphrase_sync(passphrase, tenant_id)
    }

    /// Generates a cryptographically secure 96-bit (12-byte) nonce using CSPRNG.
    #[frb(sync)]
    pub fn generate_nonce() -> Result<[u8; 12], S3nomiError> {
        generate_csprng_nonce()
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption using a tenant-salted Argon2id key
    /// and a fresh CSPRNG 12-byte nonce (runs asynchronously off the UI thread).
    pub fn encrypt_with_passphrase(
        &mut self,
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<[u8; 12], S3nomiError> {
        let key = Zeroizing::new(derive_key_from_passphrase_sync(passphrase, tenant_id)?);
        let nonce = Self::generate_nonce()?;
        self.encrypt_chacha20(*key, nonce)?;
        Ok(nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 decryption using a tenant-salted Argon2id key
    /// and the specified 12-byte nonce (runs asynchronously off the UI thread).
    pub fn decrypt_with_passphrase(
        &mut self,
        passphrase: &str,
        tenant_id: &str,
        nonce: [u8; 12],
    ) -> Result<(), S3nomiError> {
        let key = Zeroizing::new(derive_key_from_passphrase_sync(passphrase, tenant_id)?);
        self.decrypt_chacha20(*key, nonce)
    }

    /// Performs in-place zero-knowledge ChaCha20-Poly1305 encryption on the buffer.
    /// Appends the 16-byte Poly1305 MAC tag to the payload.
    #[frb(sync)]
    pub fn encrypt_chacha20(
        &mut self,
        mut key: [u8; 32],
        nonce: [u8; 12],
    ) -> Result<(), S3nomiError> {
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        // Fallible tag reservation (`32.1`, `32.13`): never `try_reserve` directly on the
        // non-empty `Zeroizing<Vec<u8>>` plaintext — a moving reallocation would free the old
        // plaintext block unzeroized. `ensure_seal_capacity` relocates into a fresh
        // exact-capacity vector and zeroizes the old allocation before the swap, and acquires
        // ALL capacity before any byte is encrypted (atomic seal contract).
        let tag_reserve_len = self.data.len() + ENVELOPE_TAG_LEN;
        crate::crypto_v3::ensure_seal_capacity(&mut self.data, tag_reserve_len).map_err(|_| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {} bytes for the AEAD tag on a {} byte payload",
                ENVELOPE_TAG_LEN,
                tag_reserve_len - ENVELOPE_TAG_LEN
            ))
        })?;
        let tag = cipher
            .encrypt_in_place_detached(nonce, b"", &mut *self.data)
            .map_err(|e| S3nomiError::internal(format!("Encryption failure: {e}")))?;
        self.data.extend_from_slice(tag.as_slice());

        self.encrypted = true;
        Ok(())
    }

    /// Performs in-place ChaCha20-Poly1305 decryption on the buffer.
    #[frb(sync)]
    pub fn decrypt_chacha20(
        &mut self,
        mut key: [u8; 32],
        nonce: [u8; 12],
    ) -> Result<(), S3nomiError> {
        if self.data.len() < ENVELOPE_TAG_LEN {
            key.zeroize();
            return Err(S3nomiError::aead_decryption_failed(
                "Decryption failure: ciphertext too short",
            ));
        }
        let cipher = ChaCha20Poly1305::new((&key).into());
        key.zeroize();
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce);

        let tag_offset = self.data.len() - ENVELOPE_TAG_LEN;
        let tag = chacha20poly1305::Tag::clone_from_slice(&self.data[tag_offset..]);
        cipher
            .decrypt_in_place_detached(nonce, b"", &mut self.data[..tag_offset], &tag)
            .map_err(|e| S3nomiError::aead_decryption_failed(format!("Decryption failure: {e}")))?;
        self.data[tag_offset..].zeroize();
        self.data.truncate(tag_offset);

        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Slices a chunk out of the buffer, returning a new opaque S3nomiPayload
    /// without serializing or copying bytes over the Dart bridge.
    #[frb(sync)]
    pub fn slice_chunk(&self, offset: usize, length: usize) -> Result<S3nomiPayload, S3nomiError> {
        if offset > self.data.len() {
            return Err(S3nomiError::internal(format!(
                "Offset {offset} is out of bounds (len: {})",
                self.data.len()
            )));
        }
        let end = offset.saturating_add(length).min(self.data.len());
        let chunk_len = end - offset;
        // Fallible reservation (`32.1`): `to_vec()` on a slice of up to 64 MiB is an infallible
        // allocation; on the shared 256 MiB `wasm32` heap an OOM there is a `panic = "abort"`
        // trap inside the Web Worker. `try_reserve_exact` surfaces it as a clean error instead.
        let mut chunk: Vec<u8> = Vec::new();
        if chunk_len > 0 && chunk.try_reserve_exact(chunk_len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {chunk_len} bytes for payload chunk slice"
            )));
        }
        chunk.extend_from_slice(&self.data[offset..end]);
        Ok(S3nomiPayload {
            data: Zeroizing::new(chunk),
            encrypted: self.encrypted,
            envelope_encrypted: false,
        })
    }

    /// Performs v3 STREAM ChaCha20-Poly1305 envelope encryption using a pre-derived 256-bit vault key.
    ///
    /// Single-chunk payloads (`<= 8 MiB`) with pre-reserved capacity (`from_file`) encrypt completely
    /// in-place with zero additional heap allocations, binding the 32-byte v3 header + chunk index +
    /// `is_final` flag into Poly1305 AAD.
    #[frb(sync)]
    pub fn encrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), S3nomiError> {
        let key_guard = Zeroizing::new(key);
        key.zeroize();
        if self.envelope_encrypted {
            return Ok(());
        }
        if self.data.len() <= STREAM_CHUNK_PLAIN_LEN {
            seal_single_chunk_v3_in_place(&mut self.data, *key_guard)?;
        } else {
            // In-place multi-chunk seal (`32.1`): `seal_v3_slice(&self.data)` would allocate a
            // second full-size wire buffer (>2x simultaneous heap peak, ~136 MiB for a 64 MiB
            // payload) on the shared 256 MiB `wasm32` heap.
            seal_v3_in_place(&mut self.data, *key_guard)?;
        }
        self.encrypted = true;
        self.envelope_encrypted = true;
        Ok(())
    }

    /// Produces an envelope-encrypted `bytes::Bytes` buffer from a borrowed `&S3nomiPayload`
    /// in a single pre-sized allocation without cloning `self` first.
    #[frb(ignore)]
    pub fn to_envelope_bytes_with_key(
        &self,
        mut key: [u8; 32],
    ) -> Result<bytes::Bytes, S3nomiError> {
        let key_guard = Zeroizing::new(key);
        key.zeroize();
        if self.envelope_encrypted {
            // Fallible copy (`32.1`): `Bytes::copy_from_slice` performs an infallible
            // allocation of up to 64 MiB; on the shared 256 MiB `wasm32` heap (already
            // burdened by the 64 MiB Argon2id arena and sibling Web Workers) an OOM there
            // is a `panic = "abort"` `unreachable` trap. Reserve fallibly first and surface
            // `ObjectTooLargeForBuffer` instead.
            let len = self.data.len();
            let mut vec: Vec<u8> = Vec::new();
            if len > 0 && vec.try_reserve_exact(len).is_err() {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Unable to reserve {len} bytes for envelope bytes copy"
                )));
            }
            vec.extend_from_slice(&self.data);
            return Ok(bytes::Bytes::from(vec));
        }
        let mut envelope = seal_v3_slice(&self.data, *key_guard)?;
        let vec = std::mem::take(&mut *envelope);
        Ok(bytes::Bytes::from(vec))
    }

    /// Consumes `self`, encrypting in-place if not already envelope-encrypted, and converts
    /// the inner `Vec<u8>` directly into `bytes::Bytes` with zero extra copies.
    #[frb(ignore)]
    pub fn into_envelope_bytes_with_key(
        mut self,
        mut key: [u8; 32],
    ) -> Result<bytes::Bytes, S3nomiError> {
        let key_guard = Zeroizing::new(key);
        key.zeroize();
        if !self.envelope_encrypted {
            self.encrypt_envelope_with_key(*key_guard)?;
        }
        Ok(bytes::Bytes::from(self.into_bytes()))
    }

    /// Performs v3 STREAM ChaCha20-Poly1305 envelope decryption using a 256-bit master key.
    /// Single-frame envelopes decrypt completely in-place without reallocating or mutating
    /// `self.data` on authentication failure; multi-frame v3 buffers verify every frame in order
    /// including `is_final == 1` on the terminal frame.
    #[frb(sync)]
    pub fn decrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), S3nomiError> {
        let key_guard = Zeroizing::new(key);
        key.zeroize();
        open_v3_envelope_in_place(&mut self.data, *key_guard)?;
        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Decrypts only the first frame (`chunk_index == 0`) from a leading byte range of a potentially
    /// multi-gigabyte v3 S3 object (e.g. `Range: bytes=0-8388655`).
    #[frb(ignore)]
    pub fn decrypt_first_chunk_preview(
        leading_wire_bytes: &[u8],
        total_object_wire_len: u64,
        mut key: [u8; 32],
    ) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(key);
        key.zeroize();
        let frame =
            open_first_chunk_v3_preview(leading_wire_bytes, total_object_wire_len, *key_guard)?;
        Ok(Self {
            data: frame,
            encrypted: false,
            envelope_encrypted: false,
        })
    }

    /// Performs v3 ChaCha20-Poly1305 envelope encryption using tenant-salted Argon2id key derivation
    /// (runs asynchronously off the UI thread).
    pub fn encrypt_envelope(
        &mut self,
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<(), S3nomiError> {
        if passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }
        if tenant_id.trim().is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        if self.envelope_encrypted {
            return Ok(());
        }
        let key = Zeroizing::new(derive_key_from_passphrase_sync(passphrase, tenant_id)?);
        self.encrypt_envelope_with_key(*key)
    }

    /// Performs v3 ChaCha20-Poly1305 envelope decryption using tenant-salted Argon2id key derivation
    /// (runs asynchronously off the UI thread).
    pub fn decrypt_envelope(
        &mut self,
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<(), S3nomiError> {
        if passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }
        if tenant_id.trim().is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        if self.data.len() < ENVELOPE_OVERHEAD_LEN {
            return Err(S3nomiError::internal(
                "Payload too short for ChaCha20-Poly1305 v3 envelope",
            ));
        }
        let key = Zeroizing::new(derive_key_from_passphrase_sync(passphrase, tenant_id)?);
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

    /// Create a new in-memory payload (up to 64 MiB, e.g. for Payload Studio) by reading a file
    /// directly from the filesystem on the Rust side. Larger files (> 64 MiB up to ~80 GiB) stream
    /// via `S3nomiSession::upload_file_from_path`.
    #[frb(sync)]
    pub fn from_file(file_path: &str) -> Result<Self, S3nomiError> {
        if file_path.trim().is_empty() {
            return Err(S3nomiError::filesystem_security(
                "File path cannot be empty",
            ));
        }
        if file_path.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: file path cannot contain '..' segments",
            ));
        }
        if file_path.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: file path cannot contain null bytes",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            return Err(S3nomiError::filesystem_security(format!(
                "Direct host filesystem path access is not supported in browser environments ({file_path}); use the browser file picker"
            )));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let max_bytes = MAX_PAYLOAD_BUFFER_BYTES as u64;
            let (file, file_len_u64) =
                crate::fs_security::open_verified_regular_file_read(file_path, max_bytes)?;
            let file_len = file_len_u64 as usize;
            let reserve_overhead = if file_len <= STREAM_CHUNK_PLAIN_LEN {
                ENVELOPE_OVERHEAD_LEN
            } else {
                crate::crypto_v3::ENVELOPE_HEADER_LEN
                    + file_len.div_ceil(STREAM_CHUNK_PLAIN_LEN) * ENVELOPE_TAG_LEN
            };
            let mut reserved: Vec<u8> = Vec::new();
            // Fallible preallocation (`32.1`): surface `ObjectTooLargeForBuffer` instead of an
            // allocator abort when the file + envelope overhead reservation cannot be honored.
            if reserved
                .try_reserve_exact(file_len.saturating_add(reserve_overhead))
                .is_err()
            {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Unable to reserve {} bytes to buffer file {file_path}",
                    file_len.saturating_add(reserve_overhead)
                )));
            }
            let mut data = Zeroizing::new(reserved);
            // Bounded, fallible growth loop (`32.1`): `Read::read_to_end` grows the `Vec`
            // infallibly with a doubling strategy, so a file that outgrew the `file_len`
            // reservation (race or filesystem discrepancy) would perform infallible
            // reallocations — a `panic = "abort"` `unreachable` trap on `wasm32`. Read
            // through a fixed 64 KiB window and `try_reserve` before every extend so
            // allocator pressure surfaces as a clean `ObjectTooLargeForBuffer` error.
            let mut chunk: Vec<u8> = Vec::new();
            if chunk.try_reserve_exact(BOUNDED_READ_CHUNK_BYTES).is_err() {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Unable to reserve {BOUNDED_READ_CHUNK_BYTES} bytes to stream file {file_path}"
                )));
            }
            chunk.resize(BOUNDED_READ_CHUNK_BYTES, 0);
            let mut stream = file.take(max_bytes + 1);
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        // Ceiling BEFORE reserve (`32.1`): on the `(max_bytes + 1)` sentinel byte
                        // at `len == capacity == max_bytes`, `Vec::try_reserve` would double
                        // capacity to `2 * max_bytes` (128 MiB for the 64 MiB limit) just to fail
                        // 2 lines later — an allocator OOM `unreachable` trap under
                        // `panic = "abort"` on `wasm32`.
                        if (data.len() as u64).saturating_add(n as u64) > max_bytes {
                            return Err(S3nomiError::object_too_large_for_buffer(format!(
                                "File size ({} MB) exceeds maximum permitted allocation of {} MB",
                                data.len() / (1024 * 1024),
                                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
                            )));
                        }
                        // Zeroizing relocation growth (`32.13`): `data` is a live plaintext
                        // `Zeroizing<Vec<u8>>` — a direct `try_reserve` that MOVES the block
                        // frees the old plaintext buffer unzeroized. Relocate into a fresh
                        // exact-capacity vector and zeroize the old allocation instead.
                        // Amortize: double the current length (bounded by `max_bytes`) so a
                        // file that outgrew its `file_len` reservation doesn't relocate every
                        // 64 KiB window — but ONLY when the existing capacity is insufficient,
                        // preserving the exact `file_len + overhead` pre-reservation.
                        let needed = data.len() + n;
                        if data.capacity() < needed {
                            let new_cap = needed.max((data.len() * 2).min(max_bytes as usize));
                            if crate::crypto_v3::try_grow_zeroizing_exact(
                                &mut data,
                                new_cap,
                                "bounded file read buffer",
                            )
                            .is_err()
                            {
                                return Err(S3nomiError::object_too_large_for_buffer(format!(
                                    "Unable to reserve memory while reading file {file_path}"
                                )));
                            }
                        }
                        data.extend_from_slice(&chunk[..n]);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(S3nomiError::internal(format!(
                            "Failed to read file {file_path}: {e}"
                        )))
                    }
                }
            }
            Ok(Self {
                data,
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
