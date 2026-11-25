use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::errors::S3nomiError;
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use flutter_rust_bridge::frb;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// 4-byte v3 envelope magic + version tag (`b"S3N\x03"`).
/// Byte `0x03` is non-ASCII-graphic, ensuring `< 256` byte envelopes (including 0-byte plaintexts)
/// never trigger printable-ASCII rejection in `s3nomi_inspection`.
pub const ENVELOPE_MAGIC_V3: [u8; 4] = *b"S3N\x03";

/// Production cross-platform Argon2id v0x13 parameter profile (`m = 64 MiB`, `t = 3`, `p = 1`).
/// Identical across Native and Web/WASM so ciphertexts are 100% cross-platform interoperable.
pub const KDF_PROFILE_ARGON2ID_64MIB: u8 = 0x01;
pub const ARGON2ID_M_COST_KIB: u32 = 65_536;
pub const ARGON2ID_T_COST: u32 = 3;
pub const ARGON2ID_P_COST: u32 = 1;

/// Default log2 plaintext chunk size (`2^23 = 8,388,608` bytes = 8 MiB).
/// Every non-final chunk (`8 MiB + 16B tag`) exceeds S3's 5 MiB minimum `UploadPart` floor.
pub const DEFAULT_STREAM_CHUNK_SHIFT: u8 = 23;
pub const MIN_STREAM_CHUNK_SHIFT: u8 = 16; // 64 KiB lower bound on header parsing
pub const MAX_STREAM_CHUNK_SHIFT: u8 = 24; // 16 MiB upper bound on header parsing
pub const STREAM_CHUNK_PLAIN_LEN: usize = 1usize << (DEFAULT_STREAM_CHUNK_SHIFT as usize);

/// Envelope header and authentication tag constants for v3 STREAM framing:
/// Header (`32B`): `[4B magic ("S3N\x03") || 1B kdf_profile || 1B chunk_shift || 2B reserved (0) || 16B salt || 8B base_nonce]`
/// Chunk 0 wire:   `[32B header || ciphertext_0 (<= chunk_size) || 16B Poly1305 tag]`
/// Chunk i>=1 wire:`[ciphertext_i (<= chunk_size) || 16B Poly1305 tag]`
pub const ENVELOPE_SALT_LEN: usize = 16;
pub const ENVELOPE_BASE_NONCE_LEN: usize = 8;
pub const ENVELOPE_NONCE_LEN: usize = 12;
pub const ENVELOPE_HEADER_LEN: usize = 32;
pub const ENVELOPE_TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD_LEN: usize = ENVELOPE_HEADER_LEN + ENVELOPE_TAG_LEN;
pub const STREAM_FRAME_WIRE_LEN: usize = STREAM_CHUNK_PLAIN_LEN + ENVELOPE_TAG_LEN;
pub const STREAM_CHUNK_AAD_LEN: usize = ENVELOPE_HEADER_LEN + 4 + 1;

/// Maximum in-memory buffer size for `S3nomiPayload` studio/preview handles (64 MiB).
/// Larger files use streaming file/multipart APIs (`MAX_STREAM_UPLOAD_BYTES`).
pub const MAX_PAYLOAD_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// Maximum S3 Multipart Upload parts (`10,000`) and resulting ~80 GiB streaming upload ceiling.
pub const MAX_STREAM_PARTS: u32 = 10_000;
pub const MAX_STREAM_UPLOAD_BYTES: u64 =
    (MAX_STREAM_PARTS as u64) * (STREAM_CHUNK_PLAIN_LEN as u64);

/// Authenticated JSON domain marker inside per-bucket v3 vault canary objects (`29.5`, `29.6`).
pub const VAULT_CANARY_MAGIC_V3: &str = "s3nomi-vault-canary-v3";

/// Size of each per-canary salted identifier tag (`16B` tenant tag and `16B` key tag) (`29.6`).
pub const VAULT_CANARY_TAG_LEN: usize = 16;

/// Trailing `[16B salted_tenant_tag || 16B salted_key_tag]` appended to `.s3nomi-vault-canary.v3`
/// and cryptographically cross-verified inside the authenticated v3 AEAD payload (`29.6`, `29.37`).
pub const VAULT_CANARY_TRAILER_LEN: usize = VAULT_CANARY_TAG_LEN * 2;

/// Maximum number of leading bytes inspected for magic headers and Shannon entropy,
/// shared directly with `s3nomi::gateway::inspection::MAX_INSPECTION_BYTES` (256 KiB).
pub use s3nomi_inspection::MAX_INSPECTION_BYTES;

#[allow(unused_imports)]
pub(crate) use s3nomi_inspection::{
    detect_unencrypted_format_slice, extract_encrypted_container_payload,
    has_unencrypted_magic_header,
};

/// Parsed 32-byte v3 envelope header.
#[frb(ignore)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeaderV3 {
    pub kdf_profile: u8,
    pub chunk_shift: u8,
    pub salt: [u8; 16],
    pub base_nonce: [u8; 8],
}

#[frb(ignore)]
impl EnvelopeHeaderV3 {
    pub fn new(chunk_shift: u8, salt: [u8; 16], base_nonce: [u8; 8]) -> Result<Self, S3nomiError> {
        if !(MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).contains(&chunk_shift) {
            return Err(S3nomiError::internal(format!(
                "Unsupported v3 chunk_shift {chunk_shift} (expected {MIN_STREAM_CHUNK_SHIFT}..={MAX_STREAM_CHUNK_SHIFT})"
            )));
        }
        Ok(Self {
            kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
            chunk_shift,
            salt,
            base_nonce,
        })
    }

    #[inline]
    pub fn chunk_plain_len(&self) -> usize {
        1usize << (self.chunk_shift as usize)
    }

    #[inline]
    pub fn chunk_wire_len(&self) -> usize {
        self.chunk_plain_len() + ENVELOPE_TAG_LEN
    }

    pub fn encode(&self) -> [u8; ENVELOPE_HEADER_LEN] {
        let mut out = [0u8; ENVELOPE_HEADER_LEN];
        out[0..4].copy_from_slice(&ENVELOPE_MAGIC_V3);
        out[4] = self.kdf_profile;
        out[5] = self.chunk_shift;
        out[6] = 0;
        out[7] = 0;
        out[8..24].copy_from_slice(&self.salt);
        out[24..32].copy_from_slice(&self.base_nonce);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, S3nomiError> {
        if bytes.len() < ENVELOPE_HEADER_LEN {
            return Err(S3nomiError::internal(
                "Payload too short for ChaCha20-Poly1305 v3 envelope",
            ));
        }
        if bytes[0..4] != ENVELOPE_MAGIC_V3 {
            return Err(S3nomiError::internal(
                "Invalid or unsupported envelope header (expected S3N\\x03 v3 magic)",
            ));
        }
        let kdf_profile = bytes[4];
        if kdf_profile != KDF_PROFILE_ARGON2ID_64MIB {
            return Err(S3nomiError::internal(format!(
                "Unsupported v3 KDF profile 0x{kdf_profile:02x} (expected 0x{:02x})",
                KDF_PROFILE_ARGON2ID_64MIB
            )));
        }
        let chunk_shift = bytes[5];
        if !(MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).contains(&chunk_shift) {
            return Err(S3nomiError::internal(format!(
                "Invalid v3 envelope chunk_shift {chunk_shift} (allowed {MIN_STREAM_CHUNK_SHIFT}..={MAX_STREAM_CHUNK_SHIFT})"
            )));
        }
        if bytes[6] != 0 || bytes[7] != 0 {
            return Err(S3nomiError::internal(
                "Unsupported non-zero reserved flags in v3 envelope header",
            ));
        }
        let mut salt = [0u8; ENVELOPE_SALT_LEN];
        salt.copy_from_slice(&bytes[8..24]);
        let mut base_nonce = [0u8; ENVELOPE_BASE_NONCE_LEN];
        base_nonce.copy_from_slice(&bytes[24..32]);
        Ok(Self {
            kdf_profile,
            chunk_shift,
            salt,
            base_nonce,
        })
    }
}

/// Deterministic $O(1)$ wire layout calculator for a v3 STREAM object of `total_wire_len` bytes.
#[frb(ignore)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3WireLayout {
    pub header: EnvelopeHeaderV3,
    pub total_wire_len: u64,
    pub total_plaintext_len: u64,
    pub total_chunks: u32,
}

#[frb(ignore)]
impl V3WireLayout {
    pub fn compute(header: EnvelopeHeaderV3, total_wire_len: u64) -> Result<Self, S3nomiError> {
        if total_wire_len < ENVELOPE_OVERHEAD_LEN as u64 {
            return Err(S3nomiError::internal(format!(
                "Truncated v3 object: wire size {total_wire_len} < minimum {} bytes",
                ENVELOPE_OVERHEAD_LEN
            )));
        }
        let body_len = total_wire_len - (ENVELOPE_HEADER_LEN as u64);
        let full_frame_wire = header.chunk_wire_len() as u64;

        let total_chunks_u64 = if body_len <= full_frame_wire {
            1
        } else {
            let rem = body_len % full_frame_wire;
            // Every non-first final chunk must carry >= 1 plaintext byte + 16-byte Poly1305 tag (>= 17 bytes).
            if rem != 0 && rem <= ENVELOPE_TAG_LEN as u64 {
                return Err(S3nomiError::internal(format!(
                    "Corrupt or truncated v3 stream: trailing frame length {rem} cannot hold ciphertext + 16-byte tag"
                )));
            }
            body_len.div_ceil(full_frame_wire)
        };

        if total_chunks_u64 > (0x7FFF_FFFFu64) {
            return Err(S3nomiError::internal(
                "v3 stream exceeds maximum supported chunk count",
            ));
        }
        let total_chunks = total_chunks_u64 as u32;
        let total_tag_bytes = total_chunks_u64
            .checked_mul(ENVELOPE_TAG_LEN as u64)
            .ok_or_else(|| S3nomiError::internal("v3 stream tag overhead overflow"))?;
        let total_plaintext_len = body_len.checked_sub(total_tag_bytes).ok_or_else(|| {
            S3nomiError::internal("Truncated v3 stream: insufficient bytes for Poly1305 tags")
        })?;

        Ok(Self {
            header,
            total_wire_len,
            total_plaintext_len,
            total_chunks,
        })
    }

    /// Returns `(start_offset, end_exclusive)` in the S3 object for `chunk_index` (`0..total_chunks`).
    /// Note that `chunk_index == 0` includes the leading 32-byte `EnvelopeHeaderV3`.
    pub fn chunk_wire_range(&self, chunk_index: u32) -> Result<(u64, u64), S3nomiError> {
        if chunk_index >= self.total_chunks {
            return Err(S3nomiError::internal(format!(
                "Chunk index {chunk_index} out of bounds (total_chunks: {})",
                self.total_chunks
            )));
        }
        let full_frame_wire = self.header.chunk_wire_len() as u64;
        if chunk_index == 0 {
            let end = ((ENVELOPE_HEADER_LEN as u64) + full_frame_wire).min(self.total_wire_len);
            Ok((0, end))
        } else {
            let start = (ENVELOPE_HEADER_LEN as u64) + (chunk_index as u64) * full_frame_wire;
            let end = (start + full_frame_wire).min(self.total_wire_len);
            Ok((start, end))
        }
    }
}

/// Derives a unique 96-bit (12-byte) ChaCha20-Poly1305 nonce from the 64-bit random file
/// `base_nonce`, 31-bit `chunk_index`, and 1-bit `is_final` flag:
/// `nonce = [base_nonce (8B) || ((chunk_index << 1) | is_final).to_be_bytes() (4B)]`.
#[frb(ignore)]
#[inline]
pub fn derive_stream_chunk_nonce(
    base_nonce: &[u8; 8],
    chunk_index: u32,
    is_final: bool,
) -> Result<[u8; 12], S3nomiError> {
    if chunk_index > 0x7FFF_FFFF {
        return Err(S3nomiError::internal(
            "STREAM chunk index exceeds 31-bit counter limit",
        ));
    }
    let mut nonce = [0u8; 12];
    nonce[0..8].copy_from_slice(base_nonce);
    let counter_word = (chunk_index << 1) | u32::from(is_final);
    nonce[8..12].copy_from_slice(&counter_word.to_be_bytes());
    Ok(nonce)
}

/// Constructs the 37-byte per-chunk Poly1305 AAD:
/// `file_header (32B) || chunk_index (u32 BE, 4B) || is_final (u8, 1B)`.
#[frb(ignore)]
#[inline]
pub fn build_stream_chunk_aad(
    header_bytes: &[u8; 32],
    chunk_index: u32,
    is_final: bool,
) -> [u8; 37] {
    let mut aad = [0u8; 37];
    aad[0..ENVELOPE_HEADER_LEN].copy_from_slice(header_bytes);
    aad[ENVELOPE_HEADER_LEN..ENVELOPE_HEADER_LEN + 4].copy_from_slice(&chunk_index.to_be_bytes());
    aad[ENVELOPE_HEADER_LEN + 4] = u8::from(is_final);
    aad
}

/// Stateful v3 STREAM encryptor producing authenticated ChaCha20-Poly1305 frames.
#[frb(ignore)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StreamEncryptorV3 {
    #[zeroize(skip)]
    header: EnvelopeHeaderV3,
    header_bytes: [u8; 32],
    payload_key: [u8; 32],
    chunk_index: u32,
    finished: bool,
}

#[frb(ignore)]
impl StreamEncryptorV3 {
    pub fn new(mut master_key: [u8; 32], chunk_shift: u8) -> Result<Self, S3nomiError> {
        let salt = match S3nomiPayload::generate_salt() {
            Ok(s) => s,
            Err(e) => {
                master_key.zeroize();
                return Err(e);
            }
        };
        let base_nonce = match S3nomiPayload::generate_base_nonce() {
            Ok(n) => n,
            Err(e) => {
                master_key.zeroize();
                return Err(e);
            }
        };
        let header = match EnvelopeHeaderV3::new(chunk_shift, salt, base_nonce) {
            Ok(h) => h,
            Err(e) => {
                master_key.zeroize();
                return Err(e);
            }
        };
        let header_bytes = header.encode();
        let payload_key = S3nomiPayload::derive_payload_key_v3(
            &master_key,
            header.kdf_profile,
            header.chunk_shift,
            &header.salt,
        );
        master_key.zeroize();
        Ok(Self {
            header,
            header_bytes,
            payload_key,
            chunk_index: 0,
            finished: false,
        })
    }

    #[inline]
    pub fn header(&self) -> &EnvelopeHeaderV3 {
        &self.header
    }

    #[inline]
    pub fn header_bytes(&self) -> &[u8; ENVELOPE_HEADER_LEN] {
        &self.header_bytes
    }

    #[inline]
    pub fn chunk_plain_len(&self) -> usize {
        self.header.chunk_plain_len()
    }

    #[inline]
    pub fn next_chunk_index(&self) -> u32 {
        self.chunk_index
    }

    #[inline]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Encrypts `plaintext_chunk` into its wire representation:
    /// - For `chunk_index == 0`: `[32B header || ciphertext || 16B tag]`
    /// - For `chunk_index >= 1`: `[ciphertext || 16B tag]`
    pub fn encrypt_chunk(
        &mut self,
        plaintext_chunk: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, S3nomiError> {
        if self.finished {
            return Err(S3nomiError::internal("STREAM encryptor already finalized"));
        }
        let max_chunk = self.chunk_plain_len();
        if plaintext_chunk.len() > max_chunk {
            return Err(S3nomiError::internal(format!(
                "Plaintext chunk length {} exceeds configured chunk size {max_chunk}",
                plaintext_chunk.len()
            )));
        }
        if !is_final && plaintext_chunk.len() != max_chunk {
            return Err(S3nomiError::internal(format!(
                "Non-final STREAM chunk {} must equal full chunk size {max_chunk} (got {})",
                self.chunk_index,
                plaintext_chunk.len()
            )));
        }
        if self.chunk_index > 0 && is_final && plaintext_chunk.is_empty() {
            return Err(S3nomiError::internal(
                "Trailing empty final chunk is invalid in multi-chunk v3 stream",
            ));
        }

        let nonce_bytes =
            derive_stream_chunk_nonce(&self.header.base_nonce, self.chunk_index, is_final)?;
        let aad = build_stream_chunk_aad(&self.header_bytes, self.chunk_index, is_final);
        let prefix_len = if self.chunk_index == 0 {
            ENVELOPE_HEADER_LEN
        } else {
            0
        };
        let total_len = prefix_len
            .checked_add(plaintext_chunk.len())
            .and_then(|n| n.checked_add(ENVELOPE_TAG_LEN))
            .ok_or_else(|| S3nomiError::internal("STREAM frame size overflow"))?;

        let mut out = Vec::with_capacity(total_len);
        if prefix_len > 0 {
            out.extend_from_slice(&self.header_bytes);
        }
        out.extend_from_slice(plaintext_chunk);

        let cipher = ChaCha20Poly1305::new((&self.payload_key).into());
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
        let tag = cipher
            .encrypt_in_place_detached(nonce, &aad, &mut out[prefix_len..])
            .map_err(|e| {
                S3nomiError::internal(format!(
                    "Encryption failure on chunk {}: {e}",
                    self.chunk_index
                ))
            })?;
        out.extend_from_slice(tag.as_slice());

        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| S3nomiError::internal("STREAM chunk index overflow"))?;
        if is_final {
            self.finished = true;
        }
        Ok(out)
    }
}

/// Stateful v3 STREAM decryptor verifying frame sequence, header AAD, and anti-truncation `is_final`.
#[frb(ignore)]
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StreamDecryptorV3 {
    #[zeroize(skip)]
    header: EnvelopeHeaderV3,
    header_bytes: [u8; 32],
    payload_key: [u8; 32],
    chunk_index: u32,
    finished: bool,
}

#[frb(ignore)]
impl StreamDecryptorV3 {
    pub fn from_header_bytes(
        mut master_key: [u8; 32],
        raw_header: &[u8],
    ) -> Result<Self, S3nomiError> {
        let header = match EnvelopeHeaderV3::decode(raw_header) {
            Ok(h) => h,
            Err(e) => {
                master_key.zeroize();
                return Err(e);
            }
        };
        let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
        header_bytes.copy_from_slice(&raw_header[..ENVELOPE_HEADER_LEN]);
        let payload_key = S3nomiPayload::derive_payload_key_v3(
            &master_key,
            header.kdf_profile,
            header.chunk_shift,
            &header.salt,
        );
        master_key.zeroize();
        Ok(Self {
            header,
            header_bytes,
            payload_key,
            chunk_index: 0,
            finished: false,
        })
    }

    #[inline]
    pub fn header(&self) -> &EnvelopeHeaderV3 {
        &self.header
    }

    #[inline]
    pub fn chunk_plain_len(&self) -> usize {
        self.header.chunk_plain_len()
    }

    #[inline]
    pub fn chunk_wire_len(&self) -> usize {
        self.header.chunk_wire_len()
    }

    #[inline]
    pub fn next_chunk_index(&self) -> u32 {
        self.chunk_index
    }

    #[inline]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Decrypts a single frame (`[ciphertext || 16B tag]`, WITHOUT the 32-byte file header) in-place,
    /// truncating the 16-byte Poly1305 tag after verification.
    pub fn decrypt_chunk_in_place(
        &mut self,
        frame_buf: &mut Vec<u8>,
        is_final: bool,
    ) -> Result<(), S3nomiError> {
        if self.finished {
            return Err(S3nomiError::aead_decryption_failed(
                "Trailing data after authenticated final v3 STREAM frame",
            ));
        }
        if frame_buf.len() < ENVELOPE_TAG_LEN {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Decryption failure: chunk {} shorter than 16-byte Poly1305 tag",
                self.chunk_index
            )));
        }
        let plain_len = frame_buf.len() - ENVELOPE_TAG_LEN;
        let max_chunk = self.chunk_plain_len();
        if plain_len > max_chunk {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Decryption failure: chunk {} plaintext length {plain_len} exceeds max {max_chunk}",
                self.chunk_index
            )));
        }
        if !is_final && plain_len != max_chunk {
            return Err(S3nomiError::aead_decryption_failed(format!(
                "Decryption failure: truncated non-final chunk {} ({plain_len} < {max_chunk} bytes)",
                self.chunk_index
            )));
        }
        if self.chunk_index > 0 && is_final && plain_len == 0 {
            return Err(S3nomiError::aead_decryption_failed(
                "Decryption failure: empty trailing final frame in multi-chunk v3 stream",
            ));
        }

        let nonce_bytes =
            derive_stream_chunk_nonce(&self.header.base_nonce, self.chunk_index, is_final)?;
        let aad = build_stream_chunk_aad(&self.header_bytes, self.chunk_index, is_final);
        let tag_offset = plain_len;
        let tag = chacha20poly1305::Tag::clone_from_slice(&frame_buf[tag_offset..]);
        let cipher = ChaCha20Poly1305::new((&self.payload_key).into());
        let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
        cipher
            .decrypt_in_place_detached(nonce, &aad, &mut frame_buf[..tag_offset], &tag)
            .map_err(|e| {
                S3nomiError::aead_decryption_failed(format!(
                    "Decryption failure on chunk {}: {e}",
                    self.chunk_index
                ))
            })?;

        frame_buf[tag_offset..].zeroize();
        frame_buf.truncate(tag_offset);
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| S3nomiError::internal("STREAM chunk index overflow"))?;
        if is_final {
            self.finished = true;
        }
        Ok(())
    }

    pub fn finish(self) -> Result<(), S3nomiError> {
        if !self.finished {
            return Err(S3nomiError::aead_decryption_failed(
                "Decryption failure: truncated stream missing authenticated final frame (is_final == 1)",
            ));
        }
        Ok(())
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, S3nomiError> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(S3nomiError::stream_interrupted(format!(
                    "Stream read failure: {e}"
                )))
            }
        }
    }
    Ok(total)
}

/// Streams a v3 encrypted reader into `writer` with bounded single-chunk (~8 MiB) memory
/// and a 1-byte EOF lookahead so truncated streams (`is_final == 0` at EOF) or trailing bytes
/// after `is_final == 1` deterministically fail Poly1305 authentication.
#[frb(ignore)]
pub fn decrypt_v3_reader_to_writer<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    master_key: [u8; 32],
    expected_wire_len: Option<u64>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<u64, S3nomiError> {
    let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
    let hdr_read = read_exact_or_eof(&mut reader, &mut header_bytes)?;
    if hdr_read < ENVELOPE_HEADER_LEN {
        let mut mk = master_key;
        mk.zeroize();
        if let Some(exp_wire) = expected_wire_len
            .filter(|&exp| exp >= ENVELOPE_HEADER_LEN as u64 && (hdr_read as u64) < exp)
        {
            return Err(S3nomiError::stream_interrupted(format!(
                "Truncated response stream: read {hdr_read} of {exp_wire} expected ciphertext bytes"
            )));
        }
        return Err(S3nomiError::internal(
            "Payload too short for ChaCha20-Poly1305 v3 envelope",
        ));
    }
    let mut total_wire_read = hdr_read as u64;
    let mut decryptor = StreamDecryptorV3::from_header_bytes(master_key, &header_bytes)?;
    if let Some(exp_wire) = expected_wire_len {
        let _ = V3WireLayout::compute(*decryptor.header(), exp_wire)?;
    }

    let frame_wire_cap = decryptor.chunk_wire_len();
    let mut frame_buf: Zeroizing<Vec<u8>> = Zeroizing::new(vec![0u8; frame_wire_cap]);
    let mut plain_written: u64 = 0;

    // 1-byte lookahead carried across iterations
    let mut carry_byte: Option<u8> = None;

    loop {
        if let Some(flag) = cancel_flag {
            if flag.load(Ordering::Relaxed) {
                return Err(S3nomiError::cancelled());
            }
        }

        frame_buf.resize(frame_wire_cap, 0);
        let mut filled = 0usize;
        if let Some(b) = carry_byte.take() {
            frame_buf[0] = b;
            filled = 1;
        }
        let got = read_exact_or_eof(&mut reader, &mut frame_buf[filled..])?;
        filled += got;
        total_wire_read = total_wire_read.saturating_add(got as u64);
        frame_buf.truncate(filled);

        // Peek 1 byte to determine whether EOF has been reached
        let mut lookahead = [0u8; 1];
        let peek_n = read_exact_or_eof(&mut reader, &mut lookahead)?;
        let is_final = if peek_n == 0 {
            true
        } else {
            total_wire_read = total_wire_read.saturating_add(1);
            carry_byte = Some(lookahead[0]);
            false
        };

        if is_final {
            if let Some(exp_wire) = expected_wire_len.filter(|&exp| total_wire_read < exp) {
                frame_buf.zeroize();
                return Err(S3nomiError::stream_interrupted(format!(
                    "Truncated response stream: read {total_wire_read} of {exp_wire} expected ciphertext bytes"
                )));
            }
        }

        decryptor.decrypt_chunk_in_place(&mut frame_buf, is_final)?;
        if !frame_buf.is_empty() {
            writer.write_all(&frame_buf).map_err(|e| {
                S3nomiError::internal(format!("Failed writing decrypted stream chunk: {e}"))
            })?;
            plain_written = plain_written.saturating_add(frame_buf.len() as u64);
        }
        frame_buf.zeroize();

        if is_final {
            break;
        }
    }

    decryptor.finish()?;
    if let Some(exp_wire) = expected_wire_len {
        if total_wire_read != exp_wire {
            return Err(S3nomiError::stream_interrupted(format!(
                "Truncated response stream: read {total_wire_read} of {exp_wire} expected ciphertext bytes"
            )));
        }
    }
    Ok(plain_written)
}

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
        let mut buf = vec![0u8; len];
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

    /// Derives a deterministic 128-bit domain-separated Argon2id salt from `tenant_id`.
    /// Rejects empty or whitespace-only tenant identifiers so key derivation never falls back
    /// to a shared global static salt.
    #[frb(ignore)]
    pub fn derive_tenant_master_salt(tenant_id: &str) -> Result<[u8; 16], S3nomiError> {
        let clean = tenant_id.trim();
        if clean.is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        let mut full = blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", clean.as_bytes());
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&full[..ENVELOPE_SALT_LEN]);
        full.zeroize();
        Ok(salt)
    }

    /// Stretches `key_material` with `salt` using the unified cross-platform Argon2id v0x13
    /// parameter tuple (`m = 64 MiB`, `t = 3`, `p = 1`, 32-byte output).
    #[frb(ignore)]
    pub fn derive_argon2id_key(key_material: &[u8], salt: &[u8; 16]) -> [u8; 32] {
        const ARGON2ID_PARAMS: argon2::Params = match argon2::Params::new(
            ARGON2ID_M_COST_KIB,
            ARGON2ID_T_COST,
            ARGON2ID_P_COST,
            Some(32),
        ) {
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

    /// Derives a per-object 256-bit AEAD subkey from a 256-bit Argon2id-stretched vault master key,
    /// KDF/chunk header parameters, and 16-byte CSPRNG object salt using BLAKE3 in keyed PRF mode.
    #[frb(ignore)]
    pub fn derive_payload_key_v3(
        master_key: &[u8; 32],
        kdf_profile: u8,
        chunk_shift: u8,
        salt: &[u8; 16],
    ) -> [u8; 32] {
        const SUBKEY_DOMAIN: &[u8] = b"s3nomi-v3-envelope-subkey:";
        let mut hasher = blake3::Hasher::new_keyed(master_key);
        hasher.update(SUBKEY_DOMAIN);
        hasher.update(&[kdf_profile, chunk_shift]);
        hasher.update(salt);
        let mut derived = hasher.finalize();
        hasher.zeroize();
        let out = *derived.as_bytes();
        derived.zeroize();
        out
    }

    /// Convenience wrapper deriving the v3 per-object AEAD subkey with default header parameters.
    #[frb(ignore)]
    pub fn derive_payload_key(master_key: &[u8; 32], salt: &[u8; 16]) -> [u8; 32] {
        Self::derive_payload_key_v3(
            master_key,
            KDF_PROFILE_ARGON2ID_64MIB,
            DEFAULT_STREAM_CHUNK_SHIFT,
            salt,
        )
    }

    /// Generates a cryptographically secure 128-bit (16-byte) object salt using CSPRNG.
    #[frb(ignore)]
    pub fn generate_salt() -> Result<[u8; 16], S3nomiError> {
        let mut salt = [0u8; 16];
        getrandom::getrandom(&mut salt)
            .map_err(|e| S3nomiError::internal(format!("Failed to generate CSPRNG salt: {e}")))?;
        Ok(salt)
    }

    /// Generates a cryptographically secure 64-bit (8-byte) STREAM file base nonce using CSPRNG.
    #[frb(ignore)]
    pub fn generate_base_nonce() -> Result<[u8; 8], S3nomiError> {
        let mut base = [0u8; 8];
        getrandom::getrandom(&mut base).map_err(|e| {
            S3nomiError::internal(format!("Failed to generate CSPRNG base nonce: {e}"))
        })?;
        Ok(base)
    }

    /// Derives a per-object 256-bit AEAD subkey from `(passphrase, tenant_id)` and a 16-byte object salt.
    #[frb(ignore)]
    pub fn derive_key_with_salt(
        passphrase: &str,
        tenant_id: &str,
        salt: [u8; 16],
    ) -> Result<[u8; 32], S3nomiError> {
        let master_key = Zeroizing::new(Self::derive_key_from_passphrase_sync(
            passphrase, tenant_id,
        )?);
        Ok(Self::derive_payload_key(&master_key, &salt))
    }

    #[frb(ignore)]
    pub fn derive_key_from_passphrase_sync(
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<[u8; 32], S3nomiError> {
        if passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }
        let mut tenant_salt = Self::derive_tenant_master_salt(tenant_id)?;
        let out = Self::derive_argon2id_key(passphrase.as_bytes(), &tenant_salt);
        tenant_salt.zeroize();
        Ok(out)
    }

    /// Derives a cryptographically secure 256-bit vault master key from `(passphrase, tenant_id)`
    /// using Argon2id (`m = 64 MiB`, `t = 3`, `p = 1`) off the main UI thread.
    pub fn derive_key_from_passphrase(
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<[u8; 32], S3nomiError> {
        Self::derive_key_from_passphrase_sync(passphrase, tenant_id)
    }

    /// Generates a cryptographically secure 96-bit (12-byte) nonce using CSPRNG.
    #[frb(sync)]
    pub fn generate_nonce() -> Result<[u8; 12], S3nomiError> {
        let mut nonce = [0u8; 12];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| S3nomiError::internal(format!("Failed to generate CSPRNG nonce: {e}")))?;
        Ok(nonce)
    }

    /// Performs zero-knowledge ChaCha20-Poly1305 encryption using a tenant-salted Argon2id key
    /// and a fresh CSPRNG 12-byte nonce (runs asynchronously off the UI thread).
    pub fn encrypt_with_passphrase(
        &mut self,
        passphrase: &str,
        tenant_id: &str,
    ) -> Result<[u8; 12], S3nomiError> {
        let key = Zeroizing::new(Self::derive_key_from_passphrase_sync(
            passphrase, tenant_id,
        )?);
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
        let key = Zeroizing::new(Self::derive_key_from_passphrase_sync(
            passphrase, tenant_id,
        )?);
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

        self.data.reserve_exact(ENVELOPE_TAG_LEN);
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
        Ok(S3nomiPayload {
            data: Zeroizing::new(self.data[offset..end].to_vec()),
            encrypted: self.encrypted,
            envelope_encrypted: false,
        })
    }

    /// Encrypts a plaintext slice into its exact v3 STREAM wire representation using `key`.
    /// For single-frame payloads (`<= 8 MiB`), allocates a single exact-capacity `Vec<u8>`
    /// (`plaintext.len() + 48`). For multi-frame slices (`> 8 MiB`), frames into 8 MiB STREAM chunks.
    #[frb(ignore)]
    pub fn encrypt_slice_to_envelope_with_key(
        plaintext: &[u8],
        mut key: [u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
        if plaintext.len() <= STREAM_CHUNK_PLAIN_LEN {
            let total_len = plaintext
                .len()
                .checked_add(ENVELOPE_OVERHEAD_LEN)
                .ok_or_else(|| {
                    key.zeroize();
                    S3nomiError::internal("Payload size overflow")
                })?;
            let salt = match Self::generate_salt() {
                Ok(s) => s,
                Err(e) => {
                    key.zeroize();
                    return Err(e);
                }
            };
            let base_nonce = match Self::generate_base_nonce() {
                Ok(n) => n,
                Err(e) => {
                    key.zeroize();
                    return Err(e);
                }
            };
            let header = EnvelopeHeaderV3 {
                kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
                chunk_shift: DEFAULT_STREAM_CHUNK_SHIFT,
                salt,
                base_nonce,
            };
            let header_bytes = header.encode();
            let payload_key = Zeroizing::new(Self::derive_payload_key_v3(
                &key,
                header.kdf_profile,
                header.chunk_shift,
                &header.salt,
            ));
            key.zeroize();

            let nonce_bytes = derive_stream_chunk_nonce(&header.base_nonce, 0, true)?;
            let aad = build_stream_chunk_aad(&header_bytes, 0, true);

            let mut envelope = Zeroizing::new(Vec::with_capacity(total_len));
            envelope.extend_from_slice(&header_bytes);
            envelope.extend_from_slice(plaintext);

            let cipher = ChaCha20Poly1305::new((&*payload_key).into());
            let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
            let tag = cipher
                .encrypt_in_place_detached(nonce_ref, &aad, &mut envelope[ENVELOPE_HEADER_LEN..])
                .map_err(|e| S3nomiError::internal(format!("Encryption failure: {e}")))?;
            envelope.extend_from_slice(tag.as_slice());
            return Ok(envelope);
        }

        let num_chunks = plaintext.len().div_ceil(STREAM_CHUNK_PLAIN_LEN);
        let total_len = ENVELOPE_HEADER_LEN
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(num_chunks * ENVELOPE_TAG_LEN))
            .ok_or_else(|| {
                key.zeroize();
                S3nomiError::internal("Payload size overflow")
            })?;
        let mut enc = StreamEncryptorV3::new(key, DEFAULT_STREAM_CHUNK_SHIFT)?;
        let mut out = Zeroizing::new(Vec::with_capacity(total_len));
        for (idx, chunk) in plaintext.chunks(STREAM_CHUNK_PLAIN_LEN).enumerate() {
            let is_final = idx + 1 == num_chunks;
            let frame = enc.encrypt_chunk(chunk, is_final)?;
            out.extend_from_slice(&frame);
        }
        Ok(out)
    }

    /// Performs v3 STREAM ChaCha20-Poly1305 envelope encryption using a pre-derived 256-bit vault key.
    ///
    /// Single-chunk payloads (`<= 8 MiB`) with pre-reserved capacity (`from_file`) encrypt completely
    /// in-place with zero additional heap allocations, binding the 32-byte v3 header + chunk index +
    /// `is_final` flag into Poly1305 AAD.
    #[frb(sync)]
    pub fn encrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), S3nomiError> {
        if self.envelope_encrypted {
            key.zeroize();
            return Ok(());
        }
        let plaintext_len = self.data.len();
        if plaintext_len <= STREAM_CHUNK_PLAIN_LEN {
            let total_len = plaintext_len
                .checked_add(ENVELOPE_OVERHEAD_LEN)
                .ok_or_else(|| {
                    key.zeroize();
                    S3nomiError::internal("Payload size overflow")
                })?;

            if self.data.capacity() >= total_len {
                let salt = match Self::generate_salt() {
                    Ok(s) => s,
                    Err(e) => {
                        key.zeroize();
                        return Err(e);
                    }
                };
                let base_nonce = match Self::generate_base_nonce() {
                    Ok(n) => n,
                    Err(e) => {
                        key.zeroize();
                        return Err(e);
                    }
                };
                let header = EnvelopeHeaderV3 {
                    kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
                    chunk_shift: DEFAULT_STREAM_CHUNK_SHIFT,
                    salt,
                    base_nonce,
                };
                let header_bytes = header.encode();
                let payload_key = Zeroizing::new(Self::derive_payload_key_v3(
                    &key,
                    header.kdf_profile,
                    header.chunk_shift,
                    &header.salt,
                ));
                key.zeroize();

                let nonce_bytes = derive_stream_chunk_nonce(&header.base_nonce, 0, true)?;
                let aad = build_stream_chunk_aad(&header_bytes, 0, true);

                let cipher = ChaCha20Poly1305::new((&*payload_key).into());
                let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
                let tag = cipher
                    .encrypt_in_place_detached(nonce_ref, &aad, &mut self.data[..plaintext_len])
                    .map_err(|e| S3nomiError::internal(format!("Encryption failure: {e}")))?;

                self.data.resize(total_len, 0);
                self.data.copy_within(0..plaintext_len, ENVELOPE_HEADER_LEN);
                self.data[..ENVELOPE_HEADER_LEN].copy_from_slice(&header_bytes);
                self.data[ENVELOPE_HEADER_LEN + plaintext_len..].copy_from_slice(tag.as_slice());

                self.encrypted = true;
                self.envelope_encrypted = true;
                return Ok(());
            }
        }

        self.data = Self::encrypt_slice_to_envelope_with_key(&self.data, key)?;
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
    ) -> Result<bytes::Bytes, S3nomiError> {
        if self.envelope_encrypted {
            key.zeroize();
        } else {
            self.encrypt_envelope_with_key(key)?;
        }
        Ok(bytes::Bytes::from(self.into_bytes()))
    }

    /// Performs v3 STREAM ChaCha20-Poly1305 envelope decryption using a 256-bit master key.
    /// Single-frame envelopes decrypt completely in-place without reallocating or mutating
    /// `self.data` on authentication failure; multi-frame v3 buffers verify every frame in order
    /// including `is_final == 1` on the terminal frame.
    #[frb(sync)]
    pub fn decrypt_envelope_with_key(&mut self, mut key: [u8; 32]) -> Result<(), S3nomiError> {
        if self.data.len() < ENVELOPE_OVERHEAD_LEN {
            key.zeroize();
            return Err(S3nomiError::internal(
                "Payload too short for ChaCha20-Poly1305 v3 envelope",
            ));
        }
        let header = match EnvelopeHeaderV3::decode(&self.data[..ENVELOPE_HEADER_LEN]) {
            Ok(h) => h,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let layout = match V3WireLayout::compute(header, self.data.len() as u64) {
            Ok(l) => l,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };

        if layout.total_chunks == 1 {
            let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
            header_bytes.copy_from_slice(&self.data[..ENVELOPE_HEADER_LEN]);
            let payload_key = Zeroizing::new(Self::derive_payload_key_v3(
                &key,
                header.kdf_profile,
                header.chunk_shift,
                &header.salt,
            ));
            key.zeroize();

            let nonce_bytes = derive_stream_chunk_nonce(&header.base_nonce, 0, true)?;
            let aad = build_stream_chunk_aad(&header_bytes, 0, true);
            let tag_offset = self.data.len() - ENVELOPE_TAG_LEN;
            let tag = chacha20poly1305::Tag::clone_from_slice(&self.data[tag_offset..]);
            let cipher = ChaCha20Poly1305::new((&*payload_key).into());
            let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
            cipher
                .decrypt_in_place_detached(
                    nonce_ref,
                    &aad,
                    &mut self.data[ENVELOPE_HEADER_LEN..tag_offset],
                    &tag,
                )
                .map_err(|e| {
                    S3nomiError::aead_decryption_failed(format!("Decryption failure: {e}"))
                })?;

            let plaintext_len = tag_offset - ENVELOPE_HEADER_LEN;
            self.data.copy_within(ENVELOPE_HEADER_LEN..tag_offset, 0);
            self.data[plaintext_len..].zeroize();
            self.data.truncate(plaintext_len);
            self.encrypted = false;
            self.envelope_encrypted = false;
            return Ok(());
        }

        // Multi-chunk buffer: verify all frames before mutating `self.data` so failed auth leaves `self.data` untouched.
        let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
        header_bytes.copy_from_slice(&self.data[..ENVELOPE_HEADER_LEN]);
        let payload_key = Zeroizing::new(Self::derive_payload_key_v3(
            &key,
            header.kdf_profile,
            header.chunk_shift,
            &header.salt,
        ));
        key.zeroize();

        let cipher = ChaCha20Poly1305::new((&*payload_key).into());
        let mut plain_out = Zeroizing::new(Vec::with_capacity(layout.total_plaintext_len as usize));
        for chunk_idx in 0..layout.total_chunks {
            let (raw_start, raw_end) = layout.chunk_wire_range(chunk_idx)?;
            let ct_start = if chunk_idx == 0 {
                ENVELOPE_HEADER_LEN
            } else {
                raw_start as usize
            };
            let ct_end = raw_end as usize;
            let is_final = chunk_idx + 1 == layout.total_chunks;
            let nonce_bytes = derive_stream_chunk_nonce(&header.base_nonce, chunk_idx, is_final)?;
            let aad = build_stream_chunk_aad(&header_bytes, chunk_idx, is_final);
            let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
            let decrypted_chunk = cipher
                .decrypt(
                    nonce_ref,
                    Payload {
                        msg: &self.data[ct_start..ct_end],
                        aad: &aad,
                    },
                )
                .map_err(|e| {
                    S3nomiError::aead_decryption_failed(format!(
                        "Decryption failure on chunk {chunk_idx}: {e}"
                    ))
                })?;
            plain_out.extend_from_slice(&decrypted_chunk);
        }

        self.data = plain_out;
        self.encrypted = false;
        self.envelope_encrypted = false;
        Ok(())
    }

    /// Decrypts only the first frame (`chunk_index == 0`) from a leading byte range of a potentially
    /// multi-gigabyte v3 S3 object (e.g. `Range: bytes=0-8388655` for `SecureCodeView` preview).
    #[frb(ignore)]
    pub fn decrypt_first_chunk_preview(
        leading_wire_bytes: &[u8],
        total_object_wire_len: u64,
        mut key: [u8; 32],
    ) -> Result<Self, S3nomiError> {
        let header = match EnvelopeHeaderV3::decode(leading_wire_bytes) {
            Ok(h) => h,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let layout = match V3WireLayout::compute(header, total_object_wire_len) {
            Ok(l) => l,
            Err(e) => {
                key.zeroize();
                return Err(e);
            }
        };
        let (_, end0) = layout.chunk_wire_range(0)?;
        if (leading_wire_bytes.len() as u64) < end0 {
            key.zeroize();
            return Err(S3nomiError::internal(format!(
                "Preview buffer too short for chunk 0 ({} < {end0} bytes)",
                leading_wire_bytes.len()
            )));
        }
        let is_final = layout.total_chunks == 1;
        let mut decryptor =
            StreamDecryptorV3::from_header_bytes(key, &leading_wire_bytes[..ENVELOPE_HEADER_LEN])?;
        let mut frame =
            Zeroizing::new(leading_wire_bytes[ENVELOPE_HEADER_LEN..end0 as usize].to_vec());
        decryptor.decrypt_chunk_in_place(&mut frame, is_final)?;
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
        let key = Zeroizing::new(Self::derive_key_from_passphrase_sync(
            passphrase, tenant_id,
        )?);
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
        let key = Zeroizing::new(Self::derive_key_from_passphrase_sync(
            passphrase, tenant_id,
        )?);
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

    #[frb(ignore)]
    #[inline]
    fn ct_eq_16(a: &[u8; VAULT_CANARY_TAG_LEN], b: &[u8; VAULT_CANARY_TAG_LEN]) -> bool {
        let mut diff = 0u8;
        for i in 0..VAULT_CANARY_TAG_LEN {
            diff |= a[i] ^ b[i];
        }
        diff == 0
    }

    #[frb(ignore)]
    fn decode_canary_hex_tag(raw_hex: &str) -> Option<[u8; VAULT_CANARY_TAG_LEN]> {
        if raw_hex.len() != VAULT_CANARY_TAG_LEN * 2 {
            return None;
        }
        let mut out = [0u8; VAULT_CANARY_TAG_LEN];
        hex::decode_to_slice(raw_hex.as_bytes(), &mut out).ok()?;
        Some(out)
    }

    /// Derives a 128-bit domain-separated tenant identifier tag salted with the canary's CSPRNG
    /// `canary_salt` (`EnvelopeHeaderV3.salt`) so two buckets under the same tenant never share
    /// correlated outer tags while wrong-tenant vs wrong-passphrase mismatches remain distinguishable (`29.6`, `29.37`).
    #[frb(ignore)]
    fn compute_salted_canary_tenant_tag(
        canary_salt: &[u8; ENVELOPE_SALT_LEN],
        tenant_id: &str,
    ) -> [u8; VAULT_CANARY_TAG_LEN] {
        let trimmed = tenant_id.trim();
        if trimmed.is_empty() {
            return [0u8; VAULT_CANARY_TAG_LEN];
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"s3nomi-v3-canary-tenant-tag-v2:");
        hasher.update(canary_salt);
        hasher.update(b":");
        hasher.update(trimmed.as_bytes());
        let mut digest = hasher.finalize();
        hasher.zeroize();
        let mut tag = [0u8; VAULT_CANARY_TAG_LEN];
        tag.copy_from_slice(&digest.as_bytes()[..VAULT_CANARY_TAG_LEN]);
        digest.zeroize();
        tag
    }

    /// Derives a 128-bit domain-separated master-key identifier tag via BLAKE3 keyed PRF salted with
    /// the canary's CSPRNG `canary_salt` (`29.6`, `29.37`).
    #[frb(ignore)]
    fn compute_salted_canary_key_tag(
        master_key: &[u8; 32],
        canary_salt: &[u8; ENVELOPE_SALT_LEN],
    ) -> [u8; VAULT_CANARY_TAG_LEN] {
        let mut hasher = blake3::Hasher::new_keyed(master_key);
        hasher.update(b"s3nomi-v3-canary-key-tag-v2:");
        hasher.update(canary_salt);
        let mut digest = hasher.finalize();
        hasher.zeroize();
        let mut tag = [0u8; VAULT_CANARY_TAG_LEN];
        tag.copy_from_slice(&digest.as_bytes()[..VAULT_CANARY_TAG_LEN]);
        digest.zeroize();
        tag
    }

    /// Constructs an authenticated v3 STREAM AEAD vault canary bound to `(master_key, bucket, tenant_id)`
    /// with a 32-byte `[16B salted_tenant_tag || 16B salted_key_tag]` trailer cross-verified inside the
    /// encrypted JSON payload (`29.5`, `29.6`, `29.37`).
    #[frb(ignore)]
    pub fn build_vault_canary_v3(
        mut master_key: [u8; 32],
        bucket: &str,
        tenant_id: &str,
    ) -> Result<bytes::Bytes, S3nomiError> {
        let clean_bucket = crate::s3_utils::normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            master_key.zeroize();
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name cannot be empty for vault canary initialization",
            ));
        }

        let mut last_wire: Option<Vec<u8>> = None;
        for _ in 0..8 {
            let salt = match Self::generate_salt() {
                Ok(s) => s,
                Err(e) => {
                    master_key.zeroize();
                    return Err(e);
                }
            };
            let base_nonce = match Self::generate_base_nonce() {
                Ok(n) => n,
                Err(e) => {
                    master_key.zeroize();
                    return Err(e);
                }
            };
            let header = EnvelopeHeaderV3 {
                kdf_profile: KDF_PROFILE_ARGON2ID_64MIB,
                chunk_shift: DEFAULT_STREAM_CHUNK_SHIFT,
                salt,
                base_nonce,
            };
            let header_bytes = header.encode();
            let tenant_tag = Self::compute_salted_canary_tenant_tag(&salt, tenant_id);
            let key_tag = Self::compute_salted_canary_key_tag(&master_key, &salt);

            let plain_json = Zeroizing::new(
                serde_json::to_vec(&serde_json::json!({
                    "magic": VAULT_CANARY_MAGIC_V3,
                    "version": 3u8,
                    "bucket": clean_bucket,
                    "tenant_tag": hex::encode(tenant_tag),
                    "key_tag": hex::encode(key_tag),
                }))
                .map_err(|e| {
                    master_key.zeroize();
                    S3nomiError::internal(format!("Failed encoding vault canary metadata: {e}"))
                })?,
            );

            let payload_key = Zeroizing::new(Self::derive_payload_key_v3(
                &master_key,
                header.kdf_profile,
                header.chunk_shift,
                &header.salt,
            ));
            let nonce_bytes = match derive_stream_chunk_nonce(&header.base_nonce, 0, true) {
                Ok(n) => n,
                Err(e) => {
                    master_key.zeroize();
                    return Err(e);
                }
            };
            let aad = build_stream_chunk_aad(&header_bytes, 0, true);
            let total_len = ENVELOPE_HEADER_LEN
                + plain_json.len()
                + ENVELOPE_TAG_LEN
                + VAULT_CANARY_TRAILER_LEN;

            let mut wire = Vec::with_capacity(total_len);
            wire.extend_from_slice(&header_bytes);
            wire.extend_from_slice(&plain_json);

            let cipher = ChaCha20Poly1305::new((&*payload_key).into());
            let nonce_ref = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
            let tag = match cipher.encrypt_in_place_detached(
                nonce_ref,
                &aad,
                &mut wire[ENVELOPE_HEADER_LEN..],
            ) {
                Ok(t) => t,
                Err(e) => {
                    master_key.zeroize();
                    return Err(S3nomiError::internal(format!(
                        "Vault canary encryption failure: {e}"
                    )));
                }
            };
            wire.extend_from_slice(tag.as_slice());
            wire.extend_from_slice(&tenant_tag);
            wire.extend_from_slice(&key_tag);

            if s3nomi_inspection::is_slice_entropy_valid(&wire) {
                master_key.zeroize();
                return Ok(bytes::Bytes::from(wire));
            }
            last_wire = Some(wire);
        }

        master_key.zeroize();
        Ok(bytes::Bytes::from(last_wire.unwrap_or_default()))
    }

    /// Decrypts and verifies a per-bucket v3 vault canary against `master_key`, `expected_bucket`,
    /// and `expected_tenant`, distinguishing wrong-tenant vs wrong-passphrase errors and rejecting
    /// corrupt envelopes, tampered outer tags, and cross-bucket canary transplants (`29.5`, `29.6`, `29.35`, `29.37`).
    #[frb(ignore)]
    pub fn verify_vault_canary_v3(
        wire_bytes: &[u8],
        mut master_key: [u8; 32],
        expected_bucket: &str,
        expected_tenant: &str,
    ) -> Result<(), S3nomiError> {
        let clean_bucket = crate::s3_utils::normalize_bucket_name(expected_bucket);
        if wire_bytes.len() < ENVELOPE_OVERHEAD_LEN + VAULT_CANARY_TRAILER_LEN
            || wire_bytes[..4] != ENVELOPE_MAGIC_V3
        {
            master_key.zeroize();
            return Err(S3nomiError::internal(format!(
                "Corrupt or unsupported vault canary in bucket '{clean_bucket}'"
            )));
        }
        let header = match EnvelopeHeaderV3::decode(&wire_bytes[..ENVELOPE_HEADER_LEN]) {
            Ok(h) => h,
            Err(_) => {
                master_key.zeroize();
                return Err(S3nomiError::internal(format!(
                    "Corrupt or unsupported vault canary in bucket '{clean_bucket}'"
                )));
            }
        };

        let envelope_end = wire_bytes.len() - VAULT_CANARY_TRAILER_LEN;
        let envelope_slice = &wire_bytes[..envelope_end];
        let trailer = &wire_bytes[envelope_end..];
        let mut outer_tenant_tag = [0u8; VAULT_CANARY_TAG_LEN];
        outer_tenant_tag.copy_from_slice(&trailer[..VAULT_CANARY_TAG_LEN]);
        let mut outer_key_tag = [0u8; VAULT_CANARY_TAG_LEN];
        outer_key_tag.copy_from_slice(&trailer[VAULT_CANARY_TAG_LEN..]);

        let mut expected_key_tag = Self::compute_salted_canary_key_tag(&master_key, &header.salt);
        let mut payload = Self::new(envelope_slice.to_vec());
        if payload.decrypt_envelope_with_key(master_key).is_err() {
            expected_key_tag.zeroize();
            let trimmed_expected_tenant = expected_tenant.trim();
            if outer_tenant_tag != [0u8; VAULT_CANARY_TAG_LEN] {
                if trimmed_expected_tenant.is_empty() {
                    return Err(S3nomiError::vault_tenant_mismatch(format!(
                        "Vault tenant mismatch for bucket '{clean_bucket}': this vault was initialized with a Tenant ID, but Tenant ID is empty and was not provided by the gateway."
                    )));
                }
                let expected_tenant_tag =
                    Self::compute_salted_canary_tenant_tag(&header.salt, trimmed_expected_tenant);
                if !Self::ct_eq_16(&outer_tenant_tag, &expected_tenant_tag) {
                    return Err(S3nomiError::vault_tenant_mismatch(format!(
                        "Vault tenant mismatch for bucket '{clean_bucket}': this vault was initialized under a different Tenant ID than '{trimmed_expected_tenant}'. Verify exact Tenant ID spelling and capitalization (or leave Tenant ID blank to auto-detect from the gateway)."
                    )));
                }
            }
            return Err(S3nomiError::vault_passphrase_mismatch(format!(
                "Vault passphrase mismatch for bucket '{clean_bucket}': failed to unlock existing vault canary. Enter the passphrase used when this vault was created."
            )));
        }

        let parsed: serde_json::Value = match serde_json::from_slice(&payload.data) {
            Ok(v) => v,
            Err(_) => {
                expected_key_tag.zeroize();
                return Err(S3nomiError::internal(format!(
                    "Corrupt vault canary payload in bucket '{clean_bucket}'"
                )));
            }
        };
        let magic = parsed.get("magic").and_then(|v| v.as_str()).unwrap_or("");
        let version = parsed.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
        if magic != VAULT_CANARY_MAGIC_V3 || version != 3 {
            expected_key_tag.zeroize();
            return Err(S3nomiError::internal(format!(
                "Unsupported vault canary format in bucket '{clean_bucket}'"
            )));
        }
        let canary_bucket = parsed.get("bucket").and_then(|v| v.as_str()).unwrap_or("");
        if canary_bucket != clean_bucket {
            expected_key_tag.zeroize();
            return Err(S3nomiError::internal(format!(
                "Vault canary integrity error: canary belongs to bucket '{canary_bucket}' rather than '{clean_bucket}'"
            )));
        }

        let Some(inner_tenant_tag) = parsed
            .get("tenant_tag")
            .and_then(|v| v.as_str())
            .and_then(Self::decode_canary_hex_tag)
        else {
            expected_key_tag.zeroize();
            return Err(S3nomiError::internal(format!(
                "Corrupt or tampered vault canary in bucket '{clean_bucket}'"
            )));
        };
        let Some(inner_key_tag) = parsed
            .get("key_tag")
            .and_then(|v| v.as_str())
            .and_then(Self::decode_canary_hex_tag)
        else {
            expected_key_tag.zeroize();
            return Err(S3nomiError::internal(format!(
                "Corrupt or tampered vault canary in bucket '{clean_bucket}'"
            )));
        };

        let key_tags_valid = Self::ct_eq_16(&inner_tenant_tag, &outer_tenant_tag)
            && Self::ct_eq_16(&inner_key_tag, &outer_key_tag)
            && Self::ct_eq_16(&inner_key_tag, &expected_key_tag);
        expected_key_tag.zeroize();
        if !key_tags_valid {
            return Err(S3nomiError::internal(format!(
                "Corrupt or tampered vault canary in bucket '{clean_bucket}'"
            )));
        }

        let trimmed_expected_tenant = expected_tenant.trim();
        if !trimmed_expected_tenant.is_empty() && outer_tenant_tag != [0u8; VAULT_CANARY_TAG_LEN] {
            let expected_tenant_tag =
                Self::compute_salted_canary_tenant_tag(&header.salt, trimmed_expected_tenant);
            if !Self::ct_eq_16(&outer_tenant_tag, &expected_tenant_tag) {
                return Err(S3nomiError::vault_tenant_mismatch(format!(
                    "Vault tenant mismatch for bucket '{clean_bucket}': canary was initialized under a different Tenant ID than '{trimmed_expected_tenant}'."
                )));
            }
        }
        Ok(())
    }

    /// Opens a regular local file with Apple Signed System Volume root symlink normalization
    /// (`/var -> private/var`, `/tmp -> private/tmp`, `/etc -> private/etc` on macOS/iOS, `29.65`),
    /// component-by-component symlink rejection, `O_NOFOLLOW`, and Unix `(dev, ino)` TOCTOU
    /// verification. Shared by `S3nomiPayload::from_file` (`<= 64 MiB`) and streaming multipart
    /// uploads (`<= 80 GiB`).
    #[cfg(not(target_arch = "wasm32"))]
    #[frb(ignore)]
    pub fn open_verified_regular_file(
        file_path: &str,
        max_bytes: u64,
    ) -> Result<(std::fs::File, u64), S3nomiError> {
        Self::open_verified_regular_file_with_darwin_root(file_path, max_bytes, None)
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[frb(ignore)]
    pub(crate) fn open_verified_regular_file_with_darwin_root(
        file_path: &str,
        max_bytes: u64,
        darwin_fs_root: Option<&std::path::Path>,
    ) -> Result<(std::fs::File, u64), S3nomiError> {
        use std::path::{Component, PathBuf};

        if file_path.trim().is_empty() {
            return Err(S3nomiError::filesystem_security(
                "File path cannot be empty",
            ));
        }
        let trimmed = file_path;
        if trimmed.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: file path cannot contain '..' segments",
            ));
        }
        if trimmed.contains('\0') {
            return Err(S3nomiError::filesystem_security(
                "Path traversal error: file path cannot contain null bytes",
            ));
        }

        let raw_path = std::path::Path::new(trimmed);
        let normalized = match darwin_fs_root {
            Some(fs_root) => crate::api::client::local_server::normalize_darwin_system_root_path(
                raw_path, fs_root,
            ),
            None => crate::api::client::local_server::normalize_platform_system_root_path(raw_path),
        };
        let path = normalized.as_path();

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
                    return Err(S3nomiError::filesystem_security(
                        "Path traversal error: file path cannot contain '..' segments",
                    ));
                }
                Component::Normal(part) => {
                    cur.push(part);
                    match std::fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(S3nomiError::filesystem_security(format!(
                                    "Path traversal error: refusing to follow symlink at '{}'",
                                    cur.display()
                                )));
                            }
                            if !is_last && !meta.file_type().is_dir() {
                                return Err(S3nomiError::not_found(format!(
                                    "File does not exist: {trimmed} (parent '{}' is not a directory)",
                                    cur.display()
                                )));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            return Err(S3nomiError::not_found(format!(
                                "File does not exist: {trimmed}"
                            )));
                        }
                        Err(e) => {
                            return Err(S3nomiError::internal(format!(
                                "Failed to read metadata for {trimmed}: {e}"
                            )));
                        }
                    }
                }
            }
        }

        let metadata = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(S3nomiError::not_found(format!(
                    "File does not exist: {trimmed}"
                )));
            }
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Failed to read metadata for {trimmed}: {e}"
                )));
            }
        };
        if metadata.file_type().is_symlink() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{trimmed}'"
            )));
        }
        if !metadata.is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path is not a regular file: {trimmed}"
            )));
        }
        if metadata.len() > max_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "File size ({} MB) exceeds maximum permitted allocation of {} MB",
                metadata.len() / (1024 * 1024),
                max_bytes / (1024 * 1024)
            )));
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.custom_flags(0x0020_0000);
        }
        let file = opts
            .open(path)
            .map_err(|e| S3nomiError::internal(format!("Failed to read file {trimmed}: {e}")))?;

        let fd_meta = file.metadata().map_err(|e| {
            S3nomiError::internal(format!("Failed to read metadata for {trimmed}: {e}"))
        })?;
        if fd_meta.file_type().is_symlink() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path traversal error: refusing to follow symlink at '{trimmed}'"
            )));
        }
        if !fd_meta.is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Path is not a regular file: {trimmed}"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fd_meta.dev() != metadata.dev() || fd_meta.ino() != metadata.ino() {
                return Err(S3nomiError::filesystem_security(format!(
                    "File changed concurrently during open (TOCTOU detected): {trimmed}"
                )));
            }
        }
        if fd_meta.len() > max_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "File size ({} MB) exceeds maximum permitted allocation of {} MB",
                fd_meta.len() / (1024 * 1024),
                max_bytes / (1024 * 1024)
            )));
        }
        Ok((file, fd_meta.len()))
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
            let (file, file_len_u64) = Self::open_verified_regular_file(file_path, max_bytes)?;
            let file_len = file_len_u64 as usize;
            let reserve_overhead = if file_len <= STREAM_CHUNK_PLAIN_LEN {
                ENVELOPE_OVERHEAD_LEN
            } else {
                ENVELOPE_HEADER_LEN + file_len.div_ceil(STREAM_CHUNK_PLAIN_LEN) * ENVELOPE_TAG_LEN
            };
            let mut data = Zeroizing::new(Vec::with_capacity(
                file_len.saturating_add(reserve_overhead),
            ));
            file.take(max_bytes + 1)
                .read_to_end(&mut data)
                .map_err(|e| {
                    S3nomiError::internal(format!("Failed to read file {file_path}: {e}"))
                })?;
            if (data.len() as u64) > max_bytes {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "File size ({} MB) exceeds maximum permitted allocation of {} MB",
                    data.len() / (1024 * 1024),
                    MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
                )));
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
