use crate::errors::S3nomiError;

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

/// Maximum S3 Multipart Upload parts (`10,000`) and resulting ~80 GiB streaming upload ceiling.
pub const MAX_STREAM_PARTS: u32 = 10_000;
pub const MAX_STREAM_UPLOAD_BYTES: u64 =
    (MAX_STREAM_PARTS as u64) * (STREAM_CHUNK_PLAIN_LEN as u64);

/// Parsed 32-byte v3 envelope header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeaderV3 {
    pub kdf_profile: u8,
    pub chunk_shift: u8,
    pub salt: [u8; 16],
    pub base_nonce: [u8; 8],
}

impl EnvelopeHeaderV3 {
    pub fn new(
        chunk_shift: u8,
        salt: [u8; ENVELOPE_SALT_LEN],
        base_nonce: [u8; ENVELOPE_BASE_NONCE_LEN],
    ) -> Result<Self, S3nomiError> {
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3WireLayout {
    pub header: EnvelopeHeaderV3,
    pub total_wire_len: u64,
    pub total_plaintext_len: u64,
    pub total_chunks: u32,
}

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

        if total_chunks_u64 > 0x7FFF_FFFFu64 {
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
#[inline]
pub fn derive_stream_chunk_nonce(
    base_nonce: &[u8; ENVELOPE_BASE_NONCE_LEN],
    chunk_index: u32,
    is_final: bool,
) -> Result<[u8; ENVELOPE_NONCE_LEN], S3nomiError> {
    if chunk_index > 0x7FFF_FFFF {
        return Err(S3nomiError::internal(
            "STREAM chunk index exceeds 31-bit counter limit",
        ));
    }
    let mut nonce = [0u8; ENVELOPE_NONCE_LEN];
    nonce[0..8].copy_from_slice(base_nonce);
    let counter_word = (chunk_index << 1) | u32::from(is_final);
    nonce[8..12].copy_from_slice(&counter_word.to_be_bytes());
    Ok(nonce)
}

/// Constructs the 37-byte per-chunk Poly1305 AAD:
/// `file_header (32B) || chunk_index (u32 BE, 4B) || is_final (u8, 1B)`.
#[inline]
pub fn build_stream_chunk_aad(
    header_bytes: &[u8; ENVELOPE_HEADER_LEN],
    chunk_index: u32,
    is_final: bool,
) -> [u8; STREAM_CHUNK_AAD_LEN] {
    let mut aad = [0u8; STREAM_CHUNK_AAD_LEN];
    aad[0..ENVELOPE_HEADER_LEN].copy_from_slice(header_bytes);
    aad[ENVELOPE_HEADER_LEN..ENVELOPE_HEADER_LEN + 4].copy_from_slice(&chunk_index.to_be_bytes());
    aad[ENVELOPE_HEADER_LEN + 4] = u8::from(is_final);
    aad
}

/// Constant-time fixed-length tag comparison preventing early-exit timing side channels.
#[inline]
pub fn ct_eq_bytes<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0u8;
    for i in 0..N {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time 16-byte tag comparison (`Poly1305` / salted vault canary identifier tags).
#[inline]
pub fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    ct_eq_bytes::<16>(a, b)
}

/// Constant-time 32-byte tag comparison (`x-amz-meta-s3n-bind` / cryptographic MAC tags).
#[inline]
pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    ct_eq_bytes::<32>(a, b)
}
