use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto_v3::header::{
    build_stream_chunk_aad, derive_stream_chunk_nonce, EnvelopeHeaderV3, V3WireLayout,
    DEFAULT_STREAM_CHUNK_SHIFT, ENVELOPE_BASE_NONCE_LEN, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3,
    ENVELOPE_OVERHEAD_LEN, ENVELOPE_TAG_LEN, STREAM_CHUNK_PLAIN_LEN,
};
use crate::crypto_v3::kdf::{derive_payload_key_v3, generate_base_nonce, generate_salt};
use crate::errors::S3nomiError;

/// Fallible exact-capacity `Zeroizing<Vec<u8>>` allocation (`32.1`): on `wasm32` an infallible
/// `Vec::with_capacity` / `vec![0u8; n]` / `.to_vec()` OOM executes a `panic = "abort"`
/// `unreachable` trap inside a Web Worker holding `dlmalloc` or `S3nomiSession.inner` locks,
/// permanently deadlocking the browser tab. Converting allocator pressure into a clean
/// `ObjectTooLargeForBuffer` error keeps the shared `256 MiB` heap recoverable.
fn try_zeroized_vec(len: usize, what: &str) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let mut v: Vec<u8> = Vec::new();
    if len > 0 && v.try_reserve_exact(len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {len} bytes for {what}"
        )));
    }
    Ok(Zeroizing::new(v))
}

/// Atomically guarantees `buf` has capacity for `total_len` bytes **before** the caller mutates
/// a single plaintext byte (`32.1`, blind-audit atomic in-place seal fix).
///
/// In-place sealers MUST call this before any encryption so a failed reservation leaves the
/// caller's buffer byte-identical (and the caller's `encrypted` / `envelope_encrypted` flags
/// truthful) instead of a headerless ciphertext buffer still labelled as plaintext — which a
/// later `to_envelope_bytes_with_key` / upload would silently re-encrypt into garbage.
///
/// Never grows a live plaintext buffer with `Vec::try_reserve*`: a moving reallocation frees the
/// old plaintext block **without zeroizing** it. When `capacity < total_len`, allocate a fresh
/// `try_reserve_exact(total_len)` vector, copy the plaintext, zeroize the ENTIRE old buffer
/// (including spare capacity, which may hold plaintext remnants from earlier operations), and
/// `mem::swap`. Transient peak equals a moving realloc; zero-cost when the caller already
/// pre-reserved (e.g. `S3nomiPayload::from_file`).
pub(crate) fn ensure_seal_capacity(buf: &mut Vec<u8>, total_len: usize) -> Result<(), S3nomiError> {
    if buf.capacity() >= total_len {
        return Ok(());
    }
    let mut fresh: Vec<u8> = Vec::new();
    if fresh.try_reserve_exact(total_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {total_len} bytes for v3 envelope seal"
        )));
    }
    fresh.extend_from_slice(buf);
    // Zeroize the whole old allocation (len + spare capacity) before handing it back to the
    // allocator so no plaintext remnant survives the swap.
    let old_cap = buf.capacity();
    if buf.len() < old_cap {
        buf.resize(old_cap, 0);
    }
    buf.zeroize();
    std::mem::swap(buf, &mut fresh);
    // `fresh` now owns the fully zeroized old buffer and drops here.
    Ok(())
}

/// Fallibly guarantees a **non-empty** `Zeroizing<Vec<u8>>` plaintext buffer has capacity for
/// `total_len` bytes via zeroizing relocation (`32.13`).
///
/// Never call `Vec::try_reserve*` directly on a live plaintext `Zeroizing<Vec<u8>>`: if the
/// reallocation moves the block, the allocator frees the OLD plaintext buffer **without
/// zeroizing** it, leaving recoverable plaintext in freed heap. Instead, when
/// `capacity < total_len`, allocate a fresh `try_reserve_exact(total_len)` vector, copy the
/// plaintext, zeroize the ENTIRE old buffer (len + spare capacity remnants), and `mem::swap`.
/// Transient peak equals a moving realloc; zero-cost when capacity already suffices.
pub(crate) fn try_grow_zeroizing_exact(
    buf: &mut Zeroizing<Vec<u8>>,
    total_len: usize,
    what: &str,
) -> Result<(), S3nomiError> {
    if buf.capacity() >= total_len {
        return Ok(());
    }
    let mut fresh: Vec<u8> = Vec::new();
    if fresh.try_reserve_exact(total_len).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {total_len} bytes for {what}"
        )));
    }
    fresh.extend_from_slice(buf);
    // Zeroize the whole old allocation (len + spare capacity) before handing it back to the
    // allocator so no plaintext remnant survives the swap.
    let old_cap = buf.capacity();
    let mut old = std::mem::take(&mut *buf);
    if old.len() < old_cap {
        old.resize(old_cap, 0);
    }
    old.zeroize();
    drop(old);
    *buf = Zeroizing::new(fresh);
    Ok(())
}

/// Pre-initialized single-chunk v3 header, wire bytes, and per-object AEAD subkey.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct SingleChunkV3Context {
    #[zeroize(skip)]
    pub header: EnvelopeHeaderV3,
    pub header_bytes: [u8; 32],
    pub payload_key: [u8; 32],
}

/// Per-chunk ChaCha20-Poly1305 AEAD framing parameters (`base_nonce`, 32-byte file header,
/// 31-bit sequence index, and 1-bit finality marker).
#[derive(Clone, Copy)]
pub(crate) struct ChunkAeadParams<'a> {
    pub payload_key: &'a [u8; 32],
    pub base_nonce: &'a [u8; ENVELOPE_BASE_NONCE_LEN],
    pub header_bytes: &'a [u8; ENVELOPE_HEADER_LEN],
    pub chunk_index: u32,
    pub is_final: bool,
}

/// Generates a fresh v3 header (`DEFAULT_STREAM_CHUNK_SHIFT = 23`), encodes its 32 wire bytes,
/// and derives the per-object BLAKE3 AEAD subkey from `master_key`.
pub(crate) fn init_single_chunk_v3_context(
    master_key: &[u8; 32],
) -> Result<SingleChunkV3Context, S3nomiError> {
    let salt = generate_salt()?;
    let base_nonce = generate_base_nonce()?;
    let header = EnvelopeHeaderV3::new(DEFAULT_STREAM_CHUNK_SHIFT, salt, base_nonce)?;
    let header_bytes = header.encode();
    let payload_key = derive_payload_key_v3(
        master_key,
        header.kdf_profile,
        header.chunk_shift,
        &header.salt,
    );
    Ok(SingleChunkV3Context {
        header,
        header_bytes,
        payload_key,
    })
}

#[inline]
pub(crate) fn encrypt_chunk_detached_raw_with_aad_suffix(
    params: ChunkAeadParams<'_>,
    aad_suffix: &[u8],
    in_out: &mut [u8],
    error_context: &str,
) -> Result<[u8; ENVELOPE_TAG_LEN], S3nomiError> {
    let nonce_bytes =
        derive_stream_chunk_nonce(params.base_nonce, params.chunk_index, params.is_final)?;
    let base_aad = build_stream_chunk_aad(params.header_bytes, params.chunk_index, params.is_final);
    let cipher = ChaCha20Poly1305::new(params.payload_key.into());
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    let tag = if aad_suffix.is_empty() {
        cipher.encrypt_in_place_detached(nonce, &base_aad, in_out)
    } else {
        let mut full_aad = Vec::new();
        let total_aad_len = base_aad
            .len()
            .checked_add(aad_suffix.len())
            .ok_or_else(|| S3nomiError::internal("AAD length overflow"))?;
        if full_aad.try_reserve_exact(total_aad_len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to allocate AEAD AAD buffer",
            ));
        }
        full_aad.extend_from_slice(&base_aad);
        full_aad.extend_from_slice(aad_suffix);
        cipher.encrypt_in_place_detached(nonce, &full_aad, in_out)
    }
    .map_err(|e| S3nomiError::internal(format!("{error_context}: {e}")))?;
    let mut tag_out = [0u8; ENVELOPE_TAG_LEN];
    tag_out.copy_from_slice(tag.as_slice());
    Ok(tag_out)
}

/// Encrypts `in_out` in-place using ChaCha20-Poly1305 with the v3 STREAM chunk nonce and 37-byte
/// header/sequence/finality AAD, returning the detached 16-byte Poly1305 authentication tag.
#[inline]
pub(crate) fn encrypt_chunk_detached_raw(
    params: ChunkAeadParams<'_>,
    in_out: &mut [u8],
    error_context: &str,
) -> Result<[u8; ENVELOPE_TAG_LEN], S3nomiError> {
    encrypt_chunk_detached_raw_with_aad_suffix(params, &[], in_out, error_context)
}

/// Verifies the detached 16-byte Poly1305 authentication tag over `(header_bytes || chunk_index || is_final || aad_suffix)`
/// and `ciphertext_in_out` before decrypting `ciphertext_in_out` in-place. Leaves `ciphertext_in_out`
/// untouched if authentication fails.
#[inline]
pub(crate) fn decrypt_chunk_detached_raw_with_aad_suffix(
    params: ChunkAeadParams<'_>,
    aad_suffix: &[u8],
    ciphertext_in_out: &mut [u8],
    tag_bytes: &[u8; ENVELOPE_TAG_LEN],
    error_context: &str,
) -> Result<(), S3nomiError> {
    let nonce_bytes =
        derive_stream_chunk_nonce(params.base_nonce, params.chunk_index, params.is_final)?;
    let base_aad = build_stream_chunk_aad(params.header_bytes, params.chunk_index, params.is_final);
    let tag = chacha20poly1305::Tag::from_slice(tag_bytes);
    let cipher = ChaCha20Poly1305::new(params.payload_key.into());
    let nonce = chacha20poly1305::Nonce::from_slice(&nonce_bytes);
    if aad_suffix.is_empty() {
        cipher.decrypt_in_place_detached(nonce, &base_aad, ciphertext_in_out, tag)
    } else {
        let mut full_aad = Vec::new();
        let total_aad_len = base_aad
            .len()
            .checked_add(aad_suffix.len())
            .ok_or_else(|| S3nomiError::internal("AAD length overflow"))?;
        if full_aad.try_reserve_exact(total_aad_len).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to allocate AEAD AAD buffer",
            ));
        }
        full_aad.extend_from_slice(&base_aad);
        full_aad.extend_from_slice(aad_suffix);
        cipher.decrypt_in_place_detached(nonce, &full_aad, ciphertext_in_out, tag)
    }
    .map_err(|e| S3nomiError::aead_decryption_failed(format!("{error_context}: {e}")))
}

/// Verifies the detached 16-byte Poly1305 authentication tag over `(header_bytes || chunk_index || is_final)`
/// and `ciphertext_in_out` before decrypting `ciphertext_in_out` in-place. Leaves `ciphertext_in_out`
/// untouched if authentication fails.
#[inline]
pub(crate) fn decrypt_chunk_detached_raw(
    params: ChunkAeadParams<'_>,
    ciphertext_in_out: &mut [u8],
    tag_bytes: &[u8; ENVELOPE_TAG_LEN],
    error_context: &str,
) -> Result<(), S3nomiError> {
    decrypt_chunk_detached_raw_with_aad_suffix(
        params,
        &[],
        ciphertext_in_out,
        tag_bytes,
        error_context,
    )
}

/// Seals a single-chunk (`<= 8 MiB`) plaintext buffer in-place into its `[32B header || ciphertext || 16B tag]`
/// v3 STREAM wire format.
///
/// - **Atomic capacity-first (`32.1`):** ALL capacity for the `48 B` wire overhead is acquired via
///   `ensure_seal_capacity` **before** a single plaintext byte is encrypted. If the reservation
///   fails, the caller's buffer is left byte-identical and its `encrypted` /
///   `envelope_encrypted` flags stay truthful — never a headerless ciphertext buffer still
///   labelled as plaintext.
/// - Preserves the exact heap allocation pointer (`buf.as_ptr()`) with zero reallocations whenever
///   `buf.capacity() >= plaintext_len + ENVELOPE_OVERHEAD_LEN` (e.g. `S3nomiPayload::from_file`).
///   When capacity must grow, the plaintext is copied into a fresh exact-capacity vector and the
///   old buffer is fully zeroized before the swap (a moving `Vec::try_reserve` would free the old
///   plaintext block unzeroized).
pub fn seal_single_chunk_v3_in_place(
    buf: &mut Vec<u8>,
    mut master_key: [u8; 32],
) -> Result<EnvelopeHeaderV3, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    let plaintext_len = buf.len();
    if plaintext_len > STREAM_CHUNK_PLAIN_LEN {
        return Err(S3nomiError::internal(format!(
            "Single-chunk v3 seal plaintext length {plaintext_len} exceeds max chunk size {STREAM_CHUNK_PLAIN_LEN}"
        )));
    }
    let total_len = plaintext_len
        .checked_add(ENVELOPE_OVERHEAD_LEN)
        .ok_or_else(|| S3nomiError::internal("Payload size overflow"))?;

    // Reserve ALL wire-overhead capacity BEFORE mutating any byte (`32.1` atomic seal).
    ensure_seal_capacity(buf, total_len)?;

    let ctx = init_single_chunk_v3_context(&key_guard)?;
    let mut tag = encrypt_chunk_detached_raw(
        ChunkAeadParams {
            payload_key: &ctx.payload_key,
            base_nonce: &ctx.header.base_nonce,
            header_bytes: &ctx.header_bytes,
            chunk_index: 0,
            is_final: true,
        },
        &mut buf[..plaintext_len],
        "Encryption failure",
    )?;

    buf.resize(total_len, 0);
    buf.copy_within(0..plaintext_len, ENVELOPE_HEADER_LEN);
    buf[..ENVELOPE_HEADER_LEN].copy_from_slice(&ctx.header_bytes);
    buf[ENVELOPE_HEADER_LEN + plaintext_len..].copy_from_slice(&tag);
    tag.zeroize();
    Ok(ctx.header)
}

/// Seals a single-chunk (`<= 8 MiB`) borrowed plaintext slice with an optional Poly1305 AAD
/// domain-separation suffix (`aad = header_32b || chunk_index_be_4b || is_final_1b || aad_suffix`).
pub(crate) fn seal_single_chunk_v3_slice_with_aad_suffix(
    plaintext: &[u8],
    mut master_key: [u8; 32],
    aad_suffix: &[u8],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    if plaintext.len() > STREAM_CHUNK_PLAIN_LEN {
        return Err(S3nomiError::internal(format!(
            "Single-chunk v3 seal plaintext length {} exceeds max chunk size {STREAM_CHUNK_PLAIN_LEN}",
            plaintext.len()
        )));
    }
    let total_len = plaintext
        .len()
        .checked_add(ENVELOPE_OVERHEAD_LEN)
        .ok_or_else(|| S3nomiError::internal("Payload size overflow"))?;

    let ctx = init_single_chunk_v3_context(&key_guard)?;
    let mut envelope = try_zeroized_vec(total_len, "single-chunk v3 envelope")?;
    envelope.extend_from_slice(&ctx.header_bytes);
    envelope.extend_from_slice(plaintext);

    let mut tag = encrypt_chunk_detached_raw_with_aad_suffix(
        ChunkAeadParams {
            payload_key: &ctx.payload_key,
            base_nonce: &ctx.header.base_nonce,
            header_bytes: &ctx.header_bytes,
            chunk_index: 0,
            is_final: true,
        },
        aad_suffix,
        &mut envelope[ENVELOPE_HEADER_LEN..],
        "Encryption failure",
    )?;
    envelope.extend_from_slice(&tag);
    tag.zeroize();
    Ok(envelope)
}

/// Seals a single-chunk (`<= 8 MiB`) borrowed plaintext slice into a newly allocated, exact-capacity
/// (`plaintext.len() + 48`) `Zeroizing<Vec<u8>>` without mutating or cloning the caller's slice.
pub fn seal_single_chunk_v3_slice(
    plaintext: &[u8],
    master_key: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    seal_single_chunk_v3_slice_with_aad_suffix(plaintext, master_key, &[])
}

/// Encrypts an arbitrary plaintext slice into its exact v3 STREAM wire representation using `master_key`.
/// For single-frame payloads (`<= 8 MiB`), delegates to `seal_single_chunk_v3_slice` (`plaintext.len() + 48`).
/// For multi-frame slices (`> 8 MiB`), frames into `8 MiB` authenticated STREAM chunks.
pub fn seal_v3_slice(
    plaintext: &[u8],
    mut master_key: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    if plaintext.len() <= STREAM_CHUNK_PLAIN_LEN {
        return seal_single_chunk_v3_slice(plaintext, *key_guard);
    }

    let num_chunks = plaintext.len().div_ceil(STREAM_CHUNK_PLAIN_LEN);
    let total_len = ENVELOPE_HEADER_LEN
        .checked_add(plaintext.len())
        .and_then(|n| {
            num_chunks
                .checked_mul(ENVELOPE_TAG_LEN)
                .and_then(|t| n.checked_add(t))
        })
        .ok_or_else(|| S3nomiError::internal("Payload size overflow"))?;
    let mut enc = StreamEncryptorV3::new(*key_guard, DEFAULT_STREAM_CHUNK_SHIFT)?;
    let mut out = try_zeroized_vec(total_len, "multi-chunk v3 STREAM wire")?;
    for (idx, chunk) in plaintext.chunks(STREAM_CHUNK_PLAIN_LEN).enumerate() {
        let is_final = idx + 1 == num_chunks;
        let frame = enc.encrypt_chunk(chunk, is_final)?;
        out.extend_from_slice(&frame);
    }
    Ok(out)
}

/// Seals an **already-owned** multi-chunk (`> 8 MiB`) plaintext buffer in-place into its v3
/// STREAM wire representation (`32.1`).
///
/// `seal_v3_slice` on an owned buffer allocates a *second* full-size wire buffer
/// (`~2.125x` simultaneous heap peak — e.g. `136 MiB` for a `64 MiB` payload on the shared
/// `256 MiB` `wasm32` heap). This variant:
/// 1. **Atomic capacity-first (`32.1`):** `ensure_seal_capacity` acquires the full
///    `ENVELOPE_HEADER_LEN + num_chunks * ENVELOPE_TAG_LEN` wire overhead **before** any byte is
///    mutated, so a failed reservation leaves the caller's buffer byte-identical and its
///    `encrypted` / `envelope_encrypted` flags truthful (never headerless ciphertext labelled as
///    plaintext). When capacity must grow, the plaintext is copied into a fresh exact-capacity
///    vector and the old buffer is fully zeroized before the swap — never a moving
///    `Vec::try_reserve` that frees the old plaintext block unzeroized.
/// 2. Encrypts every `8 MiB` chunk **in place at its original offset** (collecting the detached
///    `16 B` tags into a small `num_chunks * 16` scratch), so any relocation already happened at
///    step 1 while the buffer still held plaintext.
/// 3. Shifts each chunk rightward into its wire slot in reverse `(0..num_chunks).rev()` order
///    (destination of chunk `i-1` always covers the stale source of chunk `i`, so every plaintext
///    remnant is overwritten), writes each tag into its wire slot, and finally writes the `32 B`
///    header. Peak footprint stays `1x` payload + overhead.
pub fn seal_v3_in_place(
    buf: &mut Vec<u8>,
    mut master_key: [u8; 32],
) -> Result<EnvelopeHeaderV3, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    let plaintext_len = buf.len();
    if plaintext_len <= STREAM_CHUNK_PLAIN_LEN {
        return seal_single_chunk_v3_in_place(buf, *key_guard);
    }

    let num_chunks = plaintext_len.div_ceil(STREAM_CHUNK_PLAIN_LEN);
    let total_len = ENVELOPE_HEADER_LEN
        .checked_add(plaintext_len)
        .and_then(|n| {
            num_chunks
                .checked_mul(ENVELOPE_TAG_LEN)
                .and_then(|t| n.checked_add(t))
        })
        .ok_or_else(|| S3nomiError::internal("Payload size overflow"))?;

    // Reserve ALL wire-overhead capacity BEFORE mutating any byte (`32.1` atomic seal).
    ensure_seal_capacity(buf, total_len)?;

    let salt = generate_salt()?;
    let base_nonce = generate_base_nonce()?;
    let header = EnvelopeHeaderV3::new(DEFAULT_STREAM_CHUNK_SHIFT, salt, base_nonce)?;
    let header_bytes = header.encode();
    let payload_key = derive_payload_key_v3(
        &key_guard,
        header.kdf_profile,
        header.chunk_shift,
        &header.salt,
    );

    // Phase 1: encrypt each chunk in place at its ORIGINAL offset, collecting detached tags.
    let mut tags: Vec<u8> = Vec::new();
    if tags
        .try_reserve_exact(num_chunks * ENVELOPE_TAG_LEN)
        .is_err()
    {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {} bytes of v3 STREAM tag scratch",
            num_chunks * ENVELOPE_TAG_LEN
        )));
    }
    for idx in 0..num_chunks {
        let start = idx * STREAM_CHUNK_PLAIN_LEN;
        let end = (start + STREAM_CHUNK_PLAIN_LEN).min(plaintext_len);
        let is_final = idx + 1 == num_chunks;
        let mut tag = encrypt_chunk_detached_raw(
            ChunkAeadParams {
                payload_key: &payload_key,
                base_nonce: &header.base_nonce,
                header_bytes: &header_bytes,
                chunk_index: idx as u32,
                is_final,
            },
            &mut buf[start..end],
            &format!("Encryption failure on chunk {idx}"),
        )?;
        tags.extend_from_slice(&tag);
        tag.zeroize();
    }

    // Phase 2: capacity for `total_len` was already guaranteed atomically BEFORE Phase 1
    // (`ensure_seal_capacity`), so this resize never reallocates and can never fail — the
    // buffer only ever grows into pre-reserved space here (`32.1` atomic seal).
    debug_assert!(buf.capacity() >= total_len);
    buf.resize(total_len, 0);

    // Phase 3: shift chunks rightward in reverse order into their wire slots, then write tags.
    for idx in (0..num_chunks).rev() {
        let start = idx * STREAM_CHUNK_PLAIN_LEN;
        let end = (start + STREAM_CHUNK_PLAIN_LEN).min(plaintext_len);
        let chunk_len = end - start;
        let dst = ENVELOPE_HEADER_LEN + idx * (STREAM_CHUNK_PLAIN_LEN + ENVELOPE_TAG_LEN);
        buf.copy_within(start..end, dst);
        buf[dst + chunk_len..dst + chunk_len + ENVELOPE_TAG_LEN]
            .copy_from_slice(&tags[idx * ENVELOPE_TAG_LEN..(idx + 1) * ENVELOPE_TAG_LEN]);
    }
    tags.zeroize();
    buf[..ENVELOPE_HEADER_LEN].copy_from_slice(&header_bytes);
    Ok(header)
}

/// Authenticates and decrypts a single-chunk (`total_chunks == 1`) v3 STREAM envelope in-place.
/// Leaves `buf` completely unmodified and un-reallocated if header parsing, wire layout validation,
/// or Poly1305 MAC authentication fails.
pub fn open_single_chunk_v3_in_place(
    buf: &mut Vec<u8>,
    mut master_key: [u8; 32],
) -> Result<EnvelopeHeaderV3, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    if buf.len() < ENVELOPE_OVERHEAD_LEN {
        return Err(S3nomiError::internal(
            "Payload too short for ChaCha20-Poly1305 v3 envelope",
        ));
    }
    let header = EnvelopeHeaderV3::decode(&buf[..ENVELOPE_HEADER_LEN])?;
    let layout = V3WireLayout::compute(header, buf.len() as u64)?;
    if layout.total_chunks != 1 {
        return Err(S3nomiError::internal(format!(
            "Expected single-chunk v3 envelope, got {} chunks",
            layout.total_chunks
        )));
    }

    let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
    header_bytes.copy_from_slice(&buf[..ENVELOPE_HEADER_LEN]);
    let payload_key = Zeroizing::new(derive_payload_key_v3(
        &key_guard,
        header.kdf_profile,
        header.chunk_shift,
        &header.salt,
    ));

    let tag_offset = buf.len() - ENVELOPE_TAG_LEN;
    let mut tag = [0u8; ENVELOPE_TAG_LEN];
    tag.copy_from_slice(&buf[tag_offset..]);

    decrypt_chunk_detached_raw(
        ChunkAeadParams {
            payload_key: &payload_key,
            base_nonce: &header.base_nonce,
            header_bytes: &header_bytes,
            chunk_index: 0,
            is_final: true,
        },
        &mut buf[ENVELOPE_HEADER_LEN..tag_offset],
        &tag,
        "Decryption failure",
    )?;
    tag.zeroize();

    let plaintext_len = tag_offset - ENVELOPE_HEADER_LEN;
    buf.copy_within(ENVELOPE_HEADER_LEN..tag_offset, 0);
    buf[plaintext_len..].zeroize();
    buf.truncate(plaintext_len);
    Ok(header)
}

/// Authenticates and decrypts a borrowed single-chunk (`total_chunks == 1`) v3 STREAM envelope
/// with an optional Poly1305 AAD domain-separation suffix into a `Zeroizing<Vec<u8>>`.
pub(crate) fn open_single_chunk_v3_with_aad_suffix(
    wire_bytes: &[u8],
    mut master_key: [u8; 32],
    aad_suffix: &[u8],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    if wire_bytes.len() < ENVELOPE_OVERHEAD_LEN {
        return Err(S3nomiError::internal(
            "Payload too short for ChaCha20-Poly1305 v3 envelope",
        ));
    }
    let header = EnvelopeHeaderV3::decode(&wire_bytes[..ENVELOPE_HEADER_LEN])?;
    let layout = V3WireLayout::compute(header, wire_bytes.len() as u64)?;
    if layout.total_chunks != 1 {
        return Err(S3nomiError::internal(format!(
            "Expected single-chunk v3 envelope, got {} chunks",
            layout.total_chunks
        )));
    }

    let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
    header_bytes.copy_from_slice(&wire_bytes[..ENVELOPE_HEADER_LEN]);
    let payload_key = Zeroizing::new(derive_payload_key_v3(
        &key_guard,
        header.kdf_profile,
        header.chunk_shift,
        &header.salt,
    ));

    let tag_offset = wire_bytes.len() - ENVELOPE_TAG_LEN;
    let mut tag = [0u8; ENVELOPE_TAG_LEN];
    tag.copy_from_slice(&wire_bytes[tag_offset..]);

    let mut plain = try_zeroized_vec(
        tag_offset - ENVELOPE_HEADER_LEN,
        "single-chunk v3 plaintext",
    )?;
    plain.extend_from_slice(&wire_bytes[ENVELOPE_HEADER_LEN..tag_offset]);
    decrypt_chunk_detached_raw_with_aad_suffix(
        ChunkAeadParams {
            payload_key: &payload_key,
            base_nonce: &header.base_nonce,
            header_bytes: &header_bytes,
            chunk_index: 0,
            is_final: true,
        },
        aad_suffix,
        &mut plain,
        &tag,
        "Decryption failure",
    )?;
    tag.zeroize();
    Ok(plain)
}

/// Authenticates and decrypts a borrowed single-chunk (`total_chunks == 1`) v3 STREAM envelope
/// into a `Zeroizing<Vec<u8>>` of exact plaintext capacity.
pub fn open_single_chunk_v3(
    wire_bytes: &[u8],
    master_key: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    open_single_chunk_v3_with_aad_suffix(wire_bytes, master_key, &[])
}

/// Authenticates and decrypts any single-chunk or multi-chunk v3 STREAM buffer in `buf`.
/// Single-chunk buffers decrypt completely in-place with zero reallocation. Multi-chunk buffers
/// authenticate every frame into a bounded single-chunk scratch window first (a failed
/// authentication on any chunk leaves `buf` unmodified), then re-decrypt in place and shift the
/// plaintext leftward (`32.1`), so the simultaneous live footprint stays at `buf` + one chunk
/// window (<= 16 MiB + tag) instead of doubling to full-ciphertext + full-plaintext on the
/// shared 256 MiB WASM heap.
pub fn open_v3_envelope_in_place(
    buf: &mut Zeroizing<Vec<u8>>,
    mut master_key: [u8; 32],
) -> Result<(), S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    if buf.len() < ENVELOPE_OVERHEAD_LEN {
        return Err(S3nomiError::internal(
            "Payload too short for ChaCha20-Poly1305 v3 envelope",
        ));
    }
    let header = EnvelopeHeaderV3::decode(&buf[..ENVELOPE_HEADER_LEN])?;
    let layout = V3WireLayout::compute(header, buf.len() as u64)?;

    if layout.total_chunks == 1 {
        open_single_chunk_v3_in_place(&mut *buf, *key_guard)?;
        return Ok(());
    }

    let total_plain_usize = usize::try_from(layout.total_plaintext_len)
        .map_err(|_| S3nomiError::internal("Plaintext length overflows addressable memory"))?;
    let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
    header_bytes.copy_from_slice(&buf[..ENVELOPE_HEADER_LEN]);
    let payload_key = Zeroizing::new(derive_payload_key_v3(
        &key_guard,
        header.kdf_profile,
        header.chunk_shift,
        &header.salt,
    ));

    // True in-place multi-chunk open (`32.1`): the previous implementation allocated a second
    // full-size `plain_out` (`*buf = plain_out`), peaking at 2x the payload (128 MiB for a
    // 64 MiB object) on the hard-capped shared WASM heap. Instead:
    //   Pass 1 (authenticate): decrypt every frame into a bounded one-chunk scratch window
    //     (<= 16 MiB by `MAX_STREAM_CHUNK_SHIFT`) and discard it, so a tampered frame anywhere
    //     leaves `buf` completely unmodified (same failure contract as before, zero full-size
    //     second buffer).
    //   Pass 2 (materialize): the keystream is deterministic and every tag verified in pass 1,
    //     so each frame is re-decrypted directly at its wire position in `buf` and shifted
    //     leftward via `copy_within`. The destination (`plain_written`) always trails the frame
    //     ciphertext start (plaintext omits the 32B header + 16B tag per chunk), so earlier
    //     shifts never clobber a later frame's ciphertext or tag.
    let mut scratch: Zeroizing<Vec<u8>> =
        try_zeroized_vec(header.chunk_plain_len(), "multi-chunk v3 decrypt window")?;
    for chunk_idx in 0..layout.total_chunks {
        let (raw_start, raw_end) = layout.chunk_wire_range(chunk_idx)?;
        let ct_start = if chunk_idx == 0 {
            ENVELOPE_HEADER_LEN
        } else {
            raw_start as usize
        };
        let ct_end = raw_end as usize;
        let tag_offset = ct_end - ENVELOPE_TAG_LEN;
        let is_final = chunk_idx + 1 == layout.total_chunks;
        let mut tag = [0u8; ENVELOPE_TAG_LEN];
        tag.copy_from_slice(&buf[tag_offset..ct_end]);

        let frame_len = tag_offset - ct_start;
        scratch.clear();
        try_grow_zeroizing_exact(&mut scratch, frame_len, "multi-chunk v3 decrypt window")?;
        scratch.extend_from_slice(&buf[ct_start..tag_offset]);
        let err_ctx = format!("Decryption failure on chunk {chunk_idx}");
        let res = decrypt_chunk_detached_raw(
            ChunkAeadParams {
                payload_key: &payload_key,
                base_nonce: &header.base_nonce,
                header_bytes: &header_bytes,
                chunk_index: chunk_idx,
                is_final,
            },
            &mut scratch[..],
            &tag,
            &err_ctx,
        );
        tag.zeroize();
        res?;
    }
    // Release the bounded authentication scratch window (`<= 16 MiB`) IMMEDIATELY after Pass 1
    // (`32.13`): Pass 2 materializes plaintext directly in `buf` and never touches `scratch`,
    // so retaining it through the entire re-decrypt/`copy_within` loop needlessly inflates the
    // simultaneous live footprint on the shared `256 MiB` `wasm32` heap.
    drop(scratch);

    let mut plain_written: usize = 0;
    for chunk_idx in 0..layout.total_chunks {
        let (raw_start, raw_end) = layout.chunk_wire_range(chunk_idx)?;
        let ct_start = if chunk_idx == 0 {
            ENVELOPE_HEADER_LEN
        } else {
            raw_start as usize
        };
        let ct_end = raw_end as usize;
        let tag_offset = ct_end - ENVELOPE_TAG_LEN;
        let is_final = chunk_idx + 1 == layout.total_chunks;
        let mut tag = [0u8; ENVELOPE_TAG_LEN];
        tag.copy_from_slice(&buf[tag_offset..ct_end]);

        decrypt_chunk_detached_raw(
            ChunkAeadParams {
                payload_key: &payload_key,
                base_nonce: &header.base_nonce,
                header_bytes: &header_bytes,
                chunk_index: chunk_idx,
                is_final,
            },
            &mut buf[ct_start..tag_offset],
            &tag,
            "Decryption failure (post-authentication pass)",
        )?;
        tag.zeroize();

        buf.copy_within(ct_start..tag_offset, plain_written);
        plain_written += tag_offset - ct_start;
    }

    debug_assert_eq!(plain_written, total_plain_usize);
    // CRITICAL ZEROIZE RULE (`32.1`): the leftward `copy_within` shifts leave decrypted
    // plaintext remnants in `[total_plain_usize..len]` and, after `truncate`, in the `Vec`
    // spare capacity `[len..capacity]`. Scrub the tail BEFORE truncating so un-zeroized
    // plaintext never lingers in spare capacity of this `Zeroizing<Vec<u8>>`.
    buf[total_plain_usize..].zeroize();
    buf.truncate(total_plain_usize);
    Ok(())
}

/// Authenticates and decrypts only the first frame (`chunk_index == 0`) from a leading byte range
/// of a potentially multi-gigabyte v3 S3 object (e.g. `Range: bytes=0-8388655`).
pub fn open_first_chunk_v3_preview(
    leading_wire_bytes: &[u8],
    total_object_wire_len: u64,
    mut master_key: [u8; 32],
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    let header = EnvelopeHeaderV3::decode(leading_wire_bytes)?;
    let layout = V3WireLayout::compute(header, total_object_wire_len)?;
    let (_, end0) = layout.chunk_wire_range(0)?;
    if (leading_wire_bytes.len() as u64) < end0 {
        return Err(S3nomiError::internal(format!(
            "Preview buffer too short for chunk 0 ({} < {end0} bytes)",
            leading_wire_bytes.len()
        )));
    }
    let is_final = layout.total_chunks == 1;
    let mut decryptor = StreamDecryptorV3::from_header_bytes(
        *key_guard,
        &leading_wire_bytes[..ENVELOPE_HEADER_LEN],
    )?;
    let mut frame = try_zeroized_vec(
        end0 as usize - ENVELOPE_HEADER_LEN,
        "v3 chunk 0 preview plaintext",
    )?;
    frame.extend_from_slice(&leading_wire_bytes[ENVELOPE_HEADER_LEN..end0 as usize]);
    decryptor.decrypt_chunk_in_place(&mut frame, is_final)?;
    Ok(frame)
}

/// Stateful v3 STREAM encryptor producing authenticated ChaCha20-Poly1305 frames.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StreamEncryptorV3 {
    #[zeroize(skip)]
    header: EnvelopeHeaderV3,
    header_bytes: [u8; 32],
    payload_key: [u8; 32],
    chunk_index: u32,
    finished: bool,
}

impl StreamEncryptorV3 {
    pub fn new(mut master_key: [u8; 32], chunk_shift: u8) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(master_key);
        master_key.zeroize();

        let salt = generate_salt()?;
        let base_nonce = generate_base_nonce()?;
        let header = EnvelopeHeaderV3::new(chunk_shift, salt, base_nonce)?;
        let header_bytes = header.encode();
        let payload_key = derive_payload_key_v3(
            &key_guard,
            header.kdf_profile,
            header.chunk_shift,
            &header.salt,
        );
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

        let prefix_len = if self.chunk_index == 0 {
            ENVELOPE_HEADER_LEN
        } else {
            0
        };
        let total_len = prefix_len
            .checked_add(plaintext_chunk.len())
            .and_then(|n| n.checked_add(ENVELOPE_TAG_LEN))
            .ok_or_else(|| S3nomiError::internal("STREAM frame size overflow"))?;

        let mut out = try_zeroized_vec(total_len, "v3 STREAM wire frame")?;
        if prefix_len > 0 {
            out.extend_from_slice(&self.header_bytes);
        }
        out.extend_from_slice(plaintext_chunk);

        let err_ctx = format!("Encryption failure on chunk {}", self.chunk_index);
        let mut tag = encrypt_chunk_detached_raw(
            ChunkAeadParams {
                payload_key: &self.payload_key,
                base_nonce: &self.header.base_nonce,
                header_bytes: &self.header_bytes,
                chunk_index: self.chunk_index,
                is_final,
            },
            &mut out[prefix_len..],
            &err_ctx,
        )?;
        out.extend_from_slice(&tag);
        tag.zeroize();

        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| S3nomiError::internal("STREAM chunk index overflow"))?;
        if is_final {
            self.finished = true;
        }
        Ok(std::mem::take(&mut *out))
    }
}

/// Stateful v3 STREAM decryptor verifying frame sequence, header AAD, and anti-truncation `is_final`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StreamDecryptorV3 {
    #[zeroize(skip)]
    header: EnvelopeHeaderV3,
    header_bytes: [u8; 32],
    payload_key: [u8; 32],
    chunk_index: u32,
    finished: bool,
}

impl StreamDecryptorV3 {
    pub fn from_header_bytes(
        mut master_key: [u8; 32],
        raw_header: &[u8],
    ) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(master_key);
        master_key.zeroize();

        let header = EnvelopeHeaderV3::decode(raw_header)?;
        let mut header_bytes = [0u8; ENVELOPE_HEADER_LEN];
        header_bytes.copy_from_slice(&raw_header[..ENVELOPE_HEADER_LEN]);
        let payload_key = derive_payload_key_v3(
            &key_guard,
            header.kdf_profile,
            header.chunk_shift,
            &header.salt,
        );
        Ok(Self {
            header,
            header_bytes,
            payload_key,
            chunk_index: 0,
            finished: false,
        })
    }

    /// Initializes a stateful `S3N\x03` STREAM decryptor directly from a pre-derived 256-bit
    /// per-object `payload_key` and 32-byte `EnvelopeHeaderV3` without requiring `master_key` (`35.1`).
    ///
    /// Immediately zeroizes the caller's `payload_key` parameter slot on entry and enforces
    /// full `EnvelopeHeaderV3` wire validation + `37B` per-chunk AAD (`header_bytes || chunk_index_be || [is_final]`).
    pub fn from_header_and_payload_key(
        mut payload_key: [u8; 32],
        header_bytes: &[u8; ENVELOPE_HEADER_LEN],
    ) -> Result<Self, S3nomiError> {
        let key_guard = Zeroizing::new(payload_key);
        payload_key.zeroize();

        let header = EnvelopeHeaderV3::decode(header_bytes).map_err(|e| {
            S3nomiError::aead_decryption_failed(format!(
                "Invalid S3N\\x03 v3 envelope header: {}",
                e.message
            ))
        })?;
        let mut hdr = [0u8; ENVELOPE_HEADER_LEN];
        hdr.copy_from_slice(header_bytes);
        Ok(Self {
            header,
            header_bytes: hdr,
            payload_key: *key_guard,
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

        let tag_offset = plain_len;
        let mut tag = [0u8; ENVELOPE_TAG_LEN];
        tag.copy_from_slice(&frame_buf[tag_offset..]);
        let err_ctx = format!("Decryption failure on chunk {}", self.chunk_index);
        let res = decrypt_chunk_detached_raw(
            ChunkAeadParams {
                payload_key: &self.payload_key,
                base_nonce: &self.header.base_nonce,
                header_bytes: &self.header_bytes,
                chunk_index: self.chunk_index,
                is_final,
            },
            &mut frame_buf[..tag_offset],
            &tag,
            &err_ctx,
        );
        tag.zeroize();
        res?;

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
pub fn decrypt_v3_reader_to_writer<R: Read, W: Write>(
    mut reader: R,
    writer: &mut W,
    mut master_key: [u8; 32],
    expected_wire_len: Option<u64>,
    cancel_flag: Option<&AtomicBool>,
) -> Result<u64, S3nomiError> {
    let key_guard = Zeroizing::new(master_key);
    master_key.zeroize();

    let mut header_bytes = Zeroizing::new([0u8; ENVELOPE_HEADER_LEN]);
    let hdr_read = read_exact_or_eof(&mut reader, &mut header_bytes[..])?;
    if hdr_read >= ENVELOPE_MAGIC_V3.len() {
        crate::oob_read::ensure_leading_v3_magic(&header_bytes[..ENVELOPE_MAGIC_V3.len()])?;
    }
    if hdr_read < ENVELOPE_HEADER_LEN {
        if let Some(exp_wire) = expected_wire_len
            .filter(|&exp| exp >= ENVELOPE_HEADER_LEN as u64 && (hdr_read as u64) < exp)
        {
            return Err(S3nomiError::stream_interrupted(format!(
                "Truncated response stream: read {hdr_read} of {exp_wire} expected ciphertext bytes"
            )));
        }
        if hdr_read > 0 && hdr_read < ENVELOPE_MAGIC_V3.len() {
            crate::oob_read::ensure_leading_v3_magic(&header_bytes[..hdr_read])?;
        }
        return Err(S3nomiError::internal(
            "Payload too short for ChaCha20-Poly1305 v3 envelope",
        ));
    }
    let mut total_wire_read = hdr_read as u64;
    let mut decryptor = StreamDecryptorV3::from_header_bytes(*key_guard, &header_bytes[..])?;
    if let Some(exp_wire) = expected_wire_len {
        let _ = V3WireLayout::compute(*decryptor.header(), exp_wire)?;
    }

    let frame_wire_cap = decryptor.chunk_wire_len();
    let mut frame_buf: Zeroizing<Vec<u8>> =
        try_zeroized_vec(frame_wire_cap, "v3 STREAM decrypt frame")?;
    frame_buf.resize(frame_wire_cap, 0);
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
