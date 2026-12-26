use std::io::{Cursor, Read};

use proptest::prelude::*;
use zeroize::Zeroizing;

use super::*;
use crate::errors::S3nomiErrorCode;

struct IrregularChunkReader<'a> {
    data: &'a [u8],
    pos: usize,
    slice_sizes: Vec<usize>,
    step: usize,
    inject_eintr: bool,
}

impl<'a> IrregularChunkReader<'a> {
    fn new(data: &'a [u8], slice_sizes: Vec<usize>, inject_eintr: bool) -> Self {
        Self {
            data,
            pos: 0,
            slice_sizes: if slice_sizes.is_empty() {
                vec![1]
            } else {
                slice_sizes
            },
            step: 0,
            inject_eintr,
        }
    }
}

impl Read for IrregularChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        self.step = self.step.wrapping_add(1);
        if self.inject_eintr && self.step.is_multiple_of(7) {
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
        }
        let max_take = self.slice_sizes[self.step % self.slice_sizes.len()].max(1);
        let n = (self.data.len() - self.pos).min(buf.len()).min(max_take);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn arb_valid_bucket() -> impl Strategy<Value = String> {
    "[a-z0-9][a-z0-9-]{1,18}[a-z0-9]".prop_map(|s| s)
}

fn arb_valid_tenant() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9][a-zA-Z0-9_-]{0,19}".prop_map(|s| s)
}

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_envelope_header_v3_valid_shifts_roundtrip_and_invalid_rejected(
        chunk_shift in MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT,
        salt in any::<[u8; ENVELOPE_SALT_LEN]>(),
        base_nonce in any::<[u8; ENVELOPE_BASE_NONCE_LEN]>(),
        wire_len in any::<u64>(),
        bad_profile in any::<u8>().prop_filter("not 0x01", |&p| p != KDF_PROFILE_ARGON2ID_64MIB),
        bad_shift in any::<u8>().prop_filter("out of range", |&s| !(MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).contains(&s)),
        bad_res_lo in 1u8..=u8::MAX,
        bad_magic_idx in 0usize..4,
        bad_magic_xor in 1u8..=u8::MAX,
    ) {
        let hdr = EnvelopeHeaderV3::new(chunk_shift, salt, base_nonce)
            .expect("valid chunk_shift must construct EnvelopeHeaderV3");
        let encoded = hdr.encode();
        let decoded = EnvelopeHeaderV3::decode(&encoded).expect("encoded header must decode");
        prop_assert_eq!(decoded, hdr);
        prop_assert_eq!(hdr.chunk_plain_len(), 1usize << (chunk_shift as usize));

        // `V3WireLayout::compute` must never panic on any `u64` wire length.
        let _ = V3WireLayout::compute(hdr, wire_len);

        // Invalid KDF profile rejected
        let mut wrong_prof = encoded;
        wrong_prof[4] = bad_profile;
        prop_assert!(EnvelopeHeaderV3::decode(&wrong_prof).is_err());

        // Invalid chunk shift rejected
        prop_assert!(EnvelopeHeaderV3::new(bad_shift, salt, base_nonce).is_err());
        let mut wrong_shift = encoded;
        wrong_shift[5] = bad_shift;
        prop_assert!(EnvelopeHeaderV3::decode(&wrong_shift).is_err());

        // Non-zero reserved bytes rejected
        let mut wrong_res = encoded;
        wrong_res[6] = bad_res_lo;
        prop_assert!(EnvelopeHeaderV3::decode(&wrong_res).is_err());

        // Magic mutation rejected
        let mut wrong_magic = encoded;
        wrong_magic[bad_magic_idx] ^= bad_magic_xor;
        prop_assert!(EnvelopeHeaderV3::decode(&wrong_magic).is_err());
    }

    #[test]
    fn prop_stream_encryptor_decryptor_and_irregular_reader_roundtrip(
        master_key in any::<[u8; 32]>(),
        use_shift_17 in any::<bool>(),
        chunk_count in 0usize..=3,
        tail_kind in 0u8..=4,
        tail_offset in 0usize..=2048,
        seed_byte in any::<u8>(),
        slice_sizes in proptest::collection::vec(1usize..=65_536, 1..16),
        inject_eintr in any::<bool>(),
    ) {
        let chunk_shift = if use_shift_17 {
            MIN_STREAM_CHUNK_SHIFT + 1
        } else {
            MIN_STREAM_CHUNK_SHIFT
        };
        let chunk_plain_len = 1usize << (chunk_shift as usize);

        let plain_len = match chunk_count {
            0 => 0,
            n => {
                let base = (n - 1) * chunk_plain_len;
                let last_len = match tail_kind {
                    0 => 1,
                    1 => (tail_offset % chunk_plain_len).max(1),
                    2 => chunk_plain_len - 1,
                    3 => chunk_plain_len,
                    _ => ((tail_offset * 31) % chunk_plain_len).max(1),
                };
                base + last_len
            }
        };

        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| seed_byte.wrapping_add((i.wrapping_mul(131)) as u8))
            .collect();

        let mut enc = StreamEncryptorV3::new(master_key, chunk_shift).expect("init StreamEncryptorV3");
        let mut wire = Vec::new();
        let mut frames: Vec<(Vec<u8>, bool)> = Vec::new();

        if plaintext.is_empty() {
            let f = enc.encrypt_chunk(&[], true).expect("encrypt 0-byte chunk");
            wire.extend_from_slice(&f);
            frames.push((f, true));
        } else {
            let total_frames = plaintext.len().div_ceil(chunk_plain_len);
            for (idx, chunk) in plaintext.chunks(chunk_plain_len).enumerate() {
                let is_final = idx + 1 == total_frames;
                let f = enc.encrypt_chunk(chunk, is_final).expect("encrypt stream chunk");
                wire.extend_from_slice(&f);
                frames.push((f, is_final));
            }
        }
        prop_assert!(enc.is_finished());

        let layout = V3WireLayout::compute(*enc.header(), wire.len() as u64).expect("compute layout");
        prop_assert_eq!(layout.total_plaintext_len, plaintext.len() as u64);
        prop_assert_eq!(layout.total_chunks as usize, frames.len());

        // 1. Frame-by-frame decrypt via `StreamDecryptorV3::from_header_and_payload_key`
        let hdr_bytes: [u8; ENVELOPE_HEADER_LEN] = wire[..ENVELOPE_HEADER_LEN]
            .try_into()
            .expect("32B header slice");
        let payload_key = derive_payload_key_v3(
            &master_key,
            enc.header().kdf_profile,
            enc.header().chunk_shift,
            &enc.header().salt,
        );
        let mut dec = StreamDecryptorV3::from_header_and_payload_key(payload_key, &hdr_bytes)
            .expect("from_header_and_payload_key");
        let mut frame_plain = Vec::with_capacity(plaintext.len());
        for (idx, (raw_frame, is_final)) in frames.iter().enumerate() {
            let mut body = if idx == 0 {
                raw_frame[ENVELOPE_HEADER_LEN..].to_vec()
            } else {
                raw_frame.clone()
            };
            dec.decrypt_chunk_in_place(&mut body, *is_final)
                .expect("decrypt_chunk_in_place");
            frame_plain.extend_from_slice(&body);
        }
        dec.finish().expect("finish stream decryptor");
        prop_assert_eq!(&frame_plain, &plaintext);

        // 2. Streaming reader decrypt across irregular `1 B..=65,536 B` slices + EINTR
        let mut streamed_out = Vec::with_capacity(plaintext.len());
        let reader = IrregularChunkReader::new(&wire, slice_sizes.clone(), inject_eintr);
        let written = decrypt_v3_reader_to_writer(
            reader,
            &mut streamed_out,
            master_key,
            Some(wire.len() as u64),
            None,
        )
        .expect("decrypt_v3_reader_to_writer with expected_wire_len");
        prop_assert_eq!(written, plaintext.len() as u64);
        prop_assert_eq!(&streamed_out, &plaintext);

        let mut streamed_unbounded = Vec::with_capacity(plaintext.len());
        let reader_unbounded = IrregularChunkReader::new(&wire, slice_sizes, inject_eintr);
        let written_unbounded = decrypt_v3_reader_to_writer(
            reader_unbounded,
            &mut streamed_unbounded,
            master_key,
            None,
            None,
        )
        .expect("decrypt_v3_reader_to_writer without expected_wire_len");
        prop_assert_eq!(written_unbounded, plaintext.len() as u64);
        prop_assert_eq!(&streamed_unbounded, &plaintext);

        // 3. In-place envelope opener
        let mut opened = Zeroizing::new(wire);
        open_v3_envelope_in_place(&mut opened, master_key).expect("open_v3_envelope_in_place");
        prop_assert_eq!(opened.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn prop_single_chunk_and_in_place_seals_roundtrip(
        master_key in any::<[u8; 32]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..=4096),
    ) {
        // Path 1: `seal_single_chunk_v3_in_place`
        let mut buf_single = plaintext.clone();
        let hdr_single = seal_single_chunk_v3_in_place(&mut buf_single, master_key)
            .expect("seal_single_chunk_v3_in_place");
        prop_assert_eq!(buf_single.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
        prop_assert_eq!(&buf_single[..ENVELOPE_HEADER_LEN], &hdr_single.encode());

        let mut opened_single = Zeroizing::new(buf_single);
        open_v3_envelope_in_place(&mut opened_single, master_key).expect("open single");
        prop_assert_eq!(opened_single.as_slice(), plaintext.as_slice());

        // Path 2: `seal_v3_in_place`
        let mut buf_v3 = plaintext.clone();
        let _ = seal_v3_in_place(&mut buf_v3, master_key).expect("seal_v3_in_place");
        let mut streamed = Vec::with_capacity(plaintext.len());
        decrypt_v3_reader_to_writer(Cursor::new(&buf_v3), &mut streamed, master_key, None, None)
            .expect("decrypt seal_v3_in_place output");
        prop_assert_eq!(&streamed, &plaintext);
    }

    #[test]
    fn prop_any_single_bit_flip_reorder_truncation_or_missing_final_fails_closed(
        master_key in any::<[u8; 32]>(),
        is_multi_chunk in any::<bool>(),
        seed_byte in any::<u8>(),
        tail_len in 1usize..=1024,
        bit_selector in any::<usize>(),
        trunc_selector in any::<usize>(),
    ) {
        let chunk_shift = MIN_STREAM_CHUNK_SHIFT;
        let chunk_plain_len = 1usize << (chunk_shift as usize);
        let plain_len = if is_multi_chunk {
            chunk_plain_len + tail_len
        } else {
            tail_len
        };
        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| seed_byte.wrapping_add(i as u8))
            .collect();

        let mut enc = StreamEncryptorV3::new(master_key, chunk_shift).expect("init enc");
        let mut wire = Vec::new();
        let mut frame_bodies: Vec<Vec<u8>> = Vec::new();
        let total_frames = plaintext.len().div_ceil(chunk_plain_len);
        for (idx, chunk) in plaintext.chunks(chunk_plain_len).enumerate() {
            let is_final = idx + 1 == total_frames;
            let frame = enc.encrypt_chunk(chunk, is_final).expect("encrypt chunk");
            if idx == 0 {
                frame_bodies.push(frame[ENVELOPE_HEADER_LEN..].to_vec());
            } else {
                frame_bodies.push(frame.clone());
            }
            wire.extend_from_slice(&frame);
        }

        // 1. Single-bit flip anywhere in header (`0..32`), ciphertext, or 16B Poly1305 tag fails closed.
        let total_bits = wire.len() * 8;
        let flip_bit = bit_selector % total_bits;
        let flip_byte = flip_bit / 8;
        let flip_mask = 1u8 << (flip_bit % 8);

        let mut flipped = wire.clone();
        flipped[flip_byte] ^= flip_mask;

        let mut open_flipped = Zeroizing::new(flipped.clone());
        let err = open_v3_envelope_in_place(&mut open_flipped, master_key)
            .expect_err("1-bit mutation anywhere in wire must fail closed");
        let flipped_shift_valid = flip_byte == 5
            && (MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT).contains(&flipped[5]);
        if flip_byte < 8 && !flipped_shift_valid {
            prop_assert_eq!(err.code, S3nomiErrorCode::Internal);
        } else {
            prop_assert_eq!(err.code, S3nomiErrorCode::AeadDecryptionFailed);
        }

        let mut sink_flipped = Vec::new();
        let stream_err = decrypt_v3_reader_to_writer(
            Cursor::new(&flipped),
            &mut sink_flipped,
            master_key,
            Some(flipped.len() as u64),
            None,
        )
        .expect_err("streaming decrypt of 1-bit mutated wire must fail closed");
        if flip_byte < 4 {
            prop_assert_eq!(stream_err.code, S3nomiErrorCode::NonV3BespokeCiphertext);
        } else if flip_byte < 8 && !flipped_shift_valid {
            prop_assert_eq!(stream_err.code, S3nomiErrorCode::Internal);
        } else {
            prop_assert_eq!(stream_err.code, S3nomiErrorCode::AeadDecryptionFailed);
        }
        if !is_multi_chunk || flip_byte < ENVELOPE_HEADER_LEN + chunk_plain_len + ENVELOPE_TAG_LEN {
            prop_assert!(
                sink_flipped.is_empty(),
                "unauthenticated chunk 0 must emit zero plaintext bytes"
            );
        } else {
            prop_assert!(
                sink_flipped.len() <= chunk_plain_len,
                "unauthenticated trailing chunk must not emit trailing plaintext"
            );
        }

        // 2. Truncated stream (`1..=wire.len()` bytes removed) fails closed without emitting unauthenticated plaintext.
        let cut = 1 + (trunc_selector % wire.len());
        let truncated = &wire[..wire.len() - cut];
        let mut open_trunc = Zeroizing::new(truncated.to_vec());
        prop_assert!(open_v3_envelope_in_place(&mut open_trunc, master_key).is_err());

        let mut sink_trunc = Vec::new();
        prop_assert!(decrypt_v3_reader_to_writer(
            Cursor::new(truncated),
            &mut sink_trunc,
            master_key,
            None,
            None,
        )
        .is_err());
        let first_frame_wire_end = ENVELOPE_HEADER_LEN + chunk_plain_len + ENVELOPE_TAG_LEN;
        if !is_multi_chunk || truncated.len() < first_frame_wire_end {
            prop_assert!(
                sink_trunc.is_empty(),
                "truncated unauthenticated stream must emit zero plaintext bytes"
            );
        } else {
            prop_assert!(
                sink_trunc.len() <= chunk_plain_len,
                "truncated trailing frame must never emit unauthenticated trailing plaintext"
            );
        }

        // 3. Missing `is_final` flag on the final frame fails closed.
        let hdr_bytes: [u8; ENVELOPE_HEADER_LEN] = wire[..ENVELOPE_HEADER_LEN].try_into().unwrap();
        let payload_key = derive_payload_key_v3(
            &master_key,
            enc.header().kdf_profile,
            enc.header().chunk_shift,
            &enc.header().salt,
        );
        let mut dec_no_final =
            StreamDecryptorV3::from_header_and_payload_key(payload_key, &hdr_bytes).unwrap();
        let mut last_idx = 0usize;
        for (idx, body) in frame_bodies.iter().enumerate() {
            last_idx = idx;
            if idx + 1 < frame_bodies.len() {
                let mut b = body.clone();
                dec_no_final.decrypt_chunk_in_place(&mut b, false).unwrap();
            }
        }
        let mut final_body_wrong_flag = frame_bodies[last_idx].clone();
        let wrong_flag_res = dec_no_final.decrypt_chunk_in_place(&mut final_body_wrong_flag, false);
        if let Ok(()) = wrong_flag_res {
            prop_assert_eq!(
                dec_no_final.finish().unwrap_err().code,
                S3nomiErrorCode::AeadDecryptionFailed
            );
        } else {
            prop_assert_eq!(
                wrong_flag_res.unwrap_err().code,
                S3nomiErrorCode::AeadDecryptionFailed
            );
        }

        // 4. Reordered chunk index (feeding chunk 1 as chunk 0) fails AEAD authentication.
        if frame_bodies.len() >= 2 {
            let mut dec_reorder =
                StreamDecryptorV3::from_header_and_payload_key(payload_key, &hdr_bytes).unwrap();
            let mut chunk1_as_0 = frame_bodies[1].clone();
            prop_assert_eq!(
                dec_reorder
                    .decrypt_chunk_in_place(&mut chunk1_as_0, true)
                    .unwrap_err()
                    .code,
                S3nomiErrorCode::AeadDecryptionFailed
            );
        }
    }

    #[test]
    fn prop_vault_canary_v3_rejects_salt_key_tenant_bucket_and_1bit_mutations(
        master_key in any::<[u8; 32]>(),
        bucket in arb_valid_bucket(),
        tenant_id in arb_valid_tenant(),
        key_bit in 0usize..256,
        wire_bit in any::<usize>(),
    ) {
        let canary = build_vault_canary_v3(master_key, &bucket, &tenant_id)
            .expect("build_vault_canary_v3");
        verify_vault_canary_v3(&canary, master_key, &bucket, &tenant_id)
            .expect("valid canary must verify");

        // 1. Any 1-bit mutation in master_key fails.
        let mut bad_key = master_key;
        bad_key[key_bit / 8] ^= 1u8 << (key_bit % 8);
        prop_assert!(verify_vault_canary_v3(&canary, bad_key, &bucket, &tenant_id).is_err());

        // 2. Different tenant ID (including case change / suffix) fails with VaultTenantMismatch.
        let wrong_tenant = format!("{tenant_id}-other");
        prop_assert_eq!(
            verify_vault_canary_v3(&canary, master_key, &bucket, &wrong_tenant)
                .unwrap_err()
                .code,
            S3nomiErrorCode::VaultTenantMismatch
        );

        // 3. Different bucket fails.
        let wrong_bucket = format!("{bucket}-other");
        prop_assert!(verify_vault_canary_v3(&canary, master_key, &wrong_bucket, &tenant_id).is_err());

        // 4. Any 1-bit mutation anywhere in canary wire (header/salt/nonce/body/tag/trailer) fails.
        let mut mutated = canary.to_vec();
        let bit = wire_bit % (mutated.len() * 8);
        mutated[bit / 8] ^= 1u8 << (bit % 8);
        prop_assert!(verify_vault_canary_v3(&mutated, master_key, &bucket, &tenant_id).is_err());

        // 5. Truncation fails.
        let cut = 1 + (wire_bit % canary.len());
        prop_assert!(verify_vault_canary_v3(&canary[..canary.len() - cut], master_key, &bucket, &tenant_id).is_err());
    }

    #[test]
    fn prop_stream_encryptor_decryptor_all_chunk_shifts_16_to_24(
        master_key in any::<[u8; 32]>(),
        chunk_shift in MIN_STREAM_CHUNK_SHIFT..=MAX_STREAM_CHUNK_SHIFT,
        plaintext in proptest::collection::vec(any::<u8>(), 0..=4096),
        slice_sizes in proptest::collection::vec(1usize..=65_536, 1..8),
    ) {
        let mut enc = StreamEncryptorV3::new(master_key, chunk_shift).expect("init encryptor");
        let wire = enc.encrypt_chunk(&plaintext, true).expect("encrypt chunk 0");
        prop_assert!(enc.is_finished());

        let layout = V3WireLayout::compute(*enc.header(), wire.len() as u64).expect("layout");
        prop_assert_eq!(layout.total_plaintext_len, plaintext.len() as u64);
        prop_assert_eq!(layout.total_chunks, 1);

        let hdr_bytes: [u8; ENVELOPE_HEADER_LEN] = wire[..ENVELOPE_HEADER_LEN].try_into().unwrap();
        let payload_key = derive_payload_key_v3(
            &master_key,
            enc.header().kdf_profile,
            enc.header().chunk_shift,
            &enc.header().salt,
        );
        let mut dec = StreamDecryptorV3::from_header_and_payload_key(payload_key, &hdr_bytes)
            .expect("from_header_and_payload_key");
        let mut body = wire[ENVELOPE_HEADER_LEN..].to_vec();
        dec.decrypt_chunk_in_place(&mut body, true)
            .expect("decrypt chunk 0");
        dec.finish().expect("finish");
        prop_assert_eq!(&body, &plaintext);

        let mut streamed_out = Vec::with_capacity(plaintext.len());
        let reader = IrregularChunkReader::new(&wire, slice_sizes, false);
        let n = decrypt_v3_reader_to_writer(
            reader,
            &mut streamed_out,
            master_key,
            Some(wire.len() as u64),
            None,
        )
        .expect("decrypt_v3_reader_to_writer");
        prop_assert_eq!(n, plaintext.len() as u64);
        prop_assert_eq!(&streamed_out, &plaintext);

        let mut opened = Zeroizing::new(wire);
        open_v3_envelope_in_place(&mut opened, master_key).expect("open_v3_envelope_in_place");
        prop_assert_eq!(opened.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn prop_derive_tenant_master_salt_distinct_and_rejects_blank(
        t1 in arb_valid_tenant(),
        t2 in arb_valid_tenant(),
        ws_pad in "[ \\t\\n\\r]{0,6}",
        blank in "[ \\t\\n\\r]{0,16}",
    ) {
        prop_assert_eq!(
            derive_tenant_master_salt(&blank).unwrap_err().code,
            S3nomiErrorCode::InvalidTenantName
        );
        let s1 = derive_tenant_master_salt(&t1).expect("derive s1");
        let padded = format!("{ws_pad}{t1}{ws_pad}");
        let s1_padded = derive_tenant_master_salt(&padded).expect("derive padded s1");
        prop_assert_eq!(s1, s1_padded);

        if t1 != t2 {
            let s2 = derive_tenant_master_salt(&t2).expect("derive s2");
            prop_assert_ne!(s1, s2);
        }
    }

    #[test]
    fn prop_ct_eq_16_and_ct_eq_bytes_reject_single_bit_mutation(
        a16 in any::<[u8; 16]>(),
        bit16 in 0usize..128,
        a32 in any::<[u8; 32]>(),
        bit32 in 0usize..256,
    ) {
        prop_assert!(ct_eq_16(&a16, &a16));
        let mut b16 = a16;
        b16[bit16 / 8] ^= 1u8 << (bit16 % 8);
        prop_assert!(!ct_eq_16(&a16, &b16));

        prop_assert!(ct_eq_bytes::<32>(&a32, &a32));
        let mut b32 = a32;
        b32[bit32 / 8] ^= 1u8 << (bit32 % 8);
        prop_assert!(!ct_eq_bytes::<32>(&a32, &b32));
    }

    #[test]
    fn prop_quantum_safe_passphrase_bijection_and_pq_guarantees(
        raw in any::<[u8; 32]>(),
        pad_spaces in 1usize..=6,
    ) {
        // Every 256-bit CSPRNG output yields >= 128-bit Grover PQ margin and differs consecutively.
        let p1 = generate_quantum_safe_passphrase().expect("csprng passphrase 1");
        let p2 = generate_quantum_safe_passphrase().expect("csprng passphrase 2");
        prop_assert_ne!(p1.as_str(), p2.as_str());

        let m1 = estimate_passphrase_pq_bits(&p1);
        prop_assert_eq!(m1.tier, EntropyPqMarginTier::QuantumSafe128Plus);
        prop_assert!(m1.grover_pq_bits >= 128);
        prop_assert!(m1.classical_bits >= 256);

        // Non-trimming check on `"  " + pass`: leading spaces are preserved verbatim.
        let padded = format!("{}{}", " ".repeat(pad_spaces), p1.as_str());
        let m_padded = estimate_passphrase_pq_bits(&padded);
        prop_assert!(m_padded.grover_pq_bits >= 128);
        prop_assert_eq!(m_padded.tier, EntropyPqMarginTier::QuantumSafe128Plus);
        prop_assert_ne!(m_padded.classical_bits, m1.classical_bits);

        // Arbitrary 32-byte input encodes/decodes bijectively (lossless 256-bit source entropy).
        let encoded_raw = encode_canonical_quantum_safe_passphrase(&raw);
        let decoded_raw =
            decode_canonical_quantum_safe_passphrase(&encoded_raw).expect("canonical raw decode");
        prop_assert_eq!(decoded_raw.as_slice(), &raw);

        let decoded_gen = decode_canonical_quantum_safe_passphrase(&p1).expect("canonical decode");
        prop_assert_eq!(decoded_gen.len(), 32);
    }

    #[test]
    fn prop_pq_estimator_repetition_deflation_and_invariants(
        ch in prop::char::any(),
        rep_count in 20usize..=120,
        motif in "[A-Za-z0-9!@#]{1,8}",
        motif_reps in 10usize..=20,
        arbitrary in ".*",
    ) {
        // Single-char repeats never inflate out of Below80Bits.
        let single_rep: String = std::iter::repeat_n(ch, rep_count).collect();
        let m_single = estimate_passphrase_pq_bits(&single_rep);
        prop_assert_eq!(m_single.tier, EntropyPqMarginTier::Below80Bits);
        prop_assert!(m_single.grover_pq_bits < 80);

        // Repeated short motifs (e.g. "Pass123!".repeat(12)) never inflate to >= 80 PQ bits.
        let motif_rep = motif.repeat(motif_reps);
        let m_motif = estimate_passphrase_pq_bits(&motif_rep);
        prop_assert_eq!(m_motif.tier, EntropyPqMarginTier::Below80Bits);
        prop_assert!(m_motif.grover_pq_bits < 80);

        // General invariants hold on arbitrary Unicode inputs without panicking.
        let m_arb = estimate_passphrase_pq_bits(&arbitrary);
        prop_assert_eq!(m_arb.grover_pq_bits, m_arb.classical_bits / 2);
        prop_assert!(m_arb.grover_pq_bits <= 256);
        let expected_tier = if m_arb.grover_pq_bits < 80 {
            EntropyPqMarginTier::Below80Bits
        } else if m_arb.grover_pq_bits < 128 {
            EntropyPqMarginTier::Moderate80To127Bits
        } else {
            EntropyPqMarginTier::QuantumSafe128Plus
        };
        prop_assert_eq!(m_arb.tier, expected_tier);
    }

    #[test]
    fn prop_object_path_bind_tag_ct_rejects_bucket_key_header_and_hex_mutations(
        master_key in any::<[u8; 32]>(),
        alt_key_xor in 1u8..=255u8,
        bucket in "[a-z0-9][a-z0-9-]{2,20}",
        key in "[a-zA-Z0-9/_.-]{1,40}",
        header in any::<[u8; ENVELOPE_HEADER_LEN]>(),
        hdr_byte_idx in 0usize..ENVELOPE_HEADER_LEN,
        hex_nibble_idx in 0usize..64usize,
    ) {
        let tag = derive_object_path_bind_tag_hex(&master_key, &bucket, &key, &header);
        prop_assert_eq!(tag.len(), 64);
        prop_assert!(verify_object_path_bind_tag_ct(&master_key, &bucket, &key, &header, &tag));

        // Wrong master key fails.
        let mut wrong_key = master_key;
        wrong_key[0] ^= alt_key_xor;
        prop_assert!(!verify_object_path_bind_tag_ct(&wrong_key, &bucket, &key, &header, &tag));

        // Different bucket fails.
        let other_bucket = format!("{bucket}-other");
        prop_assert!(!verify_object_path_bind_tag_ct(&master_key, &other_bucket, &key, &header, &tag));

        // Different wire S3 key fails.
        let other_key = format!("{key}.copy");
        prop_assert!(!verify_object_path_bind_tag_ct(&master_key, &bucket, &other_key, &header, &tag));

        // Mutated 32B EnvelopeHeaderV3 fails.
        let mut bad_header = header;
        bad_header[hdr_byte_idx] ^= 0x01;
        prop_assert!(!verify_object_path_bind_tag_ct(&master_key, &bucket, &key, &bad_header, &tag));

        // Single hex character mutation fails.
        let mut mutated = tag.clone().into_bytes();
        mutated[hex_nibble_idx] = if mutated[hex_nibble_idx] == b'0' { b'1' } else { b'0' };
        let mutated_str = String::from_utf8(mutated).unwrap();
        prop_assert!(!verify_object_path_bind_tag_ct(&master_key, &bucket, &key, &header, &mutated_str));
    }

    #[test]
    fn prop_vault_epoch_lru_bound_and_monotonic_rollback_invariants(
        master_key in any::<[u8; 32]>(),
        pre_peers in 0usize..=80usize,
        co_peers in 1usize..=63usize,
        bumps in 1u64..=10u64,
    ) {
        let bucket = "prop-epoch-bucket";
        let mut doc_opt = None;
        for p in 0..pre_peers {
            let dev = format!("pre-peer-{p}");
            let (next, _) =
                merge_and_bump_vault_epoch(doc_opt.as_ref(), bucket, &dev, 0).expect("pre peer");
            prop_assert!(next.clocks.len() <= MAX_VAULT_EPOCH_DEVICES);
            prop_assert!(next.lru.len() <= MAX_VAULT_EPOCH_DEVICES);
            doc_opt = Some(next);
        }

        let mut doc = merge_and_bump_vault_epoch(doc_opt.as_ref(), bucket, "primary-dev", 0)
            .expect("init primary")
            .0;
        let mut my_clk = 1u64;
        prop_assert!(doc.clocks.len() <= MAX_VAULT_EPOCH_DEVICES);

        for p in 0..co_peers {
            let dev = format!("co-peer-{p}");
            doc = merge_and_bump_vault_epoch(Some(&doc), bucket, &dev, 0)
                .expect("co peer merge")
                .0;
            prop_assert!(doc.clocks.len() <= MAX_VAULT_EPOCH_DEVICES);
            prop_assert!(doc.lru.len() <= MAX_VAULT_EPOCH_DEVICES);
        }

        for _ in 0..bumps {
            let (next, next_clk) =
                merge_and_bump_vault_epoch(Some(&doc), bucket, "primary-dev", my_clk)
                    .expect("monotonic primary bump");
            prop_assert!(next_clk > my_clk);
            my_clk = next_clk;
            doc = next;
            prop_assert!(doc.clocks.len() <= MAX_VAULT_EPOCH_DEVICES);
        }

        let sealed = build_vault_epoch_v3(master_key, &doc).expect("seal");
        let opened = open_vault_epoch_v3(&sealed, master_key, bucket).expect("open");
        prop_assert_eq!(opened.clocks.get("primary-dev").copied(), Some(my_clk));

        // Any higher local persisted clock triggers ServerRollbackDetected.
        let err = verify_vault_epoch_not_regressed(Some(&opened), bucket, "primary-dev", my_clk + 1)
            .unwrap_err();
        prop_assert_eq!(err.code, S3nomiErrorCode::ServerRollbackDetected);
    }

    #[test]
    fn prop_bip39_24_word_roundtrip_and_keyless_kdf_separation(
        vk in any::<[u8; 32]>().prop_filter("non-zero vk", |k| k.iter().any(|&b| b != 0)),
        tenant_a in "[a-z0-9]{1,16}",
        tenant_b in "[a-z0-9]{1,16}",
        mutate_pos in 0usize..24usize,
    ) {
        let words = encode_bip39_24_words(&vk).expect("encode bip39");
        prop_assert_eq!(words.len(), BIP39_24_WORD_COUNT);
        let phrase = words
            .iter()
            .map(|w| w.as_str())
            .collect::<Vec<_>>()
            .join("  ");
        let decoded = decode_bip39_24_words(&phrase).expect("decode bip39");
        prop_assert_eq!(*decoded, vk);

        // Mutating the final checksum word (`mutate_pos == 23` or picking a word that alters checksum)
        // or swapping word 23 with a distinct word must reject checksum mismatch (unless both have same 8-bit hash, impossible if only word 23's checksum bits change).
        if mutate_pos == 23 {
            let mut altered: Vec<&str> = words.iter().map(|w| w.as_str()).collect();
            let orig_idx = BIP39_ENGLISH_WORDS.binary_search(&altered[23]).expect("word");
            altered[23] = BIP39_ENGLISH_WORDS[(orig_idx + 1) % 2048];
            prop_assert!(decode_bip39_24_words(&altered.join(" ")).is_err());
        }

        let mk_a = derive_master_key_from_vault_key(&vk, &tenant_a).expect("mk_a");
        let mk_b = derive_master_key_from_vault_key(&vk, &tenant_b).expect("mk_b");
        if tenant_a == tenant_b {
            prop_assert_eq!(mk_a, mk_b);
        } else {
            prop_assert_ne!(mk_a, mk_b);
        }
    }

    #[test]
    fn prop_path_siv_bijectivity_prefix_preservation_and_tamper_rejection(
        master_key in any::<[u8; 32]>(),
        other_master_key in any::<[u8; 32]>(),
        bucket in arb_valid_bucket(),
        other_bucket in arb_valid_bucket(),
        dir1 in "[a-zA-Z0-9._-]{1,12}".prop_filter("not dot or dotdot", |s| !s.contains("..") && s != "."),
        dir2 in "[a-zA-Z0-9._-]{1,12}".prop_filter("not dot or dotdot", |s| !s.contains("..") && s != "."),
        leaf in "[a-zA-Z0-9._ -]{1,18}".prop_filter("not dot or dotdot", |s| !s.contains("..") && s != "." && !s.trim().is_empty()),
        trailing_slash in any::<bool>(),
        tamper_byte_offset in 0usize..64,
        tamper_xor in 1u8..=u8::MAX,
    ) {
        prop_assume!(dir1 != dir2);

        let folder_prefix = format!("{dir1}/{dir2}");
        let mut logical_key = format!("{dir1}/{dir2}/{leaf}");
        if trailing_slash {
            logical_key.push('/');
        }

        // 1. Bijectivity & opaque segment invariants (zero `.`, zero whitespace, >= 39 chars).
        let wire_key = encrypt_siv_object_key(&master_key, &bucket, &logical_key)
            .expect("encrypt valid logical key");
        prop_assert!(!wire_key.contains('.'));
        prop_assert_eq!(wire_key.ends_with('/'), trailing_slash);

        let core_wire = if trailing_slash {
            &wire_key[..wire_key.len() - 1]
        } else {
            &wire_key
        };
        let wire_segs: Vec<&str> = core_wire.split('/').collect();
        prop_assert_eq!(wire_segs.len(), 3);
        for seg in &wire_segs {
            prop_assert!(seg.len() >= 39);
            prop_assert!(seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        }

        let decrypted = decrypt_siv_object_key(&master_key, &bucket, &wire_key)
            .expect("decrypt encrypted wire key");
        prop_assert_eq!(&decrypted, &logical_key);
        prop_assert_eq!(
            decode_wire_key_siv_or_cleartext(&master_key, &bucket, &wire_key),
            (logical_key.clone(), true)
        );

        // 2. Prefix preservation for listing queries.
        let enc_prefix_no_slash = encrypt_siv_listing_prefix(&master_key, &bucket, &folder_prefix)
            .expect("encrypt prefix without trailing slash");
        let enc_prefix_with_slash =
            encrypt_siv_listing_prefix(&master_key, &bucket, &format!("{folder_prefix}/"))
                .expect("encrypt prefix with trailing slash");
        prop_assert_eq!(&enc_prefix_no_slash, &enc_prefix_with_slash);
        prop_assert!(wire_key.starts_with(&enc_prefix_with_slash));
        prop_assert_eq!(
            encrypt_siv_listing_prefix(&master_key, &bucket, "/").expect("root prefix"),
            ""
        );
        prop_assert_eq!(
            encrypt_siv_listing_prefix(&master_key, &bucket, "   ").expect("ws prefix"),
            ""
        );

        // 3. Cross-directory leaf distinctness (`dir1/leaf` vs `dir2/leaf`).
        let path_a = format!("{dir1}/{leaf}");
        let path_b = format!("{dir2}/{leaf}");
        let enc_a = encrypt_siv_object_key(&master_key, &bucket, &path_a).expect("enc_a");
        let enc_b = encrypt_siv_object_key(&master_key, &bucket, &path_b).expect("enc_b");
        let leaf_seg_a = enc_a.rsplit('/').next().expect("leaf_a");
        let leaf_seg_b = enc_b.rsplit('/').next().expect("leaf_b");
        prop_assert_ne!(leaf_seg_a, leaf_seg_b);

        if bucket != other_bucket {
            let enc_other_bkt = encrypt_siv_object_key(&master_key, &other_bucket, &path_a)
                .expect("enc other bucket");
            prop_assert_ne!(enc_other_bkt, enc_a);
        }
        if master_key != other_master_key {
            prop_assert!(decrypt_siv_object_key(&other_master_key, &bucket, &wire_key).is_err());
        }

        // 4. Reserved vault sentinels pass through unchanged and decode as `(sentinel, false)`.
        for sentinel in [
            crate::s3_utils::VAULT_CANARY_OBJECT_KEY,
            crate::s3_utils::VAULT_EPOCH_OBJECT_KEY,
        ] {
            prop_assert_eq!(
                encrypt_siv_object_key(&master_key, &bucket, sentinel).expect("encrypt sentinel"),
                sentinel
            );
            prop_assert_eq!(
                decrypt_siv_object_key(&master_key, &bucket, sentinel).expect("decrypt sentinel"),
                sentinel
            );
            prop_assert_eq!(
                decode_wire_key_siv_or_cleartext(&master_key, &bucket, sentinel),
                (sentinel.to_string(), false)
            );
        }

        // 5. 1-bit tamper rejection on any encoded segment byte.
        let last_seg = wire_segs[2];
        let mut decoded_seg =
            crate::share_links::decode_base64url_nopad_bounded(last_seg, 1024).expect("decode seg");
        let flip_idx = tamper_byte_offset % decoded_seg.len();
        decoded_seg[flip_idx] ^= tamper_xor;
        let mutated_seg = crate::share_links::encode_base64url_nopad(&decoded_seg).expect("reencode");
        let tampered_wire = if trailing_slash {
            format!("{}/{}/{}/", wire_segs[0], wire_segs[1], *mutated_seg)
        } else {
            format!("{}/{}/{}", wire_segs[0], wire_segs[1], *mutated_seg)
        };
        prop_assert!(decrypt_siv_object_key(&master_key, &bucket, &tampered_wire).is_err());
        prop_assert_eq!(
            decode_wire_key_siv_or_cleartext(&master_key, &bucket, &tampered_wire),
            (tampered_wire, false)
        );
    }
}

#[test]
fn test_seal_v3_in_place_multi_chunk_8mib_randomized_samples() {
    let cases = [
        (0x11u8, 0x22u8, 1usize),
        (0x37u8, 0x5Au8, 4_097usize),
        (0x89u8, 0xC3u8, 32_769usize),
        (0xF4u8, 0x0Du8, 65_536usize),
    ];
    for (key_seed, seed_byte, extra_len) in cases {
        let mut master_key = [0u8; 32];
        for (idx, b) in master_key.iter_mut().enumerate() {
            *b = key_seed.wrapping_add((idx as u8).wrapping_mul(17));
        }
        let len = STREAM_CHUNK_PLAIN_LEN + extra_len;
        let plaintext: Vec<u8> = (0..len)
            .map(|i| seed_byte.wrapping_add((i.wrapping_mul(73)) as u8))
            .collect();
        let mut buf = plaintext.clone();
        seal_v3_in_place(&mut buf, master_key).expect("seal_v3_in_place multi-chunk");
        let mut opened = Zeroizing::new(buf.clone());
        open_v3_envelope_in_place(&mut opened, master_key).expect("open multi-chunk");
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        let mut streamed = Vec::with_capacity(len);
        decrypt_v3_reader_to_writer(
            Cursor::new(&buf),
            &mut streamed,
            master_key,
            Some(buf.len() as u64),
            None,
        )
        .expect("stream decrypt multi-chunk");
        assert_eq!(&streamed, &plaintext);
    }
}

#[test]
fn test_seal_v3_in_place_8mib_boundary_fuzz_sample() {
    // Focused multi-chunk `seal_v3_in_place` verification across the `8 MiB` boundary.
    let master_key = [0xA5u8; 32];
    for len in [STREAM_CHUNK_PLAIN_LEN + 1, STREAM_CHUNK_PLAIN_LEN * 2 + 137] {
        let plaintext: Vec<u8> = (0..len).map(|i| ((i * 73) ^ 0x5A) as u8).collect();
        let mut buf = plaintext.clone();
        seal_v3_in_place(&mut buf, master_key).expect("seal_v3_in_place multi-chunk");
        let mut opened = Zeroizing::new(buf);
        open_v3_envelope_in_place(&mut opened, master_key).expect("open multi-chunk");
        assert_eq!(opened.as_slice(), plaintext.as_slice());
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_tenant_datamap_seal_roundtrips_and_rejects_wrong_key_and_bitflips(
        master_key in any::<[u8; 32]>().prop_filter("non-zero master key", |k| *k != [0u8; 32]),
        flip_key_byte in 0usize..32,
        chunk_count in 0usize..=4,
        seed in any::<u8>(),
        use_uri_prefix in any::<bool>(),
        tamper_idx_seed in any::<usize>(),
        tamper_mask in 1u8..=u8::MAX,
    ) {
        let mut wrong_key = master_key;
        wrong_key[flip_key_byte] ^= 0x01;
        prop_assume!(wrong_key != [0u8; 32]);

        let chunks: Vec<serde_json::Value> = (0..chunk_count)
            .map(|i| {
                serde_json::json!({
                    "index": i as u64,
                    "dst_hash": hex::encode([seed.wrapping_add(i as u8); 32]),
                    "src_hash": hex::encode([seed.wrapping_mul(3).wrapping_add(i as u8); 32]),
                    "src_size": 1024u64 + (i as u64) * 128,
                })
            })
            .collect();
        let dm_json = serde_json::json!({
            "chunk_identifiers": chunks,
            "child": Option::<usize>::None,
        })
        .to_string();

        let kp = derive_tenant_datamap_keypair_v1(&master_key)
            .expect("valid non-zero master key derives keypair");
        let sealed = seal_tenant_datamap_v1(kp.pubkey(), &dm_json)
            .expect("valid DataMap JSON seals cleanly");
        let input = if use_uri_prefix {
            format!("{TENANT_SEALED_DATAMAP_URI_PREFIX}{}", sealed.as_str())
        } else {
            sealed.as_str().to_owned()
        };

        prop_assert!(is_tenant_sealed_datamap_uri(&input));
        let opened = open_tenant_sealed_datamap_v1(&master_key, &input)
            .expect("owner master key unseals");
        prop_assert_eq!(opened.as_str(), dm_json.as_str());
        let opened_kp = kp.open_sealed_datamap(&input)
            .expect("pre-derived keypair unseals");
        prop_assert_eq!(opened_kp.as_str(), dm_json.as_str());

        // Distinct master key must never unseal.
        prop_assert!(open_tenant_sealed_datamap_v1(&wrong_key, &input).is_err());

        // Single-byte mutation anywhere inside the sealed envelope must fail closed.
        let b64 = sealed.strip_prefix(TENANT_SEALED_DATAMAP_PREFIX).unwrap();
        let mut wire = crate::share_links::decode_base64url_nopad_bounded(
            b64,
            MAX_TENANT_SEALED_DATAMAP_BYTES,
        )
        .unwrap()
        .to_vec();
        let idx = tamper_idx_seed % wire.len();
        wire[idx] ^= tamper_mask;
        let tampered = format!(
            "{TENANT_SEALED_DATAMAP_PREFIX}{}",
            crate::share_links::encode_base64url_nopad(&wire)
                .unwrap()
                .as_str()
        );
        prop_assert!(open_tenant_sealed_datamap_v1(&master_key, &tampered).is_err());
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_tenant_datamap_decoder_rejects_arbitrary_strings_without_panicking(
        candidate in ".*",
    ) {
        let master_key = [0x29u8; 32];
        let _ = is_tenant_sealed_datamap_raw(&candidate);
        let _ = is_tenant_sealed_datamap_uri(&candidate);
        let _ = strip_tenant_sealed_datamap_uri(&candidate);
        let _ = decode_tenant_datamap_pubkey_b64(&candidate);
        prop_assert!(open_tenant_sealed_datamap_v1(&master_key, &candidate).is_err());
    }
}
