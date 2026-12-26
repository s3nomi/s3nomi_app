use std::io::Cursor;

use zeroize::Zeroizing;

use super::*;
use crate::errors::S3nomiErrorCode;

#[test]
fn test_seal_v3_in_place_multi_chunk_parity_and_single_copy_peak() {
    let master_key = [0x5Eu8; 32];

    // Multi-chunk sizes around the 8 MiB boundary (MIN shift keeps the test fast:
    // chunk = 64 KiB at MIN_STREAM_CHUNK_SHIFT, but seal_v3_in_place uses the
    // DEFAULT 8 MiB framing — exercise both single- and multi-chunk regimes).
    for plain_len in [
        0usize,
        1,
        STREAM_CHUNK_PLAIN_LEN - 1,
        STREAM_CHUNK_PLAIN_LEN,
        STREAM_CHUNK_PLAIN_LEN + 1,
        STREAM_CHUNK_PLAIN_LEN * 2 + 7_777,
    ] {
        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| ((i.wrapping_mul(211).wrapping_add(97)) & 0xFF) as u8)
            .collect();

        // Reference wire bytes from the borrowed-slice sealer.
        let reference = seal_v3_slice(&plaintext, master_key).expect("seal_v3_slice reference");

        // In-place seal of an owned buffer: exact wire length, and for multi-chunk inputs the
        // capacity grows by ONLY the `32 + num_chunks * 16` overhead (never a second full-size
        // buffer — the `>2x` peak the borrowed sealer would create on the shared 256 MiB heap).
        let mut owned: Vec<u8> = Vec::with_capacity(plain_len);
        owned.extend_from_slice(&plaintext);
        let hdr = seal_v3_in_place(&mut owned, master_key).expect("seal_v3_in_place");
        assert_eq!(owned.len(), reference.len());
        assert_eq!(&owned[..ENVELOPE_HEADER_LEN], &hdr.encode());
        if plain_len > STREAM_CHUNK_PLAIN_LEN {
            let num_chunks = plain_len.div_ceil(STREAM_CHUNK_PLAIN_LEN);
            assert!(
                owned.capacity() <= plain_len + ENVELOPE_HEADER_LEN + num_chunks * ENVELOPE_TAG_LEN,
                "in-place seal must grow capacity by only the wire overhead, not a 2x full copy"
            );
        }

        // Byte-exact parity with `seal_v3_slice` is impossible (fresh random salt/nonce), so
        // verify the wire format cryptographically: `open_v3_envelope_in_place` recovers the
        // exact plaintext from the in-place-sealed buffer.
        let mut opened = Zeroizing::new(owned.clone());
        open_v3_envelope_in_place(&mut opened, master_key).expect("open in-place-sealed envelope");
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        // Wrong key fails AEAD cleanly.
        let mut opened_wrong = Zeroizing::new(owned);
        assert_eq!(
            open_v3_envelope_in_place(&mut opened_wrong, [0x9Fu8; 32])
                .unwrap_err()
                .code,
            S3nomiErrorCode::AeadDecryptionFailed
        );
    }
}

#[test]
fn test_unified_single_chunk_seal_and_open_parity_across_all_paths() {
    let master_key = [0x7Au8; 32];

    for plain_len in [0usize, 1, 35, 1024, 65_536] {
        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| ((i.wrapping_mul(173).wrapping_add(29)) & 0xFF) as u8)
            .collect();

        // Path 1: pre-reserved in-place seal (preserves exact heap pointer)
        let mut pre_reserved = Vec::with_capacity(plain_len + ENVELOPE_OVERHEAD_LEN);
        pre_reserved.extend_from_slice(&plaintext);
        let pre_ptr = pre_reserved.as_ptr();
        let hdr1 =
            seal_single_chunk_v3_in_place(&mut pre_reserved, master_key).expect("in-place seal");
        assert_eq!(pre_reserved.as_ptr(), pre_ptr);
        assert_eq!(pre_reserved.len(), plain_len + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(&pre_reserved[..ENVELOPE_HEADER_LEN], &hdr1.encode());

        // Path 2: unreserved in-place seal (grows exact capacity after encrypting plaintext in place)
        let mut unreserved = Vec::with_capacity(plain_len);
        unreserved.extend_from_slice(&plaintext);
        let _ = seal_single_chunk_v3_in_place(&mut unreserved, master_key)
            .expect("unreserved in-place seal");
        assert_eq!(unreserved.len(), plain_len + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(unreserved.capacity(), plain_len + ENVELOPE_OVERHEAD_LEN);

        // Path 3: borrowed slice single-chunk seal
        let slice_wire =
            seal_single_chunk_v3_slice(&plaintext, master_key).expect("slice single-chunk seal");
        assert_eq!(slice_wire.len(), plain_len + ENVELOPE_OVERHEAD_LEN);
        assert_eq!(slice_wire.capacity(), plain_len + ENVELOPE_OVERHEAD_LEN);

        // Path 4: StreamEncryptorV3 chunk 0 final frame
        let mut stream_enc =
            StreamEncryptorV3::new(master_key, DEFAULT_STREAM_CHUNK_SHIFT).expect("stream enc");
        let stream_wire = stream_enc
            .encrypt_chunk(&plaintext, true)
            .expect("stream chunk 0 final");

        // Cross-verify every sealed wire format against every v3 opener (`open_single_chunk_v3`,
        // `open_single_chunk_v3_in_place`, `open_v3_envelope_in_place`, `open_first_chunk_v3_preview`,
        // and `decrypt_v3_reader_to_writer`).
        for wire in [
            pre_reserved.as_slice(),
            unreserved.as_slice(),
            slice_wire.as_slice(),
            stream_wire.as_slice(),
        ] {
            let opened_slice =
                open_single_chunk_v3(wire, master_key).expect("open_single_chunk_v3");
            assert_eq!(opened_slice.as_slice(), plaintext.as_slice());

            let preview_slice = open_first_chunk_v3_preview(wire, wire.len() as u64, master_key)
                .expect("open_first_chunk_v3_preview");
            assert_eq!(preview_slice.as_slice(), plaintext.as_slice());

            let mut in_place_vec = wire.to_vec();
            let in_place_ptr = in_place_vec.as_ptr();
            open_single_chunk_v3_in_place(&mut in_place_vec, master_key)
                .expect("open_single_chunk_v3_in_place");
            assert_eq!(in_place_vec.as_ptr(), in_place_ptr);
            assert_eq!(in_place_vec.as_slice(), plaintext.as_slice());

            let mut zeroizing_buf = Zeroizing::new(wire.to_vec());
            open_v3_envelope_in_place(&mut zeroizing_buf, master_key)
                .expect("open_v3_envelope_in_place");
            assert_eq!(zeroizing_buf.as_slice(), plaintext.as_slice());

            let mut streamed = Vec::new();
            let written = decrypt_v3_reader_to_writer(
                Cursor::new(wire),
                &mut streamed,
                master_key,
                Some(wire.len() as u64),
                None,
            )
            .expect("decrypt_v3_reader_to_writer");
            assert_eq!(written, plain_len as u64);
            assert_eq!(streamed.as_slice(), plaintext.as_slice());
        }
    }
}

#[test]
fn test_single_chunk_preview_and_multi_chunk_negative_rejection_guards() {
    let master_key = [0x33u8; 32];
    let wrong_key = [0x44u8; 32];

    // 1. Single-chunk seal rejects > 8 MiB inputs cleanly and leaves input Vec length, pointer,
    //    and contents untouched.
    let oversized = vec![0xAAu8; STREAM_CHUNK_PLAIN_LEN + 1];
    assert_eq!(
        seal_single_chunk_v3_slice(&oversized, master_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::Internal
    );
    let mut oversized_vec = oversized;
    let oversized_ptr = oversized_vec.as_ptr();
    let oversized_len = oversized_vec.len();
    assert_eq!(
        seal_single_chunk_v3_in_place(&mut oversized_vec, master_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::Internal
    );
    assert_eq!(oversized_vec.as_ptr(), oversized_ptr);
    assert_eq!(oversized_vec.len(), oversized_len);
    assert!(oversized_vec.iter().all(|&b| b == 0xAA));

    // 2. Multi-chunk v3 stream is rejected by `open_single_chunk_v3*` (while accepted by
    //    `open_v3_envelope_in_place` and chunk-0 `open_first_chunk_v3_preview`).
    let chunk_size = 1usize << (MIN_STREAM_CHUNK_SHIFT as usize); // 64 KiB
    let two_chunk_plain: Vec<u8> = (0..(chunk_size + 512))
        .map(|i| ((i.wrapping_mul(97).wrapping_add(11)) & 0xFF) as u8)
        .collect();
    let mut enc = StreamEncryptorV3::new(master_key, MIN_STREAM_CHUNK_SHIFT).unwrap();
    let frame0_wire = enc
        .encrypt_chunk(&two_chunk_plain[..chunk_size], false)
        .unwrap();
    let frame1_wire = enc
        .encrypt_chunk(&two_chunk_plain[chunk_size..], true)
        .unwrap();
    let mut two_chunk_wire = frame0_wire.clone();
    two_chunk_wire.extend_from_slice(&frame1_wire);

    assert_eq!(
        open_single_chunk_v3(&two_chunk_wire, master_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::Internal
    );
    let mut two_chunk_copy = two_chunk_wire.clone();
    assert_eq!(
        open_single_chunk_v3_in_place(&mut two_chunk_copy, master_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::Internal
    );
    assert_eq!(
        two_chunk_copy, two_chunk_wire,
        "Rejected multi-chunk buffer must remain untouched"
    );

    // 2a. `open_first_chunk_v3_preview` succeeds on multi-chunk chunk 0, rejects short leading
    //     slices (`< end0`), and rejects spoofed `total_object_wire_len` flipping `is_final` (`0` vs `1`).
    let preview_ok =
        open_first_chunk_v3_preview(&frame0_wire, two_chunk_wire.len() as u64, master_key)
            .expect("multi-chunk chunk-0 preview");
    assert_eq!(preview_ok.as_slice(), &two_chunk_plain[..chunk_size]);

    let short_preview_err = open_first_chunk_v3_preview(
        &frame0_wire[..frame0_wire.len() - 1],
        two_chunk_wire.len() as u64,
        master_key,
    )
    .expect_err("short preview slice must fail");
    assert_eq!(short_preview_err.code, S3nomiErrorCode::Internal);
    assert!(short_preview_err.contains("Preview buffer too short for chunk 0"));

    // Claiming `total_object_wire_len == frame0_wire.len()` spoofs `total_chunks == 1` (`is_final = true`),
    // which must fail ChaCha20-Poly1305 authentication because `frame0_wire` was sealed with `is_final = false`!
    let spoofed_single_err =
        open_first_chunk_v3_preview(&frame0_wire, frame0_wire.len() as u64, master_key)
            .expect_err("spoofing multi-chunk frame 0 as single-chunk must fail AEAD");
    assert_eq!(
        spoofed_single_err.code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // Conversely, claiming a 1-chunk final envelope is part of a 2-chunk object (`is_final = false`) must fail AEAD!
    let mut single_64k_enc = StreamEncryptorV3::new(master_key, MIN_STREAM_CHUNK_SHIFT).unwrap();
    let single_64k_wire = single_64k_enc
        .encrypt_chunk(&two_chunk_plain[..chunk_size], true)
        .unwrap();
    let spoofed_multi_err =
        open_first_chunk_v3_preview(&single_64k_wire, two_chunk_wire.len() as u64, master_key)
            .expect_err("spoofing single-chunk final frame as non-final chunk 0 must fail AEAD");
    assert_eq!(
        spoofed_multi_err.code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // 2b. Tampered chunk 1 in multi-chunk `open_v3_envelope_in_place` fails with `AeadDecryptionFailed`
    //     and leaves caller buffer untouched.
    let mut tampered_multi = Zeroizing::new(two_chunk_wire.clone());
    let last = tampered_multi.len() - 1;
    tampered_multi[last] ^= 0x01;
    let tampered_snapshot = tampered_multi.to_vec();
    assert_eq!(
        open_v3_envelope_in_place(&mut tampered_multi, master_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );
    assert_eq!(tampered_multi.as_slice(), tampered_snapshot.as_slice());

    let mut valid_multi = Zeroizing::new(two_chunk_wire.clone());
    open_v3_envelope_in_place(&mut valid_multi, master_key)
        .expect("multi-chunk open_v3_envelope_in_place");
    assert_eq!(valid_multi.as_slice(), two_chunk_plain.as_slice());

    // 3. Malformed multi-chunk blob with appended 32B trailer is rejected by `verify_vault_canary_v3`
    //    as `Internal` ("Corrupt or unsupported vault canary"), NEVER misclassified as `VaultPassphraseMismatch`.
    let mut fake_multi_canary = two_chunk_wire;
    fake_multi_canary.extend_from_slice(&[0x11u8; VAULT_CANARY_TRAILER_LEN]);
    let fake_err =
        verify_vault_canary_v3(&fake_multi_canary, wrong_key, "bucket-a", "tenant-a").unwrap_err();
    assert_eq!(fake_err.code, S3nomiErrorCode::Internal);
    assert!(fake_err.contains("Corrupt or unsupported vault canary"));

    // 4. Constant-time tag helpers accept exact matches and reject any single-bit difference
    let tag_a = [0xA5u8; 16];
    assert!(ct_eq_16(&tag_a, &tag_a));
    for bit in 0..128usize {
        let mut tag_b = tag_a;
        tag_b[bit / 8] ^= 1u8 << (bit % 8);
        assert!(!ct_eq_16(&tag_a, &tag_b));
    }
}

#[test]
fn test_vault_canary_v3_direct_mismatch_transplant_and_tamper_matrix() {
    let key_a = [0x51u8; 32];
    let key_b = [0x62u8; 32];

    // Empty bucket rejected with InvalidBucketName
    assert_eq!(
        build_vault_canary_v3(key_a, "  ///  ", "tenant-alpha")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidBucketName
    );

    let canary = build_vault_canary_v3(key_a, "vault-alpha", "tenant-alpha").expect("build canary");
    verify_vault_canary_v3(&canary, key_a, "vault-alpha", "tenant-alpha")
        .expect("valid canary must verify");

    // Wrong passphrase (matching tenant) -> VaultPassphraseMismatch
    let wrong_pass_err =
        verify_vault_canary_v3(&canary, key_b, "vault-alpha", "tenant-alpha").unwrap_err();
    assert_eq!(
        wrong_pass_err.code,
        S3nomiErrorCode::VaultPassphraseMismatch
    );

    // Wrong tenant + wrong derived key -> VaultTenantMismatch
    let wrong_tenant_err =
        verify_vault_canary_v3(&canary, key_b, "vault-alpha", "tenant-beta").unwrap_err();
    assert_eq!(wrong_tenant_err.code, S3nomiErrorCode::VaultTenantMismatch);

    // Blank tenant + wrong derived key against tenant-bound canary -> VaultTenantMismatch
    let blank_tenant_err =
        verify_vault_canary_v3(&canary, key_b, "vault-alpha", "   ").unwrap_err();
    assert_eq!(blank_tenant_err.code, S3nomiErrorCode::VaultTenantMismatch);

    // Matching raw `master_key` (e.g. pre-warmed / OS keychain key) + mismatched `expected_tenant` -> VaultTenantMismatch
    let post_decrypt_tenant_err =
        verify_vault_canary_v3(&canary, key_a, "vault-alpha", "Tenant-Alpha").unwrap_err();
    assert_eq!(
        post_decrypt_tenant_err.code,
        S3nomiErrorCode::VaultTenantMismatch
    );

    // Cross-bucket transplant under identical master key and tenant -> Internal
    let transplant_err =
        verify_vault_canary_v3(&canary, key_a, "vault-other", "tenant-alpha").unwrap_err();
    assert_eq!(transplant_err.code, S3nomiErrorCode::Internal);
    assert!(transplant_err.contains("canary belongs to bucket 'vault-alpha'"));

    // Tampering with either outer 16B tenant_tag or outer 16B key_tag in trailer -> Internal
    let trailer_offset = canary.len() - VAULT_CANARY_TRAILER_LEN;
    for flip_pos in [trailer_offset, trailer_offset + VAULT_CANARY_TAG_LEN] {
        let mut tampered = canary.to_vec();
        tampered[flip_pos] ^= 0x40;
        let err =
            verify_vault_canary_v3(&tampered, key_a, "vault-alpha", "tenant-alpha").unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::Internal);
        assert!(err.contains("Corrupt or tampered vault canary"));
    }
}

#[test]
fn sealed_vault_canary_wire_sanity_checks_magic_length_tag_and_non_constant_ciphertext() {
    let key = [0x51u8; 32];
    let canary = build_vault_canary_v3(key, "vault-sanity", "tenant-sanity").expect("canary");
    assert_eq!(&canary[..4], &ENVELOPE_MAGIC_V3);
    assert!(canary.len() > ENVELOPE_OVERHEAD_LEN + VAULT_CANARY_TRAILER_LEN);
    let body_end = canary.len() - VAULT_CANARY_TRAILER_LEN;
    let ct_and_tag = &canary[ENVELOPE_HEADER_LEN..body_end];
    assert!(ct_and_tag.len() > ENVELOPE_TAG_LEN);
    let tag = &ct_and_tag[ct_and_tag.len() - ENVELOPE_TAG_LEN..];
    assert!(!tag.iter().all(|&b| b == 0));
    assert!(!ct_and_tag.iter().all(|&b| b == ct_and_tag[0]));

    // Ensure non-matching length, bad magic, zero tag, and constant ciphertext+tag are rejected
    let mut bad_magic = canary.to_vec();
    bad_magic[0] ^= 0xFF;
    assert!(!canary::is_sealed_canary_wire_sane(
        &bad_magic,
        bad_magic.len()
    ));
    assert!(!canary::is_sealed_canary_wire_sane(
        &canary,
        canary.len() + 1
    ));

    let mut zero_tag = canary.to_vec();
    let tag_start = body_end - ENVELOPE_TAG_LEN;
    zero_tag[tag_start..body_end].fill(0);
    assert!(!canary::is_sealed_canary_wire_sane(
        &zero_tag,
        zero_tag.len()
    ));

    let mut constant_body = canary.to_vec();
    constant_body[ENVELOPE_HEADER_LEN..body_end].fill(0xAA);
    assert!(!canary::is_sealed_canary_wire_sane(
        &constant_body,
        constant_body.len()
    ));
}

// ---------------------------------------------------------------------------
// `32.1` atomic in-place seal (`ensure_seal_capacity`) regression tests.
//
// Both `seal_single_chunk_v3_in_place` and `seal_v3_in_place` call
// `ensure_seal_capacity` as their FIRST buffer-touching step, so a failed
// reservation leaves the caller's buffer byte-identical (and the caller's
// `encrypted` / `envelope_encrypted` flags truthful) instead of headerless
// ciphertext still labelled as plaintext.
// ---------------------------------------------------------------------------

#[test]
fn test_ensure_seal_capacity_failure_leaves_caller_buffer_byte_identical() {
    let plaintext: Vec<u8> = (0..4096usize)
        .map(|i| ((i.wrapping_mul(197).wrapping_add(31)) & 0xFF) as u8)
        .collect();
    let mut buf: Vec<u8> = Vec::with_capacity(plaintext.len());
    buf.extend_from_slice(&plaintext);
    let ptr = buf.as_ptr();
    let snapshot = buf.clone();

    // `usize::MAX` can never be reserved: the fallible reservation must fail cleanly...
    let err = ensure_seal_capacity(&mut buf, usize::MAX).unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::ObjectTooLargeForBuffer);
    // ...and because it runs BEFORE any encryption, the caller's buffer is untouched:
    // same allocation, same length, byte-identical plaintext (never ciphertext).
    assert_eq!(buf.as_ptr(), ptr);
    assert_eq!(buf.len(), plaintext.len());
    assert_eq!(buf, snapshot);
}

#[test]
fn test_ensure_seal_capacity_noop_preserves_pointer_and_relocation_preserves_bytes() {
    let plaintext: Vec<u8> = (0..1000usize)
        .map(|i| ((i.wrapping_mul(101).wrapping_add(7)) & 0xFF) as u8)
        .collect();

    // Already-sufficient capacity: complete no-op, exact heap pointer preserved
    // (the `S3nomiPayload::from_file` fast path).
    let mut pre: Vec<u8> = Vec::with_capacity(plaintext.len() + ENVELOPE_OVERHEAD_LEN);
    pre.extend_from_slice(&plaintext);
    let pre_ptr = pre.as_ptr();
    ensure_seal_capacity(&mut pre, plaintext.len() + ENVELOPE_OVERHEAD_LEN).expect("noop");
    assert_eq!(pre.as_ptr(), pre_ptr);
    assert_eq!(pre.as_slice(), plaintext.as_slice());

    // Insufficient capacity: plaintext relocated into a fresh exact-capacity vector.
    let mut tight: Vec<u8> = Vec::with_capacity(plaintext.len());
    tight.extend_from_slice(&plaintext);
    let total = plaintext.len() + ENVELOPE_OVERHEAD_LEN;
    ensure_seal_capacity(&mut tight, total).expect("relocating growth");
    assert!(tight.capacity() >= total);
    assert_eq!(tight.len(), plaintext.len());
    assert_eq!(tight.as_slice(), plaintext.as_slice());
}

#[test]
fn test_in_place_seals_reserve_capacity_before_mutating_and_stay_byte_correct() {
    let master_key = [0xC1u8; 32];

    // Unreserved single-chunk seal: capacity growth happens up-front via
    // `ensure_seal_capacity`, then encryption mutates in place. Wire output must
    // still open back to the exact plaintext (proves the relocation path is
    // byte-correct end-to-end, not just non-corrupting).
    let plaintext: Vec<u8> = (0..2048usize)
        .map(|i| ((i.wrapping_mul(251).wrapping_add(13)) & 0xFF) as u8)
        .collect();
    let mut single: Vec<u8> = Vec::with_capacity(plaintext.len());
    single.extend_from_slice(&plaintext);
    seal_single_chunk_v3_in_place(&mut single, master_key).expect("atomic single-chunk seal");
    assert_eq!(single.capacity(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
    let mut opened = Zeroizing::new(single);
    open_v3_envelope_in_place(&mut opened, master_key).expect("open");
    assert_eq!(opened.as_slice(), plaintext.as_slice());

    // Unreserved multi-chunk seal (> 8 MiB): same capacity-first contract; the
    // Phase-2 resize now only grows into pre-reserved space.
    let big_len = STREAM_CHUNK_PLAIN_LEN + 4096;
    let big_plain: Vec<u8> = (0..big_len)
        .map(|i| ((i.wrapping_mul(181).wrapping_add(57)) & 0xFF) as u8)
        .collect();
    let mut multi: Vec<u8> = Vec::with_capacity(big_len);
    multi.extend_from_slice(&big_plain);
    seal_v3_in_place(&mut multi, master_key).expect("atomic multi-chunk seal");
    let num_chunks = big_len.div_ceil(STREAM_CHUNK_PLAIN_LEN);
    assert!(
        multi.capacity() >= big_len + ENVELOPE_HEADER_LEN + num_chunks * ENVELOPE_TAG_LEN,
        "capacity must be pre-acquired for the full wire length before encryption"
    );
    let mut opened_big = Zeroizing::new(multi);
    open_v3_envelope_in_place(&mut opened_big, master_key).expect("open big");
    assert_eq!(opened_big.as_slice(), big_plain.as_slice());
}

/// `32.13`: `try_grow_zeroizing_exact` must preserve plaintext bytes across the zeroizing
/// relocation, be a zero-cost no-op when capacity already suffices, and leave the buffer
/// completely untouched when the fresh reservation fails.
#[test]
fn test_try_grow_zeroizing_exact_preserves_bytes_and_fails_atomically() {
    // Non-empty buffer with EXACT capacity (no spare): growth must relocate.
    let plain: Vec<u8> = (0..4096usize).map(|i| (i & 0xFF) as u8).collect();
    let mut buf = Zeroizing::new({
        let mut v = Vec::with_capacity(plain.len());
        v.extend_from_slice(&plain);
        v
    });
    assert_eq!(buf.capacity(), plain.len());

    try_grow_zeroizing_exact(&mut buf, plain.len() + 16, "test growth").expect("grow");
    assert!(buf.capacity() >= plain.len() + 16);
    assert_eq!(buf.as_slice(), plain.as_slice());

    // Already-sufficient capacity: no-op (pointer stable, no relocation).
    let ptr_before = buf.as_ptr();
    try_grow_zeroizing_exact(&mut buf, 16, "test no-op").expect("no-op");
    assert_eq!(buf.as_ptr(), ptr_before);
    assert_eq!(buf.as_slice(), plain.as_slice());

    // Failing reservation (`usize::MAX`): buffer bytes, length, and capacity untouched.
    let cap_before = buf.capacity();
    let err = try_grow_zeroizing_exact(&mut buf, usize::MAX, "test failure")
        .expect_err("usize::MAX reservation must fail");
    assert!(err.contains("Unable to reserve"));
    assert_eq!(buf.len(), plain.len());
    assert_eq!(buf.capacity(), cap_before);
    assert_eq!(buf.as_slice(), plain.as_slice());
}

#[test]
fn test_generate_quantum_safe_passphrase_format_uniqueness_and_speed() {
    let start = std::time::Instant::now();
    let mut prev: Option<String> = None;
    for _ in 0..64 {
        let generated = generate_quantum_safe_passphrase().expect("csprng passphrase");
        assert_eq!(generated.len(), QUANTUM_SAFE_PASSPHRASE_FORMATTED_LEN);
        assert_eq!(generated.split('-').count(), 13);
        for grp in generated.split('-') {
            assert_eq!(grp.len(), 4);
            for ch in grp.chars() {
                assert!(
                    !matches!(ch, 'I' | 'L' | 'O' | 'U'),
                    "ambiguous character {ch} must be excluded"
                );
            }
        }
        assert!(
            decode_canonical_quantum_safe_passphrase(&generated).is_some(),
            "generated passphrase must decode losslessly back to 32 bytes"
        );
        let margin = estimate_passphrase_pq_bits(&generated);
        assert_eq!(margin.classical_bits, 256);
        assert_eq!(margin.grover_pq_bits, 128);
        assert_eq!(margin.tier, EntropyPqMarginTier::QuantumSafe128Plus);
        if let Some(p) = &prev {
            assert_ne!(p.as_str(), generated.as_str());
        }
        prev = Some(generated.to_string());
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(200),
        "64 generations + PQ estimates should run well under 1ms per call (elapsed: {elapsed:?})"
    );
}

#[test]
fn test_estimate_passphrase_pq_bits_non_trimming_and_repetition_deflation() {
    // Empty and whitespace-only return 0 bits.
    for empty in ["", " ", "   ", "\t\n  "] {
        let m = estimate_passphrase_pq_bits(empty);
        assert_eq!(m.classical_bits, 0);
        assert_eq!(m.grover_pq_bits, 0);
        assert_eq!(m.tier, EntropyPqMarginTier::Below80Bits);
    }

    // Non-empty passphrases with leading/trailing spaces MUST NOT be trimmed.
    let raw_short = "short";
    let padded_short = "  short  ";
    assert_ne!(
        estimate_passphrase_pq_bits(padded_short),
        estimate_passphrase_pq_bits(raw_short),
        "leading/trailing spaces on non-empty passphrase must be evaluated verbatim"
    );
    let generated = generate_quantum_safe_passphrase().expect("csprng passphrase");
    let padded_gen = format!("  {}", generated.as_str());
    let padded_margin = estimate_passphrase_pq_bits(&padded_gen);
    assert_eq!(padded_margin.tier, EntropyPqMarginTier::QuantumSafe128Plus);
    assert!(padded_margin.grover_pq_bits >= 128);
    assert_ne!(
        padded_margin.classical_bits, 256,
        "non-trimmed padded generated passphrase must not silently strip leading spaces"
    );

    // Repetition, constant-run, periodic, and arithmetic-sequence bypass attempts fail deflation.
    for weak_or_repetitive in [
        "a".repeat(100),
        "A".repeat(60),
        "Pass123!".repeat(12),
        "abc123!".repeat(10),
        "abab".repeat(25),
        "0123456789".repeat(6),
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$".to_string(),
        "0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000-0000".to_string(),
        "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF-0123-4567-89AB-CDEF-0120".to_string(),
        "🔒".repeat(60),
        "-".repeat(60) + "Pass123!",
        "Password1234".to_string(),
        "SuperSecretVault!2026".to_string(),
    ] {
        let m = estimate_passphrase_pq_bits(&weak_or_repetitive);
        assert_eq!(
            m.tier,
            EntropyPqMarginTier::Below80Bits,
            "repetitive/weak input {weak_or_repetitive:?} got inflated margin {m:?}"
        );
        assert!(m.grover_pq_bits < 80);
    }

    // Moderate 80..127 PQ tier.
    let moderate = estimate_passphrase_pq_bits("Modular-Strong-Passphrase!2026");
    assert_eq!(moderate.tier, EntropyPqMarginTier::Moderate80To127Bits);
    assert!((80..=127).contains(&moderate.grover_pq_bits));

    // Genuine 24-word Diceware passphrase achieves >= 128 PQ bits and caps <= 256 PQ bits.
    let dice24 = "crimson velvet marble falcon orchid zenith timber cobalt beacon prism glacier anchor harbor canyon cipher nebula quartz summit vector horizon lantern breeze spiral meadow";
    let dice_margin = estimate_passphrase_pq_bits(dice24);
    assert_eq!(dice_margin.tier, EntropyPqMarginTier::QuantumSafe128Plus);
    assert!(dice_margin.grover_pq_bits >= 128);
    assert!(dice_margin.grover_pq_bits <= 256);

    // Oversized input stays bounded <= 256 PQ bits and finishes fast.
    let huge = "xY9#mQ2!vL7@kR4$".repeat(1000);
    let huge_margin = estimate_passphrase_pq_bits(&huge);
    assert!(huge_margin.grover_pq_bits <= 256);
    assert_eq!(huge_margin.tier, EntropyPqMarginTier::Below80Bits);
}

#[test]
fn test_object_path_bind_tag_derivation_and_tamper_rejection() {
    let master_key = [0x42u8; 32];
    let other_key = [0x43u8; 32];
    let wire = seal_single_chunk_v3_slice(b"bind test payload", master_key).unwrap();
    let mut header_32b = [0u8; ENVELOPE_HEADER_LEN];
    header_32b.copy_from_slice(&wire[..ENVELOPE_HEADER_LEN]);

    let tag =
        derive_object_path_bind_tag_hex(&master_key, "vault-a", "docs/report.pdf", &header_32b);
    assert_eq!(tag.len(), 64);
    assert!(tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    assert!(verify_object_path_bind_tag_ct(
        &master_key,
        "vault-a",
        "docs/report.pdf",
        &header_32b,
        &tag
    ));
    // Reject wrong key, wrong bucket, wrong wire key, swapped header, and malformed tags.
    assert!(!verify_object_path_bind_tag_ct(
        &other_key,
        "vault-a",
        "docs/report.pdf",
        &header_32b,
        &tag
    ));
    assert!(!verify_object_path_bind_tag_ct(
        &master_key,
        "vault-b",
        "docs/report.pdf",
        &header_32b,
        &tag
    ));
    assert!(!verify_object_path_bind_tag_ct(
        &master_key,
        "vault-a",
        "docs/other.pdf",
        &header_32b,
        &tag
    ));
    let mut bad_hdr = header_32b;
    bad_hdr[12] ^= 0x01;
    assert!(!verify_object_path_bind_tag_ct(
        &master_key,
        "vault-a",
        "docs/report.pdf",
        &bad_hdr,
        &tag
    ));
    assert!(!verify_object_path_bind_tag_ct(
        &master_key,
        "vault-a",
        "docs/report.pdf",
        &header_32b,
        &tag[..63]
    ));
    assert!(!verify_object_path_bind_tag_ct(
        &master_key,
        "vault-a",
        "docs/report.pdf",
        &header_32b,
        &format!("z{}", &tag[1..])
    ));
    let mut flipped_hex = tag.clone();
    let replacement = if flipped_hex.starts_with('0') {
        "1"
    } else {
        "0"
    };
    flipped_hex.replace_range(0..1, replacement);
    assert!(!verify_object_path_bind_tag_ct(
        &master_key,
        "vault-a",
        "docs/report.pdf",
        &header_32b,
        &flipped_hex
    ));
}

#[test]
fn test_vault_epoch_v3_roundtrip_multi_device_lru_and_rollback_guards() {
    use crate::errors::S3nomiErrorCode;

    let master_key = [0x9Au8; 32];
    let (doc1, clk1) =
        merge_and_bump_vault_epoch(None, "vault-alpha", "laptop-1", 0).expect("initial epoch");
    assert_eq!(clk1, 1);
    assert_eq!(doc1.v, VAULT_EPOCH_PAYLOAD_VERSION_V1);
    assert_eq!(doc1.bucket, "vault-alpha");

    let wire1 = build_vault_epoch_v3(master_key, &doc1).expect("seal epoch 1");
    let wire2 = build_vault_epoch_v3(master_key, &doc1).expect("seal epoch 2");
    assert_ne!(
        wire1[..ENVELOPE_HEADER_LEN],
        wire2[..ENVELOPE_HEADER_LEN],
        "each epoch seal must use fresh salt/nonce"
    );

    let unsealed =
        open_vault_epoch_v3(&wire1, master_key, "vault-alpha").expect("open valid epoch");
    assert_eq!(unsealed.clocks.get("laptop-1").copied(), Some(1));

    // Cross-bucket replay fails closed with ServerRollbackDetected at AEAD authentication BEFORE JSON parsing.
    let cross_bucket = open_vault_epoch_v3(&wire1, master_key, "vault-beta")
        .expect_err("wrong bucket inside epoch must fail closed");
    assert_eq!(cross_bucket.code, S3nomiErrorCode::ServerRollbackDetected);
    assert!(
        cross_bucket
            .message
            .contains("Failed to authenticate .s3nomi-vault-epoch.v3 sentinel"),
        "cross-bucket transplant must fail at Poly1305 AEAD verification before JSON parsing, got: {}",
        cross_bucket.message
    );
    let raw_aead_err = crate::crypto_v3::stream_aead::open_single_chunk_v3_with_aad_suffix(
        &wire1,
        master_key,
        b":s3nomi-vault-epoch-v3:vault-beta",
    )
    .expect_err("Poly1305 AAD mismatch must fail decryption");
    assert_eq!(raw_aead_err.code, S3nomiErrorCode::AeadDecryptionFailed);

    // Canonical bucket normalization accepts surrounding slashes and trims cleanly across seal/open.
    let unsealed_padded = open_vault_epoch_v3(&wire1, master_key, "/vault-alpha/")
        .expect("canonical bucket normalization must accept surrounding slashes");
    assert_eq!(unsealed_padded.bucket, "vault-alpha");

    // Tampered payload fails closed with ServerRollbackDetected.
    let mut tampered = wire1.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x80;
    let tamper_err =
        open_vault_epoch_v3(&tampered, master_key, "vault-alpha").expect_err("tampered epoch");
    assert_eq!(tamper_err.code, S3nomiErrorCode::ServerRollbackDetected);

    // Multi-device monotonic merge without false positives + 64-entry LRU eviction keeping active device.
    let mut multi = unsealed;
    for i in 0..63usize {
        let dev = format!("peer-device-{i:02}");
        let (next, dev_clk) =
            merge_and_bump_vault_epoch(Some(&multi), "vault-alpha", &dev, 0).expect("peer bump");
        assert_eq!(dev_clk, 1);
        multi = next;
        assert!(multi.clocks.len() <= MAX_VAULT_EPOCH_DEVICES);
        assert!(multi.lru.len() <= MAX_VAULT_EPOCH_DEVICES);
    }
    assert_eq!(multi.clocks.len(), MAX_VAULT_EPOCH_DEVICES);
    let (after_laptop, clk2) =
        merge_and_bump_vault_epoch(Some(&multi), "vault-alpha", "laptop-1", 1)
            .expect("laptop-1 stays within 64-entry LRU");
    assert_eq!(clk2, 2);
    assert_eq!(
        after_laptop.lru.last().map(String::as_str),
        Some("laptop-1")
    );

    // Overflowing past 64 devices evicts oldest idle peers (`peer-device-00..05`), not MRU `laptop-1`.
    let mut overflow = after_laptop;
    for i in 63..69usize {
        let dev = format!("peer-device-{i:02}");
        let (next, dev_clk) = merge_and_bump_vault_epoch(Some(&overflow), "vault-alpha", &dev, 0)
            .expect("overflow peer");
        assert_eq!(dev_clk, 1);
        overflow = next;
        assert_eq!(overflow.clocks.len(), MAX_VAULT_EPOCH_DEVICES);
        assert_eq!(overflow.lru.len(), MAX_VAULT_EPOCH_DEVICES);
    }
    assert!(!overflow.clocks.contains_key("peer-device-00"));
    assert_eq!(overflow.clocks.get("laptop-1").copied(), Some(2));
    let (after_overflow_laptop, clk3) =
        merge_and_bump_vault_epoch(Some(&overflow), "vault-alpha", "laptop-1", clk2)
            .expect("active laptop-1 survives >64 lifetime devices");
    assert_eq!(clk3, 3);
    assert_eq!(
        after_overflow_laptop.lru.last().map(String::as_str),
        Some("laptop-1")
    );

    // Regression / missing sentinel after local initialization >= 1 fails with ServerRollbackDetected.
    let missing_err =
        verify_vault_epoch_not_regressed(None, "vault-alpha", "laptop-1", 1).unwrap_err();
    assert_eq!(missing_err.code, S3nomiErrorCode::ServerRollbackDetected);

    let regressed_err =
        verify_vault_epoch_not_regressed(Some(&doc1), "vault-alpha", "laptop-1", 2).unwrap_err();
    assert_eq!(regressed_err.code, S3nomiErrorCode::ServerRollbackDetected);
}

#[test]
fn allows_missing_device_entry_when_vault_epoch_at_lru_cap() {
    let mut doc = VaultEpochDocumentV1::empty_for_bucket("vault-alpha").unwrap();
    for i in 0..MAX_VAULT_EPOCH_DEVICES {
        doc.clocks
            .insert(format!("active-dev-{i:02}"), (i + 1) as u64);
        doc.lru.push(format!("active-dev-{i:02}"));
    }
    let clock = verify_vault_epoch_not_regressed(Some(&doc), "vault-alpha", "evicted-old-dev", 7)
        .expect("missing device at full 64-device cap must be treated as LRU-evicted");
    assert_eq!(clock, 7);
}

#[test]
fn rejects_missing_device_entry_when_vault_epoch_below_lru_cap() {
    let mut doc = VaultEpochDocumentV1::empty_for_bucket("vault-alpha").unwrap();
    doc.clocks.insert("other-dev".to_string(), 5);
    doc.lru.push("other-dev".to_string());
    let err = verify_vault_epoch_not_regressed(Some(&doc), "vault-alpha", "missing-dev", 3)
        .expect_err("missing device below 64-device cap must fail closed as rollback");
    assert_eq!(err.code, S3nomiErrorCode::ServerRollbackDetected);
}

#[test]
fn test_derive_master_key_from_vault_key_and_mlocked_secret32() {
    use crate::errors::S3nomiErrorCode;
    use zeroize::Zeroize;

    let vk = [0x5Au8; 32];
    let mk_a = derive_master_key_from_vault_key(&vk, "tenant-alpha").expect("keyless master");
    let mk_a_trimmed =
        derive_master_key_from_vault_key(&vk, "  tenant-alpha  ").expect("trimmed tenant");
    assert_eq!(mk_a, mk_a_trimmed);
    assert_ne!(mk_a, vk);

    let mk_b = derive_master_key_from_vault_key(&vk, "tenant-beta").expect("tenant-beta");
    assert_ne!(mk_a, mk_b);

    let mk_case = derive_master_key_from_vault_key(&vk, "Tenant-Alpha").expect("case-sensitive");
    assert_ne!(mk_a, mk_case);

    // Must not collide with Argon2id or raw vk
    assert_eq!(
        derive_master_key_from_vault_key(&vk, "   ")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidTenantName
    );
    assert_eq!(
        derive_master_key_from_vault_key(&[0u8; 32], "tenant-alpha")
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );

    // MlockedSecret32 holds exact bytes, zeroes stack copy, redacts Debug, and scrubs via Zeroize.
    let mut stack_secret = [0x7Eu8; 32];
    let mut locked = MlockedSecret32::try_new_nonzero(stack_secret).expect("nonzero");
    let _ = &mut stack_secret; // `try_new_nonzero` copied by value & zeroed its parameter
    assert_eq!(locked.expose(), &[0x7Eu8; 32]);
    assert!(locked.is_non_zero());
    #[cfg(all(unix, not(target_arch = "wasm32")))]
    assert!(locked.is_mmap_backed());
    let dbg = format!("{locked:?}");
    assert!(!dbg.contains("7e"));
    assert!(dbg.contains("***REDACTED***"));

    locked.zeroize();
    assert!(!locked.is_non_zero());
    assert_eq!(locked.expose(), &[0u8; 32]);
    assert_eq!(
        MlockedSecret32::try_new_nonzero([0u8; 32])
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
}

#[test]
fn test_bip39_english_wordlist_sha256_and_official_256bit_vectors() {
    use crate::errors::S3nomiErrorCode;
    use sha2::{Digest, Sha256};

    assert_eq!(BIP39_ENGLISH_WORDS.len(), 2048);
    assert_eq!(BIP39_ENGLISH_WORDS[0], "abandon");
    assert_eq!(BIP39_ENGLISH_WORDS[2047], "zoo");
    for pair in BIP39_ENGLISH_WORDS.windows(2) {
        assert!(pair[0] < pair[1], "wordlist must be strictly sorted");
    }

    let joined = BIP39_ENGLISH_WORDS.join("\n") + "\n";
    let digest_hex = hex::encode(Sha256::digest(joined.as_bytes()));
    assert_eq!(
        digest_hex,
        "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
    );

    // Official BIP-39 256-bit test vectors on raw codec:
    let vec_zeros = encode_bip39_24_words_raw(&[0x00u8; 32]);
    let joined_zeros: Vec<&str> = vec_zeros.iter().map(|w| w.as_str()).collect();
    assert_eq!(
        joined_zeros.join(" "),
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
    );
    assert_eq!(
        *decode_bip39_24_words_raw(&joined_zeros.join(" ")).expect("decode raw zero vector"),
        [0x00u8; 32]
    );

    let vec_7f = encode_bip39_24_words_raw(&[0x7Fu8; 32]);
    let joined_7f: Vec<&str> = vec_7f.iter().map(|w| w.as_str()).collect();
    assert_eq!(
        joined_7f.join(" "),
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"
    );
    assert_eq!(
        *decode_bip39_24_words(&joined_7f.join(" ")).expect("decode 0x7f vector"),
        [0x7Fu8; 32]
    );

    let vec_80 = encode_bip39_24_words_raw(&[0x80u8; 32]);
    let joined_80: Vec<&str> = vec_80.iter().map(|w| w.as_str()).collect();
    assert_eq!(
        joined_80.join(" "),
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic bless"
    );
    assert_eq!(
        *decode_bip39_24_words(&joined_80.join(" ")).expect("decode 0x80 vector"),
        [0x80u8; 32]
    );

    let vec_ff = encode_bip39_24_words_raw(&[0xFFu8; 32]);
    let joined_ff: Vec<&str> = vec_ff.iter().map(|w| w.as_str()).collect();
    assert_eq!(
        joined_ff.join(" "),
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
    );
    assert_eq!(
        *decode_bip39_24_words(&joined_ff.join(" ")).expect("decode 0xff vector"),
        [0xFFu8; 32]
    );

    // Public vault-key API rejects all-zero vk, wrong word counts, unknown words, and bad checksum.
    assert_eq!(
        encode_bip39_24_words(&[0u8; 32]).unwrap_err().code,
        S3nomiErrorCode::MissingVaultKey
    );
    assert_eq!(
        decode_bip39_24_words(&joined_zeros.join(" "))
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    assert_eq!(
        decode_bip39_24_words("legal winner thank")
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    let mut bad_word_vec = joined_7f.clone();
    bad_word_vec[3] = "notabip39word";
    assert_eq!(
        decode_bip39_24_words(&bad_word_vec.join(" "))
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    let mut bad_csum_vec = joined_7f;
    bad_csum_vec[23] = "abandon";
    assert_eq!(
        decode_bip39_24_words(&bad_csum_vec.join(" "))
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
}

#[cfg(not(target_arch = "wasm32"))]
fn seal_raw_bytes_as_s3dm1_for_test(
    recipient_pk: &[u8; TENANT_DATAMAP_PUBKEY_BYTES],
    raw_plaintext: &[u8],
) -> String {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    use fips203::traits::{Encaps, SerDes};

    struct TestRng;
    impl fips203::RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_le_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_le_bytes(b)
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            getrandom::getrandom(dest).expect("getrandom");
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fips203::RngError> {
            getrandom::getrandom(dest).map_err(|e| {
                let code =
                    std::num::NonZeroU32::new(e.code().get()).unwrap_or(std::num::NonZeroU32::MIN);
                fips203::RngError::from(code)
            })
        }
    }
    impl fips203::CryptoRng for TestRng {}

    let (recipient_x_pk, ek) = validate_tenant_datamap_pubkey(recipient_pk).unwrap();
    let mut recipient_ek_bytes = [0u8; TENANT_DATAMAP_MLKEM768_EK_LEN];
    recipient_ek_bytes.copy_from_slice(&recipient_pk[TENANT_DATAMAP_X25519_KEY_LEN..]);

    let mut eph_sk = [0u8; 32];
    getrandom::getrandom(&mut eph_sk).unwrap();
    let eph_pk = x25519_dalek::x25519(eph_sk, x25519_dalek::X25519_BASEPOINT_BYTES);
    let ss_x = x25519_dalek::x25519(eph_sk, recipient_x_pk);
    let (ssk, ct) = ek.try_encaps_with_rng(&mut TestRng).unwrap();
    let ss_m = ssk.into_bytes();
    let ct_bytes = ct.into_bytes();

    let ek_hash = blake3::hash(&recipient_ek_bytes);
    let mut kdf = blake3::Hasher::new_derive_key(TENANT_DATAMAP_SEAL_DOMAIN);
    kdf.update(&ss_m);
    kdf.update(&ss_x);
    kdf.update(&ct_bytes);
    kdf.update(&eph_pk);
    kdf.update(&recipient_x_pk);
    kdf.update(ek_hash.as_bytes());
    let box_key = *kdf.finalize().as_bytes();

    let cipher = ChaCha20Poly1305::new((&box_key).into());
    let ciphertext = cipher
        .encrypt(&Nonce::from([0u8; 12]), raw_plaintext)
        .unwrap();
    let mut wire = Vec::with_capacity(32 + ct_bytes.len() + ciphertext.len());
    wire.extend_from_slice(&eph_pk);
    wire.extend_from_slice(&ct_bytes);
    wire.extend_from_slice(&ciphertext);
    format!(
        "{TENANT_SEALED_DATAMAP_PREFIX}{}",
        crate::share_links::encode_base64url_nopad(&wire)
            .unwrap()
            .as_str()
    )
}

#[test]
fn tenant_datamap_keypair_derivation_is_deterministic_and_debug_redacted() {
    let master_key = [0x4Au8; 32];
    let kp_a = derive_tenant_datamap_keypair_v1(&master_key).unwrap();
    let kp_b = derive_tenant_datamap_keypair_v1(&master_key).unwrap();
    let pk_only = derive_tenant_datamap_pubkey_v1(&master_key).unwrap();
    assert_eq!(kp_a.pubkey(), kp_b.pubkey());
    assert_eq!(*kp_a.pubkey(), pk_only);
    assert_eq!(kp_a.pubkey().len(), TENANT_DATAMAP_PUBKEY_BYTES);
    assert!(validate_tenant_datamap_pubkey(kp_a.pubkey()).is_ok());

    let other_pk = derive_tenant_datamap_pubkey_v1(&[0x4Bu8; 32]).unwrap();
    assert_ne!(pk_only, other_pk);

    let fp = kp_a.fingerprint_hex();
    assert_eq!(fp.len(), 32);
    assert!(fp
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(fp, tenant_datamap_pubkey_fingerprint_hex(&pk_only));

    let pk_b64 = kp_a.pubkey_b64().unwrap();
    assert_eq!(decode_tenant_datamap_pubkey_b64(&pk_b64).unwrap(), pk_only);

    let dbg = format!("{kp_a:?}");
    assert!(dbg.contains("***REDACTED***"));
    assert!(dbg.contains(&fp));
    assert!(!dbg.contains(&hex::encode(kp_a.x25519_pubkey())));
}

#[test]
fn tenant_datamap_seal_round_trips_raw_and_uri_prefixed_envelopes() {
    let master_key = [0x61u8; 32];
    let kp = derive_tenant_datamap_keypair_v1(&master_key).unwrap();
    let h0 = "11".repeat(32);
    let h1 = "22".repeat(32);
    let dm_json = format!(
        r#"{{"chunk_identifiers":[{{"index":0,"dst_hash":"{h0}","src_hash":"{h1}","src_size":4096}}],"child":null}}"#
    );

    let sealed_a = seal_tenant_datamap_v1(kp.pubkey(), &dm_json).unwrap();
    let sealed_b = seal_tenant_datamap_v1(kp.pubkey(), &dm_json).unwrap();
    assert!(sealed_a.starts_with(TENANT_SEALED_DATAMAP_PREFIX));
    assert_ne!(sealed_a.as_str(), sealed_b.as_str());
    assert!(is_tenant_sealed_datamap_raw(&sealed_a));
    assert!(is_tenant_sealed_datamap_uri(&sealed_a));
    assert_eq!(
        strip_tenant_sealed_datamap_uri(&sealed_a),
        Some(sealed_a.as_str())
    );

    let uri = format!("{TENANT_SEALED_DATAMAP_URI_PREFIX}{}", sealed_a.as_str());
    assert!(!is_tenant_sealed_datamap_raw(&uri));
    assert!(is_tenant_sealed_datamap_uri(&uri));
    assert_eq!(
        strip_tenant_sealed_datamap_uri(&uri),
        Some(sealed_a.as_str())
    );
    assert!(!is_tenant_sealed_datamap_uri(&format!(
        "{TENANT_SEALED_DATAMAP_URI_PREFIX}{uri}"
    )));

    let opened_raw = open_tenant_sealed_datamap_v1(&master_key, &sealed_a).unwrap();
    let opened_uri = open_tenant_sealed_datamap_v1(&master_key, &uri).unwrap();
    let opened_kp = kp.open_sealed_datamap(&uri).unwrap();
    assert_eq!(opened_raw.as_str(), dm_json);
    assert_eq!(opened_uri.as_str(), dm_json);
    assert_eq!(opened_kp.as_str(), dm_json);
}

#[test]
fn tenant_datamap_golden_kat_vector_matches_server_wire_format() {
    const KAT_FP: &str = "a12fdd1e6443c4e0a712182f012227b2";
    const KAT_PK_HEAD: &str = "ed2bdd6b286c847139b2ae737a5544c9";
    const KAT_PK_TAIL: &str = "7e2fa02906bfd531b58798286848f3ae";
    const KAT_PK_BLAKE3: &str = "a12fdd1e6443c4e0a712182f012227b2164783fc6c7e335e06a4ff42767033df";
    const KAT_S3DM1: &str = "s3dm1:Nj-PrFuj8eRNb6L2JowDgVxtgx99VUfaTV8D6zBfanYCJUA_6-PjAEp63ELgYdb-KDtgiQqEhdu6TNGdkZ_mcrYR1JJWRxmT9_5xcMkG5HPIKJxiDFwDUHHPMFRc5SQMIq-xh9WsfHR0GwOl9OdfJPwbHLEe3aSUSACeOVwELlp--smGzdxjvJQH96iAh2ko_jpnqYAMaDHXtKv4oewx2PB-1M4qpUQwuA7oBmjw8WRbVp9VzuQ8_LmbQsquu_SfWaa3h_eVENqS00W5lJA0rtnGi33K1elLGo4g5Ex1HIUwmKkAB9btVUQ1O3fOrxK6k1_szXxa3jbl0PadWAPBV8ZmIkYS_G7Azcsh3RgvAfF_hCWi59orzBm_QaHB4bm6uRc-hG8iFtUD5VqsQOhCwvIrBoXNbu3Mh6LXgwjus2nrJd_iHAgolzPH0RM82ufrs0cvDMF8kxrG0cKxSb73KjphLdyRXvyH5HvRh2ihNXQ8fk2RPlKH1WRl4D-kQdI6Qeq6Fs2NrokDyI5ZQgHXhQGdcyWw1HS9G4x5WPZDeFnMf96dcTm9SO2ObsWkUWjAjk6Hd5QM-0iEQoWy_RURNAUxpD4T1fVNxZsLWmjxhXwpixYlDbAhV-oh2V8_VpcS-xQWspE0cwb3PBOPpGClZZE-yM0VBqfxp4594U-f7UxBDWkT_WjtDJ-t5jA_C5StNGwdZtBm5zx3ZN5HFLR_rxbcWWBIL9s6ob2c1SzZvBg7A_dLYJoEz-e0qJ3eRHDVRadAMPXM7WqKXVRzD_6LgXfT56URgP554N0TRxN7iv58r22JbKdjxD3obMpRjuJlAmqD7aaML9RJOoXg6c1WHXgM2aEg_ZdCQdY-l1ui623pWtpulVIWHiqWHFSIc0aK8zilHO0y8zA8Uf31y3XLDkz6nbkRfYRXpE5gGZMrNP9DUYj9UcSs8fVqRWOD44DOZ202ZXmC5R_sE0mwLtFS-hO3xqn9zwWgGAg0VhRE5oYrADauNedw0uUw8eZy2-kqgZkSpiaUtubZQIKe2qvBwy6CpmlIF2Rb_RuPCF7xXvvP6bshJuzkcxtOWOgbddfK7mkQEibdd5WkTmg0bQV8lTcb9Q2pdou04UBVjzfdC_GdYU_DYdtu1LV_EFdHqM-GBV43lMyuDZSSw30ThI4o-TbBAThjCh9P8cd84OUClyXyyYAUkXvkXySsu7WsnIIyUp0rc8xecf6mLu83Mv0OK4_4zxPmtZTNu59kxuTgKhnuIP8Q8IRxqwefh_a7KsKJcDfoOUZOI-wo4PXLdXmv0gpSeiqKk5he93Q9yiko33yjkTwTTxT6qMywsV8EIYwiI0ZugSF4Q1G2ntu39lB1Ci5DFbgUWJXmCZ6TuBBuJlHMoEcFyCSScPu6L5CKCI8TjgDACcC4bAdJPpGi5oz1XEn3jqTC-EBHWZm2GbsNYiE1U-F7oOzqKTMhvPsJTrNRJziiNuCxCjlJj-kc10ni6fopuUCfQaXCH72N8woLMs_wscC05GNgHLVxhS73BqohtFed0k1NBzsxW8nxrp8g8DQHfwvZ2Nj_MhNGMrOfrx3wzrNgNQh9h-w0vdMlHIzj0hr5spzQzCsye9ZI5ovclyJTwTPiT2PvnXQyf-NAHRTgMprSY4w8d6EJTTPfMAPYoZJWELUNVfqj5CnAwf3AXivxXGVS5t2nkBt-OUamEoSBaokPGxOB3gK8eUln7wi6oh7O3Ugf0hAcwR4z_855y8dp58eRfuLTMU5qn1ZEyKOM1kidWSsmXfTFsCfRSC5vrEglfDcha58WdlgcQZlBqYnhq4hOR6fLiHq4zKqEu4AxsvKp36f4iwxMdK3e7zQ3OmVNSJNN0ffN1nwPNpmIRiMIpVosBqDcD9TZAxMkX7u9RtGQ1kiPaq9Qmq3hcM2mOsWw-gI7shAygnhs7PQY9VWEBOCGXa1QpCSsViXbqFDh612rwXGSA0PL-sseW9u2f9Kom3x0qDjWrWvAbyF5GLlrZJGNmDC1txv1vN4iRw-GP5WRhc-f3ixOii6zHxvNFt_2bdzxsNRwqnHR2u5qaueQPKi4iVKcfbez3d6ftG36bqYxja62_w0E75DEq-6S4oIzq2t17mTMDsSdPfAO0QT50uKqyu1OtwS3DxG4qofblc9lWgCEJZenxZCNwRfp_Km_l3E9fmIMB1wJA1xI5rHc57IfSSw72gXQ_rIbVgR0uhDf_BL94-rFV8x5YhrFgss87wxArdOcv5c-LbCAWmYkYQ7mMd3sXhMjqU7wYC0RlHK1hxdhWWodUlM";

    let master_key = [0x33u8; 32];
    let pk = derive_tenant_datamap_pubkey_v1(&master_key).unwrap();
    assert_eq!(tenant_datamap_pubkey_fingerprint_hex(&pk), KAT_FP);
    assert_eq!(hex::encode(&pk[..16]), KAT_PK_HEAD);
    assert_eq!(hex::encode(&pk[pk.len() - 16..]), KAT_PK_TAIL);
    assert_eq!(hex::encode(blake3::hash(&pk).as_bytes()), KAT_PK_BLAKE3);

    assert!(is_tenant_sealed_datamap_raw(KAT_S3DM1));
    let opened = open_tenant_sealed_datamap_v1(&master_key, KAT_S3DM1).unwrap();
    let opened_uri = open_tenant_sealed_datamap_v1(
        &master_key,
        &format!("{TENANT_SEALED_DATAMAP_URI_PREFIX}{KAT_S3DM1}"),
    )
    .unwrap();
    assert_eq!(opened.as_str(), opened_uri.as_str());

    #[cfg(not(target_arch = "wasm32"))]
    {
        let (expected_dm, _chunks) =
            self_encryption::encrypt(bytes::Bytes::from(vec![0x5Au8; 4096])).unwrap();
        let parsed: self_encryption::DataMap = serde_json::from_str(&opened).unwrap();
        assert_eq!(parsed, expected_dm);
    }
}

#[test]
fn tenant_datamap_rejects_zero_master_key_and_invalid_public_keys() {
    let zero_key = [0u8; 32];
    assert_eq!(
        derive_tenant_datamap_pubkey_v1(&zero_key).unwrap_err().code,
        S3nomiErrorCode::MissingVaultKey
    );
    assert_eq!(
        derive_tenant_datamap_keypair_v1(&zero_key)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );

    let pk = derive_tenant_datamap_pubkey_v1(&[0x51u8; 32]).unwrap();
    let empty_dm = r#"{"chunk_identifiers":[],"child":null}"#;

    let mut zero_xpk = pk;
    zero_xpk[..32].fill(0);
    assert!(validate_tenant_datamap_pubkey(&zero_xpk).is_err());
    assert!(seal_tenant_datamap_v1(&zero_xpk, empty_dm).is_err());
    assert!(decode_tenant_datamap_pubkey_b64(
        &encode_tenant_datamap_pubkey_b64(&zero_xpk).unwrap()
    )
    .is_err());

    let mut bad_ek = pk;
    bad_ek[32..].fill(0xFF);
    assert!(validate_tenant_datamap_pubkey(&bad_ek).is_err());
    assert!(seal_tenant_datamap_v1(&bad_ek, empty_dm).is_err());
    assert!(
        decode_tenant_datamap_pubkey_b64(&encode_tenant_datamap_pubkey_b64(&bad_ek).unwrap())
            .is_err()
    );

    assert!(decode_tenant_datamap_pubkey_b64("AAAA").is_err());
    let padded = format!("{}=", encode_tenant_datamap_pubkey_b64(&pk).unwrap());
    assert!(decode_tenant_datamap_pubkey_b64(&padded).is_err());

    let sealed = seal_tenant_datamap_v1(&pk, empty_dm).unwrap();
    assert_eq!(
        open_tenant_sealed_datamap_v1(&zero_key, &sealed)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
}

#[test]
fn tenant_datamap_rejects_wrong_key_tampering_low_order_points_and_bad_prefixes() {
    let key_owner = [0x71u8; 32];
    let key_other = [0x72u8; 32];
    let pk_owner = derive_tenant_datamap_pubkey_v1(&key_owner).unwrap();
    let h0 = "aa".repeat(32);
    let h1 = "bb".repeat(32);
    let dm_json = format!(
        r#"{{"chunk_identifiers":[{{"index":0,"dst_hash":"{h0}","src_hash":"{h1}","src_size":512}}],"child":null}}"#
    );
    let sealed = seal_tenant_datamap_v1(&pk_owner, &dm_json).unwrap();

    // Wrong master key must fail AEAD authentication.
    assert_eq!(
        open_tenant_sealed_datamap_v1(&key_other, &sealed)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // Malformed prefixes, padding, whitespace, and short strings fail closed.
    for bad in [
        "",
        "s3dm1:",
        "s3dm1:short",
        "enc:00112233",
        "autonomi://{}",
        "autonomi-sealed://enc:0011",
    ] {
        assert!(!is_tenant_sealed_datamap_uri(bad));
        assert!(open_tenant_sealed_datamap_v1(&key_owner, bad).is_err());
    }
    let padded = format!("{}=", sealed.as_str());
    assert!(!is_tenant_sealed_datamap_uri(&padded));
    assert!(open_tenant_sealed_datamap_v1(&key_owner, &padded).is_err());

    let raw_b64 = sealed.strip_prefix(TENANT_SEALED_DATAMAP_PREFIX).unwrap();
    let raw = crate::share_links::decode_base64url_nopad_bounded(
        raw_b64,
        MAX_TENANT_SEALED_DATAMAP_BYTES,
    )
    .unwrap();

    // Low-order ephemeral X25519 points (0, 1, both canonical order-8 points, p-1, p, p+1) must fail closed.
    let low_order_points: [[u8; 32]; 7] = [
        [0u8; 32],
        {
            let mut p = [0u8; 32];
            p[0] = 1;
            p
        },
        [
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ],
        [
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
    ];
    for pt in low_order_points {
        let mut mutated = raw.to_vec();
        mutated[..32].copy_from_slice(&pt);
        let token = format!(
            "{TENANT_SEALED_DATAMAP_PREFIX}{}",
            crate::share_links::encode_base64url_nopad(&mutated)
                .unwrap()
                .as_str()
        );
        assert_eq!(
            open_tenant_sealed_datamap_v1(&key_owner, &token)
                .unwrap_err()
                .code,
            S3nomiErrorCode::OutOfBandCoordinateInvalid
        );
    }

    // Tampered ML-KEM-768 ciphertext byte fails closed.
    let mut bad_ct = raw.to_vec();
    bad_ct[32 + 19] ^= 0x80;
    let bad_ct_token = format!(
        "{TENANT_SEALED_DATAMAP_PREFIX}{}",
        crate::share_links::encode_base64url_nopad(&bad_ct)
            .unwrap()
            .as_str()
    );
    assert_eq!(
        open_tenant_sealed_datamap_v1(&key_owner, &bad_ct_token)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // Tampered AEAD tag byte fails closed.
    let mut bad_tag = raw.to_vec();
    *bad_tag.last_mut().unwrap() ^= 0x01;
    let bad_tag_token = format!(
        "{TENANT_SEALED_DATAMAP_PREFIX}{}",
        crate::share_links::encode_base64url_nopad(&bad_tag)
            .unwrap()
            .as_str()
    );
    assert_eq!(
        open_tenant_sealed_datamap_v1(&key_owner, &bad_tag_token)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn tenant_datamap_rejects_non_utf8_non_json_invalid_schema_and_oversized_payloads() {
    let master_key = [0x88u8; 32];
    let pk = derive_tenant_datamap_pubkey_v1(&master_key).unwrap();

    // Non-UTF-8 plaintext sealed with valid hybrid-PQ key must fail closed.
    let bad_utf8 = seal_raw_bytes_as_s3dm1_for_test(&pk, &[0xFF, 0xFE, 0xFD, 0xFC]);
    assert_eq!(
        open_tenant_sealed_datamap_v1(&master_key, &bad_utf8)
            .unwrap_err()
            .code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );

    // Valid UTF-8 non-JSON, wrong JSON schema, and invalid chunk hash hex must fail closed.
    let bad_hash = "zz".repeat(32);
    let invalid_hash_json = format!(
        r#"{{"chunk_identifiers":[{{"index":0,"dst_hash":"{bad_hash}","src_hash":"{bad_hash}","src_size":1}}],"child":null}}"#
    );
    for payload in [
        "not json at all",
        r#"{"hello":"world"}"#,
        r#"[1,2,3]"#,
        invalid_hash_json.as_str(),
    ] {
        assert!(seal_tenant_datamap_v1(&pk, payload).is_err());
        let forged = seal_raw_bytes_as_s3dm1_for_test(&pk, payload.as_bytes());
        assert_eq!(
            open_tenant_sealed_datamap_v1(&master_key, &forged)
                .unwrap_err()
                .code,
            S3nomiErrorCode::OutOfBandCoordinateInvalid
        );
    }

    // Oversized DataMap JSON (> 64 KiB) fails both sealing and opening.
    let huge_infos: Vec<serde_json::Value> = (0..500)
        .map(|i| {
            serde_json::json!({
                "index": i,
                "dst_hash": hex::encode([(i & 0xff) as u8; 32]),
                "src_hash": hex::encode([((i >> 8) & 0xff) as u8; 32]),
                "src_size": 4096,
            })
        })
        .collect();
    let huge_json = serde_json::json!({
        "chunk_identifiers": huge_infos,
        "child": null,
    })
    .to_string();
    assert!(huge_json.len() > MAX_TENANT_SEALED_DATAMAP_JSON_BYTES);
    assert_eq!(
        seal_tenant_datamap_v1(&pk, &huge_json).unwrap_err().code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );
    let forged_huge = seal_raw_bytes_as_s3dm1_for_test(&pk, huge_json.as_bytes());
    assert!(!is_tenant_sealed_datamap_uri(&forged_huge));
    assert_eq!(
        open_tenant_sealed_datamap_v1(&master_key, &forged_huge)
            .unwrap_err()
            .code,
        S3nomiErrorCode::OutOfBandCoordinateInvalid
    );
}
