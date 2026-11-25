use std::io::Cursor;

use zeroize::Zeroizing;

use super::*;
use crate::errors::S3nomiErrorCode;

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
