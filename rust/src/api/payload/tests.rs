use super::*;
use crate::crypto_v3::*;
use chacha20poly1305::aead::Aead;
use chacha20poly1305::aead::Payload;
use s3nomi_inspection::detect_unencrypted_format_slice;

/// Cached genuine 64 MiB Argon2id-derived master key for non-KDF AEAD/inspection tests (`30.13`).
/// Dedicated KDF parameter, salt-isolation, and passphrase tests still invoke real Argon2id directly.
static SAMPLE_PAYLOAD_TEST_KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
    S3nomiPayload::derive_key_from_passphrase("SamplePayloadTestKey!2026", "tenant-payload-sample")
        .expect("derive sample payload test key")
});

const WRONG_PAYLOAD_TEST_KEY: [u8; 32] = [0xA7u8; 32];

#[test]
fn test_plaintext_entropy_rejection() {
    // Uniform plaintext has 0.0 entropy - s3nomi will reject this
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
    let plaintext =
        b"Plaintext repeated sentence that would fail entropy check if unencrypted!".repeat(50);
    let mut payload = S3nomiPayload::new(plaintext.clone());

    // Initially low entropy
    assert!(payload.compute_entropy() < 7.9);
    assert!(!payload.is_entropy_valid());

    let key = [0x42u8; 32];
    let nonce = [0x19u8; 12];

    // Encrypt in-place
    payload.encrypt_chacha20(key, nonce).expect("encrypt");

    // Encrypted ciphertext must now pass s3nomi's Shannon entropy check
    assert!(
        payload.is_entropy_valid(),
        "Entropy was {}",
        payload.compute_entropy()
    );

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
    let over_64mb = S3nomiPayload::random_bytes(65 * 1024 * 1024);
    assert!(over_64mb.is_err());
    assert!(over_64mb.unwrap_err().contains("exceeds maximum"));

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
    let plaintext =
        b"Confidential customer records to be stored zero-knowledge on Autonomi via s3nomi";
    let mut payload = S3nomiPayload::new(plaintext.to_vec());
    let passphrase = "CorrectHorseBatteryStaple!2026";
    let tenant = "test-tenant";

    // Encrypt using key derived from (passphrase, tenant) + fresh CSPRNG nonce
    let nonce = payload
        .encrypt_with_passphrase(passphrase, tenant)
        .expect("encrypt with passphrase");
    assert_eq!(nonce.len(), 12);
    let ciphertext = payload.into_bytes();
    assert_ne!(ciphertext, plaintext);

    // Recreate payload from ciphertext and decrypt with matching passphrase, tenant, and nonce
    let mut ciphertext_payload = S3nomiPayload::new(ciphertext);
    ciphertext_payload
        .decrypt_with_passphrase(passphrase, tenant, nonce)
        .expect("decrypt with passphrase");
    assert_eq!(ciphertext_payload.into_bytes(), plaintext);
}

#[test]
fn test_passphrase_decryption_failure_with_wrong_passphrase() {
    let mut payload = S3nomiPayload::new(b"Top secret vault data".to_vec());
    let nonce = payload
        .encrypt_with_passphrase("CorrectPassphrase123", "tenant-a")
        .expect("encrypt");

    // Attempt decryption with incorrect passphrase or incorrect tenant
    let err = payload.decrypt_with_passphrase("WrongPassphrase456", "tenant-a", nonce);
    assert!(err.is_err());
    assert!(err.unwrap_err().contains("Decryption failure"));

    let wrong_tenant_err =
        payload.decrypt_with_passphrase("CorrectPassphrase123", "tenant-b", nonce);
    assert!(wrong_tenant_err.is_err());
    assert!(wrong_tenant_err.unwrap_err().contains("Decryption failure"));
}

#[test]
fn test_derive_key_and_nonce_properties() {
    let key1 = S3nomiPayload::derive_key_from_passphrase("VaultPassword", "tenant-1").expect("k1");
    let key2 = S3nomiPayload::derive_key_from_passphrase("VaultPassword", "tenant-1").expect("k2");
    let key3 =
        S3nomiPayload::derive_key_from_passphrase("DifferentPassword", "tenant-1").expect("k3");
    let key_other_tenant =
        S3nomiPayload::derive_key_from_passphrase("VaultPassword", "tenant-2").expect("kt2");
    assert_eq!(key1, key2);
    assert_ne!(key1, key3);
    assert_ne!(
        key1, key_other_tenant,
        "Domain-separated tenant salt must isolate Argon2id master keys across tenants"
    );

    let salt1 = generate_salt().expect("salt 1");
    let salt2 = generate_salt().expect("salt 2");
    assert_ne!(salt1, salt2, "CSPRNG salts must be uniquely generated");

    // Same passphrase + tenant with different 16-byte object salts must produce distinct 32-byte subkeys
    let salted_key_1a = derive_key_with_salt("VaultPassword", "tenant-1", salt1).expect("k1a");
    let salted_key_1b = derive_key_with_salt("VaultPassword", "tenant-1", salt1).expect("k1b");
    let salted_key_2 = derive_key_with_salt("VaultPassword", "tenant-1", salt2).expect("k2");
    let salted_key_3 = derive_key_with_salt("DifferentPassword", "tenant-1", salt1).expect("k3");
    assert_eq!(salted_key_1a, salted_key_1b);
    assert_ne!(
        salted_key_1a, salted_key_2,
        "Per-payload random salt must diversify derived keys"
    );
    assert_ne!(salted_key_1a, salted_key_3);
    assert!(derive_key_with_salt("   ", "tenant-1", salt1).is_err());
    assert!(derive_key_with_salt("VaultPassword", "   ", salt1).is_err());

    let nonce1 = S3nomiPayload::generate_nonce().expect("nonce 1");
    let nonce2 = S3nomiPayload::generate_nonce().expect("nonce 2");
    assert_ne!(nonce1, nonce2, "CSPRNG nonces must be uniquely generated");
}

#[test]
fn test_envelope_encryption_roundtrip() {
    let plaintext = b"Hello Autonomi zero-knowledge network envelope test!";
    let mut payload = S3nomiPayload::new(plaintext.to_vec());
    let pass = "SecurePassphrase!2026";
    let tenant = "tenant-envelope-test";
    let master_key = S3nomiPayload::derive_key_from_passphrase(pass, tenant).expect("master key");

    payload
        .encrypt_envelope_with_key(master_key)
        .expect("envelope encryption");
    assert!(
        payload.is_entropy_valid(),
        "Envelope-encrypted small payload must satisfy entropy requirement: {}",
        payload.compute_entropy()
    );
    let encrypted = payload.into_bytes();
    // v3 single-chunk layout: [32-byte header || ciphertext || 16-byte Poly1305 tag] = plaintext + 48 bytes
    assert_eq!(
        encrypted.len(),
        ENVELOPE_HEADER_LEN + plaintext.len() + ENVELOPE_TAG_LEN
    );
    assert_eq!(encrypted.len(), plaintext.len() + 48);

    // Verify v3 32-byte header layout and manual Poly1305 AAD decryption
    assert_eq!(&encrypted[0..4], &ENVELOPE_MAGIC_V3);
    assert_eq!(encrypted[4], KDF_PROFILE_ARGON2ID_64MIB);
    assert_eq!(encrypted[5], DEFAULT_STREAM_CHUNK_SHIFT);
    assert_eq!(&encrypted[6..8], &[0u8, 0u8]);
    let header_bytes: [u8; 32] = encrypted[..32].try_into().unwrap();
    let salt: [u8; 16] = encrypted[8..24].try_into().unwrap();
    let base_nonce: [u8; 8] = encrypted[24..32].try_into().unwrap();
    let subkey = derive_payload_key(&master_key, &salt);
    let nonce_bytes = derive_stream_chunk_nonce(&base_nonce, 0, true).unwrap();
    let aad = build_stream_chunk_aad(&header_bytes, 0, true);
    let cipher = ChaCha20Poly1305::new((&subkey).into());
    let manual_plain = cipher
        .decrypt(
            chacha20poly1305::Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &encrypted[32..],
                aad: &aad,
            },
        )
        .expect("manual ChaCha20-Poly1305 v3 AAD decrypt must succeed");
    assert_eq!(manual_plain, plaintext);

    // Encrypting identical plaintext a second time must produce distinct CSPRNG salt, base_nonce, subkey, and ciphertext
    let mut second_payload = S3nomiPayload::new(plaintext.to_vec());
    second_payload
        .encrypt_envelope_with_key(master_key)
        .expect("second envelope encryption");
    let encrypted2 = second_payload.into_bytes();
    let salt2: [u8; 16] = encrypted2[8..24].try_into().unwrap();
    let base_nonce2: [u8; 8] = encrypted2[24..32].try_into().unwrap();
    assert_ne!(
        salt, salt2,
        "Each envelope must have a fresh 16-byte CSPRNG salt"
    );
    assert_ne!(
        base_nonce, base_nonce2,
        "Each envelope must have a fresh 8-byte CSPRNG base nonce"
    );
    assert_ne!(subkey, derive_payload_key(&master_key, &salt2));
    assert_ne!(&encrypted[32..], &encrypted2[32..]);

    // 0-byte payload envelope encryption and decryption roundtrip (48 bytes)
    let mut empty_payload = S3nomiPayload::new(vec![]);
    empty_payload
        .encrypt_envelope_with_key(master_key)
        .expect("empty envelope encryption");
    assert_eq!(empty_payload.len(), 48);
    assert!(empty_payload.is_entropy_valid());
    empty_payload
        .decrypt_envelope_with_key(master_key)
        .expect("empty envelope decryption");
    assert!(empty_payload.is_empty());

    // >= 4096-byte payload envelope encryption
    let mut large_payload = S3nomiPayload::new(vec![b'X'; 4096]);
    large_payload
        .encrypt_envelope_with_key(master_key)
        .expect("large envelope encryption");
    assert_eq!(large_payload.len(), 4096 + 48);
    assert!(large_payload.is_entropy_valid());
    large_payload
        .decrypt_envelope_with_key(master_key)
        .expect("large envelope decryption");
    assert_eq!(large_payload.len(), 4096);

    // Full passphrase + tenant encrypt_envelope / decrypt_envelope roundtrip
    let mut dec_payload = S3nomiPayload::new(encrypted.clone());
    dec_payload
        .decrypt_envelope(pass, tenant)
        .expect("envelope decryption");
    assert_eq!(dec_payload.into_bytes(), plaintext);

    // Wrong passphrase or wrong tenant must not corrupt the envelope so a retry succeeds
    let mut bad_pass_payload = S3nomiPayload::new(encrypted.clone());
    assert!(bad_pass_payload
        .decrypt_envelope("WrongPassphrase", tenant)
        .is_err());
    assert_eq!(bad_pass_payload.get_data(), encrypted.as_slice());
    assert!(bad_pass_payload
        .decrypt_envelope(pass, "wrong-tenant")
        .is_err());
    assert_eq!(bad_pass_payload.get_data(), encrypted.as_slice());
    bad_pass_payload
        .decrypt_envelope(pass, tenant)
        .expect("retry envelope decryption after wrong passphrase/tenant");
    assert_eq!(bad_pass_payload.into_bytes(), plaintext);

    // Payload too short (< 48 bytes, including legacy 28B v1 and 44B v2 sizes) must be rejected
    // with zero legacy fallback
    for short_len in [0usize, 3, 28, 44, 47] {
        let mut too_short = S3nomiPayload::new(vec![0xAAu8; short_len]);
        let err = too_short.decrypt_envelope(pass, tenant).unwrap_err();
        assert_eq!(err, "Payload too short for ChaCha20-Poly1305 v3 envelope");
    }

    // Empty or whitespace-only passphrases and tenants must be rejected across all passphrase crypto methods
    let mut unenc = S3nomiPayload::new(plaintext.to_vec());
    for empty_val in ["", "   ", "\t\n"] {
        let err_enc_env = unenc.encrypt_envelope(empty_val, tenant).unwrap_err();
        assert_eq!(
            err_enc_env,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        assert!(!unenc.is_encrypted());
        assert!(!unenc.is_envelope_encrypted());
        assert_eq!(unenc.get_data(), plaintext);

        let err_tenant_env = unenc.encrypt_envelope(pass, empty_val).unwrap_err();
        assert_eq!(
            err_tenant_env,
            "Tenant ID is required for domain-separated Argon2id key derivation"
        );

        let err_enc_pass = unenc
            .encrypt_with_passphrase(empty_val, tenant)
            .unwrap_err();
        assert_eq!(
            err_enc_pass,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        assert!(unenc.encrypt_with_passphrase(pass, empty_val).is_err());
        assert!(!unenc.is_encrypted());
        assert_eq!(unenc.get_data(), plaintext);

        let mut env_copy = S3nomiPayload::new(encrypted.clone());
        let err_dec_env = env_copy.decrypt_envelope(empty_val, tenant).unwrap_err();
        assert_eq!(
            err_dec_env,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        assert_eq!(
            env_copy.decrypt_envelope(pass, empty_val).unwrap_err(),
            "Tenant ID is required for domain-separated Argon2id key derivation"
        );
        assert_eq!(env_copy.get_data(), encrypted.as_slice());

        let err_dec_pass = env_copy
            .decrypt_with_passphrase(empty_val, tenant, [0u8; 12])
            .unwrap_err();
        assert_eq!(
            err_dec_pass,
            "Vault passphrase is required for zero-knowledge encryption/decryption"
        );
        assert!(env_copy
            .decrypt_with_passphrase(pass, empty_val, [0u8; 12])
            .is_err());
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
    let temp_dir = crate::test_support::TempTestDir::new("payload_from_file");
    let dir_err = S3nomiPayload::from_file(&temp_dir.path_str());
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
        std::os::unix::fs::symlink(&test_file, &link_file).expect("create file symlink");
        let link_err = S3nomiPayload::from_file(&link_file.to_string_lossy())
            .expect_err("symlinked file must be rejected");
        assert!(
            link_err.contains("refusing to follow symlink"),
            "Unexpected symlink error: {link_err}"
        );

        let real_dir = temp_dir.join("s3nomi_real_dir_for_symlink_test");
        std::fs::create_dir_all(&real_dir).expect("create real_dir");
        let nested_file = real_dir.join("nested.bin");
        std::fs::write(&nested_file, content).expect("write nested_file");
        let link_dir = temp_dir.join("s3nomi_symlink_dir_test");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create dir symlink");
        let via_dir_link = link_dir.join("nested.bin");
        let dir_link_err = S3nomiPayload::from_file(&via_dir_link.to_string_lossy())
            .expect_err("file inside symlinked parent directory must be rejected");
        assert!(
            dir_link_err.contains("refusing to follow symlink"),
            "Unexpected dir symlink error: {dir_link_err}"
        );
    }
}

#[test]
fn test_from_file_bounded_multichunk_read_and_fallible_envelope_copy() {
    // `32.1`: `from_file` now reads through a fixed 64 KiB window with `try_reserve`
    // before every extend (no infallible `read_to_end` doubling growth). Verify a file
    // spanning several 64 KiB windows reassembles byte-exactly, capacity stays exact,
    // and `to_envelope_bytes_with_key` on an already-envelope-encrypted payload copies
    // via the fallible `try_reserve_exact` path instead of `Bytes::copy_from_slice`.
    let key = *SAMPLE_PAYLOAD_TEST_KEY;
    let temp_dir = crate::test_support::TempTestDir::new("payload_bounded_multichunk");
    let temp_file = temp_dir.join("multichunk.bin");
    let content: Vec<u8> = (0..(160 * 1024 + 7usize))
        .map(|i| ((i.wrapping_mul(101).wrapping_add(7)) & 0xFF) as u8)
        .collect();
    std::fs::write(&temp_file, &content).expect("write multichunk file");

    let payload = S3nomiPayload::from_file(&temp_file.to_string_lossy()).expect("from_file");
    assert_eq!(payload.len(), content.len());
    assert_eq!(payload.get_data(), content.as_slice());
    // Exact pre-reservation (`file_len + ENVELOPE_OVERHEAD_LEN`) is preserved across the
    // bounded read loop — no infallible doubling reallocation happened.
    assert_eq!(
        payload.data.capacity(),
        content.len() + ENVELOPE_OVERHEAD_LEN
    );

    let mut payload = payload;
    payload
        .encrypt_envelope_with_key(key)
        .expect("in-place envelope encrypt");
    let encrypted_view = payload.get_data().to_vec();
    let copied = payload
        .to_envelope_bytes_with_key(key)
        .expect("fallible envelope bytes copy on already-encrypted payload");
    assert_eq!(&copied[..], encrypted_view.as_slice());

    let mut verify = S3nomiPayload::new(copied.to_vec());
    verify
        .decrypt_envelope_with_key(key)
        .expect("decrypt envelope copy");
    assert_eq!(verify.get_data(), content.as_slice());
}

#[test]
fn test_small_encrypted_envelopes_vs_unencrypted_ascii_plaintexts() {
    let master_key = *SAMPLE_PAYLOAD_TEST_KEY;

    // 1. 1..=35 byte plaintexts encrypted via encrypt_envelope_with_key / encrypt_envelope
    //    (49..=83 bytes with 32-byte v3 header + 16-byte tag) must compute
    //    real Shannon entropy (> 0.0 and < 7.9, without synthetic BLAKE3 XOF inflation)
    //    and pass is_entropy_valid().
    for pt_len in 1..=35usize {
        let plaintext: Vec<u8> = (0..pt_len).map(|i| b'a' + (i % 26) as u8).collect();
        let mut payload = S3nomiPayload::new(plaintext.clone());
        assert!(!payload.is_encrypted());
        assert!(
            !payload.is_entropy_valid(),
            "Unencrypted {pt_len}B plaintext must be rejected"
        );

        payload
            .encrypt_envelope_with_key(master_key)
            .expect("encrypt_envelope_with_key");
        assert!(payload.is_encrypted());
        assert!(payload.is_envelope_encrypted());
        assert_eq!(payload.len(), pt_len + ENVELOPE_OVERHEAD_LEN);
        assert!((49..=83).contains(&payload.len()));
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
        b"The quick brown fox jumps over 13 lazy dogs! Confidential s3nomi record #2026-ALPHA.\n";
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
            (4.2..6.0).contains(&entropy),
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

    // 2. Verify 512-byte skip boundary at 768 bytes and server-aligned 1c smuggling guard
    //    (`s3nomi::gateway::inspection::check_payload_security_status` lines 3268-3280):
    //    - `compute_entropy()` skips the first 512 bytes once len >= 768 (returning 8.0),
    //    - `is_entropy_valid()` rejects < 2048-byte buffers whose 512-byte non-container prefix
    //      has entropy < 5.0 (`vec![0u8; 512]` at 768B), while accepting >= 768B buffers whose
    //      512-byte binary header has entropy >= 5.0 and >= 2048B buffers with binary headers.
    let mut zero_hdr_768 = vec![0u8; 512];
    zero_hdr_768.extend(0u8..=255u8);
    assert_eq!(zero_hdr_768.len(), 768);
    let zero_hdr_payload = S3nomiPayload::new(zero_hdr_768);
    assert!((zero_hdr_payload.compute_entropy() - 8.0).abs() < 1e-9);
    assert!(!zero_hdr_payload.is_entropy_valid());

    let mut binary_hdr_768: Vec<u8> = (0..512usize).map(|i| 0x80u8 | ((i & 0x1F) as u8)).collect();
    binary_hdr_768.extend(0u8..=255u8);
    assert_eq!(binary_hdr_768.len(), 768);
    let boundary_payload = S3nomiPayload::new(binary_hdr_768);
    assert!((boundary_payload.compute_entropy() - 8.0).abs() < 1e-9);
    // The 32-value repeating 512-byte prefix is caught by TailEntropyScanner even though the
    // skipped-prefix slice entropy is 8.0 (matches server-side EOF inspection).
    assert!(!boundary_payload.is_entropy_valid());

    let mut uniform_hdr_768: Vec<u8> = (0..512usize)
        .map(|i| ((i.wrapping_mul(197).wrapping_add(53)) & 0xFF) as u8)
        .collect();
    uniform_hdr_768.extend(0u8..=255u8);
    assert_eq!(uniform_hdr_768.len(), 768);
    let uniform_boundary_payload = S3nomiPayload::new(uniform_hdr_768);
    assert!((uniform_boundary_payload.compute_entropy() - 8.0).abs() < 1e-9);
    assert!(uniform_boundary_payload.is_entropy_valid());

    let mut zero_hdr_2048 = vec![0u8; 512];
    for _ in 0..6 {
        zero_hdr_2048.extend(0u8..=255u8);
    }
    assert_eq!(zero_hdr_2048.len(), 2048);
    let large_hdr_payload = S3nomiPayload::new(zero_hdr_2048);
    assert!((large_hdr_payload.compute_entropy() - 8.0).abs() < 1e-9);
    // Slice inspection accepts >= 2048B with a 512B header skipped, while TailEntropyScanner
    // rejects the 512B all-zero non-container prefix (matching server-side EOF inspection).
    assert!(large_hdr_payload.is_entropy_valid_for_entropy(8.0));
    assert!(!large_hdr_payload.is_entropy_valid());

    // At 767 bytes (< 768), the 512 zero bytes are NOT skipped, so entropy is low.
    let mut below_boundary = vec![0u8; 512];
    below_boundary.extend(0u8..255u8);
    assert_eq!(below_boundary.len(), 767);
    let below_payload = S3nomiPayload::new(below_boundary);
    assert!(below_payload.compute_entropy() < 4.0);
    assert!(!below_payload.is_entropy_valid());

    // 3. Unencrypted magic headers followed by high-entropy bytes must be rejected until encrypted
    let high_entropy_tail: Vec<u8> = (0..1024usize).map(|i| (i & 0xFF) as u8).collect();
    let magic_key = *SAMPLE_PAYLOAD_TEST_KEY;
    let magic_prefixes: &[&[u8]] = &[
        b"%PDF-1.7\n",
        b"\xEF\xBB\xBF\n%PDF-1.7\n",
        &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00],
        &[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'],
        b"GIF87a\x01\x00\x01\x00",
        b"GIF89a\x01\x00\x01\x00",
        b"RIFF\x24\x00\x00\x00WAVEfmt ",
        b"ID3\x04\x00\x00\x00\x00\x00\x00",
        // Valid RFC 1952 gzip wrapping DEFLATE("hello world\n") + CRC32 + ISIZE
        &[
            0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xCB, 0x48, 0xCD, 0xC9,
            0xC9, 0x57, 0x28, 0xCF, 0x2F, 0xCA, 0x49, 0xE1, 0x02, 0x00, 0x2D, 0x3B, 0x08, 0xAF,
            0x0C, 0x00, 0x00, 0x00,
        ],
        b"BZh91AY&SY",
        // Valid RFC 8878 Zstd frame header wrapping the 1024-byte `high_entropy_tail` raw last block
        // (`fhd=0x60` single_segment + 2-byte FCS where FCS = 256 + 768 = 1024; `bh = (1024 << 3) | 1`).
        &[0x28, 0xB5, 0x2F, 0xFD, 0x60, 0x00, 0x03, 0x01, 0x20, 0x00],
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
    let key = *SAMPLE_PAYLOAD_TEST_KEY;
    let plaintext =
        b"Secret file uploaded by worker isolate using pre-derived 32-byte key".to_vec();
    let mut payload = S3nomiPayload::new(plaintext.clone());

    payload
        .encrypt_envelope_with_key(key)
        .expect("encrypt_envelope_with_key should succeed");
    assert!(payload.is_envelope_encrypted());
    assert_eq!(payload.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);

    // Idempotent when already envelope-encrypted
    let encrypted_snapshot = payload.data.clone();
    payload
        .encrypt_envelope_with_key(key)
        .expect("idempotent encrypt_envelope_with_key");
    assert_eq!(payload.data, encrypted_snapshot);

    // Wrong key fails authentication and preserves 32-byte v3 header + ciphertext
    let wrong_key = WRONG_PAYLOAD_TEST_KEY;
    assert!(payload.decrypt_envelope_with_key(wrong_key).is_err());
    assert_eq!(payload.data, encrypted_snapshot);

    // Matching pre-derived key decrypts back to exact plaintext
    payload
        .decrypt_envelope_with_key(key)
        .expect("decrypt_envelope_with_key should succeed");
    assert_eq!(payload.into_bytes(), plaintext);

    // Short buffers (< 48 bytes, including 28-byte v1 and 44-byte v2 sizes) fail cleanly
    for short_len in [3usize, 28, 44, 47] {
        let mut short = S3nomiPayload::new(vec![1u8; short_len]);
        assert!(short.decrypt_envelope_with_key(key).is_err());
    }
}

#[test]
fn test_single_allocation_in_place_envelope_and_zero_copy_bytes_pipeline() {
    let key = *SAMPLE_PAYLOAD_TEST_KEY;
    let plaintext: Vec<u8> = (0..8192usize)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8)
        .collect();

    // 1. S3nomiPayload::from_file pre-allocates file_len + ENVELOPE_OVERHEAD_LEN (44) bytes.
    //    In-place envelope encryption + into_envelope_bytes_with_key preserves the exact
    //    heap buffer pointer from disk read all the way into `bytes::Bytes`.
    let temp_dir = crate::test_support::TempTestDir::new("zero_copy_alloc");
    let temp_file = temp_dir.join("zero_copy_alloc.bin");
    std::fs::write(&temp_file, &plaintext).expect("write temp file");

    let file_payload =
        S3nomiPayload::from_file(&temp_file.to_string_lossy()).expect("from_file should succeed");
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
    let mut file_payload2 =
        S3nomiPayload::from_file(&temp_file.to_string_lossy()).expect("from_file 2");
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

    // 3. `seal_v3_slice` and `to_envelope_bytes_with_key` allocate a single
    //    pre-sized Vec<u8> of exact capacity `plaintext.len() + 48` without cloning S3nomiPayload.
    let slice_env = seal_v3_slice(&plaintext, key).expect("seal_v3_slice");
    assert_eq!(slice_env.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);
    assert_eq!(
        slice_env.capacity(),
        plaintext.len() + ENVELOPE_OVERHEAD_LEN
    );

    let borrowed_payload = S3nomiPayload::new(plaintext.clone());
    let borrowed_bytes = borrowed_payload
        .to_envelope_bytes_with_key(key)
        .expect("to_envelope_bytes_with_key on unencrypted payload");
    assert_eq!(
        borrowed_bytes.len(),
        plaintext.len() + ENVELOPE_OVERHEAD_LEN
    );
    assert!(!borrowed_payload.is_envelope_encrypted());

    let mut verify_borrowed = S3nomiPayload::new(borrowed_bytes.to_vec());
    let decrypt_ptr = verify_borrowed.get_data().as_ptr();
    // Wrong key fails authentication in-place without reallocating or mutating the buffer
    let wrong_key = WRONG_PAYLOAD_TEST_KEY;
    assert!(verify_borrowed
        .decrypt_envelope_with_key(wrong_key)
        .is_err());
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
    let short_err = short_ct.decrypt_chacha20(key, [0x11u8; 12]).unwrap_err();
    assert!(short_err.contains("ciphertext too short"));
}

#[test]
fn test_derive_payload_key_and_entropy_reuse() {
    let master1 =
        S3nomiPayload::derive_key_from_passphrase("MasterPass-Alpha!2026", "tenant-prf").unwrap();
    let master2 =
        S3nomiPayload::derive_key_from_passphrase("MasterPass-Beta!2026", "tenant-prf").unwrap();
    let salt1 = [0x11u8; 16];
    let salt2 = [0x22u8; 16];

    let sub1 = derive_payload_key(&master1, &salt1);
    let sub1_repeat = derive_payload_key(&master1, &salt1);
    let sub_diff_salt = derive_payload_key(&master1, &salt2);
    let sub_diff_master = derive_payload_key(&master2, &salt1);

    assert_eq!(sub1, sub1_repeat);
    assert_ne!(sub1, master1);
    assert_ne!(sub1, sub_diff_salt);
    assert_ne!(sub1, sub_diff_master);
    assert_eq!(
        derive_key_with_salt("MasterPass-Alpha!2026", "tenant-prf", salt1).unwrap(),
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

#[test]
fn test_from_file_rejects_wasm_write_rpc_uris() {
    let res = S3nomiPayload::from_file("wasm-write:///tmp/evil.bin?hex=414243");
    assert!(
        res.is_err(),
        "from_file must reject wasm-write:// test RPC URIs"
    );
}

#[test]
fn test_inspection_256kib_window_container_extraction_and_magic_headers() {
    let high_entropy_block: Vec<u8> = (0..4096usize)
        .map(|i| ((i.wrapping_mul(197).wrapping_add(53)) & 0xFF) as u8)
        .collect();

    // 1. Full-stream TailEntropyScanner (43.1):
    //    High entropy in first 256 KiB + low-entropy tail AND low entropy in first 256 KiB are both rejected.
    let mut high_head_low_tail = Vec::with_capacity(MAX_INSPECTION_BYTES + 65_536);
    while high_head_low_tail.len() < MAX_INSPECTION_BYTES {
        let mut blk = high_entropy_block.clone();
        let seed = (high_head_low_tail.len() / 4096) as u8;
        for b in &mut blk {
            *b ^= seed;
        }
        high_head_low_tail.extend_from_slice(&blk);
    }
    high_head_low_tail.extend(std::iter::repeat_n(0u8, 65_536));
    let p_high_head = S3nomiPayload::new(high_head_low_tail);
    assert!(!p_high_head.is_entropy_valid());

    let mut low_head_high_tail = vec![0u8; MAX_INSPECTION_BYTES];
    low_head_high_tail.extend_from_slice(&high_entropy_block);
    let p_low_head = S3nomiPayload::new(low_head_high_tail);
    assert!(!p_low_head.is_entropy_valid());

    // 2. Encrypted vs unencrypted containers (ZIP, 7z, age)
    // Complete encrypted ZIP (general purpose bit 0 = 0x0001, method = 99 WinZip AES + 0x9901 extra + CD + EOCD)
    let aes_extra: [u8; 11] = [
        0x01, 0x99, // header id 0x9901 (WinZip AES)
        0x07, 0x00, // data size = 7
        0x02, 0x00, // vendor version = AE-2
        b'A', b'E', // vendor id = "AE"
        0x03, // strength = 256-bit AES
        0x00, 0x00, // actual compression method = store
    ];
    let file_name = b"a.bin";
    let comp_len = (high_entropy_block.len() as u32).to_le_bytes();
    let mut enc_zip = vec![
        0x50, 0x4B, 0x03, 0x04, // Local file header signature
        0x33, 0x00, // Version needed
        0x01, 0x00, // Flags: bit 0 (encrypted)
        0x63, 0x00, // Compression method: 99 (WinZip AES)
        0x00, 0x00, 0x00, 0x00, // Mod time/date
        0x00, 0x00, 0x00, 0x00, // CRC32
    ];
    enc_zip.extend_from_slice(&comp_len);
    enc_zip.extend_from_slice(&comp_len);
    enc_zip.extend_from_slice(&(file_name.len() as u16).to_le_bytes());
    enc_zip.extend_from_slice(&(aes_extra.len() as u16).to_le_bytes());
    enc_zip.extend_from_slice(file_name);
    enc_zip.extend_from_slice(&aes_extra);
    enc_zip.extend_from_slice(&high_entropy_block);
    let cd_offset = enc_zip.len() as u32;
    enc_zip.extend_from_slice(&[
        0x50, 0x4B, 0x01, 0x02, // Central directory file header signature
        0x33, 0x00, // Version made by
        0x33, 0x00, // Version needed
        0x01, 0x00, // Flags: bit 0 (encrypted)
        0x63, 0x00, // Compression method: 99 (WinZip AES)
        0x00, 0x00, 0x00, 0x00, // Mod time/date
        0x00, 0x00, 0x00, 0x00, // CRC32
    ]);
    enc_zip.extend_from_slice(&comp_len);
    enc_zip.extend_from_slice(&comp_len);
    enc_zip.extend_from_slice(&(file_name.len() as u16).to_le_bytes());
    enc_zip.extend_from_slice(&(aes_extra.len() as u16).to_le_bytes());
    enc_zip.extend_from_slice(&[
        0x00, 0x00, // comment len
        0x00, 0x00, // disk number start
        0x00, 0x00, // internal file attrs
        0x00, 0x00, 0x00, 0x00, // external file attrs
        0x00, 0x00, 0x00, 0x00, // local header offset
    ]);
    enc_zip.extend_from_slice(file_name);
    enc_zip.extend_from_slice(&aes_extra);
    let cd_size = (enc_zip.len() as u32) - cd_offset;
    enc_zip.extend_from_slice(&[
        0x50, 0x4B, 0x05, 0x06, // EOCD signature
        0x00, 0x00, // disk number
        0x00, 0x00, // cd start disk
        0x01, 0x00, // entries on this disk
        0x01, 0x00, // total entries
    ]);
    enc_zip.extend_from_slice(&cd_size.to_le_bytes());
    enc_zip.extend_from_slice(&cd_offset.to_le_bytes());
    enc_zip.extend_from_slice(&[0x00, 0x00]); // comment len
    let p_enc_zip = S3nomiPayload::new(enc_zip);
    assert!(
        p_enc_zip.is_entropy_valid(),
        "Encrypted ZIP must pass inspection"
    );

    //Encrypted age container
    let mut age_buf = b"age-encryption.org/v1\n-> X25519 abc\ndef\n--- mac123\n".to_vec();
    age_buf.extend_from_slice(&high_entropy_block);
    let p_age = S3nomiPayload::new(age_buf);
    assert!(
        p_age.is_entropy_valid(),
        "age encrypted container must pass inspection"
    );

    // 3. Additional unencrypted magic headers (ELF, WASM, SQLite, Ogg, FLAC, WebM, JXL) must be rejected
    let extra_magics: &[&[u8]] = &[
        // Valid 64-byte ELF64 ET_EXEC x86-64 header (e_ident, e_type=2, e_machine=0x3E, e_version=1, e_ehsize=64)
        &[
            0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x3E, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x10, 0x40, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x38, 0x00,
            0x01, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        b"\0asm\x01\x00\x00\x00\x00\x00",
        b"SQLite format 3\0",
        // Valid 28-byte OggS BOS page header (version=0, flags=0x02, page_seq=0, 1 segment)
        &[
            b'O', b'g', b'g', b'S', 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x1E,
        ],
        b"fLaC\x00\x00\x00\x22\x10\x00",
        b"\x1A\x45\xDF\xA3\x93\x42\x82\x88matroska",
        b"\x1A\x45\xDF\xA3\x93\x42\x82\x84webm",
        b"\x00\x00\x00\x0cJXL\x20\x0d\x0a\x87\x0a",
    ];
    for magic in extra_magics {
        let mut buf = magic.to_vec();
        buf.extend_from_slice(&high_entropy_block);
        let p = S3nomiPayload::new(buf);
        assert!(
            !p.is_entropy_valid(),
            "Unencrypted magic {:?} must be rejected",
            &magic[..magic.len().min(8)]
        );
    }
}

#[test]
fn test_shared_s3nomi_inspection_container_bypass_and_detector_parity() {
    let high_entropy_block: Vec<u8> = (0..4096usize)
        .map(|i| ((i.wrapping_mul(197).wrapping_add(53)) & 0xFF) as u8)
        .collect();

    // 1. RAR4 0-byte encrypted file entry followed by unencrypted high-entropy file entry must be rejected,
    //    while RAR4 with an encrypted file entry of high-entropy ciphertext is accepted.
    let build_rar4_file_block = |encrypted: bool, pack_data: &[u8]| -> Vec<u8> {
        let flags: u16 = 0x8000 | if encrypted { 0x0004 } else { 0x0000 };
        let head_size: u16 = 32 + 5; // 7 base + 25 file header fields + 5-byte filename
        let mut blk = Vec::new();
        blk.extend_from_slice(&[0x00, 0x00]); // HEAD_CRC
        blk.push(0x74); // HEAD_TYPE = FILE_HEAD
        blk.extend_from_slice(&flags.to_le_bytes());
        blk.extend_from_slice(&head_size.to_le_bytes());
        blk.extend_from_slice(&(pack_data.len() as u32).to_le_bytes()); // PACK_SIZE
        blk.extend_from_slice(&(pack_data.len() as u32).to_le_bytes()); // UNP_SIZE
        blk.push(0); // HOST_OS
        blk.extend_from_slice(&[0u8; 4]); // FILE_CRC
        blk.extend_from_slice(&[0u8; 4]); // FTIME
        blk.push(29); // UNP_VER
        blk.push(0x30); // METHOD
        blk.extend_from_slice(&5u16.to_le_bytes()); // NAME_SIZE = 5
        blk.extend_from_slice(&[0u8; 4]); // ATTR
        blk.extend_from_slice(b"a.bin");
        blk.extend_from_slice(pack_data);
        blk
    };

    let rar4_header_prefix: &[u8] = &[
        0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, // RAR4 magic (7 bytes)
        0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // Archive header (13 bytes)
    ];

    let mut rar4_mixed_bypass = rar4_header_prefix.to_vec();
    rar4_mixed_bypass.extend_from_slice(&build_rar4_file_block(true, &[])); // 0-byte encrypted decoy
    rar4_mixed_bypass.extend_from_slice(&build_rar4_file_block(false, &high_entropy_block)); // unencrypted payload
    let p_rar4_bypass = S3nomiPayload::new(rar4_mixed_bypass);
    assert!(
        !p_rar4_bypass.is_entropy_valid(),
        "RAR4 starting with 0-byte encrypted decoy + unencrypted file entry must be rejected"
    );

    let mut rar4_valid_enc = rar4_header_prefix.to_vec();
    rar4_valid_enc.extend_from_slice(&build_rar4_file_block(true, &[]));
    rar4_valid_enc.extend_from_slice(&build_rar4_file_block(true, &high_entropy_block));
    let p_rar4_enc = S3nomiPayload::new(rar4_valid_enc);
    assert!(
        p_rar4_enc.is_entropy_valid(),
        "RAR4 with all file entries encrypted must pass inspection"
    );

    // 2. Unencrypted OLE2 Compound Document with spoofed "EncryptionInfo" in body content must be rejected.
    let mut spoofed_ole2 = vec![0u8; 2048];
    spoofed_ole2[..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    spoofed_ole2[512..512 + 14].copy_from_slice(b"EncryptionInfo");
    spoofed_ole2.extend_from_slice(&high_entropy_block);
    let p_spoofed_ole2 = S3nomiPayload::new(spoofed_ole2);
    assert!(
        !p_spoofed_ole2.is_entropy_valid(),
        "Unencrypted OLE2 document with spoofed EncryptionInfo substring must be rejected"
    );

    // 3. Unencrypted ODF ZIP archive with spoofed "EncryptedData" in body must be rejected.
    let mut spoofed_odf = vec![
        0x50, 0x4B, 0x03, 0x04, // Local file header signature
        0x14, 0x00, // Version
        0x00, 0x00, // Flags = 0 (unencrypted)
        0x00, 0x00, // Method = 0 (stored)
        0x00, 0x00, 0x00, 0x00, // Mod time/date
        0x00, 0x00, 0x00, 0x00, // CRC32
        0x27, 0x00, 0x00, 0x00, // Comp size = 39
        0x27, 0x00, 0x00, 0x00, // Uncomp size = 39
        0x08, 0x00, 0x00, 0x00, // Name len = 8 ("mimetype"), extra = 0
    ];
    spoofed_odf.extend_from_slice(b"mimetypeapplication/vnd.oasis.opendocument.text");
    spoofed_odf.extend_from_slice(b"EncryptedData");
    spoofed_odf.extend_from_slice(&high_entropy_block);
    let p_spoofed_odf = S3nomiPayload::new(spoofed_odf);
    assert!(
        !p_spoofed_odf.is_entropy_valid(),
        "Unencrypted ODF container with spoofed EncryptedData marker must be rejected"
    );

    // 4. Unencrypted DER PKCS#7 signedData containing spoofed CMS envelopedData OID in body must be rejected,
    //    whereas a genuine DER CMS envelopedData container is accepted.
    let mut spoofed_cms = vec![
        0x30, 0x82, 0x10, 0x20, // SEQUENCE
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07,
        0x02, // signedData OID (.2)
        0xA0, 0x82, 0x10, 0x11, // [0] EXPLICIT
    ];
    // Spoof envelopedData OID (.3) inside body
    spoofed_cms.extend_from_slice(&[
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03,
    ]);
    spoofed_cms.extend_from_slice(&high_entropy_block);
    let p_spoofed_cms = S3nomiPayload::new(spoofed_cms);
    assert!(
        !p_spoofed_cms.is_entropy_valid(),
        "Unencrypted PKCS#7 signedData with spoofed envelopedData OID must be rejected"
    );

    // Genuine DER CMS envelopedData with encryptedContent [0] IMPLICIT OCTET STRING
    let ct_len = high_entropy_block.len() as u16;
    let mut valid_cms = vec![
        0x30, 0x82, 0x10, 0x20, // ContentInfo SEQUENCE
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07,
        0x03, // envelopedData OID (.3)
        0xA0, 0x82, 0x10, 0x11, // [0] EXPLICIT
        0x30, 0x82, 0x10, 0x0D, // EnvelopedData SEQUENCE
        0x02, 0x01, 0x00, // version = 0
        0x31, 0x02, 0x30, 0x00, // recipientInfos SET
        0x30, 0x82, 0x10, 0x02, // encryptedContentInfo SEQUENCE
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01, // data OID
        0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A, // AlgId
        0x80, 0x82, // [0] IMPLICIT encryptedContent (2-byte length)
    ];
    valid_cms.extend_from_slice(&ct_len.to_be_bytes());
    valid_cms.extend_from_slice(&high_entropy_block);
    let p_valid_cms = S3nomiPayload::new(valid_cms);
    assert!(
        p_valid_cms.is_entropy_valid(),
        "Valid DER CMS envelopedData container must pass inspection"
    );

    // 5. Unencrypted DjVu document (> 16 bytes with high-entropy body) must be detected and rejected.
    let mut djvu = b"AT&TFORM\x00\x00\x10\x04DJVU".to_vec();
    djvu.extend_from_slice(&high_entropy_block);
    assert_eq!(
        detect_unencrypted_format_slice(&djvu, 8.0, 7.9),
        Some("image/vnd.djvu")
    );
    let p_djvu = S3nomiPayload::new(djvu);
    assert!(
        !p_djvu.is_entropy_valid(),
        "Unencrypted DjVu document with high-entropy body must be rejected"
    );
}

#[test]
fn test_blake3_zeroize_feature_clears_keyed_hasher_and_hash_output() {
    use zeroize::Zeroize;

    let master_key = [0x5Au8; 32];
    let salt = [0xA5u8; 16];

    let mut hasher = blake3::Hasher::new_keyed(&master_key);
    hasher.update(b"s3nomi-v2-envelope-subkey:");
    hasher.update(&salt);
    let mut derived = hasher.finalize();
    assert_ne!(derived.as_bytes(), &[0u8; 32]);

    hasher.zeroize();
    derived.zeroize();
    assert_eq!(
        derived.as_bytes(),
        &[0u8; 32],
        "Zeroized blake3::Hash output must be all-zero"
    );

    let k1 = derive_payload_key(&master_key, &salt);
    let k2 = derive_payload_key(&master_key, &salt);
    assert_eq!(k1, k2);
    assert_ne!(k1, [0u8; 32]);
}

#[test]
fn test_v3_per_tenant_argon2id_salt_isolation_and_header_aad_tamper_rejection() {
    // 1. Domain-separated tenant salt trims whitespace, rejects blank strings, and isolates tenants
    let salt_a = derive_tenant_master_salt("tenant-alpha").unwrap();
    let salt_a_trimmed = derive_tenant_master_salt("  tenant-alpha \n").unwrap();
    let salt_b = derive_tenant_master_salt("tenant-beta").unwrap();
    assert_eq!(salt_a, salt_a_trimmed);
    assert_ne!(salt_a, salt_b);
    for blank in ["", "   ", "\t\r\n"] {
        assert!(derive_tenant_master_salt(blank).is_err());
    }

    // 2. Every byte of the 32-byte EnvelopeHeaderV3 is authenticated via Poly1305 AAD + parser checks
    let master_key = [0x3Cu8; 32];
    let plaintext = b"Authenticated v3 header AAD test payload".to_vec();
    let mut p = S3nomiPayload::new(plaintext.clone());
    p.encrypt_envelope_with_key(master_key).unwrap();
    let valid_wire = p.into_bytes();
    assert_eq!(valid_wire.len(), plaintext.len() + ENVELOPE_OVERHEAD_LEN);

    for byte_idx in 0..ENVELOPE_HEADER_LEN {
        let mut mutated = valid_wire.clone();
        mutated[byte_idx] ^= 0x01;
        let snapshot = mutated.clone();
        let mut candidate = S3nomiPayload::new(mutated);
        let err = candidate
            .decrypt_envelope_with_key(master_key)
            .expect_err(&format!(
                "mutating header byte {byte_idx} must fail decryption"
            ));
        assert!(!err.is_empty());
        assert_eq!(
            candidate.get_data(),
            snapshot.as_slice(),
            "failed decryption must leave payload buffer intact"
        );
    }

    // 3. Legacy v2-shaped unversioned ciphertext (>= 48 bytes without b"S3N\x03") is strictly rejected
    let mut fake_v2 = vec![0x77u8; 64];
    fake_v2[0..4].copy_from_slice(b"V2OLD"[..4].try_into().unwrap());
    let mut legacy_payload = S3nomiPayload::new(fake_v2);
    let legacy_err = legacy_payload
        .decrypt_envelope_with_key(master_key)
        .unwrap_err();
    assert!(
        legacy_err.contains("expected S3N\\x03 v3 magic"),
        "got: {legacy_err}"
    );
}

#[test]
fn test_v3_stream_encryptor_decryptor_reader_layout_and_tamper_resistance() {
    let master_key = [0x91u8; 32];

    // 1. Test StreamEncryptorV3 + StreamDecryptorV3 + V3WireLayout + decrypt_v3_reader_to_writer
    //    across 0B, exact 1-chunk (64 KiB), exact 2-chunk (128 KiB), and 3-chunk non-multiple (150 KiB)
    let shift = MIN_STREAM_CHUNK_SHIFT; // 16 => 64 KiB frames
    let chunk_size = 1usize << (shift as usize);
    for plain_len in [
        0usize,
        1,
        chunk_size,
        chunk_size * 2,
        chunk_size * 2 + 18_928,
    ] {
        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xFF) as u8)
            .collect();

        let mut enc = StreamEncryptorV3::new(master_key, shift).expect("init encryptor");
        let mut wire = Vec::new();
        if plaintext.is_empty() {
            wire.extend_from_slice(&enc.encrypt_chunk(&[], true).expect("encrypt 0B final"));
        } else {
            let num_chunks = plaintext.len().div_ceil(chunk_size);
            for (idx, slice) in plaintext.chunks(chunk_size).enumerate() {
                let is_final = idx + 1 == num_chunks;
                wire.extend_from_slice(&enc.encrypt_chunk(slice, is_final).expect("encrypt chunk"));
            }
        }
        assert!(enc.is_finished());
        assert!(enc.encrypt_chunk(b"extra", true).is_err());

        // Verify V3WireLayout math
        let header = EnvelopeHeaderV3::decode(&wire).expect("decode header");
        let layout = V3WireLayout::compute(header, wire.len() as u64).expect("compute layout");
        assert_eq!(layout.total_plaintext_len, plain_len as u64);

        // Verify decrypt_first_chunk_preview works using ONLY chunk 0's byte range
        let (start0, end0) = layout.chunk_wire_range(0).unwrap();
        assert_eq!(start0, 0);
        let preview = S3nomiPayload::decrypt_first_chunk_preview(
            &wire[..end0 as usize],
            wire.len() as u64,
            master_key,
        )
        .expect("decrypt_first_chunk_preview");
        assert_eq!(preview.get_data(), &plaintext[..plain_len.min(chunk_size)]);

        // Verify streaming reader -> writer decryption
        let mut streamed_out = Vec::new();
        let written = decrypt_v3_reader_to_writer(
            std::io::Cursor::new(&wire),
            &mut streamed_out,
            master_key,
            Some(wire.len() as u64),
            None,
        )
        .expect("decrypt_v3_reader_to_writer");
        assert_eq!(written, plain_len as u64);
        assert_eq!(streamed_out, plaintext);

        // Verify S3nomiPayload::decrypt_envelope_with_key also handles arbitrary chunk_shift streams
        let mut in_mem = S3nomiPayload::new(wire);
        in_mem
            .decrypt_envelope_with_key(master_key)
            .expect("in-memory multi-chunk decrypt");
        assert_eq!(in_mem.into_bytes(), plaintext);
    }

    // 2. Anti-truncation, anti-reordering, and anti-append on a 3-chunk stream
    let plain_3 = vec![0x42u8; chunk_size * 2 + 500];
    let mut enc3 = StreamEncryptorV3::new(master_key, shift).unwrap();
    let frame0 = enc3.encrypt_chunk(&plain_3[..chunk_size], false).unwrap();
    let frame1 = enc3
        .encrypt_chunk(&plain_3[chunk_size..chunk_size * 2], false)
        .unwrap();
    let frame2 = enc3
        .encrypt_chunk(&plain_3[chunk_size * 2..], true)
        .unwrap();

    // 2a. Truncated after non-final frame1 (missing final frame2 with is_final == 1) -> MUST FAIL
    let mut truncated_wire = Vec::new();
    truncated_wire.extend_from_slice(&frame0);
    truncated_wire.extend_from_slice(&frame1);
    let mut sink = Vec::new();
    assert!(
        decrypt_v3_reader_to_writer(
            std::io::Cursor::new(&truncated_wire),
            &mut sink,
            master_key,
            None,
            None,
        )
        .is_err(),
        "Truncated stream missing is_final == 1 frame must fail authentication"
    );

    // 2b. Reordered frames (frame0 || frame2 || frame1) -> MUST FAIL
    let mut reordered_wire = Vec::new();
    reordered_wire.extend_from_slice(&frame0);
    reordered_wire.extend_from_slice(&frame2);
    reordered_wire.extend_from_slice(&frame1);
    sink.clear();
    assert!(
        decrypt_v3_reader_to_writer(
            std::io::Cursor::new(&reordered_wire),
            &mut sink,
            master_key,
            None,
            None,
        )
        .is_err(),
        "Reordered STREAM chunks must fail authentication"
    );

    // 2c. Appended trailing bytes after final frame2 -> MUST FAIL
    let mut appended_wire = Vec::new();
    appended_wire.extend_from_slice(&frame0);
    appended_wire.extend_from_slice(&frame1);
    appended_wire.extend_from_slice(&frame2);
    appended_wire.extend_from_slice(&frame1);
    sink.clear();
    assert!(
        decrypt_v3_reader_to_writer(
            std::io::Cursor::new(&appended_wire),
            &mut sink,
            master_key,
            None,
            None,
        )
        .is_err(),
        "Appended bytes after is_final == 1 frame must fail authentication"
    );

    // 3. Default 8 MiB chunk_shift = 23 multi-chunk (> 8 MiB) round-trip
    let multi_8mib_len = STREAM_CHUNK_PLAIN_LEN + 4096;
    let multi_8mib_plain: Vec<u8> = (0..multi_8mib_len).map(|i| (i & 0xFF) as u8).collect();
    let mut big_payload = S3nomiPayload::new(multi_8mib_plain.clone());
    big_payload.encrypt_envelope_with_key(master_key).unwrap();
    assert_eq!(
        big_payload.len(),
        ENVELOPE_HEADER_LEN + multi_8mib_len + 2 * ENVELOPE_TAG_LEN
    );
    big_payload.decrypt_envelope_with_key(master_key).unwrap();
    assert_eq!(big_payload.into_bytes(), multi_8mib_plain);
}

#[test]
fn test_max_buffer_bytes_and_from_bytes_checked_enforces_cap() {
    assert_eq!(S3nomiPayload::max_buffer_bytes(), MAX_PAYLOAD_BUFFER_BYTES);
    assert_eq!(S3nomiPayload::max_buffer_bytes(), 64 * 1024 * 1024);

    let ok_payload = S3nomiPayload::from_bytes_checked(b"hello studio".to_vec())
        .expect("sub-64 MiB byte slice must succeed");
    assert_eq!(ok_payload.len(), 12);
    assert!(!ok_payload.is_encrypted());
    assert!(!ok_payload.is_envelope_encrypted());

    let over_cap = vec![0xABu8; MAX_PAYLOAD_BUFFER_BYTES + 1];
    let err = S3nomiPayload::from_bytes_checked(over_cap)
        .expect_err("allocations exceeding 64 MiB must be rejected");
    assert!(
        err.contains("exceeds maximum permitted allocation of 64 MB"),
        "unexpected error message: {err}"
    );
}

#[cfg(unix)]
#[test]
fn test_open_verified_regular_file_darwin_ssv_root_symlinks_and_deep_symlink_rejection() {
    use std::io::Read;
    use std::os::unix::fs::symlink;

    /// Recursively normalizes every directory under `root` to `0o755` (`32.7`): under
    /// `umask 0000` runners, `create_dir_all` produces `0777` non-sticky directories that
    /// `is_world_writable_non_sticky` rightly rejects, so synthetic `fs_root` trees must
    /// explicitly pin safe modes to pass deterministically.
    fn set_dir_tree_mode_0755(root: &std::path::Path) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let meta = entry.metadata()?; // lstat-based: does not follow symlinks
            if meta.is_dir() && !meta.file_type().is_symlink() {
                set_dir_tree_mode_0755(&entry.path())?;
            }
        }
        Ok(())
    }

    let sandbox = crate::test_support::TempTestDir::new("darwin_ssv_read");
    std::fs::create_dir_all(sandbox.join(
        "private/var/mobile/Containers/Data/Application/UUID-1/tmp/flutter_file_picker/pick-1",
    ))
    .expect("create simulated iOS private/var container");
    std::fs::create_dir_all(sandbox.join("private/tmp/Drops/2026"))
        .expect("create simulated macOS private/tmp Drops dir");
    std::fs::create_dir_all(sandbox.join("outside_secret")).expect("create outside dir");
    set_dir_tree_mode_0755(sandbox.path()).expect("pin 0755 modes on synthetic Darwin SSV root");

    symlink("private/var", sandbox.join("var")).expect("create /var -> private/var SSV symlink");
    symlink("private/tmp", sandbox.join("tmp")).expect("create /tmp -> private/tmp SSV symlink");

    // 1. iOS `flutter_file_picker` path under `/var/...` opens cleanly after SSV root normalization
    let ios_real_file = sandbox
        .join("private/var/mobile/Containers/Data/Application/UUID-1/tmp/flutter_file_picker/pick-1/report.bin");
    let ios_bytes = b"iOS picked Payload Studio file bytes";
    std::fs::write(&ios_real_file, ios_bytes).expect("write simulated iOS file");

    let ios_ssv_path = sandbox.join(
        "var/mobile/Containers/Data/Application/UUID-1/tmp/flutter_file_picker/pick-1/report.bin",
    );
    let (mut opened_ios, ios_len) =
        crate::fs_security::open_verified_regular_file_read_with_darwin_root(
            &ios_ssv_path.to_string_lossy(),
            MAX_PAYLOAD_BUFFER_BYTES as u64,
            Some(sandbox.path()),
        )
        .expect("verified Darwin SSV /var -> private/var root symlink must be accepted");
    assert_eq!(ios_len, ios_bytes.len() as u64);
    let mut read_back = Vec::new();
    opened_ios.read_to_end(&mut read_back).unwrap();
    assert_eq!(read_back, ios_bytes);

    // 2. macOS `/tmp/Drops/...` path opens cleanly after SSV root normalization
    let mac_real_file = sandbox.join("private/tmp/Drops/2026/attachment.txt");
    std::fs::write(&mac_real_file, b"macOS promised drop").unwrap();
    let mac_ssv_path = sandbox.join("tmp/Drops/2026/attachment.txt");
    let (_, mac_len) = crate::fs_security::open_verified_regular_file_read_with_darwin_root(
        &mac_ssv_path.to_string_lossy(),
        MAX_PAYLOAD_BUFFER_BYTES as u64,
        Some(sandbox.path()),
    )
    .expect("verified Darwin SSV /tmp -> private/tmp root symlink must be accepted");
    assert_eq!(mac_len, b"macOS promised drop".len() as u64);

    // 3. Deeper directory symlink or leaf file symlink under `/var/...` MUST STILL BE REJECTED
    let victim = sandbox.join("outside_secret/passwd.txt");
    std::fs::write(&victim, b"TOP_SECRET_HOST_FILE").unwrap();
    symlink(
        sandbox.join("outside_secret"),
        sandbox.join("private/var/mobile/linked_escape_dir"),
    )
    .unwrap();
    symlink(&victim, sandbox.join("private/var/mobile/linked_file.txt")).unwrap();

    let deep_dir_err = crate::fs_security::open_verified_regular_file_read_with_darwin_root(
        &sandbox
            .join("var/mobile/linked_escape_dir/passwd.txt")
            .to_string_lossy(),
        MAX_PAYLOAD_BUFFER_BYTES as u64,
        Some(sandbox.path()),
    )
    .expect_err("deeper directory symlink under /var must be rejected");
    assert!(deep_dir_err.contains("symlink"), "got: {deep_dir_err}");

    let leaf_link_err = crate::fs_security::open_verified_regular_file_read_with_darwin_root(
        &sandbox.join("var/mobile/linked_file.txt").to_string_lossy(),
        MAX_PAYLOAD_BUFFER_BYTES as u64,
        Some(sandbox.path()),
    )
    .expect_err("leaf file symlink under /var must be rejected");
    assert!(leaf_link_err.contains("symlink"), "got: {leaf_link_err}");

    // 4. Tampered top-level `/etc` symlink pointing outside `private/etc` MUST BE REJECTED
    symlink(sandbox.join("outside_secret"), sandbox.join("etc")).unwrap();
    let tampered_root_err = crate::fs_security::open_verified_regular_file_read_with_darwin_root(
        &sandbox.join("etc/passwd.txt").to_string_lossy(),
        MAX_PAYLOAD_BUFFER_BYTES as u64,
        Some(sandbox.path()),
    )
    .expect_err("tampered top-level symlink not pointing to private/<seg> must be rejected");
    assert!(
        tampered_root_err.contains("symlink"),
        "got: {tampered_root_err}"
    );
}

fn resolve_s3nomi_root_from_rust_manifest(
    override_val: Option<&str>,
    rust_manifest_dir: &std::path::Path,
) -> std::path::PathBuf {
    override_val
        .filter(|s| !s.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| rust_manifest_dir.join("../../s3nomi"))
}

#[test]
fn test_resolve_s3nomi_root_from_rust_manifest_honors_override() {
    let manifest_dir = std::path::Path::new("/workspace/rust");
    assert_eq!(
        resolve_s3nomi_root_from_rust_manifest(None, manifest_dir),
        manifest_dir.join("../../s3nomi")
    );
    assert_eq!(
        resolve_s3nomi_root_from_rust_manifest(Some(""), manifest_dir),
        manifest_dir.join("../../s3nomi")
    );
    assert_eq!(
        resolve_s3nomi_root_from_rust_manifest(Some("  \n"), manifest_dir),
        manifest_dir.join("../../s3nomi")
    );
    assert_eq!(
        resolve_s3nomi_root_from_rust_manifest(Some("/nonexistent/s3nomi"), manifest_dir),
        std::path::PathBuf::from("/nonexistent/s3nomi")
    );
}

#[test]
fn test_s3nomi_inspection_fallback_sources_stay_synced_under_bare_cargo_test() {
    use std::collections::BTreeMap;
    use std::path::Path;

    fn collect_rs_tree(dir: &Path, base: &Path, out: &mut BTreeMap<String, String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_tree(&path, base, out);
            } else if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, std::fs::read_to_string(&path).unwrap());
            }
        }
    }

    let rust_manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fallback_root = rust_manifest_dir.join("s3nomi_inspection/fallback");

    assert!(
        !fallback_root.join("inspection.rs").exists(),
        "legacy single-file s3nomi_inspection/fallback/inspection.rs must not coexist with fallback/inspection/"
    );
    assert!(
        fallback_root.join("inspection/mod.rs").is_file(),
        "committed s3nomi_inspection/fallback/inspection/mod.rs must exist for standalone builds"
    );
    assert!(
        fallback_root.join("mimetype/mime.rs").is_file(),
        "committed s3nomi_inspection/fallback/mimetype/mime.rs must exist for standalone builds"
    );

    // Cross-repo drift assertions run only when explicitly opted in (e.g. via
    // `S3NOMI_VERIFY_UPSTREAM_SYNC=1` or `./tool/sync_inspection_fallback.sh --check`)
    // so bare `cargo test` remains 100% hermetic even when `../s3nomi` exists on disk (`42.4`).
    let verify_upstream = std::env::var("S3NOMI_VERIFY_UPSTREAM_SYNC")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
    if !verify_upstream {
        return;
    }

    let s3nomi_root = resolve_s3nomi_root_from_rust_manifest(
        std::env::var("S3NOMI_DIR").ok().as_deref(),
        rust_manifest_dir,
    );

    let live_inspection = s3nomi_root.join("src/gateway/inspection");
    let fallback_inspection = fallback_root.join("inspection");
    if live_inspection.is_dir() {
        let mut live_files = BTreeMap::new();
        let mut fallback_files = BTreeMap::new();
        collect_rs_tree(&live_inspection, &live_inspection, &mut live_files);
        collect_rs_tree(
            &fallback_inspection,
            &fallback_inspection,
            &mut fallback_files,
        );
        assert_eq!(
            live_files.keys().collect::<Vec<_>>(),
            fallback_files.keys().collect::<Vec<_>>(),
            "s3nomi_inspection/fallback/inspection file list drifted from {}/src/gateway/inspection \
             (run ./tool/sync_inspection_fallback.sh)",
            s3nomi_root.display()
        );
        for (rel, live_src) in &live_files {
            assert_eq!(
                live_src, &fallback_files[rel],
                "s3nomi_inspection/fallback/inspection/{rel} drifted from {}/src/gateway/inspection/{rel} \
                 (run ./tool/sync_inspection_fallback.sh)",
                s3nomi_root.display()
            );
        }
    }

    let live_mimetype = s3nomi_root.join("patches/mimetype/src");
    let fallback_mimetype = fallback_root.join("mimetype");
    if live_mimetype.is_dir() {
        let mut live_files = BTreeMap::new();
        let mut fallback_files = BTreeMap::new();
        collect_rs_tree(&live_mimetype, &live_mimetype, &mut live_files);
        collect_rs_tree(&fallback_mimetype, &fallback_mimetype, &mut fallback_files);
        assert_eq!(
            live_files.keys().collect::<Vec<_>>(),
            fallback_files.keys().collect::<Vec<_>>(),
            "s3nomi_inspection/fallback/mimetype file list drifted from {}/patches/mimetype/src \
             (run ./tool/sync_inspection_fallback.sh)",
            s3nomi_root.display()
        );
        for (rel, live_src) in &live_files {
            assert_eq!(
                live_src, &fallback_files[rel],
                "s3nomi_inspection/fallback/mimetype/{rel} drifted from {}/patches/mimetype/src/{rel} \
                 (run ./tool/sync_inspection_fallback.sh)",
                s3nomi_root.display()
            );
        }
    }
}

/// `32.13`: `encrypt_chacha20` must grow the tag space via zeroizing relocation instead of a
/// direct `try_reserve` on the non-empty plaintext `Zeroizing<Vec<u8>>`. A payload built with
/// EXACT capacity (no spare) forces the relocation path; the roundtrip must stay byte-correct
/// and the `encrypted` flag must only flip after the seal fully succeeds.
#[test]
fn test_encrypt_chacha20_zeroizing_relocation_roundtrip() {
    let plaintext: Vec<u8> = (0..9000usize)
        .map(|i| ((i.wrapping_mul(197).wrapping_add(31)) & 0xFF) as u8)
        .collect();
    let mut payload = S3nomiPayload::new({
        let mut v = Vec::with_capacity(plaintext.len());
        v.extend_from_slice(&plaintext);
        v
    });
    // Exact-capacity buffer: the 16-byte tag reservation MUST relocate (zeroizing the old block).
    assert_eq!(payload.data.capacity(), plaintext.len());

    let key = [0x31u8; 32];
    let nonce = [0x07u8; 12];
    payload
        .encrypt_chacha20(key, nonce)
        .expect("relocating seal");
    assert!(payload.data.capacity() >= plaintext.len() + ENVELOPE_TAG_LEN);
    assert_eq!(payload.len(), plaintext.len() + ENVELOPE_TAG_LEN);
    assert_ne!(&payload.data[..plaintext.len()], plaintext.as_slice());

    payload.decrypt_chacha20(key, nonce).expect("decrypt");
    assert_eq!(payload.into_bytes(), plaintext);
}

#[test]
fn test_full_stream_tail_entropy_scanner_rejects_two_mib_hollow_ciphertext_sandwich() {
    // 43.1: High-entropy leading 512 KiB passes the old 256 KiB-only preflight, but an
    // unencrypted low-entropy interior block (and trailing plaintext) must be rejected locally
    // by `S3nomiPayload::is_entropy_valid` before any network upload.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_random = |n: usize| -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push((state >> 24) as u8);
        }
        out
    };

    let pure_cipher = next_random(2 * 1024 * 1024);
    assert!(
        S3nomiPayload::new(pure_cipher.clone()).is_entropy_valid(),
        "2 MiB high-entropy ciphertext must pass full-stream preflight"
    );

    let mut hollow = pure_cipher;
    let hole_start = 1024 * 1024;
    hollow[hole_start..hole_start + 128 * 1024].fill(b'A');
    assert!(
        !S3nomiPayload::new(hollow).is_entropy_valid(),
        "2 MiB hollow ciphertext sandwich must be rejected locally by TailEntropyScanner"
    );
}

#[test]
fn test_tail_entropy_scanner_rejects_low_entropy_trailer_inside_first_256_kib() {
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    let mut buf = Vec::with_capacity(256 * 1024);
    for _ in 0..(256 * 1024) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        buf.push((state >> 24) as u8);
    }
    assert!(S3nomiPayload::new(buf.clone()).is_entropy_valid());
    // Replace the final 64 KiB block with plaintext while keeping aggregate 256 KiB entropy high.
    buf[192 * 1024..].fill(b'A');
    assert!(
        !S3nomiPayload::new(buf).is_entropy_valid(),
        "<= 256 KiB payload with a plaintext trailing 64 KiB block must be rejected locally"
    );
}
