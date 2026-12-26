use super::*;
use crate::crypto_v3::derive_master_key_from_vault_key;
use crate::errors::S3nomiErrorCode;

fn sample_claim_kit() -> ParsedRecoveryKitV1 {
    ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "alice-vault".to_string(),
        bucket: "family-archive".to_string(),
        access_key: "AKIA_KEYLESS_01".to_string(),
        secret_key: "SK_SECRET_KEYLESS_01".to_string(),
        vault_key: Some([0x4Du8; 32]),
        path_mode: ProfilePathMode::Siv,
    }
}

#[test]
fn test_kit_codec_claim_conn_rotate_json_token_qr_and_validation() {
    let claim = sample_claim_kit();
    let json_bytes = claim.to_canonical_json_bytes().expect("claim json");
    let json_str = std::str::from_utf8(&json_bytes).expect("utf8");
    assert!(json_str.contains(r#""v":1"#));
    assert!(json_str.contains(r#""m":"claim""#));
    assert!(json_str.contains(r#""pm":"siv""#));

    let parsed_json = ParsedRecoveryKitV1::parse_bytes(&json_bytes).expect("parse json");
    assert_eq!(parsed_json, claim);

    // Compact setup token and Claim QR URI roundtrip + checksum tamper rejection
    let token = claim.to_setup_token().expect("setup token");
    assert!(token.starts_with("s3nomi-kit-v1:"));
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&token).expect("parse token"),
        claim
    );

    let qr = claim.to_claim_qr_uri().expect("qr uri");
    assert!(is_opaque_qr_base32_token_shape(&qr));
    assert!(qr
        .bytes()
        .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')));
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&format!("  {}  ", qr.as_str())).expect("parse qr"),
        claim
    );
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&qr.to_ascii_lowercase()).expect("parse lowercase qr"),
        claim
    );

    // Legacy s3nomi://claim/v1# URI remains fully decodable for previously printed kits.
    let legacy_claim_uri = format!(
        "{}{}",
        KIT_QR_URI_PREFIX_V1,
        token
            .strip_prefix(KIT_TOKEN_PREFIX_V1)
            .expect("setup token prefix")
    );
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&legacy_claim_uri).expect("parse legacy claim uri"),
        claim
    );

    // Flipping last char of token fails checksum verification
    let mut tampered_token = token.to_string();
    let last = tampered_token.pop().expect("non-empty");
    tampered_token.push(if last == 'A' { 'B' } else { 'A' });
    assert!(ParsedRecoveryKitV1::parse_str(&tampered_token).is_err());

    // Omitted "pm" is rejected (45.5: pm is required, no default fallback); explicit "pm" succeeds.
    let conn_no_pm = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice-vault","bkt":"my-bkt","ak":"AK1","sk":"SK1"}"#;
    assert!(
        ParsedRecoveryKitV1::parse_bytes(conn_no_pm).is_err(),
        "conn kit JSON without required pm field must be rejected"
    );
    let conn_json = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice-vault","bkt":"my-bkt","ak":"AK1","sk":"SK1","pm":"siv"}"#;
    let conn = ParsedRecoveryKitV1::parse_bytes(conn_json).expect("conn with explicit pm");
    assert_eq!(conn.mode, KitMode::Conn);
    assert_eq!(conn.path_mode, ProfilePathMode::Siv);
    assert!(conn.vault_key.is_none());

    let rotate_json = br#"{"v":1,"m":"rotate","ep":"https://s3.s3nomi.net","tid":"alice-vault","bkt":"","ak":"AK2","sk":"SK2","pm":"cleartext"}"#;
    let rotate = ParsedRecoveryKitV1::parse_bytes(rotate_json).expect("rotate empty bkt");
    assert_eq!(rotate.mode, KitMode::Rotate);
    assert_eq!(rotate.bucket, "");
    assert_eq!(rotate.path_mode, ProfilePathMode::Cleartext);
    let rotate_roundtrip = rotate.to_canonical_json_bytes().expect("rotate emit");
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(&rotate_roundtrip).expect("rotate reparse"),
        rotate
    );

    // Unknown field rejected
    let unknown_field = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","extra":1}"#;
    assert!(ParsedRecoveryKitV1::parse_bytes(unknown_field).is_err());

    // Claim without vk or all-zero vk rejected; conn/rotate with vk rejected
    let claim_no_vk = br#"{"v":1,"m":"claim","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","pm":"siv"}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(claim_no_vk)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    let zero_vk_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let claim_zero_vk = format!(
        r#"{{"v":1,"m":"claim","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","vk":"{zero_vk_b64}","pm":"siv"}}"#
    );
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(&claim_zero_vk)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    let conn_with_vk = br#"{"v":1,"m":"conn","ep":"https://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","vk":"TVqQAAMAAAAEAAAA//8AALgAAAAAAAAAQAAAAAAAAAA","pm":"siv"}"#;
    assert!(ParsedRecoveryKitV1::parse_bytes(conn_with_vk).is_err());

    // Insecure http endpoint & SSRF IP rejected
    let insecure = br#"{"v":1,"m":"conn","ep":"http://s3.s3nomi.net","tid":"alice","bkt":"b","ak":"a","sk":"s","pm":"siv"}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(insecure).unwrap_err().code,
        S3nomiErrorCode::InsecureEndpoint
    );
    let ssrf = br#"{"v":1,"m":"conn","ep":"https://169.254.169.254","tid":"alice","bkt":"b","ak":"a","sk":"s","pm":"siv"}"#;
    assert_eq!(
        ParsedRecoveryKitV1::parse_bytes(ssrf).unwrap_err().code,
        S3nomiErrorCode::InvalidEndpoint
    );

    // Control / bidi chars in ak/sk rejected
    let bidi_ak = "{\"v\":1,\"m\":\"conn\",\"ep\":\"https://s3.s3nomi.net\",\"tid\":\"alice\",\"bkt\":\"b\",\"ak\":\"AK\u{202e}1\",\"sk\":\"SK1\",\"pm\":\"siv\"}";
    assert_eq!(
        ParsedRecoveryKitV1::parse_str(bidi_ak).unwrap_err().code,
        S3nomiErrorCode::AuthFailed
    );

    // Redacted Debug never prints secrets
    let dbg = format!("{claim:?}");
    assert!(!dbg.contains("AKIA_KEYLESS_01"));
    assert!(!dbg.contains("SK_SECRET_KEYLESS_01"));
    assert!(dbg.contains("***REDACTED***"));
}

#[test]
fn test_local_profile_passphrase_guard_and_sealed_profile_anti_downgrade() {
    assert_eq!(
        validate_local_profile_passphrase("   ", false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    for weak in [
        "123456",
        "12345678901234",
        "Abc!12345",
        "aaaaaaaaaaaa",
        "abababababab",
    ] {
        assert_eq!(
            validate_local_profile_passphrase(weak, false)
                .unwrap_err()
                .code,
            S3nomiErrorCode::WeakLocalProfilePassphrase,
            "expected '{weak}' to fail strict local passphrase floor"
        );
    }
    assert!(
        !validate_local_profile_passphrase("CorrectHorseBatteryStaple!99", false)
            .expect("strong passphrase")
    );
    assert_eq!(
        validate_local_profile_passphrase("12345", true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::WeakLocalProfilePassphrase
    );
    assert!(validate_local_profile_passphrase("123456", true).expect("tablet pin warning"));
    assert!(
        !validate_local_profile_passphrase("CorrectHorseBatteryStaple!99", true)
            .expect("strong with tablet flag")
    );

    let vk = [0x33u8; 32];
    let tid = "alice-vault";
    let mk = derive_master_key_from_vault_key(&vk, tid).expect("master key");
    let payload = SealedProfilePayload {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: tid.to_string(),
        bucket: "family-archive".to_string(),
        access_key: "AKIA_SEAL".to_string(),
        secret_key: "SK_SEAL_SECRET".to_string(),
        vault_key: Some(vk),
        master_key: mk,
        path_mode: ProfilePathMode::Siv,
    };

    let pass_padded = "  CorrectHorseBatteryStaple!99  ";
    let pass_unpadded = "CorrectHorseBatteryStaple!99";
    let prf = [0x77u8; 32];

    let sealed_a = seal_profile_bytes(&payload, pass_padded, false, None, None).expect("seal A");
    let sealed_b = seal_profile_bytes(&payload, pass_padded, false, None, None).expect("seal B");
    assert_ne!(
        &sealed_a[..SEALED_PROFILE_HEADER_LEN],
        &sealed_b[..SEALED_PROFILE_HEADER_LEN],
        "fresh CSPRNG salt and nonce required per seal"
    );
    assert_eq!(&sealed_a[0..4], &SEALED_PROFILE_MAGIC);
    assert_eq!(sealed_a[4], SEALED_PROFILE_VERSION);
    assert_eq!(sealed_a[5], SEALED_PROFILE_KDF_ARGON2ID_64MIB);
    assert_eq!(
        u32::from_be_bytes([sealed_a[8], sealed_a[9], sealed_a[10], sealed_a[11]]),
        COMPILED_SECURITY_EPOCH
    );

    // Exact non-trimmed passphrase unseals cleanly; trimmed version fails AEAD
    let unsealed =
        unseal_profile_bytes(&sealed_a, pass_padded, tid, None, None).expect("unseal padded");
    assert_eq!(unsealed.payload, payload);
    assert_eq!(unsealed.sealed_epoch, COMPILED_SECURITY_EPOCH);
    assert!(!unsealed.used_prf_mix);

    assert_eq!(
        unseal_profile_bytes(&sealed_a, pass_unpadded, tid, None, None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );
    assert_eq!(
        unseal_profile_bytes(&sealed_a, pass_padded, "bob-vault", None, None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // Optional WebAuthn PRF mixing roundtrip and missing-PRF rejection
    let sealed_prf =
        seal_profile_bytes(&payload, pass_unpadded, false, Some(&prf), None).expect("seal prf");
    assert_eq!(
        unseal_profile_bytes(&sealed_prf, pass_unpadded, tid, None, None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    let unsealed_prf = unseal_profile_bytes(&sealed_prf, pass_unpadded, tid, Some(&prf), None)
        .expect("unseal prf");
    assert!(unsealed_prf.used_prf_mix);
    assert_eq!(unsealed_prf.payload, payload);

    // Anti-downgrade: sealed_epoch=2 rejected against binary compiled_epoch=1 before Argon2id
    let sealed_epoch2 =
        seal_profile_bytes_with_epoch(&payload, pass_unpadded, false, None, None, 2)
            .expect("seal epoch 2");
    assert_eq!(
        unseal_profile_bytes_with_epoch(&sealed_epoch2, pass_unpadded, tid, None, None, 1)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ProfileSecurityEpochDowngrade
    );

    // Tampering hdr[8..12] from 2 down to 1 fails closed via ChaCha20-Poly1305 AAD check
    let mut forged_header = sealed_epoch2.to_vec();
    forged_header[8..12].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(
        unseal_profile_bytes_with_epoch(&forged_header, pass_unpadded, tid, None, None, 1)
            .unwrap_err()
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );

    // min_allowed_security_epoch rejects older sealed epoch=1 when floor=2
    assert_eq!(
        unseal_profile_bytes_with_epoch(&sealed_a, pass_padded, tid, None, Some(2), 2)
            .unwrap_err()
            .code,
        S3nomiErrorCode::ProfileSecurityEpochDowngrade
    );

    // Visual fingerprint is deterministic and non-empty
    let fp1 = compute_vault_fingerprint(&mk);
    let fp2 = compute_vault_fingerprint(&mk);
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.split('-').count(), 3);
}

#[test]
fn opaque_claim_qr_hides_brand_url_and_json_fields_even_after_base32_decode() {
    let claim = sample_claim_kit();
    let qr = claim.to_claim_qr_uri().expect("claim qr");
    assert!(is_opaque_qr_base32_token_shape(&qr));
    assert!(qr
        .bytes()
        .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')));

    let lower_qr = qr.to_ascii_lowercase();
    for forbidden in ["s3nomi", "guardian", "claim", "vault", "safe", "://"] {
        assert!(
            !lower_qr.contains(forbidden),
            "emitted claim QR leaked {forbidden:?}"
        );
    }

    let decoded_raw = decode_rfc4648_base32_nopad_bounded_zeroizing(&qr, MAX_KIT_INPUT_BYTES)
        .expect("base32 decode");
    let decoded_lossy = String::from_utf8_lossy(&decoded_raw).to_ascii_lowercase();
    for forbidden in [
        "s3nomi",
        "guardian",
        "claim",
        "vault",
        "safe",
        "://",
        "https",
        "alice-vault",
        "family-archive",
        "akia_keyless_01",
        "sk_secret_keyless_01",
        "\"v\":",
        "\"m\":",
        "\"ep\":",
        "\"tid\":",
        "\"bkt\":",
        "\"ak\":",
        "\"sk\":",
        "\"vk\":",
        "\"pm\":",
    ] {
        assert!(
            !decoded_lossy.contains(forbidden),
            "Base32-decoded claim QR bytes leaked {forbidden:?}"
        );
    }

    // Distinct kits share zero prefix bytes due to synthetic-IV per-payload salt.
    let mut other = sample_claim_kit();
    other.vault_key = Some([0x5Eu8; 32]);
    let other_qr = other.to_claim_qr_uri().expect("other claim qr");
    assert_ne!(&qr[..8], &other_qr[..8]);

    // Flipping any Base32 character fails closed.
    let mut tampered = qr.to_string();
    let idx = tampered.len() / 2;
    let replacement = if tampered.as_bytes()[idx] == b'A' {
        'B'
    } else {
        'A'
    };
    tampered.replace_range(idx..idx + 1, &replacement.to_string());
    assert!(ParsedRecoveryKitV1::parse_str(&tampered).is_err());

    // Guardian-domain opaque QR token is rejected by claim kit parser.
    let json_bytes = claim.to_canonical_json_bytes().expect("claim json");
    let wrong_domain = encode_opaque_qr_base32(&json_bytes, OPAQUE_QR_GUARDIAN_DOMAIN);
    assert!(ParsedRecoveryKitV1::parse_str(&wrong_domain).is_err());
}
