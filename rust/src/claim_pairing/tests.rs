use super::*;
use crate::crypto_v3::{is_bip39_english_word, seal_v3_in_place};
use crate::errors::S3nomiErrorCode;
use crate::guardian_recovery::{
    mint_guardian_share_set, GuardianClaimPayloadV1, GuardianPathMode, QrCodeMatrix,
};
use crate::local_profile::{KitMode, ParsedRecoveryKitV1, ProfilePathMode};
use crate::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305};
use fips203::ml_kem_768;
use fips203::traits::{Encaps, KeyGen, SerDes};

fn sample_claim_kit(path_mode: ProfilePathMode) -> ParsedRecoveryKitV1 {
    ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-alpha".to_string(),
        bucket: "vault-bucket-01".to_string(),
        access_key: "S3NOMIAK123456".to_string(),
        secret_key: "S3NOMISK987654321".to_string(),
        vault_key: Some([0x42u8; 32]),
        path_mode,
    }
}

fn sample_rotate_kit(bucket: &str) -> ParsedRecoveryKitV1 {
    ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-alpha".to_string(),
        bucket: bucket.to_string(),
        access_key: "ROTATEDAK999".to_string(),
        secret_key: "ROTATEDSK888".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    }
}

fn generate_test_keypairs() -> (
    [u8; 32],
    [u8; 32],
    [u8; MLKEM768_DK_LEN],
    [u8; MLKEM768_EK_LEN],
) {
    let sk_raw = [0x37u8; 32];
    let sk = x25519_dalek::StaticSecret::from(sk_raw);
    let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed([0x11u8; 32], [0x22u8; 32]);
    (sk.to_bytes(), pk, dk.into_bytes(), ek.into_bytes())
}

#[test]
fn test_crockford_pair_code_12_normalization_and_rejections() {
    let norm = normalize_crockford_pair_code_12(" k7m4 - o9l2 - i8x3 \n")
        .expect("normalize valid 12-char code with O/I/L/lowercase/whitespace");
    assert_eq!(&norm.slot4, b"K7M4");
    assert_eq!(&norm.sas4, b"0912");
    assert_eq!(&norm.pin4, b"18X3");
    assert_eq!(norm.formatted, "K7M4-0912-18X3");

    let dbg = format!("{norm:?}");
    assert!(!dbg.contains("18X3"), "Debug must redact pin4: {dbg}");
    assert!(dbg.contains("***REDACTED***"));

    for bad in [
        "",
        "K7M4-9R2W-T8X",   // 11 chars
        "K7M4-9R2W-T8X3Z", // 13 chars
        "K7M4-9R2U-T8X3",  // 'U' forbidden in Crockford
        "K7M4-9R2u-T8X3",  // 'u' forbidden
        "K7M4-9R2!-T8X3",  // punctuation
        "K7M4-9R2_-T8X3",  // underscore
        "K7M4-9R2🔒-T8X3", // non-ASCII
    ] {
        let err = normalize_crockford_pair_code_12(bad).expect_err("must reject bad code");
        assert_eq!(err.code, S3nomiErrorCode::PairingCodeInvalid);
    }
}

#[test]
fn test_sas4_74b_and_xwing_1260b_transcript_exact_vectors_and_bit_flip_sensitivity() {
    let (app_sk, app_pk, app_dk, app_ek) = generate_test_keypairs();
    let slot4 = *b"K7M4";
    let pin4 = *b"T8X3";

    // Independent byte-exact 74 B SAS transcript calculation.
    let mut t74 = Vec::new();
    t74.extend_from_slice(&pin4);
    t74.push(b':');
    t74.extend_from_slice(&slot4);
    t74.push(b':');
    t74.extend_from_slice(&app_pk);
    t74.extend_from_slice(blake3::hash(&app_ek).as_bytes());
    assert_eq!(t74.len(), 74);
    let d = blake3::derive_key("s3nomi-pair-sas-v3", &t74);
    let expected_sas4 = [
        CROCKFORD32_ALPHABET[((d[0] >> 3) & 0x1F) as usize],
        CROCKFORD32_ALPHABET[(((d[0] << 2) | (d[1] >> 6)) & 0x1F) as usize],
        CROCKFORD32_ALPHABET[((d[1] >> 1) & 0x1F) as usize],
        CROCKFORD32_ALPHABET[(((d[1] << 4) | (d[2] >> 4)) & 0x1F) as usize],
    ];

    let sas4 = compute_pair_sas4(&pin4, &slot4, &app_pk, &app_ek);
    assert_eq!(sas4, expected_sas4);

    // Every 1-bit flip in pin4, slot4, app_pk, or app_ek must alter compute_pair_sas4.
    let mut bad_pin = pin4;
    bad_pin[0] ^= 0x01;
    assert_ne!(compute_pair_sas4(&bad_pin, &slot4, &app_pk, &app_ek), sas4);

    let mut bad_slot = slot4;
    bad_slot[3] ^= 0x01;
    assert_ne!(compute_pair_sas4(&pin4, &bad_slot, &app_pk, &app_ek), sas4);

    let mut bad_pk = app_pk;
    bad_pk[15] ^= 0x80;
    assert_ne!(compute_pair_sas4(&pin4, &slot4, &bad_pk, &app_ek), sas4);

    let mut bad_ek = app_ek;
    bad_ek[999] ^= 0x04;
    assert_ne!(compute_pair_sas4(&pin4, &slot4, &app_pk, &bad_ek), sas4);

    // Independent byte-exact 1,260 B X-Wing AEAD key transcript check.
    let ss_mlkem = [0xAAu8; 32];
    let ss_x25519 = [0xBBu8; 32];
    let ct = [0xCCu8; MLKEM768_CT_LEN];
    let sender_pk = [0xDDu8; 32];
    let mut t1260 = Vec::new();
    t1260.extend_from_slice(&ss_mlkem);
    t1260.extend_from_slice(&ss_x25519);
    t1260.extend_from_slice(&ct);
    t1260.extend_from_slice(&sender_pk);
    t1260.extend_from_slice(&app_pk);
    t1260.extend_from_slice(blake3::hash(&app_ek).as_bytes());
    t1260.extend_from_slice(&slot4);
    t1260.extend_from_slice(&sas4);
    t1260.extend_from_slice(&pin4);
    assert_eq!(t1260.len(), 1260);
    let expected_key = blake3::derive_key("s3nomi-pair-xwing-seal-v3", &t1260);
    let derived_key = derive_pair_xwing_aead_key(
        &ss_mlkem, &ss_x25519, &ct, &sender_pk, &app_pk, &app_ek, &slot4, &sas4, &pin4,
    );
    assert_eq!(*derived_key, expected_key);

    // Single-bit flip in any of the 9 inputs must change derived AEAD key.
    let mut flip_ss_kem = ss_mlkem;
    flip_ss_kem[0] ^= 1;
    assert_ne!(
        *derive_pair_xwing_aead_key(
            &flip_ss_kem,
            &ss_x25519,
            &ct,
            &sender_pk,
            &app_pk,
            &app_ek,
            &slot4,
            &sas4,
            &pin4
        ),
        expected_key
    );

    let mut flip_ct = ct;
    flip_ct[500] ^= 1;
    assert_ne!(
        *derive_pair_xwing_aead_key(
            &ss_mlkem, &ss_x25519, &flip_ct, &sender_pk, &app_pk, &app_ek, &slot4, &sas4, &pin4
        ),
        expected_key
    );

    // Full local seal/unseal roundtrip + wrong pin4 / honeypot / bit-flip rejection.
    let kit_json = sample_claim_kit(ProfilePathMode::Siv)
        .to_canonical_json_bytes()
        .expect("kit json");
    let sealed = seal_pair_envelope_local(&app_pk, &app_ek, &slot4, &sas4, &pin4, &kit_json)
        .expect("seal local");
    let ct_arr: [u8; MLKEM768_CT_LEN] = sealed.mlkem768_ct.as_slice().try_into().expect("ct len");
    let opened = unseal_pair_ciphertext_local(
        &app_sk,
        &app_pk,
        &app_dk,
        &app_ek,
        &slot4,
        &sas4,
        &pin4,
        &sealed.sender_x25519_pk,
        &ct_arr,
        &sealed.ciphertext,
    )
    .expect("unseal local");
    assert_eq!(opened.as_slice(), kit_json.as_slice());

    // Wrong sas4 aborts before encapsulation.
    let mut wrong_sas4 = sas4;
    wrong_sas4[0] = if wrong_sas4[0] == b'0' { b'1' } else { b'0' };
    let sas_err = seal_pair_envelope_local(&app_pk, &app_ek, &slot4, &wrong_sas4, &pin4, &kit_json)
        .expect_err("wrong sas4 must fail");
    assert_eq!(sas_err.code, S3nomiErrorCode::PairingSasMismatch);

    // Honeypot injection: attacker lacks real `pin4` (uses guessed `pin4`), seals directly under
    // real `(app_pk, app_ek, slot4, sas4)` + fake `pin4`; target device must reject with PairingSasMismatch.
    let honeypot_pin = *b"0000";
    assert_ne!(honeypot_pin, pin4);
    let attacker_sk = x25519_dalek::StaticSecret::from([0x77u8; 32]);
    let attacker_pk = x25519_dalek::PublicKey::from(&attacker_sk).to_bytes();
    let app_x_pk = x25519_dalek::PublicKey::from(app_pk);
    let ss_x_hp = attacker_sk.diffie_hellman(&app_x_pk).to_bytes();
    let app_kem_ek = ml_kem_768::EncapsKey::try_from_bytes(app_ek).expect("ek");
    let (ssk_hp, ct_hp) = app_kem_ek.encaps_from_seed(&[0x55u8; 32]);
    let ct_hp_bytes = ct_hp.into_bytes();
    let hp_key = derive_pair_xwing_aead_key(
        &ssk_hp.into_bytes(),
        &ss_x_hp,
        &ct_hp_bytes,
        &attacker_pk,
        &app_pk,
        &app_ek,
        &slot4,
        &sas4,
        &honeypot_pin,
    );
    let hp_cipher = ChaCha20Poly1305::new((&*hp_key).into());
    let mut hp_ct = b"{\"v\":1,\"m\":\"claim\",\"evil\":1}".to_vec();
    let hp_aad = build_pair_aead_aad(&slot4);
    let hp_tag = hp_cipher
        .encrypt_in_place_detached(
            chacha20poly1305::Nonce::from_slice(&[0u8; 12]),
            &hp_aad,
            &mut hp_ct,
        )
        .expect("hp seal");
    hp_ct.extend_from_slice(hp_tag.as_slice());

    let hp_err = unseal_pair_ciphertext_local(
        &app_sk,
        &app_pk,
        &app_dk,
        &app_ek,
        &slot4,
        &sas4,
        &pin4,
        &attacker_pk,
        &ct_hp_bytes,
        &hp_ct,
    )
    .expect_err("honeypot without real pin4 must fail");
    assert_eq!(hp_err.code, S3nomiErrorCode::PairingSasMismatch);

    // 1-bit flip in ciphertext tag or body rejected with PairingSasMismatch.
    let mut tampered_ct = sealed.ciphertext.clone();
    tampered_ct[0] ^= 0x01;
    let err = unseal_pair_ciphertext_local(
        &app_sk,
        &app_pk,
        &app_dk,
        &app_ek,
        &slot4,
        &sas4,
        &pin4,
        &sealed.sender_x25519_pk,
        &ct_arr,
        &tampered_ct,
    )
    .expect_err("tampered ciphertext must fail");
    assert_eq!(err.code, S3nomiErrorCode::PairingSasMismatch);

    // 1-bit flip in slot4 AAD rejected with PairingSasMismatch.
    let err_slot = unseal_pair_ciphertext_local(
        &app_sk,
        &app_pk,
        &app_dk,
        &app_ek,
        &bad_slot,
        &sas4,
        &pin4,
        &sealed.sender_x25519_pk,
        &ct_arr,
        &sealed.ciphertext,
    )
    .expect_err("wrong slot4 must fail");
    assert_eq!(err_slot.code, S3nomiErrorCode::PairingSasMismatch);
}

#[test]
fn test_rejects_all_low_order_x25519_points_and_non_canonical_mlkem768_keys() {
    let (app_sk, app_pk, app_dk, app_ek) = generate_test_keypairs();
    let slot4 = *b"K7M4";
    let pin4 = *b"T8X3";
    let sas4 = compute_pair_sas4(&pin4, &slot4, &app_pk, &app_ek);

    // 1. All 7 canonical/non-canonical small-order points + bit-255-flipped variants (covering all 8+ Curve25519 low-order encodings).
    let low_order_points: [[u8; 32]; 8] = [
        [0u8; 32],
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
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
        // Bit-255-set variant of order-1 encoding (`0x80` on byte 31).
        [
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0x80,
        ],
    ];

    for low in low_order_points {
        assert!(validate_x25519_public_key(&low).is_err());
        let mut with_hi = low;
        with_hi[31] |= 0x80;
        assert!(validate_x25519_public_key(&with_hi).is_err());

        let low_sas4 = compute_pair_sas4(&pin4, &slot4, &low, &app_ek);
        assert!(seal_pair_envelope_local(&low, &app_ek, &slot4, &low_sas4, &pin4, b"{}").is_err());
        let dummy_ct = [0u8; MLKEM768_CT_LEN];
        let dummy_cipher = [0u8; 32];
        assert_eq!(
            unseal_pair_ciphertext_local(
                &app_sk,
                &app_pk,
                &app_dk,
                &app_ek,
                &slot4,
                &sas4,
                &pin4,
                &low,
                &dummy_ct,
                &dummy_cipher,
            )
            .expect_err("low-order sender key must fail")
            .code,
            S3nomiErrorCode::PairingSasMismatch
        );
    }

    // 2. Non-canonical FIPS 203 §7.2 ML-KEM-768 encapsulation key (`coeff == 3329` and `4095`).
    let mut bad_ek_3329 = app_ek;
    // Little-endian 12-bit coefficient 0 = 3329 = 0xD01 (`byte0 = 0x01`, `byte1[3:0] = 0x0D`).
    bad_ek_3329[0] = 0x01;
    bad_ek_3329[1] = (bad_ek_3329[1] & 0xF0) | 0x0D;
    assert!(validate_mlkem768_encaps_key(&bad_ek_3329).is_err());
    let bad_sas4 = compute_pair_sas4(&pin4, &slot4, &app_pk, &bad_ek_3329);
    assert!(
        seal_pair_envelope_local(&app_pk, &bad_ek_3329, &slot4, &bad_sas4, &pin4, b"{}").is_err()
    );

    let mut bad_ek_4095 = app_ek;
    bad_ek_4095[384] = 0xFF;
    bad_ek_4095[385] |= 0x0F;
    assert!(validate_mlkem768_encaps_key(&bad_ek_4095).is_err());
}

#[test]
fn test_shared_envelope_codec_and_visual_vault_build_fingerprint() {
    // 1. Recovery kit modes ("claim", "conn", "rotate") and "pm" path_mode preservation.
    let claim_clear = sample_claim_kit(ProfilePathMode::Cleartext);
    let qr_uri = claim_clear.to_claim_qr_uri().expect("qr uri");
    let parsed_claim = ParsedClaimOrPairingPayloadV1::parse_str(&qr_uri).expect("parse claim");
    assert_eq!(
        parsed_claim,
        ParsedClaimOrPairingPayloadV1::RecoveryKit(claim_clear.clone())
    );

    // Omitted "pm" is rejected (45.5: pm is required, no default fallback).
    let json_no_pm = r#"{"v":1,"m":"claim","ep":"https://s3.s3nomi.net","tid":"tenant-alpha","bkt":"vault-01","ak":"AK1","sk":"SK1","vk":"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI"}"#;
    assert!(
        ParsedClaimOrPairingPayloadV1::parse_str(json_no_pm).is_err(),
        "claim kit JSON without required pm field must be rejected"
    );

    // Rotate kit allows empty bucket and forbids vk.
    let rotate = sample_rotate_kit("");
    let rotate_token = rotate.to_setup_token().expect("rotate token");
    let parsed_rotate =
        ParsedClaimOrPairingPayloadV1::parse_str(&rotate_token).expect("parse rotate");
    assert_eq!(
        parsed_rotate,
        ParsedClaimOrPairingPayloadV1::RecoveryKit(rotate)
    );

    // 2. Guardian share envelope ("m": "guardian_share") with optional sealed S3N\x03 manifest.
    let claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-alpha".to_string(),
        bucket: "vault-bucket-01".to_string(),
        access_key: "S3NOMIAK123456".to_string(),
        secret_key: "S3NOMISK987654321".to_string(),
        vault_key: [0x42u8; 32],
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&claim, 2, 3).expect("mint guardian shares");
    let mut sealed_manifest = b"manifest-ndjson-sample".to_vec();
    seal_v3_in_place(&mut sealed_manifest, [0x7Au8; 32]).expect("seal manifest v3");

    let g_env = ParsedClaimOrPairingPayloadV1::from_guardian_share(
        &minted.shares[0],
        Some(&sealed_manifest),
    )
    .expect("construct guardian share envelope");
    let g_json = g_env
        .to_canonical_json_bytes()
        .expect("serialize guardian env");
    let g_parsed = ParsedClaimOrPairingPayloadV1::parse_bytes(&g_json).expect("parse guardian env");
    assert_eq!(g_parsed, g_env);
    let dbg = format!("{g_parsed:?}");
    assert!(!dbg.contains("S3NOMIAK123456"));
    assert!(!dbg.contains("S3NOMISK987654321"));

    // Reject tampered share_mac, non-S3N\x03 manifest, and unknown fields in guardian_share envelope.
    let share_b64 = encode_base64url_nopad(&minted.shares[0].wire).expect("b64");
    let unknown_field_json = format!(
        r#"{{"v":1,"m":"guardian_share","share_b64":"{}","evil":1}}"#,
        *share_b64
    );
    assert!(ParsedClaimOrPairingPayloadV1::parse_str(&unknown_field_json).is_err());

    let bad_manifest_b64 = encode_base64url_nopad(b"NOT_S3N_V3_PAYLOAD_DATA").expect("b64");
    let bad_manifest_json = format!(
        r#"{{"v":1,"m":"guardian_share","share_b64":"{}","manifest_b64":"{}"}}"#,
        *share_b64, *bad_manifest_b64
    );
    assert!(ParsedClaimOrPairingPayloadV1::parse_str(&bad_manifest_json).is_err());

    let mut bad_wire = minted.shares[0].wire.clone();
    bad_wire[25] ^= 0x01;
    let bad_share_b64 = encode_base64url_nopad(&bad_wire).expect("b64");
    let bad_share_json = format!(
        r#"{{"v":1,"m":"guardian_share","share_b64":"{}"}}"#,
        *bad_share_b64
    );
    assert_eq!(
        ParsedClaimOrPairingPayloadV1::parse_str(&bad_share_json)
            .expect_err("tampered share_mac must fail")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    // 3. Deterministic 3-word Visual Vault & Binary Build Fingerprint.
    let mk = [0x12u8; 32];
    let vk = [0x34u8; 32];
    let fp1 =
        compute_visual_vault_build_fingerprint(&mk, Some(&vk), "tenant-alpha", "build-2026-1");
    let fp2 =
        compute_visual_vault_build_fingerprint(&mk, Some(&vk), "  tenant-alpha ", "build-2026-1 ");
    assert_eq!(fp1, fp2);
    let words: Vec<&str> = fp1.split('-').collect();
    assert_eq!(words.len(), 3);
    for w in &words {
        assert!(is_bip39_english_word(w), "word '{w}' must be BIP-39");
    }

    let fp_mk_only =
        compute_visual_vault_build_fingerprint(&mk, None, "tenant-alpha", "build-2026-1");
    let fp_other_tenant =
        compute_visual_vault_build_fingerprint(&mk, Some(&vk), "tenant-beta", "build-2026-1");
    let fp_other_build =
        compute_visual_vault_build_fingerprint(&mk, Some(&vk), "tenant-alpha", "build-2026-2");
    assert_ne!(fp1, fp_mk_only);
    assert_ne!(fp1, fp_other_tenant);
    assert_ne!(fp1, fp_other_build);
}

#[test]
fn test_qr_byte_and_alphanumeric_encode_decode_single_path_svg_and_extractor() {
    // 1. Compact Byte-mode `s3nomi://claim/v1#...` (Version <= 9, 8-bit byte count).
    let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
    let claim_uri = claim_kit.to_claim_qr_uri().expect("claim uri");
    assert!(claim_uri
        .bytes()
        .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7')));
    assert!(claim_uri.len() < 400);

    let matrix_claim = encode_qr_matrix(&claim_uri).expect("encode compact claim QR");
    assert!(matrix_claim.version <= 12);
    let decoded_claim = decode_qr_matrix(&matrix_claim).expect("decode compact claim QR");
    assert_eq!(decoded_claim.as_str(), claim_uri.as_str());

    // 2. Large Alphanumeric payload (> 480 chars -> Version >= 10, 11-bit char count).
    let long_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://gateway-with-longer-domain-name.example.org".to_string(),
        tenant: "tenant-enterprise-department-001".to_string(),
        bucket: "bucket-archive-production-001".to_string(),
        access_key: "AKIAEXAMPLEREVOKABLEACCESSKEY00001".to_string(),
        secret_key: "SecretKeyExampleMaterialLongEnoughToCrossQrVersion10Threshold001".to_string(),
        vault_key: Some([0x99u8; 32]),
        path_mode: ProfilePathMode::Cleartext,
    };
    let long_uri = long_kit.to_claim_qr_uri().expect("long claim uri");
    assert!(long_uri.len() > 480);
    let matrix_long = encode_qr_matrix(&long_uri).expect("encode v10+ alphanum QR");
    assert!(matrix_long.version >= 10);
    let decoded_long = decode_qr_matrix(&matrix_long).expect("decode v10+ alphanum QR");
    assert_eq!(decoded_long.as_str(), long_uri.as_str());

    // 3. Alphanumeric Guardian QR URI roundtrip (V1..=9 and V10..=20).
    let g_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-alpha".to_string(),
        bucket: "vault-bucket-01".to_string(),
        access_key: "S3NOMIAK123456".to_string(),
        secret_key: "S3NOMISK987654321".to_string(),
        vault_key: [0x42u8; 32],
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&g_claim, 2, 3).expect("mint");
    let matrix_guard = encode_qr_matrix(&minted.shares[0].qr_uri).expect("encode guardian QR");
    let decoded_guard = decode_qr_matrix(&matrix_guard).expect("decode guardian QR");
    assert_eq!(decoded_guard.as_str(), minted.shares[0].qr_uri);

    // 4. UTF-8 arbitrary bytes in Byte mode.
    let utf8_sample = "s3nomi-utf8-🔒-αβγ-2026";
    let matrix_utf8 = encode_qr_byte_m(utf8_sample.as_bytes()).expect("encode utf8");
    assert_eq!(
        decode_qr_matrix(&matrix_utf8)
            .expect("decode utf8")
            .as_str(),
        utf8_sample
    );

    // 5. WCAG 2.1 AAA Single-<path> inline SVG rendering & extraction.
    let default_svg = render_claim_qr_svg(&claim_uri, "").expect("render default svg");
    assert!(default_svg.contains(r#"aria-label="QR Code""#));
    let default_svg_without_ns = default_svg
        .replace(r#"xmlns="http://www.w3.org/2000/svg""#, "")
        .to_ascii_lowercase();
    for term in ["s3nomi", "guardian", "claim", "vault", "safe", "://"] {
        assert!(
            !default_svg_without_ns.contains(term),
            "default rendered QR SVG leaked {term:?}"
        );
    }

    let svg = render_claim_qr_svg(&claim_uri, "Device Claim <QR>").expect("render svg");
    assert!(svg.contains(r##"fill="#000000""##));
    assert!(svg.contains(r##"fill="#ffffff""##));
    assert!(svg.contains(r#"role="img""#));
    assert!(svg.contains(r#"aria-label="Device Claim &lt;QR&gt;""#));
    assert_eq!(svg.matches("<path ").count(), 1);
    assert_eq!(svg.matches("<rect ").count(), 1); // Only the #ffffff background rect
    assert!(!svg.contains("s3nomi://claim/v1#"));

    // Extract directly from rendered single-<path> SVG geometry!
    let extracted_from_svg =
        extract_claim_or_guardian_qr_payload(&svg).expect("extract from rendered svg path");
    assert_eq!(extracted_from_svg.as_str(), claim_uri.as_str());

    // Extract from SVG `data-s3nomi-qr` attribute & camera scan strings.
    let svg_with_attr = format!(
        r#"<svg data-s3nomi-qr="{}" role="img" aria-label="QR"></svg>"#,
        *claim_uri
    );
    assert_eq!(
        extract_claim_or_guardian_qr_payload(&svg_with_attr)
            .expect("extract from data-s3nomi-qr")
            .as_str(),
        claim_uri.as_str()
    );
    let setup_token = claim_kit.to_setup_token().expect("setup token");
    assert_eq!(
        extract_claim_or_guardian_qr_payload(&format!("  {} \n", *setup_token))
            .expect("extract token")
            .as_str(),
        setup_token.as_str()
    );
    assert_eq!(
        extract_payload_from_qr_matrix(&matrix_guard)
            .expect("extract from guardian matrix")
            .as_str(),
        minted.shares[0].qr_uri
    );

    // 6. Single-module flip in data area is corrected by GF(2^8)[0x11D] Reed-Solomon.
    let mut single_flip = matrix_claim.clone();
    let data_bit_idx = (single_flip.size - 1) * single_flip.size + (single_flip.size - 1);
    single_flip.modules[data_bit_idx] = !single_flip.modules[data_bit_idx];
    assert_eq!(
        decode_qr_matrix(&single_flip)
            .expect("single data module flip must be corrected by Reed-Solomon")
            .as_str(),
        claim_uri.as_str()
    );

    // 7. Single-module flip in function area is tolerated (<= 12% mismatch); massive corruption fails.
    let mut single_fn = matrix_claim.clone();
    single_fn.modules[0] = !single_fn.modules[0];
    assert_eq!(
        decode_qr_matrix(&single_fn)
            .expect("single function module flip must be tolerated")
            .as_str(),
        claim_uri.as_str()
    );
    let mut heavily_corrupted_fn = matrix_claim.clone();
    for r in 0..7 {
        for c in 0..7 {
            heavily_corrupted_fn.modules[r * heavily_corrupted_fn.size + c] =
                !heavily_corrupted_fn.modules[r * heavily_corrupted_fn.size + c];
        }
    }
    for r in 0..7 {
        for c in (heavily_corrupted_fn.size - 7)..heavily_corrupted_fn.size {
            heavily_corrupted_fn.modules[r * heavily_corrupted_fn.size + c] =
                !heavily_corrupted_fn.modules[r * heavily_corrupted_fn.size + c];
        }
    }
    assert!(decode_qr_matrix(&heavily_corrupted_fn).is_err());
}

#[test]
fn dense_claim_and_guardian_qrs_recover_multi_byte_rs_corruption_and_glare_patches() {
    use crate::guardian_recovery::qr_sheet::{build_qr_function_skeleton, QR_ECC_M_SPECS};

    // Build realistic dense Version 14-18 `s3nomi://claim/v1#...` payloads (`m: claim` & `m: conn`)
    // plus a Guardian share QR.
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3-eu-west-primary-gateway-01.s3nomi.example:8443".to_string(),
        tenant: "family-archive-production-tenant-north".to_string(),
        bucket: "encrypted-family-vault-bucket-2026".to_string(),
        access_key: "S3NOMIAK_DENSE_CLAIM_KEY_0123456789ABCDEF".to_string(),
        secret_key: "S3NOMISK_DENSE_CLAIM_SECRET_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".to_string(),
        vault_key: Some([0x7Eu8; 32]),
        path_mode: ProfilePathMode::Siv,
    };
    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: "https://s3-us-east-primary-gateway-01.s3nomi.example:8443".to_string(),
        tenant: "enterprise-passphrase-tenant-with-long-id".to_string(),
        bucket: "passphrase-vault-bucket-production-01".to_string(),
        access_key: "S3NOMIAK_DENSE_CONN_KEY_9876543210FEDCBA".to_string(),
        secret_key: "S3NOMISK_DENSE_CONN_SECRET_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    let minted = mint_guardian_share_set(
        &GuardianClaimPayloadV1 {
            endpoint: "https://s3-eu-west.s3nomi.example".to_string(),
            tenant: "guardian-dense-tenant-01".to_string(),
            bucket: "guardian-dense-bucket-01".to_string(),
            access_key: "GUARDIAN_AK_DENSE_999".to_string(),
            secret_key: "GUARDIAN_SK_DENSE_888_EXTRA_LONG".to_string(),
            vault_key: [0xA5u8; 32],
            keyless_vault_key: None,
            path_mode: GuardianPathMode::Siv,
        },
        2,
        3,
    )
    .expect("mint dense guardian set");

    let claim_uri = claim_kit.to_claim_qr_uri().expect("claim uri");
    let conn_uri = conn_kit.to_claim_qr_uri().expect("conn uri");

    for (label, uri) in [
        ("claim", claim_uri.as_str()),
        ("conn", conn_uri.as_str()),
        ("guardian", minted.shares[0].qr_uri.as_str()),
    ] {
        let matrix = encode_qr_matrix(uri).expect("encode dense qr");
        assert!(
            matrix.version >= 8,
            "{label} QR expected dense version >= 8, got V{}",
            matrix.version
        );
        let spec = QR_ECC_M_SPECS[usize::from(matrix.version) - 1];
        let (_, _, is_func) = build_qr_function_skeleton(spec);

        // Corrupt 8 distinct interleaved codeword bytes (all within RS correction bound) in data area.
        let mut cw_corrupted = matrix.clone();
        let mut flips = 0usize;
        let size = cw_corrupted.size;
        let mut col_is_right = size as isize - 1;
        let mut going_up = true;
        let mut bit_idx = 0usize;
        let total_bits = spec.total_codewords * 8;
        let mut corrupted_byte_indices = Vec::new();
        while col_is_right > 0 {
            if col_is_right == 6 {
                col_is_right -= 1;
            }
            for step in 0..size {
                let row = if going_up { size - 1 - step } else { step };
                for dc in 0..=1usize {
                    let col = (col_is_right - dc as isize) as usize;
                    if !is_func[row * size + col] && bit_idx < total_bits {
                        let byte_pos = bit_idx / 8;
                        let bit_in_byte = bit_idx % 8;
                        if byte_pos < 8 && bit_in_byte == 3 {
                            cw_corrupted.modules[row * size + col] =
                                !cw_corrupted.modules[row * size + col];
                            flips += 1;
                            corrupted_byte_indices.push(byte_pos);
                        }
                        bit_idx += 1;
                    }
                }
            }
            col_is_right -= 2;
            going_up = !going_up;
        }
        assert_eq!(flips, 8, "{label}: flipped 8 distinct bytes");
        assert_eq!(
            decode_qr_matrix(&cw_corrupted)
                .expect("RS must recover 8 corrupted bytes across blocks")
                .as_str(),
            uri
        );

        // Simulate a camera glare patch covering data + timing/alignment modules.
        let mut glared = matrix.clone();
        let pr0 = size / 2 - 2;
        let pc0 = 5; // overlaps vertical timing column 6 + surrounding data modules
        for r in pr0..(pr0 + 5) {
            for c in pc0..(pc0 + 4) {
                glared.modules[r * size + c] = false;
            }
        }
        assert_eq!(
            decode_qr_matrix(&glared)
                .expect("glare patch over data and timing column must recover")
                .as_str(),
            uri
        );

        // Verify live-frame decoding with glare patch survives full camera pipeline.
        let frame_dim = (size as u32) * 6 + 60;
        let frame = render_qr_matrix_to_synthetic_camera_frame(
            &glared,
            SyntheticCameraFrameOpts {
                frame_w: frame_dim,
                frame_h: frame_dim,
                scale: 5.5,
                angle_rad: 0.04,
                perspective_shear_x: 0.0,
                uneven_lighting: true,
                noise_amp: 6,
            },
        );
        let decoded = try_decode_qr_from_grayscale_frame(&frame, frame_dim, frame_dim)
            .expect("frame decode succeeds")
            .expect("glared dense QR decoded from frame");
        assert_eq!(decoded.as_str(), uri);
    }

    // Also explicitly verify Version 14-20 multi-byte error recovery per RS block (8 bytes per block).
    let long_claim = format!("{}{}", claim_uri.as_str(), "A".repeat(100));
    let v_dense = encode_qr_matrix(&long_claim).expect("encode dense V14+ claim");
    assert!(
        (14..=20).contains(&v_dense.version),
        "expected V14..=20 for padded claim URI, got V{}",
        v_dense.version
    );
    let spec = QR_ECC_M_SPECS[usize::from(v_dense.version) - 1];
    assert!(
        spec.ecc_per_block >= 20,
        "dense ECC-M block should correct >= 10 byte errors"
    );
    let (_, _, is_func) = build_qr_function_skeleton(spec);
    let mut corrupted = v_dense.clone();
    let size = corrupted.size;
    let total_blocks = spec.total_blocks();
    let target_bytes_to_corrupt = total_blocks * 8; // 8 corrupted bytes per RS block
    let mut col_is_right = size as isize - 1;
    let mut going_up = true;
    let mut bit_idx = 0usize;
    let total_bits = spec.total_codewords * 8;
    let mut corrupted_count = 0usize;
    while col_is_right > 0 {
        if col_is_right == 6 {
            col_is_right -= 1;
        }
        for step in 0..size {
            let row = if going_up { size - 1 - step } else { step };
            for dc in 0..=1usize {
                let col = (col_is_right - dc as isize) as usize;
                if !is_func[row * size + col] && bit_idx < total_bits {
                    let byte_pos = bit_idx / 8;
                    if byte_pos < target_bytes_to_corrupt && (bit_idx % 8 == 2 || bit_idx % 8 == 5)
                    {
                        corrupted.modules[row * size + col] = !corrupted.modules[row * size + col];
                        if bit_idx % 8 == 2 {
                            corrupted_count += 1;
                        }
                    }
                    bit_idx += 1;
                }
            }
        }
        col_is_right -= 2;
        going_up = !going_up;
    }
    assert_eq!(corrupted_count, target_bytes_to_corrupt);
    assert_eq!(
        decode_qr_matrix(&corrupted)
            .expect("V14+ RS decoder must correct 8 byte errors in every block")
            .as_str(),
        long_claim.as_str()
    );
}

#[test]
fn qr_decoder_recovers_bch_format_and_golay_version_bit_errors_up_to_distance_three() {
    let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
    let uri = format!(
        "{}&pad={}",
        claim_kit.to_claim_qr_uri().expect("uri").as_str(),
        "B".repeat(120)
    );
    let matrix = encode_qr_matrix(&uri).expect("encode V7+ QR");
    assert!(matrix.version >= 7, "expected V7+, got V{}", matrix.version);
    let size = matrix.size;

    // Flip 3 bits in BOTH BCH(15,5) format info copies.
    let mut fmt_corrupted = matrix.clone();
    for c in [0usize, 2, 4] {
        fmt_corrupted.modules[8 * size + c] = !fmt_corrupted.modules[8 * size + c];
    }
    for k in [0usize, 2, 4] {
        fmt_corrupted.modules[(size - 1 - k) * size + 8] =
            !fmt_corrupted.modules[(size - 1 - k) * size + 8];
    }
    assert_eq!(
        decode_qr_matrix(&fmt_corrupted)
            .expect("BCH(15,5) must correct 3 bit errors in both format copies")
            .as_str(),
        uri.as_str()
    );

    // Flip 3 bits in BOTH Golay(18,6) version info copies.
    let mut ver_corrupted = matrix.clone();
    for k in [1usize, 7, 14] {
        let a = k / 3;
        let b = k % 3;
        ver_corrupted.modules[a * size + (size - 11 + b)] =
            !ver_corrupted.modules[a * size + (size - 11 + b)];
        ver_corrupted.modules[(size - 11 + b) * size + a] =
            !ver_corrupted.modules[(size - 11 + b) * size + a];
    }
    assert_eq!(
        decode_qr_matrix(&ver_corrupted)
            .expect("Golay(18,6) must correct 3 bit errors in both version copies")
            .as_str(),
        uri.as_str()
    );

    // Flip 4 bits in BOTH version info copies -> exceeds distance 3 and fails closed.
    let mut ver_unrecoverable = ver_corrupted;
    let k = 17usize;
    let a = k / 3;
    let b = k % 3;
    ver_unrecoverable.modules[a * size + (size - 11 + b)] =
        !ver_unrecoverable.modules[a * size + (size - 11 + b)];
    ver_unrecoverable.modules[(size - 11 + b) * size + a] =
        !ver_unrecoverable.modules[(size - 11 + b) * size + a];
    assert!(
        decode_qr_matrix(&ver_unrecoverable).is_err(),
        "4 bit errors in both version copies must fail closed"
    );

    // Single bit flip on the mandatory dark module (size - 8, 8) must still decode.
    let mut dark_flipped = matrix;
    dark_flipped.modules[(size - 8) * size + 8] = false;
    assert_eq!(
        decode_qr_matrix(&dark_flipped)
            .expect("single flip on dark module should be tolerated")
            .as_str(),
        uri.as_str()
    );
}

#[test]
fn qr_frame_decoder_recovers_dark_mode_inverted_and_distinguishes_empty_vs_non_s3nomi_frames() {
    let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
    let uri = claim_kit.to_claim_qr_uri().expect("claim uri");
    let m_claim = encode_qr_matrix(&uri).expect("encode claim");
    let frame_normal = render_qr_matrix_to_synthetic_camera_frame(
        &m_claim,
        SyntheticCameraFrameOpts {
            frame_w: 560,
            frame_h: 520,
            scale: 6.0,
            angle_rad: -0.05,
            perspective_shear_x: 0.0,
            uneven_lighting: false,
            noise_amp: 3,
        },
    );
    let frame_inverted: Vec<u8> = frame_normal.iter().map(|&px| 255u8 - px).collect();
    assert_eq!(
        decode_qr_from_grayscale_frame(&frame_inverted, 560, 520)
            .expect("dark-mode inverted QR must decode")
            .as_str(),
        uri.as_str()
    );
    assert_eq!(
        try_decode_qr_from_grayscale_frame(&frame_inverted, 560, 520)
            .expect("try decode succeeds")
            .expect("inverted QR found")
            .as_str(),
        uri.as_str()
    );

    // Blank/low-contrast frame returns Ok(None) (not Err).
    assert!(
        try_decode_qr_from_grayscale_frame(&[128u8; 128 * 128], 128, 128)
            .expect("blank frame returns Ok")
            .is_none()
    );

    // Random desk-noise frame without finder patterns returns Ok(None).
    let mut noise = vec![0u8; 160 * 160];
    let mut rng: u32 = 0xDE5C_4015;
    for px in &mut noise {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        *px = (rng & 0xFF) as u8;
    }
    assert!(try_decode_qr_from_grayscale_frame(&noise, 160, 160)
        .expect("noise frame returns Ok")
        .is_none());

    // Invalid dimensions return Err even for try_decode.
    assert!(try_decode_qr_from_grayscale_frame(&[0u8; 100], 32, 32).is_err());

    // Valid non-s3nomi QR (`https://example.com`) returns Ok(Some("https://example.com")).
    let m_other = encode_qr_matrix("https://example.com").expect("encode non-s3nomi qr");
    let frame_other = render_qr_matrix_to_synthetic_camera_frame(
        &m_other,
        SyntheticCameraFrameOpts {
            frame_w: 240,
            frame_h: 240,
            scale: 6.0,
            angle_rad: 0.0,
            perspective_shear_x: 0.0,
            uneven_lighting: false,
            noise_amp: 0,
        },
    );
    assert_eq!(
        try_decode_qr_from_grayscale_frame(&frame_other, 240, 240)
            .expect("valid non-s3nomi QR decodes cleanly")
            .expect("non-s3nomi QR is Some")
            .as_str(),
        "https://example.com"
    );
}

#[test]
fn qr_frame_decoder_prefers_inverted_dark_mode_s3nomi_qr_over_normal_non_s3nomi_qr() {
    let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
    let claim_uri = claim_kit.to_claim_qr_uri().expect("claim uri");
    let m_claim = encode_qr_matrix(&claim_uri).expect("encode claim");
    let m_other = encode_qr_matrix("https://example.com").expect("encode non-s3nomi qr");

    // Place a normal-polarity non-s3nomi QR on the left and an inverted dark-mode s3nomi QR on
    // the right inside the same camera frame.
    let other_w = 220u32;
    let claim_w = 480u32;
    let frame_h = 480u32;
    let other_img = render_qr_matrix_to_synthetic_camera_frame(
        &m_other,
        SyntheticCameraFrameOpts {
            frame_w: other_w,
            frame_h,
            scale: 5.0,
            angle_rad: 0.0,
            perspective_shear_x: 0.0,
            uneven_lighting: false,
            noise_amp: 0,
        },
    );
    let claim_img_inv: Vec<u8> = render_qr_matrix_to_synthetic_camera_frame(
        &m_claim,
        SyntheticCameraFrameOpts {
            frame_w: claim_w,
            frame_h,
            scale: 5.0,
            angle_rad: 0.0,
            perspective_shear_x: 0.0,
            uneven_lighting: false,
            noise_amp: 0,
        },
    )
    .into_iter()
    .map(|px| 255u8 - px)
    .collect();

    let combined_w = (other_w + claim_w) as usize;
    let mut combined = vec![235u8; combined_w * (frame_h as usize)];
    for y in 0..(frame_h as usize) {
        let dst_row = y * combined_w;
        let o_row = y * (other_w as usize);
        combined[dst_row..dst_row + (other_w as usize)]
            .copy_from_slice(&other_img[o_row..o_row + (other_w as usize)]);
        let c_row = y * (claim_w as usize);
        combined[dst_row + (other_w as usize)..dst_row + combined_w]
            .copy_from_slice(&claim_img_inv[c_row..c_row + (claim_w as usize)]);
    }

    assert_eq!(
        try_decode_qr_from_grayscale_frame(&combined, other_w + claim_w, frame_h)
            .expect("combined frame decode succeeds")
            .expect("inverted s3nomi QR decoded")
            .as_str(),
        claim_uri.as_str(),
        "inverted dark-mode s3nomi QR must take priority over normal-polarity non-s3nomi QR"
    );

    // When only the normal-polarity non-s3nomi QR is present, it is still returned so callers can
    // reject it explicitly instead of treating the frame as empty.
    assert_eq!(
        try_decode_qr_from_grayscale_frame(&other_img, other_w, frame_h)
            .expect("non-s3nomi only frame returns Ok")
            .expect("non-s3nomi QR preserved")
            .as_str(),
        "https://example.com"
    );
}

#[test]
fn test_adversarial_svg_path_and_viewbox_arithmetic_fails_closed_without_panics() {
    for bad_svg in [
        r#"<svg viewBox="0 0 29 29"><path d="M5 5h18446744073709551615v1z"/></svg>"#,
        r#"<svg viewBox="0 0 18446744073709551615 29"><path d="M0 0h1v1z"/></svg>"#,
        r#"<svg viewBox="0 0 18446744073709551615 18446744073709551615"><path d="M0 0h1v1z"/></svg>"#,
        r#"<svg viewBox="0 0 29 29"><path d="M18446744073709551615 5h1v1z"/></svg>"#,
        r#"<svg viewBox="0 0 29 29"><path d="M5 18446744073709551615h1v1z"/></svg>"#,
        r#"<svg viewBox="0 0 29 29"><path d="M5 5h65536v1z"/></svg>"#,
        r#"<svg viewBox="0 0 29 29"><path d="M5 5h1v18446744073709551615z"/></svg>"#,
        r#"<svg viewBox="0 0 29 29"><path d="M5 5h1v1h-18446744073709551615z"/></svg>"#,
        r#"<svg viewBox="0 0 29 abc 29"><path d="M5 5h1v1z"/></svg>"#,
        r#"<svg viewBox="0 0 29 29"><path d="M0 0h1v1z"/></svg>"#,
    ] {
        assert!(
            extract_claim_or_guardian_qr_payload(bad_svg).is_err(),
            "adversarial SVG must fail closed cleanly: {bad_svg}"
        );
    }
}

#[cfg(test)]
struct SyntheticCameraFrameOpts {
    frame_w: u32,
    frame_h: u32,
    scale: f64,
    angle_rad: f64,
    perspective_shear_x: f64,
    uneven_lighting: bool,
    noise_amp: i16,
}

#[cfg(test)]
fn render_qr_matrix_to_synthetic_camera_frame(
    matrix: &QrCodeMatrix,
    opts: SyntheticCameraFrameOpts,
) -> Vec<u8> {
    let w = opts.frame_w as usize;
    let h = opts.frame_h as usize;
    let mut out = vec![235u8; w * h];
    let size_f = matrix.size as f64;
    let cx_img = (w as f64) * 0.5;
    let cy_img = (h as f64) * 0.5;
    let cos_a = opts.angle_rad.cos();
    let sin_a = opts.angle_rad.sin();

    // Deterministic xorshift32 noise generator for reproducible tests.
    let mut rng: u32 = 0x5A17_C0DE;
    let mut next_noise = || -> i16 {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        if opts.noise_amp <= 0 {
            0
        } else {
            let span = (opts.noise_amp as i32) * 2 + 1;
            ((rng as i32 % span) - (opts.noise_amp as i32)) as i16
        }
    };

    for y in 0..h {
        let dy = (y as f64) + 0.5 - cy_img;
        for x in 0..w {
            let dx = (x as f64) + 0.5 - cx_img;
            // Inverse affine + slight projective foreshortening back to QR coordinates.
            let rx = (dx * cos_a + dy * sin_a) / opts.scale;
            let ry = (-dx * sin_a + dy * cos_a) / opts.scale;
            let persp_denom = 1.0 + opts.perspective_shear_x * (ry / size_f);
            let qx = rx / persp_denom + size_f * 0.5;
            let qy = ry / persp_denom + size_f * 0.5;

            let is_dark = if qx >= 0.0 && qy >= 0.0 && qx < size_f && qy < size_f {
                matrix.get(qy.floor() as usize, qx.floor() as usize)
            } else {
                false
            };

            let (dark_lvl, light_lvl) = if opts.uneven_lighting {
                let fx = (x as f64) / (w.max(1) as f64);
                let fy = (y as f64) / (h.max(1) as f64);
                let illum = 0.35 + 0.65 * (0.65 * fx + 0.35 * fy);
                ((38.0 * illum) as i16, (250.0 * illum) as i16)
            } else {
                (18i16, 242i16)
            };

            let base = if is_dark { dark_lvl } else { light_lvl };
            let px = (base + next_noise()).clamp(0, 255) as u8;
            out[y * w + x] = px;
        }
    }
    out
}

#[test]
fn test_decode_qr_from_grayscale_frame_byte_alphanum_noisy_scaled_tilted_and_rejections() {
    // 1. Minimal 1px/module Byte-mode `s3nomi://claim/v1#...` frame with zero quiet zone.
    let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
    let claim_uri = claim_kit.to_claim_qr_uri().expect("claim uri");
    let m_claim = encode_qr_matrix(&claim_uri).expect("encode claim");
    let raw_1px: Vec<u8> = m_claim
        .modules
        .iter()
        .map(|&dark| if dark { 12u8 } else { 244u8 })
        .collect();
    let dec_1px =
        decode_qr_from_grayscale_frame(&raw_1px, m_claim.size as u32, m_claim.size as u32)
            .expect("decode 1px/module grayscale claim QR");
    assert_eq!(dec_1px.as_str(), claim_uri.as_str());

    // 2. Padded, scaled, unevenly lit, noisy, and 12-degree rotated Claim QR frame.
    let frame_claim = render_qr_matrix_to_synthetic_camera_frame(
        &m_claim,
        SyntheticCameraFrameOpts {
            frame_w: 560,
            frame_h: 520,
            scale: 5.0,
            angle_rad: 12.0f64.to_radians(),
            perspective_shear_x: 0.0,
            uneven_lighting: true,
            noise_amp: 14,
        },
    );
    let dec_claim = decode_qr_from_grayscale_frame(&frame_claim, 560, 520)
        .expect("decode noisy/tilted/uneven-lighting claim QR");
    assert_eq!(dec_claim.as_str(), claim_uri.as_str());

    // 3. Perspective-warped (keystone tilt) + uneven lighting Claim QR frame.
    let frame_persp = render_qr_matrix_to_synthetic_camera_frame(
        &m_claim,
        SyntheticCameraFrameOpts {
            frame_w: 560,
            frame_h: 560,
            scale: 5.0,
            angle_rad: (-8.5f64).to_radians(),
            perspective_shear_x: 0.16,
            uneven_lighting: true,
            noise_amp: 10,
        },
    );
    let dec_persp = decode_qr_from_grayscale_frame(&frame_persp, 560, 560)
        .expect("decode perspective-tilted claim QR");
    assert_eq!(dec_persp.as_str(), claim_uri.as_str());

    // 4. Alphanumeric-mode `S3NOMI://GUARDIAN/V1/...` in padded noisy rotated frame.
    let g_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-alpha".to_string(),
        bucket: "vault-bucket-01".to_string(),
        access_key: "S3NOMIAK123456".to_string(),
        secret_key: "S3NOMISK987654321".to_string(),
        vault_key: [0x42u8; 32],
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&g_claim, 2, 3).expect("mint guardian");
    let m_guard = encode_qr_matrix(&minted.shares[0].qr_uri).expect("encode guardian QR");
    let frame_guard = render_qr_matrix_to_synthetic_camera_frame(
        &m_guard,
        SyntheticCameraFrameOpts {
            frame_w: 640,
            frame_h: 540,
            scale: 4.5,
            angle_rad: 9.0f64.to_radians(),
            perspective_shear_x: 0.12,
            uneven_lighting: true,
            noise_amp: 12,
        },
    );
    let dec_guard = decode_qr_from_grayscale_frame(&frame_guard, 640, 540)
        .expect("decode noisy tilted guardian QR");
    assert_eq!(dec_guard.as_str(), minted.shares[0].qr_uri);

    // 5. Large Version 10+ Byte-mode Claim QR in scaled noisy camera frame.
    let long_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://gateway-with-longer-domain-name.example.org".to_string(),
        tenant: "tenant-enterprise-department-001".to_string(),
        bucket: "bucket-archive-production-001".to_string(),
        access_key: "AKIAEXAMPLEREVOKABLEACCESSKEY00001".to_string(),
        secret_key: "SecretKeyExampleMaterialLongEnoughToCrossQrVersion10Threshold001".to_string(),
        vault_key: Some([0x99u8; 32]),
        path_mode: ProfilePathMode::Cleartext,
    };
    let long_uri = long_kit.to_claim_qr_uri().expect("long uri");
    let m_long = encode_qr_matrix(&long_uri).expect("encode v10+ QR");
    assert!(m_long.version >= 10);
    let frame_long = render_qr_matrix_to_synthetic_camera_frame(
        &m_long,
        SyntheticCameraFrameOpts {
            frame_w: 760,
            frame_h: 760,
            scale: 6.0,
            angle_rad: (-6.0f64).to_radians(),
            perspective_shear_x: 0.08,
            uneven_lighting: true,
            noise_amp: 10,
        },
    );
    let dec_long = decode_qr_from_grayscale_frame(&frame_long, 760, 760)
        .expect("decode v10+ noisy tilted claim QR");
    assert_eq!(dec_long.as_str(), long_uri.as_str());

    // 6. Setup token `s3nomi-kit-v1:...` QR in rotated frame (180 degrees upside down!).
    let setup_token = claim_kit.to_setup_token().expect("setup token");
    let m_tok = encode_qr_matrix(&setup_token).expect("encode setup token");
    let frame_tok = render_qr_matrix_to_synthetic_camera_frame(
        &m_tok,
        SyntheticCameraFrameOpts {
            frame_w: 520,
            frame_h: 520,
            scale: 5.0,
            angle_rad: std::f64::consts::PI,
            perspective_shear_x: 0.0,
            uneven_lighting: false,
            noise_amp: 8,
        },
    );
    let dec_tok = decode_qr_from_grayscale_frame(&frame_tok, 520, 520)
        .expect("decode 180-deg rotated setup token QR");
    assert_eq!(dec_tok.as_str(), setup_token.as_str());

    // 7. Reject invalid dimensions, length mismatch, flat zero-contrast frame, and non-s3nomi QR.
    assert!(decode_qr_from_grayscale_frame(&[0u8; 20 * 20], 20, 20).is_err());
    assert!(decode_qr_from_grayscale_frame(&[], 4097, 64).is_err());
    assert!(decode_qr_from_grayscale_frame(&[0u8; 100], 32, 32).is_err());
    assert!(decode_qr_from_grayscale_frame(&[128u8; 64 * 64], 64, 64).is_err());

    let non_s3nomi = encode_qr_matrix("https://example.com/unrelated").expect("unrelated qr");
    let frame_non_s3nomi = render_qr_matrix_to_synthetic_camera_frame(
        &non_s3nomi,
        SyntheticCameraFrameOpts {
            frame_w: 240,
            frame_h: 240,
            scale: 6.0,
            angle_rad: 0.0,
            perspective_shear_x: 0.0,
            uneven_lighting: false,
            noise_amp: 0,
        },
    );
    assert!(decode_qr_from_grayscale_frame(&frame_non_s3nomi, 240, 240).is_err());
}

#[cfg(not(target_arch = "wasm32"))]
mod relay_http_tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[derive(Default)]
    struct MockRelayState {
        slots: HashMap<String, MockSlot>,
        next_slot_idx: usize,
        seal_calls: usize,
        force_lookup_status: Option<u16>,
        force_seal_status: Option<u16>,
        force_consume_status: Option<u16>,
        force_rotate_status: Option<u16>,
        force_redirect: bool,
        observed_pins_leaked: bool,
        last_rotate_lang: Option<String>,
        rotate_calls: usize,
    }

    struct MockSlot {
        consume_token: String,
        app_x25519_pk: String,
        app_mlkem768_ek: String,
        sealed: Option<(String, String, String)>,
        consumed: bool,
    }

    struct ParsedHttpRequest {
        method: String,
        target: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
            if buf.len() > 1024 * 1024 {
                return None;
            }
        }

        let header_str = String::from_utf8_lossy(&buf[..header_end - 4]);
        let mut lines = header_str.lines();
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();

        let mut headers = HashMap::new();
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vt.parse::<usize>().unwrap_or(0);
                }
                headers.insert(kl, vt);
            }
        }

        while buf.len() - header_end < content_len {
            let n = stream.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = buf[header_end..header_end + content_len.min(buf.len() - header_end)].to_vec();
        Some(ParsedHttpRequest {
            method,
            target,
            headers,
            body,
        })
    }

    fn write_http_response(
        stream: &mut TcpStream,
        status: u16,
        reason: &str,
        body: &[u8],
        extra_hdr: Option<(&str, &str)>,
    ) {
        let mut hdr = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some((k, v)) = extra_hdr {
            hdr.push_str(&format!("{k}: {v}\r\n"));
        }
        hdr.push_str("\r\n");
        let _ = stream.write_all(hdr.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.flush();
    }

    struct MockRelayServer {
        origin: String,
        state: Arc<Mutex<MockRelayState>>,
        shutdown: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
        handled_count: Arc<AtomicUsize>,
    }

    impl MockRelayServer {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("local addr");
            let origin = format!("http://127.0.0.1:{}", addr.port());
            let state = Arc::new(Mutex::new(MockRelayState::default()));
            let shutdown = Arc::new(AtomicBool::new(false));
            let handled_count = Arc::new(AtomicUsize::new(0));

            let state_c = Arc::clone(&state);
            let shutdown_c = Arc::clone(&shutdown);
            let count_c = Arc::clone(&handled_count);

            let handle = thread::spawn(move || {
                let fixed_slots = ["K7M4", "9R2W", "T8X3", "ABCD"];
                while !shutdown_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            count_c.fetch_add(1, Ordering::Relaxed);
                            let Some(ParsedHttpRequest {
                                method,
                                target,
                                headers,
                                body,
                            }) = read_http_request(&mut stream)
                            else {
                                continue;
                            };

                            // Enforce X-S3nomi-Claim: 1 on every single request.
                            if headers.get("x-s3nomi-claim").map(String::as_str) != Some("1") {
                                write_http_response(
                                    &mut stream,
                                    403,
                                    "Forbidden",
                                    br#"{"error":"missing claim header"}"#,
                                    None,
                                );
                                continue;
                            }

                            let mut st = state_c.lock().expect("lock");
                            if st.force_redirect {
                                write_http_response(
                                    &mut stream,
                                    302,
                                    "Found",
                                    b"",
                                    Some(("Location", "http://169.254.169.254/latest/meta-data/")),
                                );
                                continue;
                            }

                            if method == "POST" && target == "/api/pair/init" {
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).expect("init json");
                                let raw_str = String::from_utf8_lossy(&body);
                                if raw_str.contains("pin4") {
                                    st.observed_pins_leaked = true;
                                }
                                let idx = st.next_slot_idx;
                                st.next_slot_idx += 1;
                                let slot_id = fixed_slots[idx % fixed_slots.len()].to_string();
                                let consume_token = format!("tok_consume_{idx}_secret_token_value");
                                st.slots.insert(
                                    slot_id.clone(),
                                    MockSlot {
                                        consume_token: consume_token.clone(),
                                        app_x25519_pk: req["app_x25519_pk"]
                                            .as_str()
                                            .unwrap_or("")
                                            .to_string(),
                                        app_mlkem768_ek: req["app_mlkem768_ek"]
                                            .as_str()
                                            .unwrap_or("")
                                            .to_string(),
                                        sealed: None,
                                        consumed: false,
                                    },
                                );
                                let resp = serde_json::json!({
                                    "slot_id": slot_id,
                                    "consume_token": consume_token,
                                    "expires_in": 120,
                                });
                                write_http_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    resp.to_string().as_bytes(),
                                    None,
                                );
                            } else if method == "GET"
                                && target.starts_with("/api/pair/lookup?slot=")
                            {
                                if let Some(forced) = st.force_lookup_status {
                                    write_http_response(
                                        &mut stream,
                                        forced,
                                        "Err",
                                        br#"{"error":"forced"}"#,
                                        None,
                                    );
                                    continue;
                                }
                                let slot_id = target.trim_start_matches("/api/pair/lookup?slot=");
                                if let Some(slot) = st.slots.get(slot_id) {
                                    if slot.sealed.is_some() || slot.consumed {
                                        write_http_response(
                                            &mut stream,
                                            409,
                                            "Conflict",
                                            br#"{"error":"already sealed"}"#,
                                            None,
                                        );
                                    } else {
                                        let resp = serde_json::json!({
                                            "slot_id": slot_id,
                                            "app_x25519_pk": slot.app_x25519_pk,
                                            "app_mlkem768_ek": slot.app_mlkem768_ek,
                                        });
                                        write_http_response(
                                            &mut stream,
                                            200,
                                            "OK",
                                            resp.to_string().as_bytes(),
                                            None,
                                        );
                                    }
                                } else {
                                    write_http_response(
                                        &mut stream,
                                        404,
                                        "Not Found",
                                        br#"{"error":"expired"}"#,
                                        None,
                                    );
                                }
                            } else if method == "POST" && target == "/api/pair/seal" {
                                st.seal_calls += 1;
                                if let Some(forced) = st.force_seal_status {
                                    write_http_response(
                                        &mut stream,
                                        forced,
                                        "Err",
                                        br#"{"error":"forced"}"#,
                                        None,
                                    );
                                    continue;
                                }
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).expect("seal json");
                                let slot_id = req["slot_id"].as_str().unwrap_or("");
                                if let Some(slot) = st.slots.get_mut(slot_id) {
                                    if slot.sealed.is_some() {
                                        write_http_response(
                                            &mut stream,
                                            409,
                                            "Conflict",
                                            br#"{"error":"already sealed"}"#,
                                            None,
                                        );
                                    } else {
                                        slot.sealed = Some((
                                            req["sender_x25519_pk"]
                                                .as_str()
                                                .unwrap_or("")
                                                .to_string(),
                                            req["mlkem768_ct"].as_str().unwrap_or("").to_string(),
                                            req["ciphertext"].as_str().unwrap_or("").to_string(),
                                        ));
                                        write_http_response(
                                            &mut stream,
                                            200,
                                            "OK",
                                            br#"{"ok":true}"#,
                                            None,
                                        );
                                    }
                                } else {
                                    write_http_response(
                                        &mut stream,
                                        404,
                                        "Not Found",
                                        br#"{"error":"expired"}"#,
                                        None,
                                    );
                                }
                            } else if method == "POST" && target == "/api/pair/consume" {
                                if let Some(forced) = st.force_consume_status {
                                    write_http_response(
                                        &mut stream,
                                        forced,
                                        "Err",
                                        br#"{"error":"forced"}"#,
                                        None,
                                    );
                                    continue;
                                }
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).expect("consume json");
                                assert!(
                                    req.get("consume_token").is_none(),
                                    "consume_token must not be sent in /api/pair/consume JSON body"
                                );
                                let slot_id = req["slot_id"].as_str().unwrap_or("");
                                let auth_hdr = headers
                                    .get("authorization")
                                    .map(String::as_str)
                                    .unwrap_or("");
                                if let Some(slot) = st.slots.get_mut(slot_id) {
                                    let expected_auth = format!("Bearer {}", slot.consume_token);
                                    if auth_hdr != expected_auth {
                                        write_http_response(
                                            &mut stream,
                                            401,
                                            "Unauthorized",
                                            br#"{"error":"bad auth"}"#,
                                            None,
                                        );
                                    } else if slot.consumed {
                                        write_http_response(
                                            &mut stream,
                                            410,
                                            "Gone",
                                            br#"{"error":"already consumed"}"#,
                                            None,
                                        );
                                    } else if let Some((spk, ct, ciph)) = slot.sealed.take() {
                                        slot.consumed = true;
                                        let resp = serde_json::json!({
                                            "sender_x25519_pk": spk,
                                            "mlkem768_ct": ct,
                                            "ciphertext": ciph,
                                        });
                                        write_http_response(
                                            &mut stream,
                                            200,
                                            "OK",
                                            resp.to_string().as_bytes(),
                                            None,
                                        );
                                    } else {
                                        write_http_response(
                                            &mut stream,
                                            202,
                                            "Accepted",
                                            br#"{"status":"pending"}"#,
                                            None,
                                        );
                                    }
                                } else {
                                    write_http_response(
                                        &mut stream,
                                        404,
                                        "Not Found",
                                        br#"{"error":"not found"}"#,
                                        None,
                                    );
                                }
                            } else if method == "POST" && target == "/account/rotate-key" {
                                st.rotate_calls += 1;
                                if let Some(forced) = st.force_rotate_status {
                                    write_http_response(
                                        &mut stream,
                                        forced,
                                        "Err",
                                        br#"{"error":"forced"}"#,
                                        None,
                                    );
                                    continue;
                                }
                                let req: serde_json::Value =
                                    serde_json::from_slice(&body).expect("rotate json");
                                if req["confirm_rotate"] != "1" || req["format"] != "json" {
                                    write_http_response(
                                        &mut stream,
                                        400,
                                        "Bad Request",
                                        br#"{"error":"bad form"}"#,
                                        None,
                                    );
                                    continue;
                                }
                                st.last_rotate_lang = req["lang"].as_str().map(ToString::to_string);
                                let resp = serde_json::json!({
                                    "tenant_id": "tenant-alpha",
                                    "bucket": "vault-bucket-01",
                                    "access_key": "NEWAK777777",
                                    "secret_key": "NEWSK888888",
                                    "endpoint_url": "https://s3.s3nomi.net",
                                });
                                write_http_response(
                                    &mut stream,
                                    200,
                                    "OK",
                                    resp.to_string().as_bytes(),
                                    None,
                                );
                            } else {
                                write_http_response(&mut stream, 404, "Not Found", b"{}", None);
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                origin,
                state,
                shutdown,
                handle: Some(handle),
                handled_count,
            }
        }
    }

    impl Drop for MockRelayServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    #[test]
    fn test_loopback_relay_roundtrips_claim_rotate_guardian_and_adversarial_errors() {
        let server = MockRelayServer::start();

        // 1. "claim" roundtrip with 202 pending -> seal -> 200 consume -> 410 expired.
        let session = init_pairing_slot_on_relay(&server.origin, false).expect("init slot");
        assert_eq!(session.expires_in_secs(), 120);
        assert_eq!(session.site_origin(), server.origin);
        let code = session.formatted_code();
        assert_eq!(code.len(), 14);

        // Before seal: 202 Accepted returns Ok(None).
        assert!(poll_consume_pairing_slot(&session, false)
            .expect("202 poll")
            .is_none());

        // Wrong sas4 aborts BEFORE calling POST /api/pair/seal!
        let mut wrong_code = code.to_string();
        let mut chars: Vec<char> = wrong_code.chars().collect();
        chars[5] = if chars[5] == '0' { '1' } else { '0' };
        wrong_code = chars.into_iter().collect();
        let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
        let claim_env = ParsedClaimOrPairingPayloadV1::RecoveryKit(claim_kit.clone());
        let sas_abort_err =
            seal_claim_or_guardian_to_pairing_code(&server.origin, &wrong_code, &claim_env, false)
                .expect_err("wrong sas4 must abort");
        assert_eq!(sas_abort_err.code, S3nomiErrorCode::PairingSasMismatch);
        assert_eq!(server.state.lock().expect("lock").seal_calls, 0);

        // Seal with normalized lowercase / O->0 / I->1 variant of code!
        let noisy_code = code
            .to_ascii_lowercase()
            .replace('0', "o")
            .replace('1', "i");
        seal_claim_or_guardian_to_pairing_code(&server.origin, &noisy_code, &claim_env, false)
            .expect("seal claim");

        // Second seal on same slot hits 409 Conflict -> PairingSlotExpired!
        let conflict_err =
            seal_claim_or_guardian_to_pairing_code(&server.origin, &code, &claim_env, false)
                .expect_err("double seal must return PairingSlotExpired");
        assert_eq!(conflict_err.code, S3nomiErrorCode::PairingSlotExpired);

        let consumed = poll_consume_pairing_slot(&session, false)
            .expect("consume 200")
            .expect("some payload");
        assert_eq!(consumed, claim_env);

        // Second consume hits 410 Gone -> PairingSlotExpired!
        let expired_err =
            poll_consume_pairing_slot(&session, false).expect_err("already consumed must expire");
        assert_eq!(expired_err.code, S3nomiErrorCode::PairingSlotExpired);
        assert!(!server.state.lock().expect("lock").observed_pins_leaked);

        // 2. "rotate" roundtrip.
        let session_rot = init_pairing_slot_on_relay(&server.origin, false).expect("init rot");
        let rot_kit = sample_rotate_kit("vault-bucket-01");
        let rot_env = ParsedClaimOrPairingPayloadV1::RecoveryKit(rot_kit);
        seal_claim_or_guardian_to_pairing_code(
            &server.origin,
            &session_rot.formatted_code(),
            &rot_env,
            false,
        )
        .expect("seal rotate");
        let consumed_rot = poll_consume_pairing_slot(&session_rot, false)
            .expect("consume rot")
            .expect("payload rot");
        assert_eq!(consumed_rot, rot_env);

        // 3. "guardian_share" roundtrip (with sealed S3N\x03 manifest).
        let session_guard = init_pairing_slot_on_relay(&server.origin, false).expect("init guard");
        let g_claim = GuardianClaimPayloadV1 {
            endpoint: "https://s3.s3nomi.net".to_string(),
            tenant: "tenant-alpha".to_string(),
            bucket: "vault-bucket-01".to_string(),
            access_key: "S3NOMIAK123456".to_string(),
            secret_key: "S3NOMISK987654321".to_string(),
            vault_key: [0x42u8; 32],
            keyless_vault_key: None,
            path_mode: GuardianPathMode::Siv,
        };
        let minted = mint_guardian_share_set(&g_claim, 2, 3).expect("mint");
        let mut sealed_manifest = b"manifest-ndjson-sample".to_vec();
        seal_v3_in_place(&mut sealed_manifest, [0x7Au8; 32]).expect("seal manifest");
        let guard_env = ParsedClaimOrPairingPayloadV1::from_guardian_share(
            &minted.shares[1],
            Some(&sealed_manifest),
        )
        .expect("guardian env");
        seal_claim_or_guardian_to_pairing_code(
            &server.origin,
            &session_guard.formatted_code(),
            &guard_env,
            false,
        )
        .expect("seal guardian");
        let consumed_guard = poll_consume_pairing_slot(&session_guard, false)
            .expect("consume guardian")
            .expect("payload guardian");
        assert_eq!(consumed_guard, guard_env);

        // 4. Honeypot injection on relay (relay serves a seal encrypted without target's pin4).
        let session_hp = init_pairing_slot_on_relay(&server.origin, false).expect("init hp");
        let hp_code = session_hp.formatted_code();
        let mut hp_chars: Vec<char> = hp_code.chars().collect();
        hp_chars[10] = if hp_chars[10] == '0' { '1' } else { '0' }; // flip a pin4 char!
        let fake_pin_code: String = hp_chars.into_iter().collect();
        // Manually inject honeypot ciphertext directly into mock relay slot using wrong pin4.
        {
            let norm_fake = normalize_crockford_pair_code_12(&fake_pin_code).expect("norm fake");
            let mut st = server.state.lock().expect("lock");
            let slot = st.slots.get_mut(session_hp.slot_id()).expect("slot");
            let app_pk_vec = decode_base64url_nopad_bounded(&slot.app_x25519_pk, 32).expect("pk");
            let app_ek_vec =
                decode_base64url_nopad_bounded(&slot.app_mlkem768_ek, MLKEM768_EK_LEN).expect("ek");
            let app_pk: [u8; 32] = app_pk_vec.as_slice().try_into().expect("32");
            let app_ek: [u8; MLKEM768_EK_LEN] = app_ek_vec.as_slice().try_into().expect("ek");

            let att_sk = x25519_dalek::StaticSecret::from([0x66u8; 32]);
            let att_pk = x25519_dalek::PublicKey::from(&att_sk).to_bytes();
            let ss_x = att_sk
                .diffie_hellman(&x25519_dalek::PublicKey::from(app_pk))
                .to_bytes();
            let (ssk_k, ct_k) = ml_kem_768::EncapsKey::try_from_bytes(app_ek)
                .expect("ek")
                .encaps_from_seed(&[0x44u8; 32]);
            let ct_k_bytes = ct_k.into_bytes();
            let hp_key = derive_pair_xwing_aead_key(
                &ssk_k.into_bytes(),
                &ss_x,
                &ct_k_bytes,
                &att_pk,
                &app_pk,
                &app_ek,
                &norm_fake.slot4,
                &norm_fake.sas4,
                &norm_fake.pin4,
            );
            let mut hp_plain = claim_env.to_canonical_json_bytes().expect("json").to_vec();
            let tag = ChaCha20Poly1305::new((&*hp_key).into())
                .encrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&[0u8; 12]),
                    &build_pair_aead_aad(&norm_fake.slot4),
                    &mut hp_plain,
                )
                .expect("enc");
            hp_plain.extend_from_slice(tag.as_slice());
            slot.sealed = Some((
                encode_base64url_nopad(&att_pk).expect("b64").to_string(),
                encode_base64url_nopad(&ct_k_bytes)
                    .expect("b64")
                    .to_string(),
                encode_base64url_nopad(&hp_plain).expect("b64").to_string(),
            ));
        }
        let hp_consume_err = poll_consume_pairing_slot(&session_hp, false)
            .expect_err("honeypot seal must be rejected");
        assert_eq!(hp_consume_err.code, S3nomiErrorCode::PairingSasMismatch);

        // 5. Missing slot on lookup -> 404 -> PairingSlotExpired.
        let missing_err =
            seal_payload_to_pairing_code(&server.origin, "ZZZZ-ZZZZ-ZZZZ", b"{}", false)
                .expect_err("missing slot must fail");
        assert_eq!(missing_err.code, S3nomiErrorCode::PairingSlotExpired);

        // 6. Redirect forbidden on pairing & rotate endpoints.
        server.state.lock().expect("lock").force_redirect = true;
        let redir_err = init_pairing_slot_on_relay(&server.origin, false)
            .expect_err("302 redirect must be rejected");
        assert_eq!(redir_err.code, S3nomiErrorCode::InvalidEndpoint);
        server.state.lock().expect("lock").force_redirect = false;

        // 7. POST /account/rotate-key roundtrip -> "m": "rotate" ParsedRecoveryKitV1.
        let rotated =
            rotate_account_key_via_site(&server.origin, "OLDAK123", "OLDSK456", "es", false)
                .expect("rotate account key");
        assert_eq!(rotated.mode, KitMode::Rotate);
        assert_eq!(rotated.endpoint, "https://s3.s3nomi.net");
        assert_eq!(rotated.tenant, "tenant-alpha");
        assert_eq!(rotated.bucket, "vault-bucket-01");
        assert_eq!(rotated.access_key, "NEWAK777777");
        assert_eq!(rotated.secret_key, "NEWSK888888");
        assert!(rotated.vault_key.is_none());
        assert_eq!(
            server
                .state
                .lock()
                .expect("lock")
                .last_rotate_lang
                .as_deref(),
            Some("es")
        );

        server.state.lock().expect("lock").force_rotate_status = Some(401);
        let auth_err =
            rotate_account_key_via_site(&server.origin, "OLDAK123", "OLDSK456", "en", false)
                .expect_err("401 rotate must return AuthFailed");
        assert_eq!(auth_err.code, S3nomiErrorCode::AuthFailed);
        assert!(server.handled_count.load(Ordering::Relaxed) >= 10);

        // 8. Insecure / SSRF origin rejected before any network call.
        assert_eq!(
            init_pairing_slot_on_relay("http://s3nomi.net", false)
                .expect_err("non-loopback http rejected")
                .code,
            S3nomiErrorCode::InsecureEndpoint
        );
        assert_eq!(
            init_pairing_slot_on_relay("https://169.254.169.254", false)
                .expect_err("SSRF metadata IP rejected")
                .code,
            S3nomiErrorCode::InvalidEndpoint
        );
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod proptests {
    use super::*;
    use proptest::prelude::*;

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
        fn prop_crockford_12_and_xwing_local_roundtrip(
            slot_idxs in prop::array::uniform4(0usize..32),
            pin_idxs in prop::array::uniform4(0usize..32),
            sk_seed in any::<[u8; 32]>(),
            kem_d in any::<[u8; 32]>(),
            kem_z in any::<[u8; 32]>(),
            payload in prop::collection::vec(any::<u8>(), 1..=512),
        ) {
            let slot4 = [
                CROCKFORD32_ALPHABET[slot_idxs[0]],
                CROCKFORD32_ALPHABET[slot_idxs[1]],
                CROCKFORD32_ALPHABET[slot_idxs[2]],
                CROCKFORD32_ALPHABET[slot_idxs[3]],
            ];
            let pin4 = [
                CROCKFORD32_ALPHABET[pin_idxs[0]],
                CROCKFORD32_ALPHABET[pin_idxs[1]],
                CROCKFORD32_ALPHABET[pin_idxs[2]],
                CROCKFORD32_ALPHABET[pin_idxs[3]],
            ];

            let app_sk = x25519_dalek::StaticSecret::from(sk_seed);
            let app_pk = x25519_dalek::PublicKey::from(&app_sk).to_bytes();
            prop_assume!(validate_x25519_public_key(&app_pk).is_ok());

            let (ek, dk) = ml_kem_768::KG::keygen_from_seed(kem_d, kem_z);
            let ek_bytes = ek.into_bytes();
            let dk_bytes = dk.into_bytes();
            let sas4 = compute_pair_sas4(&pin4, &slot4, &app_pk, &ek_bytes);

            let raw_code = format!(
                "{}{}{}{}-{}{}{}{}-{}{}{}{}",
                slot4[0] as char, slot4[1] as char, slot4[2] as char, slot4[3] as char,
                sas4[0] as char, sas4[1] as char, sas4[2] as char, sas4[3] as char,
                pin4[0] as char, pin4[1] as char, pin4[2] as char, pin4[3] as char,
            );
            let norm = normalize_crockford_pair_code_12(&raw_code).expect("norm");
            prop_assert_eq!(norm.slot4, slot4);
            prop_assert_eq!(norm.sas4, sas4);
            prop_assert_eq!(norm.pin4, pin4);

            let sealed = seal_pair_envelope_local(&app_pk, &ek_bytes, &slot4, &sas4, &pin4, &payload)
                .expect("seal");
            let ct_arr: [u8; MLKEM768_CT_LEN] = sealed.mlkem768_ct.as_slice().try_into().expect("ct");
            let opened = unseal_pair_ciphertext_local(
                &app_sk.to_bytes(),
                &app_pk,
                &dk_bytes,
                &ek_bytes,
                &slot4,
                &sas4,
                &pin4,
                &sealed.sender_x25519_pk,
                &ct_arr,
                &sealed.ciphertext,
            )
            .expect("unseal");
            prop_assert_eq!(opened.as_slice(), payload.as_slice());
        }

        #[test]
        fn prop_qr_byte_mode_roundtrip(
            payload in prop::collection::vec(0x20u8..=0x7Eu8, 1..=300),
        ) {
            let text = String::from_utf8(payload).expect("ascii");
            let matrix = encode_qr_byte_m(text.as_bytes()).expect("encode");
            let decoded = decode_qr_matrix(&matrix).expect("decode");
            prop_assert_eq!(decoded.as_str(), text.as_str());
        }
    }
}

#[test]
fn oversized_guardian_manifest_degrades_gracefully_to_share_only_relay_bundle() {
    let minted = crate::guardian_recovery::mint_guardian_share_set(
        &crate::guardian_recovery::GuardianClaimPayloadV1 {
            endpoint: "https://s3.s3nomi.net".to_string(),
            tenant: "t-cap".to_string(),
            bucket: "b-cap".to_string(),
            access_key: "ak-cap".to_string(),
            secret_key: "sk-cap".to_string(),
            vault_key: [0x33u8; 32],
            keyless_vault_key: None,
            path_mode: crate::guardian_recovery::GuardianPathMode::Siv,
        },
        2,
        3,
    )
    .expect("mint guardian shares");
    let mut big_manifest = vec![0xAAu8; 900 * 1024];
    big_manifest[0..4].copy_from_slice(b"S3N\x03");
    let env =
        ParsedClaimOrPairingPayloadV1::from_guardian_share(&minted.shares[0], Some(&big_manifest))
            .expect("construct guardian share envelope");
    let json_bytes = env
        .to_canonical_json_bytes()
        .expect("serialize oversized manifest gracefully");
    assert!(
        json_bytes.len() <= crate::claim_pairing::envelope::MAX_GUARDIAN_RELAY_ENVELOPE_BYTES,
        "relay bundle must stay <= 1 MiB"
    );
    let reparsed =
        ParsedClaimOrPairingPayloadV1::parse_bytes(&json_bytes).expect("reparse share-only bundle");
    match reparsed {
        ParsedClaimOrPairingPayloadV1::GuardianShare {
            ref manifest_bytes, ..
        } => {
            assert!(
                manifest_bytes.is_none(),
                "oversized manifest must be omitted"
            );
        }
        other => panic!("expected GuardianShare, got {other:?}"),
    }
}

#[test]
fn opaque_qr_extractor_accepts_scheme_free_tokens_and_rejects_legacy_only_tampering() {
    let claim_kit = sample_claim_kit(ProfilePathMode::Siv);
    let opaque_claim = claim_kit.to_claim_qr_uri().expect("opaque claim");
    let extracted_claim = extract_claim_or_guardian_qr_payload(&format!("  {} \n", *opaque_claim))
        .expect("extract opaque claim token");
    assert_eq!(extracted_claim.as_str(), opaque_claim.as_str());

    let legacy_claim = format!(
        "{}{}",
        crate::local_profile::KIT_QR_URI_PREFIX_V1,
        claim_kit
            .to_setup_token()
            .expect("setup token")
            .strip_prefix(crate::local_profile::KIT_TOKEN_PREFIX_V1)
            .expect("token prefix")
    );
    assert_eq!(
        extract_claim_or_guardian_qr_payload(&legacy_claim)
            .expect("extract legacy claim uri")
            .as_str(),
        legacy_claim
    );

    let g_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.net".to_string(),
        tenant: "tenant-alpha".to_string(),
        bucket: "vault-bucket-01".to_string(),
        access_key: "S3NOMIAK123456".to_string(),
        secret_key: "S3NOMISK987654321".to_string(),
        vault_key: [0x42u8; 32],
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&g_claim, 2, 3).expect("mint guardian");
    let extracted_guard =
        extract_claim_or_guardian_qr_payload(&format!("scan={}", minted.shares[0].qr_uri))
            .expect("extract opaque guardian token");
    assert_eq!(extracted_guard.as_str(), minted.shares[0].qr_uri);

    // Tampered opaque Base32 token must fail closed.
    let mut bad = opaque_claim.to_string();
    bad.replace_range(20..21, if bad.as_bytes()[20] == b'A' { "B" } else { "A" });
    assert!(extract_claim_or_guardian_qr_payload(&bad).is_err());

    // Random unrelated Base32 string must fail closed.
    let junk = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".repeat(8);
    assert!(extract_claim_or_guardian_qr_payload(&junk).is_err());
}
