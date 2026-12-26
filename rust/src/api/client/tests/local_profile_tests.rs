use super::*;
use crate::crypto_v3::{derive_master_key_from_vault_key, ENVELOPE_MAGIC_V3};
use crate::errors::S3nomiErrorCode;
use crate::guardian_recovery::{
    mint_guardian_share_set, seal_manifest_for_guardian_set, GuardianClaimPayloadV1,
    GuardianKitFileV1, GuardianPathMode,
};
use crate::local_profile::{
    seal_profile_bytes_with_epoch, KitMode, ParsedRecoveryKitV1, ProfilePathMode,
    SealedProfilePayload, COMPILED_SECURITY_EPOCH,
};
use crate::s3_client::ManifestEntry;
use crate::transfer_engine::{export_manifest_entries_to_bytes, ManifestArchiveFormat};

#[test]
fn claim_kit_bip39_unlock_and_passphrase_only_export_guard() {
    let dir = TempTestDir::new("s3nomi_33_1_claim_kit");
    let vk = [0x42u8; 32];
    let tenant = "tenant-keyless";
    let expected_mk = derive_master_key_from_vault_key(&vk, tenant).unwrap();

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example:8443".to_string(),
        tenant: tenant.to_string(),
        bucket: "vault-claim".to_string(),
        access_key: "AKIA_KEYLESS".to_string(),
        secret_key: "SECRET_KEYLESS_33_1".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };

    for wire in [
        kit.to_canonical_json_bytes().unwrap().to_vec(),
        kit.to_setup_token().unwrap().as_bytes().to_vec(),
        kit.to_claim_qr_uri().unwrap().as_bytes().to_vec(),
    ] {
        let sess = S3nomiSession::new(ConnectionConfig::default_config());
        let summary = sess
            .import_kit_or_token_from_bytes(wire, VaultUnlockPosture::ColdKitOrGuardian)
            .expect("claim kit import");
        assert!(!summary.requires_recovery_kit_backup);
        assert!(!summary.requires_vault_passphrase);
        assert_eq!(summary.posture, VaultUnlockPosture::ColdKitOrGuardian);
        assert_eq!(summary.path_mode, KeylessPathMode::Siv);
        assert_eq!(summary.tenant, tenant);
        assert_eq!(summary.bucket, "vault-claim");
        assert_eq!(sess.derive_vault_key().unwrap(), expected_mk);
        assert_eq!(
            sess.get_unlock_posture(),
            VaultUnlockPosture::ColdKitOrGuardian
        );
        assert!(!sess.is_recovery_kit_backup_required());

        let bundle = sess
            .export_complete_recovery_kit_bundle()
            .expect("export Complete Recovery Kit");
        assert_eq!(bundle.bip39_words.len(), 24);
        assert_eq!(bundle.vault_fingerprint, summary.vault_fingerprint);
        assert_eq!(
            bundle.bip39_words,
            encode_vault_key_bip39_words(hex::encode(vk)).unwrap()
        );

        let phrase = bundle.bip39_words.join(" ");
        assert!(validate_bip39_24_words(phrase.clone()).is_ok());

        let bip39_sess = S3nomiSession::new(ConnectionConfig::default_config());
        let bip39_sum = bip39_sess
            .unlock_with_bip39_phrase(
                "https://s3.s3nomi.example:8443".to_string(),
                tenant.to_string(),
                "vault-claim".to_string(),
                "AKIA_KEYLESS".to_string(),
                "SECRET_KEYLESS_33_1".to_string(),
                phrase,
                VaultUnlockPosture::EphemeralRamOnly,
            )
            .expect("BIP-39 phrase unlock");
        assert_eq!(bip39_sess.derive_vault_key().unwrap(), expected_mk);
        assert_eq!(bip39_sum.vault_fingerprint, summary.vault_fingerprint);
    }

    // Atomic 0600 file save & reload via import_kit_from_path.
    let claim_sess = S3nomiSession::new(ConnectionConfig::default_config());
    claim_sess
        .import_kit_or_token_from_bytes(
            kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap();
    let saved_kit_path = dir.path().join("complete.s3nomi-kit");
    let written = claim_sess
        .save_complete_recovery_kit_to_path(saved_kit_path.to_string_lossy().to_string(), false)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&written).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let path_sess = S3nomiSession::new(ConnectionConfig::default_config());
    path_sess
        .import_kit_from_path(written, VaultUnlockPosture::EphemeralRamOnly)
        .expect("import_kit_from_path");
    assert_eq!(path_sess.derive_vault_key().unwrap(), expected_mk);

    // Master Passphrase-only session without `vk` must refuse Complete Recovery Kit export.
    let (_srv, mut pw_cfg) = sample_connected_server_and_config();
    pw_cfg.passphrase.clear();
    let pw_sess = sample_keyed_session(pw_cfg);
    let err = pw_sess.export_complete_recovery_kit_bundle().unwrap_err();
    assert_eq!(err.code, S3nomiErrorCode::MissingVaultKey);
    let err_path = pw_sess
        .save_complete_recovery_kit_to_path(
            dir.path()
                .join("blocked.s3nomi-kit")
                .to_string_lossy()
                .to_string(),
            false,
        )
        .unwrap_err();
    assert_eq!(err_path.code, S3nomiErrorCode::MissingVaultKey);
}

#[test]
fn conn_kit_enters_passphrase_mode_across_json_token_qr_and_luma_without_minting_vault_key() {
    let srv = TestS3Server::start_permissive();
    let bucket = "conn-vault-bkt";
    let existing_mk = [0x33u8; 32];
    let existing_canary =
        crate::crypto_v3::build_vault_canary_v3(existing_mk, bucket, "test-tenant")
            .expect("build existing canary");
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
        st.objects.insert(
            (
                bucket.to_string(),
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY.to_string(),
            ),
            StoredMockObject::new(
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY,
                existing_canary.to_vec(),
                "spooled",
            ),
        );
    });

    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: srv.endpoint(),
        tenant: "test-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_CONN".to_string(),
        secret_key: "SECRET_CONN_PASS".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };

    let json_wire = conn_kit.to_canonical_json_bytes().unwrap().to_vec();
    let token_wire = conn_kit.to_setup_token().unwrap().as_bytes().to_vec();
    let qr_uri = conn_kit.to_claim_qr_uri().unwrap();
    let qr_wire = qr_uri.as_bytes().to_vec();

    // JSON, token, and QR URI imports all install S3 config + path_mode without minting vk,
    // even when the bucket already holds an existing vault canary.
    for (label, wire) in [
        ("json", json_wire),
        ("token", token_wire),
        ("qr_uri", qr_wire),
    ] {
        let sess = S3nomiSession::new(ConnectionConfig::default_config());
        let summary = sess
            .import_kit_or_token_from_bytes(wire, VaultUnlockPosture::EphemeralRamOnly)
            .unwrap_or_else(|e| panic!("conn {label} import failed: {e:?}"));
        assert!(
            summary.requires_vault_passphrase,
            "{label}: requires passphrase"
        );
        assert!(
            !summary.requires_recovery_kit_backup,
            "{label}: no backup gate"
        );
        assert!(
            summary.vault_fingerprint.is_empty(),
            "{label}: no fingerprint yet"
        );
        assert_eq!(summary.path_mode, KeylessPathMode::Siv);
        assert_eq!(summary.bucket, bucket);
        assert_eq!(summary.tenant, "test-tenant");
        assert_eq!(summary.access_key, "AKIA_CONN");
        assert!(
            !sess.has_vault_key(),
            "{label}: must NOT mint vk or derived_key"
        );
        assert!(!sess.is_recovery_kit_backup_required());
        assert_eq!(
            sess.get_object_path_encryption_mode(),
            ObjectPathEncryptionMode::EncryptedSiv
        );
        assert!(sess.export_complete_recovery_kit_bundle().is_err());
    }

    // Luma QR frame import via try_import_claim_qr_luma_frame also enters passphrase mode.
    let matrix = crate::claim_pairing::encode_qr_matrix(&qr_uri).expect("encode conn qr");
    let scale = 4usize;
    let pad = 20usize;
    let dim = matrix.size * scale + pad * 2;
    let mut luma = vec![245u8; dim * dim];
    for r in 0..matrix.size {
        for c in 0..matrix.size {
            if matrix.get(r, c) {
                for dy in 0..scale {
                    for dx in 0..scale {
                        luma[(pad + r * scale + dy) * dim + (pad + c * scale + dx)] = 15;
                    }
                }
            }
        }
    }
    let luma_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let luma_summary = luma_sess
        .try_import_claim_qr_luma_frame(
            luma,
            dim as u32,
            dim as u32,
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("luma conn decode")
        .expect("conn QR detected");
    assert!(luma_summary.requires_vault_passphrase);
    assert!(!luma_summary.requires_recovery_kit_backup);
    assert!(!luma_sess.has_vault_key());
    assert_eq!(
        luma_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
}

#[test]
fn passphrase_set_after_conn_kit_derives_argon2id_seals_profile_and_refuses_keyless_export() {
    let srv = TestS3Server::start_permissive();
    let bucket = "conn-pass-seal-bkt";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
    });

    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: srv.endpoint(),
        tenant: "pass-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_PASS".to_string(),
        secret_key: "SECRET_PASS".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };

    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    let summary = sess
        .import_kit_or_token_from_bytes(
            conn_kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::SealedLocalProfile,
        )
        .expect("conn kit import");
    assert!(summary.requires_vault_passphrase);
    assert!(!sess.has_vault_key());

    // User sets their Vault Passphrase after importing the conn kit.
    let mut cfg = sess.get_config();
    cfg.passphrase = "correct-horse-battery-staple-42".to_string();
    sess.update_config(cfg);
    assert!(sess.has_vault_key());
    let derived_mk = sess.derive_vault_key().expect("derive argon2id master key");

    // Sealing to `.s3nomi-profile.v3` persists master_key with `vault_key: None`.
    let sealed_bytes = sess
        .seal_session_to_profile_bytes("local-pin-9999".to_string(), false, None)
        .expect("seal passphrase profile");

    let unlocked_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let unlocked_summary = unlocked_sess
        .unlock_from_sealed_profile_bytes(
            sealed_bytes,
            "local-pin-9999".to_string(),
            "pass-tenant".to_string(),
            None,
            false,
        )
        .expect("unseal passphrase profile");
    assert!(!unlocked_summary.requires_vault_passphrase);
    assert!(!unlocked_summary.requires_recovery_kit_backup);
    assert!(unlocked_sess.has_vault_key());
    assert_eq!(unlocked_sess.derive_vault_key().unwrap(), derived_mk);
    assert_eq!(
        unlocked_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    assert_eq!(
        unlocked_sess
            .export_complete_recovery_kit_bundle()
            .expect_err("passphrase vault has no keyless vk to export")
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
}

#[test]
fn live_luma_qr_frame_returns_none_for_blank_frame_and_err_for_non_s3nomi_qr() {
    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    let initial_endpoint = sess.get_config().endpoint.clone();

    // Blank frame returns Ok(None) with zero session state mutation.
    let blank = vec![128u8; 160 * 160];
    assert!(sess
        .try_import_claim_qr_luma_frame(
            blank.clone(),
            160,
            160,
            VaultUnlockPosture::EphemeralRamOnly
        )
        .expect("blank claim frame")
        .is_none());
    assert!(!sess.has_vault_key());
    assert_eq!(sess.get_config().endpoint, initial_endpoint);

    assert!(sess
        .try_stage_guardian_qr_luma_frame_or_unlock(
            blank,
            160,
            160,
            VaultUnlockPosture::EphemeralRamOnly
        )
        .expect("blank guardian frame")
        .is_none());
    assert!(sess.staged_guardian_quorum_progress().is_none());

    // Valid non-s3nomi QR (`https://example.com`) returns Err (distinguished from empty frame).
    let m_other =
        crate::claim_pairing::encode_qr_matrix("https://example.com").expect("encode example url");
    let scale = 6usize;
    let pad = 24usize;
    let dim = m_other.size * scale + pad * 2;
    let mut luma = vec![245u8; dim * dim];
    for r in 0..m_other.size {
        for c in 0..m_other.size {
            if m_other.get(r, c) {
                for dy in 0..scale {
                    for dx in 0..scale {
                        luma[(pad + r * scale + dy) * dim + (pad + c * scale + dx)] = 15;
                    }
                }
            }
        }
    }
    assert!(sess
        .try_import_claim_qr_luma_frame(
            luma.clone(),
            dim as u32,
            dim as u32,
            VaultUnlockPosture::EphemeralRamOnly
        )
        .is_err());
    assert!(sess
        .try_stage_guardian_qr_luma_frame_or_unlock(
            luma,
            dim as u32,
            dim as u32,
            VaultUnlockPosture::EphemeralRamOnly
        )
        .is_err());
    assert!(!sess.has_vault_key());
    assert!(sess.staged_guardian_quorum_progress().is_none());
}

#[test]
fn conn_kit_probe_bucket_vault_status_distinguishes_empty_vs_existing_without_passphrase() {
    let tenant = "probe-conn-tenant";

    // 1. Lazy unmaterialized / empty bucket returns UninitializedEmptyVault before passphrase entry.
    let empty_srv = TestS3Server::start_permissive();
    let empty_bucket = "fresh-lazy-bkt";
    let empty_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: empty_srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: empty_bucket.to_string(),
        access_key: "AKIA_PROBE_EMPTY".to_string(),
        secret_key: "SECRET_PROBE_EMPTY".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    let empty_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let empty_summary = empty_sess
        .import_kit_or_token_from_bytes(
            empty_kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("import empty conn kit");
    assert!(empty_summary.requires_vault_passphrase);
    assert!(!empty_sess.has_vault_key());
    assert_eq!(
        empty_sess
            .probe_bucket_vault_status()
            .expect("pre-passphrase probe on empty/lazy bucket"),
        BucketVaultStatus::UninitializedEmptyVault
    );
    assert!(!empty_sess.has_vault_key());
    assert!(empty_sess.get_config().passphrase.is_empty());

    // 2. Existing bucket with canary returns VerifiedExistingVault WITHOUT marking bucket verified,
    //    so a wrong passphrase is still rejected by verify_and_connect().
    let existing_srv = TestS3Server::start_permissive();
    let existing_bucket = "existing-canary-bkt";
    let mut seed_cfg = ConnectionConfig::default_config();
    seed_cfg.endpoint = existing_srv.endpoint();
    seed_cfg.tenant = tenant.to_string();
    seed_cfg.bucket = existing_bucket.to_string();
    seed_cfg.passphrase = "correct-vault-passphrase-99".to_string();
    let real_mk = S3nomiSession::new(seed_cfg)
        .derive_vault_key()
        .expect("derive real mk");
    let real_mk_hash = *blake3::hash(&real_mk).as_bytes();
    let canary = crate::crypto_v3::build_vault_canary_v3(real_mk, existing_bucket, tenant)
        .expect("build canary");
    existing_srv.with_store(|st| {
        st.buckets.insert(existing_bucket.to_string());
        st.objects.insert(
            (
                existing_bucket.to_string(),
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY.to_string(),
            ),
            StoredMockObject::new(
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY,
                canary.to_vec(),
                "spooled",
            ),
        );
    });
    let existing_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: existing_srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: existing_bucket.to_string(),
        access_key: "AKIA_PROBE_EXIST".to_string(),
        secret_key: "SECRET_PROBE_EXIST".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    let existing_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let existing_summary = existing_sess
        .import_kit_or_token_from_bytes(
            existing_kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("import existing conn kit");
    assert!(existing_summary.requires_vault_passphrase);
    assert!(!existing_sess.has_vault_key());
    assert_eq!(
        existing_sess
            .probe_bucket_vault_status()
            .expect("pre-passphrase probe on existing canary bucket"),
        BucketVaultStatus::VerifiedExistingVault
    );
    assert!(
        !existing_sess
            .read_inner()
            .vault_auth
            .is_bucket_vault_verified(existing_bucket, &real_mk_hash),
        "keyless presence probe must NOT mark bucket cryptographically verified"
    );

    // Submitting a wrong passphrase must still fail verify_and_connect().
    let mut wrong_cfg = existing_sess.get_config();
    wrong_cfg.passphrase = "wrong-vault-passphrase-00".to_string();
    existing_sess.update_config(wrong_cfg);
    assert!(
        existing_sess.verify_and_connect().is_err(),
        "wrong passphrase must be rejected after keyless presence probe"
    );
}

#[test]
fn rotate_kit_preserves_vault_keys_verified_buckets_and_canary_guard() {
    let srv = TestS3Server::start_permissive();
    srv.with_store(|st| {
        st.buckets.insert("vault-a".to_string());
        st.buckets.insert("vault-b".to_string());
    });

    let vk = [0x91u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: "rotate-tenant".to_string(),
        bucket: "vault-a".to_string(),
        access_key: "AKIA_OLD".to_string(),
        secret_key: "SECRET_OLD_123".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };

    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    sess.import_kit_or_token_from_bytes(
        claim_kit.to_canonical_json_bytes().unwrap().to_vec(),
        VaultUnlockPosture::ColdKitOrGuardian,
    )
    .unwrap();
    sess.set_metrics_token(Some("stale-bearer-token".to_string()));
    sess.verify_and_connect()
        .expect("initial verify_and_connect");
    assert!(sess.is_vault_canary_enforcement_active());
    sess.select_bucket("vault-b".to_string());
    assert_eq!(sess.current_bucket(), "vault-b");
    let expected_mk = sess.derive_vault_key().unwrap();
    let expected_words = sess
        .export_complete_recovery_kit_bundle()
        .unwrap()
        .bip39_words
        .clone();

    // Import same-tenant S3 rotation kit (`"m": "rotate"`, empty `bkt`).
    let rotate_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: srv.endpoint(),
        tenant: "rotate-tenant".to_string(),
        bucket: String::new(),
        access_key: "AKIA_ROTATED_NEW".to_string(),
        secret_key: "SECRET_ROTATED_NEW_456".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Cleartext,
    };
    let rotate_summary = sess
        .import_kit_or_token_from_bytes(
            rotate_kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::SealedLocalProfile,
        )
        .expect("rotate kit import");

    assert_eq!(rotate_summary.access_key, "AKIA_ROTATED_NEW");
    assert_eq!(rotate_summary.bucket, "vault-b");
    assert_eq!(sess.current_bucket(), "vault-b");
    assert_eq!(sess.get_config().access_key, "AKIA_ROTATED_NEW");
    assert_eq!(sess.get_config().secret_key, "SECRET_ROTATED_NEW_456");
    assert_eq!(sess.derive_vault_key().unwrap(), expected_mk);
    assert_eq!(
        sess.export_complete_recovery_kit_bundle()
            .unwrap()
            .bip39_words,
        expected_words
    );
    assert!(sess.is_vault_canary_enforcement_active());
    assert_eq!(sess.get_metrics_token(), None);

    // Mismatched tenant or endpoint or locked vault rejects `"rotate"`.
    let bad_tenant_rotate = {
        let mut cloned = rotate_kit.clone();
        cloned.tenant = "other-tenant".to_string();
        cloned
    };
    assert_eq!(
        sess.import_kit_or_token_from_bytes(
            bad_tenant_rotate
                .to_setup_token()
                .unwrap()
                .as_bytes()
                .to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidTenantName
    );
    let locked_sess = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(
        locked_sess
            .import_kit_or_token_from_bytes(
                rotate_kit.to_setup_token().unwrap().as_bytes().to_vec(),
                VaultUnlockPosture::ColdKitOrGuardian,
            )
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
}

#[test]
fn guardian_shares_and_sealed_profile_roundtrip_with_downgrade_guards() {
    let dir = TempTestDir::new("s3nomi_33_1_sealed_profile");
    let srv = TestS3Server::start_permissive();
    let tenant = "guardian-tenant";
    let bucket = "guardian-vault";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
    });

    let master_key = *SAMPLE_TEST_VAULT_KEY;
    let claim = GuardianClaimPayloadV1 {
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_GUARDIAN".to_string(),
        secret_key: "SECRET_GUARDIAN_789".to_string(),
        vault_key: master_key,
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&claim, 2, 3).unwrap();
    let kit0 = GuardianKitFileV1::from_card_and_optional_manifest(&minted.shares[0], None)
        .unwrap()
        .to_json_bytes()
        .unwrap()
        .to_vec();
    let qr2 = minted.shares[2].qr_uri.as_bytes().to_vec();

    // Insufficient quorum fails.
    let single_err = S3nomiSession::new(ConnectionConfig::default_config())
        .unlock_with_guardian_shares(vec![qr2.clone()], VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap_err();
    assert_eq!(single_err.code, S3nomiErrorCode::GuardianInsufficientShares);

    // 2-of-3 across mixed .s3nomi-guardian-kit JSON + QR URI succeeds.
    let g_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let g_sum = g_sess
        .unlock_with_guardian_shares(vec![kit0, qr2], VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap();
    assert_eq!(g_sum.tenant, tenant);
    assert_eq!(g_sum.bucket, bucket);
    assert_eq!(g_sess.derive_vault_key().unwrap(), master_key);

    // Passphrase strength policy checks.
    assert_eq!(
        validate_local_unlock_passphrase("   ".to_string(), true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    assert_eq!(
        validate_local_unlock_passphrase("123456".to_string(), false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::WeakLocalProfilePassphrase
    );
    assert!(validate_local_unlock_passphrase("123456".to_string(), true).unwrap());
    assert!(
        !validate_local_unlock_passphrase("correct horse battery staple".to_string(), false)
            .unwrap()
    );

    // Seal to disk with 0600 permissions + unlock online.
    let profile_path = dir.path().join("vault.s3nomi-profile.v3");
    let custom_arg = Some(profile_path.to_string_lossy().to_string());
    assert!(!has_native_sealed_profile(custom_arg.clone()));

    let written_path = g_sess
        .save_sealed_profile_to_disk(
            "TabletPin99!".to_string(),
            false,
            Some(COMPILED_SECURITY_EPOCH),
            custom_arg.clone(),
        )
        .expect("save_sealed_profile_to_disk");
    assert!(has_native_sealed_profile(custom_arg.clone()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&written_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let resumed = S3nomiSession::new(ConnectionConfig::default_config());
    let res_sum = resumed
        .unlock_from_native_sealed_profile(
            "TabletPin99!".to_string(),
            tenant.to_string(),
            Some(COMPILED_SECURITY_EPOCH),
            custom_arg.clone(),
            true,
        )
        .expect("unlock_from_native_sealed_profile");
    assert_eq!(res_sum.posture, VaultUnlockPosture::SealedLocalProfile);
    assert!(!res_sum.low_entropy_pin_warning);
    assert!(!res_sum.upgraded_security_epoch);
    assert!(resumed.is_gateway_session_active());
    assert_eq!(resumed.derive_vault_key().unwrap(), master_key);

    // Higher floor or higher sealed_epoch triggers ProfileSecurityEpochDowngrade before Argon2id.
    let raw_bytes = std::fs::read(&written_path).unwrap();
    let err_floor = S3nomiSession::new(ConnectionConfig::default_config())
        .unlock_from_sealed_profile_bytes(
            raw_bytes,
            "TabletPin99!".to_string(),
            tenant.to_string(),
            Some(COMPILED_SECURITY_EPOCH + 1),
            false,
        )
        .unwrap_err();
    assert_eq!(
        err_floor.code,
        S3nomiErrorCode::ProfileSecurityEpochDowngrade
    );

    let future_payload = SealedProfilePayload {
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_GUARDIAN".to_string(),
        secret_key: "SECRET_GUARDIAN_789".to_string(),
        vault_key: None,
        master_key,
        path_mode: ProfilePathMode::Siv,
    };
    let future_blob = seal_profile_bytes_with_epoch(
        &future_payload,
        "StrongerPassphrase!2027",
        false,
        None,
        None,
        COMPILED_SECURITY_EPOCH + 1,
    )
    .unwrap();
    let err_future = S3nomiSession::new(ConnectionConfig::default_config())
        .unlock_from_sealed_profile_bytes(
            future_blob.to_vec(),
            "WrongPassphrase".to_string(),
            tenant.to_string(),
            None,
            false,
        )
        .unwrap_err();
    assert_eq!(
        err_future.code,
        S3nomiErrorCode::ProfileSecurityEpochDowngrade
    );

    assert!(delete_native_sealed_profile(custom_arg.clone()).unwrap());
    assert!(!has_native_sealed_profile(custom_arg));
}

#[test]
fn keyless_offline_manifest_recovery_supports_all_five_materials_and_guardian_sidecar() {
    let dir = TempTestDir::new("s3nomi_33_1_offline_recovery");
    let vk = [0x77u8; 32];
    let tenant = "offline-keyless-tenant";
    let bucket = "offline-keyless-vault";
    let keyless_mk = derive_master_key_from_vault_key(&vk, tenant).unwrap();

    let entries = vec![ManifestEntry {
        key: "docs/recovery.txt".to_string(),
        size: 128,
        etag: String::new(),
        datamap: "autonomi://{\"chunks\":[\"abc\"]}".to_string(),
        batch_offset: 0,
        file_length: 128,
        created_at: "2026-12-13T00:00:00Z".to_string(),
        version_id: None,
        is_latest: Some(true),
        standalone: false,
        s3n_bind: None,
    }];
    let (sealed_manifest_keyless, _) = export_manifest_entries_to_bytes(
        entries.clone(),
        ManifestArchiveFormat::SealedV3,
        Some(keyless_mk),
        None,
    )
    .unwrap();
    assert_eq!(&sealed_manifest_keyless[..4], &ENVELOPE_MAGIC_V3);

    // 1. Recovery Kit bytes (`"m": "claim"`) with blank tenant auto-inferred
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_OFF".to_string(),
        secret_key: "SECRET_OFF".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let mut mat1 = OfflineRecoveryKeyMaterial::default();
    mat1.kit_or_token_bytes = claim_kit.to_setup_token().unwrap().as_bytes().to_vec();
    let s1 = S3nomiSession::new(ConnectionConfig::default_config());
    let sum1 = s1
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_manifest_keyless.clone(),
            bucket.to_string(),
            String::new(),
            mat1,
            false,
        )
        .expect("offline kit recovery");
    assert_eq!(sum1.object_count, 1);
    assert!(s1.is_oob_recovery_only());
    assert_eq!(s1.derive_vault_key().unwrap(), keyless_mk);

    // 2. 24-word BIP-39 phrase + tenant_id via local file path
    let manifest_path = dir.path().join("keyless.s3nomi-manifest.v3");
    std::fs::write(&manifest_path, &sealed_manifest_keyless).unwrap();
    let phrase = encode_vault_key_bip39_words(hex::encode(vk))
        .unwrap()
        .join(" ");
    let mut mat2 = OfflineRecoveryKeyMaterial::default();
    mat2.bip39_phrase = phrase;
    let s2 = S3nomiSession::new(ConnectionConfig::default_config());
    let sum2 = s2
        .mount_offline_manifest_recovery_with_material_from_path(
            manifest_path.to_string_lossy().to_string(),
            bucket.to_string(),
            tenant.to_string(),
            mat2,
            false,
        )
        .expect("offline bip39 path recovery");
    assert_eq!(sum2.object_count, 1);
    assert_eq!(s2.derive_vault_key().unwrap(), keyless_mk);

    // 3. Sealed `.s3nomi-profile.v3` + Local Unlock Passphrase
    let prof_payload = SealedProfilePayload {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_OFF".to_string(),
        secret_key: "SECRET_OFF".to_string(),
        vault_key: Some(vk),
        master_key: keyless_mk,
        path_mode: ProfilePathMode::Siv,
    };
    let sealed_profile = seal_profile_bytes_with_epoch(
        &prof_payload,
        "StrongOfflineUnlock!26",
        false,
        None,
        None,
        COMPILED_SECURITY_EPOCH,
    )
    .unwrap();
    let mut mat3 = OfflineRecoveryKeyMaterial::default();
    mat3.sealed_profile_bytes = sealed_profile.to_vec();
    mat3.local_profile_passphrase = "StrongOfflineUnlock!26".to_string();
    let s3 = S3nomiSession::new(ConnectionConfig::default_config());
    let sum3 = s3
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_manifest_keyless.clone(),
            bucket.to_string(),
            tenant.to_string(),
            mat3,
            false,
        )
        .expect("offline sealed profile recovery");
    assert_eq!(sum3.object_count, 1);
    assert_eq!(s3.derive_vault_key().unwrap(), keyless_mk);

    // 4. Guardian Shares: both `K_rec`-sealed guardian manifest sidecar AND embedded kit JSON
    let g_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_OFF".to_string(),
        secret_key: "SECRET_OFF".to_string(),
        vault_key: keyless_mk,
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&g_claim, 2, 3).unwrap();
    let k_rec_sealed =
        seal_manifest_for_guardian_set(&minted.k_rec, &sealed_manifest_keyless).unwrap();
    let kit_with_manifest =
        GuardianKitFileV1::from_card_and_optional_manifest(&minted.shares[0], Some(&k_rec_sealed))
            .unwrap()
            .to_json_bytes()
            .unwrap()
            .to_vec();
    let share_b = minted.shares[1].fragment_uri.as_bytes().to_vec();

    // 4a. K_rec-sealed manifest passed via bytes
    let mut mat4a = OfflineRecoveryKeyMaterial::default();
    mat4a.guardian_share_inputs = vec![kit_with_manifest.clone(), share_b.clone()];
    let s4a = S3nomiSession::new(ConnectionConfig::default_config());
    let sum4a = s4a
        .mount_offline_manifest_recovery_with_material_from_bytes(
            k_rec_sealed.to_vec(),
            bucket.to_string(),
            String::new(),
            mat4a,
            false,
        )
        .expect("offline guardian K_rec manifest recovery");
    assert_eq!(sum4a.object_count, 1);
    assert_eq!(s4a.derive_vault_key().unwrap(), keyless_mk);

    // 4b. `.s3nomi-guardian-kit` JSON file path + guardian shares
    let kit_path = dir.path().join("share0.s3nomi-guardian-kit");
    std::fs::write(&kit_path, &kit_with_manifest).unwrap();
    let mut mat4b = OfflineRecoveryKeyMaterial::default();
    mat4b.guardian_share_inputs = vec![kit_with_manifest, share_b];
    let s4b = S3nomiSession::new(ConnectionConfig::default_config());
    let sum4b = s4b
        .mount_offline_manifest_recovery_with_material_from_path(
            kit_path.to_string_lossy().to_string(),
            bucket.to_string(),
            tenant.to_string(),
            mat4b,
            false,
        )
        .expect("offline guardian kit json path recovery");
    assert_eq!(sum4b.object_count, 1);

    // 5. Master Passphrase (`Argon2id`) manifest unseal
    let (sealed_pw_manifest, _) = export_manifest_entries_to_bytes(
        entries,
        ManifestArchiveFormat::SealedV3,
        Some(*SAMPLE_TEST_VAULT_KEY),
        None,
    )
    .unwrap();
    let mut mat5 = OfflineRecoveryKeyMaterial::default();
    mat5.passphrase = "UnitVaultPassphrase!2026".to_string();
    let s5 = S3nomiSession::new(ConnectionConfig::default_config());
    let sum5 = s5
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_pw_manifest,
            bucket.to_string(),
            "test-tenant".to_string(),
            mat5,
            false,
        )
        .expect("offline master passphrase material recovery");
    assert_eq!(sum5.object_count, 1);
    assert_eq!(s5.derive_vault_key().unwrap(), *SAMPLE_TEST_VAULT_KEY);
}

#[test]
fn export_complete_recovery_kit_rejects_unwarmed_passphrase_without_argon2id() {
    let pw_sess = S3nomiSession::new(sample_valid_config());
    assert!(!pw_sess.has_cached_vault_key());
    let err = pw_sess
        .export_complete_recovery_kit_bundle()
        .expect_err("passphrase session must reject Complete Recovery Kit export");
    assert_eq!(err.code, S3nomiErrorCode::MissingVaultKey);
    assert!(
        !pw_sess.has_cached_vault_key(),
        "export_complete_recovery_kit_bundle must fail closed without running Argon2id"
    );
}

#[test]
fn save_sealed_profile_epoch_floor_preserves_existing_file() {
    let dir = TempTestDir::new("s3nomi_33_1_epoch_floor");
    let vk = [0x55u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: "epoch-tenant".to_string(),
        bucket: "epoch-vault".to_string(),
        access_key: "AKIA_EPOCH".to_string(),
        secret_key: "SECRET_EPOCH".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    sess.import_kit_or_token_from_bytes(
        claim_kit.to_canonical_json_bytes().unwrap().to_vec(),
        VaultUnlockPosture::ColdKitOrGuardian,
    )
    .unwrap();

    let profile_path = dir.path().join("existing.s3nomi-profile.v3");
    let custom_arg = Some(profile_path.to_string_lossy().to_string());
    let written = sess
        .save_sealed_profile_to_disk(
            "InitialStrongPass!26".to_string(),
            false,
            Some(COMPILED_SECURITY_EPOCH),
            custom_arg.clone(),
        )
        .expect("initial sealed profile save");
    let before_bytes = std::fs::read(&written).unwrap();

    let err = sess
        .save_sealed_profile_to_disk(
            "RotatedStrongPass!26".to_string(),
            false,
            Some(COMPILED_SECURITY_EPOCH + 1),
            custom_arg,
        )
        .expect_err("epoch floor above COMPILED_SECURITY_EPOCH must fail closed");
    assert_eq!(err.code, S3nomiErrorCode::ProfileSecurityEpochDowngrade);
    assert_eq!(
        std::fs::read(&written).unwrap(),
        before_bytes,
        "failed epoch check must not overwrite existing profile file on disk"
    );
}

#[test]
fn read_verified_local_secret_file_enforces_bounds_and_rejects_symlinks() {
    let dir = TempTestDir::new("s3nomi_33_1_verified_reader");
    let secret_path = dir.path().join("sample.s3nomi-kit");
    let payload = br#"{"v":1,"m":"claim","ak":"AKIA","sk":"SECRET"}"#;
    std::fs::write(&secret_path, payload).unwrap();

    let path_str = secret_path.to_string_lossy().to_string();
    let ok_bytes = read_verified_local_secret_file(path_str.clone(), 4096)
        .expect("read_verified_local_secret_file regular file");
    assert_eq!(ok_bytes, payload);

    let exact_cap = read_verified_local_secret_file(path_str.clone(), payload.len() as u64)
        .expect("read_verified_local_secret_file exact max_bytes");
    assert_eq!(exact_cap, payload);

    let err_too_large =
        read_verified_local_secret_file(path_str.clone(), (payload.len() - 1) as u64)
            .expect_err("oversized file must fail before reading");
    assert_eq!(err_too_large.code, S3nomiErrorCode::ObjectTooLargeForBuffer);

    let err_zero_cap = read_verified_local_secret_file(path_str.clone(), 0)
        .expect_err("zero max_bytes must fail closed");
    assert_eq!(err_zero_cap.code, S3nomiErrorCode::ObjectTooLargeForBuffer);

    let err_above_global_cap = read_verified_local_secret_file(path_str, 64 * 1024 * 1024 + 1)
        .expect_err("cap > 64 MiB must fail closed");
    assert_eq!(
        err_above_global_cap.code,
        S3nomiErrorCode::ObjectTooLargeForBuffer
    );

    #[cfg(unix)]
    {
        let symlink_path = dir.path().join("link.s3nomi-kit");
        std::os::unix::fs::symlink(&secret_path, &symlink_path).unwrap();
        let sym_err =
            read_verified_local_secret_file(symlink_path.to_string_lossy().to_string(), 4096)
                .expect_err("symlink secret file must be rejected");
        assert_eq!(sym_err.code, S3nomiErrorCode::FilesystemSecurity);
    }
}

#[test]
fn test_vault_path_mode_defaults_encode_sync_and_encrypted_siv_end_to_end() {
    let dir = TempTestDir::new("s3nomi_siv_e2e");
    let srv = TestS3Server::start_permissive();
    srv.set_shares_eligible(true);
    let tenant = "siv-e2e-tenant";
    let bucket = "siv-e2e-bucket";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
    });

    // 1. Default initialization contract:
    //    - both empty-passphrase and manual-passphrase sessions default to EncryptedSiv (`pm: "siv"`)
    //      unless explicitly overridden to Cleartext
    let empty_sess = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(
        empty_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    assert_eq!(
        empty_sess
            .encode_wire_object_key("docs/tax.pdf".to_string(), Some(bucket.to_string()))
            .expect_err("encode_wire_object_key must fail without Argon2id when key uncached")
            .code,
        S3nomiErrorCode::MissingVaultKey
    );

    let pw_sess = S3nomiSession::new(ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_PW".to_string(),
        secret_key: "SK_PW".to_string(),
        passphrase: "ManualPassphrase!2026".to_string(),
    });
    assert_eq!(
        pw_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    assert!(!pw_sess.has_cached_vault_key());
    assert_eq!(
        pw_sess
            .encode_wire_object_key("/docs/tax.pdf".to_string(), Some(bucket.to_string()))
            .expect_err("encode_wire_object_key must fail without Argon2id when key uncached")
            .code,
        S3nomiErrorCode::MissingVaultKey
    );
    pw_sess.set_object_path_encryption_mode(ObjectPathEncryptionMode::Cleartext);
    assert_eq!(
        pw_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::Cleartext
    );
    assert_eq!(
        pw_sess
            .encode_wire_object_key("/docs/tax.pdf".to_string(), Some(bucket.to_string()))
            .unwrap(),
        "docs/tax.pdf"
    );
    pw_sess.set_object_path_encryption_mode(ObjectPathEncryptionMode::EncryptedSiv);
    assert_eq!(
        pw_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );

    // 2. Claim a Keyless vault in EncryptedSiv mode (`pm: "siv"`).
    let vk = [0x63u8; 32];
    let mk = derive_master_key_from_vault_key(&vk, tenant).unwrap();
    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_SIV".to_string(),
        secret_key: "SK_SIV_SECRET".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    let summary = sess
        .import_kit_or_token_from_bytes(
            kit.to_canonical_json_bytes().unwrap().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("import SIV claim kit");
    assert_eq!(summary.path_mode, KeylessPathMode::Siv);
    assert_eq!(
        sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    sess.verify_and_connect().expect("verify_and_connect SIV");

    // 3. Upload small object (`docs/2026/tax_return.pdf`) & standalone shareable (`photos/vacation.jpg`)
    //    + streaming upload (`big/video.bin`) via `begin_streaming_upload`.
    let tax_bytes = b"confidential-tax-return-2026".to_vec();
    let tax_wire = sess
        .encode_wire_object_key("docs/2026/tax_return.pdf".to_string(), None)
        .unwrap();
    assert_ne!(tax_wire, "docs/2026/tax_return.pdf");
    assert!(!tax_wire.contains("docs"));
    assert!(!tax_wire.contains("tax_return"));
    assert_eq!(tax_wire.matches('/').count(), 2);
    assert_eq!(
        tax_wire,
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, "docs/2026/tax_return.pdf").unwrap()
    );

    let tax_meta = sess
        .upload_object("docs/2026/tax_return.pdf".to_string(), tax_bytes.clone())
        .expect("upload tax_return.pdf in SIV");
    assert_eq!(tax_meta.key, "docs/2026/tax_return.pdf");

    // Standalone object for 35.3 Share Link testing (committed autonomi:// datamap in MockS3Store).
    let vacation_plain = b"vacation-jpeg-payload-siv-share-test".to_vec();
    let vac_meta = sess
        .upload_object_with_options(
            "photos/vacation.jpg".to_string(),
            vacation_plain.clone(),
            true,
            true,
            None,
        )
        .expect("upload standalone vacation.jpg in SIV");
    assert_eq!(vac_meta.key, "photos/vacation.jpg");
    let vac_wire =
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, "photos/vacation.jpg").unwrap();
    let sample_dm = {
        let h0 = "11".repeat(32);
        let h1 = "22".repeat(32);
        format!(
            "autonomi://{{\"chunk_identifiers\":[{{\"index\":0,\"dst_hash\":\"{h0}\",\"src_hash\":\"{h1}\",\"src_size\":1024}}],\"child\":null}}"
        )
    };
    srv.with_store(|st| {
        // Store SIV wire keys ONLY on gateway (zero plaintext keys for SIV objects!).
        assert!(!st
            .objects
            .contains_key(&(bucket.to_string(), "docs/2026/tax_return.pdf".to_string())));
        assert!(st
            .objects
            .contains_key(&(bucket.to_string(), tax_wire.clone())));
        assert!(st
            .objects
            .contains_key(&(bucket.to_string(), vac_wire.clone())));
        let vac_obj = st
            .objects
            .get_mut(&(bucket.to_string(), vac_wire.clone()))
            .unwrap();
        vac_obj.standalone = true;
        vac_obj.datamap = sample_dm.clone();
        vac_obj.batch_offset = 0;
        vac_obj.file_length = vac_obj.bytes.len() as u64;
    });

    // Multi-part streaming upload & streaming download under SIV + 38.1 s3n-bind verification.
    let stream_plain = b"streaming-upload-siv-contents-2026".to_vec();
    let stream_wire =
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, "docs/2026/stream.bin").unwrap();
    let up_sess = sess
        .begin_streaming_upload(
            "docs/2026/stream.bin".to_string(),
            stream_plain.len() as u64,
            false,
            None,
        )
        .expect("begin_streaming_upload SIV");
    let stream_meta = sess
        .upload_streaming_chunk(&up_sess, stream_plain.clone(), true)
        .expect("upload_streaming_chunk SIV")
        .expect("completed stream meta");
    assert_eq!(stream_meta.key, "docs/2026/stream.bin");
    assert!(stream_meta.s3n_bind.is_some());

    // Clear catalog & re-sync via `sync_from_gateway` AND `GatewayListSource` with prefix -> verify logical keys!
    sess.forget_credentials();
    sess.import_kit_or_token_from_bytes(
        kit.to_canonical_json_bytes().unwrap().to_vec(),
        VaultUnlockPosture::ColdKitOrGuardian,
    )
    .unwrap();
    sess.verify_and_connect().unwrap();
    let synced_count = sess.sync_from_gateway().expect("sync_from_gateway SIV");
    assert_eq!(synced_count, 3);
    let listed_keys: Vec<String> = sess.list_objects().into_iter().map(|o| o.key).collect();
    assert!(listed_keys.contains(&"docs/2026/tax_return.pdf".to_string()));
    assert!(listed_keys.contains(&"docs/2026/stream.bin".to_string()));
    assert!(listed_keys.contains(&"photos/vacation.jpg".to_string()));

    // GatewayListSource prefix listing sends encrypted SIV prefix & yields logical keys.
    let src = sess.object_stream_source();
    let mut prefix_items = Vec::new();
    crate::api::client::transfers::for_each_gateway_object_page_with_prefix(
        &src,
        Some("docs/2026/"),
        |page| {
            prefix_items.extend(page);
            Ok(())
        },
    )
    .expect("prefix stream source SIV");
    assert_eq!(prefix_items.len(), 2);
    assert!(prefix_items.iter().all(|o| o.key.starts_with("docs/2026/")));
    let expected_wire_prefix =
        crate::crypto_v3::encrypt_siv_listing_prefix(&mk, bucket, "docs/2026/").unwrap();
    let expected_pct_prefix = expected_wire_prefix.replace('/', "%2F");
    assert!(
        srv.recorded_requests().iter().any(|r| {
            r.method == "GET" && r.query_param("prefix") == Some(expected_pct_prefix.as_str())
        }),
        "ListObjectsV2 must query encrypted SIV prefix"
    );

    // Download via payload, path, AND streaming download (verifying s3n-bind in SIV!).
    assert_eq!(
        sess.download_object_to_payload("docs/2026/tax_return.pdf".to_string())
            .expect("payload download SIV")
            .get_data(),
        tax_bytes.as_slice()
    );
    let dl_path = dir.path().join("tax_return.pdf");
    sess.download_object_to_path(
        "docs/2026/tax_return.pdf".to_string(),
        dl_path.to_string_lossy().to_string(),
        false,
    )
    .expect("path download SIV");
    assert_eq!(std::fs::read(&dl_path).unwrap(), tax_bytes);

    let stream_dl = sess
        .begin_streaming_download("docs/2026/stream.bin".to_string(), None)
        .expect("begin_streaming_download SIV");
    let mut reassembled = Vec::new();
    while let Some(chunk) = sess.read_next_streaming_download_chunk(&stream_dl).unwrap() {
        reassembled.extend(chunk);
    }
    assert_eq!(reassembled, stream_plain);
    assert!(srv.with_store(|st| st
        .objects
        .contains_key(&(bucket.to_string(), stream_wire.clone()))));

    // 4. 35.3 Share Link on SIV standalone object: gateway sees wire key, S3S\x01 capsule carries decrypted filename!
    let minted = sess
        .create_object_share_link(
            "photos/vacation.jpg".to_string(),
            None,
            true,
            Some(3600),
            None,
            false,
            Some("https://share.s3nomi.example".to_string()),
        )
        .expect("create_object_share_link SIV");
    assert_eq!(minted.key, "photos/vacation.jpg");
    assert_eq!(minted.display_filename.as_deref(), Some("vacation.jpg"));
    let (stored_share_bucket, stored_share_key) = srv.with_store(|st| {
        let rec = st.shares.get(&minted.share_id).expect("share stored");
        (rec.bucket.clone(), rec.key.clone())
    });
    assert!(
        stored_share_bucket.is_empty() && stored_share_key.is_empty(),
        "object-blind gateway share record must store zero bucket/key metadata"
    );
    let _ = &vac_wire;
    let listed_shares = sess
        .list_object_share_links(Some("photos/vacation.jpg".to_string()), None)
        .expect("list_object_share_links SIV");
    assert_eq!(listed_shares.len(), 1);
    assert_eq!(listed_shares[0].key, "photos/vacation.jpg");

    // 5. Manifest export (SealedV3 + PlainNdjson) & offline mount in SIV mode.
    srv.with_store(|st| {
        if let Some(tax_obj) = st.objects.get_mut(&(bucket.to_string(), tax_wire.clone())) {
            tax_obj.datamap = sample_dm.clone();
            tax_obj.batch_offset = 0;
            tax_obj.file_length = tax_obj.bytes.len() as u64;
        }
    });
    let sealed_export = sess
        .export_bucket_recovery_manifest_to_bytes(RecoveryManifestExportFormat::SealedV3, None)
        .expect("export SealedV3 SIV");
    assert!(sealed_export.archive_bytes.starts_with(&ENVELOPE_MAGIC_V3));
    let ndjson_export = sess
        .export_bucket_recovery_manifest_to_bytes(RecoveryManifestExportFormat::PlainNdjson, None)
        .expect("export PlainNdjson SIV");
    let ndjson_text = String::from_utf8_lossy(&ndjson_export.archive_bytes);
    assert!(
        !ndjson_text.contains("tax_return.pdf") && !ndjson_text.contains("vacation.jpg"),
        "PlainNdjson must keep SIV wire keys encrypted on disk: {ndjson_text}"
    );
    for rec_bytes in [
        sealed_export.archive_bytes.clone(),
        ndjson_export.archive_bytes.clone(),
    ] {
        let mut mat = OfflineRecoveryKeyMaterial::default();
        mat.kit_or_token_bytes = kit.to_setup_token().unwrap().as_bytes().to_vec();
        let rec_sess = S3nomiSession::new(ConnectionConfig::default_config());
        let sum = rec_sess
            .mount_offline_manifest_recovery_with_material_from_bytes(
                rec_bytes,
                bucket.to_string(),
                String::new(),
                mat,
                false,
            )
            .expect("mount SIV offline manifest");
        assert_eq!(sum.object_count, 2);
        let rec_keys: Vec<String> = rec_sess.list_objects().into_iter().map(|o| o.key).collect();
        assert!(rec_keys.contains(&"docs/2026/tax_return.pdf".to_string()));
        assert!(rec_keys.contains(&"photos/vacation.jpg".to_string()));
    }

    // 6. Mixed-bucket external cleartext fallback: external uploader uploads a cleartext key
    //    encrypted with the vault master key; session syncs, downloads, AND on overwrite upgrades to SIV.
    let ext_plain = b"external-cleartext-writer-payload".to_vec();
    let mut ext_wire = ext_plain.clone();
    crate::crypto_v3::seal_single_chunk_v3_in_place(&mut ext_wire, mk).unwrap();
    let mut ext_hdr = [0u8; crate::crypto_v3::ENVELOPE_HEADER_LEN];
    ext_hdr.copy_from_slice(&ext_wire[..crate::crypto_v3::ENVELOPE_HEADER_LEN]);
    let ext_bind = crate::crypto_v3::derive_object_path_bind_tag_hex(
        &mk,
        bucket,
        "external/legacy.txt",
        &ext_hdr,
    );
    srv.with_store(|st| {
        let mut obj = StoredMockObject::new("external/legacy.txt", ext_wire, "spooled");
        obj.s3n_bind = Some(ext_bind);
        st.objects
            .insert((bucket.to_string(), "external/legacy.txt".to_string()), obj);
    });
    sess.sync_from_gateway().expect("sync mixed bucket");
    assert_eq!(
        sess.download_object_to_payload("external/legacy.txt".to_string())
            .expect("download external cleartext key inside SIV session")
            .get_data(),
        ext_plain.as_slice()
    );
    sess.upload_object(
        "external/legacy.txt".to_string(),
        b"re-uploaded-now-siv".to_vec(),
    )
    .expect("overwrite external cleartext key uploads under SIV");
    let new_ext_wire =
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, "external/legacy.txt").unwrap();
    assert!(srv.with_store(|st| st.objects.contains_key(&(bucket.to_string(), new_ext_wire))));

    // 7. Folder delete in SIV deletes only encrypted children under `docs/2026/` while preserving `photos/vacation.jpg`.
    let del_res = sess
        .delete_folder("docs/2026/".to_string())
        .expect("delete_folder SIV");
    assert_eq!(del_res, 2);
    srv.with_store(|st| {
        assert!(!st.objects.contains_key(&(bucket.to_string(), tax_wire)));
        assert!(!st.objects.contains_key(&(bucket.to_string(), stream_wire)));
        assert!(st.objects.contains_key(&(bucket.to_string(), vac_wire)));
    });
}

#[test]
fn test_pairing_relay_handle_qr_svg_visual_fingerprint_and_site_rotation() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    type SealedRelayEnvelope = (String, String, String);
    type RelaySlotEntry = (String, String, String, Option<SealedRelayEnvelope>);

    #[derive(Default)]
    struct RelayState {
        next_idx: usize,
        slots: std::collections::HashMap<String, RelaySlotEntry>,
        consume_202_first: bool,
        polled_202_once: bool,
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock relay");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().unwrap();
    let relay_origin = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let state = Arc::new(Mutex::new(RelayState {
        consume_202_first: true,
        ..RelayState::default()
    }));
    let state_bg = Arc::clone(&state);

    let relay_handle = thread::spawn(move || {
        let slot_ids = ["K7M4", "P8N3", "R9Q2", "W4X7"];
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let mut content_len = 0usize;
                    let mut headers = std::collections::HashMap::new();
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        let t = line.trim_end_matches(['\r', '\n']);
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    let mut st = state_bg.lock().unwrap();
                    let (code, status_txt, resp_body) =
                        if method == "POST" && target == "/api/pair/init" {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let idx = st.next_idx;
                            st.next_idx += 1;
                            let sid = slot_ids[idx % slot_ids.len()].to_string();
                            let tok = format!("tok_{idx}");
                            st.slots.insert(
                                sid.clone(),
                                (
                                    tok.clone(),
                                    req["app_x25519_pk"].as_str().unwrap().to_string(),
                                    req["app_mlkem768_ek"].as_str().unwrap().to_string(),
                                    None,
                                ),
                            );
                            (
                                200,
                                "OK",
                                serde_json::json!({
                                    "slot_id": sid,
                                    "consume_token": tok,
                                    "expires_in": 120,
                                })
                                .to_string(),
                            )
                        } else if method == "GET" && target.starts_with("/api/pair/lookup?slot=") {
                            let sid = target.trim_start_matches("/api/pair/lookup?slot=");
                            if let Some((_tok, pk, ek, _)) = st.slots.get(sid) {
                                (
                                    200,
                                    "OK",
                                    serde_json::json!({
                                        "slot_id": sid,
                                        "app_x25519_pk": pk,
                                        "app_mlkem768_ek": ek,
                                    })
                                    .to_string(),
                                )
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/api/pair/seal" {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let sid = req["slot_id"].as_str().unwrap();
                            if let Some(entry) = st.slots.get_mut(sid) {
                                entry.3 = Some((
                                    req["sender_x25519_pk"].as_str().unwrap().to_string(),
                                    req["mlkem768_ct"].as_str().unwrap().to_string(),
                                    req["ciphertext"].as_str().unwrap().to_string(),
                                ));
                                (200, "OK", r#"{"ok":true}"#.to_string())
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/api/pair/consume" {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let sid = req["slot_id"].as_str().unwrap();
                            if st.consume_202_first && !st.polled_202_once {
                                st.polled_202_once = true;
                                (202, "Accepted", r#"{"status":"pending"}"#.to_string())
                            } else if let Some(entry) = st.slots.get_mut(sid) {
                                if let Some((spk, ct, ciph)) = entry.3.take() {
                                    (
                                        200,
                                        "OK",
                                        serde_json::json!({
                                            "sender_x25519_pk": spk,
                                            "mlkem768_ct": ct,
                                            "ciphertext": ciph,
                                        })
                                        .to_string(),
                                    )
                                } else {
                                    (202, "Accepted", r#"{"status":"pending"}"#.to_string())
                                }
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/account/rotate-key" {
                            (
                                200,
                                "OK",
                                serde_json::json!({
                                    "tenant_id": "pair-tenant",
                                    "bucket": "",
                                    "access_key": "AKIA_SITE_ROT_9",
                                    "secret_key": "SK_SITE_ROT_999",
                                    "endpoint_url": "https://s3.s3nomi.example",
                                })
                                .to_string(),
                            )
                        } else {
                            (404, "Not Found", "{}".to_string())
                        };
                    let hdr = format!(
                        "HTTP/1.1 {code} {status_txt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(resp_body.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Build sender claim session & QR SVG.
    let vk = [0x88u8; 32];
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: "pair-tenant".to_string(),
        bucket: "pair-bucket".to_string(),
        access_key: "AKIA_ORIG_1".to_string(),
        secret_key: "SK_ORIG_1".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let sender = S3nomiSession::new(ConnectionConfig::default_config());
    sender
        .import_kit_or_token_from_bytes(
            claim_kit.to_canonical_json_bytes().unwrap().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap();

    // 1. Visual fingerprint + single-<path> WCAG AAA SVG QR -> import_claim_qr_payload roundtrip.
    let sender_fp = sender
        .visual_vault_and_build_fingerprint()
        .expect("visual_vault_and_build_fingerprint on unlocked session");
    assert_eq!(sender_fp.split('-').count(), 3);
    assert!(S3nomiSession::new(ConnectionConfig::default_config())
        .visual_vault_and_build_fingerprint()
        .is_none());

    let svg = sender
        .render_active_claim_qr_svg()
        .expect("render_active_claim_qr_svg");
    assert!(
        svg.contains("<svg")
            && svg.contains("fill=\"#000000\"")
            && svg.contains("fill=\"#ffffff\"")
            && svg.contains("aria-label=\"QR Code\"")
    );
    let svg_without_ns = svg
        .replace(r#"xmlns="http://www.w3.org/2000/svg""#, "")
        .to_ascii_lowercase();
    for forbidden in ["s3nomi", "guardian", "claim", "vault", "safe", "://"] {
        assert!(
            !svg_without_ns.contains(forbidden),
            "render_active_claim_qr_svg leaked {forbidden:?}"
        );
    }
    let qr_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let qr_sum = qr_sess
        .import_claim_qr_payload(svg, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("import_claim_qr_payload from rendered single-<path> SVG");
    assert_eq!(qr_sum.tenant, "pair-tenant");
    assert_eq!(
        qr_sess.visual_vault_and_build_fingerprint().as_deref(),
        Some(sender_fp.as_str())
    );

    // 2. SLOT4-SAS4-PIN4 pairing for "claim" (with 202 pending -> 200 consume).
    let receiver = S3nomiSession::new(ConnectionConfig::default_config());
    let (handle_claim, info_claim) = receiver
        .start_pairing_code_session(Some(relay_origin.clone()))
        .expect("start_pairing_code_session claim");
    assert_eq!(info_claim.expires_in_secs, 120);
    let dbg_handle = format!("{handle_claim:?}");
    assert!(!dbg_handle.contains(&info_claim.formatted_code));
    assert!(dbg_handle.contains("***REDACTED***"));
    assert!(receiver
        .poll_and_apply_pairing_code(&handle_claim, VaultUnlockPosture::SealedLocalProfile)
        .expect("202 poll")
        .is_none());

    sender
        .seal_payload_to_remote_pairing_code(
            Some(relay_origin.clone()),
            info_claim.formatted_code.clone(),
            claim_kit.to_canonical_json_bytes().unwrap().to_vec(),
        )
        .expect("seal claim kit to pairing code");
    let outcome_claim = receiver
        .poll_and_apply_pairing_code(&handle_claim, VaultUnlockPosture::SealedLocalProfile)
        .expect("consume claim")
        .expect("Some outcome");
    assert!(!outcome_claim.reseal_profile_recommended);
    assert_eq!(
        outcome_claim.unlocked_profile.as_ref().unwrap().access_key,
        "AKIA_ORIG_1"
    );
    assert_eq!(
        receiver.visual_vault_and_build_fingerprint().as_deref(),
        Some(sender_fp.as_str())
    );

    // 3. SLOT4-SAS4-PIN4 "rotate" on SealedLocalProfile sets reseal_profile_recommended=true & preserves bucket/vk.
    receiver.apply_gateway_snapshot(crate::api::client::session::GatewaySnapshot {
        buckets: vec![
            "pair-bucket".to_string(),
            "active-rotated-bucket".to_string(),
        ],
        ..Default::default()
    });
    assert!(receiver.select_bucket("active-rotated-bucket".to_string()));
    let (handle_rot, info_rot) = receiver
        .start_pairing_code_session(Some(relay_origin.clone()))
        .unwrap();
    let rot_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Rotate,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: "pair-tenant".to_string(),
        bucket: String::new(),
        access_key: "AKIA_PAIR_ROT_2".to_string(),
        secret_key: "SK_PAIR_ROT_2".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Cleartext,
    };
    sender
        .seal_payload_to_remote_pairing_code(
            Some(relay_origin.clone()),
            info_rot.formatted_code.clone(),
            rot_kit.to_canonical_json_bytes().unwrap().to_vec(),
        )
        .unwrap();
    let outcome_rot = receiver
        .poll_and_apply_pairing_code(&handle_rot, VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap()
        .unwrap();
    assert!(
        outcome_rot.reseal_profile_recommended,
        "rotate on SealedLocalProfile must recommend resealing local profile"
    );
    assert_eq!(
        outcome_rot.unlocked_profile.as_ref().unwrap().bucket,
        "active-rotated-bucket"
    );
    assert_eq!(
        outcome_rot.unlocked_profile.as_ref().unwrap().path_mode,
        KeylessPathMode::Siv,
        "credential rotation must preserve vault's active path_mode"
    );

    // 4. rotate_s3_credentials_via_site calls POST /account/rotate-key and preserves derived_key & Cleartext/Siv mode.
    let site_rot = receiver
        .rotate_s3_credentials_via_site(Some(relay_origin.clone()), Some("en".to_string()))
        .expect("rotate_s3_credentials_via_site");
    assert_eq!(site_rot.access_key, "AKIA_SITE_ROT_9");
    assert_eq!(receiver.get_config().secret_key, "SK_SITE_ROT_999");
    assert_eq!(receiver.current_bucket(), "active-rotated-bucket");

    // 5. SLOT4-SAS4-PIN4 GuardianShare delivery stages in Rust ZeroizeOnDrop RAM & auto-unlocks at quorum.
    let g_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: "pair-tenant".to_string(),
        bucket: "pair-bucket".to_string(),
        access_key: "AKIA_G".to_string(),
        secret_key: "SK_G".to_string(),
        vault_key: derive_master_key_from_vault_key(&vk, "pair-tenant").unwrap(),
        keyless_vault_key: Some(vk),
        path_mode: GuardianPathMode::Siv,
    };
    let minted_g = mint_guardian_share_set(&g_claim, 2, 3).unwrap();
    let expected_set_code = hex::encode(&minted_g.set_id[..2]).to_uppercase();
    let sealed_man =
        seal_manifest_for_guardian_set(&minted_g.k_rec, b"guardian-manifest-payload").unwrap();
    let g_env_1 = crate::claim_pairing::ParsedClaimOrPairingPayloadV1::from_guardian_share(
        &minted_g.shares[0],
        Some(&sealed_man),
    )
    .unwrap();
    let g_env_2 = crate::claim_pairing::ParsedClaimOrPairingPayloadV1::from_guardian_share(
        &minted_g.shares[1],
        None,
    )
    .unwrap();

    let g_recv = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(g_recv.staged_guardian_quorum_progress().is_none());

    let (handle_g1, info_g1) = g_recv
        .start_pairing_code_session(Some(relay_origin.clone()))
        .unwrap();
    sender
        .seal_payload_to_remote_pairing_code(
            Some(relay_origin.clone()),
            info_g1.formatted_code.clone(),
            g_env_1.to_canonical_json_bytes().unwrap().to_vec(),
        )
        .unwrap();
    let outcome_g1 = g_recv
        .poll_and_apply_pairing_code(&handle_g1, VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap()
        .unwrap();
    assert!(outcome_g1.unlocked_profile.is_none());
    assert!(!outcome_g1.reseal_profile_recommended);
    assert!(!g_recv.has_vault_key());
    let progress_1 = outcome_g1
        .guardian_quorum_progress
        .as_ref()
        .expect("1-of-2 guardian quorum progress");
    assert_eq!(progress_1.set_code, expected_set_code);
    assert_eq!(progress_1.collected_shares, 1);
    assert_eq!(progress_1.required_threshold, 2);
    assert_eq!(progress_1.total_shares, 3);
    assert!(progress_1.has_manifest_sidecar);
    assert_eq!(
        g_recv.staged_guardian_quorum_progress().as_ref(),
        Some(progress_1)
    );
    let dbg_g1 = format!("{outcome_g1:?}");
    assert!(!dbg_g1.contains("AKIA_G"));
    assert!(!dbg_g1.contains("SK_G"));
    assert!(!dbg_g1.contains("S3G"));

    let (handle_g2, info_g2) = g_recv
        .start_pairing_code_session(Some(relay_origin.clone()))
        .unwrap();
    sender
        .seal_payload_to_remote_pairing_code(
            Some(relay_origin.clone()),
            info_g2.formatted_code.clone(),
            g_env_2.to_canonical_json_bytes().unwrap().to_vec(),
        )
        .unwrap();
    let outcome_g2 = g_recv
        .poll_and_apply_pairing_code(&handle_g2, VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap()
        .unwrap();
    assert!(!outcome_g2.reseal_profile_recommended);
    let g_summary = outcome_g2
        .unlocked_profile
        .as_ref()
        .expect("2nd guardian share must combine and unlock vault");
    assert_eq!(g_summary.tenant, "pair-tenant");
    assert_eq!(g_summary.bucket, "pair-bucket");
    assert_eq!(g_summary.access_key, "AKIA_G");
    assert_eq!(g_summary.path_mode, KeylessPathMode::Siv);
    let progress_2 = outcome_g2
        .guardian_quorum_progress
        .as_ref()
        .expect("completed guardian quorum progress");
    assert_eq!(progress_2.set_code, expected_set_code);
    assert_eq!(progress_2.collected_shares, 2);
    assert_eq!(progress_2.required_threshold, 2);
    assert_eq!(progress_2.total_shares, 3);
    assert!(progress_2.has_manifest_sidecar);
    assert!(
        g_recv.staged_guardian_quorum_progress().is_none(),
        "staged guardian shares must be zeroized & cleared immediately once quorum combines"
    );
    assert_eq!(g_recv.derive_vault_key().unwrap(), g_claim.vault_key);
    assert_eq!(g_recv.get_config().secret_key, "SK_G");

    // 6. SLOT4-SAS4-PIN4 "conn" setup kit enters passphrase mode without minting vk or backup gate.
    let s3_srv = TestS3Server::start_permissive();
    s3_srv.with_store(|st| {
        st.buckets.insert("conn-fresh-bucket".to_string());
    });
    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: s3_srv.endpoint(),
        tenant: "conn-pair-tenant".to_string(),
        bucket: "conn-fresh-bucket".to_string(),
        access_key: "TEST_ACCESS_KEY".to_string(),
        secret_key: "TEST_SECRET_KEY".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Siv,
    };
    let conn_recv = S3nomiSession::new(ConnectionConfig::default_config());
    let (handle_conn, info_conn) = conn_recv
        .start_pairing_code_session(Some(relay_origin.clone()))
        .unwrap();
    sender
        .seal_payload_to_remote_pairing_code(
            Some(relay_origin.clone()),
            info_conn.formatted_code.clone(),
            conn_kit.to_canonical_json_bytes().unwrap().to_vec(),
        )
        .unwrap();
    let outcome_conn = conn_recv
        .poll_and_apply_pairing_code(&handle_conn, VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap()
        .unwrap();
    let conn_summary = outcome_conn.unlocked_profile.as_ref().unwrap();
    assert!(
        conn_summary.requires_vault_passphrase,
        "paired conn setup kit must prompt for vault passphrase"
    );
    assert!(
        !conn_summary.requires_recovery_kit_backup,
        "paired conn setup kit must not trigger keyless recovery backup gate"
    );
    assert!(!conn_recv.has_vault_key());
    assert!(!conn_recv.is_recovery_kit_backup_required());
    assert_eq!(
        conn_recv.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );

    stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(addr);
    let _ = relay_handle.join();
}

#[test]
fn test_clone_scoped_bucket_state_preserves_metadata_and_overrides() {
    use crate::session_core::{BucketCatalogStore, QuotaTracker};

    let mut src = BucketCatalogStore::new("bucket-a".to_string());
    let mut quota = QuotaTracker::new();

    let committed_dm = format!(
        "autonomi://{{\"chunk_identifiers\":[{{\"index\":0,\"dst_hash\":\"{}\",\"src_hash\":\"{}\",\"src_size\":4096}}],\"child\":null}}",
        "aa".repeat(32),
        "bb".repeat(32)
    );
    src.upsert_objects(
        "bucket-a",
        vec![
            ObjectMetadata {
                key: "docs/siv_a.bin".to_string(),
                size_bytes: 4096,
                last_modified_epoch_ms: 1_775_900_000_000,
                data_map: committed_dm.clone(),
                batch_offset: 128,
                file_length: 4000,
                is_standalone: false,
                s3n_bind: Some("11".repeat(32)),
            },
            ObjectMetadata {
                key: "external/legacy_a.txt".to_string(),
                size_bytes: 512,
                last_modified_epoch_ms: 1_775_900_000_100,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 512,
                is_standalone: true,
                s3n_bind: Some("22".repeat(32)),
            },
        ],
        &mut quota,
    );
    src.record_raw_wire_key_override(
        "bucket-a",
        "external/legacy_a.txt",
        "external/legacy_a.txt".to_string(),
    );

    // Switch to `bucket-b` so `bucket-a` is cached as an inactive bucket in `bucket_objects`.
    src.register_and_activate_bucket("bucket-b");
    src.upsert_objects(
        "bucket-b",
        vec![ObjectMetadata {
            key: "other/siv_b.bin".to_string(),
            size_bytes: 2048,
            last_modified_epoch_ms: 1_775_900_000_200,
            data_map: committed_dm.clone(),
            batch_offset: 64,
            file_length: 2048,
            is_standalone: false,
            s3n_bind: Some("33".repeat(32)),
        }],
        &mut quota,
    );
    src.record_raw_wire_key_override(
        "bucket-b",
        "other/legacy_b.txt",
        "other/legacy_b.txt".to_string(),
    );

    let mut dst = BucketCatalogStore::new("bucket-a".to_string());
    dst.clone_scoped_bucket_state_from(&src, "bucket-a");

    assert_eq!(dst.current_bucket(), "bucket-a");
    assert!(dst.active_object_index_matches_objects());
    assert!(dst.active_sorted_keys_matches_objects());
    assert_eq!(
        dst.raw_wire_key_override("bucket-a", "external/legacy_a.txt"),
        Some("external/legacy_a.txt")
    );
    assert_eq!(
        dst.raw_wire_key_override("bucket-b", "other/legacy_b.txt"),
        Some("other/legacy_b.txt")
    );
    let cloned_siv = dst
        .get_visible_object_in_bucket("bucket-a", "docs/siv_a.bin")
        .expect("cloned SIV metadata");
    assert_eq!(cloned_siv.data_map, committed_dm);
    assert_eq!(cloned_siv.batch_offset, 128);
    assert_eq!(cloned_siv.file_length, 4000);
    assert_eq!(cloned_siv.size_bytes, 4096);
    assert_eq!(
        cloned_siv.s3n_bind.as_deref(),
        Some("11".repeat(32).as_str())
    );
    assert!(!cloned_siv.is_standalone);
    // Inactive `bucket-b` objects are NOT cloned into `dst` (keeps worker catalog scoped to `target_bucket`).
    assert!(dst.objects_in_bucket("bucket-b").is_none());
}

#[test]
fn test_derive_scoped_worker_session_mixed_siv_and_external_cleartext_downloads() {
    let dir = TempTestDir::new("s3nomi_scoped_worker_mixed");
    let srv = TestS3Server::start_permissive();
    let tenant = "siv-worker-tenant";
    let bucket = "siv-worker-primary";
    let second_bucket = "siv-worker-secondary";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
        st.buckets.insert(second_bucket.to_string());
    });

    let vk = [0x54u8; 32];
    let mk = derive_master_key_from_vault_key(&vk, tenant).unwrap();
    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_SIV_WRK".to_string(),
        secret_key: "SK_SIV_WRK_SECRET".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let kit_bytes = kit.to_canonical_json_bytes().unwrap().to_vec();

    // Seed an SIV-encrypted object and an external cleartext-keyed `S3N\x03` object in `bucket`,
    // plus the same mixed pair in `second_bucket`.
    let seed_sess = S3nomiSession::new(ConnectionConfig::default_config());
    seed_sess
        .import_kit_or_token_from_bytes(kit_bytes.clone(), VaultUnlockPosture::ColdKitOrGuardian)
        .expect("import SIV claim kit");
    seed_sess.verify_and_connect().expect("verify_and_connect");

    let siv_plain = b"siv-encrypted-worker-download-payload-2026".to_vec();
    let siv_uploaded = seed_sess
        .upload_object("docs/2026/siv_secret.bin".to_string(), siv_plain.clone())
        .expect("upload SIV object");
    let siv_wire =
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, "docs/2026/siv_secret.bin").unwrap();

    // Populate committed datamap / batch_offset / file_length / s3n_bind on the mock gateway
    // so sync + datamap hydration populates them into the parent catalog before deriving workers.
    let sample_dm = format!(
        "autonomi://{{\"chunk_identifiers\":[{{\"index\":0,\"dst_hash\":\"{}\",\"src_hash\":\"{}\",\"src_size\":4096}}],\"child\":null}}",
        "33".repeat(32),
        "44".repeat(32)
    );
    srv.with_store(|st| {
        let siv_obj = st
            .objects
            .get_mut(&(bucket.to_string(), siv_wire.clone()))
            .expect("SIV wire object stored");
        siv_obj.datamap = sample_dm.clone();
        siv_obj.batch_offset = 64;
        siv_obj.file_length = siv_obj.bytes.len() as u64;
    });

    let ext_plain = b"external-cleartext-keyed-s3n3-object-payload".to_vec();
    let mut ext_wire = ext_plain.clone();
    crate::crypto_v3::seal_single_chunk_v3_in_place(&mut ext_wire, mk).unwrap();
    let mut ext_hdr = [0u8; crate::crypto_v3::ENVELOPE_HEADER_LEN];
    ext_hdr.copy_from_slice(&ext_wire[..crate::crypto_v3::ENVELOPE_HEADER_LEN]);
    let ext_bind = crate::crypto_v3::derive_object_path_bind_tag_hex(
        &mk,
        bucket,
        "external/legacy.txt",
        &ext_hdr,
    );
    srv.with_store(|st| {
        let mut obj = StoredMockObject::new("external/legacy.txt", ext_wire, "spooled");
        obj.s3n_bind = Some(ext_bind.clone());
        st.objects
            .insert((bucket.to_string(), "external/legacy.txt".to_string()), obj);
    });

    // Also seed `second_bucket` with an SIV object and an external cleartext-keyed `S3N\x03` object.
    assert!(seed_sess.select_bucket(second_bucket.to_string()));
    let siv_b_plain = b"secondary-bucket-siv-payload".to_vec();
    seed_sess
        .upload_object("sec/siv_b.bin".to_string(), siv_b_plain.clone())
        .expect("upload SIV object to second_bucket");
    let ext_b_plain = b"secondary-bucket-external-cleartext-s3n3".to_vec();
    let mut ext_b_wire = ext_b_plain.clone();
    crate::crypto_v3::seal_single_chunk_v3_in_place(&mut ext_b_wire, mk).unwrap();
    let mut ext_b_hdr = [0u8; crate::crypto_v3::ENVELOPE_HEADER_LEN];
    ext_b_hdr.copy_from_slice(&ext_b_wire[..crate::crypto_v3::ENVELOPE_HEADER_LEN]);
    let ext_b_bind = crate::crypto_v3::derive_object_path_bind_tag_hex(
        &mk,
        second_bucket,
        "sec/ext_b.txt",
        &ext_b_hdr,
    );
    srv.with_store(|st| {
        st.blind_chunks_disabled = true;
        let mut obj = StoredMockObject::new("sec/ext_b.txt", ext_b_wire, "spooled");
        obj.s3n_bind = Some(ext_b_bind);
        st.objects.insert(
            (second_bucket.to_string(), "sec/ext_b.txt".to_string()),
            obj,
        );
    });

    // Fresh EncryptedSiv parent session syncs from gateway (`ListObjectsV2` + `fetch_pending_datamaps`).
    let parent = S3nomiSession::new(ConnectionConfig::default_config());
    parent
        .import_kit_or_token_from_bytes(kit_bytes, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("import kit into fresh parent");
    parent
        .verify_and_connect()
        .expect("parent verify_and_connect");
    let synced_count = parent
        .sync_from_gateway()
        .expect("sync primary mixed bucket");
    assert_eq!(synced_count, 2);
    let updates = parent
        .fetch_pending_datamaps()
        .expect("fetch_pending_datamaps");
    assert_eq!(parent.apply_datamap_updates(updates), 1);

    let parent_keys: Vec<String> = parent.list_objects().into_iter().map(|o| o.key).collect();
    assert!(parent_keys.contains(&"docs/2026/siv_secret.bin".to_string()));
    assert!(parent_keys.contains(&"external/legacy.txt".to_string()));

    // Also sync `second_bucket` and switch back to `bucket` so `second_bucket` sits in inactive cache.
    assert!(parent.select_bucket(second_bucket.to_string()));
    assert_eq!(
        parent
            .sync_from_gateway()
            .expect("sync secondary mixed bucket"),
        2
    );
    assert!(parent.select_bucket(bucket.to_string()));

    // Derive scoped worker session from the `EncryptedSiv` parent and download BOTH objects!
    let worker = parent
        .derive_scoped_worker_session("dl-group-1".to_string(), None)
        .expect("derive_scoped_worker_session");
    assert_eq!(
        worker.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    assert_eq!(worker.current_bucket(), bucket);
    assert_eq!(
        worker
            .encode_wire_object_key("external/legacy.txt".to_string(), None)
            .expect("external cleartext override preserved in worker"),
        "external/legacy.txt"
    );
    assert_eq!(
        worker
            .encode_wire_object_key("docs/2026/siv_secret.bin".to_string(), None)
            .expect("SIV key derivation in worker"),
        siv_wire
    );

    let worker_siv_meta = worker
        .get_object_metadata_in_bucket("docs/2026/siv_secret.bin".to_string(), None)
        .expect("worker catalog preserves SIV ObjectMetadata");
    assert_eq!(worker_siv_meta.size_bytes, siv_uploaded.size_bytes);
    assert_eq!(worker_siv_meta.data_map, sample_dm);
    assert_eq!(worker_siv_meta.batch_offset, 64);
    assert_eq!(worker_siv_meta.file_length, siv_uploaded.size_bytes);
    assert_eq!(worker_siv_meta.s3n_bind, siv_uploaded.s3n_bind);

    let parent_ext_meta = parent
        .get_object_metadata_in_bucket("external/legacy.txt".to_string(), None)
        .expect("parent catalog has external cleartext ObjectMetadata");
    let worker_ext_meta = worker
        .get_object_metadata_in_bucket("external/legacy.txt".to_string(), None)
        .expect("worker catalog preserves external cleartext ObjectMetadata");
    assert_eq!(worker_ext_meta, parent_ext_meta);

    assert_eq!(
        worker
            .download_object_to_payload("docs/2026/siv_secret.bin".to_string())
            .expect("worker downloads SIV-encrypted object via payload")
            .get_data(),
        siv_plain.as_slice()
    );
    assert_eq!(
        worker
            .download_object_to_payload("external/legacy.txt".to_string())
            .expect("worker downloads external cleartext S3N\\x03 object via payload")
            .get_data(),
        ext_plain.as_slice()
    );

    let siv_dl_path = dir.path().join("worker_siv.bin");
    let ext_dl_path = dir.path().join("worker_ext.txt");
    worker
        .download_object_to_path(
            "docs/2026/siv_secret.bin".to_string(),
            siv_dl_path.to_string_lossy().to_string(),
            false,
        )
        .expect("worker downloads SIV object to path");
    worker
        .download_object_to_path(
            "external/legacy.txt".to_string(),
            ext_dl_path.to_string_lossy().to_string(),
            false,
        )
        .expect("worker downloads external cleartext object to path");
    assert_eq!(std::fs::read(&siv_dl_path).unwrap(), siv_plain);
    assert_eq!(std::fs::read(&ext_dl_path).unwrap(), ext_plain);

    // Cross-bucket override check from primary-derived worker + inactive-bucket worker check.
    assert_eq!(
        worker
            .download_object_to_payload_in_bucket(
                "sec/ext_b.txt".to_string(),
                Some(second_bucket.to_string())
            )
            .expect("cross-bucket external cleartext download from derived worker")
            .get_data(),
        ext_b_plain.as_slice()
    );

    let worker_b = parent
        .derive_scoped_worker_session("dl-group-2".to_string(), Some(second_bucket.to_string()))
        .expect("derive_scoped_worker_session for inactive bucket");
    assert_eq!(
        worker_b
            .download_object_to_payload("sec/siv_b.bin".to_string())
            .expect("inactive-bucket worker downloads SIV object")
            .get_data(),
        siv_b_plain.as_slice()
    );
    assert_eq!(
        worker_b
            .download_object_to_payload("sec/ext_b.txt".to_string())
            .expect("inactive-bucket worker downloads external cleartext object")
            .get_data(),
        ext_b_plain.as_slice()
    );

    S3nomiSession::release_transfer_group("dl-group-1".to_string());
    S3nomiSession::release_transfer_group("dl-group-2".to_string());
}

#[test]
fn test_guardian_share_staging_quorum_mismatch_duplicate_clear_and_lock_zeroization() {
    let mk = [0x47u8; 32];
    let claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: "guardian-stage-tenant".to_string(),
        bucket: "guardian-stage-bucket".to_string(),
        access_key: "AKIA_STAGE".to_string(),
        secret_key: "SK_STAGE_SECRET".to_string(),
        vault_key: mk,
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted_a = crate::guardian_recovery::mint_guardian_share_set_with_secrets(
        &claim,
        3,
        5,
        &[0x11u8; 32],
        &[0x22u8; 32],
    )
    .unwrap();
    // Different set_id.
    let minted_b = mint_guardian_share_set(&claim, 3, 5).unwrap();
    // Same set_id / threshold / total, but different claim ciphertext.
    let mut alt_claim = claim.clone();
    alt_claim.secret_key = "SK_OTHER_SECRET".to_string();
    let minted_same_seed_diff_ct = crate::guardian_recovery::mint_guardian_share_set_with_secrets(
        &alt_claim,
        3,
        5,
        &[0x33u8; 32],
        &[0x22u8; 32],
    )
    .unwrap();

    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(sess.staged_guardian_quorum_progress().is_none());

    // Stage 1 of 3 via QR URI.
    let out1 = sess
        .stage_guardian_share_or_unlock(
            minted_a.shares[0].qr_uri.as_bytes().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap();
    assert!(out1.unlocked_profile.is_none());
    let p1 = out1.guardian_quorum_progress.unwrap();
    assert_eq!(p1.collected_shares, 1);
    assert_eq!(p1.required_threshold, 3);
    assert_eq!(p1.total_shares, 5);
    assert!(!p1.has_manifest_sidecar);

    // Mismatched set_id fails with GuardianSetMismatch and preserves staged share 1.
    let err_set = sess
        .stage_guardian_share_or_unlock(
            minted_b.shares[1].wire.clone(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap_err();
    assert_eq!(err_set.code, S3nomiErrorCode::GuardianSetMismatch);
    assert_eq!(sess.staged_guardian_quorum_progress().as_ref(), Some(&p1));

    // Same set_id / threshold / total but different sealed_claim_ciphertext also fails without clobbering.
    let err_ct = sess
        .stage_guardian_share_or_unlock(
            minted_same_seed_diff_ct.shares[1].wire.clone(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap_err();
    assert_eq!(err_ct.code, S3nomiErrorCode::GuardianSetMismatch);
    assert_eq!(sess.staged_guardian_quorum_progress().as_ref(), Some(&p1));

    // Duplicate share_index fails with GuardianDuplicateShare without clobbering staged share 1.
    let err_dup = sess
        .stage_guardian_share_or_unlock(
            minted_a.shares[0].fragment_uri.as_bytes().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap_err();
    assert_eq!(err_dup.code, S3nomiErrorCode::GuardianDuplicateShare);
    assert_eq!(sess.staged_guardian_quorum_progress().as_ref(), Some(&p1));

    // Explicit clear_staged_guardian_shares clears staged state; lock_vault / forget_credentials also clear.
    sess.clear_staged_guardian_shares();
    assert!(sess.staged_guardian_quorum_progress().is_none());

    sess.stage_guardian_share_or_unlock(
        minted_a.shares[0].wire.clone(),
        VaultUnlockPosture::ColdKitOrGuardian,
    )
    .unwrap();
    assert!(sess.staged_guardian_quorum_progress().is_some());
    sess.lock_vault();
    assert!(sess.staged_guardian_quorum_progress().is_none());

    sess.stage_guardian_share_or_unlock(
        minted_a.shares[0].wire.clone(),
        VaultUnlockPosture::ColdKitOrGuardian,
    )
    .unwrap();
    assert!(sess.staged_guardian_quorum_progress().is_some());
    sess.forget_credentials();
    assert!(sess.staged_guardian_quorum_progress().is_none());

    // Complete 3-of-5 recovery across mixed formats:
    // 1) raw binary wire, 2) .s3nomi-guardian-kit JSON with sealed manifest, 3) rendered QR SVG.
    let sealed_man =
        seal_manifest_for_guardian_set(&minted_a.k_rec, b"guardian-stage-manifest").unwrap();
    let kit2 =
        GuardianKitFileV1::from_card_and_optional_manifest(&minted_a.shares[2], Some(&sealed_man))
            .unwrap()
            .to_json_bytes()
            .unwrap()
            .to_vec();
    let svg4 = crate::claim_pairing::render_claim_qr_svg(&minted_a.shares[4].qr_uri, "Helper 5 QR")
        .unwrap()
        .to_string();

    let s1 = sess
        .stage_guardian_share_or_unlock(
            minted_a.shares[0].wire.clone(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .unwrap();
    assert!(!s1.guardian_quorum_progress.unwrap().has_manifest_sidecar);

    let s2 = sess
        .stage_guardian_share_or_unlock(kit2, VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap();
    assert!(s2.unlocked_profile.is_none());
    let p2 = s2.guardian_quorum_progress.unwrap();
    assert_eq!(p2.collected_shares, 2);
    assert!(p2.has_manifest_sidecar);

    let s3 = sess
        .stage_guardian_share_or_unlock(svg4.into_bytes(), VaultUnlockPosture::ColdKitOrGuardian)
        .unwrap();
    let unlocked = s3
        .unlocked_profile
        .expect("3rd share must unlock 3-of-5 guardian vault");
    assert_eq!(unlocked.tenant, "guardian-stage-tenant");
    assert_eq!(unlocked.bucket, "guardian-stage-bucket");
    assert_eq!(unlocked.access_key, "AKIA_STAGE");
    let p3 = s3.guardian_quorum_progress.unwrap();
    assert_eq!(p3.collected_shares, 3);
    assert_eq!(p3.required_threshold, 3);
    assert_eq!(p3.total_shares, 5);
    assert!(p3.has_manifest_sidecar);
    assert!(sess.staged_guardian_quorum_progress().is_none());
    assert_eq!(sess.derive_vault_key().unwrap(), mk);
    assert_eq!(sess.get_config().secret_key, "SK_STAGE_SECRET");
}

#[test]
fn test_lapsed_subscription_siv_rescue_preserves_siv_wire_keys_and_verifies_s3n_bind_without_swap_error(
) {
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    struct InMemOobChunkFetcher {
        chunks: Mutex<HashMap<ant_core::data::XorName, Bytes>>,
    }

    impl InMemOobChunkFetcher {
        fn new() -> Self {
            Self {
                chunks: Mutex::new(HashMap::new()),
            }
        }

        fn store_padded_wire(&self, wire: &[u8]) -> (String, u64) {
            let prefix_pad = 128usize;
            let mut container = vec![0xA5u8; prefix_pad + wire.len() + 4096];
            container[prefix_pad..prefix_pad + wire.len()].copy_from_slice(wire);
            let (dm, enc_chunks) =
                self_encryption::encrypt(Bytes::from(container)).expect("self_encryption");
            {
                let mut map = self.chunks.lock().expect("chunks lock");
                for c in enc_chunks {
                    let addr = self_encryption::hash::content_hash(&c.content).0;
                    map.insert(addr, c.content);
                }
            }
            let uri = format!(
                "autonomi://{}",
                serde_json::to_string(&dm).expect("serialize datamap")
            );
            (uri, prefix_pad as u64)
        }
    }

    impl crate::oob_read::ChunkFetcher for InMemOobChunkFetcher {
        fn fetch_chunk<'a>(
            &'a self,
            addr: ant_core::data::XorName,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
            Box::pin(
                async move { Ok(self.chunks.lock().expect("chunks lock").get(&addr).cloned()) },
            )
        }
    }

    let bucket = "siv-lapsed-bkt";
    let tenant = "siv-lapsed-tenant";
    let vk = [0x63u8; 32];
    let mk = derive_master_key_from_vault_key(&vk, tenant).expect("mk");

    let mut store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        manifest_behavior: ManifestBehavior::Enabled,
        ..Default::default()
    };
    store.buckets.insert(bucket.to_string());

    let lapsed = Arc::new(AtomicBool::new(false));
    let lapsed_hook = Arc::clone(&lapsed);
    let srv = TestS3Server::start_with_store_and_hook(
        store,
        Some(Arc::new(move |req, _s| {
            if lapsed_hook.load(Ordering::Acquire)
                && req.method == "GET"
                && req.path == format!("/{bucket}")
                && req.query.contains("list-type=2")
            {
                return HookAction::Respond(
                    MockHttpResponse::s3_error(403, "AccessDenied", "Subscription lapsed cleanly")
                        .with_header("x-s3nomi-deactivation-reason", "lapsed_natural_expiry"),
                );
            }
            HookAction::Delegate
        })),
    );

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_SIV_LAPSED".to_string(),
        secret_key: "SK_SIV_LAPSED_SECRET".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };

    let session = S3nomiSession::new(ConnectionConfig::default_config());
    session
        .import_kit_or_token_from_bytes(
            kit.to_canonical_json_bytes().expect("kit").to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("import SIV kit");
    assert_eq!(
        session.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    session.verify_and_connect().expect("verify_and_connect");

    let logical_key = "docs/estate/secret_note.txt";
    let plain = b"SIV lapsed subscription OOB rescue with s3n-bind verification".to_vec();
    let uploaded_meta = session
        .upload_object(logical_key.to_string(), plain.clone())
        .expect("upload SIV object");
    let expected_s3n_bind = uploaded_meta
        .s3n_bind
        .clone()
        .expect("SIV upload must attach x-amz-meta-s3n-bind");
    let expected_wire_key =
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, logical_key).expect("siv wire");

    let fetcher = Arc::new(InMemOobChunkFetcher::new());
    srv.with_store(|st| {
        assert!(!st
            .objects
            .contains_key(&(bucket.to_string(), logical_key.to_string())));
        let wire_obj = st
            .objects
            .get_mut(&(bucket.to_string(), expected_wire_key.clone()))
            .expect("SIV wire object stored");
        assert_eq!(
            wire_obj.s3n_bind.as_deref(),
            Some(expected_s3n_bind.as_str())
        );
        let (dm_uri, batch_offset) = fetcher.store_padded_wire(&wire_obj.bytes);
        wire_obj.datamap = dm_uri;
        wire_obj.batch_offset = batch_offset;
        wire_obj.file_length = wire_obj.bytes.len() as u64;
        wire_obj.standalone = false;
    });

    lapsed.store(true, Ordering::Release);
    let lapsed_err = session
        .sync_from_gateway()
        .expect_err("lapsed subscription must surface SubscriptionLapsedNaturalExpiry");
    assert_eq!(
        lapsed_err.code,
        S3nomiErrorCode::SubscriptionLapsedNaturalExpiry
    );
    assert!(session.is_subscription_lapsed_natural_expiry());

    let sealed_manifest = session
        .export_lapsed_manifest_and_mount_oob_recovery()
        .expect("lapsed SIV rescue must mount OOB recovery");
    assert!(!sealed_manifest.is_empty());
    assert!(session.is_oob_recovery_only());
    assert_eq!(
        session.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );

    // Crucial regression assertion: SealedV3 re-import must NOT poison `raw_wire_key_overrides`
    // with `(logical_key, logical_key)` in SIV mode.
    assert_eq!(
        session
            .read_inner()
            .catalog
            .raw_wire_key_override(bucket, logical_key),
        None
    );

    let _oob_guard = crate::transfer_engine::oob_router::TestOobFetcherGuard::install(fetcher);
    let recovered_payload = session
        .download_object_to_payload(logical_key.to_string())
        .expect(
        "SIV object download in lapsed OOB recovery must succeed without ServerObjectSwapDetected",
    );
    assert_eq!(recovered_payload.get_data(), plain.as_slice());
}

#[test]
fn test_session_import_claim_qr_luma_frame_and_stage_guardian_qr_luma_frames_unlock_vault() {
    fn render_qr_to_noisy_tilted_luma(
        matrix: &crate::guardian_recovery::QrCodeMatrix,
        w: u32,
        h: u32,
        scale: f64,
        angle_rad: f64,
        perspective_shear: f64,
    ) -> Vec<u8> {
        let wu = w as usize;
        let hu = h as usize;
        let mut out = vec![235u8; wu * hu];
        let size_f = matrix.size as f64;
        let cx = (wu as f64) * 0.5;
        let cy = (hu as f64) * 0.5;
        let cos_a = angle_rad.cos();
        let sin_a = angle_rad.sin();
        let mut rng: u32 = 0xCAFE_BEEF;
        for y in 0..hu {
            let dy = (y as f64) + 0.5 - cy;
            for x in 0..wu {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                let dx = (x as f64) + 0.5 - cx;
                let rx = (dx * cos_a + dy * sin_a) / scale;
                let ry = (-dx * sin_a + dy * cos_a) / scale;
                let denom = 1.0 + perspective_shear * (ry / size_f);
                let qx = rx / denom + size_f * 0.5;
                let qy = ry / denom + size_f * 0.5;
                let is_dark = if qx >= 0.0 && qy >= 0.0 && qx < size_f && qy < size_f {
                    matrix.get(qy.floor() as usize, qx.floor() as usize)
                } else {
                    false
                };
                let illum = 0.45 + 0.55 * ((x as f64) / (wu.max(1) as f64));
                let base = if is_dark {
                    (32.0 * illum) as i32
                } else {
                    (246.0 * illum) as i32
                };
                let jitter = ((rng as i32) % 19) - 9;
                out[y * wu + x] = (base + jitter).clamp(0, 255) as u8;
            }
        }
        out
    }

    let vk = [0x5Au8; 32];
    let tenant = "qr-luma-tenant";
    let expected_mk = derive_master_key_from_vault_key(&vk, tenant).expect("mk");

    // 1. Byte-mode `s3nomi://claim/v1#...` grayscale camera frame -> import_claim_qr_luma_frame unlocks vault.
    let claim_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: "qr-luma-bucket".to_string(),
        access_key: "AKIA_QR_LUMA".to_string(),
        secret_key: "SK_QR_LUMA_SECRET".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let claim_uri = claim_kit.to_claim_qr_uri().expect("claim uri");
    let claim_matrix = crate::claim_pairing::encode_qr_matrix(&claim_uri).expect("encode claim qr");
    let claim_frame =
        render_qr_to_noisy_tilted_luma(&claim_matrix, 640, 560, 5.0, 10.0f64.to_radians(), 0.10);

    let claim_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let unlocked = claim_sess
        .import_claim_qr_luma_frame(claim_frame, 640, 560, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("import_claim_qr_luma_frame must decode and unlock");
    assert_eq!(unlocked.tenant, tenant);
    assert_eq!(unlocked.bucket, "qr-luma-bucket");
    assert_eq!(unlocked.path_mode, KeylessPathMode::Siv);
    assert_eq!(claim_sess.derive_vault_key().expect("mk"), expected_mk);
    assert_eq!(claim_sess.get_config().secret_key, "SK_QR_LUMA_SECRET");

    // 2. Alphanumeric-mode `S3NOMI://GUARDIAN/V1/...` frames -> stage_guardian_qr_luma_frame_or_unlock unlocks on quorum.
    let g_claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: "qr-luma-bucket".to_string(),
        access_key: "AKIA_QR_GUARD".to_string(),
        secret_key: "SK_QR_GUARD_SECRET".to_string(),
        vault_key: expected_mk,
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&g_claim, 2, 3).expect("mint guardian");
    let m1 = crate::claim_pairing::encode_qr_matrix(&minted.shares[0].qr_uri).expect("m1");
    let m3 = crate::claim_pairing::encode_qr_matrix(&minted.shares[2].qr_uri).expect("m3");
    let f1 = render_qr_to_noisy_tilted_luma(&m1, 640, 560, 4.5, -7.5f64.to_radians(), 0.08);
    let f3 = render_qr_to_noisy_tilted_luma(&m3, 640, 560, 4.5, 8.5f64.to_radians(), 0.12);

    let g_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let step1 = g_sess
        .stage_guardian_qr_luma_frame_or_unlock(f1, 640, 560, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage 1st guardian QR luma frame");
    assert!(step1.unlocked_profile.is_none());
    let prog1 = step1.guardian_quorum_progress.expect("progress 1");
    assert_eq!(prog1.collected_shares, 1);
    assert_eq!(prog1.required_threshold, 2);

    // Non-Guardian Claim QR frame must fail cleanly without corrupting staged share #1.
    let claim_frame_reject = render_qr_to_noisy_tilted_luma(&claim_matrix, 520, 520, 5.0, 0.0, 0.0);
    assert!(g_sess
        .stage_guardian_qr_luma_frame_or_unlock(
            claim_frame_reject,
            520,
            520,
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .is_err());

    let step2 = g_sess
        .stage_guardian_qr_luma_frame_or_unlock(f3, 640, 560, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage 2nd guardian QR luma frame unlocks vault");
    let g_unlocked = step2.unlocked_profile.expect("quorum unlocked");
    assert_eq!(g_unlocked.tenant, tenant);
    assert_eq!(g_unlocked.access_key, "AKIA_QR_GUARD");
    assert_eq!(g_sess.derive_vault_key().expect("mk"), expected_mk);
    assert_eq!(g_sess.get_config().secret_key, "SK_QR_GUARD_SECRET");
}

#[test]
fn test_mint_family_guardian_set_two_of_three_and_three_of_five_fridge_svg_confidentiality_and_staging(
) {
    let dir = TempTestDir::new("s3nomi_mint_guardian_set");
    let tenant = "guardian-mint-tenant";
    let bucket = "guardian-mint-bkt";
    let vk = [0x61u8; 32];
    let mk = derive_master_key_from_vault_key(&vk, tenant).expect("mk");

    let mut store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        manifest_behavior: ManifestBehavior::Enabled,
        ..Default::default()
    };
    store.buckets.insert(bucket.to_string());
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_MINT_GUARDIAN".to_string(),
        secret_key: "SK_MINT_GUARDIAN_SECRET".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    sess.import_kit_or_token_from_bytes(
        kit.to_canonical_json_bytes().expect("kit bytes").to_vec(),
        VaultUnlockPosture::ColdKitOrGuardian,
    )
    .expect("import claim kit");
    sess.verify_and_connect().expect("verify_and_connect");
    sess.upload_object(
        "family/photo.jpg".to_string(),
        b"family-photo-plaintext-bytes".to_vec(),
    )
    .expect("upload family object");
    srv.with_store(|st| {
        for obj in st.objects.values_mut() {
            obj.datamap = "autonomi://1122334455667788".to_string();
            obj.standalone = true;
        }
    });

    // Invalid quorums rejected.
    assert_eq!(
        sess.mint_family_guardian_set(1, 3, false)
            .expect_err("threshold < 2 rejected")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );
    assert_eq!(
        sess.mint_family_guardian_set(4, 3, false)
            .expect_err("threshold > total rejected")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );
    assert_eq!(
        sess.mint_family_guardian_set(2, 6, false)
            .expect_err("total > 5 rejected")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    // 1. Mint 2-of-3 without manifest snapshot.
    let (handle_2of3, sum_2of3) = sess
        .mint_family_guardian_set(2, 3, false)
        .expect("mint 2-of-3 guardian set without manifest");
    assert_eq!(sum_2of3.threshold, 2);
    assert_eq!(sum_2of3.total, 3);
    assert!(sum_2of3.set_badge.starts_with('#'));
    assert_eq!(sum_2of3.set_badge.len(), 5);
    assert!(!sum_2of3.includes_manifest_snapshot);
    assert_eq!(sum_2of3.manifest_object_count, 0);
    assert_eq!(handle_2of3.summary(), sum_2of3);

    let dbg_handle = format!("{handle_2of3:?}");
    assert!(!dbg_handle.contains("AKIA_MINT_GUARDIAN"));
    assert!(!dbg_handle.contains("SK_MINT_GUARDIAN_SECRET"));

    let fridge_svg = handle_2of3
        .render_share_fridge_safety_sheet_svg(1)
        .expect("render fridge SVG for share #1");
    assert!(fridge_svg.contains("<svg"));
    assert!(fridge_svg.contains("#000000"));
    assert!(fridge_svg.contains("#ffffff"));
    assert!(fridge_svg.contains(&sum_2of3.set_badge));
    let vk_b64 = crate::share_links::encode_base64url_nopad(&vk).expect("vk b64");
    let mk_b64 = crate::share_links::encode_base64url_nopad(&mk).expect("mk b64");
    for secret_needle in [
        tenant,
        bucket,
        &srv.endpoint(),
        "AKIA_MINT_GUARDIAN",
        "SK_MINT_GUARDIAN_SECRET",
        &*vk_b64,
        &*mk_b64,
        &hex::encode(vk),
        &hex::encode(mk),
    ] {
        assert!(
            !fridge_svg.contains(secret_needle),
            "Fridge SVG must NEVER leak plaintext secret '{secret_needle}'"
        );
    }

    let qr_svg_2 = handle_2of3
        .render_share_qr_svg(2)
        .expect("render inline QR SVG for share #2");
    assert!(qr_svg_2.contains("<path "));
    assert!(qr_svg_2.contains("fill=\"#000000\""));
    assert!(qr_svg_2.contains("aria-label=\"QR Code\""));
    let qr_svg_2_without_ns = qr_svg_2
        .replace(r#"xmlns="http://www.w3.org/2000/svg""#, "")
        .to_ascii_lowercase();
    for forbidden in ["s3nomi", "guardian", "claim", "vault", "safe", "://"] {
        assert!(
            !qr_svg_2_without_ns.contains(forbidden),
            "render_share_qr_svg leaked {forbidden:?}"
        );
    }

    // Without manifest snapshot, even include_manifest_if_available=true yields raw S3G\x01 wire.
    let share2_wire = handle_2of3
        .export_share_file_bytes(2, true)
        .expect("export share 2 wire");
    assert!(share2_wire.starts_with(&crate::guardian_recovery::GUARDIAN_SHARE_MAGIC_V1));

    // Share #1 Fridge SVG + Share #2 wire unlock via stage_guardian_share_or_unlock.
    let rec_2of3 = S3nomiSession::new(ConnectionConfig::default_config());
    let o1 = rec_2of3
        .stage_guardian_share_or_unlock(
            fridge_svg.into_bytes(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage share #1 fridge SVG");
    assert!(o1.unlocked_profile.is_none());
    assert!(!o1.has_pending_offline_manifest);
    let o2 = rec_2of3
        .stage_guardian_share_or_unlock(share2_wire, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage share #2 wire unlocks 2-of-3");
    let u2 = o2.unlocked_profile.expect("unlocked 2-of-3");
    assert_eq!(u2.tenant, tenant);
    assert_eq!(u2.bucket, bucket);
    assert_eq!(u2.access_key, "AKIA_MINT_GUARDIAN");
    assert!(!o2.has_pending_offline_manifest);
    assert_eq!(rec_2of3.derive_vault_key().expect("mk"), mk);
    assert_eq!(rec_2of3.get_config().secret_key, "SK_MINT_GUARDIAN_SECRET");

    // 2. Mint 3-of-5 WITH manifest snapshot + atomic 0600 file save & close scrubbing.
    let (handle_3of5, sum_3of5) = sess
        .mint_family_guardian_set(3, 5, true)
        .expect("mint 3-of-5 guardian set with manifest");
    assert_eq!(sum_3of5.threshold, 3);
    assert_eq!(sum_3of5.total, 5);
    assert!(sum_3of5.includes_manifest_snapshot);
    assert_eq!(sum_3of5.manifest_object_count, 1);

    let kit_path = dir.path().join("helper2.s3nomi-guardian-kit");
    let saved_path = handle_3of5
        .save_share_file_to_path(2, kit_path.to_string_lossy().to_string(), true, false)
        .expect("save share #2 kit atomically");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&saved_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_eq!(
        handle_3of5
            .save_share_file_to_path(2, kit_path.to_string_lossy().to_string(), true, false)
            .expect_err("overwrite=false must refuse clobber")
            .code,
        S3nomiErrorCode::AlreadyExists
    );
    handle_3of5
        .save_share_file_to_path(2, kit_path.to_string_lossy().to_string(), true, true)
        .expect("overwrite=true replaces cleanly");

    let fridge_svg_3of5 = handle_3of5
        .render_share_fridge_safety_sheet_svg(1)
        .expect("fridge SVG 3-of-5");
    let kit_bytes_2 = std::fs::read(&saved_path).expect("read saved kit");
    let qr_svg_5 = handle_3of5.render_share_qr_svg(5).expect("qr SVG share #5");

    // Out-of-bounds share index rejected.
    assert_eq!(
        handle_3of5
            .export_share_file_bytes(6, false)
            .expect_err("share #6 out of bounds")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    handle_3of5.close();
    assert_eq!(
        handle_3of5
            .export_share_file_bytes(1, false)
            .expect_err("closed handle must refuse export")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    let rec_3of5 = S3nomiSession::new(ConnectionConfig::default_config());
    assert!(rec_3of5
        .stage_guardian_share_or_unlock(
            fridge_svg_3of5.into_bytes(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage 1/3")
        .unlocked_profile
        .is_none());
    assert!(rec_3of5
        .stage_guardian_share_or_unlock(kit_bytes_2, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage 2/3")
        .unlocked_profile
        .is_none());
    let done_3of5 = rec_3of5
        .stage_guardian_share_or_unlock(
            qr_svg_5.into_bytes(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage 3/3 unlocks 3-of-5");
    assert!(done_3of5.unlocked_profile.is_some());
    assert!(done_3of5.has_pending_offline_manifest);
    assert!(rec_3of5.has_pending_guardian_offline_manifest());
    assert_eq!(rec_3of5.derive_vault_key().expect("mk"), mk);

    // Recovery-only OOB session refuses minting.
    let oob_k = derive_master_key_from_vault_key(&[0x77u8; 32], "oob-mint-t").expect("k");
    let (sealed_empty, _) = export_manifest_entries_to_bytes(
        std::iter::empty::<ManifestEntry>(),
        ManifestArchiveFormat::SealedV3,
        Some(oob_k),
        None,
    )
    .expect("export empty manifest");
    let oob_sess = S3nomiSession::new(ConnectionConfig::default_config());
    oob_sess
        .mount_offline_manifest_recovery_with_prederived_key_from_bytes(
            sealed_empty,
            "oob-bkt".to_string(),
            "oob-mint-t".to_string(),
            oob_k,
            Some(ProfilePathMode::Siv),
            false,
        )
        .expect("mount OOB");
    assert_eq!(
        oob_sess
            .mint_family_guardian_set(2, 3, false)
            .expect_err("recovery-only session cannot mint")
            .code,
        S3nomiErrorCode::AuthFailed
    );
}

#[test]
fn test_family_shares_held_drawer_crud_adversarial_guards_and_loopback_relay_forwarding() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;

    let dir = TempTestDir::new("s3nomi_held_drawer");
    let drawer_dir = dir.path().join("held_drawer");
    let drawer_str = drawer_dir.to_string_lossy().to_string();

    // Listing non-existent drawer returns empty without creating directory.
    assert!(list_held_guardian_shares(Some(drawer_str.clone()))
        .expect("list non-existent drawer")
        .is_empty());
    assert!(!drawer_dir.exists());

    let claim = GuardianClaimPayloadV1 {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: "held-tenant".to_string(),
        bucket: "held-bucket".to_string(),
        access_key: "AKIA_HELD_VAULT".to_string(),
        secret_key: "SK_HELD_VAULT_SECRET".to_string(),
        vault_key: [0x55u8; 32],
        keyless_vault_key: None,
        path_mode: GuardianPathMode::Siv,
    };
    let minted = mint_guardian_share_set(&claim, 2, 3).expect("mint 2-of-3");
    let sealed_manifest = seal_manifest_for_guardian_set(
        &minted.k_rec,
        b"{\"key\":\"docs/will.pdf\",\"size\":12,\"etag\":\"aa\",\"datamap\":\"autonomi://00112233\",\"batch_offset\":0,\"file_length\":12,\"is_latest\":true}\n",
    )
    .expect("seal manifest");
    let kit_share2 = GuardianKitFileV1::from_card_and_optional_manifest(
        &minted.shares[1],
        Some(&sealed_manifest),
    )
    .expect("kit share2")
    .to_json_bytes()
    .expect("kit json")
    .to_vec();

    // Adversarial nickname rejections.
    for bad_nick in [
        "",
        "   ",
        &"A".repeat(65),
        "Grandma\nSpoof",
        "Bob\x1b[31m",
        "Alice\u{202e}fdp",
        "Eve\u{200b}Zero",
        "Null\0Byte",
    ] {
        let err = save_held_guardian_share_bytes(
            bad_nick.to_string(),
            kit_share2.clone(),
            Some(drawer_str.clone()),
        )
        .expect_err("invalid nickname must fail");
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
    }

    // Tampered share_mac rejected.
    let mut bad_wire = minted.shares[0].wire.clone();
    bad_wire[60] ^= 0xFF;
    assert_eq!(
        save_held_guardian_share_bytes("Tampered".to_string(), bad_wire, Some(drawer_str.clone()),)
            .expect_err("tampered share_mac rejected")
            .code,
        S3nomiErrorCode::GuardianShareCorrupt
    );

    // Save Share #2 (.s3nomi-guardian-kit with manifest) + Share #3 (via path).
    let info2 = save_held_guardian_share_bytes(
        "  Grandma Sarah  ".to_string(),
        kit_share2,
        Some(drawer_str.clone()),
    )
    .expect("save held share #2");
    assert_eq!(info2.nickname, "Grandma Sarah");
    assert_eq!(info2.set_badge, minted.set_badge);
    assert_eq!(info2.share_index, 2);
    assert_eq!(info2.threshold, 2);
    assert_eq!(info2.total, 3);
    assert!(info2.has_manifest_snapshot);
    assert_eq!(info2.share_id.len(), 16);
    assert!(info2
        .share_id
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    let share3_src = dir.path().join("share3.s3nomi-guardian");
    std::fs::write(&share3_src, &minted.shares[2].wire).expect("write share3 src");
    let info3 = save_held_guardian_share_from_path(
        "Uncle Bob".to_string(),
        share3_src.to_string_lossy().to_string(),
        Some(drawer_str.clone()),
    )
    .expect("save held share #3 from path");
    assert_eq!(info3.share_index, 3);
    assert!(!info3.has_manifest_snapshot);
    assert_ne!(info2.share_id, info3.share_id);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&drawer_dir)
            .expect("drawer meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let rec_path = drawer_dir.join(format!("{}.s3nomi-held-guardian", info2.share_id));
        let rec_mode = std::fs::metadata(&rec_path)
            .expect("rec meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(rec_mode, 0o600);
        let on_disk = std::fs::read_to_string(&rec_path).expect("read held file");
        assert!(!on_disk.contains("AKIA_HELD_VAULT"));
        assert!(!on_disk.contains("SK_HELD_VAULT_SECRET"));
    }

    let listed = list_held_guardian_shares(Some(drawer_str.clone())).expect("list held shares");
    assert_eq!(listed.len(), 2);

    // Path-traversal and malformed share_id rejections.
    for bad_id in [
        "../0123456789abcdef",
        "0123456789ABCDEF",
        "0123456789abcde",
        "0123456789abcdef0",
        "0123/56789abcdef",
        "0123456789abcdeg",
    ] {
        assert_eq!(
            delete_held_guardian_share(bad_id.to_string(), Some(drawer_str.clone()))
                .expect_err("bad share_id rejected on delete")
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        let helper_probe = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(
            helper_probe
                .forward_held_guardian_share_to_pairing_code(
                    bad_id.to_string(),
                    "K7M4-9R2W-T8X3".to_string(),
                    None,
                    Some(drawer_str.clone()),
                )
                .expect_err("bad share_id rejected on forward")
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
    }

    // Symlink rejections on source_path, custom_dir, and held entry.
    #[cfg(unix)]
    {
        let sym_src = dir.path().join("sym_share3.s3nomi-guardian");
        std::os::unix::fs::symlink(&share3_src, &sym_src).expect("symlink src");
        assert_eq!(
            save_held_guardian_share_from_path(
                "SymSrc".to_string(),
                sym_src.to_string_lossy().to_string(),
                Some(drawer_str.clone()),
            )
            .expect_err("symlink source must be rejected")
            .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        let sym_dir = dir.path().join("sym_drawer");
        std::os::unix::fs::symlink(&drawer_dir, &sym_dir).expect("symlink dir");
        assert_eq!(
            list_held_guardian_shares(Some(sym_dir.to_string_lossy().to_string()))
                .expect_err("symlink drawer dir must be rejected")
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );

        let sym_entry_id = "deadbeef01234567";
        let sym_entry_path = drawer_dir.join(format!("{sym_entry_id}.s3nomi-held-guardian"));
        let real_entry_path = drawer_dir.join(format!("{}.s3nomi-held-guardian", info3.share_id));
        std::os::unix::fs::symlink(&real_entry_path, &sym_entry_path).expect("symlink entry");
        assert_eq!(
            list_held_guardian_shares(Some(drawer_str.clone()))
                .expect_err("symlink record in drawer must be rejected")
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        assert_eq!(
            delete_held_guardian_share(sym_entry_id.to_string(), Some(drawer_str.clone()))
                .expect_err("symlink record must be rejected on delete")
                .code,
            S3nomiErrorCode::FilesystemSecurity
        );
        let _ = std::fs::remove_file(&sym_entry_path);
    }

    // Delete Share #3 cleanly (zero-overwrite + unlink).
    assert!(
        delete_held_guardian_share(info3.share_id.clone(), Some(drawer_str.clone()))
            .expect("delete share #3")
    );
    assert!(
        !delete_held_guardian_share(info3.share_id.clone(), Some(drawer_str.clone()))
            .expect("second delete returns false")
    );
    assert_eq!(
        list_held_guardian_shares(Some(drawer_str.clone()))
            .expect("list after delete")
            .len(),
        1
    );

    // Workflow A loopback relay forwarding without helper ever decrypting claim or K_rec!
    type SealedRelayEnvelope = (String, String, String);
    type RelaySlotEntry = (String, String, String, Option<SealedRelayEnvelope>);
    #[derive(Default)]
    struct LoopbackRelayState {
        next_idx: usize,
        slots: std::collections::HashMap<String, RelaySlotEntry>,
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind relay");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local_addr");
    let relay_origin = format!("http://{addr}");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let relay_state = Arc::new(Mutex::new(LoopbackRelayState::default()));
    let state_bg = Arc::clone(&relay_state);

    let relay_thread = thread::spawn(move || {
        let slot_ids = ["H7K2", "M9P4"];
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        let t = line.trim_end_matches(['\r', '\n']);
                        if t.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = t.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut body);
                    }
                    let mut st = state_bg.lock().expect("relay lock");
                    let (code, status_txt, resp_body) =
                        if method == "POST" && target == "/api/pair/init" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("init json");
                            let idx = st.next_idx;
                            st.next_idx += 1;
                            let sid = slot_ids[idx % slot_ids.len()].to_string();
                            let tok = format!("tok_{idx}");
                            st.slots.insert(
                                sid.clone(),
                                (
                                    tok.clone(),
                                    req["app_x25519_pk"].as_str().expect("pk").to_string(),
                                    req["app_mlkem768_ek"].as_str().expect("ek").to_string(),
                                    None,
                                ),
                            );
                            (
                                200,
                                "OK",
                                serde_json::json!({
                                    "slot_id": sid,
                                    "consume_token": tok,
                                    "expires_in": 120,
                                })
                                .to_string(),
                            )
                        } else if method == "GET" && target.starts_with("/api/pair/lookup?slot=") {
                            let sid = target.trim_start_matches("/api/pair/lookup?slot=");
                            if let Some((_tok, pk, ek, _)) = st.slots.get(sid) {
                                (
                                    200,
                                    "OK",
                                    serde_json::json!({
                                        "slot_id": sid,
                                        "app_x25519_pk": pk,
                                        "app_mlkem768_ek": ek,
                                    })
                                    .to_string(),
                                )
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/api/pair/seal" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("seal json");
                            let sid = req["slot_id"].as_str().expect("sid");
                            if let Some(entry) = st.slots.get_mut(sid) {
                                entry.3 = Some((
                                    req["sender_x25519_pk"].as_str().expect("spk").to_string(),
                                    req["mlkem768_ct"].as_str().expect("ct").to_string(),
                                    req["ciphertext"].as_str().expect("ciph").to_string(),
                                ));
                                (200, "OK", r#"{"ok":true}"#.to_string())
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else if method == "POST" && target == "/api/pair/consume" {
                            let req: serde_json::Value =
                                serde_json::from_slice(&body).expect("consume json");
                            let sid = req["slot_id"].as_str().expect("sid");
                            if let Some(entry) = st.slots.get_mut(sid) {
                                if let Some((spk, ct, ciph)) = entry.3.take() {
                                    (
                                        200,
                                        "OK",
                                        serde_json::json!({
                                            "sender_x25519_pk": spk,
                                            "mlkem768_ct": ct,
                                            "ciphertext": ciph,
                                        })
                                        .to_string(),
                                    )
                                } else {
                                    (202, "Accepted", r#"{"status":"pending"}"#.to_string())
                                }
                            } else {
                                (404, "Not Found", "{}".to_string())
                            }
                        } else {
                            (404, "Not Found", "{}".to_string())
                        };
                    let hdr = format!(
                        "HTTP/1.1 {code} {status_txt}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes());
                    let _ = stream.write_all(resp_body.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let target_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let helper_a = S3nomiSession::new(ConnectionConfig::default_config());
    let helper_b = S3nomiSession::new(ConnectionConfig::default_config());

    let (handle_1, info_1) = target_sess
        .start_pairing_code_session(Some(relay_origin.clone()))
        .expect("start pairing slot 1");
    helper_a
        .forward_held_guardian_share_to_pairing_code(
            info2.share_id.clone(),
            info_1.formatted_code,
            Some(relay_origin.clone()),
            Some(drawer_str),
        )
        .expect("helper A forwards held share #2");
    let out_1 = target_sess
        .poll_and_apply_pairing_code(&handle_1, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("consume 1")
        .expect("outcome 1");
    assert!(out_1.unlocked_profile.is_none());
    assert!(!out_1.has_pending_offline_manifest);
    assert_eq!(
        out_1.guardian_quorum_progress.expect("p1").collected_shares,
        1
    );

    let (handle_2, info_2) = target_sess
        .start_pairing_code_session(Some(relay_origin.clone()))
        .expect("start pairing slot 2");
    helper_b
        .forward_guardian_share_bytes_to_pairing_code(
            minted.shares[0].wire.clone(),
            info_2.formatted_code,
            Some(relay_origin),
        )
        .expect("helper B forwards share #1 bytes");
    let out_2 = target_sess
        .poll_and_apply_pairing_code(&handle_2, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("consume 2")
        .expect("outcome 2");
    let unlocked = out_2.unlocked_profile.expect("quorum unlocked");
    assert_eq!(unlocked.tenant, "held-tenant");
    assert_eq!(unlocked.bucket, "held-bucket");
    assert_eq!(unlocked.access_key, "AKIA_HELD_VAULT");
    assert!(out_2.has_pending_offline_manifest);
    assert!(target_sess.has_pending_guardian_offline_manifest());
    assert_eq!(target_sess.derive_vault_key().expect("mk"), [0x55u8; 32]);
    assert_eq!(target_sess.get_config().secret_key, "SK_HELD_VAULT_SECRET");

    // Helpers NEVER held or decrypted target's vault secrets.
    assert!(!helper_a.has_vault_key());
    assert!(!helper_b.has_vault_key());
    assert!(helper_a.derive_vault_key().is_err());
    assert!(helper_b.derive_vault_key().is_err());

    stop.store(true, Ordering::Release);
    let _ = relay_thread.join();
}

#[test]
fn test_guardian_offline_krec_manifest_rescue_mounts_siv_recovery_explorer_and_clears_when_online()
{
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    struct InMemOobChunkFetcher {
        chunks: Mutex<HashMap<ant_core::data::XorName, Bytes>>,
    }

    impl InMemOobChunkFetcher {
        fn new() -> Self {
            Self {
                chunks: Mutex::new(HashMap::new()),
            }
        }

        fn store_padded_wire(&self, wire: &[u8]) -> (String, u64) {
            let prefix_pad = 64usize;
            let mut container = vec![0x5Au8; prefix_pad + wire.len() + 2048];
            container[prefix_pad..prefix_pad + wire.len()].copy_from_slice(wire);
            let (dm, enc_chunks) =
                self_encryption::encrypt(Bytes::from(container)).expect("self_encryption");
            {
                let mut map = self.chunks.lock().expect("chunks lock");
                for c in enc_chunks {
                    let addr = self_encryption::hash::content_hash(&c.content).0;
                    map.insert(addr, c.content);
                }
            }
            let uri = format!(
                "autonomi://{}",
                serde_json::to_string(&dm).expect("serialize datamap")
            );
            (uri, prefix_pad as u64)
        }
    }

    impl crate::oob_read::ChunkFetcher for InMemOobChunkFetcher {
        fn fetch_chunk<'a>(
            &'a self,
            addr: ant_core::data::XorName,
        ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, S3nomiError>> + Send + 'a>> {
            Box::pin(
                async move { Ok(self.chunks.lock().expect("chunks lock").get(&addr).cloned()) },
            )
        }
    }

    let bucket = "guardian-oob-siv-bkt";
    let tenant = "guardian-oob-siv-tenant";
    let vk = [0x93u8; 32];
    let mk = derive_master_key_from_vault_key(&vk, tenant).expect("mk");

    let mut store = MockS3Store {
        permissive_unmaterialized_buckets: true,
        manifest_behavior: ManifestBehavior::Enabled,
        ..Default::default()
    };
    store.buckets.insert(bucket.to_string());
    let srv = TestS3Server::start_with_store_and_hook(store, None);

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_OOB_GUARDIAN".to_string(),
        secret_key: "SK_OOB_GUARDIAN_SECRET".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };

    let online_sess = S3nomiSession::new(ConnectionConfig::default_config());
    online_sess
        .import_kit_or_token_from_bytes(
            kit.to_canonical_json_bytes().expect("kit").to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("import SIV kit");
    online_sess
        .verify_and_connect()
        .expect("verify_and_connect");

    let logical_key = "estate/will_2026.txt";
    let plain = b"Sovereign K_rec-sealed offline guardian rescue payload".to_vec();
    online_sess
        .upload_object(logical_key.to_string(), plain.clone())
        .expect("upload SIV object");
    let expected_wire_key =
        crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, logical_key).expect("siv wire");

    let fetcher = Arc::new(InMemOobChunkFetcher::new());
    srv.with_store(|st| {
        let wire_obj = st
            .objects
            .get_mut(&(bucket.to_string(), expected_wire_key.clone()))
            .expect("SIV wire object stored");
        let (dm_uri, batch_offset) = fetcher.store_padded_wire(&wire_obj.bytes);
        wire_obj.datamap = dm_uri;
        wire_obj.batch_offset = batch_offset;
        wire_obj.file_length = wire_obj.bytes.len() as u64;
        wire_obj.standalone = false;
    });

    let (handle, summary) = online_sess
        .mint_family_guardian_set(2, 3, true)
        .expect("mint guardian set with K_rec manifest snapshot");
    assert!(summary.includes_manifest_snapshot);
    assert_eq!(summary.manifest_object_count, 1);

    let svg1 = handle
        .render_share_fridge_safety_sheet_svg(1)
        .expect("fridge SVG 1");
    let kit2 = handle
        .export_share_file_bytes(2, true)
        .expect("kit2 with sealed manifest");
    let wire3 = handle.export_share_file_bytes(3, false).expect("wire3");
    handle.close();

    // Tampered sealed_manifest_b64 in kit2 fails cleanly without unlocking.
    // Mutate a non-trailing base64url character inside the AEAD tag/ciphertext so canonical
    // unpadded base64url trailing padding bits always stay valid.
    let mut parsed_kit2 = GuardianKitFileV1::from_json_bytes(&kit2).expect("parse kit2");
    let mut tampered_b64 = parsed_kit2
        .sealed_manifest_b64
        .clone()
        .expect("manifest b64");
    let tamper_idx = tampered_b64.len().saturating_sub(5);
    assert!(tamper_idx > 16, "sealed_manifest_b64 unexpectedly short");
    let mut b64_bytes = tampered_b64.into_bytes();
    b64_bytes[tamper_idx] = if b64_bytes[tamper_idx] == b'A' {
        b'B'
    } else {
        b'A'
    };
    tampered_b64 = String::from_utf8(b64_bytes).expect("ascii base64url");
    parsed_kit2.sealed_manifest_b64 = Some(tampered_b64);
    let bad_kit2 = parsed_kit2.to_json_bytes().expect("bad kit2 json").to_vec();
    let tampered_sess = S3nomiSession::new(ConnectionConfig::default_config());
    tampered_sess
        .stage_guardian_share_or_unlock(
            svg1.as_bytes().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage 1");
    assert_eq!(
        tampered_sess
            .stage_guardian_share_or_unlock(bad_kit2, VaultUnlockPosture::ColdKitOrGuardian)
            .expect_err("tampered K_rec manifest must fail")
            .code,
        S3nomiErrorCode::AeadDecryptionFailed
    );
    assert!(!tampered_sess.has_vault_key());
    assert!(!tampered_sess.has_pending_guardian_offline_manifest());

    // Offline Rescue Flow: stage Share #1 SVG + Share #2 .s3nomi-guardian-kit -> mount Read-Only OOB Explorer.
    let rescue_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let step1 = rescue_sess
        .stage_guardian_share_or_unlock(
            svg1.as_bytes().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage share 1 SVG");
    assert!(step1.unlocked_profile.is_none());
    assert!(!step1.has_pending_offline_manifest);

    let step2 = rescue_sess
        .stage_guardian_share_or_unlock(kit2.clone(), VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage kit 2 unlocks");
    assert!(step2.unlocked_profile.is_some());
    assert!(step2.has_pending_offline_manifest);
    assert!(rescue_sess.has_pending_guardian_offline_manifest());

    let mount_sum = rescue_sess
        .mount_pending_guardian_offline_manifest(false)
        .expect("mount pending guardian offline manifest");
    assert_eq!(mount_sum.bucket, bucket);
    assert_eq!(mount_sum.object_count, 1);
    assert_eq!(mount_sum.archive_format, "sealed_v3");
    assert!(!mount_sum.raw_ciphertext_only);
    assert!(rescue_sess.is_oob_recovery_only());
    assert!(!rescue_sess.has_pending_guardian_offline_manifest());
    assert_eq!(
        rescue_sess.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    let objs = rescue_sess.list_objects();
    assert_eq!(objs.len(), 1);
    assert_eq!(objs[0].key, logical_key);

    let _oob_guard = crate::transfer_engine::oob_router::TestOobFetcherGuard::install(fetcher);
    let dl = rescue_sess
        .download_object_to_payload(logical_key.to_string())
        .expect("download decoded SIV object from mounted guardian offline manifest");
    assert_eq!(dl.get_data(), plain.as_slice());

    // Online verify path: clear_pending_guardian_offline_manifest scrubs stashed bytes cleanly.
    let online_rescue = S3nomiSession::new(ConnectionConfig::default_config());
    online_rescue
        .stage_guardian_share_or_unlock(kit2, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage kit2");
    let step_wire3 = online_rescue
        .stage_guardian_share_or_unlock(wire3, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage wire3 unlocks");
    assert!(step_wire3.has_pending_offline_manifest);
    assert!(online_rescue.has_pending_guardian_offline_manifest());
    online_rescue.clear_pending_guardian_offline_manifest();
    assert!(!online_rescue.has_pending_guardian_offline_manifest());
    assert_eq!(
        online_rescue
            .mount_pending_guardian_offline_manifest(false)
            .expect_err("cleared pending manifest must return NotFound")
            .code,
        S3nomiErrorCode::NotFound
    );
}

#[test]
fn test_keyless_guardian_recovery_preserves_kvk_and_rejects_kit_double_derivation() {
    let tenant = "keyless-guardian-44-1";
    let bucket = "bkt-guardian-44-1";
    let vk = [0x39u8; 32];
    let expected_mk = derive_master_key_from_vault_key(&vk, tenant).expect("derive mk");

    // 1. Seed a keyless session from a Complete Recovery Kit (`m: "claim"`, pre-KDF `vk`).
    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_KEYLESS_44".to_string(),
        secret_key: "SK_KEYLESS_44".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let origin = S3nomiSession::new(ConnectionConfig::default_config());
    origin
        .import_kit_or_token_from_bytes(
            kit.to_canonical_json_bytes().expect("kit json").to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("import keyless kit");
    assert_eq!(origin.derive_vault_key().expect("origin mk"), expected_mk);

    // 2. Mint a 2-of-3 Guardian share set from the keyless session (carries `mk` + `kvk`).
    let (handle, _summary) = origin
        .mint_family_guardian_set(2, 3, false)
        .expect("mint keyless guardian set");
    let wire1 = handle.export_share_file_bytes(1, false).expect("s1");
    let wire2 = handle.export_share_file_bytes(2, false).expect("s2");

    // 3. Recover via Guardian combine into a fresh session: must match `expected_mk` AND allow
    //    Complete Recovery Kit export whose kit re-imports to the exact same `master_key`.
    let recovered = S3nomiSession::new(ConnectionConfig::default_config());
    recovered
        .stage_guardian_share_or_unlock(wire1.clone(), VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage s1");
    recovered
        .stage_guardian_share_or_unlock(wire2.clone(), VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage s2");
    assert_eq!(
        recovered.derive_vault_key().expect("recovered mk"),
        expected_mk
    );
    let reexported = recovered
        .export_complete_recovery_kit_bundle()
        .expect("keyless guardian recovery must preserve kvk for kit export");
    let reimported = S3nomiSession::new(ConnectionConfig::default_config());
    reimported
        .import_kit_or_token_from_bytes(
            reexported.kit_json.as_bytes().to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("reimport exported kit");
    assert_eq!(
        reimported.derive_vault_key().expect("reimported mk"),
        expected_mk
    );

    // 4. Guardian claim JSON (`m: "guardian_claim"`, `mk`) must be REJECTED by Recovery Kit
    //    import (preventing double-KDF lockout) and SUCCEED via explicit Guardian claim import.
    let (combined_claim, _k_rec) =
        crate::guardian_recovery::combine_guardian_share_inputs(&[&wire1, &wire2])
            .expect("combine");
    assert_eq!(combined_claim.vault_key, expected_mk);
    assert_eq!(combined_claim.keyless_vault_key, Some(vk));
    let claim_json = combined_claim
        .to_canonical_claim_json()
        .expect("guardian claim json");

    let wrong_import = S3nomiSession::new(ConnectionConfig::default_config())
        .import_kit_or_token_from_bytes(claim_json.to_vec(), VaultUnlockPosture::ColdKitOrGuardian)
        .expect_err("kit importer must reject guardian_claim");
    assert!(wrong_import.message.contains("--guardian-claim"));

    let explicit_import = S3nomiSession::new(ConnectionConfig::default_config());
    explicit_import
        .import_guardian_claim_from_bytes(
            claim_json.to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("explicit guardian claim import");
    assert_eq!(
        explicit_import.derive_vault_key().expect("explicit mk"),
        expected_mk
    );
    assert!(explicit_import
        .export_complete_recovery_kit_bundle()
        .is_ok());

    // 5. Verify both keyless-vk-minted and passphrase-minted Guardian shares unlock a vault
    //    whose sealed `.s3nomi-vault-canary.v3` verifies against the recovered master_key.
    let keyless_canary = crate::crypto_v3::build_vault_canary_v3(expected_mk, bucket, tenant)
        .expect("seal keyless canary");
    assert!(crate::crypto_v3::verify_vault_canary_v3(
        &keyless_canary,
        explicit_import.derive_vault_key().expect("keyless mk"),
        bucket,
        tenant,
    )
    .is_ok());

    let pp_session = S3nomiSession::new(ConnectionConfig {
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_PP_44".to_string(),
        secret_key: "SK_PP_44".to_string(),
        passphrase: "  Correct Horse Battery Staple 44!  ".to_string(),
    });
    let pp_mk = pp_session.derive_vault_key().expect("derive pp mk");
    let pp_canary =
        crate::crypto_v3::build_vault_canary_v3(pp_mk, bucket, tenant).expect("seal pp canary");
    let (pp_handle, _) = pp_session
        .mint_family_guardian_set(2, 3, false)
        .expect("mint passphrase guardian set");
    let pp_w1 = pp_handle.export_share_file_bytes(1, false).expect("pp s1");
    let pp_w2 = pp_handle.export_share_file_bytes(2, false).expect("pp s2");
    let pp_recovered = S3nomiSession::new(ConnectionConfig::default_config());
    pp_recovered
        .stage_guardian_share_or_unlock(pp_w1, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage pp s1");
    pp_recovered
        .stage_guardian_share_or_unlock(pp_w2, VaultUnlockPosture::ColdKitOrGuardian)
        .expect("stage pp s2");
    assert!(crate::crypto_v3::verify_vault_canary_v3(
        &pp_canary,
        pp_recovered.derive_vault_key().expect("pp recovered mk"),
        bucket,
        tenant,
    )
    .is_ok());
}

#[test]
fn conn_kit_connects_to_existing_bucket_with_sentinels_without_probing_or_minting_key() {
    let srv = TestS3Server::start_permissive();
    let bucket = "existing-pass-bkt";
    let sibling_bucket = "existing-sibling-bkt";
    let sibling_mk = [0x33u8; 32];
    let sibling_canary =
        crate::crypto_v3::build_vault_canary_v3(sibling_mk, sibling_bucket, "test-tenant")
            .expect("build sibling canary");

    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
        st.objects.insert(
            (
                bucket.to_string(),
                crate::s3_utils::VAULT_EPOCH_OBJECT_KEY.to_string(),
            ),
            StoredMockObject::new(
                crate::s3_utils::VAULT_EPOCH_OBJECT_KEY,
                b"{\"epoch\":1}".to_vec(),
                "spooled",
            ),
        );
        st.buckets.insert(sibling_bucket.to_string());
        st.objects.insert(
            (
                sibling_bucket.to_string(),
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY.to_string(),
            ),
            StoredMockObject::new(
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY,
                sibling_canary.to_vec(),
                "spooled",
            ),
        );
        for idx in 0..17 {
            st.buckets.insert(format!("sibling-bkt-{idx:02}"));
        }
    });

    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: srv.endpoint(),
        tenant: "test-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_EXISTING".to_string(),
        secret_key: "SECRET_EXISTING".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Cleartext,
    };
    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    let summary = sess
        .import_kit_or_token_from_bytes(
            conn_kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("conn kit must succeed for existing passphrase vault without probing");
    assert!(summary.requires_vault_passphrase);
    assert!(!summary.requires_recovery_kit_backup);
    assert!(!sess.has_vault_key());
    assert_eq!(summary.path_mode, KeylessPathMode::Cleartext);
    assert_eq!(
        srv.recorded_requests().len(),
        0,
        "conn kit import must not issue remote canary/sibling probes"
    );
}

#[test]
fn unlock_with_guardian_shares_accepts_fridge_svg_and_mounts_offline_manifest_sidecar() {
    use crate::crypto_v3::derive_master_key_from_vault_key;

    let tenant = "guardian-batch-t";
    let bucket = "guardian-batch-b";
    let vk = [0x5Au8; 32];
    let mk = derive_master_key_from_vault_key(&vk, tenant).expect("derive mk");

    let srv = TestS3Server::start_permissive();
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
        st.objects.insert(
            (bucket.to_string(), "docs/offline.txt".to_string()),
            StoredMockObject::new(
                "docs/offline.txt",
                encrypt_sample_v3_envelope(b"offline-manifest-payload"),
                "autonomi://dm-offline",
            ),
        );
    });

    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_BATCH_G".to_string(),
        secret_key: "SK_BATCH_G".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let source = S3nomiSession::new(ConnectionConfig::default_config());
    source
        .import_kit_or_token_from_bytes(
            kit.to_canonical_json_bytes().expect("kit json").to_vec(),
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("import kit");

    let (handle, sum) = source
        .mint_family_guardian_set(2, 3, true)
        .expect("mint 2-of-3 guardian set with offline manifest");
    assert!(sum.includes_manifest_snapshot);
    assert_eq!(sum.manifest_object_count, 1);

    let fridge_svg_1 = handle
        .render_share_fridge_safety_sheet_svg(1)
        .expect("render fridge SVG share #1");
    let kit_with_manifest_2 = handle
        .export_share_file_bytes(2, true)
        .expect("export kit share #2 with manifest");
    handle.close();

    let recovered = S3nomiSession::new(ConnectionConfig::default_config());
    recovered
        .unlock_with_guardian_shares(
            vec![fridge_svg_1.into_bytes(), kit_with_manifest_2],
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("unlock_with_guardian_shares accepts Fridge SVG + kit with manifest");
    assert_eq!(recovered.derive_vault_key().expect("recovered mk"), mk);
    assert!(
        recovered.has_pending_guardian_offline_manifest(),
        "unlock_with_guardian_shares must preserve K_rec-sealed offline manifest sidecar"
    );
}

#[test]
fn manual_passphrase_and_derived_key_worker_sessions_default_to_encrypted_siv_paths() {
    use crate::s3_utils::is_reserved_vault_sentinel_key;

    let srv = TestS3Server::start_permissive();
    let tenant = "default-siv-tenant";
    let bucket = "default-siv-bucket";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
    });

    let cfg = ConnectionConfig {
        endpoint: srv.endpoint(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_DEFAULT_SIV".to_string(),
        secret_key: "SK_DEFAULT_SIV".to_string(),
        passphrase: "ManualVaultPassphrase!2026".to_string(),
    };
    let primary = S3nomiSession::new(cfg.clone());
    assert_eq!(
        primary.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );

    // Updating config with a rotated manual passphrase keeps non-explicit default EncryptedSiv.
    let mut rotated_cfg = cfg.clone();
    rotated_cfg.passphrase = "RotatedManualVaultPassphrase!2026".to_string();
    primary.update_config(rotated_cfg.clone());
    assert_eq!(
        primary.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );

    let derived = primary.derive_vault_key().expect("derive manual vault key");
    let mut worker_cfg = rotated_cfg.clone();
    worker_cfg.passphrase.clear();
    let worker = S3nomiSession::with_derived_key(worker_cfg.clone(), derived);
    let scoped_worker = S3nomiSession::with_derived_key_scoped(
        worker_cfg,
        derived,
        "folder-upload-group-1".to_string(),
    );
    assert_eq!(
        worker.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    assert_eq!(
        scoped_worker.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );

    let uploaded = scoped_worker
        .upload_object(
            "reports/2026/audit.pdf".to_string(),
            b"default-siv-worker-payload".to_vec(),
        )
        .expect("upload via scoped worker with default EncryptedSiv");
    assert_eq!(uploaded.key, "reports/2026/audit.pdf");

    srv.with_store(|st| {
        let non_sentinel_keys: Vec<&String> = st
            .objects
            .keys()
            .filter_map(|(b, k)| {
                if b == bucket && !is_reserved_vault_sentinel_key(k) {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(non_sentinel_keys.len(), 1);
        assert_ne!(
            non_sentinel_keys[0].as_str(),
            "reports/2026/audit.pdf",
            "wire S3 key must be SIV-encrypted by default"
        );
        assert!(!non_sentinel_keys[0].contains('.'));
    });

    let roundtrip = primary
        .download_object_to_payload("reports/2026/audit.pdf".to_string())
        .expect("download default-SIV object from primary manual-passphrase session");
    assert_eq!(roundtrip.get_data(), b"default-siv-worker-payload");
}

#[test]
fn offline_manifest_recovery_resolves_embedded_bucket_from_kit_and_guardian_for_siv_keys() {
    let dir = TempTestDir::new("s3nomi_oob_embedded_bucket");
    let vk = [0x6Cu8; 32];
    let tenant = "embedded-bkt-tenant";
    let bucket = "real-embedded-siv-bucket";
    let mk = derive_master_key_from_vault_key(&vk, tenant).expect("derive mk");
    let logical_key = "family/2026/passport.pdf";
    let wire_key = crate::crypto_v3::encrypt_siv_object_key(&mk, bucket, logical_key)
        .expect("encrypt siv key");
    assert_ne!(wire_key, logical_key);

    let entries = vec![ManifestEntry {
        key: wire_key,
        size: 2048,
        etag: "etag-siv-1".to_string(),
        datamap: "autonomi://dm-siv-1".to_string(),
        batch_offset: 0,
        file_length: 2048,
        created_at: "2026-12-25T00:00:00Z".to_string(),
        version_id: None,
        is_latest: Some(true),
        standalone: false,
        s3n_bind: None,
    }];
    let (plain_ndjson, _) =
        export_manifest_entries_to_bytes(entries, ManifestArchiveFormat::PlainNdjson, None, None)
            .expect("export plain ndjson");
    let archive_path = dir.path().join("siv.manifest.ndjson");
    std::fs::write(&archive_path, &plain_ndjson).expect("write manifest");

    // 1. Complete Recovery Kit (`m: claim`) with empty bucket_name & tenant_id resolves both.
    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_EMB".to_string(),
        secret_key: "SECRET_EMB".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let kit_bytes = kit.to_canonical_json_bytes().expect("kit json").to_vec();

    let kit_bytes_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let mut mat_kit_bytes = OfflineRecoveryKeyMaterial::default();
    mat_kit_bytes.kit_or_token_bytes = kit_bytes.clone();
    let kit_bytes_summary = kit_bytes_sess
        .mount_offline_manifest_recovery_with_material_from_bytes(
            plain_ndjson.clone(),
            String::new(),
            String::new(),
            mat_kit_bytes,
            false,
        )
        .expect("mount from bytes via recovery kit with empty bucket/tenant");
    assert_eq!(kit_bytes_summary.bucket, bucket);
    assert_eq!(kit_bytes_sess.get_config().tenant, tenant);
    let kit_bytes_objs = kit_bytes_sess.list_objects();
    assert!(
        kit_bytes_objs.iter().any(|o| o.key == logical_key),
        "expected SIV-decrypted logical key '{logical_key}', got {:?}",
        kit_bytes_objs.iter().map(|o| &o.key).collect::<Vec<_>>()
    );

    let kit_path_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let mut mat_kit_path = OfflineRecoveryKeyMaterial::default();
    mat_kit_path.kit_or_token_bytes = kit_bytes;
    let kit_path_summary = kit_path_sess
        .mount_offline_manifest_recovery_with_material_from_path(
            archive_path.to_string_lossy().to_string(),
            String::new(),
            String::new(),
            mat_kit_path,
            false,
        )
        .expect("mount from path via recovery kit with empty bucket/tenant");
    assert_eq!(kit_path_summary.bucket, bucket);
    assert_eq!(kit_path_sess.get_config().tenant, tenant);
    let kit_path_objs = kit_path_sess.list_objects();
    assert!(kit_path_objs.iter().any(|o| o.key == logical_key));

    // 2. Guardian shares with empty bucket_name & tenant_id also resolve claim.bucket / claim.tenant.
    let minted = mint_guardian_share_set(
        &GuardianClaimPayloadV1 {
            endpoint: "https://s3.s3nomi.example".to_string(),
            tenant: tenant.to_string(),
            bucket: bucket.to_string(),
            access_key: "AKIA_G".to_string(),
            secret_key: "SECRET_G".to_string(),
            vault_key: mk,
            keyless_vault_key: Some(vk),
            path_mode: GuardianPathMode::Siv,
        },
        2,
        3,
    )
    .expect("mint guardian shares");
    let guard_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let mut mat_guard = OfflineRecoveryKeyMaterial::default();
    mat_guard.guardian_share_inputs = vec![
        minted.shares[0].fragment_uri.as_bytes().to_vec(),
        minted.shares[1].fragment_uri.as_bytes().to_vec(),
    ];
    let guard_summary = guard_sess
        .mount_offline_manifest_recovery_with_material_from_bytes(
            plain_ndjson,
            String::new(),
            String::new(),
            mat_guard,
            false,
        )
        .expect("mount from bytes via guardian shares with empty bucket/tenant");
    assert_eq!(guard_summary.bucket, bucket);
    assert_eq!(guard_sess.get_config().tenant, tenant);
    let guard_objs = guard_sess.list_objects();
    assert!(
        guard_objs.iter().any(|o| o.key == logical_key),
        "expected SIV-decrypted logical key '{logical_key}' via guardian, got {:?}",
        guard_objs.iter().map(|o| &o.key).collect::<Vec<_>>()
    );
}

fn render_qr_uri_to_luma(uri: &str) -> (Vec<u8>, u32, u32) {
    let matrix = crate::claim_pairing::encode_qr_matrix(uri).expect("encode qr uri");
    let scale = 4usize;
    let pad = 20usize;
    let dim = matrix.size * scale + pad * 2;
    let mut luma = vec![245u8; dim * dim];
    for r in 0..matrix.size {
        for c in 0..matrix.size {
            if matrix.get(r, c) {
                for dy in 0..scale {
                    for dx in 0..scale {
                        luma[(pad + r * scale + dy) * dim + (pad + c * scale + dx)] = 15;
                    }
                }
            }
        }
    }
    (luma, dim as u32, dim as u32)
}

#[test]
fn qr_scan_rollback_checkpoint_restores_logged_out_unlocked_and_guardian_staged_states() {
    // Case (a): Logged-out session whose S3 config already matches an incoming `m: claim` QR.
    let kit_a = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3-a.s3nomi.example".to_string(),
        tenant: "tenant-a".to_string(),
        bucket: "bucket-a".to_string(),
        access_key: "AKIA_VAULT_A".to_string(),
        secret_key: "SECRET_VAULT_A".to_string(),
        vault_key: Some([0x1Au8; 32]),
        path_mode: ProfilePathMode::Siv,
    };
    let uri_a = kit_a.to_claim_qr_uri().expect("uri a");
    let (luma_a, wa, ha) = render_qr_uri_to_luma(&uri_a);

    let logged_out_cfg = ConnectionConfig {
        endpoint: kit_a.endpoint.clone(),
        tenant: kit_a.tenant.clone(),
        bucket: kit_a.bucket.clone(),
        access_key: kit_a.access_key.clone(),
        secret_key: kit_a.secret_key.clone(),
        passphrase: String::new(),
    };
    let sess_a = S3nomiSession::new(logged_out_cfg.clone());
    assert!(!sess_a.has_vault_key());
    assert!(sess_a.export_cached_vault_key_hex().is_none());

    sess_a.stash_qr_scan_rollback_checkpoint();
    let imported_a = sess_a
        .try_import_claim_qr_luma_frame(
            luma_a.clone(),
            wa,
            ha,
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("import claim A")
        .expect("QR A detected");
    assert!(!imported_a.requires_vault_passphrase);
    assert!(sess_a.has_vault_key());
    assert!(sess_a.export_cached_vault_key_hex().is_some());

    sess_a.restore_or_discard_qr_scan_rollback_checkpoint(true);
    assert!(
        !sess_a.has_vault_key(),
        "rollback must clear derived_key and keyless_vault_key even when S3 config matched"
    );
    assert!(sess_a.export_cached_vault_key_hex().is_none());
    assert!(sess_a.export_complete_recovery_kit_bundle().is_err());
    let restored_cfg = sess_a.get_config();
    assert_eq!(restored_cfg.endpoint, logged_out_cfg.endpoint);
    assert_eq!(restored_cfg.tenant, logged_out_cfg.tenant);
    assert_eq!(restored_cfg.bucket, logged_out_cfg.bucket);
    assert_eq!(restored_cfg.access_key, logged_out_cfg.access_key);
    assert_eq!(restored_cfg.secret_key, logged_out_cfg.secret_key);

    // Case (b): Already-unlocked Vault A session scans Vault B `m: claim` QR then rolls back.
    sess_a
        .import_kit_or_token_from_bytes(
            kit_a
                .to_canonical_json_bytes()
                .expect("kit a json")
                .to_vec(),
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("unlock vault A");
    let orig_hex_a = sess_a
        .export_cached_vault_key_hex()
        .expect("vault A cached hex");
    let orig_bundle_a = sess_a
        .export_complete_recovery_kit_bundle()
        .expect("vault A bundle");

    let kit_b = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3-b.s3nomi.example".to_string(),
        tenant: "tenant-b".to_string(),
        bucket: "bucket-b".to_string(),
        access_key: "AKIA_VAULT_B".to_string(),
        secret_key: "SECRET_VAULT_B".to_string(),
        vault_key: Some([0x2Bu8; 32]),
        path_mode: ProfilePathMode::Cleartext,
    };
    let uri_b = kit_b.to_claim_qr_uri().expect("uri b");
    let (luma_b, wb, hb) = render_qr_uri_to_luma(&uri_b);

    sess_a.stash_qr_scan_rollback_checkpoint();
    sess_a
        .try_import_claim_qr_luma_frame(
            luma_b.clone(),
            wb,
            hb,
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .expect("import claim B")
        .expect("QR B detected");
    assert_ne!(
        sess_a.export_cached_vault_key_hex(),
        Some(orig_hex_a.clone())
    );
    assert_eq!(sess_a.get_config().bucket, "bucket-b");

    sess_a.restore_or_discard_qr_scan_rollback_checkpoint(true);
    assert_eq!(sess_a.export_cached_vault_key_hex(), Some(orig_hex_a));
    assert_eq!(sess_a.get_config().endpoint, kit_a.endpoint);
    assert_eq!(sess_a.get_config().tenant, kit_a.tenant);
    assert_eq!(sess_a.get_config().bucket, kit_a.bucket);
    assert_eq!(
        sess_a.get_object_path_encryption_mode(),
        ObjectPathEncryptionMode::EncryptedSiv
    );
    let restored_bundle_a = sess_a
        .export_complete_recovery_kit_bundle()
        .expect("restored vault A bundle");
    assert_eq!(
        restored_bundle_a.vault_fingerprint,
        orig_bundle_a.vault_fingerprint
    );
    assert_eq!(restored_bundle_a.bip39_words, orig_bundle_a.bip39_words);

    // Discarding (`restore = false`) keeps Vault B active.
    sess_a.stash_qr_scan_rollback_checkpoint();
    sess_a
        .try_import_claim_qr_luma_frame(luma_b, wb, hb, VaultUnlockPosture::EphemeralRamOnly)
        .expect("import claim B commit")
        .expect("QR B detected commit");
    sess_a.restore_or_discard_qr_scan_rollback_checkpoint(false);
    assert_eq!(sess_a.get_config().bucket, "bucket-b");

    // Case (c): 3-of-5 Family Guardian flow with Share #1 staged -> scan Share #2 -> rollback.
    let minted = mint_guardian_share_set(
        &GuardianClaimPayloadV1 {
            endpoint: "https://s3-g.s3nomi.example".to_string(),
            tenant: "guardian-rollback-t".to_string(),
            bucket: "guardian-rollback-b".to_string(),
            access_key: "AKIA_G_RB".to_string(),
            secret_key: "SECRET_G_RB".to_string(),
            vault_key: [0x3Cu8; 32],
            keyless_vault_key: None,
            path_mode: GuardianPathMode::Siv,
        },
        3,
        5,
    )
    .expect("mint 3-of-5 guardian shares");
    let (luma_s1, w1, h1) = render_qr_uri_to_luma(&minted.shares[0].qr_uri);
    let (luma_s2, w2, h2) = render_qr_uri_to_luma(&minted.shares[1].qr_uri);

    let g_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let out1 = g_sess
        .try_stage_guardian_qr_luma_frame_or_unlock(
            luma_s1,
            w1,
            h1,
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage share 1")
        .expect("share 1 decoded");
    assert_eq!(
        out1.guardian_quorum_progress
            .expect("progress 1")
            .collected_shares,
        1
    );

    g_sess.stash_qr_scan_rollback_checkpoint();
    let out2 = g_sess
        .try_stage_guardian_qr_luma_frame_or_unlock(
            luma_s2,
            w2,
            h2,
            VaultUnlockPosture::ColdKitOrGuardian,
        )
        .expect("stage share 2")
        .expect("share 2 decoded");
    assert_eq!(
        out2.guardian_quorum_progress
            .expect("progress 2")
            .collected_shares,
        2
    );
    assert_eq!(
        g_sess
            .staged_guardian_quorum_progress()
            .expect("staged before rollback")
            .collected_shares,
        2
    );

    g_sess.restore_or_discard_qr_scan_rollback_checkpoint(true);
    let after_rb = g_sess
        .staged_guardian_quorum_progress()
        .expect("share 1 must remain staged after rollback");
    assert_eq!(after_rb.collected_shares, 1);
    assert_eq!(after_rb.required_threshold, 3);
    assert_eq!(after_rb.total_shares, 5);

    // Case (d): Active Offline Manifest Recovery session (with catalog objects, quota, and
    // sealable_credentials) scans a Vault B `m: claim` QR then rolls back completely.
    let oob_tenant = "oob-rb-tenant";
    let oob_bucket = "oob-rb-bucket";
    let oob_vk = [0x4Du8; 32];
    let oob_mk = derive_master_key_from_vault_key(&oob_vk, oob_tenant).expect("derive oob mk");
    let oob_entries = vec![ManifestEntry {
        key: "archive/keep-me.pdf".to_string(),
        size: 4096,
        etag: "etag-rb-1".to_string(),
        datamap: "autonomi://dm-rb-1".to_string(),
        batch_offset: 0,
        file_length: 4096,
        created_at: "2026-12-25T00:00:00Z".to_string(),
        version_id: None,
        is_latest: Some(true),
        standalone: false,
        s3n_bind: None,
    }];
    let (oob_manifest, _) = export_manifest_entries_to_bytes(
        oob_entries,
        ManifestArchiveFormat::SealedV3,
        Some(oob_mk),
        None,
    )
    .expect("export oob manifest");
    let oob_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3-oob.s3nomi.example".to_string(),
        tenant: oob_tenant.to_string(),
        bucket: oob_bucket.to_string(),
        access_key: "AKIA_OOB_RB".to_string(),
        secret_key: "SECRET_OOB_RB".to_string(),
        vault_key: Some(oob_vk),
        path_mode: ProfilePathMode::Siv,
    };
    let mut mat_oob = OfflineRecoveryKeyMaterial::default();
    mat_oob.kit_or_token_bytes = oob_kit.to_canonical_json_bytes().expect("oob kit").to_vec();
    let oob_sess = S3nomiSession::new(ConnectionConfig::default_config());
    oob_sess
        .mount_offline_manifest_recovery_with_material_from_bytes(
            oob_manifest,
            String::new(),
            String::new(),
            mat_oob,
            false,
        )
        .expect("mount oob recovery");
    oob_sess.write_inner().quota.apply_snapshot_telemetry(
        Some(999_999),
        None,
        None,
        None,
        None,
        None,
        None,
    );
    assert!(oob_sess.is_oob_recovery_only());
    assert_eq!(oob_sess.list_objects().len(), 1);
    assert_eq!(oob_sess.list_objects()[0].key, "archive/keep-me.pdf");

    let (luma_b2, wb2, hb2) = render_qr_uri_to_luma(&uri_b);
    oob_sess.stash_qr_scan_rollback_checkpoint();
    oob_sess
        .try_import_claim_qr_luma_frame(luma_b2, wb2, hb2, VaultUnlockPosture::EphemeralRamOnly)
        .expect("import vault B over oob recovery")
        .expect("QR B detected");
    assert!(!oob_sess.is_oob_recovery_only());
    assert_eq!(oob_sess.get_config().bucket, "bucket-b");
    assert!(oob_sess.list_objects().is_empty());

    oob_sess.restore_or_discard_qr_scan_rollback_checkpoint(true);
    assert!(
        oob_sess.is_oob_recovery_only(),
        "rollback must restore oob_state recovery mode"
    );
    assert_eq!(oob_sess.list_objects().len(), 1);
    assert_eq!(oob_sess.list_objects()[0].key, "archive/keep-me.pdf");
    assert_eq!(oob_sess.current_bucket(), oob_bucket);
    {
        let inner = oob_sess.read_inner();
        assert_eq!(inner.quota.total_quota_bytes(), 999_999);
        assert!(
            inner
                .oob_state
                .lookup_recovery_coordinates(oob_bucket, "archive/keep-me.pdf")
                .is_some(),
            "rollback must restore deep-copied recovery coordinates map intact"
        );
        let seal_creds = inner
            .oob_state
            .recovery_sealable_credentials()
            .expect("rollback must restore sealable_credentials");
        assert_eq!(seal_creds.endpoint, oob_kit.endpoint);
        assert_eq!(seal_creds.access_key, oob_kit.access_key);
        assert_eq!(seal_creds.secret_key, oob_kit.secret_key);
        assert_eq!(seal_creds.vault_key, Some(oob_vk));
    }
}

#[test]
fn offline_manifest_recovery_reseals_profile_with_or_without_s3_creds_and_blocks_ciphertext_mode() {
    let tenant = "reseal-oob-tenant";
    let bucket = "reseal-oob-bucket";
    let vk = [0x91u8; 32];
    let mk_keyless = derive_master_key_from_vault_key(&vk, tenant).expect("derive mk keyless");

    let entries = vec![ManifestEntry {
        key: "docs/recovered.pdf".to_string(),
        size: 1024,
        etag: "etag-oob-1".to_string(),
        datamap: "autonomi://dm-oob-1".to_string(),
        batch_offset: 0,
        file_length: 1024,
        created_at: "2026-12-25T00:00:00Z".to_string(),
        version_id: None,
        is_latest: Some(true),
        standalone: false,
        s3n_bind: None,
    }];
    let (sealed_manifest_keyless, _) = export_manifest_entries_to_bytes(
        entries.clone(),
        ManifestArchiveFormat::SealedV3,
        Some(mk_keyless),
        None,
    )
    .expect("export sealed manifest");

    // (a) Mount from Complete Recovery Kit -> reseal `.s3nomi-profile.v3` -> unlocks BOTH online & offline.
    let kit = ParsedRecoveryKitV1 {
        mode: KitMode::Claim,
        endpoint: "https://s3.s3nomi.example".to_string(),
        tenant: tenant.to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_RESEAL".to_string(),
        secret_key: "SECRET_RESEAL".to_string(),
        vault_key: Some(vk),
        path_mode: ProfilePathMode::Siv,
    };
    let mut mat_kit = OfflineRecoveryKeyMaterial::default();
    mat_kit.kit_or_token_bytes = kit.to_canonical_json_bytes().expect("kit json").to_vec();
    let kit_sess = S3nomiSession::new(ConnectionConfig::default_config());
    kit_sess
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_manifest_keyless.clone(),
            String::new(),
            String::new(),
            mat_kit,
            false,
        )
        .expect("mount from recovery kit");
    let resealed_with_creds = kit_sess
        .seal_session_to_profile_bytes("new-rotated-pass-2026!".to_string(), false, None)
        .expect("reseal profile during recovery kit offline manifest session");

    let online_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let online_summary = online_sess
        .unlock_from_sealed_profile_bytes(
            resealed_with_creds.clone(),
            "new-rotated-pass-2026!".to_string(),
            tenant.to_string(),
            None,
            false,
        )
        .expect("unlock resealed profile online");
    assert_eq!(online_summary.endpoint, kit.endpoint);
    assert_eq!(online_summary.tenant, tenant);
    assert_eq!(online_summary.bucket, bucket);
    assert_eq!(online_summary.access_key, kit.access_key);
    assert_eq!(online_sess.derive_vault_key().unwrap(), mk_keyless);

    let mut mat_resealed = OfflineRecoveryKeyMaterial::default();
    mat_resealed.sealed_profile_bytes = resealed_with_creds;
    mat_resealed.local_profile_passphrase = "new-rotated-pass-2026!".to_string();
    let oob_again = S3nomiSession::new(ConnectionConfig::default_config());
    let oob_again_sum = oob_again
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_manifest_keyless,
            String::new(),
            tenant.to_string(),
            mat_resealed,
            false,
        )
        .expect("mount offline recovery from resealed profile");
    assert_eq!(oob_again_sum.bucket, bucket);
    assert_eq!(oob_again_sum.object_count, 1);

    // (b) Mount from Passphrase + Tenant + Manifest (no S3 creds) -> seal offline-key-only profile.
    let vault_pw = "vault-passphrase-for-offline-only-2026!";
    let mut pw_seed = ConnectionConfig::default_config();
    pw_seed.tenant = tenant.to_string();
    pw_seed.passphrase = vault_pw.to_string();
    let mk_pw = S3nomiSession::new(pw_seed)
        .derive_vault_key()
        .expect("derive passphrase mk");
    let (sealed_manifest_pw, _) = export_manifest_entries_to_bytes(
        entries.clone(),
        ManifestArchiveFormat::SealedV3,
        Some(mk_pw),
        None,
    )
    .expect("export passphrase sealed manifest");

    let mut mat_pw = OfflineRecoveryKeyMaterial::default();
    mat_pw.passphrase = vault_pw.to_string();
    let pw_oob = S3nomiSession::new(ConnectionConfig::default_config());
    pw_oob
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_manifest_pw.clone(),
            bucket.to_string(),
            tenant.to_string(),
            mat_pw,
            false,
        )
        .expect("mount offline recovery from passphrase");
    let offline_only_profile = pw_oob
        .seal_session_to_profile_bytes("offline-only-profile-pass-2026!".to_string(), false, None)
        .expect("seal offline-key-only profile");

    let online_reject = S3nomiSession::new(ConnectionConfig::default_config())
        .unlock_from_sealed_profile_bytes(
            offline_only_profile.clone(),
            "offline-only-profile-pass-2026!".to_string(),
            tenant.to_string(),
            None,
            false,
        )
        .expect_err("offline-only profile must fail closed for online gateway sign-in");
    assert_eq!(online_reject.code, S3nomiErrorCode::AuthFailed);
    assert!(online_reject.message.contains("offline recovery keys only"));

    let mut mat_offline_only = OfflineRecoveryKeyMaterial::default();
    mat_offline_only.sealed_profile_bytes = offline_only_profile;
    mat_offline_only.local_profile_passphrase = "offline-only-profile-pass-2026!".to_string();
    let offline_remount = S3nomiSession::new(ConnectionConfig::default_config());
    let remount_sum = offline_remount
        .mount_offline_manifest_recovery_with_material_from_bytes(
            sealed_manifest_pw,
            String::new(),
            tenant.to_string(),
            mat_offline_only,
            false,
        )
        .expect("remount offline recovery from offline-only profile");
    assert_eq!(remount_sum.bucket, bucket);
    assert_eq!(remount_sum.object_count, 1);

    // (c) Ciphertext Mode (`raw_ciphertext_only = true`) rejects sealing with MissingVaultKey.
    let (plain_ndjson, _) =
        export_manifest_entries_to_bytes(entries, ManifestArchiveFormat::PlainNdjson, None, None)
            .expect("export plain ndjson");
    let ct_sess = S3nomiSession::new(ConnectionConfig::default_config());
    ct_sess
        .mount_offline_manifest_recovery_with_material_from_bytes(
            plain_ndjson,
            bucket.to_string(),
            String::new(),
            OfflineRecoveryKeyMaterial::default(),
            true,
        )
        .expect("mount ciphertext mode");
    let ct_err = ct_sess
        .seal_session_to_profile_bytes("ciphertext-mode-pass-2026!".to_string(), false, None)
        .expect_err("ciphertext mode must reject sealing profile");
    assert_eq!(ct_err.code, S3nomiErrorCode::MissingVaultKey);
}
