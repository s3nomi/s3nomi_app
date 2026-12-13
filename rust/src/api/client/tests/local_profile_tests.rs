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
fn test_33_1_claim_kit_bip39_unlock_and_passphrase_only_export_guard() {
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
fn test_33_1_conn_kit_split_brain_prevention_and_save_kit_upload_gate() {
    let dir = TempTestDir::new("s3nomi_33_1_conn_gate");
    let srv = TestS3Server::start_permissive();
    let bucket = "conn-vault-bkt";
    srv.with_store(|st| {
        st.buckets.insert(bucket.to_string());
    });

    let conn_kit = ParsedRecoveryKitV1 {
        mode: KitMode::Conn,
        endpoint: srv.endpoint(),
        tenant: "test-tenant".to_string(),
        bucket: bucket.to_string(),
        access_key: "AKIA_CONN".to_string(),
        secret_key: "SECRET_CONN_33_1".to_string(),
        vault_key: None,
        path_mode: ProfilePathMode::Cleartext,
    };
    let conn_token = conn_kit.to_setup_token().unwrap().as_bytes().to_vec();

    let sess = S3nomiSession::new(ConnectionConfig::default_config());
    let summary = sess
        .import_kit_or_token_from_bytes(conn_token.clone(), VaultUnlockPosture::EphemeralRamOnly)
        .expect("conn kit should succeed on empty uninitialized bucket");
    assert!(summary.requires_recovery_kit_backup);
    assert_eq!(summary.path_mode, KeylessPathMode::Cleartext);
    assert!(sess.is_recovery_kit_backup_required());

    // verify_and_connect succeeds WITHOUT creating `.s3nomi-vault-canary.v3` while gate is pending.
    let status = sess.verify_and_connect().expect("conn verify_and_connect");
    assert!(status.is_connected);
    srv.with_store(|st| {
        assert!(
            !st.objects.contains_key(&(
                bucket.to_string(),
                crate::s3_utils::VAULT_CANARY_OBJECT_KEY.to_string()
            )),
            "verify_and_connect must not materialize canary while save-kit gate is active"
        );
    });

    // All uploads, folder markers, streaming uploads, and canary writes fail with RecoveryKitBackupRequired.
    let local_file = dir.path().join("upload_blocked.bin");
    std::fs::write(&local_file, b"sensitive-payload").unwrap();

    let payload = crate::api::payload::S3nomiPayload::new(b"hi".to_vec());
    assert_eq!(
        sess.upload_payload("blocked1.bin".to_string(), &payload)
            .unwrap_err()
            .code,
        S3nomiErrorCode::RecoveryKitBackupRequired
    );
    assert_eq!(
        sess.upload_object("blocked2.bin".to_string(), b"abc".to_vec())
            .unwrap_err()
            .code,
        S3nomiErrorCode::RecoveryKitBackupRequired
    );
    assert_eq!(
        sess.upload_file_from_path(
            "blocked3.bin".to_string(),
            local_file.to_string_lossy().to_string()
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::RecoveryKitBackupRequired
    );
    match sess.begin_streaming_upload("blocked4.bin".to_string(), 3, false, None) {
        Ok(_) => panic!("begin_streaming_upload must fail while save-kit gate is pending"),
        Err(err) => assert_eq!(err.code, S3nomiErrorCode::RecoveryKitBackupRequired),
    }
    assert_eq!(
        sess.create_folder("blocked-dir".to_string())
            .unwrap_err()
            .code,
        S3nomiErrorCode::RecoveryKitBackupRequired
    );
    assert_eq!(
        sess.initialize_bucket_vault_canary(None).unwrap_err().code,
        S3nomiErrorCode::RecoveryKitBackupRequired
    );

    // Export Complete Recovery Kit + confirm backup -> gate unlocks uploads & canary initialization.
    let bundle = sess.export_complete_recovery_kit_bundle().unwrap();
    assert!(bundle.claim_qr_uri.starts_with("s3nomi://claim/v1#"));
    assert!(sess.is_recovery_kit_backup_required());
    sess.confirm_recovery_kit_backup_saved();
    assert!(!sess.is_recovery_kit_backup_required());

    sess.upload_object(
        "unlocked/doc.txt".to_string(),
        b"unlocked-contents".to_vec(),
    )
    .expect("upload allowed after confirm_recovery_kit_backup_saved");
    let dl = sess
        .download_object_to_payload("unlocked/doc.txt".to_string())
        .unwrap();
    assert_eq!(dl.into_bytes(), b"unlocked-contents");

    // Split-brain protection: re-importing `"m": "conn"` for the same vault NOW fails because
    // `.s3nomi-vault-canary.v3` exists remotely!
    let second_sess = S3nomiSession::new(ConnectionConfig::default_config());
    let conn_err = second_sess
        .import_kit_or_token_from_bytes(conn_token, VaultUnlockPosture::EphemeralRamOnly)
        .unwrap_err();
    assert_eq!(conn_err.code, S3nomiErrorCode::ConnKitCanaryAlreadyExists);

    // Pre-canary encrypted object fallback split-brain guard too:
    let legacy_bkt = "precanary-bkt";
    srv.with_store(|st| {
        st.buckets.insert(legacy_bkt.to_string());
        st.objects.insert(
            (legacy_bkt.to_string(), "legacy.bin".to_string()),
            StoredMockObject::new(
                "legacy.bin",
                encrypt_sample_v3_envelope(b"legacy-encrypted-bytes"),
                "spooled",
            ),
        );
    });
    let pre_conn_kit = {
        let mut cloned = conn_kit.clone();
        cloned.bucket = legacy_bkt.to_string();
        cloned
    };
    let pre_err = S3nomiSession::new(ConnectionConfig::default_config())
        .import_kit_or_token_from_bytes(
            pre_conn_kit.to_setup_token().unwrap().as_bytes().to_vec(),
            VaultUnlockPosture::EphemeralRamOnly,
        )
        .unwrap_err();
    assert_eq!(pre_err.code, S3nomiErrorCode::ConnKitCanaryAlreadyExists);
}

#[test]
fn test_33_1_rotate_kit_preserves_vault_keys_verified_buckets_canary_guard_and_current_bucket() {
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
fn test_33_1_guardian_shares_and_sealed_profile_disk_roundtrip_and_downgrade_guards() {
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
fn test_33_1_keyless_offline_manifest_recovery_all_five_materials_and_guardian_sidecar() {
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
fn test_33_1_export_complete_recovery_kit_rejects_unwarmed_passphrase_without_argon2id() {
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
fn test_33_1_save_sealed_profile_epoch_floor_preserves_existing_file() {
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
fn test_33_1_read_verified_local_secret_file_bounds_and_symlink_rejection() {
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
