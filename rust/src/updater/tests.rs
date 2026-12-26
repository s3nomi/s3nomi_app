use super::*;
use crate::api::client::config::{
    compiled_release_attestation_info, export_persisted_updater_max_seq,
    restore_persisted_updater_max_seq, ConnectionConfig, StagedApkUpdateReport,
    UpdateWitnessDisposition,
};
use crate::api::client::session::S3nomiSession;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use zeroize::Zeroizing;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

static PERSISTED_SEQ_TEST_LOCK: Mutex<()> = Mutex::new(());

fn generate_test_root_keys() -> (
    ReleaseRootPubkey,
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
) {
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(&mut ed_seed[..]).expect("ed25519 csprng");
    let ed_pair = Ed25519KeyPair::from_seed_unchecked(&ed_seed[..]).expect("ed25519 keypair");
    let mut ed_pk = [0u8; ED25519_PUBKEY_LEN];
    ed_pk.copy_from_slice(ed_pair.public_key().as_ref());

    let (ml_pk_obj, ml_sk_obj) = ml_dsa_65::KG::try_keygen().expect("ml-dsa-65 keygen");
    let root = ReleaseRootPubkey {
        ed25519_pubkey: ed_pk,
        ml_dsa_65_pubkey: ml_pk_obj.into_bytes(),
    };
    (root, ed_seed, Zeroizing::new(ml_sk_obj.into_bytes()))
}

fn digest_target_entry(
    filename: &str,
    archive_bytes: &[u8],
    inner_binary_rel_path: Option<&str>,
    inner_binary_bytes: Option<&[u8]>,
) -> ReleaseTargetEntry {
    let sha_hex = hex::encode(Sha256::digest(archive_bytes));
    let b3_hex = hex::encode(blake3::hash(archive_bytes).as_bytes());
    let inner_b3_hex = inner_binary_bytes.map(|b| hex::encode(blake3::hash(b).as_bytes()));
    ReleaseTargetEntry {
        filename: filename.to_string(),
        sha256: sha_hex,
        blake3: b3_hex,
        size: archive_bytes.len() as u64,
        inner_binary_rel_path: inner_binary_rel_path.map(ToString::to_string),
        inner_binary_blake3: inner_b3_hex,
    }
}

fn build_sample_tar_gz(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let gz_buf = Vec::new();
    let enc = GzEncoder::new(gz_buf, Compression::default());
    let mut builder = tar::Builder::new(enc);
    for &(rel_path, content, mode) in files {
        let mut hdr = tar::Header::new_ustar();
        hdr.set_size(content.len() as u64);
        hdr.set_mode(mode);
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, rel_path, content)
            .expect("append tar entry");
    }
    let enc = builder.into_inner().expect("finish tar");
    enc.finish().expect("finish gzip")
}

fn build_sample_zip(files: &[(&str, &[u8], u32)]) -> Vec<u8> {
    let buf = std::io::Cursor::new(Vec::new());
    let mut zw = ZipWriter::new(buf);
    for &(rel_path, content, mode) in files {
        let opts = SimpleFileOptions::default().unix_permissions(mode);
        zw.start_file(rel_path, opts).expect("start zip file");
        zw.write_all(content).expect("write zip entry");
    }
    zw.finish().expect("finish zip").into_inner()
}

fn build_sample_unsigned_manifest(
    seq: u64,
    min_allowed_seq: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
    target_key: &str,
    entry: ReleaseTargetEntry,
) -> UnsignedReleaseManifestV1 {
    let mut targets = BTreeMap::new();
    targets.insert(target_key.to_string(), entry);
    let mut web_assets = BTreeMap::new();
    web_assets.insert(
        "index.html".to_string(),
        ReleaseAssetDigest {
            sha256: hex::encode(Sha256::digest(b"<html>s3nomi</html>")),
            blake3: hex::encode(blake3::hash(b"<html>s3nomi</html>").as_bytes()),
            size: 19,
            surface: Some(WebAssetSurface::Vault),
        },
    );
    UnsignedReleaseManifestV1 {
        schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
        version: format!("0.{seq}.0"),
        monotonic_seq: seq,
        min_allowed_seq,
        issued_at_unix,
        expires_at_unix,
        targets,
        web_assets: Some(web_assets),
    }
}

fn unique_test_staging_dir(tag: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "s3nomi_updater_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn test_compiled_attestation_info_and_persisted_seq_monotonicity() {
    let _lock = PERSISTED_SEQ_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_persisted_updater_max_seq_for_test(0);

    let info = compiled_release_attestation_info();
    assert!(info.updater_supported);
    assert_eq!(info.compiled_monotonic_seq, COMPILED_MONOTONIC_SEQ);
    assert_eq!(info.compiled_version, COMPILED_APP_VERSION);
    assert_eq!(
        info.root_composite_blake3_hex,
        RELEASE_ROOT_PUBKEY.composite_blake3_hex()
    );
    assert_eq!(
        info.autonomi_pointer_address_hex,
        RELEASE_ROOT_PUBKEY.autonomi_pointer_address_hex()
    );
    assert_eq!(info.default_manifest_url, DEFAULT_RELEASE_MANIFEST_URL);
    assert_eq!(info.codeberg_mirror_url, CODEBERG_RELEASES_MIRROR_URL);

    assert_eq!(export_persisted_updater_max_seq(), 0);
    assert_eq!(restore_persisted_updater_max_seq(5), 5);
    assert_eq!(restore_persisted_updater_max_seq(2), 5);
    assert_eq!(export_persisted_updater_max_seq(), 5);

    reset_persisted_updater_max_seq_for_test(0);
}

#[test]
fn test_manifest_2of2_signatures_and_tamper_rejection() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let bin_bytes = b"#!/bin/sh\necho s3nomi-v2\n";
    let archive_bytes = build_sample_tar_gz(&[("bin/s3nomi_app", bin_bytes, 0o755)]);
    let entry = digest_target_entry(
        "s3nomi-linux-x86_64.tar.gz",
        &archive_bytes,
        Some("bin/s3nomi_app"),
        Some(bin_bytes),
    );
    let unsigned = build_sample_unsigned_manifest(
        COMPILED_MONOTONIC_SEQ + 1,
        COMPILED_MONOTONIC_SEQ,
        1_750_000_000,
        1_750_000_000 + 30 * 86_400,
        current_platform_target_key(),
        entry,
    );
    let (signed, raw_bytes, manifest_b3) =
        sign_release_manifest_v1(unsigned, &ed_seed, &ml_sk).expect("sign manifest");

    let verified =
        verify_release_manifest_bytes_with_root(&raw_bytes, &root, 0, 1_750_000_100, true)
            .expect("valid manifest must pass");
    assert_eq!(verified.manifest_blake3, manifest_b3);
    assert!(verified.update_available);
    assert!(!verified.current_epoch_revoked);
    assert_eq!(verified.stale_manifest_warning, None);

    // Fails closed against compiled production root key.
    assert_eq!(
        verify_release_manifest_bytes(&raw_bytes, 0, 1_750_000_100, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );

    // Corrupted Ed25519 signature fails even when ML-DSA-65 is valid.
    let mut bad_ed = signed.clone();
    bad_ed.ed25519_sig = "aa".repeat(ED25519_SIG_LEN);
    let bad_ed_raw = serde_json::to_vec(&bad_ed).expect("json");
    assert_eq!(
        verify_release_manifest_bytes_with_root(&bad_ed_raw, &root, 0, 1_750_000_100, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );

    // Corrupted ML-DSA-65 signature fails even when Ed25519 is valid.
    let mut bad_ml = signed.clone();
    bad_ml.ml_dsa_65_sig = "bb".repeat(ML_DSA_65_SIG_LEN);
    let bad_ml_raw = serde_json::to_vec(&bad_ml).expect("json");
    assert_eq!(
        verify_release_manifest_bytes_with_root(&bad_ml_raw, &root, 0, 1_750_000_100, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );

    // Post-signing field tampering fails signature check.
    let mut tampered = signed;
    tampered.version = "9.9.9-pwned".to_string();
    let tampered_raw = serde_json::to_vec(&tampered).expect("json");
    assert_eq!(
        verify_release_manifest_bytes_with_root(&tampered_raw, &root, 0, 1_750_000_100, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );

    // Oversized manifest > 64 KiB fails.
    let oversized = vec![b' '; MAX_RELEASE_MANIFEST_JSON_BYTES + 1];
    assert_eq!(
        verify_release_manifest_bytes_with_root(&oversized, &root, 0, 1_750_000_100, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );
}

#[test]
fn test_tuf_anti_rollback_epoch_revocation_and_anti_freeze_guards() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let dummy_bin = b"binary";
    let archive = build_sample_tar_gz(&[("s3nomi", dummy_bin, 0o755)]);
    let entry = digest_target_entry("s3nomi.tar.gz", &archive, Some("s3nomi"), Some(dummy_bin));

    let issued = 1_750_000_000u64;
    let expires = issued + 120 * 86_400;

    let seq_cur = COMPILED_MONOTONIC_SEQ;
    let seq_prev = COMPILED_MONOTONIC_SEQ - 1;
    let seq_mid = COMPILED_MONOTONIC_SEQ + 3;
    let seq_high = COMPILED_MONOTONIC_SEQ + 4;
    let min_allowed_revoked = COMPILED_MONOTONIC_SEQ + 2;
    let min_allowed_mid = COMPILED_MONOTONIC_SEQ + 1;

    // seq == COMPILED_MONOTONIC_SEQ
    let (_, raw_seq_cur, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            seq_cur,
            seq_cur,
            issued,
            expires,
            TARGET_LINUX_X86_64,
            entry.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign current seq");
    let passive_seq_cur =
        verify_release_manifest_bytes_with_root(&raw_seq_cur, &root, 0, issued + 10, false)
            .expect("passive current seq is up-to-date");
    assert!(!passive_seq_cur.update_available);
    assert_eq!(
        verify_release_manifest_bytes_with_root(&raw_seq_cur, &root, 0, issued + 10, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );

    // seq < COMPILED_MONOTONIC_SEQ rejected even in passive mode.
    let (_, raw_seq_prev, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            seq_prev,
            seq_prev,
            issued,
            expires,
            TARGET_LINUX_X86_64,
            entry.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign previous seq");
    assert_eq!(
        verify_release_manifest_bytes_with_root(&raw_seq_prev, &root, 0, issued + 10, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );

    // seq_mid < persisted_max_seen_seq (seq_high) rejected.
    let (_, raw_seq_mid, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            seq_mid,
            min_allowed_mid,
            issued,
            expires,
            TARGET_LINUX_X86_64,
            entry.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign mid seq");
    assert_eq!(
        verify_release_manifest_bytes_with_root(&raw_seq_mid, &root, seq_high, issued + 10, false)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );

    // seq_high == persisted_max_seen_seq (while > COMPILED_MONOTONIC_SEQ):
    // repeating a read-only update check MUST still report `update_available == true` and allow
    // staging `seq_high` (no self-poisoning lockout), while flagging revoked epoch.
    let (_, raw_seq_high, seq_high_b3) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            seq_high,
            min_allowed_revoked,
            issued,
            expires,
            TARGET_LINUX_X86_64,
            entry.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign high seq");
    let passive_seq_high =
        verify_release_manifest_bytes_with_root(&raw_seq_high, &root, seq_high, issued + 10, false)
            .expect("passive high seq");
    assert!(passive_seq_high.update_available);
    assert!(passive_seq_high.current_epoch_revoked);
    assert_eq!(passive_seq_high.stale_manifest_warning, None);
    assert_eq!(passive_seq_high.next_persisted_max_seen_seq, seq_high);
    let staged_seq_high =
        verify_release_manifest_bytes_with_root(&raw_seq_high, &root, seq_high, issued + 10, true)
            .expect("staging unapplied high seq after passive check must succeed");
    assert!(staged_seq_high.update_available);

    // Multi-check transport flow: Check #1 advances persisted floor from 0 -> seq_high, Check #2
    // with persisted floor seq_high still reports `update_available == true`.
    let pointer_seq_high_bytes = mint_autonomi_release_pointer_witness(
        &ml_sk,
        &root.ml_dsa_65_pubkey,
        seq_high,
        seq_high_b3,
    )
    .expect("mint high seq witness");
    let pointer_seq_high =
        ant_protocol::pointer::Pointer::from_bytes(&pointer_seq_high_bytes).expect("high seq ptr");
    let check1 = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        0,
        issued + 10,
        false,
        true,
        |_| Ok(raw_seq_high.clone()),
        |_| UpdateWitnessFetchResult::Pointer(pointer_seq_high.clone()),
    )
    .expect("check1");
    assert!(check1.verified.update_available);
    assert_eq!(check1.verified.next_persisted_max_seen_seq, seq_high);

    let check2 = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        check1.verified.next_persisted_max_seen_seq,
        issued + 20,
        false,
        true,
        |_| Ok(raw_seq_high.clone()),
        |_| UpdateWitnessFetchResult::Pointer(pointer_seq_high),
    )
    .expect("check2");
    assert!(check2.verified.update_available);
    assert_eq!(check2.verified.next_persisted_max_seen_seq, seq_high);

    // Injecting unknown JSON fields into signed manifest or target entry must fail closed (`deny_unknown_fields`).
    let mut manifest_json: serde_json::Value =
        serde_json::from_slice(&raw_seq_high).expect("parse high seq json");
    manifest_json
        .as_object_mut()
        .expect("manifest obj")
        .insert("injected_field".to_string(), serde_json::json!("evil"));
    let tampered_unknown_root = serde_json::to_vec(&manifest_json).expect("serialize");
    assert_eq!(
        verify_release_manifest_bytes_with_root(
            &tampered_unknown_root,
            &root,
            0,
            issued + 10,
            false
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );

    let mut target_unknown_json: serde_json::Value =
        serde_json::from_slice(&raw_seq_high).expect("parse high seq json");
    target_unknown_json["targets"][TARGET_LINUX_X86_64]
        .as_object_mut()
        .expect("target obj")
        .insert("extra_target_key".to_string(), serde_json::json!(123));
    let tampered_unknown_target = serde_json::to_vec(&target_unknown_json).expect("serialize");
    assert_eq!(
        verify_release_manifest_bytes_with_root(
            &tampered_unknown_target,
            &root,
            0,
            issued + 10,
            false
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );

    // seq == COMPILED_MONOTONIC_SEQ passive check reports update_available = false and
    // rejects staging (`require_strictly_newer = true` and `stage_and_extract_verified_update_bytes`).
    let (_, raw_seq_cur, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            seq_cur,
            seq_cur,
            issued,
            expires,
            TARGET_LINUX_X86_64,
            entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign current seq");
    let passive_seq_cur =
        verify_release_manifest_bytes_with_root(&raw_seq_cur, &root, 0, issued + 10, false)
            .expect("passive current seq");
    assert!(!passive_seq_cur.update_available);
    assert_eq!(
        verify_release_manifest_bytes_with_root(&raw_seq_cur, &root, 0, issued + 10, true)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );
    let tmp_stage = unique_test_staging_dir("reject_current_seq_stage");
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &archive,
            &passive_seq_cur,
            TARGET_LINUX_X86_64,
            &tmp_stage,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );
    let _ = std::fs::remove_dir_all(&tmp_stage);

    // Anti-freeze: > 90 days since issued_at triggers exact stale warning even before expires_at.
    let stale_after_91d = verify_release_manifest_bytes_with_root(
        &raw_seq_high,
        &root,
        0,
        issued + 91 * 86_400,
        false,
    )
    .expect("stale check");
    assert_eq!(
        stale_after_91d.stale_manifest_warning.as_deref(),
        Some(RELEASE_MANIFEST_STALE_WARNING)
    );

    // Anti-freeze: past expires_at_unix triggers stale warning.
    let expired =
        verify_release_manifest_bytes_with_root(&raw_seq_high, &root, 0, expires + 1, false)
            .expect("expired check");
    assert_eq!(
        expired.stale_manifest_warning.as_deref(),
        Some(RELEASE_MANIFEST_STALE_WARNING)
    );
}

#[test]
fn test_autonomi_pointer_witness_mint_verify_equivocation_and_dispositions() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let (other_root, _, other_ml_sk) = generate_test_root_keys();

    let dummy_bin = b"binary-v3";
    let archive = build_sample_tar_gz(&[("s3nomi", dummy_bin, 0o755)]);
    let entry = digest_target_entry("s3nomi.tar.gz", &archive, Some("s3nomi"), Some(dummy_bin));
    let issued = 1_750_000_000u64;
    let witness_seq = COMPILED_MONOTONIC_SEQ + 2;
    let (_, raw_manifest, manifest_b3) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            witness_seq,
            COMPILED_MONOTONIC_SEQ,
            issued,
            issued + 30 * 86_400,
            current_platform_target_key(),
            entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign manifest");

    let witness_bytes = mint_autonomi_release_pointer_witness(
        &ml_sk,
        &root.ml_dsa_65_pubkey,
        witness_seq,
        manifest_b3,
    )
    .expect("mint pointer witness");
    verify_autonomi_release_pointer_witness_bytes(&witness_bytes, &root, witness_seq, manifest_b3)
        .expect("valid witness verifies");

    // Wrong key fails.
    let wrong_witness = mint_autonomi_release_pointer_witness(
        &other_ml_sk,
        &other_root.ml_dsa_65_pubkey,
        witness_seq,
        manifest_b3,
    )
    .expect("mint other witness");
    assert_eq!(
        verify_autonomi_release_pointer_witness_bytes(
            &wrong_witness,
            &root,
            witness_seq,
            manifest_b3
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateWitnessMismatch
    );

    // Witness pointing at newer counter than HTTP manifest -> CDN freeze/rollback attack!
    let newer_witness = mint_autonomi_release_pointer_witness(
        &ml_sk,
        &root.ml_dsa_65_pubkey,
        witness_seq + 1,
        manifest_b3,
    )
    .expect("mint newer seq witness");
    assert_eq!(
        verify_autonomi_release_pointer_witness_bytes(
            &newer_witness,
            &root,
            witness_seq,
            manifest_b3
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );

    // Witness pointing at different manifest hash at same seq -> CDN equivocation!
    let mut alt_b3 = manifest_b3;
    alt_b3[0] ^= 0x5A;
    let equivocating_witness =
        mint_autonomi_release_pointer_witness(&ml_sk, &root.ml_dsa_65_pubkey, witness_seq, alt_b3)
            .expect("mint equivocating witness");
    assert_eq!(
        verify_autonomi_release_pointer_witness_bytes(
            &equivocating_witness,
            &root,
            witness_seq,
            manifest_b3
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateWitnessMismatch
    );

    // Full check_for_app_updates_with_transport witness disposition coverage:
    let valid_ptr = ant_protocol::pointer::Pointer::from_bytes(&witness_bytes).expect("ptr");

    let ok_p2p = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        0,
        issued + 60,
        false,
        true,
        |_| Ok(raw_manifest.clone()),
        |_| UpdateWitnessFetchResult::Pointer(valid_ptr.clone()),
    )
    .expect("p2p verified");
    assert_eq!(ok_p2p.witness_disposition, WitnessDisposition::VerifiedP2p);
    assert!(ok_p2p.verified.update_available);

    let skipped_proxy = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        0,
        issued + 60,
        true,
        false,
        |_| Ok(raw_manifest.clone()),
        |_| panic!("must not dial UDP when privacy_proxy_read is true"),
    )
    .expect("privacy proxy skips UDP");
    assert_eq!(
        skipped_proxy.witness_disposition,
        WitnessDisposition::SkippedPrivacyProxy
    );

    let no_udp_soft = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        0,
        issued + 60,
        false,
        false,
        |_| Ok(raw_manifest.clone()),
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .expect("non-strict allows UnverifiedNoUdp");
    assert_eq!(
        no_udp_soft.witness_disposition,
        WitnessDisposition::UnverifiedNoUdp
    );

    let no_udp_strict = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        0,
        issued + 60,
        false,
        true,
        |_| Ok(raw_manifest.clone()),
        |_| UpdateWitnessFetchResult::UnverifiedNoUdp,
    )
    .unwrap_err();
    assert_eq!(no_udp_strict.code, S3nomiErrorCode::OutOfBandUdpBlocked);

    // Even when require_p2p_witness == false, a mismatched returned Pointer MUST fail closed!
    let equiv_ptr =
        ant_protocol::pointer::Pointer::from_bytes(&equivocating_witness).expect("equiv ptr");
    let equiv_err = check_for_app_updates_with_transport(
        "https://releases.s3nomi.net/latest.json",
        &root,
        0,
        issued + 60,
        false,
        false,
        |_| Ok(raw_manifest),
        |_| UpdateWitnessFetchResult::Pointer(equiv_ptr),
    )
    .unwrap_err();
    assert_eq!(equiv_err.code, S3nomiErrorCode::UpdateWitnessMismatch);

    // UpdateWitnessDisposition conversion sanity
    assert_eq!(
        UpdateWitnessDisposition::from(WitnessDisposition::VerifiedP2p),
        UpdateWitnessDisposition::VerifiedP2p
    );
}

#[test]
fn test_manifest_url_ssrf_redirect_blocking_and_session_check_for_updates() {
    // Reject non-HTTPS non-loopback, IMDS, userinfo, fragment.
    assert_eq!(
        validate_manifest_fetch_url("http://releases.s3nomi.net/latest.json")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InsecureEndpoint
    );
    assert_eq!(
        validate_manifest_fetch_url("http://169.254.169.254/latest.json")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidEndpoint
    );
    assert_eq!(
        validate_manifest_fetch_url("https://user:pass@releases.s3nomi.net/latest.json")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidEndpoint
    );
    assert_eq!(
        validate_manifest_fetch_url("https://releases.s3nomi.net/latest.json#frag")
            .unwrap_err()
            .code,
        S3nomiErrorCode::InvalidEndpoint
    );

    // Mock HTTP 302 redirect server must be rejected (Policy::none() + status 3xx guard).
    let redirect_listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect mock");
    let redirect_port = redirect_listener.local_addr().expect("addr").port();
    let redirect_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = redirect_listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let session = S3nomiSession::new(ConnectionConfig::default_config());
    let redirect_err = session
        .check_for_updates(Some(format!(
            "http://127.0.0.1:{redirect_port}/latest.json"
        )))
        .unwrap_err();
    assert_eq!(redirect_err.code, S3nomiErrorCode::InvalidEndpoint);
    let _ = redirect_thread.join();

    // Mock HTTP server serving a test-signed manifest fails closed against compiled RELEASE_ROOT_PUBKEY.
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let _ = root;
    let bin = b"app";
    let archive = build_sample_tar_gz(&[("s3nomi", bin, 0o755)]);
    let entry = digest_target_entry("s3nomi.tar.gz", &archive, Some("s3nomi"), Some(bin));
    let (_, raw_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 1,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 86_400,
            current_platform_target_key(),
            entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign");

    let manifest_listener = TcpListener::bind("127.0.0.1:0").expect("bind manifest mock");
    let manifest_port = manifest_listener.local_addr().expect("addr").port();
    let manifest_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = manifest_listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw_manifest.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.write_all(&raw_manifest);
        }
    });
    let sig_err = session
        .check_for_updates(Some(format!(
            "http://127.0.0.1:{manifest_port}/latest.json"
        )))
        .unwrap_err();
    assert_eq!(sig_err.code, S3nomiErrorCode::UpdateSignatureInvalid);
    let _ = manifest_thread.join();
}

#[test]
fn test_stage_and_extract_valid_tar_gz_and_zip_and_reject_tampered_payloads() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let bin_bytes = b"#!/bin/sh\necho verified-binary\n";
    let readme_bytes = b"s3nomi release notes\n";

    // 1. Valid .tar.gz roundtrip
    let tar_bytes = build_sample_tar_gz(&[
        ("bin/s3nomi_app", bin_bytes, 0o755),
        ("README.txt", readme_bytes, 0o644),
    ]);
    let tar_entry = digest_target_entry(
        "s3nomi-linux-x86_64.tar.gz",
        &tar_bytes,
        Some("bin/s3nomi_app"),
        Some(bin_bytes),
    );
    let (_, raw_tar_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 1,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_LINUX_X86_64,
            tar_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign tar manifest");
    let verified_tar =
        verify_release_manifest_bytes_with_root(&raw_tar_manifest, &root, 0, 1_750_000_100, true)
            .expect("verify tar manifest");

    let staging_root = unique_test_staging_dir("valid_tar_zip");
    let tar_bundle = stage_and_extract_verified_update_bytes(
        &tar_bytes,
        &verified_tar,
        TARGET_LINUX_X86_64,
        &staging_root,
        Some(&["bin/s3nomi_app", "README.txt"]),
    )
    .expect("valid tar.gz extraction must succeed");
    assert_eq!(tar_bundle.extracted_files.len(), 2);
    let extracted_bin = tar_bundle.inner_binary_path.as_ref().expect("inner bin");
    assert_eq!(std::fs::read(extracted_bin).expect("read bin"), bin_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dir_mode = std::fs::symlink_metadata(&tar_bundle.staging_dir)
            .expect("stat staging")
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let bin_mode = std::fs::symlink_metadata(extracted_bin)
            .expect("stat bin")
            .mode()
            & 0o777;
        assert_eq!(bin_mode, 0o700);
    }

    // Tampered archive bytes fail with UpdateArchiveTampered.
    let mut bad_tar = tar_bytes.clone();
    bad_tar[0] ^= 0x01;
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &bad_tar,
            &verified_tar,
            TARGET_LINUX_X86_64,
            &staging_root,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Allowlist rejects unmanifested extra file.
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &tar_bytes,
            &verified_tar,
            TARGET_LINUX_X86_64,
            &staging_root,
            Some(&["bin/s3nomi_app"]),
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // 2. Valid .zip roundtrip
    let zip_bytes = build_sample_zip(&[
        ("bin/s3nomi_app.exe", bin_bytes, 0o755),
        ("LICENSE.txt", readme_bytes, 0o644),
    ]);
    let zip_entry = digest_target_entry(
        "s3nomi-windows-x86_64.zip",
        &zip_bytes,
        Some("bin/s3nomi_app.exe"),
        Some(bin_bytes),
    );
    let (_, raw_zip_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 2,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_WINDOWS_X86_64,
            zip_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign zip manifest");
    let verified_zip =
        verify_release_manifest_bytes_with_root(&raw_zip_manifest, &root, 0, 1_750_000_100, true)
            .expect("verify zip manifest");

    let zip_bundle = stage_and_extract_verified_update_bytes(
        &zip_bytes,
        &verified_zip,
        TARGET_WINDOWS_X86_64,
        &staging_root,
        Some(&["bin/s3nomi_app.exe", "LICENSE.txt"]),
    )
    .expect("valid zip extraction must succeed");
    assert_eq!(zip_bundle.extracted_files.len(), 2);
    assert_eq!(
        std::fs::read(zip_bundle.inner_binary_path.as_ref().expect("zip bin")).expect("read"),
        bin_bytes
    );

    // 3. Mismatched inner_binary_blake3 fails with UpdateArchiveTampered.
    let mut bad_inner_entry = digest_target_entry(
        "s3nomi-linux-x86_64.tar.gz",
        &tar_bytes,
        Some("bin/s3nomi_app"),
        Some(b"wrong-inner-binary-contents"),
    );
    bad_inner_entry.inner_binary_blake3 = Some(hex::encode(
        blake3::hash(b"wrong-inner-binary-contents").as_bytes(),
    ));
    let (_, raw_bad_inner, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 3,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_LINUX_X86_64,
            bad_inner_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign");
    let verified_bad_inner =
        verify_release_manifest_bytes_with_root(&raw_bad_inner, &root, 0, 1_750_000_100, true)
            .expect("verify");
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &tar_bytes,
            &verified_bad_inner,
            TARGET_LINUX_X86_64,
            &staging_root,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    let _ = std::fs::remove_dir_all(&staging_root);
}

#[test]
fn stages_and_verifies_standalone_appimage_and_exe_binaries_with_rename_aside_swap() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let staging_root = unique_test_staging_dir("standalone_bin");

    // 1. Standalone Linux .AppImage staging + executable mode + rename-aside swap.
    let appimage_v2 = b"\x7fELF\x02\x01\x01\x00AI\x02\x00mock-appimage-v2-payload".to_vec();
    let appimage_entry = digest_target_entry(
        "s3nomi-app-1.0.1-linux-x86_64.AppImage",
        &appimage_v2,
        None,
        None,
    );
    let (_, raw_appimage_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            10,
            1,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_LINUX_X86_64,
            appimage_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign appimage manifest");
    let verified_appimage = verify_release_manifest_bytes_with_root(
        &raw_appimage_manifest,
        &root,
        0,
        1_750_000_100,
        true,
    )
    .expect("verify appimage manifest");

    let staged_appimage = stage_and_extract_verified_update_bytes(
        &appimage_v2,
        &verified_appimage,
        TARGET_LINUX_X86_64,
        &staging_root,
        Some(&["s3nomi-app-1.0.1-linux-x86_64.AppImage"]),
    )
    .expect("standalone AppImage staging must succeed");
    let staged_path = staged_appimage
        .inner_binary_path
        .as_ref()
        .expect("standalone inner_binary_path");
    assert_eq!(staged_appimage.extracted_files.len(), 1);
    assert_eq!(
        staged_appimage.inner_binary_blake3_hex.as_deref(),
        Some(hex::encode(blake3::hash(&appimage_v2).as_bytes()).as_str())
    );
    assert_eq!(
        std::fs::read(staged_path).expect("read staged appimage"),
        appimage_v2
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::symlink_metadata(staged_path)
            .expect("stat staged appimage")
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }

    let install_dir = staging_root.join("install");
    std::fs::create_dir_all(&install_dir).expect("mkdir install");
    let live_appimage = install_dir.join("s3nomi.AppImage");
    std::fs::write(&live_appimage, b"old-appimage-v1").expect("write v1");
    let aside = install_verified_binary_with_rename_aside(staged_path, &live_appimage)
        .expect("rename-aside swap succeeds")
        .expect("old appimage moved aside");
    assert_eq!(std::fs::read(&live_appimage).expect("read v2"), appimage_v2);
    assert_eq!(
        std::fs::read(&aside).expect("read aside"),
        b"old-appimage-v1"
    );

    // 2. Standalone Windows portable .exe staging + matching inner_binary_blake3.
    let exe_bytes = b"MZ\x90\x00mock-windows-portable-exe-v2".to_vec();
    let exe_entry = digest_target_entry(
        "s3nomi-app-1.0.1-windows-x86_64.exe",
        &exe_bytes,
        Some("s3nomi-app-1.0.1-windows-x86_64.exe"),
        Some(&exe_bytes),
    );
    let (_, raw_exe_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            11,
            1,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_WINDOWS_X86_64,
            exe_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign exe manifest");
    let verified_exe =
        verify_release_manifest_bytes_with_root(&raw_exe_manifest, &root, 0, 1_750_000_100, true)
            .expect("verify exe manifest");
    let staged_exe = stage_and_extract_verified_update_bytes(
        &exe_bytes,
        &verified_exe,
        TARGET_WINDOWS_X86_64,
        &staging_root,
        None,
    )
    .expect("standalone .exe staging must succeed");
    assert_eq!(
        std::fs::read(staged_exe.inner_binary_path.as_ref().expect("exe path")).expect("read exe"),
        exe_bytes
    );

    let _ = std::fs::remove_dir_all(&staging_root);
}

#[test]
fn rejects_tampered_standalone_binary_and_mismatched_inner_digest() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let staging_root = unique_test_staging_dir("standalone_tamper");

    let exe_bytes = b"MZ\x90\x00authentic-portable-exe".to_vec();
    let entry = digest_target_entry(
        "s3nomi-app-1.0.2-windows-x86_64.exe",
        &exe_bytes,
        None,
        None,
    );
    let (_, raw_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            12,
            1,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_WINDOWS_X86_64,
            entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign manifest");
    let verified =
        verify_release_manifest_bytes_with_root(&raw_manifest, &root, 0, 1_750_000_100, true)
            .expect("verify manifest");

    let mut tampered = exe_bytes.clone();
    tampered[0] ^= 0xFF;
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &tampered,
            &verified,
            TARGET_WINDOWS_X86_64,
            &staging_root,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Reject standalone binary when manifest supplies conflicting inner_binary_blake3.
    let bad_inner = digest_target_entry(
        "s3nomi-app-1.0.2-linux-x86_64.AppImage",
        &exe_bytes,
        Some("s3nomi-app-1.0.2-linux-x86_64.AppImage"),
        Some(b"different-digest-bytes"),
    );
    let (_, raw_bad_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            13,
            1,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_LINUX_X86_64,
            bad_inner,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign bad inner manifest");
    let verified_bad =
        verify_release_manifest_bytes_with_root(&raw_bad_manifest, &root, 0, 1_750_000_100, true)
            .expect("verify bad inner manifest");
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &exe_bytes,
            &verified_bad,
            TARGET_LINUX_X86_64,
            &staging_root,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Allowlist rejects unexpected standalone binary filename.
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &exe_bytes,
            &verified,
            TARGET_WINDOWS_X86_64,
            &staging_root,
            Some(&["other-name.exe"]),
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    let _ = std::fs::remove_dir_all(&staging_root);
}

#[test]
fn rejects_standalone_binary_with_traversal_or_mismatched_inner_rel_path() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let staging_root = unique_test_staging_dir("standalone_paths");
    let bin_bytes = b"\x7fELF\x02\x01\x01\x00AI\x02\x00mock-bin".to_vec();

    // 1. Multi-component / path-traversal target.filename is rejected at both
    // manifest signing and extractor staging (defense-in-depth).
    for bad_name in [
        "sub/s3nomi-app-1.0.3-linux-x86_64.AppImage",
        "../s3nomi-app-1.0.3-windows-x86_64.exe",
    ] {
        let bad_entry = digest_target_entry(bad_name, &bin_bytes, None, None);
        assert_eq!(
            sign_release_manifest_v1(
                build_sample_unsigned_manifest(
                    14,
                    1,
                    1_750_000_000,
                    1_750_000_000 + 30 * 86_400,
                    TARGET_LINUX_X86_64,
                    bad_entry,
                ),
                &ed_seed,
                &ml_sk,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateSignatureInvalid,
            "expected manifest signing rejection for bad standalone filename {bad_name}"
        );

        let valid_entry = digest_target_entry(
            "s3nomi-app-1.0.3-linux-x86_64.AppImage",
            &bin_bytes,
            None,
            None,
        );
        let (_, raw_manifest, _) = sign_release_manifest_v1(
            build_sample_unsigned_manifest(
                14,
                1,
                1_750_000_000,
                1_750_000_000 + 30 * 86_400,
                TARGET_LINUX_X86_64,
                valid_entry,
            ),
            &ed_seed,
            &ml_sk,
        )
        .expect("sign valid manifest");
        let mut mutated =
            verify_release_manifest_bytes_with_root(&raw_manifest, &root, 0, 1_750_000_100, true)
                .expect("verify valid manifest");
        mutated
            .manifest
            .targets
            .get_mut(TARGET_LINUX_X86_64)
            .expect("target entry")
            .filename = bad_name.to_string();
        assert_eq!(
            stage_and_extract_verified_update_bytes(
                &bin_bytes,
                &mutated,
                TARGET_LINUX_X86_64,
                &staging_root,
                None,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered,
            "expected extractor rejection for bad standalone filename {bad_name}"
        );
    }

    // 2. Mismatched inner_binary_rel_path on standalone binary is rejected.
    let mismatch_entry = digest_target_entry(
        "s3nomi-app-1.0.3-linux-x86_64.AppImage",
        &bin_bytes,
        Some("different-name.AppImage"),
        Some(&bin_bytes),
    );
    let (_, raw_mismatch, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            15,
            1,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_LINUX_X86_64,
            mismatch_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign mismatch manifest");
    let verified_mismatch =
        verify_release_manifest_bytes_with_root(&raw_mismatch, &root, 0, 1_750_000_100, true)
            .expect("verify mismatch manifest");
    assert_eq!(
        stage_and_extract_verified_update_bytes(
            &bin_bytes,
            &verified_mismatch,
            TARGET_LINUX_X86_64,
            &staging_root,
            None,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    let _ = std::fs::remove_dir_all(&staging_root);
}

#[test]
fn rejects_dmg_and_apk_installer_artifacts_from_desktop_self_extraction() {
    for filename in [
        "s3nomi-app-1.0.0-macos-universal.dmg",
        "s3nomi-app-1.0.0-android-universal.apk",
    ] {
        assert_eq!(
            infer_archive_format_from_filename(filename)
                .unwrap_err()
                .code,
            S3nomiErrorCode::UpdateArchiveTampered,
            "expected desktop extractor format rejection for {filename}"
        );
    }
}

fn build_sample_apk_bytes(extra_dex_payload: &[u8]) -> Vec<u8> {
    build_sample_zip(&[
        (
            "AndroidManifest.xml",
            b"\x03\x00\x08\x00mock-binary-android-manifest-com.s3nomi.app",
            0o644,
        ),
        ("classes.dex", extra_dex_payload, 0o644),
    ])
}

#[test]
fn resolves_universal_android_apk_across_all_android_abi_targets_and_rejects_abi_mismatch() {
    let apk_bytes = build_sample_apk_bytes(b"dex\n035\0universal");
    let legacy_arm64_universal = digest_target_entry(
        "s3nomi-app-1.0.4-android-universal.apk",
        &apk_bytes,
        None,
        None,
    );
    let mut legacy_targets = BTreeMap::new();
    legacy_targets.insert(
        TARGET_ANDROID_ARM64.to_string(),
        legacy_arm64_universal.clone(),
    );

    for android_abi in [
        TARGET_ANDROID_ARM64,
        TARGET_ANDROID_ARMV7,
        TARGET_ANDROID_X86_64,
        "android-x86",
        "android-other",
    ] {
        let (resolved_key, resolved_entry) =
            resolve_manifest_target_for_key(&legacy_targets, android_abi)
                .expect("universal APK under android-arm64 must resolve for all Android ABIs");
        assert_eq!(resolved_key, TARGET_ANDROID_ARM64);
        assert_eq!(resolved_entry, &legacy_arm64_universal);
    }
    assert!(resolve_manifest_target_for_key(&legacy_targets, "linux-aarch64").is_none());
    assert!(resolve_manifest_target_for_key(&legacy_targets, "ios-arm64").is_none());

    // Prefer android-universal over android-arm64 fallback, and prefer exact ABI key first.
    let explicit_universal = digest_target_entry(
        "S3NOMI-APP-1.0.4-ANDROID-UNIVERSAL.APK",
        &apk_bytes,
        None,
        None,
    );
    let explicit_armv7 =
        digest_target_entry("s3nomi-app-1.0.4-android-armv7.apk", &apk_bytes, None, None);
    let mut layered_targets = legacy_targets.clone();
    layered_targets.insert(
        TARGET_ANDROID_UNIVERSAL.to_string(),
        explicit_universal.clone(),
    );
    layered_targets.insert(TARGET_ANDROID_ARMV7.to_string(), explicit_armv7.clone());

    let (armv7_key, armv7_entry) =
        resolve_manifest_target_for_key(&layered_targets, TARGET_ANDROID_ARMV7)
            .expect("exact android-armv7 match");
    assert_eq!(armv7_key, TARGET_ANDROID_ARMV7);
    assert_eq!(armv7_entry, &explicit_armv7);

    let (x86_key, x86_entry) =
        resolve_manifest_target_for_key(&layered_targets, TARGET_ANDROID_X86_64)
            .expect("fallback to android-universal");
    assert_eq!(x86_key, TARGET_ANDROID_UNIVERSAL);
    assert_eq!(x86_entry, &explicit_universal);

    // An arm64-only APK (not ending in -android-universal.apk) must NOT match armv7 or x86_64.
    let arm64_only =
        digest_target_entry("s3nomi-app-1.0.4-android-arm64.apk", &apk_bytes, None, None);
    let mut arm64_only_targets = BTreeMap::new();
    arm64_only_targets.insert(TARGET_ANDROID_ARM64.to_string(), arm64_only);
    assert!(resolve_manifest_target_for_key(&arm64_only_targets, TARGET_ANDROID_ARM64).is_some());
    assert!(resolve_manifest_target_for_key(&arm64_only_targets, TARGET_ANDROID_ARMV7).is_none());
    assert!(resolve_manifest_target_for_key(&arm64_only_targets, TARGET_ANDROID_X86_64).is_none());

    // Wire check: check_for_app_updates_for_target_with_transport returns the device's own
    // target_key alongside the resolved universal target_entry.
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let issued = 1_750_000_000u64;
    let unsigned = build_sample_unsigned_manifest(
        COMPILED_MONOTONIC_SEQ + 1,
        COMPILED_MONOTONIC_SEQ,
        issued,
        issued + 30 * 86_400,
        TARGET_ANDROID_ARM64,
        legacy_arm64_universal.clone(),
    );
    let (_, raw_manifest, _) =
        sign_release_manifest_v1(unsigned, &ed_seed, &ml_sk).expect("sign universal apk manifest");

    for device_target in [
        TARGET_ANDROID_ARMV7,
        TARGET_ANDROID_X86_64,
        "android-x86",
        "android-other",
    ] {
        let outcome = check_for_app_updates_for_target_with_transport(
            "https://releases.s3nomi.net/latest.json",
            device_target,
            &root,
            0,
            issued + 30,
            true,
            false,
            |_| Ok(raw_manifest.clone()),
            |_| unreachable!("privacy proxy skips witness"),
        )
        .expect("update check succeeds for Android ABI");
        assert_eq!(outcome.target_key, device_target);
        assert_eq!(outcome.target_entry.as_ref(), Some(&legacy_arm64_universal));
    }
}

#[test]
fn stages_verified_apk_with_owner_only_permissions_and_sweeps_stale_bundles_skipping_symlinks() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let staging_root = unique_test_staging_dir("apk_stage_and_sweep");

    let apk_v1 = build_sample_apk_bytes(b"dex\n035\0apk-v1");
    let entry_v1 = digest_target_entry(
        "s3nomi-app-1.0.4-android-universal.apk",
        &apk_v1,
        None,
        None,
    );
    let (_, raw_v1, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 1,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_ANDROID_ARM64,
            entry_v1.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign v1");
    let verified_v1 =
        verify_release_manifest_bytes_with_root(&raw_v1, &root, 0, 1_750_000_100, true)
            .expect("verify v1");

    let staged_v1 =
        stage_verified_apk_update_bytes(&apk_v1, &verified_v1, TARGET_ANDROID_ARMV7, &staging_root)
            .expect("stage verified universal APK for armv7");
    assert_eq!(staged_v1.target_key, TARGET_ANDROID_ARMV7);
    assert_eq!(staged_v1.filename, "s3nomi-app-1.0.4-android-universal.apk");
    assert_eq!(staged_v1.apk_size, apk_v1.len() as u64);
    assert_eq!(staged_v1.apk_sha256_hex, entry_v1.sha256);
    assert_eq!(staged_v1.apk_blake3_hex, entry_v1.blake3);
    assert!(staged_v1
        .staging_dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("apk_seq_")));
    assert_eq!(
        std::fs::read(&staged_v1.apk_path).expect("read staged v1 apk"),
        apk_v1
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let bundle_mode = std::fs::symlink_metadata(&staged_v1.staging_dir)
            .expect("stat bundle dir")
            .mode()
            & 0o777;
        assert_eq!(bundle_mode, 0o700);
        let apk_mode = std::fs::symlink_metadata(&staged_v1.apk_path)
            .expect("stat staged apk")
            .mode()
            & 0o777;
        assert_eq!(apk_mode, 0o600, "staged APK must remain 0600, never 0755");
    }

    // Plant a non-APK desktop bundle directory and (on Unix) a symlink named apk_seq_0_trap
    // pointing to an external directory so sweep must preserve both while removing staged_v1.
    let desktop_bundle_dir = staging_root.join("seq_99_desktop_preserve");
    std::fs::create_dir_all(&desktop_bundle_dir).expect("create desktop dir");
    std::fs::write(desktop_bundle_dir.join("marker.txt"), b"preserve").expect("write marker");

    let external_victim_dir = unique_test_staging_dir("apk_sweep_symlink_target");
    std::fs::create_dir_all(&external_victim_dir).expect("create external victim dir");
    let victim_file = external_victim_dir.join("must_survive.txt");
    std::fs::write(&victim_file, b"untouched").expect("write victim file");
    #[cfg(unix)]
    {
        let symlink_trap = staging_root.join("apk_seq_0_symlink_trap");
        std::os::unix::fs::symlink(&external_victim_dir, &symlink_trap).expect("create symlink");
    }

    let apk_v2 = build_sample_apk_bytes(b"dex\n035\0apk-v2-newer");
    let entry_v2 = digest_target_entry(
        "s3nomi-app-1.0.5-android-universal.apk",
        &apk_v2,
        None,
        None,
    );
    let (_, raw_v2, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 2,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_ANDROID_ARM64,
            entry_v2,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign v2");
    let verified_v2 =
        verify_release_manifest_bytes_with_root(&raw_v2, &root, 0, 1_750_000_100, true)
            .expect("verify v2");

    let staged_v2 = stage_verified_apk_update_bytes(
        &apk_v2,
        &verified_v2,
        TARGET_ANDROID_X86_64,
        &staging_root,
    )
    .expect("stage verified universal APK v2");
    assert!(
        !staged_v1.staging_dir.exists(),
        "stale apk_seq_* dir must be swept"
    );
    assert!(staged_v2.apk_path.exists(), "newly staged APK must exist");
    assert!(
        desktop_bundle_dir.join("marker.txt").exists(),
        "non-apk seq_* dir must remain untouched"
    );
    assert_eq!(
        std::fs::read(&victim_file).expect("victim file must survive symlink trap"),
        b"untouched"
    );

    let _ = std::fs::remove_dir_all(&staging_root);
    let _ = std::fs::remove_dir_all(&external_victim_dir);
}

#[test]
fn rejects_apk_staging_on_rollback_digest_tamper_non_zip_missing_manifest_or_cancellation() {
    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let staging_root = unique_test_staging_dir("apk_tamper_and_cancel");
    let valid_apk = build_sample_apk_bytes(b"dex\n035\0authentic");
    let valid_entry = digest_target_entry(
        "s3nomi-app-1.0.4-android-universal.apk",
        &valid_apk,
        None,
        None,
    );

    // 1. Rollback: monotonic_seq == COMPILED_MONOTONIC_SEQ must be rejected.
    let (_, raw_same_seq, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_ANDROID_ARM64,
            valid_entry.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign same seq");
    let passive_same_seq =
        verify_release_manifest_bytes_with_root(&raw_same_seq, &root, 0, 1_750_000_100, false)
            .expect("passive verify");
    assert_eq!(
        stage_verified_apk_update_bytes(
            &valid_apk,
            &passive_same_seq,
            TARGET_ANDROID_ARM64,
            &staging_root,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );

    // Signed newer manifest for tamper / missing-target / cancel checks.
    let (_, raw_newer, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 1,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_ANDROID_ARM64,
            valid_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign newer");
    let verified_newer =
        verify_release_manifest_bytes_with_root(&raw_newer, &root, 0, 1_750_000_100, true)
            .expect("verify newer");

    // 2. Missing target fails with NotFound.
    assert_eq!(
        stage_verified_apk_update_bytes(&valid_apk, &verified_newer, "ios-arm64", &staging_root)
            .unwrap_err()
            .code,
        S3nomiErrorCode::NotFound
    );

    // 3. Corrupted byte, truncated stream, and oversized stream fail with UpdateArchiveTampered
    // and leave zero orphan apk_seq_* directories behind.
    let mut flipped = valid_apk.clone();
    flipped[10] ^= 0x55;
    let mut oversized = valid_apk.clone();
    oversized.push(0xAA);
    for bad_payload in [
        flipped.as_slice(),
        &valid_apk[..valid_apk.len() - 1],
        oversized.as_slice(),
    ] {
        assert_eq!(
            stage_verified_apk_update_bytes(
                bad_payload,
                &verified_newer,
                TARGET_ANDROID_ARM64,
                &staging_root,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered
        );
    }
    assert_eq!(sweep_stale_staged_apk_bundles(&staging_root), 0);

    // 4. Cancellation flag aborts staging with Cancelled and cleans up temporary directory.
    let cancel_flag = std::sync::atomic::AtomicBool::new(true);
    assert_eq!(
        stage_verified_apk_update_from_reader(
            std::io::Cursor::new(&valid_apk),
            &verified_newer,
            TARGET_ANDROID_ARM64,
            &staging_root,
            Some(&cancel_flag),
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::Cancelled
    );
    assert_eq!(sweep_stale_staged_apk_bundles(&staging_root), 0);

    // 5. Valid digest over non-ZIP bytes signed as .apk must fail closed.
    let raw_non_zip = b"not-a-zip-archive-even-if-signed";
    let non_zip_entry = digest_target_entry(
        "s3nomi-app-1.0.5-android-universal.apk",
        raw_non_zip,
        None,
        None,
    );
    let (_, raw_non_zip_manifest, _) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            COMPILED_MONOTONIC_SEQ + 2,
            COMPILED_MONOTONIC_SEQ,
            1_750_000_000,
            1_750_000_000 + 30 * 86_400,
            TARGET_ANDROID_ARM64,
            non_zip_entry,
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign non-zip");
    let verified_non_zip = verify_release_manifest_bytes_with_root(
        &raw_non_zip_manifest,
        &root,
        0,
        1_750_000_100,
        true,
    )
    .expect("verify non-zip manifest");
    assert_eq!(
        stage_verified_apk_update_bytes(
            raw_non_zip,
            &verified_non_zip,
            TARGET_ANDROID_ARM64,
            &staging_root,
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // 6. Valid ZIP archive missing AndroidManifest.xml (or having AndroidManifest.xml/ as a dir)
    // must fail closed with UpdateArchiveTampered.
    let zip_without_manifest = build_sample_zip(&[("classes.dex", b"dex\n035\0only", 0o644)]);
    let mut dir_manifest_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut dir_manifest_buf);
        zw.add_directory("AndroidManifest.xml/", SimpleFileOptions::default())
            .expect("add dir");
        zw.start_file("classes.dex", SimpleFileOptions::default())
            .expect("start classes.dex");
        zw.write_all(b"dex\n035\0dir-spoof").expect("write dex");
        zw.finish().expect("finish zip");
    }
    let zip_with_dir_manifest = dir_manifest_buf.into_inner();

    for (idx, bad_zip) in [zip_without_manifest, zip_with_dir_manifest]
        .into_iter()
        .enumerate()
    {
        let bad_zip_entry = digest_target_entry(
            "s3nomi-app-1.0.6-android-universal.apk",
            &bad_zip,
            None,
            None,
        );
        let (_, raw_bad_zip_manifest, _) = sign_release_manifest_v1(
            build_sample_unsigned_manifest(
                COMPILED_MONOTONIC_SEQ + 3 + (idx as u64),
                COMPILED_MONOTONIC_SEQ,
                1_750_000_000,
                1_750_000_000 + 30 * 86_400,
                TARGET_ANDROID_ARM64,
                bad_zip_entry,
            ),
            &ed_seed,
            &ml_sk,
        )
        .expect("sign bad zip manifest");
        let verified_bad_zip = verify_release_manifest_bytes_with_root(
            &raw_bad_zip_manifest,
            &root,
            0,
            1_750_000_100,
            true,
        )
        .expect("verify bad zip manifest");
        assert_eq!(
            stage_verified_apk_update_bytes(
                &bad_zip,
                &verified_bad_zip,
                TARGET_ANDROID_ARM64,
                &staging_root,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered
        );
    }

    // 7. Non-.apk filename or multi-component filename on Android target fails closed.
    for bad_fname in [
        "s3nomi-app-1.0.4-android-universal.zip",
        "nested/s3nomi-app-1.0.4-android-universal.apk",
    ] {
        let mut mutated = verified_newer.clone();
        mutated
            .manifest
            .targets
            .get_mut(TARGET_ANDROID_ARM64)
            .expect("target")
            .filename = bad_fname.to_string();
        assert_eq!(
            stage_verified_apk_update_bytes(
                &valid_apk,
                &mutated,
                TARGET_ANDROID_ARM64,
                &staging_root,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered
        );
    }

    let _ = std::fs::remove_dir_all(&staging_root);
}

#[test]
fn validates_apk_download_url_origin_binding_and_blocks_ssrf_and_cross_origin_filenames() {
    assert_eq!(
        resolve_release_artifact_download_url(
            "https://releases.s3nomi.net/latest.json",
            "s3nomi-app-1.0.4-android-universal.apk",
        )
        .expect("root manifest URL join"),
        "https://releases.s3nomi.net/s3nomi-app-1.0.4-android-universal.apk"
    );
    assert_eq!(
        resolve_release_artifact_download_url(
            "https://releases.s3nomi.net/v1/stable/release-manifest.v1.json",
            "s3nomi-app-1.0.4-android-universal.apk",
        )
        .expect("nested manifest URL join"),
        "https://releases.s3nomi.net/v1/stable/s3nomi-app-1.0.4-android-universal.apk"
    );
    assert_eq!(
        resolve_release_artifact_download_url(
            "http://127.0.0.1:18080/releases/latest.json",
            "s3nomi-app-1.0.4-android-universal.apk",
        )
        .expect("loopback manifest URL join"),
        "http://127.0.0.1:18080/releases/s3nomi-app-1.0.4-android-universal.apk"
    );

    // Unsafe manifest URLs fail closed before joining.
    assert_eq!(
        resolve_release_artifact_download_url(
            "http://releases.s3nomi.net/latest.json",
            "s3nomi-app-1.0.4-android-universal.apk",
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InsecureEndpoint
    );
    assert_eq!(
        resolve_release_artifact_download_url(
            "http://169.254.169.254/latest.json",
            "s3nomi-app-1.0.4-android-universal.apk",
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidEndpoint
    );

    // Unsafe, non-.apk, traversal, protocol-relative, cross-origin, or query/fragment filenames fail closed.
    for bad_filename in [
        "",
        ".",
        "..",
        "../s3nomi-app-1.0.4-android-universal.apk",
        "sub/s3nomi-app-1.0.4-android-universal.apk",
        "//evil.example.com/s3nomi.apk",
        "https://evil.example.com/s3nomi.apk",
        "s3nomi-app-1.0.4-linux-x86_64.AppImage",
        "s3nomi-app-1.0.4.apk?redirect=https://evil.example.com",
        "s3nomi-app-1.0.4.apk#frag",
        "s3nomi%2f..%2fevil.apk",
        "s3nomi app.apk",
    ] {
        assert_eq!(
            resolve_release_artifact_download_url(
                "https://releases.s3nomi.net/latest.json",
                bad_filename,
            )
            .unwrap_err()
            .code,
            S3nomiErrorCode::UpdateArchiveTampered,
            "expected filename hygiene rejection for '{bad_filename}'"
        );
    }
}

#[test]
fn downloads_and_stages_verified_apk_with_witness_and_enforces_rollback_witness_and_http_guards() {
    let _lock = PERSISTED_SEQ_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    reset_persisted_updater_max_seq_for_test(0);

    let (root, ed_seed, ml_sk) = generate_test_root_keys();
    let staging_root = unique_test_staging_dir("apk_download_pipeline");
    let apk_bytes = build_sample_apk_bytes(b"dex\n035\0authenticated-http-stream");
    let apk_filename = "s3nomi-app-1.0.4-android-universal.apk";
    let apk_entry = digest_target_entry(apk_filename, &apk_bytes, None, None);

    let seq = COMPILED_MONOTONIC_SEQ + 2;
    let issued = 1_750_000_000u64;
    let (_, raw_manifest, manifest_b3) = sign_release_manifest_v1(
        build_sample_unsigned_manifest(
            seq,
            COMPILED_MONOTONIC_SEQ,
            issued,
            issued + 30 * 86_400,
            TARGET_ANDROID_ARM64,
            apk_entry.clone(),
        ),
        &ed_seed,
        &ml_sk,
    )
    .expect("sign manifest");
    let valid_witness_bytes =
        mint_autonomi_release_pointer_witness(&ml_sk, &root.ml_dsa_65_pubkey, seq, manifest_b3)
            .expect("mint witness");
    let valid_pointer =
        ant_protocol::pointer::Pointer::from_bytes(&valid_witness_bytes).expect("parse pointer");

    // 1. Happy path over real loopback HTTP .apk streaming + 2-of-2 manifest + P2P witness.
    let apk_listener = TcpListener::bind("127.0.0.1:0").expect("bind apk server");
    let apk_port = apk_listener.local_addr().expect("addr").port();
    let served_apk = apk_bytes.clone();
    let apk_server_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = apk_listener.accept() {
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            let req_text = String::from_utf8_lossy(&req_buf);
            assert!(
                req_text.starts_with("GET /releases/s3nomi-app-1.0.4-android-universal.apk "),
                "unexpected request path: {req_text}"
            );
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.android.package-archive\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                served_apk.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&served_apk);
        }
    });

    let manifest_url = format!("http://127.0.0.1:{apk_port}/releases/latest.json");
    let outcome = download_and_stage_verified_android_apk_update_with_transport(
        &manifest_url,
        TARGET_ANDROID_ARMV7,
        &staging_root,
        &root,
        COMPILED_MONOTONIC_SEQ + 1,
        issued + 60,
        false,
        true,
        None,
        |_| Ok(raw_manifest.clone()),
        |_| UpdateWitnessFetchResult::Pointer(valid_pointer.clone()),
        |artifact_url, target| open_verified_apk_http_stream(artifact_url, target, None),
    )
    .expect("authenticated APK download + witness + staging must succeed");
    let _ = apk_server_thread.join();

    assert_eq!(outcome.witness_disposition, WitnessDisposition::VerifiedP2p);
    assert_eq!(
        std::fs::read(&outcome.staged.apk_path).expect("read staged apk"),
        apk_bytes
    );
    let report: StagedApkUpdateReport = outcome.into();
    assert_eq!(report.monotonic_seq, seq);
    assert_eq!(report.target_key, TARGET_ANDROID_ARMV7);
    assert_eq!(report.filename, apk_filename);
    assert_eq!(report.apk_size, apk_bytes.len() as u64);
    assert_eq!(report.apk_sha256_hex, apk_entry.sha256);
    assert_eq!(report.apk_blake3_hex, apk_entry.blake3);
    assert_eq!(
        report.witness_disposition,
        UpdateWitnessDisposition::VerifiedP2p
    );

    // 2. Rollback against persisted_max_seen_seq fails closed BEFORE opening APK stream.
    let rollback_err = download_and_stage_verified_android_apk_update_with_transport(
        &manifest_url,
        TARGET_ANDROID_ARMV7,
        &staging_root,
        &root,
        seq + 1,
        issued + 60,
        false,
        false,
        None,
        |_| Ok(raw_manifest.clone()),
        |_| unreachable!("manifest rollback must fail before witness fetch"),
        |_, _| -> Result<std::io::Cursor<Vec<u8>>, S3nomiError> {
            unreachable!("manifest rollback must fail before APK stream")
        },
    )
    .unwrap_err();
    assert_eq!(rollback_err.code, S3nomiErrorCode::UpdateRollbackRejected);

    // 3. P2P witness advertising higher monotonic_seq (freeze/rollback) or mismatched BLAKE3
    // (CDN equivocation) fails closed before opening APK stream.
    let newer_witness_bytes =
        mint_autonomi_release_pointer_witness(&ml_sk, &root.ml_dsa_65_pubkey, seq + 1, manifest_b3)
            .expect("mint newer witness");
    let newer_pointer =
        ant_protocol::pointer::Pointer::from_bytes(&newer_witness_bytes).expect("parse");
    assert_eq!(
        download_and_stage_verified_android_apk_update_with_transport(
            &manifest_url,
            TARGET_ANDROID_ARMV7,
            &staging_root,
            &root,
            0,
            issued + 60,
            false,
            false,
            None,
            |_| Ok(raw_manifest.clone()),
            |_| UpdateWitnessFetchResult::Pointer(newer_pointer),
            |_, _| -> Result<std::io::Cursor<Vec<u8>>, S3nomiError> {
                unreachable!("P2P rollback must fail before APK download")
            },
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateRollbackRejected
    );

    let equiv_witness_bytes =
        mint_autonomi_release_pointer_witness(&ml_sk, &root.ml_dsa_65_pubkey, seq, [0xEE; 32])
            .expect("mint equivocating witness");
    let equiv_pointer =
        ant_protocol::pointer::Pointer::from_bytes(&equiv_witness_bytes).expect("parse");
    assert_eq!(
        download_and_stage_verified_android_apk_update_with_transport(
            &manifest_url,
            TARGET_ANDROID_ARMV7,
            &staging_root,
            &root,
            0,
            issued + 60,
            false,
            false,
            None,
            |_| Ok(raw_manifest.clone()),
            |_| UpdateWitnessFetchResult::Pointer(equiv_pointer),
            |_, _| -> Result<std::io::Cursor<Vec<u8>>, S3nomiError> {
                unreachable!("witness equivocation must fail before APK download")
            },
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateWitnessMismatch
    );

    // 4. HTTP 302 redirect, HTTP 503 error (with diagnostic redaction), and mismatched
    // Content-Length on the .apk GET must each fail closed.
    let apk_redirect_listener = TcpListener::bind("127.0.0.1:0").expect("bind 302");
    let apk_redirect_port = apk_redirect_listener.local_addr().expect("addr").port();
    let t_302 = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = apk_redirect_listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/pwn.apk\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    assert_eq!(
        download_and_stage_verified_android_apk_update_with_transport(
            &format!("http://127.0.0.1:{apk_redirect_port}/latest.json"),
            TARGET_ANDROID_ARM64,
            &staging_root,
            &root,
            0,
            issued + 60,
            true,
            false,
            None,
            |_| Ok(raw_manifest.clone()),
            |_| unreachable!(),
            |artifact_url, target| open_verified_apk_http_stream(artifact_url, target, None),
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::InvalidEndpoint
    );
    let _ = t_302.join();

    let apk_503_listener = TcpListener::bind("127.0.0.1:0").expect("bind 503");
    let apk_503_port = apk_503_listener.local_addr().expect("addr").port();
    let t_503 = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = apk_503_listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = "mirror unavailable Authorization: Bearer super-secret-mirror-token";
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let err_503 = download_and_stage_verified_android_apk_update_with_transport(
        &format!("http://127.0.0.1:{apk_503_port}/latest.json"),
        TARGET_ANDROID_ARM64,
        &staging_root,
        &root,
        0,
        issued + 60,
        true,
        false,
        None,
        |_| Ok(raw_manifest.clone()),
        |_| unreachable!(),
        |artifact_url, target| open_verified_apk_http_stream(artifact_url, target, None),
    )
    .unwrap_err();
    let _ = t_503.join();
    assert_eq!(err_503.code, S3nomiErrorCode::StreamInterrupted);
    assert!(
        !err_503.message.contains("super-secret-mirror-token"),
        "diagnostic redaction failed: {}",
        err_503.message
    );

    let apk_bad_len_listener = TcpListener::bind("127.0.0.1:0").expect("bind bad len");
    let apk_bad_len_port = apk_bad_len_listener.local_addr().expect("addr").port();
    let t_bad_len = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = apk_bad_len_listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPK\x03\x04",
            );
        }
    });
    assert_eq!(
        download_and_stage_verified_android_apk_update_with_transport(
            &format!("http://127.0.0.1:{apk_bad_len_port}/latest.json"),
            TARGET_ANDROID_ARM64,
            &staging_root,
            &root,
            0,
            issued + 60,
            true,
            false,
            None,
            |_| Ok(raw_manifest.clone()),
            |_| unreachable!(),
            |artifact_url, target| open_verified_apk_http_stream(artifact_url, target, None),
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );
    let _ = t_bad_len.join();

    // 5. Thin FRB S3nomiSession::download_and_stage_android_apk_update facade guards.
    let session = S3nomiSession::new(ConnectionConfig::default_config());
    assert_eq!(
        session
            .download_and_stage_android_apk_update("   ".to_string(), None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::FilesystemSecurity
    );

    let session_manifest_listener = TcpListener::bind("127.0.0.1:0").expect("bind session mock");
    let session_manifest_port = session_manifest_listener.local_addr().expect("addr").port();
    let t_session = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = session_manifest_listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw_manifest.len()
            );
            let _ = stream.write_all(hdr.as_bytes());
            let _ = stream.write_all(&raw_manifest);
        }
    });
    assert_eq!(
        session
            .download_and_stage_android_apk_update(
                staging_root.to_string_lossy().to_string(),
                Some(format!(
                    "http://127.0.0.1:{session_manifest_port}/latest.json"
                )),
            )
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateSignatureInvalid
    );
    let _ = t_session.join();

    reset_persisted_updater_max_seq_for_test(0);
    let _ = std::fs::remove_dir_all(&staging_root);
}

#[test]
fn evaluates_store_build_env_flag_with_case_insensitive_falsy_parity() {
    for falsy in [
        None,
        Some(""),
        Some("   "),
        Some("\t\n"),
        Some("0"),
        Some(" 0 "),
        Some("false"),
        Some("False"),
        Some("FALSE"),
        Some(" false "),
        Some("no"),
        Some("No"),
        Some("NO"),
        Some("off"),
        Some("Off"),
        Some("OFF"),
    ] {
        assert!(
            !is_store_build_env_value(falsy),
            "expected falsy S3NOMI_STORE_BUILD={falsy:?} to return false"
        );
    }

    for truthy in [
        Some("1"),
        Some(" 1 "),
        Some("true"),
        Some("True"),
        Some("TRUE"),
        Some("yes"),
        Some("on"),
        Some("play"),
        Some("google-play"),
    ] {
        assert!(
            is_store_build_env_value(truthy),
            "expected truthy S3NOMI_STORE_BUILD={truthy:?} to return true"
        );
    }
}

#[test]
fn inspects_cli_tar_gz_and_zip_archives_for_canonical_inner_binary_digests() {
    let dir = unique_test_staging_dir("inspect_cli_archives_ok");
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    let bin_bytes: &[u8] = b"#!/bin/sh\necho s3nomi-cli\n";
    let expected_b3 = hex::encode(blake3::hash(bin_bytes).as_bytes());

    let tar_path = dir.join("s3nomi-cli-1.0.4-linux-x86_64.tar.gz");
    let tar_bytes = build_sample_tar_gz(&[
        ("README.txt", b"docs", 0o644),
        ("bin/s3nomi-cli", bin_bytes, 0o755),
    ]);
    std::fs::write(&tar_path, &tar_bytes).expect("write tar.gz");
    let tar_info = inspect_release_archive_inner_binary(
        &tar_path,
        "s3nomi-cli-1.0.4-linux-x86_64.tar.gz",
        None,
    )
    .expect("inspect tar.gz");
    assert_eq!(tar_info.rel_path, "bin/s3nomi-cli");
    assert_eq!(tar_info.blake3_hex, expected_b3);
    assert_eq!(tar_info.size, bin_bytes.len() as u64);

    let root_tar_path = dir.join("s3nomi-cli-1.0.4-macos-universal.tar.gz");
    let root_tar_bytes = build_sample_tar_gz(&[("s3nomi-cli", bin_bytes, 0o755)]);
    std::fs::write(&root_tar_path, &root_tar_bytes).expect("write root tar.gz");
    let root_tar_info = inspect_release_archive_inner_binary(
        &root_tar_path,
        "s3nomi-cli-1.0.4-macos-universal.tar.gz",
        None,
    )
    .expect("inspect root tar.gz");
    assert_eq!(root_tar_info.rel_path, "s3nomi-cli");
    assert_eq!(root_tar_info.blake3_hex, expected_b3);

    let exe_bytes: &[u8] = b"MZ-fake-windows-cli-binary-payload";
    let expected_exe_b3 = hex::encode(blake3::hash(exe_bytes).as_bytes());
    let zip_path = dir.join("s3nomi-cli-1.0.4-windows-x86_64.zip");
    let zip_bytes = build_sample_zip(&[("bin/s3nomi-cli.exe", exe_bytes, 0o755)]);
    std::fs::write(&zip_path, &zip_bytes).expect("write zip");
    let zip_info = inspect_release_archive_inner_binary(
        &zip_path,
        "s3nomi-cli-1.0.4-windows-x86_64.zip",
        None,
    )
    .expect("inspect zip");
    assert_eq!(zip_info.rel_path, "bin/s3nomi-cli.exe");
    assert_eq!(zip_info.blake3_hex, expected_exe_b3);
    assert_eq!(zip_info.size, exe_bytes.len() as u64);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_duplicate_missing_empty_corrupt_symlink_and_traversal_cli_archives() {
    let dir = unique_test_staging_dir("inspect_cli_archives_reject");
    std::fs::create_dir_all(&dir).expect("create temp test dir");

    // Duplicate matching CLI binaries in the same archive.
    let dup_path = dir.join("s3nomi-cli-dup.tar.gz");
    std::fs::write(
        &dup_path,
        build_sample_tar_gz(&[
            ("bin/s3nomi-cli", b"first" as &[u8], 0o755),
            ("s3nomi-cli", b"second" as &[u8], 0o755),
        ]),
    )
    .expect("write dup tar.gz");
    assert_eq!(
        inspect_release_archive_inner_binary(&dup_path, "s3nomi-cli-dup.tar.gz", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Missing CLI binary.
    let missing_path = dir.join("s3nomi-cli-missing.zip");
    std::fs::write(
        &missing_path,
        build_sample_zip(&[("README.md", b"no binary", 0o644)]),
    )
    .expect("write missing zip");
    assert_eq!(
        inspect_release_archive_inner_binary(&missing_path, "s3nomi-cli-missing.zip", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Empty 0-byte CLI binary.
    let empty_bin_path = dir.join("s3nomi-cli-empty.tar.gz");
    std::fs::write(
        &empty_bin_path,
        build_sample_tar_gz(&[("bin/s3nomi-cli", b"", 0o755)]),
    )
    .expect("write empty bin tar.gz");
    assert_eq!(
        inspect_release_archive_inner_binary(&empty_bin_path, "s3nomi-cli-empty.tar.gz", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Corrupt tar.gz and corrupt zip bytes.
    let corrupt_gz = dir.join("s3nomi-cli-corrupt.tar.gz");
    std::fs::write(&corrupt_gz, b"not-gzip-data").expect("write corrupt gz");
    assert_eq!(
        inspect_release_archive_inner_binary(&corrupt_gz, "s3nomi-cli-corrupt.tar.gz", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );
    let corrupt_zip = dir.join("s3nomi-cli-corrupt.zip");
    std::fs::write(&corrupt_zip, b"not-zip-data").expect("write corrupt zip");
    assert_eq!(
        inspect_release_archive_inner_binary(&corrupt_zip, "s3nomi-cli-corrupt.zip", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Symlink entry inside tar.gz.
    let symlink_tar_path = dir.join("s3nomi-cli-symlink.tar.gz");
    {
        let mut out = Vec::new();
        {
            let enc = GzEncoder::new(&mut out, Compression::default());
            let mut tar_b = tar::Builder::new(enc);
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(tar::EntryType::Symlink);
            hdr.set_size(0);
            hdr.set_mode(0o777);
            hdr.set_cksum();
            tar_b
                .append_link(&mut hdr, "bin/s3nomi-cli", "/bin/sh")
                .expect("append symlink");
            tar_b
                .into_inner()
                .expect("finish tar")
                .finish()
                .expect("finish gz");
        }
        std::fs::write(&symlink_tar_path, out).expect("write symlink tar.gz");
    }
    assert_eq!(
        inspect_release_archive_inner_binary(&symlink_tar_path, "s3nomi-cli-symlink.tar.gz", None)
            .unwrap_err()
            .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    // Path traversal entry inside tar.gz.
    let traversal_tar_path = dir.join("s3nomi-cli-traversal.tar.gz");
    {
        let mut out = Vec::new();
        {
            let enc = GzEncoder::new(&mut out, Compression::default());
            let tar_b = tar::Builder::new(enc);
            let mut hdr = tar::Header::new_gnu();
            let payload = b"evil";
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            // Write raw header bypassing tar::Builder traversal guard.
            let path_bytes = b"../bin/s3nomi-cli";
            hdr.as_gnu_mut().unwrap().name[..path_bytes.len()].copy_from_slice(path_bytes);
            hdr.set_cksum();
            let mut enc_inner = tar_b.into_inner().expect("unwrap");
            use std::io::Write;
            enc_inner.write_all(hdr.as_bytes()).expect("write hdr");
            let mut block = [0u8; 512];
            block[..payload.len()].copy_from_slice(payload);
            enc_inner.write_all(&block).expect("write payload");
            enc_inner.write_all(&[0u8; 1024]).expect("write eof");
            enc_inner.finish().expect("finish gz");
        }
        std::fs::write(&traversal_tar_path, out).expect("write traversal tar.gz");
    }
    assert_eq!(
        inspect_release_archive_inner_binary(
            &traversal_tar_path,
            "s3nomi-cli-traversal.tar.gz",
            None
        )
        .unwrap_err()
        .code,
        S3nomiErrorCode::UpdateArchiveTampered
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_autonomi_pointer_witness_fails_closed_without_pooling_under_privacy_proxy() {
    use crate::oob_read::{global_oob_client_pool, OobBootstrapSource};
    use crate::s3_utils::{explicit_privacy_proxy_read_global, set_privacy_proxy_read_global};
    use std::time::Duration;

    struct PrivacyProxyGuard(bool);
    impl Drop for PrivacyProxyGuard {
        fn drop(&mut self) {
            set_privacy_proxy_read_global(self.0);
        }
    }

    let _pp_write = crate::s3_utils::privacy_proxy_test_write_lock();
    let _restore = PrivacyProxyGuard(explicit_privacy_proxy_read_global());
    set_privacy_proxy_read_global(true);

    let pooled_before = global_oob_client_pool().pooled_client_count();
    for source in [
        OobBootstrapSource::Mainnet,
        OobBootstrapSource::LocalDevnet {
            port_hint: Some(19120),
        },
        OobBootstrapSource::CustomSeeds(vec!["/ip4/198.51.100.10/udp/12000/quic-v1".to_string()]),
    ] {
        match fetch_live_autonomi_pointer_witness(
            [0xABu8; 32],
            source,
            Duration::from_millis(200),
            false,
        ) {
            UpdateWitnessFetchResult::Fatal(err) => {
                assert_eq!(err.code, S3nomiErrorCode::OutOfBandUdpBlocked);
            }
            other => panic!("expected Fatal(OutOfBandUdpBlocked), got {other:?}"),
        }
    }
    assert_eq!(
        global_oob_client_pool().pooled_client_count(),
        pooled_before
    );
}
