use crate::auth::{
    ensure_safe_non_symlink_dir, prompt_confirm_tty, write_atomic_file_with_mode, CliStateStore,
    ResolvedCliConfig,
};
use crate::cli::{AuditSurfaceArg, GlobalArgs, DEFAULT_SHARE_ORIGIN, DEFAULT_WEB_ORIGIN};
use crate::output::{print_json, scrub, scrub_diagnostic_inline, three_word_fingerprint};
use ant_protocol::pqc::api::MlDsaPublicKey;
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use rust_lib_s3nomi_app::crypto_v3::{
    derive_object_path_bind_tag_hex, open_v3_envelope_in_place, seal_v3_slice,
    verify_object_path_bind_tag_ct, ENVELOPE_HEADER_LEN,
};
use rust_lib_s3nomi_app::errors::S3nomiError;
use rust_lib_s3nomi_app::fs_security::open_verified_regular_file_read;
use rust_lib_s3nomi_app::oob_read::OobBootstrapSource;
use rust_lib_s3nomi_app::s3_client::{
    build_cli_http_client_for_url, extract_cli_transport_security_error, probe_tls13_pq_endpoint,
};
use rust_lib_s3nomi_app::s3_utils::{
    ensure_endpoint_secure_transport, privacy_proxy_read_for_endpoint,
};
use rust_lib_s3nomi_app::transfer_engine::{
    check_oob_bootstrap_available, connect_native_oob_fetcher,
};
use rust_lib_s3nomi_app::updater::{
    check_for_app_updates_with_transport, classify_web_asset_surface, current_platform_target_key,
    default_app_updater_staging_dir, export_persisted_updater_max_seq,
    fetch_live_autonomi_pointer_witness, fetch_release_manifest_bytes_from_url,
    inspect_release_archive_inner_binary, mint_autonomi_release_pointer_witness,
    restore_persisted_updater_max_seq, sign_release_manifest_v1,
    stage_and_extract_verified_update_from_reader, verify_release_manifest_bytes_with_root,
    ReleaseAssetDigest, ReleaseTargetEntry, UnsignedReleaseManifestV1, UpdateWitnessFetchResult,
    VerifiedReleaseManifest, WebAssetSurface, WitnessDisposition, COMPILED_APP_VERSION,
    COMPILED_MONOTONIC_SEQ, DEFAULT_WITNESS_QUIC_TIMEOUT, MAX_RELEASE_MANIFEST_JSON_BYTES,
    RELEASE_MANIFEST_SCHEMA_V1,
};
use rust_lib_s3nomi_app::utc_time::now_unix_millis;
use s3nomi_loader_verify::{
    resolve_loader_root_pubkey, sign_detached_library_digest,
    verify_detached_library_digest_with_root, ReleaseRootPubkey, CODEBERG_RELEASES_MIRROR_URL,
    DEFAULT_RELEASE_MANIFEST_URL, ED25519_PUBKEY_LEN, ML_DSA_65_PRIVKEY_LEN, ML_DSA_65_PUBKEY_LEN,
    RELEASE_ROOT_PUBKEY,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const COMPILED_SECURITY_EPOCH: u64 = 1;
const MAX_WEB_ASSETS_MANIFEST_JSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_WEB_ASSET_DOWNLOAD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LOCAL_ARTIFACT_HASH_BYTES: u64 = 512 * 1024 * 1024;
const MAX_DETACHED_SIG_READ_BYTES: u64 = 64 * 1024;
const WEB_ASSETS_SCHEMA_V1: &str = "s3nomi-web-assets-v1";
const SIGNING_KEY_SCHEMA_V1: &str = "s3nomi-release-signing-key-v1";

#[derive(Serialize)]
struct DoctorCheckItem {
    name: String,
    status: String,
    detail: String,
}

#[derive(Serialize)]
struct DoctorOutput {
    offline: bool,
    healthy: bool,
    compiled_version: String,
    compiled_monotonic_seq: u64,
    compiled_security_epoch: u64,
    binary_fingerprint: String,
    checks: Vec<DoctorCheckItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAssetsManifestFile {
    schema: String,
    assets: BTreeMap<String, ReleaseAssetDigest>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WebAuditDiffItem {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditWebOutput {
    pub web_origin: String,
    pub surface: String,
    pub manifest_source: String,
    pub manifest_version: String,
    pub manifest_monotonic_seq: u64,
    pub manifest_blake3_hex: String,
    pub witness_disposition: String,
    pub verified_asset_count: usize,
    pub passed: bool,
    pub diffs: Vec<WebAuditDiffItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditWebBatchOutput {
    pub manifest_source: String,
    pub manifest_version: String,
    pub manifest_monotonic_seq: u64,
    pub manifest_blake3_hex: String,
    pub witness_disposition: String,
    pub verified_asset_count: usize,
    pub passed: bool,
    pub origins: Vec<AuditWebOutput>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct SigningKeyJson {
    schema: String,
    ed25519_seed_hex: String,
    ed25519_pubkey_hex: String,
    ml_dsa_65_sk_hex: String,
    ml_dsa_65_pubkey_hex: String,
    composite_blake3_hex: String,
    autonomi_pointer_address_hex: String,
}

#[derive(Serialize)]
struct KeygenOutput {
    key_file: String,
    ed25519_pubkey_hex: String,
    ml_dsa_65_pubkey_blake3_hex: String,
    composite_blake3_hex: String,
    autonomi_pointer_address_hex: String,
    binary_fingerprint: String,
}

#[derive(Serialize)]
struct SignReleaseOutput {
    version: String,
    monotonic_seq: u64,
    min_allowed_seq: u64,
    manifest_path: String,
    latest_path: String,
    sha256sums_path: String,
    witness_path: String,
    shared_lib_sig_path: Option<String>,
    shared_lib_sig_paths: Vec<String>,
    manifest_blake3_hex: String,
    target_count: usize,
    web_asset_count: usize,
}

#[derive(Serialize)]
struct VerifyEmbeddedRootOutput {
    embedded_root_matches: bool,
    ed25519_pubkey_hex: String,
    ml_dsa_65_pubkey_blake3_hex: String,
    composite_blake3_hex: String,
    autonomi_pointer_address_hex: String,
    binary_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    rust_pubkey_literal: Option<String>,
}

#[derive(Serialize)]
struct SignFfiLibEntry {
    lib_path: String,
    sig_path: String,
    size: u64,
    blake3_hex: String,
}

#[derive(Serialize)]
struct SignFfiLibOutput {
    signed_count: usize,
    sig_paths: Vec<String>,
    entries: Vec<SignFfiLibEntry>,
}

#[derive(Serialize)]
struct SelfVerifyOutput {
    compiled_version: String,
    compiled_monotonic_seq: u64,
    ed25519_pubkey_hex: String,
    ml_dsa_65_pubkey_blake3_hex: String,
    root_composite_blake3_hex: String,
    autonomi_pointer_address_hex: String,
    binary_fingerprint: String,
    manifest_verified: Option<String>,
    manifest_version: Option<String>,
    manifest_monotonic_seq: Option<u64>,
    witness_disposition: Option<String>,
    verified_artifacts: Vec<String>,
    shared_lib_verified: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    shared_libs_verified: Vec<String>,
}

#[derive(Serialize)]
struct UpdateOutput {
    compiled_version: String,
    compiled_monotonic_seq: u64,
    latest_version: String,
    latest_monotonic_seq: u64,
    update_available: bool,
    current_epoch_revoked: bool,
    witness_disposition: String,
    target_key: String,
    target_filename: Option<String>,
    target_blake3_hex: Option<String>,
    staged_dir: Option<String>,
    extracted_dir: Option<String>,
    inner_binary_path: Option<String>,
    applied_binary_path: Option<String>,
    renamed_aside_old_binary_path: Option<String>,
}

fn witness_label(d: WitnessDisposition) -> &'static str {
    match d {
        WitnessDisposition::VerifiedP2p => "verified_p2p",
        WitnessDisposition::UnverifiedNoUdp => "unverified_no_udp",
        WitnessDisposition::SkippedPrivacyProxy => "skipped_privacy_proxy",
    }
}

fn decode_hex_fixed<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Field '{field}' must be {} hex characters",
            N * 2
        )));
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(trimmed, &mut out).map_err(|_| {
        S3nomiError::update_signature_invalid(format!("Field '{field}' contains invalid hex"))
    })?;
    Ok(out)
}

fn hash_verified_file(path: &Path, max_bytes: u64) -> Result<(u64, String, [u8; 32]), S3nomiError> {
    let path_str = path
        .to_str()
        .ok_or_else(|| S3nomiError::filesystem_security("File path contains invalid UTF-8"))?;
    let (mut file, total_len) = open_verified_regular_file_read(path_str, max_bytes)?;
    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut seen = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed reading file '{}': {e}",
                path.display()
            ))
        })?;
        if n == 0 {
            break;
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        seen = seen.saturating_add(n as u64);
    }
    if seen != total_len {
        return Err(S3nomiError::filesystem_security(format!(
            "File '{}' changed size during hashing",
            path.display()
        )));
    }
    let sha_hex = hex::encode(sha.finalize());
    let b3_bytes = *b3.finalize().as_bytes();
    Ok((seen, sha_hex, b3_bytes))
}

fn read_verified_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, S3nomiError> {
    let path_str = path
        .to_str()
        .ok_or_else(|| S3nomiError::filesystem_security("File path contains invalid UTF-8"))?;
    let (mut file, _) = open_verified_regular_file_read(path_str, max_bytes)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| {
        S3nomiError::filesystem_security(format!("Failed reading '{}': {e}", path.display()))
    })?;
    Ok(buf)
}

fn verify_profile_security_epoch(
    profile_path: &Path,
    min_floor_u32: u32,
) -> Result<u64, S3nomiError> {
    use rust_lib_s3nomi_app::local_profile::{
        COMPILED_SECURITY_EPOCH as PROFILE_COMPILED_EPOCH, SEALED_PROFILE_HEADER_LEN,
        SEALED_PROFILE_KDF_ARGON2ID_64MIB, SEALED_PROFILE_MAGIC, SEALED_PROFILE_MAX_BYTES,
        SEALED_PROFILE_VERSION,
    };
    let raw = read_verified_bytes(profile_path, 1024 * 1024)?;
    let effective_floor = COMPILED_SECURITY_EPOCH.max(u64::from(min_floor_u32));
    if !raw.starts_with(&SEALED_PROFILE_MAGIC) {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Profile '{}' must use canonical sealed binary format (.s3nomi-profile.v3)",
            profile_path.display()
        )));
    }
    if raw.len() > SEALED_PROFILE_MAX_BYTES || raw.len() < SEALED_PROFILE_HEADER_LEN + 18 {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Truncated or oversized .s3nomi-profile.v3 '{}'",
            profile_path.display()
        )));
    }
    if raw[4] != SEALED_PROFILE_VERSION || raw[5] != SEALED_PROFILE_KDF_ARGON2ID_64MIB {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Unsupported .s3nomi-profile.v3 version/KDF header in '{}'",
            profile_path.display()
        )));
    }
    let sealed_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let epoch_u64 = u64::from(sealed_epoch);
    if epoch_u64 < effective_floor || sealed_epoch > PROFILE_COMPILED_EPOCH {
        return Err(S3nomiError::update_rollback_rejected(format!(
            "Profile '{}' security_epoch {sealed_epoch} violates anti-downgrade range {effective_floor}..={PROFILE_COMPILED_EPOCH}",
            profile_path.display()
        )));
    }
    Ok(epoch_u64)
}

fn run_crypto_kat_self_test() -> Result<(), S3nomiError> {
    let master_key = Zeroizing::new([0x5A_u8; 32]);
    let plaintext = b"s3nomi-doctor-crypto-v3-kat-self-test";
    let mut sealed = seal_v3_slice(plaintext, *master_key)?;
    if sealed.len() < ENVELOPE_HEADER_LEN {
        return Err(S3nomiError::internal("KAT sealed envelope truncated"));
    }
    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
    hdr32.copy_from_slice(&sealed[..ENVELOPE_HEADER_LEN]);

    let tag =
        derive_object_path_bind_tag_hex(&master_key, "doctor-bucket", "kat/object.bin", &hdr32);
    if !verify_object_path_bind_tag_ct(&master_key, "doctor-bucket", "kat/object.bin", &hdr32, &tag)
    {
        return Err(S3nomiError::internal("KAT s3n-bind verification failed"));
    }
    if verify_object_path_bind_tag_ct(
        &master_key,
        "doctor-bucket",
        "kat/swapped.bin",
        &hdr32,
        &tag,
    ) {
        return Err(S3nomiError::internal(
            "KAT s3n-bind failed to reject swapped key",
        ));
    }

    open_v3_envelope_in_place(&mut sealed, *master_key)?;
    if sealed.as_slice() != plaintext {
        return Err(S3nomiError::internal("KAT v3 decrypt plaintext mismatch"));
    }
    Ok(())
}

pub fn cmd_doctor(
    args: &GlobalArgs,
    offline: bool,
    profile_path: Option<&Path>,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let root = resolve_loader_root_pubkey().map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Failed resolving RELEASE_ROOT_PUBKEY: {e}"))
    })?;
    let mut checks = Vec::new();
    let mut all_ok = true;

    // 1. Compiled 2-of-2 Ed25519 + ML-DSA-65 root pubkey parser & pointer address derivation
    match root.validate().and_then(|()| {
        let ant_pk = MlDsaPublicKey::from_bytes(
            ant_protocol::pqc::api::MlDsaVariant::MlDsa65,
            &root.ml_dsa_65_pubkey,
        )
        .map_err(|e| s3nomi_loader_verify::LoaderVerifyError::MalformedInput(e.to_string()))?;
        let derived_addr = ant_protocol::pointer::pointer_address(&ant_pk);
        if derived_addr != root.autonomi_pointer_address_bytes() {
            return Err(s3nomi_loader_verify::LoaderVerifyError::MalformedInput(
                "Autonomi pointer address derivation mismatch".to_string(),
            ));
        }
        Ok(())
    }) {
        Ok(()) => checks.push(DoctorCheckItem {
            name: "release_root_pubkey".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "Ed25519 + ML-DSA-65 valid; pointer={}",
                root.autonomi_pointer_address_hex()
            ),
        }),
        Err(e) => {
            all_ok = false;
            checks.push(DoctorCheckItem {
                name: "release_root_pubkey".to_string(),
                status: "fail".to_string(),
                detail: scrub(&e.to_string()),
            });
        }
    }

    // 2. S3N\x03 STREAM AEAD + s3n-bind cryptographic KAT self-test
    match run_crypto_kat_self_test() {
        Ok(()) => checks.push(DoctorCheckItem {
            name: "crypto_v3_and_s3n_bind_kat".to_string(),
            status: "ok".to_string(),
            detail: "S3N\\x03 STREAM ChaCha20-Poly1305 and x-amz-meta-s3n-bind KAT passed"
                .to_string(),
        }),
        Err(e) => {
            all_ok = false;
            checks.push(DoctorCheckItem {
                name: "crypto_v3_and_s3n_bind_kat".to_string(),
                status: "fail".to_string(),
                detail: scrub(&e.message),
            });
        }
    }

    // 3. Persisted anti-rollback state integrity
    match state.verify_state_files_integrity() {
        Ok((has_epoch, has_seq)) => checks.push(DoctorCheckItem {
            name: "local_anti_rollback_state".to_string(),
            status: "ok".to_string(),
            detail: format!(
                "dir={}, vault_epoch_present={has_epoch}, updater_seq={} (file_present={has_seq})",
                scrub(&state.dir().display().to_string()),
                export_persisted_updater_max_seq()
            ),
        }),
        Err(e) => {
            all_ok = false;
            checks.push(DoctorCheckItem {
                name: "local_anti_rollback_state".to_string(),
                status: "fail".to_string(),
                detail: scrub(&e.message),
            });
        }
    }

    // 4. Optional .s3nomi-profile.v3 COMPILED_SECURITY_EPOCH check
    if let Some(ppath) = profile_path {
        match verify_profile_security_epoch(ppath, state.profile_min_security_epoch()) {
            Ok(epoch) => checks.push(DoctorCheckItem {
                name: "profile_security_epoch".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "profile_epoch={epoch} >= COMPILED_SECURITY_EPOCH={COMPILED_SECURITY_EPOCH}"
                ),
            }),
            Err(e) => {
                all_ok = false;
                checks.push(DoctorCheckItem {
                    name: "profile_security_epoch".to_string(),
                    status: "fail".to_string(),
                    detail: scrub(&e.message),
                });
            }
        }
    } else {
        checks.push(DoctorCheckItem {
            name: "profile_security_epoch".to_string(),
            status: "skipped".to_string(),
            detail: format!(
                "no --profile provided (COMPILED_SECURITY_EPOCH={COMPILED_SECURITY_EPOCH})"
            ),
        });
    }

    if !offline {
        // 5. Vault canary / epoch check if credentials are provided
        let has_ak = args
            .access_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || std::env::var_os("S3NOMI_ACCESS_KEY").is_some_and(|v| !v.is_empty())
            || args.credentials_file.is_some();
        let has_pass = args.passphrase_env.is_some()
            || args.passphrase_file.is_some()
            || args.passphrase_stdin
            || args.credentials_file.is_some()
            || std::env::var_os("S3NOMI_PASSPHRASE").is_some_and(|v| !v.is_empty());

        let probe_endpoint = if has_ak {
            match ResolvedCliConfig::resolve(args, false, false) {
                Ok(mut cfg) => {
                    let ep = cfg.endpoint.clone();
                    if has_pass && !cfg.passphrase.is_empty() && !cfg.default_bucket.is_empty() {
                        let b = cfg.default_bucket.clone();
                        match cfg.build_session(Some(&b)).and_then(|s| {
                            s.verify_and_connect()?;
                            s.verify_active_bucket_vault_epoch(Some(b.clone()))?;
                            Ok(s)
                        }) {
                            Ok(_) => {
                                let _ = state.save_vault_epoch();
                                checks.push(DoctorCheckItem {
                                    name: "vault_canary_and_epoch".to_string(),
                                    status: "ok".to_string(),
                                    detail: format!(
                                        "verified .s3nomi-vault-canary.v3 and .s3nomi-vault-epoch.v3 on bucket '{}'",
                                        scrub(&b)
                                    ),
                                });
                            }
                            Err(e) => {
                                all_ok = false;
                                checks.push(DoctorCheckItem {
                                    name: "vault_canary_and_epoch".to_string(),
                                    status: "fail".to_string(),
                                    detail: scrub_diagnostic_inline(&e.message),
                                });
                            }
                        }
                    } else {
                        checks.push(DoctorCheckItem {
                            name: "vault_canary_and_epoch".to_string(),
                            status: "skipped".to_string(),
                            detail: "bucket or passphrase not provided".to_string(),
                        });
                    }
                    ep
                }
                Err(e) => {
                    all_ok = false;
                    checks.push(DoctorCheckItem {
                        name: "vault_canary_and_epoch".to_string(),
                        status: "fail".to_string(),
                        detail: scrub_diagnostic_inline(&e.message),
                    });
                    crate::cli::DEFAULT_ENDPOINT.to_string()
                }
            }
        } else {
            checks.push(DoctorCheckItem {
                name: "vault_canary_and_epoch".to_string(),
                status: "skipped".to_string(),
                detail: "gateway credentials not provided".to_string(),
            });
            args.endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(crate::cli::DEFAULT_ENDPOINT)
                .to_string()
        };

        // 6. Strict TLS 1.3 X25519MLKEM768 (0x11ec) probe
        let probe_was_https = probe_endpoint.starts_with("https://");
        let tls_target = if probe_was_https {
            probe_endpoint
        } else {
            crate::cli::DEFAULT_ENDPOINT.to_string()
        };
        if !has_ak || !probe_was_https {
            crate::auth::maybe_warn_env_proxy_for_target(args, &tls_target);
        }
        match probe_tls13_pq_endpoint(&tls_target, Duration::from_secs(10)) {
            Ok(status) => checks.push(DoctorCheckItem {
                name: "tls13_x25519mlkem768".to_string(),
                status: "ok".to_string(),
                detail: format!(
                    "strict PQ TLS 1.3 WebPKI handshake to {} returned HTTP {status}",
                    scrub(&tls_target)
                ),
            }),
            Err(e) => {
                all_ok = false;
                checks.push(DoctorCheckItem {
                    name: "tls13_x25519mlkem768".to_string(),
                    status: "fail".to_string(),
                    detail: scrub_diagnostic_inline(&e.message),
                });
            }
        }

        // 7. Autonomi QUIC UDP P2P reachability check
        if privacy_proxy_read_for_endpoint(Some(&tls_target)) {
            checks.push(DoctorCheckItem {
                name: "autonomi_quic_udp".to_string(),
                status: "skipped".to_string(),
                detail: "suppressed because an active proxy or privacy-proxy mode is configured without --allow-direct-udp-with-proxy"
                    .to_string(),
            });
        } else {
            match check_oob_bootstrap_available(&tls_target, &args.oob_seed).and_then(|avail| {
                if !avail {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "No Autonomi QUIC bootstrap peers available",
                    ));
                }
                connect_native_oob_fetcher(Some(&tls_target), &args.oob_seed)?;
                Ok(())
            }) {
                Ok(()) => checks.push(DoctorCheckItem {
                    name: "autonomi_quic_udp".to_string(),
                    status: "ok".to_string(),
                    detail: "Autonomi QUIC UDP P2P bootstrap handshake succeeded".to_string(),
                }),
                Err(e) => {
                    all_ok = false;
                    checks.push(DoctorCheckItem {
                        name: "autonomi_quic_udp".to_string(),
                        status: "fail".to_string(),
                        detail: scrub_diagnostic_inline(&e.message),
                    });
                }
            }
        }
    }

    let out = DoctorOutput {
        offline,
        healthy: all_ok,
        compiled_version: COMPILED_APP_VERSION.to_string(),
        compiled_monotonic_seq: COMPILED_MONOTONIC_SEQ,
        compiled_security_epoch: COMPILED_SECURITY_EPOCH,
        binary_fingerprint: three_word_fingerprint(&root.composite_blake3_bytes()),
        checks,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "s3nomi Doctor ({}) | version={} | seq={} | security_epoch={} | fingerprint={}",
            if out.offline { "offline" } else { "online" },
            out.compiled_version,
            out.compiled_monotonic_seq,
            out.compiled_security_epoch,
            out.binary_fingerprint
        );
        for c in &out.checks {
            println!("  [{}] {}: {}", c.status.to_uppercase(), c.name, c.detail);
        }
    }

    if !out.healthy {
        return Err(S3nomiError::internal(
            "One or more s3nomi-cli doctor checks failed",
        ));
    }
    Ok(())
}

fn load_manifest_bytes_from_source(source: &str) -> Result<Vec<u8>, S3nomiError> {
    let trimmed = source.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        fetch_release_manifest_bytes_from_url(trimmed, Duration::from_secs(30), None)
    } else {
        read_verified_bytes(Path::new(trimmed), MAX_RELEASE_MANIFEST_JSON_BYTES as u64)
    }
}

fn fetch_no_cache_bounded(
    client: &reqwest::blocking::Client,
    is_strict_pq: bool,
    url: &str,
    max_bytes: u64,
) -> Result<(u64, String, String, Vec<u8>), S3nomiError> {
    let resp = client
        .get(url)
        .header("cache-control", "no-cache")
        .timeout(Duration::from_secs(60))
        .send()
        .map_err(|e| {
            if let Some(sec) = extract_cli_transport_security_error(&e, is_strict_pq) {
                return sec;
            }
            S3nomiError::stream_interrupted(format!(
                "HTTP GET '{}' failed: {}",
                scrub_diagnostic_inline(url),
                scrub_diagnostic_inline(&e.to_string())
            ))
        })?;

    let status = resp.status();
    if (300..400).contains(&status.as_u16()) {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Security error: HTTP redirect ({}) forbidden on '{}'",
            status.as_u16(),
            scrub(url)
        )));
    }
    if !status.is_success() {
        return Err(S3nomiError::stream_interrupted(format!(
            "HTTP {} fetching '{}'",
            status.as_u16(),
            scrub(url)
        )));
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Response '{}' ({cl} bytes) exceeds limit {max_bytes}",
                scrub(url)
            )));
        }
    }

    let mut sha = Sha256::new();
    let mut b3 = blake3::Hasher::new();
    let mut body = Vec::new();
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    let mut reader = resp;
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            S3nomiError::stream_interrupted(format!("Failed reading '{}': {e}", scrub(url)))
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Response '{}' exceeded {max_bytes}-byte limit",
                scrub(url)
            )));
        }
        sha.update(&buf[..n]);
        b3.update(&buf[..n]);
        if max_bytes <= MAX_WEB_ASSETS_MANIFEST_JSON_BYTES as u64 {
            body.extend_from_slice(&buf[..n]);
        }
    }
    Ok((
        total,
        hex::encode(sha.finalize()),
        hex::encode(b3.finalize().as_bytes()),
        body,
    ))
}

fn fetch_expect_404(
    client: &reqwest::blocking::Client,
    is_strict_pq: bool,
    url: &str,
) -> Result<(), String> {
    let resp = client
        .get(url)
        .header("cache-control", "no-cache")
        .header("pragma", "no-cache")
        .timeout(Duration::from_secs(30))
        .send()
        .map_err(|e| {
            if let Some(sec) = extract_cli_transport_security_error(&e, is_strict_pq) {
                return format!("probe failed (transport security): {}", scrub(&sec.message));
            }
            format!(
                "probe request failed: {}",
                scrub_diagnostic_inline(&e.to_string())
            )
        })?;
    let status = resp.status().as_u16();
    if status != 404 {
        return Err(format!(
            "isolated route must return HTTP 404, got HTTP {status}"
        ));
    }
    Ok(())
}

pub(crate) fn resolve_audit_surface(origin: &str, requested: AuditSurfaceArg) -> AuditSurfaceArg {
    match requested {
        AuditSurfaceArg::Vault => AuditSurfaceArg::Vault,
        AuditSurfaceArg::Share => AuditSurfaceArg::Share,
        AuditSurfaceArg::Auto => {
            if let Ok(parsed) = url::Url::parse(origin) {
                if let Some(host) = parsed.host_str() {
                    let norm = host.trim_end_matches('.').to_ascii_lowercase();
                    if norm == "s3nomi.link" || norm.ends_with(".s3nomi.link") {
                        return AuditSurfaceArg::Share;
                    }
                }
            }
            AuditSurfaceArg::Vault
        }
    }
}

pub(crate) fn resolve_audit_targets(
    web_origin: Option<&str>,
    surface_arg: AuditSurfaceArg,
) -> Vec<(String, AuditSurfaceArg)> {
    match web_origin.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => {
            let clean = explicit.trim_end_matches('/');
            vec![(clean.to_string(), resolve_audit_surface(clean, surface_arg))]
        }
        None => match surface_arg {
            AuditSurfaceArg::Auto => vec![
                (DEFAULT_WEB_ORIGIN.to_string(), AuditSurfaceArg::Vault),
                (DEFAULT_SHARE_ORIGIN.to_string(), AuditSurfaceArg::Share),
            ],
            AuditSurfaceArg::Vault => {
                vec![(DEFAULT_WEB_ORIGIN.to_string(), AuditSurfaceArg::Vault)]
            }
            AuditSurfaceArg::Share => {
                vec![(DEFAULT_SHARE_ORIGIN.to_string(), AuditSurfaceArg::Share)]
            }
        },
    }
}

fn effective_asset_surface(rel_path: &str, digest: &ReleaseAssetDigest) -> WebAssetSurface {
    digest
        .surface
        .unwrap_or_else(|| classify_web_asset_surface(rel_path))
}

#[allow(clippy::too_many_arguments)]
fn verify_manifest_and_witness<FW>(
    manifest_source: &str,
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    skip_p2p_witness: bool,
    fetch_witness: FW,
) -> Result<(VerifiedReleaseManifest, WitnessDisposition), S3nomiError>
where
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
{
    let raw_manifest = load_manifest_bytes_from_source(manifest_source)?;
    let verified = verify_release_manifest_bytes_with_root(
        &raw_manifest,
        root_pubkey,
        persisted_max_seen_seq,
        now_unix,
        false,
    )?;

    let witness_disposition = if skip_p2p_witness {
        if require_p2p_witness {
            return Err(S3nomiError::out_of_band_udp_blocked(
                "--require-p2p-witness cannot be combined with --skip-p2p-witness",
            ));
        }
        WitnessDisposition::SkippedPrivacyProxy
    } else if privacy_proxy_read {
        if require_p2p_witness {
            return Err(S3nomiError::out_of_band_udp_blocked(
                "Privacy proxy is active; cannot perform required Autonomi P2P pointer witness check",
            ));
        }
        WitnessDisposition::SkippedPrivacyProxy
    } else {
        let addr = root_pubkey.autonomi_pointer_address_bytes();
        match fetch_witness(addr) {
            UpdateWitnessFetchResult::Pointer(ptr) => {
                rust_lib_s3nomi_app::updater::verify_autonomi_release_pointer_witness(
                    &ptr,
                    root_pubkey,
                    verified.manifest.monotonic_seq,
                    verified.manifest_blake3,
                )?;
                WitnessDisposition::VerifiedP2p
            }
            UpdateWitnessFetchResult::UnverifiedNoUdp => {
                if require_p2p_witness {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Autonomi P2P witness pointer unreachable over QUIC UDP",
                    ));
                }
                WitnessDisposition::UnverifiedNoUdp
            }
            UpdateWitnessFetchResult::Fatal(err) => return Err(err),
        }
    };

    Ok((verified, witness_disposition))
}

fn audit_single_origin_against_manifest(
    clean_origin: &str,
    surface: AuditSurfaceArg,
    manifest_source: &str,
    verified: &VerifiedReleaseManifest,
    witness_disposition: WitnessDisposition,
) -> Result<AuditWebOutput, S3nomiError> {
    let surface_label = match surface {
        AuditSurfaceArg::Share => "share",
        AuditSurfaceArg::Vault | AuditSurfaceArg::Auto => "vault",
    };

    let attested_assets = verified.manifest.web_assets.as_ref().ok_or_else(|| {
        S3nomiError::update_signature_invalid(
            "Signed release manifest does not contain an attested web_assets inventory",
        )
    })?;
    if attested_assets.is_empty() {
        return Err(S3nomiError::update_signature_invalid(
            "Signed release manifest web_assets inventory is empty",
        ));
    }

    let expected_assets: BTreeMap<&String, &ReleaseAssetDigest> = attested_assets
        .iter()
        .filter(|(rel, digest)| {
            let s = effective_asset_surface(rel, digest);
            match surface {
                AuditSurfaceArg::Share => {
                    matches!(s, WebAssetSurface::Share | WebAssetSurface::Shared)
                }
                AuditSurfaceArg::Vault | AuditSurfaceArg::Auto => {
                    matches!(s, WebAssetSurface::Vault | WebAssetSurface::Shared)
                }
            }
        })
        .collect();

    if expected_assets.is_empty() {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Signed release manifest contains zero assets for surface '{surface_label}'"
        )));
    }

    let (client, is_strict_pq) = build_cli_http_client_for_url(clean_origin)?;
    let mut diffs: Vec<WebAuditDiffItem> = Vec::new();

    match surface {
        AuditSurfaceArg::Vault | AuditSurfaceArg::Auto => {
            let live_manifest_url = format!("{clean_origin}/web-assets-manifest.json");
            let (_, _, _, live_manifest_bytes) = fetch_no_cache_bounded(
                &client,
                is_strict_pq,
                &live_manifest_url,
                MAX_WEB_ASSETS_MANIFEST_JSON_BYTES as u64,
            )?;

            let live_manifest: WebAssetsManifestFile = serde_json::from_slice(&live_manifest_bytes)
                .map_err(|e| {
                    S3nomiError::update_archive_tampered(format!(
                        "Malformed live web-assets-manifest.json from {}: {e}",
                        scrub(clean_origin)
                    ))
                })?;
            if live_manifest.schema != WEB_ASSETS_SCHEMA_V1 {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Unexpected live web-assets-manifest.json schema '{}'",
                    scrub(&live_manifest.schema)
                )));
            }

            for (rel_path, expected) in &expected_assets {
                match live_manifest.assets.get(*rel_path) {
                    None => diffs.push(WebAuditDiffItem {
                        path: scrub(rel_path),
                        reason: "missing from live web-assets-manifest.json".to_string(),
                    }),
                    Some(live_entry) if live_entry != *expected => {
                        diffs.push(WebAuditDiffItem {
                            path: scrub(rel_path),
                            reason: format!(
                                "manifest entry mismatch: expected size={} sha256={} blake3={} surface={:?}, live size={} sha256={} blake3={} surface={:?}",
                                expected.size,
                                expected.sha256,
                                expected.blake3,
                                expected.surface,
                                live_entry.size,
                                scrub(&live_entry.sha256),
                                scrub(&live_entry.blake3),
                                live_entry.surface,
                            ),
                        });
                    }
                    Some(_) => {}
                }
            }

            for (live_key, live_entry) in &live_manifest.assets {
                match attested_assets.get(live_key) {
                    None => diffs.push(WebAuditDiffItem {
                        path: scrub(live_key),
                        reason: "unattested extra entry in live web-assets-manifest.json"
                            .to_string(),
                    }),
                    Some(attested_entry)
                        if !expected_assets.contains_key(live_key)
                            && live_entry != attested_entry =>
                    {
                        diffs.push(WebAuditDiffItem {
                            path: scrub(live_key),
                            reason: format!(
                                "non-vault manifest entry mismatch: expected size={} sha256={} blake3={}, live size={} sha256={} blake3={}",
                                attested_entry.size,
                                attested_entry.sha256,
                                attested_entry.blake3,
                                live_entry.size,
                                scrub(&live_entry.sha256),
                                scrub(&live_entry.blake3),
                            ),
                        });
                    }
                    Some(_) => {}
                }
            }

            for probe_path in ["/s/sh_probe", "/share.html", "/share.js"] {
                let probe_url = format!("{clean_origin}{probe_path}");
                if let Err(reason) = fetch_expect_404(&client, is_strict_pq, &probe_url) {
                    diffs.push(WebAuditDiffItem {
                        path: probe_path.to_string(),
                        reason,
                    });
                }
            }
        }
        AuditSurfaceArg::Share => {
            // Share-drop origins never serve `/web-assets-manifest.json` or `/index.html` (`43.4`).
            for probe_path in ["/index.html", "/web-assets-manifest.json"] {
                let probe_url = format!("{clean_origin}{probe_path}");
                if let Err(reason) = fetch_expect_404(&client, is_strict_pq, &probe_url) {
                    diffs.push(WebAuditDiffItem {
                        path: probe_path.to_string(),
                        reason,
                    });
                }
            }
        }
    }

    for (rel_path, expected) in &expected_assets {
        let asset_url = format!("{clean_origin}/{}", rel_path.trim_start_matches('/'));
        match fetch_no_cache_bounded(
            &client,
            is_strict_pq,
            &asset_url,
            MAX_WEB_ASSET_DOWNLOAD_BYTES,
        ) {
            Ok((actual_size, actual_sha256, actual_blake3, _)) => {
                if actual_size != expected.size
                    || actual_sha256 != expected.sha256
                    || actual_blake3 != expected.blake3
                {
                    diffs.push(WebAuditDiffItem {
                        path: scrub(rel_path),
                        reason: format!(
                            "served bytes mismatch: expected size={} sha256={} blake3={}, got size={actual_size} sha256={actual_sha256} blake3={actual_blake3}",
                            expected.size, expected.sha256, expected.blake3
                        ),
                    });
                }
            }
            Err(e) => {
                diffs.push(WebAuditDiffItem {
                    path: scrub(rel_path),
                    reason: format!("asset fetch failed: {}", scrub(&e.message)),
                });
            }
        }
    }

    Ok(AuditWebOutput {
        web_origin: scrub(clean_origin),
        surface: surface_label.to_string(),
        manifest_source: scrub(manifest_source),
        manifest_version: scrub(&verified.manifest.version),
        manifest_monotonic_seq: verified.manifest.monotonic_seq,
        manifest_blake3_hex: verified.manifest_blake3_hex.clone(),
        witness_disposition: witness_label(witness_disposition).to_string(),
        verified_asset_count: expected_assets.len(),
        passed: diffs.is_empty(),
        diffs,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn audit_web_with_root<FW>(
    web_origin_raw: &str,
    manifest_source: &str,
    surface_arg: AuditSurfaceArg,
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    skip_p2p_witness: bool,
    fetch_witness: FW,
) -> Result<AuditWebOutput, S3nomiError>
where
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
{
    let clean_origin = web_origin_raw.trim().trim_end_matches('/');
    ensure_endpoint_secure_transport(clean_origin)?;
    let surface = resolve_audit_surface(clean_origin, surface_arg);
    let (verified, witness_disposition) = verify_manifest_and_witness(
        manifest_source,
        root_pubkey,
        persisted_max_seen_seq,
        now_unix,
        privacy_proxy_read,
        require_p2p_witness,
        skip_p2p_witness,
        fetch_witness,
    )?;
    audit_single_origin_against_manifest(
        clean_origin,
        surface,
        manifest_source,
        &verified,
        witness_disposition,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn audit_web_targets_with_root<FW>(
    targets: &[(String, AuditSurfaceArg)],
    manifest_source: &str,
    root_pubkey: &ReleaseRootPubkey,
    persisted_max_seen_seq: u64,
    now_unix: u64,
    privacy_proxy_read: bool,
    require_p2p_witness: bool,
    skip_p2p_witness: bool,
    fetch_witness: FW,
) -> Result<AuditWebBatchOutput, S3nomiError>
where
    FW: FnOnce([u8; 32]) -> UpdateWitnessFetchResult,
{
    if targets.is_empty() {
        return Err(S3nomiError::internal(
            "No web audit target origins specified",
        ));
    }
    let normalized_targets: Vec<(String, AuditSurfaceArg)> = targets
        .iter()
        .map(|(raw_origin, surface_arg)| {
            let clean = raw_origin.trim().trim_end_matches('/');
            ensure_endpoint_secure_transport(clean)?;
            Ok((
                clean.to_string(),
                resolve_audit_surface(clean, *surface_arg),
            ))
        })
        .collect::<Result<Vec<_>, S3nomiError>>()?;

    let (verified, witness_disposition) = verify_manifest_and_witness(
        manifest_source,
        root_pubkey,
        persisted_max_seen_seq,
        now_unix,
        privacy_proxy_read,
        require_p2p_witness,
        skip_p2p_witness,
        fetch_witness,
    )?;
    let witness_str = witness_label(witness_disposition).to_string();

    let mut origins: Vec<AuditWebOutput> = Vec::with_capacity(normalized_targets.len());
    for (clean_origin, surface) in &normalized_targets {
        let surface_label = match surface {
            AuditSurfaceArg::Share => "share",
            AuditSurfaceArg::Vault | AuditSurfaceArg::Auto => "vault",
        };
        let result = audit_single_origin_against_manifest(
            clean_origin,
            *surface,
            manifest_source,
            &verified,
            witness_disposition,
        );
        match result {
            Ok(out) => origins.push(out),
            Err(err) => origins.push(AuditWebOutput {
                web_origin: scrub(clean_origin),
                surface: surface_label.to_string(),
                manifest_source: scrub(manifest_source),
                manifest_version: scrub(&verified.manifest.version),
                manifest_monotonic_seq: verified.manifest.monotonic_seq,
                manifest_blake3_hex: verified.manifest_blake3_hex.clone(),
                witness_disposition: witness_str.clone(),
                verified_asset_count: 0,
                passed: false,
                diffs: vec![WebAuditDiffItem {
                    path: "/".to_string(),
                    reason: scrub(&err.message),
                }],
            }),
        }
    }

    let verified_asset_count = origins.iter().map(|o| o.verified_asset_count).sum();
    let passed = origins.iter().all(|o| o.passed);
    Ok(AuditWebBatchOutput {
        manifest_source: scrub(manifest_source),
        manifest_version: scrub(&verified.manifest.version),
        manifest_monotonic_seq: verified.manifest.monotonic_seq,
        manifest_blake3_hex: verified.manifest_blake3_hex,
        witness_disposition: witness_str,
        verified_asset_count,
        passed,
        origins,
    })
}

fn print_audit_web_human(out: &AuditWebOutput) {
    if out.passed {
        println!(
            "AUDIT-WEB PASS: {} [surface={}] ({} assets verified against signed manifest v{} seq={}, witness={})",
            out.web_origin,
            out.surface,
            out.verified_asset_count,
            out.manifest_version,
            out.manifest_monotonic_seq,
            out.witness_disposition
        );
    } else {
        eprintln!(
            "AUDIT-WEB FAIL: {} [surface={}] ({} discrepancy/ies detected):",
            out.web_origin,
            out.surface,
            out.diffs.len()
        );
        for d in &out.diffs {
            eprintln!("  - {}: {}", d.path, d.reason);
        }
    }
}

pub fn cmd_audit_web(
    args: &GlobalArgs,
    web_origin: Option<&str>,
    manifest: Option<&str>,
    surface: AuditSurfaceArg,
    require_p2p_witness: bool,
    skip_p2p_witness: bool,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let targets = resolve_audit_targets(web_origin, surface);
    let manifest_source = manifest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RELEASE_MANIFEST_URL);

    let root = resolve_loader_root_pubkey().map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Failed resolving RELEASE_ROOT_PUBKEY: {e}"))
    })?;
    let now_unix = (now_unix_millis().max(0) as u64) / 1_000;
    let persisted_seq = export_persisted_updater_max_seq();
    let bootstrap_endpoint = targets.first().map(|(origin, _)| origin.as_str());
    let bootstrap_source =
        OobBootstrapSource::from_endpoint_and_custom_seeds(bootstrap_endpoint, &args.oob_seed)?;
    let mut warned_proxy = false;
    let mut privacy_proxy = false;
    for (origin, _) in &targets {
        if !warned_proxy {
            warned_proxy = crate::auth::maybe_warn_env_proxy_for_target(args, origin.as_str());
        }
        if !privacy_proxy && privacy_proxy_read_for_endpoint(Some(origin.as_str())) {
            privacy_proxy = true;
        }
    }
    if manifest_source.starts_with("https://") || manifest_source.starts_with("http://") {
        if !warned_proxy {
            let _ = crate::auth::maybe_warn_env_proxy_for_target(args, manifest_source);
        }
        if !privacy_proxy && privacy_proxy_read_for_endpoint(Some(manifest_source)) {
            privacy_proxy = true;
        }
    }

    if targets.len() == 1 {
        let (origin, resolved_surface) = &targets[0];
        let out = audit_web_with_root(
            origin,
            manifest_source,
            *resolved_surface,
            &root,
            persisted_seq,
            now_unix,
            privacy_proxy,
            require_p2p_witness,
            skip_p2p_witness,
            |addr| {
                fetch_live_autonomi_pointer_witness(
                    addr,
                    bootstrap_source,
                    DEFAULT_WITNESS_QUIC_TIMEOUT,
                    require_p2p_witness,
                )
            },
        )?;

        if out.passed {
            restore_persisted_updater_max_seq(out.manifest_monotonic_seq);
            state.save_updater_max_seq()?;
        }

        if args.json {
            print_json(&out).map_err(S3nomiError::internal)?;
        } else {
            print_audit_web_human(&out);
        }

        if !out.passed {
            return Err(S3nomiError::update_archive_tampered(format!(
                "audit-web failed for {} [surface={}] with {} mismatch(es)",
                out.web_origin,
                out.surface,
                out.diffs.len()
            )));
        }
        return Ok(());
    }

    let batch = audit_web_targets_with_root(
        &targets,
        manifest_source,
        &root,
        persisted_seq,
        now_unix,
        privacy_proxy,
        require_p2p_witness,
        skip_p2p_witness,
        |addr| {
            fetch_live_autonomi_pointer_witness(
                addr,
                bootstrap_source,
                DEFAULT_WITNESS_QUIC_TIMEOUT,
                require_p2p_witness,
            )
        },
    )?;

    if batch.passed {
        restore_persisted_updater_max_seq(batch.manifest_monotonic_seq);
        state.save_updater_max_seq()?;
    }

    if args.json {
        print_json(&batch).map_err(S3nomiError::internal)?;
    } else {
        for out in &batch.origins {
            print_audit_web_human(out);
        }
    }

    if !batch.passed {
        let failed_origins = batch.origins.iter().filter(|o| !o.passed).count();
        let total_diffs: usize = batch.origins.iter().map(|o| o.diffs.len()).sum();
        return Err(S3nomiError::update_archive_tampered(format!(
            "audit-web failed for {failed_origins}/{} origin(s) with {total_diffs} mismatch(es)",
            batch.origins.len()
        )));
    }
    Ok(())
}

fn generate_signing_keypair_to_file(
    out_path: &Path,
    overwrite: bool,
) -> Result<KeygenOutput, S3nomiError> {
    if !overwrite && std::fs::symlink_metadata(out_path).is_ok() {
        return Err(S3nomiError::already_exists(format!(
            "Refusing to overwrite existing signing key file '{}' (pass --overwrite to replace)",
            scrub(&out_path.display().to_string())
        )));
    }
    let mut ed_seed = Zeroizing::new([0u8; ED25519_PUBKEY_LEN]);
    aws_lc_rs::rand::fill(&mut ed_seed[..]).map_err(|_| {
        S3nomiError::internal("CSPRNG failure generating Ed25519 release root seed")
    })?;
    let ed_pair = Ed25519KeyPair::from_seed_unchecked(&ed_seed[..])
        .map_err(|_| S3nomiError::internal("Failed deriving Ed25519 keypair from CSPRNG seed"))?;
    let mut ed_pk = [0u8; ED25519_PUBKEY_LEN];
    ed_pk.copy_from_slice(ed_pair.public_key().as_ref());

    let (ml_pk_obj, ml_sk_obj) = ml_dsa_65::KG::try_keygen().map_err(|e| {
        S3nomiError::internal(format!("Failed generating ML-DSA-65 release keypair: {e}"))
    })?;
    let ml_pk = ml_pk_obj.into_bytes();
    let ml_sk = Zeroizing::new(ml_sk_obj.into_bytes());

    let root = ReleaseRootPubkey {
        ed25519_pubkey: ed_pk,
        ml_dsa_65_pubkey: ml_pk,
    };
    root.validate()
        .map_err(|e| S3nomiError::internal(format!("Generated root pubkey invalid: {e}")))?;

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let verified_parent = ensure_safe_non_symlink_dir(parent)?;

    let key_doc = SigningKeyJson {
        schema: SIGNING_KEY_SCHEMA_V1.to_string(),
        ed25519_seed_hex: hex::encode(&ed_seed[..]),
        ed25519_pubkey_hex: root.ed25519_pubkey_hex(),
        ml_dsa_65_sk_hex: hex::encode(&ml_sk[..]),
        ml_dsa_65_pubkey_hex: root.ml_dsa_65_pubkey_hex(),
        composite_blake3_hex: root.composite_blake3_hex(),
        autonomi_pointer_address_hex: root.autonomi_pointer_address_hex(),
    };
    let json_bytes = Zeroizing::new(
        serde_json::to_vec_pretty(&key_doc)
            .map_err(|e| S3nomiError::internal(format!("Failed serializing signing key: {e}")))?,
    );
    crate::auth::write_atomic_private_file_with_overwrite(
        &verified_parent,
        out_path,
        &json_bytes,
        overwrite,
    )?;

    Ok(KeygenOutput {
        key_file: scrub(&out_path.display().to_string()),
        ed25519_pubkey_hex: root.ed25519_pubkey_hex(),
        ml_dsa_65_pubkey_blake3_hex: root.ml_dsa_65_pubkey_blake3_hex(),
        composite_blake3_hex: root.composite_blake3_hex(),
        autonomi_pointer_address_hex: root.autonomi_pointer_address_hex(),
        binary_fingerprint: three_word_fingerprint(&root.composite_blake3_bytes()),
    })
}

struct ReleaseSigningKeyBundle {
    ed_seed: Zeroizing<[u8; 32]>,
    ml_sk: Zeroizing<[u8; ML_DSA_65_PRIVKEY_LEN]>,
    root: ReleaseRootPubkey,
}

fn load_signing_keys(
    signing_key_file: Option<&Path>,
    signing_key_stdin: bool,
) -> Result<ReleaseSigningKeyBundle, S3nomiError> {
    let raw_json = if signing_key_stdin {
        let mut buf = Zeroizing::new(Vec::new());
        std::io::stdin()
            .lock()
            .read_to_end(&mut buf)
            .map_err(|e| S3nomiError::internal(format!("Failed reading signing key stdin: {e}")))?;
        buf
    } else if let Some(path) = signing_key_file {
        Zeroizing::new(read_verified_bytes(path, 256 * 1024)?)
    } else {
        return Err(S3nomiError::missing_vault_key(
            "Pass --signing-key-file <path> or --signing-key-stdin to sign a release",
        ));
    };

    let parsed: SigningKeyJson = serde_json::from_slice(&raw_json).map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Malformed signing key JSON: {e}"))
    })?;
    if parsed.schema != SIGNING_KEY_SCHEMA_V1 {
        return Err(S3nomiError::update_signature_invalid(format!(
            "Unsupported signing key schema '{}'",
            scrub(&parsed.schema)
        )));
    }
    let ed_seed = Zeroizing::new(decode_hex_fixed::<32>(
        &parsed.ed25519_seed_hex,
        "ed25519_seed_hex",
    )?);
    let ml_sk = Zeroizing::new(decode_hex_fixed::<ML_DSA_65_PRIVKEY_LEN>(
        &parsed.ml_dsa_65_sk_hex,
        "ml_dsa_65_sk_hex",
    )?);
    let ed_pk =
        decode_hex_fixed::<ED25519_PUBKEY_LEN>(&parsed.ed25519_pubkey_hex, "ed25519_pubkey_hex")?;
    let ml_pk = decode_hex_fixed::<ML_DSA_65_PUBKEY_LEN>(
        &parsed.ml_dsa_65_pubkey_hex,
        "ml_dsa_65_pubkey_hex",
    )?;
    let root = ReleaseRootPubkey {
        ed25519_pubkey: ed_pk,
        ml_dsa_65_pubkey: ml_pk,
    };
    root.validate().map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Invalid signing public keys: {e}"))
    })?;
    let ed_pair = Ed25519KeyPair::from_seed_unchecked(&ed_seed[..])
        .map_err(|_| S3nomiError::update_signature_invalid("Invalid Ed25519 signing seed"))?;
    if ed_pair.public_key().as_ref() != ed_pk {
        return Err(S3nomiError::update_signature_invalid(
            "Signing key JSON ed25519_seed_hex does not match ed25519_pubkey_hex",
        ));
    }
    Ok(ReleaseSigningKeyBundle {
        ed_seed,
        ml_sk,
        root,
    })
}

fn infer_target_key_from_archive_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let is_archive =
        lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".zip");
    let is_appimage = lower.ends_with(".appimage");
    let is_exe = lower.ends_with(".exe");
    let is_dmg = lower.ends_with(".dmg");
    let is_apk = lower.ends_with(".apk");
    if !(is_archive || is_appimage || is_exe || is_dmg || is_apk) {
        return None;
    }
    if lower.contains("s3nomi-cli") {
        if !is_archive {
            return None;
        }
        if lower.contains("linux") {
            Some("s3nomi-cli-linux-x86_64")
        } else if lower.contains("macos") || lower.contains("darwin") {
            Some("s3nomi-cli-macos-universal")
        } else if lower.contains("windows") || lower.contains("win64") {
            Some("s3nomi-cli-windows-x86_64")
        } else {
            None
        }
    } else if lower.contains("linux") {
        if is_appimage || is_archive {
            Some("linux-x86_64")
        } else {
            None
        }
    } else if lower.contains("macos") || lower.contains("darwin") {
        if is_dmg || is_archive {
            Some("macos-universal")
        } else {
            None
        }
    } else if lower.contains("windows") || lower.contains("win64") {
        if is_exe || is_archive {
            Some("windows-x86_64")
        } else {
            None
        }
    } else if lower.contains("android") {
        if is_apk || is_archive {
            if lower.contains("armv7") || lower.contains("armeabi-v7a") {
                Some("android-armv7")
            } else if lower.contains("x86_64") {
                Some("android-x86_64")
            } else {
                Some("android-arm64")
            }
        } else {
            None
        }
    } else {
        None
    }
}

fn is_universal_android_apk_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("s3nomi-app-")
        && lower.ends_with("-android-universal.apk")
        && lower.len() > "s3nomi-app--android-universal.apk".len()
}

fn collect_targets_from_artifacts_dir(
    dir: &Path,
) -> Result<BTreeMap<String, ReleaseTargetEntry>, S3nomiError> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed reading artifacts dir '{}': {e}",
            dir.display()
        ))
    })?;
    let mut paths: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            S3nomiError::filesystem_security(format!("Failed reading artifact entry: {e}"))
        })?;
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        };
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        paths.push((fname.to_string(), path));
    }
    paths.sort_by(|a, b| a.0.cmp(&b.0));

    let mut targets: BTreeMap<String, ReleaseTargetEntry> = BTreeMap::new();
    let mut universal_android_entry: Option<ReleaseTargetEntry> = None;
    for (fname, path) in paths {
        if let Some(tkey) = infer_target_key_from_archive_name(&fname) {
            if let Some(existing) = targets.get(tkey) {
                return Err(S3nomiError::update_signature_invalid(format!(
                    "Duplicate release artifacts for target '{tkey}': '{}' and '{}'",
                    existing.filename, fname
                )));
            }
            let is_universal_apk = is_universal_android_apk_filename(&fname);
            if is_universal_apk {
                if let Some(ref prev_uni) = universal_android_entry {
                    return Err(S3nomiError::update_signature_invalid(format!(
                        "Duplicate universal Android APK artifacts: '{}' and '{}'",
                        prev_uni.filename, fname
                    )));
                }
            }
            let (size, sha256, b3) = hash_verified_file(&path, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
            let b3_hex = hex::encode(b3);
            let lower = fname.to_ascii_lowercase();
            let (inner_binary_rel_path, inner_binary_blake3) = if tkey.starts_with("s3nomi-cli-") {
                let inspected = inspect_release_archive_inner_binary(&path, &fname, None)?;
                (Some(inspected.rel_path), Some(inspected.blake3_hex))
            } else if lower.ends_with(".appimage") || lower.ends_with(".exe") {
                (Some(fname.clone()), Some(b3_hex.clone()))
            } else {
                (None, None)
            };
            let entry = ReleaseTargetEntry {
                filename: fname,
                sha256,
                blake3: b3_hex,
                size,
                inner_binary_rel_path,
                inner_binary_blake3,
            };
            if is_universal_apk {
                universal_android_entry = Some(entry.clone());
            }
            targets.insert(tkey.to_string(), entry);
        }
    }
    if let Some(uni_entry) = universal_android_entry {
        for abi_key in ["android-armv7", "android-x86_64"] {
            targets
                .entry(abi_key.to_string())
                .or_insert_with(|| uni_entry.clone());
        }
    }
    Ok(targets)
}

fn build_deduplicated_sha256sums_body(
    manifest_bytes: &[u8],
    targets: &BTreeMap<String, ReleaseTargetEntry>,
    extra_sha_filenames: &[(String, String)],
) -> String {
    let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let manifest_sha = hex::encode(Sha256::digest(manifest_bytes));
    seen_pairs.insert((manifest_sha, "release-manifest.v1.json".to_string()));
    for entry in targets.values() {
        seen_pairs.insert((entry.sha256.clone(), entry.filename.clone()));
    }
    for (sha, filename) in extra_sha_filenames {
        seen_pairs.insert((sha.clone(), filename.clone()));
    }
    let mut sums_lines: Vec<String> = seen_pairs
        .into_iter()
        .map(|(sha, filename)| format!("{sha}  {filename}"))
        .collect();
    sums_lines.sort();
    format!("{}\n", sums_lines.join("\n"))
}

fn parse_target_spec(spec: &str) -> Result<(String, ReleaseTargetEntry, PathBuf), S3nomiError> {
    let (target_key, rhs) = spec.split_once('=').ok_or_else(|| {
        S3nomiError::update_signature_invalid(format!(
            "Invalid --target spec '{spec}': expected <target_key>=<file_path>[@<inner_rel>:<inner_bin>]"
        ))
    })?;
    let clean_key = target_key.trim().to_string();
    let (archive_path_str, inner_pair) = match rhs.split_once('@') {
        Some((arch, inner)) => {
            let (inner_rel, inner_bin) = inner.split_once(':').ok_or_else(|| {
                S3nomiError::update_signature_invalid(format!(
                    "Invalid @inner spec in --target '{spec}': expected @<inner_rel_path>:<inner_bin_path>"
                ))
            })?;
            (arch.trim(), Some((inner_rel.trim(), inner_bin.trim())))
        }
        None => (rhs.trim(), None),
    };
    let archive_path = PathBuf::from(archive_path_str);
    let filename = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| S3nomiError::filesystem_security("Target archive path missing filename"))?
        .to_string();

    let (size, sha256, b3) = hash_verified_file(&archive_path, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
    let (inner_binary_rel_path, inner_binary_blake3) = match inner_pair {
        Some((rel, bin_path)) => {
            let (_, _, inner_b3) =
                hash_verified_file(Path::new(bin_path), MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
            (Some(rel.to_string()), Some(hex::encode(inner_b3)))
        }
        None => (None, None),
    };

    Ok((
        clean_key,
        ReleaseTargetEntry {
            filename,
            sha256,
            blake3: hex::encode(b3),
            size,
            inner_binary_rel_path,
            inner_binary_blake3,
        },
        archive_path,
    ))
}

fn format_rust_byte_array(bytes: &[u8], indent: &str) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(16) {
        out.push_str(indent);
        for (idx, b) in chunk.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(&format!("0x{b:02x},"));
        }
        out.push('\n');
    }
    out
}

fn format_rust_release_root_pubkey(root: &ReleaseRootPubkey) -> String {
    format!(
        "pub const RELEASE_ROOT_PUBKEY: ReleaseRootPubkey = ReleaseRootPubkey {{\n    ed25519_pubkey: [\n{}    ],\n    ml_dsa_65_pubkey: [\n{}    ],\n}};",
        format_rust_byte_array(&root.ed25519_pubkey, "        "),
        format_rust_byte_array(&root.ml_dsa_65_pubkey, "        "),
    )
}

fn verify_embedded_root_matches(root: &ReleaseRootPubkey) -> Result<(), S3nomiError> {
    let ed_matches = root.ed25519_pubkey == RELEASE_ROOT_PUBKEY.ed25519_pubkey;
    let ml_matches = root.ml_dsa_65_pubkey == RELEASE_ROOT_PUBKEY.ml_dsa_65_pubkey;
    if ed_matches && ml_matches {
        return Ok(());
    }
    Err(S3nomiError::update_signature_invalid(format!(
        "Signing key root pubkey does NOT match compiled s3nomi_loader_verify::RELEASE_ROOT_PUBKEY (ed25519_match={ed_matches}, ml_dsa_65_match={ml_matches}; key composite={}, embedded composite={})",
        root.composite_blake3_hex(),
        RELEASE_ROOT_PUBKEY.composite_blake3_hex(),
    )))
}

fn normalize_release_version(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
    {
        if rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
            return rest;
        }
    }
    trimmed
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_sign_release(
    args: &GlobalArgs,
    keygen: Option<&Path>,
    verify_embedded_root: bool,
    print_rust_pubkey: bool,
    version: Option<&str>,
    monotonic_seq: Option<u64>,
    min_allowed_seq: Option<u64>,
    issued_at: Option<u64>,
    expires_at: Option<u64>,
    expires_in_days: Option<u64>,
    artifacts_dir: Option<&Path>,
    targets_specs: &[String],
    web_assets_manifest: Option<&Path>,
    shared_libs: &[PathBuf],
    signing_key_file: Option<&Path>,
    signing_key_stdin: bool,
    out_dir: &Path,
    overwrite: bool,
) -> Result<(), S3nomiError> {
    if let Some(keygen_path) = keygen {
        let out = generate_signing_keypair_to_file(keygen_path, overwrite)?;
        if args.json {
            print_json(&out).map_err(S3nomiError::internal)?;
        } else {
            println!(
                "Generated 2-of-2 Ed25519 + ML-DSA-65 signing key: {}",
                out.key_file
            );
            println!("  Ed25519 pubkey:       {}", out.ed25519_pubkey_hex);
            println!(
                "  ML-DSA-65 BLAKE3:     {}",
                out.ml_dsa_65_pubkey_blake3_hex
            );
            println!("  Composite BLAKE3:     {}", out.composite_blake3_hex);
            println!(
                "  Autonomi Pointer:     {}",
                out.autonomi_pointer_address_hex
            );
            println!("  Visual Fingerprint:   {}", out.binary_fingerprint);
        }
        return Ok(());
    }

    let ReleaseSigningKeyBundle {
        ed_seed,
        ml_sk,
        root,
    } = load_signing_keys(signing_key_file, signing_key_stdin)?;

    if verify_embedded_root {
        verify_embedded_root_matches(&root)?;
    }

    let wants_sign = version.is_some() || monotonic_seq.is_some();
    if (verify_embedded_root || print_rust_pubkey) && !wants_sign {
        let rust_literal = print_rust_pubkey.then(|| format_rust_release_root_pubkey(&root));
        if args.json {
            let out = VerifyEmbeddedRootOutput {
                embedded_root_matches: verify_embedded_root
                    || (root.ed25519_pubkey == RELEASE_ROOT_PUBKEY.ed25519_pubkey
                        && root.ml_dsa_65_pubkey == RELEASE_ROOT_PUBKEY.ml_dsa_65_pubkey),
                ed25519_pubkey_hex: root.ed25519_pubkey_hex(),
                ml_dsa_65_pubkey_blake3_hex: root.ml_dsa_65_pubkey_blake3_hex(),
                composite_blake3_hex: root.composite_blake3_hex(),
                autonomi_pointer_address_hex: root.autonomi_pointer_address_hex(),
                binary_fingerprint: three_word_fingerprint(&root.composite_blake3_bytes()),
                rust_pubkey_literal: rust_literal,
            };
            print_json(&out).map_err(S3nomiError::internal)?;
        } else {
            if verify_embedded_root {
                println!(
                    "EMBEDDED ROOT OK: signing key matches compiled s3nomi_loader_verify::RELEASE_ROOT_PUBKEY (composite={}, fingerprint={})",
                    root.composite_blake3_hex(),
                    three_word_fingerprint(&root.composite_blake3_bytes())
                );
            }
            if let Some(literal) = rust_literal {
                println!("{literal}");
            }
        }
        return Ok(());
    }

    let version_str = version
        .map(normalize_release_version)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| S3nomiError::update_signature_invalid("--version is required"))?;
    let seq = monotonic_seq
        .ok_or_else(|| S3nomiError::update_signature_invalid("--monotonic-seq is required"))?;
    let min_seq = min_allowed_seq.unwrap_or(1);

    let now_unix = (now_unix_millis().max(0) as u64) / 1_000;
    let eff_issued = issued_at.unwrap_or(now_unix);
    let eff_expires = expires_at
        .unwrap_or_else(|| eff_issued.saturating_add(expires_in_days.unwrap_or(60) * 86_400));

    let mut targets: BTreeMap<String, ReleaseTargetEntry> = if let Some(dir) = artifacts_dir {
        collect_targets_from_artifacts_dir(dir)?
    } else {
        BTreeMap::new()
    };

    for spec in targets_specs {
        let (tkey, entry, _) = parse_target_spec(spec)?;
        targets.insert(tkey, entry);
    }

    let web_assets = if let Some(wa_path) = web_assets_manifest {
        let raw = read_verified_bytes(wa_path, MAX_WEB_ASSETS_MANIFEST_JSON_BYTES as u64)?;
        let parsed: WebAssetsManifestFile = serde_json::from_slice(&raw).map_err(|e| {
            S3nomiError::update_signature_invalid(format!(
                "Malformed web-assets-manifest '{}': {e}",
                wa_path.display()
            ))
        })?;
        if parsed.schema != WEB_ASSETS_SCHEMA_V1 {
            return Err(S3nomiError::update_signature_invalid(format!(
                "Unsupported web-assets-manifest schema '{}'",
                scrub(&parsed.schema)
            )));
        }
        Some(parsed.assets)
    } else {
        None
    };

    let web_asset_count = web_assets.as_ref().map(|m| m.len()).unwrap_or(0);
    let unsigned = UnsignedReleaseManifestV1 {
        schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
        version: version_str.to_string(),
        monotonic_seq: seq,
        min_allowed_seq: min_seq,
        issued_at_unix: eff_issued,
        expires_at_unix: eff_expires,
        targets: targets.clone(),
        web_assets,
    };

    let (signed, manifest_bytes, manifest_b3) =
        sign_release_manifest_v1(unsigned, &ed_seed, &ml_sk)?;
    let witness_bytes = mint_autonomi_release_pointer_witness(
        &ml_sk,
        &root.ml_dsa_65_pubkey,
        signed.monotonic_seq,
        manifest_b3,
    )?;

    let verified_out_dir = ensure_safe_non_symlink_dir(out_dir)?;
    let manifest_path = verified_out_dir.join("release-manifest.v1.json");
    let latest_path = verified_out_dir.join("latest.json");
    let sha256sums_path = verified_out_dir.join("SHA256SUMS");
    let witness_path = verified_out_dir.join("autonomi-pointer-witness.bin");

    write_atomic_file_with_mode(&verified_out_dir, &manifest_path, &manifest_bytes, 0o644)?;
    write_atomic_file_with_mode(&verified_out_dir, &latest_path, &manifest_bytes, 0o644)?;
    write_atomic_file_with_mode(&verified_out_dir, &witness_path, &witness_bytes, 0o644)?;

    let mut shared_lib_sig_paths: Vec<String> = Vec::new();
    let mut shared_lib_sha_entries: Vec<(String, String)> = Vec::new();
    let mut seen_shared_lib_names: BTreeSet<String> = BTreeSet::new();
    for lib_path in shared_libs {
        let lib_name = lib_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::filesystem_security(format!(
                    "Invalid --shared-lib filename '{}'",
                    scrub(&lib_path.display().to_string())
                ))
            })?;
        if !seen_shared_lib_names.insert(lib_name.to_string()) {
            return Err(S3nomiError::update_signature_invalid(format!(
                "Duplicate --shared-lib filename '{lib_name}'"
            )));
        }
        let (lib_size, lib_sha, lib_b3) =
            hash_verified_file(lib_path, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
        let detached = sign_detached_library_digest(lib_size, &lib_b3, &ed_seed, &ml_sk)
            .map_err(|e| S3nomiError::update_signature_invalid(e.to_string()))?;
        let sig_json = serde_json::to_vec_pretty(&detached).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing detached lib sig: {e}"))
        })?;
        let sig_path = verified_out_dir.join(format!("{lib_name}.sig"));
        write_atomic_file_with_mode(&verified_out_dir, &sig_path, &sig_json, 0o644)?;
        shared_lib_sha_entries.push((lib_sha, lib_name.to_string()));
        shared_lib_sig_paths.push(scrub(&sig_path.display().to_string()));
    }

    let sums_body = build_deduplicated_sha256sums_body(
        &manifest_bytes,
        &signed.targets,
        &shared_lib_sha_entries,
    );
    write_atomic_file_with_mode(
        &verified_out_dir,
        &sha256sums_path,
        sums_body.as_bytes(),
        0o644,
    )?;

    let out = SignReleaseOutput {
        version: scrub(&signed.version),
        monotonic_seq: signed.monotonic_seq,
        min_allowed_seq: signed.min_allowed_seq,
        manifest_path: scrub(&manifest_path.display().to_string()),
        latest_path: scrub(&latest_path.display().to_string()),
        sha256sums_path: scrub(&sha256sums_path.display().to_string()),
        witness_path: scrub(&witness_path.display().to_string()),
        shared_lib_sig_path: shared_lib_sig_paths.first().cloned(),
        shared_lib_sig_paths,
        manifest_blake3_hex: hex::encode(manifest_b3),
        target_count: signed.targets.len(),
        web_asset_count,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "SIGNED RELEASE v{} (seq={}, targets={}, web_assets={}, manifest_blake3={})",
            out.version,
            out.monotonic_seq,
            out.target_count,
            out.web_asset_count,
            out.manifest_blake3_hex
        );
        println!("  manifest: {}", out.manifest_path);
        println!("  latest:   {}", out.latest_path);
        println!("  sums:     {}", out.sha256sums_path);
        println!("  witness:  {}", out.witness_path);
        for sp in &out.shared_lib_sig_paths {
            println!("  lib.sig:  {sp}");
        }
    }
    Ok(())
}

const KNOWN_FFI_SHARED_LIB_NAMES: &[&str] = &[
    "librust_lib_s3nomi_app.so",
    "rust_lib_s3nomi_app.dll",
    "librust_lib_s3nomi_app.dylib",
];

/// Signs one or more native shared libraries emitting ONLY the canonical `DetachedLibrarySigV1`
/// (`"s3nomi-lib-sig-v1"`) `<filename>.sig` files without writing manifests, checksums, or
/// witness artifacts into the target bundle directory.
pub fn cmd_sign_ffi_lib(
    args: &GlobalArgs,
    shared_libs: &[PathBuf],
    signing_key_file: Option<&Path>,
    signing_key_stdin: bool,
    verify_embedded_root: bool,
    out_dir: Option<&Path>,
) -> Result<(), S3nomiError> {
    if shared_libs.is_empty() {
        return Err(S3nomiError::update_signature_invalid(
            "At least one --shared-lib <LIB_PATH> is required",
        ));
    }

    let ReleaseSigningKeyBundle {
        ed_seed,
        ml_sk,
        root,
    } = load_signing_keys(signing_key_file, signing_key_stdin)?;

    if verify_embedded_root {
        verify_embedded_root_matches(&root)?;
    }

    let explicit_out_dir = match out_dir {
        Some(dir) => Some(ensure_safe_non_symlink_dir(dir)?),
        None => None,
    };

    let mut seen_sig_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut entries: Vec<SignFfiLibEntry> = Vec::with_capacity(shared_libs.len());
    let mut sig_paths: Vec<String> = Vec::with_capacity(shared_libs.len());

    for lib_path in shared_libs {
        let meta = std::fs::symlink_metadata(lib_path).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed inspecting --shared-lib '{}': {e}",
                scrub(&lib_path.display().to_string())
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(S3nomiError::filesystem_security(format!(
                "Refusing non-regular or symlinked --shared-lib '{}'",
                scrub(&lib_path.display().to_string())
            )));
        }
        let lib_name = lib_path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::filesystem_security(format!(
                    "Invalid --shared-lib filename '{}'",
                    scrub(&lib_path.display().to_string())
                ))
            })?;

        let target_dir = match explicit_out_dir {
            Some(ref d) => d.clone(),
            None => {
                let parent = lib_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                ensure_safe_non_symlink_dir(parent)?
            }
        };
        let sig_path = target_dir.join(format!("{lib_name}.sig"));
        if !seen_sig_paths.insert(sig_path.clone()) {
            return Err(S3nomiError::update_signature_invalid(format!(
                "Duplicate detached signature output path '{}'",
                scrub(&sig_path.display().to_string())
            )));
        }

        let (lib_size, _, lib_b3) = hash_verified_file(lib_path, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
        let detached = sign_detached_library_digest(lib_size, &lib_b3, &ed_seed, &ml_sk)
            .map_err(|e| S3nomiError::update_signature_invalid(e.to_string()))?;
        let sig_json = serde_json::to_vec_pretty(&detached).map_err(|e| {
            S3nomiError::internal(format!("Failed serializing detached lib sig: {e}"))
        })?;
        if sig_json.len() > s3nomi_loader_verify::MAX_DETACHED_LIB_SIG_BYTES {
            return Err(S3nomiError::internal(
                "Serialized detached library signature exceeds maximum allowed byte size",
            ));
        }
        verify_detached_library_digest_with_root(lib_size, &lib_b3, &sig_json, &root).map_err(
            |e| {
                S3nomiError::update_signature_invalid(format!(
                    "Self-check failed for emitted detached signature: {e}"
                ))
            },
        )?;
        write_atomic_file_with_mode(&target_dir, &sig_path, &sig_json, 0o644)?;

        let sig_str = scrub(&sig_path.display().to_string());
        sig_paths.push(sig_str.clone());
        entries.push(SignFfiLibEntry {
            lib_path: scrub(&lib_path.display().to_string()),
            sig_path: sig_str,
            size: lib_size,
            blake3_hex: hex::encode(lib_b3),
        });
    }

    let out = SignFfiLibOutput {
        signed_count: entries.len(),
        sig_paths,
        entries,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        for item in &out.entries {
            println!(
                "SIGNED FFI LIB: {} -> {} (size={}, blake3={})",
                item.lib_path, item.sig_path, item.size, item.blake3_hex
            );
        }
    }
    Ok(())
}

pub fn cmd_self_verify(
    args: &GlobalArgs,
    manifest: Option<&str>,
    artifacts_dir: Option<&Path>,
    shared_lib: Option<&Path>,
    shared_lib_sig: Option<&Path>,
    offline: bool,
    require_p2p_witness: bool,
) -> Result<(), S3nomiError> {
    let root = resolve_loader_root_pubkey().map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Compiled root pubkey invalid: {e}"))
    })?;
    root.validate().map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Compiled root pubkey failed check: {e}"))
    })?;

    let binary_fingerprint = three_word_fingerprint(&root.composite_blake3_bytes());
    let detected_manifest: Option<String> =
        if let Some(m) = manifest.map(str::trim).filter(|s| !s.is_empty()) {
            Some(m.to_string())
        } else if Path::new("release-manifest.v1.json").exists() {
            Some("release-manifest.v1.json".to_string())
        } else if Path::new("latest.json").exists() {
            Some("latest.json".to_string())
        } else if let Some(dir) = artifacts_dir {
            let p1 = dir.join("release-manifest.v1.json");
            let p2 = dir.join("latest.json");
            if p1.exists() {
                Some(p1.display().to_string())
            } else if p2.exists() {
                Some(p2.display().to_string())
            } else {
                None
            }
        } else {
            None
        };

    let mut manifest_version = None;
    let mut manifest_seq = None;
    let mut witness_disp = None;
    let mut verified_artifacts = Vec::new();

    if let Some(ref msrc) = detected_manifest {
        let raw = load_manifest_bytes_from_source(msrc)?;
        let now_unix = (now_unix_millis().max(0) as u64) / 1_000;
        let persisted = export_persisted_updater_max_seq();
        let verified =
            verify_release_manifest_bytes_with_root(&raw, &root, persisted, now_unix, false)?;
        manifest_version = Some(scrub(&verified.manifest.version));
        manifest_seq = Some(verified.manifest.monotonic_seq);

        if !offline {
            let verify_target = if msrc.starts_with("https://") || msrc.starts_with("http://") {
                msrc.as_str()
            } else {
                DEFAULT_RELEASE_MANIFEST_URL
            };
            crate::auth::maybe_warn_env_proxy_for_target(args, verify_target);
            if privacy_proxy_read_for_endpoint(Some(verify_target)) {
                if require_p2p_witness {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Cannot check required P2P witness while --proxy suppresses UDP",
                    ));
                }
                witness_disp = Some("skipped_privacy_proxy".to_string());
            } else {
                let bootstrap =
                    OobBootstrapSource::from_endpoint_and_custom_seeds(None, &args.oob_seed)?;
                let addr = root.autonomi_pointer_address_bytes();
                match fetch_live_autonomi_pointer_witness(
                    addr,
                    bootstrap,
                    DEFAULT_WITNESS_QUIC_TIMEOUT,
                    require_p2p_witness,
                ) {
                    UpdateWitnessFetchResult::Pointer(ptr) => {
                        rust_lib_s3nomi_app::updater::verify_autonomi_release_pointer_witness(
                            &ptr,
                            &root,
                            verified.manifest.monotonic_seq,
                            verified.manifest_blake3,
                        )?;
                        witness_disp = Some("verified_p2p".to_string());
                    }
                    UpdateWitnessFetchResult::UnverifiedNoUdp => {
                        if require_p2p_witness {
                            return Err(S3nomiError::out_of_band_udp_blocked(
                                "Autonomi P2P witness unreachable",
                            ));
                        }
                        witness_disp = Some("unverified_no_udp".to_string());
                    }
                    UpdateWitnessFetchResult::Fatal(err) => return Err(err),
                }
            }
        } else if let Some(dir) = artifacts_dir {
            let witness_file = dir.join("autonomi-pointer-witness.bin");
            if witness_file.exists() {
                let ptr_bytes = read_verified_bytes(&witness_file, 64 * 1024)?;
                rust_lib_s3nomi_app::updater::verify_autonomi_release_pointer_witness_bytes(
                    &ptr_bytes,
                    &root,
                    verified.manifest.monotonic_seq,
                    verified.manifest_blake3,
                )?;
                witness_disp = Some("verified_offline_witness_file".to_string());
            }
        }

        let check_dir = artifacts_dir.unwrap_or_else(|| Path::new("."));
        let require_all_targets = artifacts_dir.is_some();
        let mut outer_digest_cache: HashMap<String, (u64, String, String)> = HashMap::new();
        let mut inner_digest_cache: HashMap<(String, String), String> = HashMap::new();

        for (tkey, entry) in &verified.manifest.targets {
            let candidate = check_dir.join(&entry.filename);
            let exists = std::fs::symlink_metadata(&candidate).is_ok();
            if !exists {
                if require_all_targets {
                    return Err(S3nomiError::update_archive_tampered(format!(
                        "Manifested target '{tkey}' archive '{}' is missing from artifacts dir '{}'",
                        scrub(&entry.filename),
                        scrub(&check_dir.display().to_string())
                    )));
                }
                continue;
            }

            let (sz, sha, b3_hex) = match outer_digest_cache.get(&entry.filename) {
                Some(cached) => cached.clone(),
                None => {
                    let (sz, sha, b3) =
                        hash_verified_file(&candidate, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
                    let tup = (sz, sha, hex::encode(b3));
                    outer_digest_cache.insert(entry.filename.clone(), tup.clone());
                    tup
                }
            };

            if sz != entry.size
                || verify_slices_are_equal(sha.as_bytes(), entry.sha256.as_bytes()).is_err()
                || verify_slices_are_equal(b3_hex.as_bytes(), entry.blake3.as_bytes()).is_err()
            {
                return Err(S3nomiError::update_archive_tampered(format!(
                    "Target '{tkey}' file '{}' failed digest verification against signed manifest",
                    scrub(&candidate.display().to_string())
                )));
            }

            match (
                entry.inner_binary_rel_path.as_deref(),
                entry.inner_binary_blake3.as_deref(),
            ) {
                (Some(expected_rel), Some(expected_inner_b3)) => {
                    let lower = entry.filename.to_ascii_lowercase();
                    if lower.ends_with(".tar.gz")
                        || lower.ends_with(".tgz")
                        || lower.ends_with(".zip")
                    {
                        let cache_key = (entry.filename.clone(), expected_rel.to_string());
                        let actual_inner_b3 = match inner_digest_cache.get(&cache_key) {
                            Some(cached) => cached.clone(),
                            None => {
                                let inspected = inspect_release_archive_inner_binary(
                                    &candidate,
                                    &entry.filename,
                                    Some(expected_rel),
                                )?;
                                inner_digest_cache.insert(cache_key, inspected.blake3_hex.clone());
                                inspected.blake3_hex
                            }
                        };
                        if verify_slices_are_equal(
                            actual_inner_b3.as_bytes(),
                            expected_inner_b3.as_bytes(),
                        )
                        .is_err()
                        {
                            return Err(S3nomiError::update_archive_tampered(format!(
                                "Target '{tkey}' inner binary '{expected_rel}' inside '{}' failed BLAKE3 verification",
                                scrub(&entry.filename)
                            )));
                        }
                    } else if (lower.ends_with(".appimage")
                        || lower.ends_with(".exe")
                        || lower.ends_with(".apk"))
                        && (expected_rel != entry.filename
                            || verify_slices_are_equal(
                                b3_hex.as_bytes(),
                                expected_inner_b3.as_bytes(),
                            )
                            .is_err())
                    {
                        return Err(S3nomiError::update_archive_tampered(format!(
                            "Target '{tkey}' standalone inner_binary metadata does not match '{}'",
                            scrub(&entry.filename)
                        )));
                    }
                }
                (None, None) => {}
                _ => {
                    return Err(S3nomiError::update_archive_tampered(format!(
                        "Target '{tkey}' must pair inner_binary_rel_path with inner_binary_blake3"
                    )));
                }
            }

            verified_artifacts.push(format!("{}:{}", scrub(tkey), scrub(&entry.filename)));
        }
    }

    let mut lib_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    match (shared_lib, shared_lib_sig) {
        (Some(so), Some(sig)) => lib_pairs.push((so.to_path_buf(), sig.to_path_buf())),
        (Some(so), None) => {
            let candidate = PathBuf::from(format!("{}.sig", so.display()));
            if std::fs::symlink_metadata(&candidate).is_err() {
                return Err(S3nomiError::update_signature_invalid(format!(
                    "Missing detached signature file '{}' for --shared-lib '{}'",
                    scrub(&candidate.display().to_string()),
                    scrub(&so.display().to_string())
                )));
            }
            lib_pairs.push((so.to_path_buf(), candidate));
        }
        (None, Some(_)) => {
            return Err(S3nomiError::update_signature_invalid(
                "--shared-lib-sig requires --shared-lib",
            ));
        }
        (None, None) => {
            let dir = artifacts_dir.unwrap_or_else(|| Path::new("."));
            let strict_dir = artifacts_dir.is_some();
            for lib_name in KNOWN_FFI_SHARED_LIB_NAMES {
                let lib_path = dir.join(lib_name);
                let sig_path = dir.join(format!("{lib_name}.sig"));
                let has_lib = std::fs::symlink_metadata(&lib_path).is_ok();
                let has_sig = std::fs::symlink_metadata(&sig_path).is_ok();
                match (has_lib, has_sig) {
                    (true, true) => lib_pairs.push((lib_path, sig_path)),
                    (false, true) => {
                        return Err(S3nomiError::update_signature_invalid(format!(
                            "Orphan detached signature '{}' without corresponding shared library '{lib_name}'",
                            scrub(&sig_path.display().to_string())
                        )));
                    }
                    (true, false) if strict_dir => {
                        return Err(S3nomiError::update_signature_invalid(format!(
                            "Missing detached signature file '{}' for shared library '{lib_name}' in artifacts dir",
                            scrub(&sig_path.display().to_string())
                        )));
                    }
                    _ => {}
                }
            }
        }
    }

    let mut shared_libs_verified: Vec<String> = Vec::with_capacity(lib_pairs.len());
    for (so_p, sig_p) in lib_pairs {
        let (so_size, _, so_b3) = hash_verified_file(&so_p, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
        let sig_bytes = read_verified_bytes(&sig_p, MAX_DETACHED_SIG_READ_BYTES)?;
        verify_detached_library_digest_with_root(so_size, &so_b3, &sig_bytes, &root).map_err(
            |e| {
                S3nomiError::update_signature_invalid(format!(
                    "Detached shared library signature verification failed for '{}': {e}",
                    scrub(&so_p.display().to_string())
                ))
            },
        )?;
        shared_libs_verified.push(scrub(&so_p.display().to_string()));
    }
    let shared_lib_verified = shared_libs_verified.first().cloned();

    let out = SelfVerifyOutput {
        compiled_version: COMPILED_APP_VERSION.to_string(),
        compiled_monotonic_seq: COMPILED_MONOTONIC_SEQ,
        ed25519_pubkey_hex: root.ed25519_pubkey_hex(),
        ml_dsa_65_pubkey_blake3_hex: root.ml_dsa_65_pubkey_blake3_hex(),
        root_composite_blake3_hex: root.composite_blake3_hex(),
        autonomi_pointer_address_hex: root.autonomi_pointer_address_hex(),
        binary_fingerprint,
        manifest_verified: detected_manifest.as_deref().map(scrub),
        manifest_version,
        manifest_monotonic_seq: manifest_seq,
        witness_disposition: witness_disp,
        verified_artifacts,
        shared_lib_verified,
        shared_libs_verified,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "s3nomi Self-Verify: v{} (seq={}) | fingerprint={}",
            out.compiled_version, out.compiled_monotonic_seq, out.binary_fingerprint
        );
        println!("  Ed25519 root:         {}", out.ed25519_pubkey_hex);
        println!(
            "  ML-DSA-65 BLAKE3:     {}",
            out.ml_dsa_65_pubkey_blake3_hex
        );
        println!("  Composite root B3:    {}", out.root_composite_blake3_hex);
        println!(
            "  Autonomi Pointer:     {}",
            out.autonomi_pointer_address_hex
        );
        if let Some(ref m) = out.manifest_verified {
            println!(
                "  Manifest verified:    {} (v{}, seq={}, witness={})",
                m,
                out.manifest_version.as_deref().unwrap_or("-"),
                out.manifest_monotonic_seq.unwrap_or(0),
                out.witness_disposition.as_deref().unwrap_or("offline")
            );
        }
        if !out.verified_artifacts.is_empty() {
            println!(
                "  Verified artifacts:   {}",
                out.verified_artifacts.join(", ")
            );
        }
        for so in &out.shared_libs_verified {
            println!("  Detached .so.sig OK:  {so}");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct UpdateCommandOptions<'a> {
    pub manifest: Option<&'a str>,
    pub staging_dir: Option<&'a Path>,
    pub target_override: Option<&'a str>,
    pub archive_url_override: Option<&'a str>,
    pub require_p2p_witness: bool,
    pub check_only: bool,
    pub apply: bool,
    pub install_target: Option<&'a Path>,
    pub yes: bool,
}

pub fn cmd_update(
    args: &GlobalArgs,
    opts: UpdateCommandOptions<'_>,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let UpdateCommandOptions {
        manifest,
        staging_dir,
        target_override,
        archive_url_override,
        require_p2p_witness,
        check_only,
        apply,
        install_target,
        yes,
    } = opts;
    if check_only && apply {
        return Err(S3nomiError::internal(
            "--check-only and --apply cannot be combined",
        ));
    }
    let root = resolve_loader_root_pubkey().map_err(|e| {
        S3nomiError::update_signature_invalid(format!("Compiled root pubkey invalid: {e}"))
    })?;
    let manifest_src = manifest
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_RELEASE_MANIFEST_URL);

    let now_unix = (now_unix_millis().max(0) as u64) / 1_000;
    let persisted_seq = export_persisted_updater_max_seq();
    let is_local_manifest =
        !(manifest_src.starts_with("https://") || manifest_src.starts_with("http://"));
    let update_target = if is_local_manifest {
        DEFAULT_RELEASE_MANIFEST_URL
    } else {
        manifest_src
    };
    crate::auth::maybe_warn_env_proxy_for_target(args, update_target);
    let privacy_proxy = privacy_proxy_read_for_endpoint(Some(update_target));

    let outcome = if is_local_manifest {
        let raw = read_verified_bytes(
            Path::new(manifest_src),
            MAX_RELEASE_MANIFEST_JSON_BYTES as u64,
        )?;
        let verified =
            verify_release_manifest_bytes_with_root(&raw, &root, persisted_seq, now_unix, false)?;
        let witness_disposition = if privacy_proxy {
            if require_p2p_witness {
                return Err(S3nomiError::out_of_band_udp_blocked(
                    "--require-p2p-witness cannot be satisfied while privacy proxy mode (--proxy / S3NOMI_PROXY) suppresses direct QUIC UDP",
                ));
            }
            WitnessDisposition::SkippedPrivacyProxy
        } else {
            let witness_sibling = Path::new(manifest_src)
                .parent()
                .map(|p| p.join("autonomi-pointer-witness.bin"));
            if let Some(ref wp) = witness_sibling.filter(|p| p.exists()) {
                let wbytes = read_verified_bytes(wp, 64 * 1024)?;
                rust_lib_s3nomi_app::updater::verify_autonomi_release_pointer_witness_bytes(
                    &wbytes,
                    &root,
                    verified.manifest.monotonic_seq,
                    verified.manifest_blake3,
                )?;
                WitnessDisposition::VerifiedP2p
            } else if require_p2p_witness {
                return Err(S3nomiError::out_of_band_udp_blocked(
                    "Local manifest missing sibling autonomi-pointer-witness.bin for --require-p2p-witness",
                ));
            } else {
                WitnessDisposition::UnverifiedNoUdp
            }
        };
        let tkey = target_override
            .map(str::to_string)
            .unwrap_or_else(|| format!("s3nomi-cli-{}", current_platform_target_key()));
        let target_entry = verified.manifest.targets.get(&tkey).cloned();
        rust_lib_s3nomi_app::updater::UpdateCheckOutcome {
            verified,
            witness_disposition,
            target_key: tkey,
            target_entry,
        }
    } else {
        let (_parsed, origin) =
            rust_lib_s3nomi_app::updater::validate_manifest_fetch_url(manifest_src)?;
        let bootstrap =
            OobBootstrapSource::from_endpoint_and_custom_seeds(Some(&origin), &args.oob_seed)?;
        let mut checked = check_for_app_updates_with_transport(
            manifest_src,
            &root,
            persisted_seq,
            now_unix,
            privacy_proxy,
            require_p2p_witness,
            |u| fetch_release_manifest_bytes_from_url(u, Duration::from_secs(30), None),
            |addr| {
                fetch_live_autonomi_pointer_witness(
                    addr,
                    bootstrap,
                    DEFAULT_WITNESS_QUIC_TIMEOUT,
                    require_p2p_witness,
                )
            },
        )?;
        let tkey = target_override
            .map(str::to_string)
            .unwrap_or_else(|| format!("s3nomi-cli-{}", current_platform_target_key()));
        checked.target_entry = checked.verified.manifest.targets.get(&tkey).cloned();
        checked.target_key = tkey;
        checked
    };

    restore_persisted_updater_max_seq(outcome.verified.next_persisted_max_seen_seq);
    state.save_updater_max_seq()?;

    let mut staged_dir_out = None;
    let mut extracted_dir_out = None;
    let mut inner_binary_out = None;
    let mut applied_binary_out = None;
    let mut renamed_aside_out = None;

    if !check_only && outcome.verified.update_available {
        let target_entry = outcome.target_entry.as_ref().ok_or_else(|| {
            S3nomiError::not_found(format!(
                "Signed manifest does not contain CLI target '{}' (never falling back to GUI archive)",
                scrub(&outcome.target_key)
            ))
        })?;

        // Check install-directory writability BEFORE downloading the archive when `--apply` is set (`44.6`).
        if apply {
            let dest_exe = match install_target {
                Some(p) => p.to_path_buf(),
                None => std::env::current_exe().map_err(|e| {
                    S3nomiError::filesystem_security(format!(
                        "Unable to determine current s3nomi-cli binary path: {e}"
                    ))
                })?,
            };
            let dest_dir = dest_exe.parent().ok_or_else(|| {
                S3nomiError::filesystem_security(format!(
                    "Install target '{}' has no parent directory",
                    scrub(&dest_exe.display().to_string())
                ))
            })?;
            let probe_nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let probe_name = format!(".s3nomi-write-probe-{}-{probe_nonce}", std::process::id());
            let probe_path = dest_dir.join(probe_name);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe_path)
            {
                Ok(f) => {
                    drop(f);
                    let _ = std::fs::remove_file(&probe_path);
                }
                Err(e) => {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Install directory '{}' is not writable ({e}); re-run with appropriate permissions or pass --install-target",
                        scrub(&dest_dir.display().to_string())
                    )));
                }
            }
        }

        if !yes {
            eprintln!(
                "Verified update available: v{} (seq={}) for target '{}' [BLAKE3 {}]",
                scrub(&outcome.verified.manifest.version),
                outcome.verified.manifest.monotonic_seq,
                scrub(&outcome.target_key),
                target_entry.blake3
            );
            let confirmed =
                prompt_confirm_tty("Proceed with staging & verifying update archive? [y/N]: ")?;
            if !confirmed {
                return Err(S3nomiError::cancelled());
            }
        }

        let staging_root = match staging_dir {
            Some(d) => d.to_path_buf(),
            None => default_app_updater_staging_dir()?,
        };

        let archive_source = if let Some(u) = archive_url_override {
            u.trim().to_string()
        } else if is_local_manifest {
            let parent = Path::new(manifest_src)
                .parent()
                .unwrap_or_else(|| Path::new("."));
            parent.join(&target_entry.filename).display().to_string()
        } else {
            let parsed = url::Url::parse(manifest_src)
                .map_err(|e| S3nomiError::invalid_endpoint(format!("Invalid manifest URL: {e}")))?;
            parsed
                .join(&target_entry.filename)
                .map_err(|e| {
                    S3nomiError::invalid_endpoint(format!("Failed resolving archive URL: {e}"))
                })?
                .to_string()
        };

        let staged = if archive_source.starts_with("https://")
            || archive_source.starts_with("http://")
        {
            rust_lib_s3nomi_app::updater::validate_manifest_fetch_url(&archive_source)?;
            let (client, is_strict_pq) = build_cli_http_client_for_url(&archive_source)?;
            let resp = client
                .get(&archive_source)
                .timeout(Duration::from_secs(300))
                .send()
                .map_err(|e| {
                    if let Some(sec) = extract_cli_transport_security_error(&e, is_strict_pq) {
                        return sec;
                    }
                    S3nomiError::stream_interrupted(format!(
                        "Failed downloading update archive '{}': {}",
                        scrub_diagnostic_inline(&archive_source),
                        scrub_diagnostic_inline(&e.to_string())
                    ))
                })?;
            let status = resp.status();
            if (300..400).contains(&status.as_u16()) {
                return Err(S3nomiError::invalid_endpoint(
                    "Security error: HTTP redirect forbidden on update archive download",
                ));
            }
            if !status.is_success() {
                return Err(S3nomiError::stream_interrupted(format!(
                    "Update archive download returned HTTP {}",
                    status.as_u16()
                )));
            }
            stage_and_extract_verified_update_from_reader(
                resp,
                &outcome.verified,
                &outcome.target_key,
                &staging_root,
                None,
            )?
        } else {
            let (file, _) =
                open_verified_regular_file_read(&archive_source, MAX_LOCAL_ARTIFACT_HASH_BYTES)?;
            stage_and_extract_verified_update_from_reader(
                file,
                &outcome.verified,
                &outcome.target_key,
                &staging_root,
                None,
            )?
        };

        staged_dir_out = Some(scrub(&staged.staging_dir.display().to_string()));
        extracted_dir_out = Some(scrub(&staged.extracted_dir.display().to_string()));
        inner_binary_out = staged
            .inner_binary_path
            .as_ref()
            .map(|p| scrub(&p.display().to_string()));

        if apply {
            let staged_bin = staged.inner_binary_path.as_ref().ok_or_else(|| {
                S3nomiError::update_archive_tampered(
                    "Cannot --apply update: verified archive did not declare an inner_binary_blake3 executable",
                )
            })?;
            let live_target = match install_target {
                Some(t) => t.to_path_buf(),
                None => std::env::current_exe().map_err(|e| {
                    S3nomiError::filesystem_security(format!(
                        "Failed resolving running CLI executable path for --apply: {e}"
                    ))
                })?,
            };
            let old_aside = apply_staged_cli_binary_swap(staged_bin, &live_target)?;
            applied_binary_out = Some(scrub(&live_target.display().to_string()));
            renamed_aside_out = old_aside.map(|p| scrub(&p.display().to_string()));
        }
    }

    let out = UpdateOutput {
        compiled_version: COMPILED_APP_VERSION.to_string(),
        compiled_monotonic_seq: COMPILED_MONOTONIC_SEQ,
        latest_version: scrub(&outcome.verified.manifest.version),
        latest_monotonic_seq: outcome.verified.manifest.monotonic_seq,
        update_available: outcome.verified.update_available,
        current_epoch_revoked: outcome.verified.current_epoch_revoked,
        witness_disposition: witness_label(outcome.witness_disposition).to_string(),
        target_key: scrub(&outcome.target_key),
        target_filename: outcome.target_entry.as_ref().map(|t| scrub(&t.filename)),
        target_blake3_hex: outcome.target_entry.as_ref().map(|t| t.blake3.clone()),
        staged_dir: staged_dir_out,
        extracted_dir: extracted_dir_out,
        inner_binary_path: inner_binary_out,
        applied_binary_path: applied_binary_out,
        renamed_aside_old_binary_path: renamed_aside_out,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "Update check: current=v{} (seq={}), latest=v{} (seq={}), available={}, witness={}",
            out.compiled_version,
            out.compiled_monotonic_seq,
            out.latest_version,
            out.latest_monotonic_seq,
            out.update_available,
            out.witness_disposition
        );
        if out.current_epoch_revoked {
            eprintln!("WARNING: Current compiled monotonic_seq is below manifest min_allowed_seq — upgrade immediately!");
        }
        if let Some(ref sd) = out.staged_dir {
            println!("Staged verified update: {sd}");
        }
        if let Some(ref ed) = out.extracted_dir {
            println!("Extracted verified bundle: {ed}");
        }
        if let Some(ref bin) = out.inner_binary_path {
            println!("Verified inner binary: {bin}");
        }
        if let Some(ref applied) = out.applied_binary_path {
            println!("Applied binary swap: {applied}");
        }
        println!("Codeberg mirror: {CODEBERG_RELEASES_MIRROR_URL}");
    }
    Ok(())
}

/// Replaces `live_target` with a verified `staged_binary` via same-directory rename-aside
/// (`<filename>.s3nomi-old.<pid>`), preventing Windows `ERROR_SHARING_VIOLATION` when upgrading
/// a live running `s3nomi-cli.exe` binary (`42.1.4`).
pub fn apply_staged_cli_binary_swap(
    staged_binary: &Path,
    live_target: &Path,
) -> Result<Option<PathBuf>, S3nomiError> {
    rust_lib_s3nomi_app::updater::install_verified_binary_with_rename_aside(
        staged_binary,
        live_target,
    )
}

#[cfg(test)]
mod release_target_inference_tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_cli_release_targets_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn maps_app_and_cli_release_artifact_names_to_canonical_target_keys() {
        let cases = [
            ("s3nomi-app-1.0.0-linux-x86_64.AppImage", "linux-x86_64"),
            ("s3nomi-app-1.0.0-LINUX-x86_64.appimage", "linux-x86_64"),
            ("s3nomi-app-1.0.0-windows-x86_64.exe", "windows-x86_64"),
            ("S3NOMI-APP-1.0.0-WIN64.EXE", "windows-x86_64"),
            ("s3nomi-app-1.0.0-macos-universal.dmg", "macos-universal"),
            ("s3nomi-app-1.0.0-darwin-arm64.DMG", "macos-universal"),
            ("s3nomi-app-1.0.0-android-universal.apk", "android-arm64"),
            ("s3nomi-app-1.0.0-ANDROID.APK", "android-arm64"),
            (
                "s3nomi-cli-1.0.0-linux-x86_64.tar.gz",
                "s3nomi-cli-linux-x86_64",
            ),
            (
                "s3nomi-cli-1.0.0-macos-universal.tar.gz",
                "s3nomi-cli-macos-universal",
            ),
            (
                "s3nomi-cli-1.0.0-windows-x86_64.zip",
                "s3nomi-cli-windows-x86_64",
            ),
        ];
        for (filename, expected) in cases {
            assert_eq!(
                infer_target_key_from_archive_name(filename),
                Some(expected),
                "unexpected target key for {filename}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_extensions_and_unrecognized_artifact_names() {
        let rejected = [
            "s3nomi-app-1.0.0-windows-x86_64.msi",
            "s3nomi-app-1.0.0-linux-x86_64.deb",
            "s3nomi-app-1.0.0-linux-x86_64.iso",
            "s3nomi-app-1.0.0-linux-x86_64.exe",
            "s3nomi-app-1.0.0-windows-x86_64.dmg",
            "s3nomi-app-1.0.0-macos-universal.AppImage",
            "s3nomi-app-1.0.0-linux-x86_64.apk",
            "s3nomi-app-1.0.0-unknown.tar.gz",
            "s3nomi-cli-1.0.0-android.apk",
            "notes.txt",
            "s3nomi-app",
        ];
        for filename in rejected {
            assert_eq!(
                infer_target_key_from_archive_name(filename),
                None,
                "expected None for {filename}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_artifacts_mapping_to_the_same_release_target_key() {
        let dir = unique_temp_dir("dup_keys");
        std::fs::write(
            dir.join("s3nomi-app-1.0.0-linux-x86_64.AppImage"),
            b"appimage-bytes",
        )
        .expect("write appimage");
        std::fs::write(
            dir.join("s3nomi-app-1.0.0-linux-x86_64.tar.gz"),
            b"tarball-bytes",
        )
        .expect("write tarball");

        let err = collect_targets_from_artifacts_dir(&dir)
            .expect_err("duplicate linux-x86_64 artifacts must fail closed");
        assert!(
            err.message.contains("linux-x86_64") && err.message.contains("Duplicate"),
            "unexpected error: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalizes_single_leading_v_prefix_before_ascii_digit_in_release_version() {
        assert_eq!(normalize_release_version("v1.0.2"), "1.0.2");
        assert_eq!(normalize_release_version(" V1.0.2 "), "1.0.2");
        assert_eq!(normalize_release_version("1.0.2"), "1.0.2");
        assert_eq!(normalize_release_version("vv1.0.2"), "vv1.0.2");
        assert_eq!(normalize_release_version("vNext"), "vNext");
        assert_eq!(normalize_release_version("v"), "v");
        assert_eq!(normalize_release_version("  "), "");
    }

    #[test]
    fn populates_all_three_android_abi_targets_and_deduplicates_sha256sums_for_universal_apk() {
        let dir = unique_temp_dir("universal_apk_multi_abi");
        let apk_filename = "s3nomi-app-1.0.4-android-universal.apk";
        std::fs::write(dir.join(apk_filename), b"universal-apk-payload").expect("write apk");
        std::fs::write(
            dir.join("s3nomi-app-1.0.4-linux-x86_64.AppImage"),
            b"linux-appimage-payload",
        )
        .expect("write appimage");

        let targets = collect_targets_from_artifacts_dir(&dir).expect("collect targets");
        let arm64 = targets.get("android-arm64").expect("android-arm64 entry");
        let armv7 = targets.get("android-armv7").expect("android-armv7 entry");
        let x86_64 = targets.get("android-x86_64").expect("android-x86_64 entry");
        assert_eq!(arm64.filename, apk_filename);
        assert_eq!(arm64, armv7);
        assert_eq!(arm64, x86_64);

        let sums = build_deduplicated_sha256sums_body(
            b"{\"schema\":\"s3nomi-release-v1\"}",
            &targets,
            &[],
        );
        let apk_occurrences = sums
            .lines()
            .filter(|line| line.ends_with(apk_filename))
            .count();
        assert_eq!(
            apk_occurrences, 1,
            "universal APK must appear exactly once in SHA256SUMS, got:\n{sums}"
        );
        assert_eq!(sums.lines().count(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn preserves_explicit_abi_specific_android_apks_and_rejects_duplicate_universal_apks() {
        // Explicit ABI-specific APKs sorting both before ('armv7') and after ('x86_64')
        // 'universal' must keep their own entries without colliding with the universal fallback.
        let dir = unique_temp_dir("explicit_abi_override");
        std::fs::write(
            dir.join("s3nomi-app-1.0.4-android-universal.apk"),
            b"universal-apk-bytes",
        )
        .expect("write universal");
        std::fs::write(
            dir.join("s3nomi-app-1.0.4-android-x86_64.apk"),
            b"x86_64-specific-apk-bytes",
        )
        .expect("write x86_64 apk");

        let targets = collect_targets_from_artifacts_dir(&dir).expect("collect with override");
        assert_eq!(
            targets["android-arm64"].filename,
            "s3nomi-app-1.0.4-android-universal.apk"
        );
        assert_eq!(
            targets["android-armv7"].filename,
            "s3nomi-app-1.0.4-android-universal.apk"
        );
        assert_eq!(
            targets["android-x86_64"].filename,
            "s3nomi-app-1.0.4-android-x86_64.apk"
        );
        assert_ne!(
            targets["android-arm64"].blake3,
            targets["android-x86_64"].blake3
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Duplicate universal APKs must still fail closed.
        let dup_dir = unique_temp_dir("dup_universal_apks");
        std::fs::write(
            dup_dir.join("s3nomi-app-1.0.4-android-universal.apk"),
            b"universal-v1",
        )
        .expect("write universal 1");
        std::fs::write(
            dup_dir.join("s3nomi-app-1.0.5-android-universal.apk"),
            b"universal-v2",
        )
        .expect("write universal 2");
        let err = collect_targets_from_artifacts_dir(&dup_dir)
            .expect_err("duplicate universal APKs must fail closed");
        assert!(
            err.message.contains("Duplicate"),
            "unexpected duplicate universal APK error: {}",
            err.message
        );
        let _ = std::fs::remove_dir_all(&dup_dir);
    }

    fn write_test_tar_gz(path: &Path, entries: &[(&str, &[u8])]) {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let file = std::fs::File::create(path).expect("create tar.gz");
        let enc = GzEncoder::new(file, Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in entries {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o755);
            hdr.set_cksum();
            builder
                .append_data(&mut hdr, name, &data[..])
                .expect("append tar entry");
        }
        builder
            .into_inner()
            .expect("finish tar")
            .finish()
            .expect("finish gzip");
    }

    #[test]
    fn populates_inner_binary_digests_on_cli_and_standalone_targets_while_keeping_installers_unset()
    {
        let dir = unique_temp_dir("inner_binary_discovery");
        let cli_bin_bytes = b"#!/bin/sh\necho s3nomi-cli-v1\n";
        let cli_b3_hex = hex::encode(blake3::hash(cli_bin_bytes).as_bytes());
        write_test_tar_gz(
            &dir.join("s3nomi-cli-1.0.4-linux-x86_64.tar.gz"),
            &[("bin/s3nomi-cli", cli_bin_bytes)],
        );

        let appimage_bytes = b"ELF-appimage-standalone-payload";
        let appimage_b3_hex = hex::encode(blake3::hash(appimage_bytes).as_bytes());
        std::fs::write(
            dir.join("s3nomi-app-1.0.4-linux-x86_64.AppImage"),
            appimage_bytes,
        )
        .expect("write appimage");

        let exe_bytes = b"MZ-windows-portable-standalone-payload";
        let exe_b3_hex = hex::encode(blake3::hash(exe_bytes).as_bytes());
        std::fs::write(dir.join("s3nomi-app-1.0.4-windows-x86_64.exe"), exe_bytes)
            .expect("write exe");

        std::fs::write(
            dir.join("s3nomi-app-1.0.4-macos-universal.dmg"),
            b"dmg-bytes",
        )
        .expect("write dmg");
        std::fs::write(
            dir.join("s3nomi-app-1.0.4-android-universal.apk"),
            b"universal-apk-bytes",
        )
        .expect("write apk");

        let targets = collect_targets_from_artifacts_dir(&dir).expect("collect targets");

        let cli_entry = &targets["s3nomi-cli-linux-x86_64"];
        assert_eq!(
            cli_entry.inner_binary_rel_path.as_deref(),
            Some("bin/s3nomi-cli")
        );
        assert_eq!(
            cli_entry.inner_binary_blake3.as_deref(),
            Some(cli_b3_hex.as_str())
        );

        let linux_entry = &targets["linux-x86_64"];
        assert_eq!(
            linux_entry.inner_binary_rel_path.as_deref(),
            Some("s3nomi-app-1.0.4-linux-x86_64.AppImage")
        );
        assert_eq!(
            linux_entry.inner_binary_blake3.as_deref(),
            Some(appimage_b3_hex.as_str())
        );
        assert_eq!(linux_entry.blake3, appimage_b3_hex);

        let win_entry = &targets["windows-x86_64"];
        assert_eq!(
            win_entry.inner_binary_rel_path.as_deref(),
            Some("s3nomi-app-1.0.4-windows-x86_64.exe")
        );
        assert_eq!(
            win_entry.inner_binary_blake3.as_deref(),
            Some(exe_b3_hex.as_str())
        );
        assert_eq!(win_entry.blake3, exe_b3_hex);

        assert!(targets["macos-universal"].inner_binary_rel_path.is_none());
        assert!(targets["macos-universal"].inner_binary_blake3.is_none());
        for abi_key in ["android-arm64", "android-armv7", "android-x86_64"] {
            assert_eq!(
                targets[abi_key].filename,
                "s3nomi-app-1.0.4-android-universal.apk"
            );
            assert!(targets[abi_key].inner_binary_rel_path.is_none());
            assert!(targets[abi_key].inner_binary_blake3.is_none());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_corrupt_and_missing_binary_cli_archives_during_artifacts_discovery() {
        let corrupt_dir = unique_temp_dir("corrupt_cli_archive");
        std::fs::write(
            corrupt_dir.join("s3nomi-cli-1.0.4-linux-x86_64.tar.gz"),
            b"not-a-valid-tar-gz",
        )
        .expect("write corrupt archive");
        assert!(collect_targets_from_artifacts_dir(&corrupt_dir).is_err());
        let _ = std::fs::remove_dir_all(&corrupt_dir);

        let missing_bin_dir = unique_temp_dir("missing_bin_cli_archive");
        write_test_tar_gz(
            &missing_bin_dir.join("s3nomi-cli-1.0.4-linux-x86_64.tar.gz"),
            &[("README.txt", b"missing binary")],
        );
        assert!(collect_targets_from_artifacts_dir(&missing_bin_dir).is_err());
        let _ = std::fs::remove_dir_all(&missing_bin_dir);
    }

    fn test_global_args() -> GlobalArgs {
        GlobalArgs {
            endpoint: None,
            region: None,
            tenant: None,
            bucket: None,
            access_key: None,
            secret_key_env: None,
            secret_key_stdin: false,
            credentials_file: None,
            profile: None,
            local_passphrase_env: None,
            local_passphrase_file: None,
            local_passphrase_stdin: false,
            kit: None,
            guardian_claim: None,
            path_mode: None,
            passphrase_env: None,
            passphrase_file: None,
            passphrase_stdin: false,
            proxy: None,
            allow_direct_udp_with_proxy: false,
            allow_enterprise_os_roots: false,
            oob_seed: Vec::new(),
            state_dir: None,
            json: false,
        }
    }

    #[test]
    fn signs_bundled_ffi_library_emitting_only_canonical_sig_verified_by_loader_verifier() {
        let dir = unique_temp_dir("sign_ffi_lib_only");
        let key_path = dir.join("signing_key.json");
        let bundle_lib_dir = dir.join("bundle_lib");
        std::fs::create_dir_all(&bundle_lib_dir).expect("mkdir bundle_lib");
        let so_path = bundle_lib_dir.join("librust_lib_s3nomi_app.so");
        let so_bytes = b"\x7fELF-dummy-native-shared-object-payload";
        std::fs::write(&so_path, so_bytes).expect("write so");

        generate_signing_keypair_to_file(&key_path, false).expect("keygen");
        let bundle_keys = load_signing_keys(Some(&key_path), false).expect("load keys");

        let args = test_global_args();

        cmd_sign_ffi_lib(
            &args,
            std::slice::from_ref(&so_path),
            Some(&key_path),
            false,
            false,
            None,
        )
        .expect("sign-ffi-lib");

        let mut dir_names: Vec<String> = std::fs::read_dir(&bundle_lib_dir)
            .expect("readdir")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        dir_names.sort();
        assert_eq!(
            dir_names,
            vec![
                "librust_lib_s3nomi_app.so".to_string(),
                "librust_lib_s3nomi_app.so.sig".to_string(),
            ],
            "sign-ffi-lib must not pollute bundle directory with manifests, checksums, or witnesses"
        );

        let sig_path = bundle_lib_dir.join("librust_lib_s3nomi_app.so.sig");
        let sig_bytes = std::fs::read(&sig_path).expect("read sig");
        let parsed: s3nomi_loader_verify::DetachedLibrarySigV1 =
            serde_json::from_slice(&sig_bytes).expect("parse DetachedLibrarySigV1");
        assert_eq!(
            parsed.schema,
            s3nomi_loader_verify::DETACHED_LIB_SIG_SCHEMA_V1
        );

        let b3 = *blake3::hash(so_bytes).as_bytes();
        verify_detached_library_digest_with_root(
            so_bytes.len() as u64,
            &b3,
            &sig_bytes,
            &bundle_keys.root,
        )
        .expect("detached verifier accepts emitted signature");

        // Reject empty --shared-lib list.
        assert!(cmd_sign_ffi_lib(&args, &[], Some(&key_path), false, false, None).is_err());

        // Reject symlinked --shared-lib.
        #[cfg(unix)]
        {
            let link_path = dir.join("link_lib.so");
            std::os::unix::fs::symlink(&so_path, &link_path).expect("symlink");
            assert!(
                cmd_sign_ffi_lib(&args, &[link_path], Some(&key_path), false, false, None).is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_verify_fails_closed_on_missing_manifested_archive_and_tampered_or_orphan_ffi_sigs() {
        let dir = unique_temp_dir("self_verify_fail_closed");
        let key_path = dir.join("signing_key.json");
        let artifacts = dir.join("artifacts");
        std::fs::create_dir_all(&artifacts).expect("mkdir artifacts");

        generate_signing_keypair_to_file(&key_path, false).expect("keygen");
        let keys = load_signing_keys(Some(&key_path), false).expect("load keys");

        let cli_archive_name = format!("s3nomi-cli-1.0.4-{}.tar.gz", current_platform_target_key());
        let cli_archive_path = artifacts.join(&cli_archive_name);
        write_test_tar_gz(&cli_archive_path, &[("bin/s3nomi-cli", b"cli-binary-v2")]);

        let apk_path = artifacts.join("s3nomi-app-1.0.4-android-universal.apk");
        std::fs::write(&apk_path, b"universal-apk-v2").expect("write apk");

        let targets = collect_targets_from_artifacts_dir(&artifacts).expect("collect");
        let unsigned = UnsignedReleaseManifestV1 {
            schema: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
            version: "1.0.4".to_string(),
            monotonic_seq: COMPILED_MONOTONIC_SEQ.saturating_add(1),
            min_allowed_seq: 1,
            issued_at_unix: (now_unix_millis().max(0) as u64) / 1_000,
            expires_at_unix: ((now_unix_millis().max(0) as u64) / 1_000).saturating_add(86_400),
            targets,
            web_assets: None,
        };
        let (_signed, manifest_bytes, _b3) =
            sign_release_manifest_v1(unsigned, &keys.ed_seed, &keys.ml_sk).expect("sign manifest");
        let manifest_path = artifacts.join("release-manifest.v1.json");
        std::fs::write(&manifest_path, &manifest_bytes).expect("write manifest");

        let args = test_global_args();

        let root_override_json = serde_json::json!({
            "ed25519_pubkey_hex": keys.root.ed25519_pubkey_hex(),
            "ml_dsa_65_pubkey_hex": keys.root.ml_dsa_65_pubkey_hex(),
        })
        .to_string();
        struct EnvGuard;
        impl Drop for EnvGuard {
            fn drop(&mut self) {
                std::env::remove_var("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON");
            }
        }
        std::env::set_var("S3NOMI_DEBUG_TEST_ROOT_PUBKEY_JSON", &root_override_json);
        let _env_guard = EnvGuard;

        // Sign both .so and .dll in artifacts dir and verify success.
        let so_path = artifacts.join("librust_lib_s3nomi_app.so");
        let dll_path = artifacts.join("rust_lib_s3nomi_app.dll");
        std::fs::write(&so_path, b"ELF-so-bytes").expect("write so");
        std::fs::write(&dll_path, b"MZ-dll-bytes").expect("write dll");
        cmd_sign_ffi_lib(
            &args,
            &[so_path.clone(), dll_path.clone()],
            Some(&key_path),
            false,
            false,
            None,
        )
        .expect("sign so and dll");

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let so_file = std::fs::File::open(&so_path).expect("open so");
            let sig_file = std::fs::File::open(artifacts.join("librust_lib_s3nomi_app.so.sig"))
                .expect("open so.sig");
            let rc = s3nomi_loader_verify::s3nomi_verify_detached_lib_fd(
                so_file.as_raw_fd(),
                sig_file.as_raw_fd(),
            );
            assert_eq!(rc, s3nomi_loader_verify::LOADER_VERIFY_OK);
        }

        cmd_self_verify(
            &args,
            Some(manifest_path.to_str().unwrap()),
            Some(&artifacts),
            None,
            None,
            true,
            false,
        )
        .expect("self-verify passes when all targets and signed libs match");

        // Orphan .dylib.sig without .dylib fails closed.
        let orphan_sig = artifacts.join("librust_lib_s3nomi_app.dylib.sig");
        std::fs::write(&orphan_sig, b"{}").expect("write orphan dylib sig");
        let orphan_err = cmd_self_verify(
            &args,
            Some(manifest_path.to_str().unwrap()),
            Some(&artifacts),
            None,
            None,
            true,
            false,
        )
        .expect_err("orphan .dylib.sig must fail closed");
        assert!(orphan_err.message.contains("Orphan"));
        std::fs::remove_file(&orphan_sig).expect("remove orphan sig");

        // Tampered .dll.sig fails closed.
        let dll_sig_path = artifacts.join("rust_lib_s3nomi_app.dll.sig");
        let orig_dll_sig = std::fs::read(&dll_sig_path).expect("read dll sig");
        std::fs::write(&dll_sig_path, b"{\"schema\":\"tampered\"}").expect("tamper dll sig");
        assert!(cmd_self_verify(
            &args,
            Some(manifest_path.to_str().unwrap()),
            Some(&artifacts),
            None,
            None,
            true,
            false,
        )
        .is_err());
        std::fs::write(&dll_sig_path, orig_dll_sig).expect("restore dll sig");

        // Missing manifested archive fails closed with UpdateArchiveTampered.
        std::fs::remove_file(&apk_path).expect("remove apk");
        let missing_err = cmd_self_verify(
            &args,
            Some(manifest_path.to_str().unwrap()),
            Some(&artifacts),
            None,
            None,
            true,
            false,
        )
        .expect_err("missing manifested archive must fail closed");
        assert_eq!(
            missing_err.code,
            rust_lib_s3nomi_app::errors::S3nomiErrorCode::UpdateArchiveTampered
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
