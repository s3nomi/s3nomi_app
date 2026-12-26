use crate::auth::{
    ensure_safe_non_symlink_dir, format_versioning_mode, parse_s3_bucket_only,
    parse_s3_bucket_or_prefix, parse_s3_target, CliStateStore, ResolvedCliConfig,
};
use crate::cli::{
    DataMapModeArg, DatamapEncryptionCommands, GlobalArgs, ManifestCommands, PathModeArg,
    VersioningCommands,
};
use crate::output::{
    emit_advisories_from_client, emit_maintenance_advisory_if_active, print_json, scrub,
    three_word_fingerprint,
};
use rust_lib_s3nomi_app::api::client::{
    CommitVerificationDisposition, MaintenanceWindowStatus, ObjectPathEncryptionMode,
    RecoveryManifestExportFormat, S3nomiSession,
};
use rust_lib_s3nomi_app::crypto_v3::{
    ct_eq_bytes, decode_tenant_datamap_pubkey_b64, decode_wire_key_siv_or_cleartext,
    derive_tenant_datamap_keypair_v1, encrypt_siv_listing_prefix,
    tenant_datamap_pubkey_fingerprint_hex, verify_object_path_bind_tag_ct, TenantDataMapKeypairV1,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_TAG_LEN, MAX_STREAM_UPLOAD_BYTES,
    STREAM_CHUNK_PLAIN_LEN,
};
use rust_lib_s3nomi_app::errors::{S3nomiError, S3nomiErrorCode};
use rust_lib_s3nomi_app::fs_security::{
    contains_unsafe_path_control_or_bidi, is_symlink_or_reparse_metadata,
    open_verified_regular_file_read, validate_windows_normal_component,
};
use rust_lib_s3nomi_app::local_profile::ProfilePathMode;
use rust_lib_s3nomi_app::s3_client::{
    delete_object_with_version, parse_structured_http_error_prefix, BucketDataMapPolicy,
    BucketDataMapPolicyMode, ManifestEntry, ManifestQueryOptions, S3HttpClient,
};
use rust_lib_s3nomi_app::s3_utils::{
    explicit_privacy_proxy_read_global, is_committed_datamap, is_reserved_vault_sentinel_key,
    normalize_bucket_name, normalize_object_key, sanitize_bridge_download_filename,
    set_privacy_proxy_read_global, validate_object_key,
};
use rust_lib_s3nomi_app::transfer_engine::vault_epoch::{
    persisted_bucket_vault_epoch_clock, verify_object_s3n_bind_header, ObjectBindCheckContext,
};
use rust_lib_s3nomi_app::updater::RELEASE_ROOT_PUBKEY;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

/// Standalone shareable uploads must stay under 18 MiB (`35.3` / `39.1`).
pub const MAX_STANDALONE_SHARE_PLAINTEXT_BYTES: u64 = 18 * 1024 * 1024;
/// 64 MiB rescue grace reserved on gateway during `LapsedNaturalExpiry` (`38.2`).
const LAPSED_MANIFEST_RESCUE_RESERVE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Serialize)]
struct PutOutput {
    bucket: String,
    key: String,
    size_bytes: u64,
    file_length: u64,
    data_map: String,
    is_standalone: bool,
    commit_verification: String,
}

#[derive(Serialize)]
struct GetOutput {
    bucket: String,
    key: String,
    saved_path: String,
    raw_ciphertext: bool,
    force_gateway_https: bool,
}

#[derive(Serialize)]
struct LsEntryOutput {
    key: String,
    size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    is_latest: Option<bool>,
    data_map: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    standalone: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    s3n_bind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
}

#[derive(Serialize)]
struct LsOutput {
    bucket: String,
    prefix: String,
    versions: bool,
    objects: Vec<LsEntryOutput>,
}

#[derive(Serialize)]
struct CpOutput {
    src_bucket: String,
    src_key: String,
    dst_bucket: String,
    dst_key: String,
    etag: String,
    data_map: String,
    is_standalone: bool,
    s3n_bind: Option<String>,
}

#[derive(Serialize)]
struct RmOutput {
    bucket: String,
    target: String,
    recursive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_id: Option<String>,
    deleted_count: usize,
}

#[derive(Serialize)]
struct SyncOutput {
    direction: String,
    bucket: String,
    prefix: String,
    local_dir: String,
    uploaded: usize,
    downloaded: usize,
    skipped: usize,
    deleted: usize,
}

#[derive(Serialize)]
struct VersioningOutput {
    bucket: String,
    mode: String,
}

#[derive(Serialize)]
struct DataMapEncryptionOutput {
    bucket: String,
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    local_key_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    legacy_unsupported: Option<bool>,
}

#[derive(Serialize)]
struct ManifestExportOutput {
    bucket: String,
    saved_path: String,
    exported_entries: u64,
    skipped_uncommitted_entries: u64,
    archive_bytes_written: u64,
    sealed_v3: bool,
}

#[derive(Serialize)]
struct ManifestRecoverItemOutput {
    key: String,
    size_bytes: u64,
    data_map: String,
    is_standalone: bool,
    s3n_bind: Option<String>,
}

#[derive(Serialize)]
struct ManifestRecoverOutput {
    bucket: String,
    archive_format: String,
    object_count: u64,
    skipped_uncommitted_count: u64,
    raw_ciphertext_only: bool,
    objects: Vec<ManifestRecoverItemOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    downloaded_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_path: Option<String>,
}

#[derive(Serialize)]
struct StatusOutput {
    endpoint: String,
    tenant: String,
    bucket: String,
    connected: bool,
    message: String,
    vault_epoch_clock: u64,
    vault_canary_active: bool,
    used_bytes: u64,
    quota_bytes: u64,
    used_display: String,
    quota_display: String,
    monthly_used_bytes: u64,
    monthly_quota_bytes: u64,
    monthly_used_display: String,
    monthly_quota_display: String,
    pending_uploads: u64,
    spool_used_bytes: Option<u64>,
    spool_max_bytes: Option<u64>,
    manifest_rescue_reserve_bytes: u64,
    deactivation_reason: Option<String>,
    lapsed_natural_expiry: bool,
    pending_notices: u32,
    path_mode: String,
    binary_fingerprint: String,
    vault_fingerprint: Option<String>,
    visual_vault_build_fingerprint: Option<String>,
}

#[derive(Serialize)]
struct NoticesOutput {
    acknowledged_id: Option<String>,
    notices: Vec<rust_lib_s3nomi_app::api::client::AccountNoticeItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maintenance: Option<MaintenanceWindowStatus>,
}

fn commit_disposition_label(disp: Option<CommitVerificationDisposition>) -> &'static str {
    match disp {
        None => "none",
        Some(CommitVerificationDisposition::SpooledPendingCommit) => "spooled_pending_commit",
        Some(CommitVerificationDisposition::CommittedVerifiedP2p) => "committed_verified_p2p",
        Some(CommitVerificationDisposition::CommittedUnverifiedNoUdp) => {
            "committed_unverified_no_udp"
        }
        Some(CommitVerificationDisposition::CommittedSkippedPrivacyProxy) => {
            "committed_skipped_privacy_proxy"
        }
    }
}

pub fn expected_v3_wire_len_for_plaintext(plaintext_len: u64) -> u64 {
    let chunk_plain = STREAM_CHUNK_PLAIN_LEN as u64;
    let chunks = if plaintext_len == 0 {
        1
    } else {
        plaintext_len.div_ceil(chunk_plain)
    };
    (ENVELOPE_HEADER_LEN as u64) + plaintext_len + chunks * (ENVELOPE_TAG_LEN as u64)
}

pub fn expected_v3_plaintext_len_for_wire(wire_len: u64) -> Option<u64> {
    let min_wire = (ENVELOPE_HEADER_LEN + ENVELOPE_TAG_LEN) as u64;
    if wire_len < min_wire {
        return None;
    }
    let body = wire_len - (ENVELOPE_HEADER_LEN as u64);
    let full_frame = (STREAM_CHUNK_PLAIN_LEN + ENVELOPE_TAG_LEN) as u64;
    let chunks = if body <= full_frame {
        1
    } else {
        let rem = body % full_frame;
        if rem != 0 && rem <= ENVELOPE_TAG_LEN as u64 {
            return None;
        }
        body.div_ceil(full_frame)
    };
    body.checked_sub(chunks * (ENVELOPE_TAG_LEN as u64))
}

fn connect_authenticated_vault_session(
    args: &GlobalArgs,
    bucket: &str,
    state: &CliStateStore,
) -> Result<(S3nomiSession, S3HttpClient, String), S3nomiError> {
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, true)?;
    let http_client = cfg.build_http_client()?;
    let session = cfg.build_session(Some(bucket))?;
    session.verify_and_connect()?;
    session.verify_active_bucket_vault_epoch(Some(bucket.to_string()))?;
    let tenant = session.get_config().tenant.clone();
    state.save_vault_epoch()?;
    Ok((session, http_client, tenant))
}

#[derive(Debug, Clone, Copy)]
pub struct PutOptions {
    pub standalone: bool,
    pub sync: bool,
    pub verify_on_commit: bool,
    pub overwrite: bool,
    pub datamap_mode: Option<DataMapModeArg>,
}

fn format_gateway_interop_opsec_warning(bucket: &str) -> String {
    format!(
        "WARNING [OpSec]: Bucket '{}' is configured in gateway-interop mode. Object DataMaps \
         remain unsealed on the gateway so external S3 clients (rclone, restic, kopia) without \
         s3nomi's hybrid-PQ DataMap keypair can read committed objects via GetObject. Payload \
         bytes remain client-side encrypted with S3N\\x03 AEAD.",
        scrub(bucket)
    )
}

fn emit_gateway_interop_opsec_warning(bucket: &str) {
    eprintln!("{}", format_gateway_interop_opsec_warning(bucket));
}

fn is_datamap_policy_legacy_unsupported(err: &S3nomiError) -> bool {
    matches!(
        parse_structured_http_error_prefix(&err.message),
        Some((501 | 405, _))
    )
}

fn is_datamap_policy_bucket_not_found(err: &S3nomiError) -> bool {
    err.code == S3nomiErrorCode::NotFound
        && matches!(
            parse_structured_http_error_prefix(&err.message),
            Some((404, Some("NoSuchBucket" | "NotFound") | None))
        )
}

fn fingerprint_hex_32_ct_eq(a: &str, b: &str) -> bool {
    let la = a.trim().to_ascii_lowercase();
    let lb = b.trim().to_ascii_lowercase();
    if la.len() != 32 || lb.len() != 32 {
        return false;
    }
    let (Ok(ab), Ok(bb)) = (
        <[u8; 32]>::try_from(la.as_bytes()),
        <[u8; 32]>::try_from(lb.as_bytes()),
    ) else {
        return false;
    };
    ct_eq_bytes::<32>(&ab, &bb)
}

fn verify_datamap_policy_matches_keypair(
    bucket: &str,
    policy: &BucketDataMapPolicy,
    kp: &TenantDataMapKeypairV1,
    context: &str,
) -> Result<(), S3nomiError> {
    if policy.mode != BucketDataMapPolicyMode::TenantSealed {
        return Err(S3nomiError::auth_failed(format!(
            "Bucket '{}' {context} returned unexpected DataMap policy mode '{}'",
            scrub(bucket),
            policy.mode.as_wire_str()
        )));
    }
    let expected_fp = kp.fingerprint_hex();
    let server_fp = policy.fingerprint_hex.as_deref().unwrap_or("");
    if !fingerprint_hex_32_ct_eq(server_fp, &expected_fp) {
        return Err(S3nomiError::auth_failed(format!(
            "Bucket '{}' {context} fingerprint mismatch against local tenant DataMap keypair",
            scrub(bucket)
        )));
    }
    if let Some(ref server_pk_b64) = policy.pubkey {
        let server_pk = decode_tenant_datamap_pubkey_b64(server_pk_b64.trim()).map_err(|_| {
            S3nomiError::auth_failed(format!(
                "Bucket '{}' {context} returned an invalid tenant DataMap public key",
                scrub(bucket)
            ))
        })?;
        let server_pk_fp = tenant_datamap_pubkey_fingerprint_hex(&server_pk);
        if !ct_eq_bytes(&server_pk, kp.pubkey())
            || !fingerprint_hex_32_ct_eq(&server_pk_fp, &expected_fp)
        {
            return Err(S3nomiError::auth_failed(format!(
                "Bucket '{}' {context} returned a mismatched tenant DataMap public key",
                scrub(bucket)
            )));
        }
    }
    Ok(())
}

pub fn cmd_put(
    args: &GlobalArgs,
    local_path: &Path,
    target: &str,
    opts: PutOptions,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let PutOptions {
        standalone,
        sync,
        verify_on_commit,
        overwrite,
        datamap_mode,
    } = opts;
    let local_str = local_path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Local file path contains invalid UTF-8")
    })?;
    let (_file, plain_len) = open_verified_regular_file_read(local_str, MAX_STREAM_UPLOAD_BYTES)?;
    if standalone && plain_len >= MAX_STANDALONE_SHARE_PLAINTEXT_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Standalone shareable uploads must be strictly < 18 MiB ({MAX_STANDALONE_SHARE_PLAINTEXT_BYTES} bytes), got {plain_len} bytes"
        )));
    }

    let mut cfg_probe = ResolvedCliConfig::resolve_with_state(args, Some(state), true, true)?;
    let default_bucket = cfg_probe.default_bucket.clone();
    let effective_target = if target.trim_end().ends_with('/') {
        let fname = local_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("file.bin");
        let clean_name = sanitize_bridge_download_filename(fname, "file.bin");
        format!("{}{}", target.trim_end(), clean_name)
    } else {
        target.to_string()
    };
    let (bucket, key) = parse_s3_target(
        &effective_target,
        (!default_bucket.is_empty()).then_some(default_bucket.as_str()),
    )?;
    let http_client = cfg_probe.build_http_client()?;
    let put_res = (|| -> Result<_, S3nomiError> {
        let session = cfg_probe.build_session(Some(&bucket))?;

        // 1. Read-only vault probe first: resolves effective tenant, caches the derived key, and
        //    verifies any existing `.s3nomi-vault-canary.v3` / encrypted object passphrase WITHOUT
        //    writing a canary or mutating `/_s3nomi/datamap-key/{bucket}`.
        let _ = session.probe_bucket_vault_status()?;

        // 2. Enforce `!overwrite` before any DataMap policy mutation or canary materialization.
        if !overwrite {
            let wire_key = session.encode_wire_object_key(key.clone(), Some(bucket.clone()))?;
            match http_client.head_object(&bucket, &wire_key) {
                Ok(_) => {
                    return Err(S3nomiError::already_exists(format!(
                        "Remote object 's3://{bucket}/{key}' already exists (pass --overwrite to replace)"
                    )));
                }
                Err(e) if e.code == S3nomiErrorCode::NotFound => {}
                Err(e) => return Err(e),
            }
        }

        // 3. Apply explicit DataMap mode only after `!overwrite` and existing-canary checks pass.
        match datamap_mode {
            Some(DataMapModeArg::GatewayInterop) => {
                let _ = http_client.put_bucket_datamap_policy(
                    &bucket,
                    BucketDataMapPolicyMode::GatewayInterop,
                    None,
                    None,
                )?;
                emit_gateway_interop_opsec_warning(&bucket);
                session.verify_and_connect()?;
                session.verify_active_bucket_vault_epoch(Some(bucket.clone()))?;
            }
            Some(DataMapModeArg::TenantSealed) => {
                session.verify_and_connect()?;
                session.verify_active_bucket_vault_epoch(Some(bucket.clone()))?;
                let master_key = Zeroizing::new(session.derive_vault_key()?);
                let kp = derive_tenant_datamap_keypair_v1(&master_key)?;
                let pk_b64 = kp.pubkey_b64()?;
                let fp_hex = kp.fingerprint_hex();
                let resp =
                    http_client.put_bucket_datamap_pubkey(&bucket, &pk_b64, Some(&fp_hex))?;
                verify_datamap_policy_matches_keypair(
                    &bucket,
                    &resp,
                    &kp,
                    "tenant-sealed registration",
                )?;
            }
            None => {
                session.verify_and_connect()?;
                session.verify_active_bucket_vault_epoch(Some(bucket.clone()))?;
            }
        }

        let effective_sync = sync || standalone || verify_on_commit;
        let meta = session.upload_file_from_path_with_options(
            key.clone(),
            local_str.to_string(),
            effective_sync,
            standalone,
            Some(bucket.clone()),
        )?;

        // Persist any remote `.s3nomi-vault-epoch.v3` advancement immediately after upload succeeds
        // so a subsequent `--verify-on-commit` failure never leaves local anti-rollback state stale.
        let _ = session.advance_active_bucket_vault_epoch(Some(bucket.clone()));
        state.save_vault_epoch()?;

        let disp = session.latest_commit_verification_disposition();
        if verify_on_commit
            && (!is_committed_datamap(&meta.data_map)
                || disp != Some(CommitVerificationDisposition::CommittedVerifiedP2p))
        {
            return Err(S3nomiError::out_of_band_p2p_failed(format!(
                "--verify-on-commit failed: datamap='{}', commit verification disposition='{}' (expected committed autonomi:// datamap and committed_verified_p2p)",
                scrub(&meta.data_map),
                commit_disposition_label(disp)
            )));
        }
        Ok((meta, disp))
    })();
    let (meta, disp) = match put_res {
        Ok(val) => val,
        Err(err) => {
            emit_maintenance_advisory_if_active(&http_client);
            return Err(err);
        }
    };
    emit_advisories_from_client(&http_client);

    let out = PutOutput {
        bucket: bucket.clone(),
        key: scrub(&meta.key),
        size_bytes: meta.size_bytes,
        file_length: meta.file_length,
        data_map: scrub(&meta.data_map),
        is_standalone: meta.is_standalone,
        commit_verification: commit_disposition_label(disp).to_string(),
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "PUT s3://{}/{} ({} bytes, standalone={}, datamap={}, verify={})",
            scrub(&out.bucket),
            out.key,
            out.file_length,
            out.is_standalone,
            out.data_map,
            out.commit_verification
        );
    }
    Ok(())
}

pub fn cmd_get(
    args: &GlobalArgs,
    target: &str,
    dest_path: &Path,
    raw_ciphertext: bool,
    force_gateway_https: bool,
    overwrite: bool,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let dest_str = dest_path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Destination path contains invalid UTF-8")
    })?;
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, !raw_ciphertext)?;
    let default_bucket = cfg.default_bucket.clone();
    let (bucket, key) = parse_s3_target(
        target,
        (!default_bucket.is_empty()).then_some(default_bucket.as_str()),
    )?;
    let http_client = cfg.build_http_client()?;
    let session = cfg.build_session(Some(&bucket))?;

    struct ForceGatewayHttpsGuard {
        prev_global: bool,
    }
    impl Drop for ForceGatewayHttpsGuard {
        fn drop(&mut self) {
            set_privacy_proxy_read_global(self.prev_global);
        }
    }

    let _force_https_guard = if force_gateway_https {
        let prev_global = explicit_privacy_proxy_read_global();
        set_privacy_proxy_read_global(true);
        session.set_privacy_proxy_read(true);
        Some(ForceGatewayHttpsGuard { prev_global })
    } else {
        None
    };

    if raw_ciphertext && !session.has_vault_key() {
        let _ = http_client.list_buckets_with_quota()?;
        session.select_bucket(bucket.clone());
        session.set_gateway_session_active(true);
    } else {
        session.verify_and_connect()?;
        session.verify_active_bucket_vault_epoch(Some(bucket.clone()))?;
        state.save_vault_epoch()?;
    }

    let saved = session.download_object_to_path_mode(
        key.clone(),
        dest_str.to_string(),
        overwrite,
        Some(bucket.clone()),
        raw_ciphertext,
    )?;
    emit_advisories_from_client(&http_client);

    let out = GetOutput {
        bucket: bucket.clone(),
        key: scrub(&key),
        saved_path: scrub(&saved),
        raw_ciphertext,
        force_gateway_https,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "GET s3://{}/{} -> {} (raw_ciphertext={}, gateway_https={})",
            scrub(&out.bucket),
            out.key,
            out.saved_path,
            out.raw_ciphertext,
            out.force_gateway_https
        );
    }
    Ok(())
}

#[cfg(test)]
pub fn cmd_ls(args: &GlobalArgs, target: Option<&str>, versions: bool) -> Result<(), S3nomiError> {
    cmd_ls_with_state(args, target, versions, None)
}

pub fn cmd_ls_with_state(
    args: &GlobalArgs,
    target: Option<&str>,
    versions: bool,
    state: Option<&CliStateStore>,
) -> Result<(), S3nomiError> {
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, state, true, false)?;
    let default_bucket = (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
    let (bucket, prefix) = parse_s3_bucket_or_prefix(target, default_bucket)?;
    let http_client = cfg.build_http_client()?;
    if cfg.path_mode == ProfilePathMode::Siv
        && cfg.prederived_master_key.is_none()
        && cfg.tenant.trim().is_empty()
    {
        if let Ok((_, quota_hdrs)) = http_client.list_buckets_with_quota() {
            if let Some(tid) = quota_hdrs.tenant_id {
                let trimmed = tid.trim().to_string();
                if !trimmed.is_empty() {
                    cfg.tenant = trimmed;
                }
            }
        }
    }
    let session = cfg.build_session(Some(&bucket))?;
    let siv_master_key: Option<Zeroizing<[u8; 32]>> =
        if session.get_object_path_encryption_mode() == ObjectPathEncryptionMode::EncryptedSiv {
            Some(Zeroizing::new(session.derive_vault_key()?))
        } else {
            None
        };
    let wire_prefix = if let Some(ref mk) = siv_master_key {
        if prefix.is_empty() {
            String::new()
        } else {
            encrypt_siv_listing_prefix(mk, &bucket, &prefix)?
        }
    } else {
        prefix.clone()
    };

    let mut items = Vec::new();
    if versions {
        let opts = ManifestQueryOptions {
            prefix: (!wire_prefix.is_empty()).then_some(wire_prefix.clone()),
            versions: true,
            page_limit: None,
            max_items: None,
        };
        let entries: Vec<ManifestEntry> = match http_client.fold_bucket_manifest_with_options(
            &bucket,
            &opts,
            Vec::new,
            |acc, entry| acc.push(entry),
        ) {
            Ok(v) => v,
            Err(err) => {
                emit_maintenance_advisory_if_active(&http_client);
                return Err(err);
            }
        };
        for e in entries {
            let logical_key = if let Some(ref mk) = siv_master_key {
                decode_wire_key_siv_or_cleartext(mk, &bucket, &e.key).0
            } else {
                e.key.clone()
            };
            if is_reserved_vault_sentinel_key(&logical_key) {
                continue;
            }
            items.push(LsEntryOutput {
                key: scrub(&logical_key),
                size_bytes: e.size.max(e.file_length),
                version_id: e.version_id.as_deref().map(scrub),
                is_latest: e.is_latest,
                data_map: scrub(&e.datamap),
                standalone: Some(e.standalone),
                s3n_bind: e.s3n_bind.as_deref().map(scrub),
                created_at: (!e.created_at.is_empty()).then(|| scrub(&e.created_at)),
            });
        }
    } else {
        let records = match http_client.list_objects(&bucket, &wire_prefix) {
            Ok(v) => v,
            Err(err) => {
                emit_maintenance_advisory_if_active(&http_client);
                return Err(err);
            }
        };
        for r in records {
            let logical_key = if let Some(ref mk) = siv_master_key {
                decode_wire_key_siv_or_cleartext(mk, &bucket, &r.key).0
            } else {
                r.key.clone()
            };
            if is_reserved_vault_sentinel_key(&logical_key) {
                continue;
            }
            items.push(LsEntryOutput {
                key: scrub(&logical_key),
                size_bytes: r.size_bytes.max(r.file_length),
                version_id: None,
                is_latest: None,
                data_map: scrub(&r.data_map),
                standalone: None,
                s3n_bind: None,
                created_at: None,
            });
        }
    }

    emit_advisories_from_client(&http_client);

    if args.json {
        let out = LsOutput {
            bucket: scrub(&bucket),
            prefix: scrub(&prefix),
            versions,
            objects: items,
        };
        print_json(&out).map_err(S3nomiError::internal)?;
    } else if items.is_empty() {
        println!("No objects in s3://{}/{}", scrub(&bucket), scrub(&prefix));
    } else {
        for item in &items {
            if versions {
                let vid = item.version_id.as_deref().unwrap_or("-");
                let latest = match item.is_latest {
                    Some(true) => "latest",
                    Some(false) => "history",
                    None => "-",
                };
                println!(
                    "{:>12}  {:<20}  {:<7}  {}  {}",
                    item.size_bytes, vid, latest, item.data_map, item.key
                );
            } else {
                println!("{:>12}  {}  {}", item.size_bytes, item.data_map, item.key);
            }
        }
    }
    Ok(())
}

pub fn cmd_cp(
    args: &GlobalArgs,
    src: &str,
    dst: &str,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, true)?;
    let default_bucket = (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
    let (src_bucket, src_key) = parse_s3_target(src, default_bucket)?;
    let (dst_bucket, dst_key) = parse_s3_target(dst, default_bucket)?;
    let http_client = cfg.build_http_client()?;
    let session = cfg.build_session(Some(&src_bucket))?;
    session.verify_and_connect()?;
    session.verify_active_bucket_vault_epoch(Some(src_bucket.clone()))?;
    if dst_bucket != src_bucket {
        session.verify_bucket_vault(Some(dst_bucket.clone()), true)?;
        session.verify_active_bucket_vault_epoch(Some(dst_bucket.clone()))?;
    }

    let derived_key = Zeroizing::new(session.derive_vault_key()?);
    let src_wire = session.encode_wire_object_key(src_key.clone(), Some(src_bucket.clone()))?;
    let dst_wire = session.encode_wire_object_key(dst_key.clone(), Some(dst_bucket.clone()))?;
    let http_client =
        http_client.with_cached_datamap_pubkey_for_bucket(&dst_bucket, &derived_key)?;
    let res =
        http_client.copy_object(&src_bucket, &src_wire, &dst_bucket, &dst_wire, *derived_key)?;
    let _ = session.advance_active_bucket_vault_epoch(Some(dst_bucket.clone()));
    state.save_vault_epoch()?;
    emit_advisories_from_client(&http_client);

    let out = CpOutput {
        src_bucket: scrub(&src_bucket),
        src_key: scrub(&src_key),
        dst_bucket: scrub(&dst_bucket),
        dst_key: scrub(&dst_key),
        etag: scrub(&res.etag),
        data_map: scrub(&res.data_map),
        is_standalone: res.is_standalone,
        s3n_bind: res.s3n_bind.as_deref().map(scrub),
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "CP s3://{}/{} -> s3://{}/{} (standalone={}, s3n_bind={})",
            out.src_bucket,
            out.src_key,
            out.dst_bucket,
            out.dst_key,
            out.is_standalone,
            out.s3n_bind.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

pub fn cmd_rm(
    args: &GlobalArgs,
    target: &str,
    recursive: bool,
    version_id: Option<&str>,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    if recursive && version_id.is_some() {
        return Err(S3nomiError::invalid_object_key(
            "--recursive cannot be combined with --version-id",
        ));
    }

    let has_passphrase_hint = args.passphrase_env.is_some()
        || args.passphrase_file.is_some()
        || args.passphrase_stdin
        || args.credentials_file.is_some()
        || args.profile.is_some()
        || args.kit.is_some()
        || std::env::var_os("S3NOMI_PASSPHRASE").is_some_and(|v| !v.is_empty());

    let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, false)?;
    let default_bucket_owned = (!cfg.default_bucket.is_empty()).then(|| cfg.default_bucket.clone());
    let default_bucket = default_bucket_owned.as_deref();
    let http_client = cfg.build_http_client()?;

    let preview_bucket = if recursive {
        parse_s3_bucket_or_prefix(Some(target), default_bucket)?.0
    } else {
        parse_s3_target(target, default_bucket)?.0
    };

    let has_vault_material = cfg.prederived_master_key.is_some() || !cfg.passphrase.is_empty();
    let authed_session = if (has_passphrase_hint || has_vault_material) && has_vault_material {
        let session = cfg.build_session(Some(&preview_bucket))?;
        session.verify_and_connect()?;
        session.verify_active_bucket_vault_epoch(Some(preview_bucket.clone()))?;
        Some(session)
    } else {
        if cfg.path_mode == ProfilePathMode::Siv {
            return Err(S3nomiError::missing_vault_key(
                "SIV path encryption requires vault credentials (--profile, --kit, or passphrase) for `rm`",
            ));
        }
        None
    };

    let cli_cap_root = match authed_session.as_ref() {
        Some(s) if s.has_vault_key() => s.derive_vault_key().ok().map(|mk| {
            rust_lib_s3nomi_app::share_links::derive_share_capability_root_from_master_key(&mk)
        }),
        _ => None,
    }
    .unwrap_or_else(|| {
        rust_lib_s3nomi_app::share_links::derive_raw_share_capability_root_from_secret(
            http_client.secret_key.as_str(),
        )
    });

    let (bucket, target_label, deleted_count) = if let Some(vid) = version_id {
        let (b, k) = parse_s3_target(target, default_bucket)?;
        rust_lib_s3nomi_app::s3_utils::reject_reserved_vault_sentinel_key(&k)?;
        let wire_key = if let Some(ref s) = authed_session {
            s.encode_wire_object_key(k.clone(), Some(b.clone()))?
        } else {
            k.clone()
        };
        let prev_etag = http_client
            .head_object(&b, &wire_key)
            .ok()
            .map(|h| rust_lib_s3nomi_app::s3_utils::normalize_etag(&h.etag))
            .filter(|e| !e.is_empty());
        delete_object_with_version(&http_client, &b, &wire_key, Some(vid))?;
        let mut versions: Vec<&str> = vec![vid];
        if let Some(ref e) = prev_etag {
            versions.push(e.as_str());
        }
        versions.push("");
        let _ = rust_lib_s3nomi_app::share_links::cascade_revoke_object_share_links(
            &http_client,
            &cli_cap_root,
            &b,
            &wire_key,
            &versions,
        );
        (b, k, 1usize)
    } else if recursive {
        let (b, prefix) = parse_s3_bucket_or_prefix(Some(target), default_bucket)?;
        let siv_mk = match authed_session.as_ref() {
            Some(s)
                if s.get_object_path_encryption_mode()
                    == ObjectPathEncryptionMode::EncryptedSiv =>
            {
                Some(Zeroizing::new(s.derive_vault_key()?))
            }
            _ => None,
        };
        let wire_prefix = if let Some(ref mk) = siv_mk {
            if prefix.is_empty() {
                String::new()
            } else {
                encrypt_siv_listing_prefix(mk, &b, &prefix)?
            }
        } else {
            prefix.clone()
        };
        let records = http_client.list_objects(&b, &wire_prefix)?;
        let mut count = 0usize;
        for rec in records {
            let logical_key = if let Some(ref mk) = siv_mk {
                decode_wire_key_siv_or_cleartext(mk, &b, &rec.key).0
            } else {
                rec.key.clone()
            };
            if is_reserved_vault_sentinel_key(&logical_key) {
                continue;
            }
            let prev_etag = rust_lib_s3nomi_app::s3_utils::normalize_etag(&rec.etag);
            http_client.delete_object(&b, &rec.key)?;
            let versions: Vec<&str> = if prev_etag.is_empty() {
                vec![""]
            } else {
                vec![prev_etag.as_str(), ""]
            };
            let _ = rust_lib_s3nomi_app::share_links::cascade_revoke_object_share_links(
                &http_client,
                &cli_cap_root,
                &b,
                &rec.key,
                &versions,
            );
            count += 1;
        }
        (b, prefix, count)
    } else {
        let (b, k) = parse_s3_target(target, default_bucket)?;
        rust_lib_s3nomi_app::s3_utils::reject_reserved_vault_sentinel_key(&k)?;
        let wire_key = if let Some(ref s) = authed_session {
            s.encode_wire_object_key(k.clone(), Some(b.clone()))?
        } else {
            k.clone()
        };
        let prev_etag = http_client
            .head_object(&b, &wire_key)
            .ok()
            .map(|h| rust_lib_s3nomi_app::s3_utils::normalize_etag(&h.etag))
            .filter(|e| !e.is_empty());
        http_client.delete_object(&b, &wire_key)?;
        let versions: Vec<&str> = match prev_etag.as_deref() {
            Some(e) => vec![e, ""],
            None => vec![""],
        };
        let _ = rust_lib_s3nomi_app::share_links::cascade_revoke_object_share_links(
            &http_client,
            &cli_cap_root,
            &b,
            &wire_key,
            &versions,
        );
        (b, k, 1usize)
    };

    if let Some(session) = authed_session {
        let _ = session.advance_active_bucket_vault_epoch(Some(bucket.clone()));
        state.save_vault_epoch()?;
    }
    emit_advisories_from_client(&http_client);

    let out = RmOutput {
        bucket: scrub(&bucket),
        target: scrub(&target_label),
        recursive,
        version_id: version_id.map(scrub),
        deleted_count,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "RM s3://{}/{} (deleted {} object(s))",
            out.bucket, out.target, out.deleted_count
        );
    }
    Ok(())
}

fn validate_safe_rel_components(rel: &str) -> Result<PathBuf, S3nomiError> {
    let mut out = PathBuf::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') {
            return Err(S3nomiError::filesystem_security(format!(
                "Unsafe relative path '{rel}'"
            )));
        }
        if contains_unsafe_path_control_or_bidi(seg) {
            return Err(S3nomiError::filesystem_security(format!(
                "Unsafe control/bidi character in path '{rel}'"
            )));
        }
        validate_windows_normal_component(seg)?;
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        return Err(S3nomiError::filesystem_security("Empty relative path"));
    }
    Ok(out)
}

fn collect_local_sync_files(
    root_dir: &Path,
) -> Result<BTreeMap<String, (PathBuf, u64)>, S3nomiError> {
    let root_meta = std::fs::symlink_metadata(root_dir).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed inspecting local sync directory '{}': {e}",
            root_dir.display()
        ))
    })?;
    if is_symlink_or_reparse_metadata(&root_meta) || !root_meta.file_type().is_dir() {
        return Err(S3nomiError::filesystem_security(format!(
            "Refusing symlink or non-directory local sync root '{}'",
            root_dir.display()
        )));
    }

    let mut files = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
    while let Some((dir, rel_prefix)) = stack.pop() {
        let entries = std::fs::read_dir(&dir).map_err(|e| {
            S3nomiError::filesystem_security(format!(
                "Failed reading directory '{}': {e}",
                dir.display()
            ))
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed iterating directory '{}': {e}",
                    dir.display()
                ))
            })?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed inspecting '{}': {e}",
                    path.display()
                ))
            })?;
            if is_symlink_or_reparse_metadata(&meta) {
                return Err(S3nomiError::filesystem_security(format!(
                    "Refusing symlink or reparse point '{}' during sync",
                    path.display()
                )));
            }
            let name_os = entry.file_name();
            let name = name_os.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security(format!(
                    "Non-UTF-8 filename in '{}'",
                    path.display()
                ))
            })?;
            if contains_unsafe_path_control_or_bidi(name) {
                return Err(S3nomiError::filesystem_security(format!(
                    "Unsafe control/bidi character in local filename '{}'",
                    path.display()
                )));
            }
            validate_windows_normal_component(name)?;
            let rel = if rel_prefix.is_empty() {
                name.to_string()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if meta.file_type().is_dir() {
                stack.push((path, rel));
            } else if meta.file_type().is_file() {
                files.insert(rel, (path, meta.len()));
            } else {
                return Err(S3nomiError::filesystem_security(format!(
                    "Refusing non-regular file '{}' during sync",
                    path.display()
                )));
            }
        }
    }
    Ok(files)
}

fn fetch_sync_manifest_entries(
    http_client: &S3HttpClient,
    bucket: &str,
    prefix: &str,
) -> Result<Vec<ManifestEntry>, S3nomiError> {
    let opts = ManifestQueryOptions {
        prefix: (!prefix.is_empty()).then_some(prefix.to_string()),
        versions: true,
        page_limit: None,
        max_items: None,
    };
    match http_client.fold_bucket_manifest_with_options(bucket, &opts, Vec::new, |acc, entry| {
        if entry.is_latest != Some(false) {
            acc.push(entry);
        }
    }) {
        Ok(out) => Ok(out),
        Err(e) if e.code == S3nomiErrorCode::NotFound => {
            let recs = http_client.list_objects(bucket, prefix)?;
            Ok(recs
                .into_iter()
                .map(|r| ManifestEntry {
                    key: r.key,
                    size: r.size_bytes,
                    etag: r.etag,
                    datamap: r.data_map,
                    batch_offset: r.batch_offset,
                    file_length: r.file_length,
                    created_at: String::new(),
                    version_id: None,
                    is_latest: Some(true),
                    standalone: false,
                    s3n_bind: None,
                })
                .collect())
        }
        Err(e) => Err(e),
    }
}

fn verify_sync_remote_entry_bind(
    http_client: &S3HttpClient,
    tenant: &str,
    bucket: &str,
    wire_key: &str,
    entry: &ManifestEntry,
    master_key: &[u8; 32],
) -> Result<(), S3nomiError> {
    let clean_wire_key = normalize_object_key(wire_key);
    if clean_wire_key.is_empty()
        || clean_wire_key.ends_with('/')
        || is_reserved_vault_sentinel_key(clean_wire_key)
    {
        return Ok(());
    }
    let etag_opt = (!entry.etag.trim().is_empty()).then_some(entry.etag.as_str());
    let (hdr_slice, range_bind) = http_client.get_object_range_with_bind(
        bucket,
        clean_wire_key,
        0,
        (ENVELOPE_HEADER_LEN - 1) as u64,
        etag_opt,
    )?;
    if hdr_slice.bytes.len() < ENVELOPE_HEADER_LEN
        || !hdr_slice.bytes.starts_with(&ENVELOPE_MAGIC_V3)
    {
        return Err(S3nomiError::non_v3_bespoke_ciphertext(format!(
            "Remote object '{clean_wire_key}' lacks valid S3N\\x03 header during sync verification"
        )));
    }
    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
    hdr32.copy_from_slice(&hdr_slice.bytes[..ENVELOPE_HEADER_LEN]);

    if let Some(ref manifest_bind) = entry.s3n_bind {
        let clean_tag = manifest_bind.trim().to_ascii_lowercase();
        if !verify_object_path_bind_tag_ct(master_key, bucket, clean_wire_key, &hdr32, &clean_tag) {
            return Err(S3nomiError::server_object_swap_detected(format!(
                "Manifest item '{clean_wire_key}' failed 38.1 x-amz-meta-s3n-bind verification"
            )));
        }
    }

    verify_object_s3n_bind_header(
        &ObjectBindCheckContext {
            http_client: Some(http_client),
            endpoint: &http_client.endpoint,
            tenant,
            target_bucket: bucket,
            clean_key: clean_wire_key,
            master_key,
            is_recovery_only: false,
            catalog_s3n_bind: entry.s3n_bind.as_deref(),
            inline_s3n_bind: range_bind.as_deref(),
            recovery_alt_bind_key: None,
        },
        &hdr32,
    )
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SyncOptions {
    pub delete: bool,
    pub standalone: bool,
    pub overwrite: bool,
    pub case_insensitive_override: Option<bool>,
}

pub fn cmd_sync(
    args: &GlobalArgs,
    src: &str,
    dst: &str,
    delete: bool,
    standalone: bool,
    overwrite: bool,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    cmd_sync_with_options(
        args,
        src,
        dst,
        SyncOptions {
            delete,
            standalone,
            overwrite,
            case_insensitive_override: None,
        },
        state,
    )
}

pub(crate) fn cmd_sync_with_options(
    args: &GlobalArgs,
    src: &str,
    dst: &str,
    opts: SyncOptions,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let SyncOptions {
        delete,
        standalone,
        overwrite,
        case_insensitive_override,
    } = opts;
    let src_is_s3 = src.trim().starts_with("s3://");
    let dst_is_s3 = dst.trim().starts_with("s3://");
    if src_is_s3 == dst_is_s3 {
        return Err(S3nomiError::invalid_object_key(
            "sync requires one local directory and one s3://bucket[/prefix] URI",
        ));
    }

    let s3_arg = if src_is_s3 { src } else { dst };
    let local_arg = if src_is_s3 { dst } else { src };
    let local_dir = PathBuf::from(local_arg);

    let (bucket, raw_prefix) = parse_s3_bucket_or_prefix(Some(s3_arg), None)?;
    let prefix_dir = if raw_prefix.is_empty() || raw_prefix.ends_with('/') {
        raw_prefix
    } else {
        format!("{raw_prefix}/")
    };
    let (session, http_client, tenant) = connect_authenticated_vault_session(args, &bucket, state)?;
    let master_key = Zeroizing::new(session.derive_vault_key()?);
    let is_siv =
        session.get_object_path_encryption_mode() == ObjectPathEncryptionMode::EncryptedSiv;
    let fetch_prefix = if is_siv && !prefix_dir.is_empty() {
        encrypt_siv_listing_prefix(&master_key, &bucket, &prefix_dir)?
    } else {
        prefix_dir.clone()
    };

    let remote_entries = fetch_sync_manifest_entries(&http_client, &bucket, &fetch_prefix)?;
    let mut remote_map: BTreeMap<String, (String, ManifestEntry)> = BTreeMap::new();
    for entry in remote_entries {
        let raw_wire = normalize_object_key(&entry.key).to_string();
        if raw_wire.is_empty() || is_reserved_vault_sentinel_key(&raw_wire) {
            continue;
        }
        let (logical_key, was_siv) = if is_siv {
            decode_wire_key_siv_or_cleartext(&master_key, &bucket, &raw_wire)
        } else {
            (raw_wire.clone(), false)
        };
        let norm_key = normalize_object_key(&logical_key);
        if norm_key.is_empty()
            || norm_key.ends_with('/')
            || is_reserved_vault_sentinel_key(norm_key)
            || (!prefix_dir.is_empty() && !norm_key.starts_with(&prefix_dir))
        {
            continue;
        }
        if is_siv && !was_siv {
            session.record_raw_wire_key_override(&bucket, norm_key, raw_wire.clone());
        }
        remote_map.insert(norm_key.to_string(), (raw_wire, entry));
    }

    let mut uploaded = 0usize;
    let mut downloaded = 0usize;
    let mut skipped = 0usize;
    let mut deleted = 0usize;

    if !src_is_s3 {
        // Local -> S3
        let local_files = collect_local_sync_files(&local_dir)?;
        let mut expected_remote_keys = BTreeSet::new();
        for (rel, (abs_path, local_len)) in &local_files {
            if standalone && *local_len >= MAX_STANDALONE_SHARE_PLAINTEXT_BYTES {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Standalone shareable sync requires files < 18 MiB ('{}' is {} bytes)",
                    rel, local_len
                )));
            }
            let remote_key = if prefix_dir.is_empty() {
                rel.clone()
            } else {
                format!("{prefix_dir}{rel}")
            };
            validate_object_key(&remote_key)?;
            expected_remote_keys.insert(remote_key.clone());

            let expected_wire_len = expected_v3_wire_len_for_plaintext(*local_len);
            if let Some((wire_key, existing)) = remote_map.get(&remote_key) {
                let remote_wire = existing.file_length.max(existing.size);
                if remote_wire == expected_wire_len {
                    verify_sync_remote_entry_bind(
                        &http_client,
                        &tenant,
                        &bucket,
                        wire_key,
                        existing,
                        &master_key,
                    )?;
                    skipped += 1;
                    continue;
                }
            }

            let abs_str = abs_path.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security("Local file path contains invalid UTF-8")
            })?;
            session.upload_file_from_path_with_options(
                remote_key,
                abs_str.to_string(),
                standalone,
                standalone,
                Some(bucket.clone()),
            )?;
            uploaded += 1;
        }

        if delete {
            let cli_cap_root =
                rust_lib_s3nomi_app::share_links::derive_share_capability_root_from_master_key(
                    &master_key,
                );
            for (rkey, (wire_key, entry)) in &remote_map {
                if !expected_remote_keys.contains(rkey) {
                    let prev_etag = rust_lib_s3nomi_app::s3_utils::normalize_etag(&entry.etag);
                    let version_id = entry.version_id.as_deref().unwrap_or("");
                    http_client.delete_object(&bucket, wire_key)?;
                    let mut versions: Vec<&str> = Vec::with_capacity(3);
                    if !version_id.is_empty() {
                        versions.push(version_id);
                    }
                    if !prev_etag.is_empty() {
                        versions.push(prev_etag.as_str());
                    }
                    versions.push("");
                    let _ = rust_lib_s3nomi_app::share_links::cascade_revoke_object_share_links(
                        &http_client,
                        &cli_cap_root,
                        &bucket,
                        wire_key,
                        &versions,
                    );
                    deleted += 1;
                }
            }
        }
        if uploaded > 0 || deleted > 0 {
            let _ = session.advance_active_bucket_vault_epoch(Some(bucket.clone()));
            state.save_vault_epoch()?;
        }
    } else {
        // S3 -> Local
        let verified_root = ensure_safe_non_symlink_dir(&local_dir)?;
        let mut download_plan = Vec::new();
        for (rkey, (wire_key, entry)) in &remote_map {
            let rel_str = if !prefix_dir.is_empty() {
                let Some(stripped) = rkey.strip_prefix(&prefix_dir) else {
                    continue;
                };
                stripped
            } else {
                rkey.as_str()
            };
            let rel_path = validate_safe_rel_components(rel_str)?;
            download_plan.push((rkey, wire_key, entry, rel_str, rel_path));
        }

        let case_insensitive = case_insensitive_override.unwrap_or_else(|| {
            rust_lib_s3nomi_app::fs_security::probe_directory_case_insensitive(&verified_root)
        });
        rust_lib_s3nomi_app::fs_security::ensure_no_batch_download_path_collisions(
            download_plan.iter().map(|(_, _, _, rel_str, _)| *rel_str),
            case_insensitive,
        )?;

        let mut expected_local_rels = BTreeSet::new();
        for (rkey, wire_key, entry, rel_str, rel_path) in download_plan {
            let canonical_rel =
                rust_lib_s3nomi_app::fs_security::canonicalize_rel_path_for_collision_check(
                    rel_str,
                    case_insensitive,
                );
            expected_local_rels.insert(canonical_rel);

            let dest_path = verified_root.join(&rel_path);
            let wire_len = entry.file_length.max(entry.size);
            if let Ok(meta) = std::fs::symlink_metadata(&dest_path) {
                if is_symlink_or_reparse_metadata(&meta) || !meta.file_type().is_file() {
                    return Err(S3nomiError::filesystem_security(format!(
                        "Refusing symlink or non-regular file '{}' during download sync",
                        dest_path.display()
                    )));
                }
                if let Some(expected_plain) = expected_v3_plaintext_len_for_wire(wire_len) {
                    if meta.len() == expected_plain {
                        verify_sync_remote_entry_bind(
                            &http_client,
                            &tenant,
                            &bucket,
                            wire_key,
                            entry,
                            &master_key,
                        )?;
                        skipped += 1;
                        continue;
                    }
                }
                if !overwrite {
                    return Err(S3nomiError::already_exists(format!(
                        "Local file '{}' differs from remote object '{}' (pass --overwrite to replace)",
                        dest_path.display(),
                        scrub(rkey)
                    )));
                }
            }
            verify_sync_remote_entry_bind(
                &http_client,
                &tenant,
                &bucket,
                wire_key,
                entry,
                &master_key,
            )?;

            if let Some(parent) = dest_path.parent() {
                ensure_safe_non_symlink_dir(parent)?;
            }
            let dest_str = dest_path.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security("Destination file path contains invalid UTF-8")
            })?;
            session.download_object_to_path_mode(
                rkey.clone(),
                dest_str.to_string(),
                overwrite,
                Some(bucket.clone()),
                false,
            )?;
            downloaded += 1;
        }

        if delete {
            let existing_local = collect_local_sync_files(&verified_root)?;
            for (rel, (abs_path, _)) in existing_local {
                let canonical_existing =
                    rust_lib_s3nomi_app::fs_security::canonicalize_rel_path_for_collision_check(
                        &rel,
                        case_insensitive,
                    );
                if !expected_local_rels.contains(&canonical_existing) {
                    let del_meta = std::fs::symlink_metadata(&abs_path).map_err(|e| {
                        S3nomiError::filesystem_security(format!(
                            "Failed inspecting extraneous local file '{}' before delete: {e}",
                            abs_path.display()
                        ))
                    })?;
                    if is_symlink_or_reparse_metadata(&del_meta) || !del_meta.file_type().is_file()
                    {
                        return Err(S3nomiError::filesystem_security(format!(
                            "Refusing to delete symlink or non-regular file '{}' during sync",
                            abs_path.display()
                        )));
                    }
                    std::fs::remove_file(&abs_path).map_err(|e| {
                        S3nomiError::filesystem_security(format!(
                            "Failed deleting extraneous local file '{}': {e}",
                            abs_path.display()
                        ))
                    })?;
                    deleted += 1;
                }
            }
        }
    }

    emit_advisories_from_client(&http_client);

    let out = SyncOutput {
        direction: if src_is_s3 {
            "download".to_string()
        } else {
            "upload".to_string()
        },
        bucket: scrub(&bucket),
        prefix: scrub(&prefix_dir),
        local_dir: scrub(&local_dir.display().to_string()),
        uploaded,
        downloaded,
        skipped,
        deleted,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "SYNC ({}) s3://{}/{} <-> {} (uploaded={}, downloaded={}, skipped={}, deleted={})",
            out.direction,
            out.bucket,
            out.prefix,
            out.local_dir,
            out.uploaded,
            out.downloaded,
            out.skipped,
            out.deleted
        );
    }
    Ok(())
}

#[cfg(test)]
pub fn cmd_versioning(args: &GlobalArgs, action: &VersioningCommands) -> Result<(), S3nomiError> {
    cmd_versioning_with_state(args, action, None)
}

pub fn cmd_versioning_with_state(
    args: &GlobalArgs,
    action: &VersioningCommands,
    state: Option<&CliStateStore>,
) -> Result<(), S3nomiError> {
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, state, true, false)?;
    let default_bucket_owned = (!cfg.default_bucket.is_empty()).then(|| cfg.default_bucket.clone());
    let default_bucket = default_bucket_owned.as_deref();
    let http_client = cfg.build_http_client()?;

    let (bucket, mode) = match action {
        VersioningCommands::Get { target } => {
            let b = parse_s3_bucket_only(target.as_deref(), default_bucket)?;
            let m = http_client.get_bucket_versioning(&b)?;
            (b, m)
        }
        VersioningCommands::Set { mode, target } => {
            let b = parse_s3_bucket_only(target.as_deref(), default_bucket)?;
            let desired = (*mode).into();
            let applied = http_client.put_bucket_versioning(&b, desired)?;
            (b, applied)
        }
    };
    let _ = &mut cfg;
    emit_advisories_from_client(&http_client);

    let out = VersioningOutput {
        bucket: scrub(&bucket),
        mode: format_versioning_mode(mode).to_string(),
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!("Bucket '{}' versioning mode: {}", out.bucket, out.mode);
    }
    Ok(())
}

pub fn cmd_mb_with_state(
    args: &GlobalArgs,
    raw_bucket: &str,
    datamap_mode: Option<DataMapModeArg>,
    state: Option<&CliStateStore>,
) -> Result<(), S3nomiError> {
    let require_key = matches!(datamap_mode, Some(DataMapModeArg::TenantSealed));
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, state, true, require_key)?;
    let bucket = parse_s3_bucket_only(Some(raw_bucket), None)?;
    let http_client = cfg.build_http_client()?;
    let session = cfg.build_session(Some(&bucket))?;

    let effective_mode = match datamap_mode {
        Some(mode) => mode,
        None if session.has_vault_key() => DataMapModeArg::TenantSealed,
        None => {
            let out = DataMapEncryptionOutput {
                bucket: scrub(&bucket),
                mode: "unconfigured".to_string(),
                fingerprint_hex: None,
                local_key_match: None,
                legacy_unsupported: None,
            };
            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!(
                    "Bucket '{}' prepared (DataMap policy: unconfigured; unlock vault key material to enable tenant-sealed s3dm1:)",
                    out.bucket
                );
            }
            return Ok(());
        }
    };

    let out = match effective_mode {
        DataMapModeArg::GatewayInterop => {
            let _ = http_client.put_bucket_datamap_policy(
                &bucket,
                BucketDataMapPolicyMode::GatewayInterop,
                None,
                None,
            )?;
            emit_gateway_interop_opsec_warning(&bucket);
            DataMapEncryptionOutput {
                bucket: scrub(&bucket),
                mode: "gateway_interop".to_string(),
                fingerprint_hex: None,
                local_key_match: None,
                legacy_unsupported: None,
            }
        }
        DataMapModeArg::TenantSealed => {
            let master_key = Zeroizing::new(session.derive_vault_key()?);
            let kp = derive_tenant_datamap_keypair_v1(&master_key)?;
            let pk_b64 = kp.pubkey_b64()?;
            let fp_hex = kp.fingerprint_hex();
            let resp = http_client.put_bucket_datamap_pubkey(&bucket, &pk_b64, Some(&fp_hex))?;
            verify_datamap_policy_matches_keypair(
                &bucket,
                &resp,
                &kp,
                "tenant-sealed registration",
            )?;
            DataMapEncryptionOutput {
                bucket: scrub(&bucket),
                mode: "tenant_sealed".to_string(),
                fingerprint_hex: Some(fp_hex),
                local_key_match: Some(true),
                legacy_unsupported: None,
            }
        }
    };
    let _ = &mut cfg;
    emit_advisories_from_client(&http_client);

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else if let Some(ref fp) = out.fingerprint_hex {
        println!(
            "Bucket '{}' configured with DataMap mode '{}' (fingerprint: {}…)",
            out.bucket,
            out.mode,
            &fp[..fp.len().min(16)]
        );
    } else {
        println!(
            "Bucket '{}' configured with DataMap mode '{}'",
            out.bucket, out.mode
        );
    }
    Ok(())
}

fn format_datamap_encryption_output(
    out: &DataMapEncryptionOutput,
    json: bool,
) -> Result<(String, Option<String>), S3nomiError> {
    let stdout = if json {
        serde_json::to_string_pretty(out)
            .map_err(|e| S3nomiError::internal(format!("Failed to serialize JSON output: {e}")))?
    } else if out.legacy_unsupported == Some(true) {
        format!(
            "Bucket '{}' DataMap encryption policy: {} (gateway does not support /_s3nomi/datamap-key)",
            out.bucket, out.mode
        )
    } else if let Some(ref fp) = out.fingerprint_hex {
        let verified_suffix = match out.local_key_match {
            Some(true) => ", verified against local vault key",
            _ => "",
        };
        format!(
            "Bucket '{}' DataMap encryption policy: {} (fingerprint: {}…{verified_suffix})",
            out.bucket,
            out.mode,
            &fp[..fp.len().min(16)]
        )
    } else {
        format!(
            "Bucket '{}' DataMap encryption policy: {}",
            out.bucket, out.mode
        )
    };
    let stderr = if out.mode == "gateway_interop" {
        Some(format_gateway_interop_opsec_warning(&out.bucket))
    } else {
        None
    };
    Ok((stdout, stderr))
}

#[cfg(test)]
pub fn run_datamap_encryption_captured(
    args: &GlobalArgs,
    action: &DatamapEncryptionCommands,
    state: Option<&CliStateStore>,
) -> Result<(String, Option<String>), S3nomiError> {
    let out = execute_datamap_encryption(args, action, state)?;
    format_datamap_encryption_output(&out, args.json)
}

pub fn cmd_datamap_encryption_with_state(
    args: &GlobalArgs,
    action: &DatamapEncryptionCommands,
    state: Option<&CliStateStore>,
) -> Result<(), S3nomiError> {
    let out = execute_datamap_encryption(args, action, state)?;
    let (stdout, stderr) = format_datamap_encryption_output(&out, args.json)?;
    if let Some(warn) = stderr {
        eprintln!("{warn}");
    }
    println!("{stdout}");
    Ok(())
}

fn execute_datamap_encryption(
    args: &GlobalArgs,
    action: &DatamapEncryptionCommands,
    state: Option<&CliStateStore>,
) -> Result<DataMapEncryptionOutput, S3nomiError> {
    let require_key = matches!(action, DatamapEncryptionCommands::Enable { .. });
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, state, true, require_key)?;
    let default_bucket_owned = (!cfg.default_bucket.is_empty()).then(|| cfg.default_bucket.clone());
    let default_bucket = default_bucket_owned.as_deref();
    let http_client = cfg.build_http_client()?;

    let out = match action {
        DatamapEncryptionCommands::Status { bucket: raw_bucket } => {
            let bucket = parse_s3_bucket_only(raw_bucket.as_deref(), default_bucket)?;
            let session = cfg.build_session(Some(&bucket))?;
            let local_kp = if session.has_vault_key() {
                let mk = Zeroizing::new(session.derive_vault_key()?);
                Some(derive_tenant_datamap_keypair_v1(&mk)?)
            } else {
                None
            };
            match http_client.get_bucket_datamap_policy(&bucket) {
                Ok(policy) => match policy.mode {
                    BucketDataMapPolicyMode::TenantSealed => {
                        let local_key_match = if let Some(ref kp) = local_kp {
                            verify_datamap_policy_matches_keypair(
                                &bucket,
                                &policy,
                                kp,
                                "tenant-sealed policy status",
                            )?;
                            Some(true)
                        } else {
                            None
                        };
                        DataMapEncryptionOutput {
                            bucket: scrub(&bucket),
                            mode: "tenant_sealed".to_string(),
                            fingerprint_hex: policy.fingerprint_hex,
                            local_key_match,
                            legacy_unsupported: None,
                        }
                    }
                    BucketDataMapPolicyMode::GatewayInterop => DataMapEncryptionOutput {
                        bucket: scrub(&bucket),
                        mode: "gateway_interop".to_string(),
                        fingerprint_hex: None,
                        local_key_match: None,
                        legacy_unsupported: None,
                    },
                    BucketDataMapPolicyMode::Unconfigured => DataMapEncryptionOutput {
                        bucket: scrub(&bucket),
                        mode: "unconfigured".to_string(),
                        fingerprint_hex: None,
                        local_key_match: None,
                        legacy_unsupported: None,
                    },
                },
                Err(e) if is_datamap_policy_legacy_unsupported(&e) => DataMapEncryptionOutput {
                    bucket: scrub(&bucket),
                    mode: "unconfigured".to_string(),
                    fingerprint_hex: None,
                    local_key_match: None,
                    legacy_unsupported: Some(true),
                },
                Err(e) if is_datamap_policy_bucket_not_found(&e) => DataMapEncryptionOutput {
                    bucket: scrub(&bucket),
                    mode: "unconfigured".to_string(),
                    fingerprint_hex: None,
                    local_key_match: None,
                    legacy_unsupported: None,
                },
                Err(e) => return Err(e),
            }
        }
        DatamapEncryptionCommands::Enable { bucket: raw_bucket } => {
            let bucket = parse_s3_bucket_only(raw_bucket.as_deref(), default_bucket)?;
            let session = cfg.build_session(Some(&bucket))?;
            let master_key = Zeroizing::new(session.derive_vault_key()?);
            let kp = derive_tenant_datamap_keypair_v1(&master_key)?;
            let pk_b64 = kp.pubkey_b64()?;
            let fp_hex = kp.fingerprint_hex();
            let resp = http_client.put_bucket_datamap_pubkey(&bucket, &pk_b64, Some(&fp_hex))?;
            verify_datamap_policy_matches_keypair(&bucket, &resp, &kp, "tenant-sealed enable")?;
            DataMapEncryptionOutput {
                bucket: scrub(&bucket),
                mode: "tenant_sealed".to_string(),
                fingerprint_hex: Some(fp_hex),
                local_key_match: Some(true),
                legacy_unsupported: None,
            }
        }
        DatamapEncryptionCommands::GatewayInterop { bucket: raw_bucket } => {
            let bucket = parse_s3_bucket_only(raw_bucket.as_deref(), default_bucket)?;
            let _ = http_client.put_bucket_datamap_policy(
                &bucket,
                BucketDataMapPolicyMode::GatewayInterop,
                None,
                None,
            )?;
            DataMapEncryptionOutput {
                bucket: scrub(&bucket),
                mode: "gateway_interop".to_string(),
                fingerprint_hex: None,
                local_key_match: None,
                legacy_unsupported: None,
            }
        }
    };
    let _ = &mut cfg;
    emit_advisories_from_client(&http_client);
    Ok(out)
}

#[cfg(test)]
pub fn cmd_manifest(args: &GlobalArgs, action: &ManifestCommands) -> Result<(), S3nomiError> {
    cmd_manifest_with_state(args, action, None)
}

pub fn cmd_manifest_with_state(
    args: &GlobalArgs,
    action: &ManifestCommands,
    state: Option<&CliStateStore>,
) -> Result<(), S3nomiError> {
    match action {
        ManifestCommands::Export {
            target,
            output,
            plain_ndjson,
            overwrite,
        } => {
            let output_str = output.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security("Output manifest path contains invalid UTF-8")
            })?;
            let mut cfg = ResolvedCliConfig::resolve_with_state(args, state, true, !*plain_ndjson)?;
            let default_bucket =
                (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
            let bucket = parse_s3_bucket_only(target.as_deref(), default_bucket)?;
            let http_client = cfg.build_http_client()?;
            if cfg.tenant.trim().is_empty() {
                if let Ok((_, quota_hdrs)) = http_client.list_buckets_with_quota() {
                    if let Some(tid) = quota_hdrs.tenant_id {
                        let trimmed = tid.trim().to_string();
                        if !trimmed.is_empty() {
                            cfg.tenant = trimmed;
                        }
                    }
                }
            }
            let session = cfg.build_session(Some(&bucket))?;
            if !*plain_ndjson {
                let _ = session.derive_vault_key()?;
            }
            session.select_bucket(bucket.clone());
            session.set_gateway_session_active(true);

            let fmt = if *plain_ndjson {
                RecoveryManifestExportFormat::PlainNdjson
            } else {
                RecoveryManifestExportFormat::SealedV3
            };
            let res = session.export_bucket_recovery_manifest_to_path(
                output_str.to_string(),
                fmt,
                *overwrite,
                Some(bucket.clone()),
            )?;
            emit_advisories_from_client(&http_client);

            let out = ManifestExportOutput {
                bucket: scrub(&bucket),
                saved_path: scrub(&res.saved_path),
                exported_entries: res.exported_entries,
                skipped_uncommitted_entries: res.skipped_uncommitted_entries,
                archive_bytes_written: res.archive_bytes_written,
                sealed_v3: res.sealed_v3,
            };
            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!(
                    "MANIFEST EXPORT s3://{} -> {} ({} entries, {} skipped, {} bytes, sealed_v3={})",
                    out.bucket,
                    out.saved_path,
                    out.exported_entries,
                    out.skipped_uncommitted_entries,
                    out.archive_bytes_written,
                    out.sealed_v3
                );
            }
            Ok(())
        }
        ManifestCommands::Recover {
            manifest,
            bucket,
            tenant,
            raw_ciphertext,
            list,
            key,
            output,
            overwrite,
        } => {
            let manifest_str = manifest.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security("Manifest path contains invalid UTF-8")
            })?;
            let mut cfg =
                ResolvedCliConfig::resolve_with_state(args, state, false, !*raw_ciphertext)?;
            let effective_bucket = bucket
                .as_deref()
                .map(normalize_bucket_name)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| cfg.default_bucket.clone());
            let effective_tenant = tenant
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| cfg.tenant.clone());
            let mut passphrase = Zeroizing::new(std::mem::take(&mut cfg.passphrase));
            let mut prederived_mk = cfg.prederived_master_key.take();
            let explicit_pm = args.path_mode.map(|pm| match pm {
                PathModeArg::Siv => ProfilePathMode::Siv,
                PathModeArg::Cleartext => ProfilePathMode::Cleartext,
            });
            let preferred_pm = explicit_pm.unwrap_or(cfg.path_mode);
            let session = cfg.build_session(None)?;

            let summary = if let Some(mk) = prederived_mk.take() {
                let mut mk_guard = Zeroizing::new(mk);
                let res = session.mount_offline_manifest_recovery_with_prederived_key_from_path(
                    manifest_str.to_string(),
                    effective_bucket,
                    effective_tenant,
                    *mk_guard,
                    Some(preferred_pm),
                    *raw_ciphertext,
                );
                mk_guard.zeroize();
                res?
            } else {
                session.mount_offline_manifest_recovery_from_path(
                    manifest_str.to_string(),
                    effective_bucket,
                    effective_tenant,
                    std::mem::take(&mut *passphrase),
                    *raw_ciphertext,
                )?
            };
            if let Some(pm) = explicit_pm {
                session.set_object_path_encryption_mode(pm.into());
            }
            let objs = session.list_objects();

            let (downloaded_key, saved_path) = if let Some(ref k) = key {
                let out_path = output.as_ref().ok_or_else(|| {
                    S3nomiError::invalid_object_key(
                        "-o <dest_path> is required when --key is passed to `manifest recover`",
                    )
                })?;
                let out_str = out_path.to_str().ok_or_else(|| {
                    S3nomiError::filesystem_security("Output path contains invalid UTF-8")
                })?;
                let saved = session.download_object_to_path_mode(
                    k.clone(),
                    out_str.to_string(),
                    *overwrite,
                    None,
                    *raw_ciphertext,
                )?;
                (Some(scrub(k)), Some(scrub(&saved)))
            } else {
                let _ = *list;
                (None, None)
            };

            let items: Vec<ManifestRecoverItemOutput> = objs
                .iter()
                .map(|o| ManifestRecoverItemOutput {
                    key: scrub(&o.key),
                    size_bytes: o.size_bytes.max(o.file_length),
                    data_map: scrub(&o.data_map),
                    is_standalone: o.is_standalone,
                    s3n_bind: o.s3n_bind.as_deref().map(scrub),
                })
                .collect();

            let out = ManifestRecoverOutput {
                bucket: scrub(&summary.bucket),
                archive_format: scrub(&summary.archive_format),
                object_count: summary.object_count,
                skipped_uncommitted_count: summary.skipped_uncommitted_count,
                raw_ciphertext_only: summary.raw_ciphertext_only,
                objects: items,
                downloaded_key: downloaded_key.clone(),
                saved_path: saved_path.clone(),
            };
            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!(
                    "OFFLINE MANIFEST '{}' (format={}, bucket={}, objects={})",
                    scrub(&manifest.display().to_string()),
                    out.archive_format,
                    out.bucket,
                    out.object_count
                );
                if let (Some(k), Some(p)) = (downloaded_key, saved_path) {
                    println!("RECOVERED P2P OOB: {} -> {}", k, p);
                } else {
                    for o in &out.objects {
                        println!("{:>12}  {}  {}", o.size_bytes, o.data_map, o.key);
                    }
                }
            }
            Ok(())
        }
    }
}

pub fn cmd_status(
    args: &GlobalArgs,
    target: Option<&str>,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let has_passphrase_hint = args.passphrase_env.is_some()
        || args.passphrase_file.is_some()
        || args.passphrase_stdin
        || args.credentials_file.is_some()
        || args.profile.is_some()
        || args.kit.is_some()
        || std::env::var_os("S3NOMI_PASSPHRASE").is_some_and(|v| !v.is_empty());

    let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, false)?;
    let default_bucket = (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
    let bucket = parse_s3_bucket_only(target, default_bucket).unwrap_or_default();
    let http_client = cfg.build_http_client()?;
    let has_vault_material =
        cfg.prederived_master_key.is_some() || !cfg.passphrase.is_empty() || has_passphrase_hint;
    let session = cfg.build_session((!bucket.is_empty()).then_some(bucket.as_str()))?;

    let status_res =
        match (|| -> Result<rust_lib_s3nomi_app::api::client::ConnectionStatus, S3nomiError> {
            if has_vault_material {
                if session.has_vault_key() {
                    session.verify_and_connect()
                } else {
                    let snap = session.fetch_gateway_metadata()?;
                    session.apply_gateway_snapshot(snap);
                    Ok(rust_lib_s3nomi_app::api::client::ConnectionStatus {
                        is_connected: true,
                        message:
                            "Connected (S3 credentials verified; vault passphrase not provided)"
                                .to_string(),
                        spool_used_bytes: None,
                        spool_max_bytes: None,
                        pending_uploads: None,
                        tenant_used_bytes: None,
                        tenant_quota_bytes: None,
                        tenant_monthly_used_bytes: None,
                        tenant_monthly_quota_bytes: None,
                    })
                }
            } else {
                let snap = session.fetch_gateway_metadata()?;
                session.apply_gateway_snapshot(snap);
                Ok(rust_lib_s3nomi_app::api::client::ConnectionStatus {
                    is_connected: true,
                    message: "Connected (S3 credentials verified; vault passphrase not provided)"
                        .to_string(),
                    spool_used_bytes: None,
                    spool_max_bytes: None,
                    pending_uploads: None,
                    tenant_used_bytes: None,
                    tenant_quota_bytes: None,
                    tenant_monthly_used_bytes: None,
                    tenant_monthly_quota_bytes: None,
                })
            }
        })() {
            Ok(res) => res,
            Err(err) => {
                emit_maintenance_advisory_if_active(&http_client);
                return Err(err);
            }
        };
    state.save_vault_epoch()?;

    let active_bucket = session.current_bucket();
    let cfg_snapshot = session.get_config();
    let tenant = cfg_snapshot.tenant.clone();
    let endpoint = cfg_snapshot.endpoint.clone();
    let quota = session.get_quota_info();
    let adv = http_client.advisory_headers();
    let epoch_clk = if !active_bucket.is_empty() {
        persisted_bucket_vault_epoch_clock(&endpoint, &tenant, &active_bucket)
    } else {
        0
    };

    let binary_fingerprint = three_word_fingerprint(&RELEASE_ROOT_PUBKEY.composite_blake3_bytes());
    let vault_fingerprint = if session.has_vault_key() {
        session.derive_vault_key().ok().map(|mut key| {
            let digest = blake3::keyed_hash(&key, b"s3nomi-v3-visual-vault-fingerprint");
            zeroize::Zeroize::zeroize(&mut key);
            three_word_fingerprint(digest.as_bytes())
        })
    } else {
        None
    };
    let visual_vault_build_fingerprint = session.visual_vault_and_build_fingerprint();
    let path_mode = match session.get_object_path_encryption_mode() {
        ObjectPathEncryptionMode::EncryptedSiv => "siv",
        ObjectPathEncryptionMode::Cleartext => "cleartext",
    }
    .to_string();

    emit_advisories_from_client(&http_client);

    let out = StatusOutput {
        endpoint: scrub(&endpoint),
        tenant: scrub(&tenant),
        bucket: scrub(&active_bucket),
        connected: status_res.is_connected,
        message: scrub(&status_res.message),
        vault_epoch_clock: epoch_clk,
        vault_canary_active: session.is_vault_canary_enforcement_active(),
        used_bytes: quota.used_bytes,
        quota_bytes: quota.total_bytes,
        used_display: quota.used_display.clone(),
        quota_display: quota.total_display.clone(),
        monthly_used_bytes: quota.monthly_used_bytes,
        monthly_quota_bytes: quota.monthly_total_bytes,
        monthly_used_display: quota.monthly_used_display.clone(),
        monthly_quota_display: quota.monthly_total_display.clone(),
        pending_uploads: quota.pending_uploads,
        spool_used_bytes: status_res.spool_used_bytes,
        spool_max_bytes: status_res.spool_max_bytes,
        manifest_rescue_reserve_bytes: LAPSED_MANIFEST_RESCUE_RESERVE_BYTES,
        deactivation_reason: adv.deactivation_reason.as_deref().map(scrub),
        lapsed_natural_expiry: session.is_subscription_lapsed_natural_expiry(),
        pending_notices: session.pending_account_notices_count(),
        path_mode,
        binary_fingerprint,
        vault_fingerprint,
        visual_vault_build_fingerprint,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!("Endpoint:            {}", out.endpoint);
        println!(
            "Tenant / Bucket:     {} / {}",
            if out.tenant.is_empty() {
                "-"
            } else {
                &out.tenant
            },
            if out.bucket.is_empty() {
                "-"
            } else {
                &out.bucket
            }
        );
        println!("Status:              {}", out.message);
        println!("Path Mode:           {}", out.path_mode);
        println!(
            "Storage Quota:       {} / {} ({} / {} bytes)",
            out.used_display, out.quota_display, out.used_bytes, out.quota_bytes
        );
        println!(
            "Monthly Egress:      {} / {} ({} / {} bytes)",
            out.monthly_used_display,
            out.monthly_quota_display,
            out.monthly_used_bytes,
            out.monthly_quota_bytes
        );
        println!(
            "Rescue Reserve:      64 MiB ({} bytes) reserved for LapsedNaturalExpiry manifest export",
            out.manifest_rescue_reserve_bytes
        );
        println!(
            "Vault Epoch / Canary: clock={}, canary_active={}",
            out.vault_epoch_clock, out.vault_canary_active
        );
        println!(
            "Deactivation Reason: {}",
            out.deactivation_reason.as_deref().unwrap_or("none")
        );
        println!("Pending Notices:     {}", out.pending_notices);
        println!("Binary Fingerprint:  {}", out.binary_fingerprint);
        if let Some(ref vf) = out.vault_fingerprint {
            println!("Vault Fingerprint:   {vf}");
        }
        if let Some(ref vbf) = out.visual_vault_build_fingerprint {
            println!("Vault+Build Print:   {vbf}");
        }
    }
    Ok(())
}

#[cfg(test)]
pub fn cmd_notices(args: &GlobalArgs, ack: Option<&str>) -> Result<(), S3nomiError> {
    cmd_notices_with_state(args, ack, None)
}

pub fn cmd_notices_with_state(
    args: &GlobalArgs,
    ack: Option<&str>,
    state: Option<&CliStateStore>,
) -> Result<(), S3nomiError> {
    let mut cfg = ResolvedCliConfig::resolve_with_state(args, state, true, false)?;
    let http_client = cfg.build_http_client()?;
    let notices_res =
        (|| -> Result<Vec<rust_lib_s3nomi_app::api::client::AccountNoticeItem>, S3nomiError> {
            if let Some(notice_id) = ack {
                http_client.acknowledge_account_notice(notice_id)?;
            }
            http_client.list_account_notices()
        })();
    let mut notices = match notices_res {
        Ok(list) => list,
        Err(err) => {
            emit_maintenance_advisory_if_active(&http_client);
            return Err(err);
        }
    };
    let maintenance = http_client.maintenance_window_status();
    for n in &mut notices {
        n.notice_id = scrub(&n.notice_id);
        n.kind = scrub(&n.kind);
        n.share_id = n.share_id.as_deref().map(scrub);
        n.bucket = n.bucket.as_deref().map(scrub);
        n.reason_code = n.reason_code.as_deref().map(scrub);
    }
    let _ = &mut cfg;
    emit_advisories_from_client(&http_client);

    let out = NoticesOutput {
        acknowledged_id: ack.map(scrub),
        notices,
        maintenance,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else if out.notices.is_empty() {
        println!("No statutory or account notices.");
    } else {
        for n in &out.notices {
            println!(
                "{}  kind={}  ack={}  bucket={}  share_id={}  reason={}",
                n.notice_id,
                n.kind,
                n.acknowledged,
                n.bucket.as_deref().unwrap_or("-"),
                n.share_id.as_deref().unwrap_or("-"),
                n.reason_code.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    fn unique_sync_sandbox(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_cli_sync_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sync_file_collection_refuses_symlink_and_reparse_subdirectories_without_deleting_targets() {
        let sandbox = unique_sync_sandbox("refuse_symlink_subdir");
        let sync_root = sandbox.join("local_sync");
        let external = sandbox.join("external_dir");
        std::fs::create_dir_all(&sync_root).unwrap();
        std::fs::create_dir_all(&external).unwrap();
        std::fs::write(sync_root.join("keep.txt"), b"local").unwrap();
        let external_file = external.join("precious.txt");
        std::fs::write(&external_file, b"external").unwrap();

        std::os::unix::fs::symlink(&external, sync_root.join("linked_sub")).unwrap();

        let err = collect_local_sync_files(&sync_root).unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert_eq!(std::fs::read(&external_file).unwrap(), b"external");

        // Symlinked root directory is also rejected without touching external targets.
        let root_link = sandbox.join("root_link");
        std::os::unix::fs::symlink(&external, &root_link).unwrap();
        let root_err = collect_local_sync_files(&root_link).unwrap_err();
        assert_eq!(
            root_err.code,
            S3nomiErrorCode::FilesystemSecurity,
            "unexpected download root error: {root_err:?}"
        );
        assert_eq!(std::fs::read(&external_file).unwrap(), b"external");

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn sync_file_collection_refuses_symlink_files_without_touching_targets() {
        let sandbox = unique_sync_sandbox("refuse_symlink_file");
        let sync_root = sandbox.join("local_sync");
        std::fs::create_dir_all(&sync_root).unwrap();
        let external_file = sandbox.join("outside.txt");
        std::fs::write(&external_file, b"outside").unwrap();
        std::os::unix::fs::symlink(&external_file, sync_root.join("alias.txt")).unwrap();

        let err = collect_local_sync_files(&sync_root).unwrap_err();
        assert_eq!(err.code, S3nomiErrorCode::FilesystemSecurity);
        assert_eq!(std::fs::read(&external_file).unwrap(), b"outside");

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    struct SyncMockServer {
        addr: std::net::SocketAddr,
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        mutating_requests: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl SyncMockServer {
        fn start(bucket: &'static str) -> Self {
            use std::collections::BTreeMap;
            use std::io::{BufRead, BufReader, Read, Write};
            use std::net::TcpListener;
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, Mutex};

            let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock");
            listener.set_nonblocking(true).expect("set_nonblocking");
            let addr = listener.local_addr().expect("local_addr");
            let stop = Arc::new(AtomicBool::new(false));
            let mutating_requests = Arc::new(Mutex::new(Vec::new()));
            let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> =
                Arc::new(Mutex::new(BTreeMap::new()));
            let stop_bg = Arc::clone(&stop);
            let mut_bg = Arc::clone(&mutating_requests);

            let handle = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Acquire) {
                    let mut stream = match listener.accept() {
                        Ok((s, _)) => s,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    let _ = stream.set_nonblocking(false);
                    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
                    let mut req_line = String::new();
                    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                        continue;
                    }
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("/");
                    let (path, query) = target.split_once('?').unwrap_or((target, ""));
                    let mut content_len = 0usize;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            break;
                        }
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = trimmed.split_once(':') {
                            if k.eq_ignore_ascii_case("content-length") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut req_body = vec![0u8; content_len];
                    if content_len > 0 {
                        let _ = reader.read_exact(&mut req_body);
                    }
                    let bucket_path = format!("/{bucket}");
                    let bucket_prefix = format!("/{bucket}/");
                    let manifest_path = format!("/_s3nomi/manifest/{bucket}");
                    let (status, reason, ct, body): (u16, &str, &str, Vec<u8>) = match (method, path)
                    {
                        ("GET", "/") => (
                            200,
                            "OK",
                            "application/xml",
                            format!(
                                "<ListAllMyBucketsResult><Owner><ID>cli-test-tenant</ID></Owner><Buckets><Bucket><Name>{bucket}</Name></Bucket></Buckets></ListAllMyBucketsResult>"
                            )
                            .into_bytes(),
                        ),
                        ("GET", "/metrics") => (
                            200,
                            "OK",
                            "text/plain",
                            b"s3nomi_spool_used_bytes 0\ns3nomi_spool_max_bytes 1048576\ns3nomi_pending_uploads 0\ns3nomi_tenant_used_bytes{tenant=\"cli-test-tenant\"} 0\ns3nomi_tenant_quota_bytes{tenant=\"cli-test-tenant\"} 1073741824\ns3nomi_tenant_monthly_used_bytes{tenant=\"cli-test-tenant\"} 0\ns3nomi_tenant_monthly_quota_bytes{tenant=\"cli-test-tenant\"} 2147483648\n".to_vec(),
                        ),
                        ("GET", "/_s3nomi/notices") => (
                            200,
                            "OK",
                            "application/json",
                            br#"{"notices":[]}"#.to_vec(),
                        ),
                        ("GET", p) if p == manifest_path => {
                            if query.contains("format=ndjson") {
                                (200, "OK", "application/x-ndjson", Vec::new())
                            } else {
                                (200, "OK", "application/json", b"[]".to_vec())
                            }
                        }
                        ("HEAD", p) if p == bucket_path || p == bucket_prefix => {
                            (200, "OK", "application/xml", Vec::new())
                        }
                        ("GET", p)
                            if (p == bucket_path || p == bucket_prefix)
                                && query
                                    .split('&')
                                    .any(|kv| kv == "versioning" || kv == "versioning=") =>
                        {
                            (
                                200,
                                "OK",
                                "application/xml",
                                b"<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>".to_vec(),
                            )
                        }
                        ("GET", p) if p == bucket_path || p == bucket_prefix => (
                            200,
                            "OK",
                            "application/xml",
                            format!(
                                "<ListBucketResult><Name>{bucket}</Name><Prefix></Prefix><KeyCount>0</KeyCount><IsTruncated>false</IsTruncated></ListBucketResult>"
                            )
                            .into_bytes(),
                        ),
                        ("PUT", p) if p.starts_with(&bucket_prefix) => {
                            let key = p[bucket_prefix.len()..].to_string();
                            if !is_reserved_vault_sentinel_key(&key) {
                                mut_bg
                                    .lock()
                                    .expect("lock mutating")
                                    .push((method.to_string(), p.to_string()));
                            }
                            objects.lock().expect("lock objects").insert(key, req_body);
                            (200, "OK", "application/xml", Vec::new())
                        }
                        ("DELETE", p) if p.starts_with(&bucket_prefix) => {
                            let key = p[bucket_prefix.len()..].to_string();
                            mut_bg
                                .lock()
                                .expect("lock mutating")
                                .push((method.to_string(), p.to_string()));
                            objects.lock().expect("lock objects").remove(&key);
                            (204, "No Content", "application/xml", Vec::new())
                        }
                        ("HEAD", p) if p.starts_with(&bucket_prefix) => {
                            let key = &p[bucket_prefix.len()..];
                            if objects.lock().expect("lock objects").contains_key(key) {
                                (200, "OK", "application/octet-stream", Vec::new())
                            } else {
                                (404, "Not Found", "application/xml", Vec::new())
                            }
                        }
                        ("GET", p) if p.starts_with(&bucket_prefix) => {
                            let key = &p[bucket_prefix.len()..];
                            if let Some(data) = objects.lock().expect("lock objects").get(key) {
                                (200, "OK", "application/octet-stream", data.clone())
                            } else {
                                (404, "Not Found", "application/xml", Vec::new())
                            }
                        }
                        _ => (404, "Not Found", "application/xml", Vec::new()),
                    };

                    let header = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nETag: \"mock-etag\"\r\nConnection: close\r\nx-s3nomi-pending-notices: 0\r\nx-s3nomi-tenant-id: cli-test-tenant\r\nx-s3nomi-tenant-used-bytes: 0\r\nx-s3nomi-tenant-quota-bytes: 1073741824\r\nx-s3nomi-tenant-monthly-used-bytes: 0\r\nx-s3nomi-tenant-monthly-quota-bytes: 2147483648\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(header.as_bytes());
                    if method != "HEAD" && !body.is_empty() {
                        let _ = stream.write_all(&body);
                    }
                    let _ = stream.flush();
                }
            });

            Self {
                addr,
                stop,
                mutating_requests,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn user_mutations(&self) -> Vec<(String, String)> {
            self.mutating_requests
                .lock()
                .expect("lock mutating")
                .clone()
        }
    }

    impl Drop for SyncMockServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            let _ = std::net::TcpStream::connect(self.addr);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn sync_test_args_and_state(
        sandbox: &Path,
        endpoint: &str,
        bucket: &str,
    ) -> (GlobalArgs, CliStateStore) {
        use std::os::unix::fs::PermissionsExt;

        let state_dir = sandbox.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::set_permissions(sandbox, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cred_file = sandbox.join("creds.json");
        std::fs::write(
            &cred_file,
            serde_json::json!({
                "endpoint": endpoint,
                "region": "us-east-1",
                "tenant": "cli-test-tenant",
                "bucket": bucket,
                "access_key": "CLI_TEST_AK",
                "secret_key": "CLI_TEST_SK",
                "passphrase": "sync-symlink-security-test-secret"
            })
            .to_string(),
        )
        .unwrap();
        std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let args = GlobalArgs {
            endpoint: Some(endpoint.to_string()),
            region: Some("us-east-1".to_string()),
            tenant: Some("cli-test-tenant".to_string()),
            bucket: Some(bucket.to_string()),
            access_key: Some("CLI_TEST_AK".to_string()),
            secret_key_env: None,
            secret_key_stdin: false,
            credentials_file: Some(cred_file),
            passphrase_env: None,
            passphrase_file: None,
            passphrase_stdin: false,
            profile: None,
            local_passphrase_env: None,
            local_passphrase_file: None,
            local_passphrase_stdin: false,
            kit: None,
            guardian_claim: None,
            path_mode: None,
            proxy: None,
            allow_direct_udp_with_proxy: false,
            allow_enterprise_os_roots: false,
            oob_seed: Vec::new(),
            state_dir: Some(state_dir.clone()),
            json: false,
        };
        let state = CliStateStore::open(Some(&state_dir)).expect("open cli state");
        (args, state)
    }

    #[test]
    fn sync_upload_with_delete_fails_closed_on_symlinked_entries_preserving_targets() {
        let sandbox = unique_sync_sandbox("cmd_sync_up_del_symlink");
        let sync_root = sandbox.join("local_src");
        let external_dir = sandbox.join("external_dir");
        std::fs::create_dir_all(&sync_root).unwrap();
        std::fs::create_dir_all(&external_dir).unwrap();
        std::fs::write(sync_root.join("keep.txt"), b"local-keep").unwrap();
        let external_dir_file = external_dir.join("dir_target.txt");
        std::fs::write(&external_dir_file, b"untouched-dir-target").unwrap();
        let external_leaf_file = sandbox.join("outside_leaf.txt");
        std::fs::write(&external_leaf_file, b"untouched-leaf-target").unwrap();

        std::os::unix::fs::symlink(&external_dir, sync_root.join("linked_sub")).unwrap();
        std::os::unix::fs::symlink(&external_leaf_file, sync_root.join("linked_leaf.txt")).unwrap();

        let srv = SyncMockServer::start("vault-sync-sec");
        let (args, state) = sync_test_args_and_state(&sandbox, &srv.url(), "vault-sync-sec");
        let err = cmd_sync_with_options(
            &args,
            &sync_root.display().to_string(),
            "s3://vault-sync-sec/docs/",
            SyncOptions {
                delete: true,
                standalone: false,
                overwrite: true,
                case_insensitive_override: None,
            },
            &state,
        )
        .unwrap_err();
        assert_eq!(
            err.code,
            S3nomiErrorCode::FilesystemSecurity,
            "unexpected upload error: {err:?}"
        );
        assert_eq!(srv.user_mutations(), Vec::<(String, String)>::new());
        assert_eq!(
            std::fs::read(&external_dir_file).unwrap(),
            b"untouched-dir-target"
        );
        assert_eq!(
            std::fs::read(&external_leaf_file).unwrap(),
            b"untouched-leaf-target"
        );

        let _ = std::fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn sync_download_with_delete_fails_closed_on_symlinked_entries_preserving_targets() {
        let sandbox = unique_sync_sandbox("cmd_sync_down_del_symlink");
        let external_dir = sandbox.join("external_dir");
        std::fs::create_dir_all(&external_dir).unwrap();
        let external_dir_file = external_dir.join("dir_target.txt");
        std::fs::write(&external_dir_file, b"untouched-dir-target").unwrap();
        let external_leaf_file = sandbox.join("outside_leaf.txt");
        std::fs::write(&external_leaf_file, b"untouched-leaf-target").unwrap();

        let srv = SyncMockServer::start("vault-sync-sec");
        let (args, state) = sync_test_args_and_state(&sandbox, &srv.url(), "vault-sync-sec");
        let opts = SyncOptions {
            delete: true,
            standalone: false,
            overwrite: true,
            case_insensitive_override: None,
        };

        // Symlinked subdirectory inside a real sync root fails during --delete enumeration.
        let root_with_subdir_link = sandbox.join("dst_subdir_link");
        std::fs::create_dir_all(&root_with_subdir_link).unwrap();
        std::os::unix::fs::symlink(&external_dir, root_with_subdir_link.join("linked_sub"))
            .unwrap();
        let sub_err = cmd_sync_with_options(
            &args,
            "s3://vault-sync-sec/docs/",
            &root_with_subdir_link.display().to_string(),
            opts,
            &state,
        )
        .unwrap_err();
        assert_eq!(
            sub_err.code,
            S3nomiErrorCode::FilesystemSecurity,
            "unexpected download subdir error: {sub_err:?}"
        );
        assert_eq!(
            std::fs::read(&external_dir_file).unwrap(),
            b"untouched-dir-target"
        );

        // Symlinked leaf file inside a real sync root fails during --delete enumeration.
        let root_with_leaf_link = sandbox.join("dst_leaf_link");
        std::fs::create_dir_all(&root_with_leaf_link).unwrap();
        std::os::unix::fs::symlink(
            &external_leaf_file,
            root_with_leaf_link.join("linked_leaf.txt"),
        )
        .unwrap();
        let leaf_err = cmd_sync_with_options(
            &args,
            "s3://vault-sync-sec/docs/",
            &root_with_leaf_link.display().to_string(),
            opts,
            &state,
        )
        .unwrap_err();
        assert_eq!(
            leaf_err.code,
            S3nomiErrorCode::FilesystemSecurity,
            "unexpected download leaf error: {leaf_err:?}"
        );
        assert_eq!(
            std::fs::read(&external_leaf_file).unwrap(),
            b"untouched-leaf-target"
        );

        // Symlinked sync root itself is rejected before enumeration.
        let root_link = sandbox.join("dst_root_link");
        std::os::unix::fs::symlink(&external_dir, &root_link).unwrap();
        let root_err = cmd_sync_with_options(
            &args,
            "s3://vault-sync-sec/docs/",
            &root_link.display().to_string(),
            opts,
            &state,
        )
        .unwrap_err();
        assert_eq!(
            root_err.code,
            S3nomiErrorCode::FilesystemSecurity,
            "unexpected download root error: {root_err:?}"
        );
        assert_eq!(
            std::fs::read(&external_dir_file).unwrap(),
            b"untouched-dir-target"
        );
        assert_eq!(srv.user_mutations(), Vec::<(String, String)>::new());

        let _ = std::fs::remove_dir_all(&sandbox);
    }
}
