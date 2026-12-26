use crate::auth::{
    ensure_safe_non_symlink_dir, has_explicit_local_profile_passphrase, load_recovery_kit_file,
    resolve_local_profile_passphrase, resolve_vault_passphrase,
    write_atomic_private_file_with_overwrite, CliStateStore, ResolvedCliConfig,
};
use crate::cli::GlobalArgs;
use crate::output::{emit_advisories_from_client, print_json, scrub};
use rust_lib_s3nomi_app::api::client::{
    ConnectionConfig, ObjectPathEncryptionMode, S3nomiSession, UnlockedProfileSummary,
    VaultUnlockPosture,
};
use rust_lib_s3nomi_app::claim_pairing::{
    normalize_crockford_pair_code_12, DEFAULT_PAIRING_SITE_ORIGIN, MAX_PAIR_PLAINTEXT_BYTES,
};
use rust_lib_s3nomi_app::errors::{S3nomiError, S3nomiErrorCode};
use rust_lib_s3nomi_app::fs_security::open_verified_regular_file_read;
use rust_lib_s3nomi_app::local_profile::{KitMode, COMPILED_SECURITY_EPOCH, MAX_KIT_INPUT_BYTES};
use serde::Serialize;
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Serialize)]
struct ClaimOutput {
    endpoint: String,
    tenant: String,
    bucket: String,
    access_key: String,
    path_mode: String,
    requires_recovery_kit_backup: bool,
    canary_verified: bool,
    visual_fingerprint: String,
    vault_fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    exported_kit_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sealed_profile_path: Option<String>,
    low_entropy_pin_warning: bool,
}

#[derive(Serialize)]
struct PairSendOutput {
    mode: String,
    site_origin: String,
    slot_id: String,
    sealed: bool,
}

#[derive(Serialize)]
struct PairReceiveOutput {
    mode: String,
    site_origin: String,
    slot_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_mode: Option<String>,
    requires_recovery_kit_backup: bool,
    canary_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    visual_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exported_kit_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sealed_profile_path: Option<String>,
    received_guardian_share: bool,
    has_guardian_manifest: bool,
}

#[derive(Serialize)]
struct RotateOutput {
    source: String,
    endpoint: String,
    tenant: String,
    bucket: String,
    access_key: String,
    path_mode: String,
    canary_verified: bool,
    resealed_profile: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    sealed_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_kit_path: Option<String>,
    visual_fingerprint: String,
    vault_fingerprint: String,
}

fn path_mode_label(mode: ObjectPathEncryptionMode) -> &'static str {
    match mode {
        ObjectPathEncryptionMode::EncryptedSiv => "siv",
        ObjectPathEncryptionMode::Cleartext => "cleartext",
    }
}

fn configure_fresh_session(args: &GlobalArgs) -> Result<S3nomiSession, S3nomiError> {
    let session = S3nomiSession::new(ConnectionConfig::default());
    session.set_allow_enterprise_os_roots(args.allow_enterprise_os_roots);
    let proxy_active = args.proxy.as_deref().is_some_and(|s| !s.trim().is_empty())
        || std::env::var("S3NOMI_PROXY").is_ok_and(|s| !s.trim().is_empty());
    if proxy_active && !args.allow_direct_udp_with_proxy {
        session.set_privacy_proxy_read(true);
    }
    if !args.oob_seed.is_empty() {
        session.set_custom_oob_bootstrap_seeds(args.oob_seed.clone())?;
    }
    Ok(session)
}

fn write_verified_private_output(
    out_path: &Path,
    bytes: &[u8],
    overwrite: bool,
) -> Result<String, S3nomiError> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let verified_parent = ensure_safe_non_symlink_dir(parent)?;
    let target_path = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        let leaf = out_path.file_name().ok_or_else(|| {
            S3nomiError::filesystem_security("Output file path is missing a filename")
        })?;
        verified_parent.join(leaf)
    };
    write_atomic_private_file_with_overwrite(&verified_parent, &target_path, bytes, overwrite)?;
    Ok(target_path.to_string_lossy().to_string())
}

fn read_bounded_stdin_zeroizing(
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let mut raw = Zeroizing::new(Vec::new());
    let cap = (max_bytes as u64).saturating_add(1);
    std::io::stdin()
        .take(cap)
        .read_to_end(&mut raw)
        .map_err(|e| {
            S3nomiError::filesystem_security(format!("Failed reading {label} from stdin: {e}"))
        })?;
    if raw.len() > max_bytes {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "{label} from stdin exceeds {max_bytes}-byte limit"
        )));
    }
    if raw.is_empty() {
        return Err(S3nomiError::missing_vault_key(format!(
            "{label} from stdin cannot be empty"
        )));
    }
    Ok(raw)
}

fn read_claim_input_bytes(raw_arg: &str) -> Result<Zeroizing<Vec<u8>>, S3nomiError> {
    let trimmed = raw_arg.trim();
    if trimmed == "-" {
        return read_bounded_stdin_zeroizing(MAX_KIT_INPUT_BYTES, "recovery kit");
    }
    let lower_prefix_token = trimmed
        .get(..14)
        .is_some_and(|p| p.eq_ignore_ascii_case("s3nomi-kit-v1:"));
    let lower_prefix_uri = trimmed
        .get(..18)
        .is_some_and(|p| p.eq_ignore_ascii_case("s3nomi://claim/v1#"));
    let lower_prefix_guardian = trimmed
        .get(..21)
        .is_some_and(|p| p.eq_ignore_ascii_case("s3nomi://guardian/v1/"))
        || trimmed
            .get(..21)
            .is_some_and(|p| p.eq_ignore_ascii_case("s3nomi://guardian/v1#"));
    let is_opaque_b32 =
        rust_lib_s3nomi_app::local_profile::is_opaque_qr_base32_token_shape(trimmed);
    if lower_prefix_token || lower_prefix_uri || lower_prefix_guardian || is_opaque_b32 {
        eprintln!(
            "WARNING [OpSec]: Passing recovery kit tokens/URIs directly on the command line can expose secrets in process listings; prefer --input <file> (0600) or --input -"
        );
        return Ok(Zeroizing::new(trimmed.as_bytes().to_vec()));
    }

    let (mut file, _) = open_verified_regular_file_read(trimmed, MAX_KIT_INPUT_BYTES as u64)?;
    let mut raw = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw).map_err(|e| {
        S3nomiError::filesystem_security(format!(
            "Failed reading claim input file '{trimmed}': {e}"
        ))
    })?;
    Ok(raw)
}

fn looks_like_qr_uri_or_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let t = text.trim();
    if rust_lib_s3nomi_app::local_profile::is_opaque_qr_base32_token_shape(t) {
        return true;
    }
    let lower = t.to_ascii_lowercase();
    lower.contains("s3nomi://claim/v1#")
        || lower.contains("s3nomi://guardian/v1/")
        || lower.contains("s3nomi://guardian/v1#")
        || lower.contains("data-s3nomi-qr")
        || lower.contains("<svg")
}

#[allow(clippy::too_many_arguments)]
fn finalize_claimed_session(
    args: &GlobalArgs,
    session: &S3nomiSession,
    summary: &mut UnlockedProfileSummary,
    seal_profile: Option<&Path>,
    export_complete_kit: Option<&Path>,
    offline: bool,
    allow_low_entropy_pin: bool,
    overwrite: bool,
    state: &CliStateStore,
) -> Result<(bool, Option<String>, Option<String>), S3nomiError> {
    if let Some(pm_arg) = args.path_mode {
        let mode: ObjectPathEncryptionMode = match pm_arg {
            crate::cli::PathModeArg::Siv => ObjectPathEncryptionMode::EncryptedSiv,
            crate::cli::PathModeArg::Cleartext => ObjectPathEncryptionMode::Cleartext,
        };
        session.set_object_path_encryption_mode(mode);
        summary.path_mode = match mode {
            ObjectPathEncryptionMode::EncryptedSiv => {
                rust_lib_s3nomi_app::api::client::KeylessPathMode::Siv
            }
            ObjectPathEncryptionMode::Cleartext => {
                rust_lib_s3nomi_app::api::client::KeylessPathMode::Cleartext
            }
        };
    }

    let mut fallback_vault_passphrase: Option<Zeroizing<String>> = None;
    if summary.requires_vault_passphrase {
        if export_complete_kit.is_some() {
            return Err(S3nomiError::missing_vault_key(
                "Setup kits/tokens (\"m\": \"conn\") use a Vault Passphrase rather than a baked-in keyless vault key (vk), so --export-complete-kit is unavailable; provide a Vault Passphrase and use --seal-profile <PATH> to save an encrypted .s3nomi-profile.v3 instead",
            ));
        }
        let vp = resolve_vault_passphrase(args, "Vault Passphrase: ")?;
        let mut cfg = session.get_config();
        cfg.passphrase = vp.to_string();
        session.update_config(cfg);
        let derived_mk = Zeroizing::new(session.derive_vault_key()?);
        summary.vault_fingerprint =
            rust_lib_s3nomi_app::local_profile::compute_vault_fingerprint(&derived_mk);
        summary.requires_vault_passphrase = false;
        fallback_vault_passphrase = Some(vp);
    }

    let seal_profile_passphrase = if seal_profile.is_some() {
        let lp = if let Some(vp) = fallback_vault_passphrase {
            if has_explicit_local_profile_passphrase(args) {
                resolve_local_profile_passphrase(
                    args,
                    None,
                    "New Local Profile Unlock Passphrase: ",
                )?
            } else {
                vp
            }
        } else {
            resolve_local_profile_passphrase(args, None, "New Local Profile Unlock Passphrase: ")?
        };
        // Validate profile passphrase strength BEFORE mutating remote vault state (canary init).
        let low_warn = rust_lib_s3nomi_app::api::client::validate_local_unlock_passphrase(
            lp.to_string(),
            allow_low_entropy_pin,
        )?;
        Some((lp, low_warn))
    } else {
        None
    };

    let exported_kit_path = if let Some(kit_out) = export_complete_kit {
        let bundle = session.export_complete_recovery_kit_bundle()?;
        let written =
            write_verified_private_output(kit_out, bundle.kit_json.as_bytes(), overwrite)?;
        session.confirm_recovery_kit_backup_saved();
        summary.requires_recovery_kit_backup = false;
        Some(written)
    } else {
        None
    };

    let canary_verified = if !offline {
        session.verify_and_connect()?;
        if session.is_recovery_kit_backup_required() {
            eprintln!(
                "NOTE: Complete Recovery Kit backup is still pending; re-run with --export-complete-kit <PATH> to unlock uploads and initialize .s3nomi-vault-canary.v3."
            );
            false
        } else if session.current_bucket().trim().is_empty() {
            false
        } else {
            session.initialize_bucket_vault_canary(None)?;
            session.verify_active_bucket_vault_epoch(None)?;
            state.save_vault_epoch()?;
            true
        }
    } else {
        false
    };

    let sealed_profile_path = if let (Some(profile_out), Some((lp, low_warn))) =
        (seal_profile, seal_profile_passphrase)
    {
        let min_epoch = state.profile_min_security_epoch();
        let sealed_bytes = Zeroizing::new(session.seal_session_to_profile_bytes(
            lp.to_string(),
            allow_low_entropy_pin,
            Some(min_epoch),
        )?);
        let written = write_verified_private_output(profile_out, &sealed_bytes, overwrite)?;
        state.record_profile_state(
            Path::new(&written),
            &summary.tenant,
            COMPILED_SECURITY_EPOCH,
        )?;
        summary.low_entropy_pin_warning |= low_warn;
        Some(written)
    } else {
        None
    };

    Ok((canary_verified, exported_kit_path, sealed_profile_path))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_claim(
    args: &GlobalArgs,
    input: Option<&str>,
    bip39_stdin: bool,
    seal_profile: Option<&Path>,
    export_complete_kit: Option<&Path>,
    offline: bool,
    allow_low_entropy_pin: bool,
    overwrite: bool,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let posture = if seal_profile.is_some() {
        VaultUnlockPosture::SealedLocalProfile
    } else {
        VaultUnlockPosture::ColdKitOrGuardian
    };

    if (args.local_passphrase_stdin || args.secret_key_stdin || args.passphrase_stdin)
        && (bip39_stdin || input == Some("-"))
    {
        return Err(S3nomiError::invalid_object_key(
            "Cannot read both recovery input and secret passphrase from stdin simultaneously (use --local-passphrase-env / --local-passphrase-file / --secret-key-env)",
        ));
    }

    let session = configure_fresh_session(args)?;
    let mut summary = if bip39_stdin {
        if input.is_some() {
            return Err(S3nomiError::invalid_object_key(
                "--input and --bip39-stdin cannot both be specified",
            ));
        }
        let cfg = ResolvedCliConfig::resolve_with_options(args, Some(state), true, false, false)?.0;
        let raw_phrase_bytes = read_bounded_stdin_zeroizing(4096, "24-word BIP-39 phrase")?;
        let phrase = Zeroizing::new(
            String::from_utf8(raw_phrase_bytes.to_vec())
                .map_err(|_| S3nomiError::missing_vault_key("BIP-39 stdin must be valid UTF-8"))?,
        );
        session.unlock_with_bip39_phrase(
            cfg.endpoint.clone(),
            cfg.tenant.clone(),
            cfg.default_bucket.clone(),
            cfg.access_key.clone(),
            cfg.secret_key.clone(),
            phrase.trim().to_string(),
            posture,
        )?
    } else {
        let input_bytes = if let Some(raw_in) = input {
            read_claim_input_bytes(raw_in)?
        } else if let Some(ref kit_path) = args.kit {
            let kit_str = kit_path.to_str().ok_or_else(|| {
                S3nomiError::filesystem_security("Kit path contains invalid UTF-8")
            })?;
            read_claim_input_bytes(kit_str)?
        } else {
            return Err(S3nomiError::missing_vault_key(
                "Pass --input <PATH_OR_STDIN>, --kit <PATH>, or --bip39-stdin to `s3nomi-cli claim`",
            ));
        };

        if looks_like_qr_uri_or_svg(&input_bytes) {
            let qr_str = String::from_utf8(input_bytes.to_vec())
                .map_err(|_| S3nomiError::internal("QR claim input must be valid UTF-8"))?;
            session.import_claim_qr_payload(qr_str, posture)?
        } else {
            session.import_kit_or_token_from_bytes(input_bytes.to_vec(), posture)?
        }
    };

    let (canary_verified, exported_kit_path, sealed_profile_path) = finalize_claimed_session(
        args,
        &session,
        &mut summary,
        seal_profile,
        export_complete_kit,
        offline,
        allow_low_entropy_pin,
        overwrite,
        state,
    )?;

    let visual_fingerprint = session
        .visual_vault_and_build_fingerprint()
        .unwrap_or_else(|| summary.vault_fingerprint.clone());

    let out = ClaimOutput {
        endpoint: scrub(&summary.endpoint),
        tenant: scrub(&summary.tenant),
        bucket: scrub(&summary.bucket),
        access_key: scrub(&summary.access_key),
        path_mode: path_mode_label(session.get_object_path_encryption_mode()).to_string(),
        requires_recovery_kit_backup: summary.requires_recovery_kit_backup,
        canary_verified,
        visual_fingerprint,
        vault_fingerprint: summary.vault_fingerprint,
        exported_kit_path: exported_kit_path.as_deref().map(scrub),
        sealed_profile_path: sealed_profile_path.as_deref().map(scrub),
        low_entropy_pin_warning: summary.low_entropy_pin_warning,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "CLAIMED Vault -> {}/{} (path_mode={}, canary_verified={}, backup_required={})",
            out.tenant,
            out.bucket,
            out.path_mode,
            out.canary_verified,
            out.requires_recovery_kit_backup
        );
        println!(
            "Visual Vault & Build Fingerprint: {}",
            out.visual_fingerprint
        );
        if let Some(ref p) = out.exported_kit_path {
            println!("Complete Recovery Kit (0600):     {p}");
        }
        if let Some(ref p) = out.sealed_profile_path {
            println!("Sealed Profile (0600):            {p}");
        }
        if out.low_entropy_pin_warning {
            eprintln!("WARNING: Sealed profile uses a lower-entropy tablet PIN.");
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_pair(
    args: &GlobalArgs,
    site_origin: Option<&str>,
    timeout_secs: u64,
    poll_interval_ms: u64,
    seal_profile: Option<&Path>,
    export_complete_kit: Option<&Path>,
    offline: bool,
    allow_low_entropy_pin: bool,
    overwrite: bool,
    send_code: Option<&str>,
    send_kit: Option<&Path>,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let session = configure_fresh_session(args)?;
    let effective_origin = site_origin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_PAIRING_SITE_ORIGIN)
        .to_string();

    if let (Some(code), Some(kit_path)) = (send_code, send_kit) {
        let parsed = normalize_crockford_pair_code_12(code)?;
        let kit_str = kit_path.to_str().ok_or_else(|| {
            S3nomiError::filesystem_security("Pairing kit path contains invalid UTF-8")
        })?;
        let (mut file, _) =
            open_verified_regular_file_read(kit_str, MAX_PAIR_PLAINTEXT_BYTES as u64)?;
        let mut raw = Zeroizing::new(Vec::new());
        file.read_to_end(&mut raw).map_err(|e| {
            S3nomiError::filesystem_security(format!("Failed reading pairing kit '{kit_str}': {e}"))
        })?;

        let payload_bytes = if looks_like_qr_uri_or_svg(&raw) {
            let text = String::from_utf8(raw.to_vec()).map_err(|_| {
                S3nomiError::internal("QR payload in pairing kit must be valid UTF-8")
            })?;
            let extracted =
                rust_lib_s3nomi_app::claim_pairing::extract_claim_or_guardian_qr_payload(&text)?;
            extracted.as_bytes().to_vec()
        } else {
            raw.to_vec()
        };

        session.seal_payload_to_remote_pairing_code(
            Some(effective_origin.clone()),
            code.to_string(),
            payload_bytes,
        )?;
        let slot_id = std::str::from_utf8(&parsed.slot4)
            .unwrap_or("????")
            .to_string();
        let out = PairSendOutput {
            mode: "send".to_string(),
            site_origin: scrub(&effective_origin),
            slot_id,
            sealed: true,
        };
        if args.json {
            print_json(&out).map_err(S3nomiError::internal)?;
        } else {
            println!(
                "PAIR SENT -> slot={} origin={}",
                out.slot_id, out.site_origin
            );
        }
        return Ok(());
    }

    let posture = if seal_profile.is_some() {
        VaultUnlockPosture::SealedLocalProfile
    } else {
        VaultUnlockPosture::ColdKitOrGuardian
    };

    let (handle, info) = session.start_pairing_code_session(Some(effective_origin.clone()))?;
    eprintln!(
        "PAIRING CODE ({}s TTL, origin={}): {}",
        info.expires_in_secs,
        scrub(&info.site_origin),
        info.formatted_code
    );
    let _ = std::io::stderr().flush();

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let poll_step = Duration::from_millis(poll_interval_ms.clamp(25, 10_000));
    let outcome = loop {
        match session.poll_and_apply_pairing_code(&handle, posture)? {
            Some(done) => break done,
            None => {
                let now = Instant::now();
                if now >= deadline {
                    handle.close();
                    return Err(S3nomiError::pairing_slot_expired(format!(
                        "Pairing timed out after {}s waiting on slot {}",
                        timeout_secs.max(1),
                        info.slot_id
                    )));
                }
                std::thread::sleep(poll_step.min(deadline.saturating_duration_since(now)));
            }
        }
    };

    if let Some(mut summary) = outcome.unlocked_profile.clone() {
        let (canary_verified, exported_kit_path, sealed_profile_path) = finalize_claimed_session(
            args,
            &session,
            &mut summary,
            seal_profile,
            export_complete_kit,
            offline,
            allow_low_entropy_pin,
            overwrite,
            state,
        )?;
        let visual_fingerprint = session
            .visual_vault_and_build_fingerprint()
            .unwrap_or_else(|| summary.vault_fingerprint.clone());
        let out = PairReceiveOutput {
            mode: "receive".to_string(),
            site_origin: scrub(&info.site_origin),
            slot_id: info.slot_id,
            endpoint: Some(scrub(&summary.endpoint)),
            tenant: Some(scrub(&summary.tenant)),
            bucket: Some(scrub(&summary.bucket)),
            access_key: Some(scrub(&summary.access_key)),
            path_mode: Some(path_mode_label(session.get_object_path_encryption_mode()).to_string()),
            requires_recovery_kit_backup: summary.requires_recovery_kit_backup,
            canary_verified,
            visual_fingerprint: Some(visual_fingerprint),
            vault_fingerprint: Some(summary.vault_fingerprint),
            exported_kit_path: exported_kit_path.as_deref().map(scrub),
            sealed_profile_path: sealed_profile_path.as_deref().map(scrub),
            received_guardian_share: false,
            has_guardian_manifest: false,
        };
        if args.json {
            print_json(&out).map_err(S3nomiError::internal)?;
        } else {
            println!(
                "PAIRED -> {}/{} (path_mode={}, canary_verified={})",
                out.tenant.as_deref().unwrap_or("-"),
                out.bucket.as_deref().unwrap_or("-"),
                out.path_mode.as_deref().unwrap_or("-"),
                out.canary_verified
            );
            if let Some(ref fp) = out.visual_fingerprint {
                println!("Visual Vault & Build Fingerprint: {fp}");
            }
            if let Some(ref p) = out.sealed_profile_path {
                println!("Sealed Profile (0600):            {p}");
            }
        }
        return Ok(());
    }

    let has_manifest = outcome
        .guardian_quorum_progress
        .as_ref()
        .is_some_and(|p| p.has_manifest_sidecar);
    let out = PairReceiveOutput {
        mode: "receive_guardian_share".to_string(),
        site_origin: scrub(&info.site_origin),
        slot_id: info.slot_id,
        endpoint: None,
        tenant: None,
        bucket: None,
        access_key: None,
        path_mode: None,
        requires_recovery_kit_backup: false,
        canary_verified: false,
        visual_fingerprint: None,
        vault_fingerprint: None,
        exported_kit_path: None,
        sealed_profile_path: None,
        received_guardian_share: true,
        has_guardian_manifest: has_manifest,
    };
    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "PAIRED GUARDIAN SHARE (slot={}, has_manifest={})",
            out.slot_id, out.has_guardian_manifest
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_rotate(
    args: &GlobalArgs,
    site_origin: Option<&str>,
    lang: &str,
    save_kit: Option<&Path>,
    offline: bool,
    allow_low_entropy_pin: bool,
    overwrite: bool,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    let offline_rotate_kit = if let Some(kit_path) = args.kit.as_deref() {
        let parsed = load_recovery_kit_file(kit_path)?;
        if parsed.mode == KitMode::Rotate {
            Some(parsed)
        } else {
            None
        }
    } else {
        None
    };

    let (mut cfg, local_passphrase_opt) = ResolvedCliConfig::resolve_with_options(
        args,
        Some(state),
        true,
        true,
        offline_rotate_kit.is_none(),
    )?;
    let session = cfg.build_session(None)?;
    let _ = session.derive_vault_key()?;
    let posture = if args.profile.is_some() {
        VaultUnlockPosture::SealedLocalProfile
    } else {
        VaultUnlockPosture::ColdKitOrGuardian
    };

    let (source_label, mut summary) = if let Some(ref rot_kit) = offline_rotate_kit {
        let canonical = rot_kit.to_canonical_json_bytes()?;
        let sum = session.import_kit_or_token_from_bytes(canonical.to_vec(), posture)?;
        ("offline_kit".to_string(), sum)
    } else {
        let sum = session.rotate_s3_credentials_via_site(
            site_origin.map(ToString::to_string),
            Some(lang.to_string()),
        )?;
        ("live_site_rotate_key".to_string(), sum)
    };

    if let Some(pm_arg) = args.path_mode {
        let mode: ObjectPathEncryptionMode = match pm_arg {
            crate::cli::PathModeArg::Siv => ObjectPathEncryptionMode::EncryptedSiv,
            crate::cli::PathModeArg::Cleartext => ObjectPathEncryptionMode::Cleartext,
        };
        session.set_object_path_encryption_mode(mode);
    }

    let canary_verified = if !offline {
        session.verify_and_connect()?;
        if !session.is_recovery_kit_backup_required() && !session.current_bucket().trim().is_empty()
        {
            session.verify_active_bucket_vault_epoch(None)?;
            state.save_vault_epoch()?;
            true
        } else {
            false
        }
    } else {
        false
    };

    let (resealed_profile, sealed_profile_path) = if let Some(profile_path) =
        args.profile.as_deref()
    {
        let lp = match local_passphrase_opt {
            Some(p) => p,
            None => {
                resolve_local_profile_passphrase(args, None, "Local Profile Unlock Passphrase: ")?
            }
        };
        let min_epoch = state.profile_min_security_epoch();
        let sealed_bytes = Zeroizing::new(session.seal_session_to_profile_bytes(
            lp.to_string(),
            allow_low_entropy_pin,
            Some(min_epoch),
        )?);
        let written = write_verified_private_output(profile_path, &sealed_bytes, true)?;
        state.record_profile_state(
            Path::new(&written),
            &summary.tenant,
            COMPILED_SECURITY_EPOCH,
        )?;
        (true, Some(written))
    } else {
        (false, None)
    };

    let saved_kit_path = if let Some(kit_out) = save_kit {
        let bundle = session.export_complete_recovery_kit_bundle()?;
        let written =
            write_verified_private_output(kit_out, bundle.kit_json.as_bytes(), overwrite)?;
        Some(written)
    } else {
        None
    };

    let snap_cfg = session.get_config();
    if let Ok(client) = build_http_client_for_advisories(&snap_cfg) {
        emit_advisories_from_client(&client);
    }

    let visual_fingerprint = session
        .visual_vault_and_build_fingerprint()
        .unwrap_or_else(|| summary.vault_fingerprint.clone());
    summary.bucket = session.current_bucket();

    let out = RotateOutput {
        source: source_label,
        endpoint: scrub(&summary.endpoint),
        tenant: scrub(&summary.tenant),
        bucket: scrub(&summary.bucket),
        access_key: scrub(&summary.access_key),
        path_mode: path_mode_label(session.get_object_path_encryption_mode()).to_string(),
        canary_verified,
        resealed_profile,
        sealed_profile_path: sealed_profile_path.as_deref().map(scrub),
        saved_kit_path: saved_kit_path.as_deref().map(scrub),
        visual_fingerprint,
        vault_fingerprint: summary.vault_fingerprint,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "ROTATED S3 Credentials ({}) -> tenant={} bucket={} ak={} (path_mode={}, canary_verified={}, resealed_profile={})",
            out.source,
            out.tenant,
            out.bucket,
            out.access_key,
            out.path_mode,
            out.canary_verified,
            out.resealed_profile
        );
        println!(
            "Visual Vault & Build Fingerprint: {}",
            out.visual_fingerprint
        );
        if let Some(ref p) = out.sealed_profile_path {
            println!("Re-sealed Profile (0600):         {p}");
        }
        if let Some(ref p) = out.saved_kit_path {
            println!("Refreshed Recovery Kit (0600):    {p}");
        }
    }
    Ok(())
}

fn build_http_client_for_advisories(
    cfg: &ConnectionConfig,
) -> Result<rust_lib_s3nomi_app::s3_client::S3HttpClient, S3nomiError> {
    if cfg.endpoint.trim().is_empty() || cfg.access_key.trim().is_empty() {
        return Err(S3nomiError::new(
            S3nomiErrorCode::InvalidEndpoint,
            "No client configured",
        ));
    }
    Ok(rust_lib_s3nomi_app::s3_client::S3HttpClient::new(
        cfg.endpoint.clone(),
        cfg.access_key.clone(),
        cfg.secret_key.clone(),
    ))
}
