use crate::auth::{
    ensure_safe_non_symlink_dir, prompt_secret_tty, read_verified_secret_file,
    write_atomic_private_file_with_overwrite, CliStateStore, ResolvedCliConfig,
};
use crate::cli::{GlobalArgs, GuardianCommands, PathModeArg};
use crate::output::{print_json, scrub, scrub_diagnostic_inline, three_word_fingerprint};
use rust_lib_s3nomi_app::crypto_v3::{
    ct_eq_bytes, derive_key_from_passphrase_sync, derive_master_key_from_vault_key,
};
use rust_lib_s3nomi_app::errors::S3nomiError;
use rust_lib_s3nomi_app::fs_security::open_verified_regular_file_read;
use rust_lib_s3nomi_app::guardian_recovery::{
    build_recovered_live_session_from_claim, combine_guardian_shares, decode_guardian_share_input,
    decode_guardian_share_or_kit_or_svg_input, mint_guardian_share_set,
    mount_guardian_offline_manifest_session, render_guardian_fridge_sheet_svg,
    render_guardian_plain_matrix_svg, seal_manifest_for_guardian_set,
    DecodedGuardianShareWithManifest, GuardianClaimPayloadV1, GuardianKitFileV1, GuardianPathMode,
    GuardianShareCardV1, GUARDIAN_FRAGMENT_URI_PREFIX, GUARDIAN_QR_URI_PREFIX,
    MAX_GUARDIAN_KIT_JSON_BYTES, MAX_GUARDIAN_MANIFEST_BYTES,
};
use rust_lib_s3nomi_app::local_profile::ProfilePathMode;
use rust_lib_s3nomi_app::s3_utils::{
    ensure_endpoint_secure_transport, validate_bucket_name, validate_tenant_name,
};
use rust_lib_s3nomi_app::share_links::{decode_base64url_nopad_bounded, encode_base64url_nopad};
use serde::Serialize;
use std::io::{IsTerminal, Read};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_VAULT_KEY_FILE_BYTES: u64 = 4096;

#[derive(Serialize)]
struct GuardianMintOutput {
    set_badge: String,
    threshold: u8,
    total: u8,
    endpoint: String,
    tenant: String,
    bucket: String,
    path_mode: String,
    has_sealed_manifest: bool,
    fridge_sheet_svg: String,
    share_files: Vec<String>,
    kit_files: Vec<String>,
}

#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
struct GuardianCombineOutput {
    set_badge: String,
    threshold: u8,
    total: u8,
    endpoint: String,
    tenant: String,
    bucket: String,
    path_mode: String,
    #[zeroize(skip)]
    key_domain: &'static str,
    vault_fingerprint: String,
    saved_claim_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_key_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault_key_b64url: Option<String>,
}

#[derive(Serialize)]
struct GuardianRescueItemOutput {
    key: String,
    size_bytes: u64,
    data_map: String,
    is_standalone: bool,
}

#[derive(Serialize)]
struct GuardianRescueOutput {
    mode: String,
    set_badge: String,
    threshold: u8,
    total: u8,
    endpoint: String,
    tenant: String,
    bucket: String,
    path_mode: String,
    vault_fingerprint: String,
    gateway_verified: Option<bool>,
    object_count: usize,
    objects: Vec<GuardianRescueItemOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    downloaded_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    saved_path: Option<String>,
}

impl From<PathModeArg> for GuardianPathMode {
    fn from(arg: PathModeArg) -> Self {
        match arg {
            PathModeArg::Siv => GuardianPathMode::Siv,
            PathModeArg::Cleartext => GuardianPathMode::Cleartext,
        }
    }
}

fn decode_vault_key_text(raw: &str) -> Result<Zeroizing<[u8; 32]>, S3nomiError> {
    let trimmed = Zeroizing::new(raw.trim().to_string());
    if trimmed.len() == 64 {
        let mut key = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(trimmed.as_bytes(), &mut *key).map_err(|_| {
            S3nomiError::missing_vault_key("Vault key hex contains invalid hexadecimal characters")
        })?;
        if ct_eq_bytes(&key, &[0u8; 32]) {
            return Err(S3nomiError::missing_vault_key(
                "All-zero 256-bit vault key is rejected",
            ));
        }
        return Ok(key);
    }
    if trimmed.len() == 43 {
        let decoded = decode_base64url_nopad_bounded(trimmed.as_str(), 32)
            .map_err(|_| S3nomiError::missing_vault_key("Malformed base64url vault key"))?;
        if decoded.len() != 32 {
            return Err(S3nomiError::missing_vault_key(
                "Decoded base64url vault key must be 32 bytes",
            ));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&decoded);
        if ct_eq_bytes(&key, &[0u8; 32]) {
            return Err(S3nomiError::missing_vault_key(
                "All-zero 256-bit vault key is rejected",
            ));
        }
        return Ok(key);
    }
    Err(S3nomiError::missing_vault_key(
        "Vault key must be 64 hex characters or 43 base64url_nopad characters",
    ))
}

type ResolvedMintKeys = (Zeroizing<[u8; 32]>, Option<Zeroizing<[u8; 32]>>);

#[allow(clippy::too_many_arguments)]
fn resolve_mint_keys(
    cfg: &mut ResolvedCliConfig,
    tenant: &str,
    master_key_hex: Option<&str>,
    master_key_file: Option<&Path>,
    keyless_vault_key_hex: Option<&str>,
    keyless_vault_key_file: Option<&Path>,
    legacy_vault_key_hex: Option<&str>,
    legacy_vault_key_file: Option<&Path>,
) -> Result<ResolvedMintKeys, S3nomiError> {
    if legacy_vault_key_hex.is_some() || legacy_vault_key_file.is_some() {
        return Err(S3nomiError::missing_vault_key(
            "Ambiguous legacy flags --vault-key-hex / --vault-key-file were removed to prevent double-KDF vault lockouts. Pass --master-key-hex/--master-key-file for a post-KDF master_key, or --keyless-vault-key-hex/--keyless-vault-key-file for a pre-KDF Complete Recovery Kit vk.",
        ));
    }
    if let Ok(env_legacy) = std::env::var("S3NOMI_VAULT_KEY_HEX") {
        let env_guard = Zeroizing::new(env_legacy);
        if !env_guard.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Ambiguous legacy env var S3NOMI_VAULT_KEY_HEX was removed to prevent double-KDF vault lockouts. Set S3NOMI_MASTER_KEY_HEX (post-KDF) or S3NOMI_KEYLESS_VAULT_KEY_HEX (pre-KDF).",
            ));
        }
    }

    if let Some(raw_hex) = master_key_hex {
        eprintln!(
            "WARNING [OpSec]: Passing --master-key-hex on the command line can expose secrets in process listings; prefer --master-key-file or passphrase derivation"
        );
        return Ok((decode_vault_key_text(raw_hex)?, None));
    }
    if let Some(mk_path) = master_key_file {
        let content = read_verified_secret_file(mk_path, MAX_VAULT_KEY_FILE_BYTES)?;
        return Ok((decode_vault_key_text(&content)?, None));
    }
    if let Some(raw_hex) = keyless_vault_key_hex {
        eprintln!(
            "WARNING [OpSec]: Passing --keyless-vault-key-hex on the command line can expose secrets in process listings; prefer --keyless-vault-key-file"
        );
        let kvk = decode_vault_key_text(raw_hex)?;
        let mk = Zeroizing::new(derive_master_key_from_vault_key(&kvk, tenant)?);
        return Ok((mk, Some(kvk)));
    }
    if let Some(kvk_path) = keyless_vault_key_file {
        let content = read_verified_secret_file(kvk_path, MAX_VAULT_KEY_FILE_BYTES)?;
        let kvk = decode_vault_key_text(&content)?;
        let mk = Zeroizing::new(derive_master_key_from_vault_key(&kvk, tenant)?);
        return Ok((mk, Some(kvk)));
    }
    let env_mk_opt = std::env::var("S3NOMI_MASTER_KEY_HEX")
        .ok()
        .map(Zeroizing::new)
        .filter(|s| !s.trim().is_empty());
    let env_kvk_opt = std::env::var("S3NOMI_KEYLESS_VAULT_KEY_HEX")
        .ok()
        .map(Zeroizing::new)
        .filter(|s| !s.trim().is_empty());
    if env_mk_opt.is_some() && env_kvk_opt.is_some() {
        return Err(S3nomiError::missing_vault_key(
            "Both S3NOMI_MASTER_KEY_HEX and S3NOMI_KEYLESS_VAULT_KEY_HEX are set; set only one to avoid key-domain ambiguity.",
        ));
    }
    if let Some(env_guard) = env_mk_opt {
        return Ok((decode_vault_key_text(&env_guard)?, None));
    }
    if let Some(env_guard) = env_kvk_opt {
        let kvk = decode_vault_key_text(&env_guard)?;
        let mk = Zeroizing::new(derive_master_key_from_vault_key(&kvk, tenant)?);
        return Ok((mk, Some(kvk)));
    }

    if let Some(mk) = cfg.prederived_master_key {
        let kvk = cfg.keyless_vault_key.map(Zeroizing::new);
        return Ok((Zeroizing::new(mk), kvk));
    }

    if cfg.passphrase.trim().is_empty() && std::io::stdin().is_terminal() {
        let prompted = prompt_secret_tty("Vault Passphrase: ")?;
        cfg.passphrase = prompted.to_string();
    }
    if cfg.passphrase.trim().is_empty() {
        return Err(S3nomiError::missing_vault_key(
            "Key or passphrase is required to mint Guardian shares (pass --master-key-file, --keyless-vault-key-file, --master-key-hex, --keyless-vault-key-hex, S3NOMI_MASTER_KEY_HEX, S3NOMI_KEYLESS_VAULT_KEY_HEX, or S3NOMI_PASSPHRASE / --passphrase-*)",
        ));
    }

    let key = Zeroizing::new(derive_key_from_passphrase_sync(&cfg.passphrase, tenant)?);
    cfg.passphrase.zeroize();
    cfg.passphrase.clear();
    Ok((key, None))
}

fn load_single_share_or_kit(arg: &str) -> Result<DecodedGuardianShareWithManifest, S3nomiError> {
    let trimmed = arg.trim();
    let trimmed_bytes = trimmed.as_bytes();
    if trimmed_bytes
        .get(..GUARDIAN_QR_URI_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(GUARDIAN_QR_URI_PREFIX.as_bytes()))
        || trimmed_bytes
            .get(..GUARDIAN_FRAGMENT_URI_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(GUARDIAN_FRAGMENT_URI_PREFIX.as_bytes()))
        || rust_lib_s3nomi_app::local_profile::is_opaque_qr_base32_token_shape(trimmed)
    {
        let card = decode_guardian_share_input(trimmed_bytes)?;
        return Ok((card, None));
    }
    if trimmed.contains("://") {
        return Err(S3nomiError::guardian_share_corrupt(
            "Unrecognized guardian share URI scheme or prefix (expected scheme-free Base32 token, S3NOMI://GUARDIAN/V1/..., or s3nomi://guardian/v1#...)",
        ));
    }

    let (mut file, _) = open_verified_regular_file_read(arg, MAX_GUARDIAN_KIT_JSON_BYTES as u64)
        .map_err(|e| S3nomiError::new(e.code, scrub_diagnostic_inline(&e.message)))?;
    let mut raw = Zeroizing::new(Vec::new());
    file.read_to_end(&mut raw).map_err(|e| {
        let safe_arg = scrub_diagnostic_inline(arg);
        S3nomiError::filesystem_security(format!("Failed reading share file '{safe_arg}': {e}"))
    })?;

    decode_guardian_share_or_kit_or_svg_input(&raw)
}

type LoadedGuardianShareInputs = (Vec<GuardianShareCardV1>, Option<Zeroizing<Vec<u8>>>);

fn load_share_inputs(share_args: &[String]) -> Result<LoadedGuardianShareInputs, S3nomiError> {
    let mut cards: Vec<GuardianShareCardV1> = Vec::with_capacity(share_args.len());
    let mut attached_manifest: Option<Zeroizing<Vec<u8>>> = None;
    for arg in share_args {
        let (card, opt_manifest) = match load_single_share_or_kit(arg) {
            Ok(pair) => pair,
            Err(err) => {
                for c in &mut cards {
                    c.zeroize();
                }
                cards.clear();
                if let Some(mut m) = attached_manifest.take() {
                    m.zeroize();
                }
                return Err(err);
            }
        };
        if let Some(mut manifest) = opt_manifest {
            if attached_manifest.is_none() && !manifest.is_empty() {
                attached_manifest = Some(manifest);
            } else {
                manifest.zeroize();
            }
        }
        cards.push(card);
    }
    Ok((cards, attached_manifest))
}

fn vault_fingerprint_from_key(vk: &[u8; 32]) -> String {
    let digest = blake3::keyed_hash(vk, b"s3nomi-v3-visual-vault-fingerprint");
    three_word_fingerprint(digest.as_bytes())
}

pub fn cmd_guardian(
    args: &GlobalArgs,
    action: &GuardianCommands,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    match action {
        GuardianCommands::Mint {
            master_key_hex,
            master_key_file,
            keyless_vault_key_hex,
            keyless_vault_key_file,
            vault_key_hex,
            vault_key_file,
            threshold,
            total,
            manifest,
            out_dir,
            plain_matrix,
            overwrite,
        } => {
            let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, false)?;
            if cfg.tenant.trim().is_empty() {
                return Err(S3nomiError::invalid_tenant_name(
                    "Tenant ID is required for guardian mint (pass --tenant or S3NOMI_TENANT)",
                ));
            }
            if cfg.default_bucket.trim().is_empty() {
                return Err(S3nomiError::invalid_bucket_name(
                    "Bucket name is required for guardian mint (pass --bucket or S3NOMI_BUCKET)",
                ));
            }

            let endpoint = cfg.endpoint.trim().to_string();
            let tenant = cfg.tenant.trim().to_string();
            let bucket = cfg.default_bucket.trim().to_string();
            ensure_endpoint_secure_transport(&endpoint)?;
            validate_tenant_name(&tenant)?;
            validate_bucket_name(&bucket)?;

            let (mk, opt_kvk) = resolve_mint_keys(
                &mut cfg,
                &tenant,
                master_key_hex.as_deref(),
                master_key_file.as_deref(),
                keyless_vault_key_hex.as_deref(),
                keyless_vault_key_file.as_deref(),
                vault_key_hex.as_deref(),
                vault_key_file.as_deref(),
            )?;

            let effective_path_mode: GuardianPathMode = if let Some(pm) = args.path_mode {
                pm.into()
            } else if args.profile.is_some() || args.kit.is_some() || args.guardian_claim.is_some()
            {
                match cfg.path_mode {
                    ProfilePathMode::Siv => GuardianPathMode::Siv,
                    ProfilePathMode::Cleartext => GuardianPathMode::Cleartext,
                }
            } else {
                GuardianPathMode::Siv
            };
            let claim = GuardianClaimPayloadV1 {
                endpoint: endpoint.clone(),
                tenant: tenant.clone(),
                bucket: bucket.clone(),
                access_key: cfg.access_key.clone(),
                secret_key: cfg.secret_key.clone(),
                vault_key: *mk,
                keyless_vault_key: opt_kvk.map(|k| *k),
                path_mode: effective_path_mode,
            };
            claim.validate()?;

            let sealed_manifest_bytes = match manifest.as_deref() {
                Some(manifest_path) => {
                    let manifest_str = manifest_path.to_str().ok_or_else(|| {
                        S3nomiError::filesystem_security("Manifest path contains invalid UTF-8")
                    })?;
                    let (mut file, _) = open_verified_regular_file_read(
                        manifest_str,
                        MAX_GUARDIAN_MANIFEST_BYTES as u64,
                    )?;
                    let mut plain = Zeroizing::new(Vec::new());
                    file.read_to_end(&mut plain).map_err(|e| {
                        S3nomiError::filesystem_security(format!(
                            "Failed reading manifest '{}': {e}",
                            manifest_path.display()
                        ))
                    })?;
                    Some(plain)
                }
                None => None,
            };

            let minted = mint_guardian_share_set(&claim, *threshold, *total)?;
            let sealed_for_kit = match sealed_manifest_bytes.as_deref() {
                Some(plain) => Some(seal_manifest_for_guardian_set(&minted.k_rec, plain)?),
                None => None,
            };

            let verified_out_dir = ensure_safe_non_symlink_dir(out_dir)?;
            let mut share_files = Vec::with_capacity(minted.shares.len());
            let mut kit_files = Vec::new();

            for card in &minted.shares {
                let share_path =
                    verified_out_dir.join(format!("share-{}.s3nomi-guardian", card.share_index));
                write_atomic_private_file_with_overwrite(
                    &verified_out_dir,
                    &share_path,
                    &card.wire,
                    *overwrite,
                )?;
                share_files.push(scrub(&share_path.display().to_string()));

                if card.share_index >= 2 {
                    if let Some(ref sealed) = sealed_for_kit {
                        let kit = GuardianKitFileV1::from_card_and_optional_manifest(
                            card,
                            Some(sealed.as_slice()),
                        )?;
                        let kit_bytes = kit.to_json_bytes()?;
                        let kit_path = verified_out_dir
                            .join(format!("share-{}.s3nomi-guardian-kit", card.share_index));
                        write_atomic_private_file_with_overwrite(
                            &verified_out_dir,
                            &kit_path,
                            &kit_bytes,
                            *overwrite,
                        )?;
                        kit_files.push(scrub(&kit_path.display().to_string()));
                    }
                }
            }

            let first_share = minted
                .shares
                .first()
                .ok_or_else(|| S3nomiError::internal("Minted Guardian set unexpectedly empty"))?;
            let (svg_text, svg_filename, svg_label) = if *plain_matrix {
                (
                    render_guardian_plain_matrix_svg(first_share)?,
                    "share-1-plain-matrix.svg",
                    "Plain Matrix (SVG 0600)",
                )
            } else {
                (
                    render_guardian_fridge_sheet_svg(first_share)?,
                    "share-1-fridge-sheet.svg",
                    "Fridge Safety Card (SVG 0600)",
                )
            };
            let svg_path = verified_out_dir.join(svg_filename);
            write_atomic_private_file_with_overwrite(
                &verified_out_dir,
                &svg_path,
                svg_text.as_bytes(),
                *overwrite,
            )?;

            let out = GuardianMintOutput {
                set_badge: minted.set_badge.clone(),
                threshold: minted.threshold,
                total: minted.total,
                endpoint: scrub(&endpoint),
                tenant: scrub(&tenant),
                bucket: scrub(&bucket),
                path_mode: claim.path_mode.as_wire_str().to_string(),
                has_sealed_manifest: sealed_for_kit.is_some(),
                fridge_sheet_svg: scrub(&svg_path.display().to_string()),
                share_files,
                kit_files,
            };

            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!(
                    "MINTED Guardian Set {} ({}-of-{}, mode={}, manifest_kits={})",
                    out.set_badge, out.threshold, out.total, out.path_mode, out.has_sealed_manifest
                );
                println!("{svg_label}: {}", out.fridge_sheet_svg);
                for f in &out.share_files {
                    println!("Share (0600): {f}");
                }
                for k in &out.kit_files {
                    println!("Helper Kit (0600): {k}");
                }
            }
            Ok(())
        }

        GuardianCommands::Combine {
            shares,
            output,
            overwrite,
            reveal_secrets,
        } => {
            let (cards, _) = load_share_inputs(shares)?;
            let (claim, _k_rec) = combine_guardian_shares(&cards)?;
            let first_card = cards
                .first()
                .ok_or_else(|| S3nomiError::guardian_insufficient_shares("No shares supplied"))?;
            let set_badge = first_card.set_badge.clone();
            let threshold = first_card.threshold;
            let total = first_card.total;

            let saved_claim_path = if let Some(out_path) = output.as_deref() {
                let parent = out_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let verified_parent = ensure_safe_non_symlink_dir(parent)?;
                let target_path = if out_path.is_absolute() {
                    out_path.to_path_buf()
                } else {
                    let leaf = out_path.file_name().ok_or_else(|| {
                        S3nomiError::filesystem_security("Output claim path missing filename")
                    })?;
                    verified_parent.join(leaf)
                };
                let claim_json = claim.to_canonical_claim_json()?;
                write_atomic_private_file_with_overwrite(
                    &verified_parent,
                    &target_path,
                    &claim_json,
                    *overwrite,
                )?;
                Some(scrub(&target_path.display().to_string()))
            } else {
                None
            };

            let fp = vault_fingerprint_from_key(&claim.vault_key);
            let (ak_opt, sk_opt, vk_hex_opt, vk_b64_opt) = if *reveal_secrets {
                let vk_b64 = encode_base64url_nopad(&claim.vault_key)?;
                (
                    Some(claim.access_key.clone()),
                    Some(claim.secret_key.clone()),
                    Some(hex::encode(claim.vault_key)),
                    Some(vk_b64.to_string()),
                )
            } else {
                (None, None, None, None)
            };

            let out = GuardianCombineOutput {
                set_badge,
                threshold,
                total,
                endpoint: scrub(&claim.endpoint),
                tenant: scrub(&claim.tenant),
                bucket: scrub(&claim.bucket),
                path_mode: claim.path_mode.as_wire_str().to_string(),
                key_domain: "master",
                vault_fingerprint: fp,
                saved_claim_path,
                access_key: ak_opt,
                secret_key: sk_opt,
                vault_key_hex: vk_hex_opt,
                vault_key_b64url: vk_b64_opt,
            };

            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!(
                    "COMBINED Guardian Set {} ({}-of-{})",
                    out.set_badge, out.threshold, out.total
                );
                println!("Endpoint:          {}", out.endpoint);
                println!("Tenant / Bucket:   {} / {}", out.tenant, out.bucket);
                println!("Path Mode:         {}", out.path_mode);
                println!("Vault Fingerprint: {}", out.vault_fingerprint);
                if let Some(ref p) = out.saved_claim_path {
                    println!("Saved Claim (0600): {p}");
                }
                if *reveal_secrets {
                    if let (Some(ak), Some(sk), Some(vh), Some(vb)) = (
                        out.access_key.as_deref(),
                        out.secret_key.as_deref(),
                        out.vault_key_hex.as_deref(),
                        out.vault_key_b64url.as_deref(),
                    ) {
                        println!("Access Key:        {}", scrub(ak));
                        println!("Secret Key:        {}", scrub(sk));
                        println!("Master Key (hex):  {vh} (post-KDF)");
                        println!("Master Key (b64u): {vb} (post-KDF)");
                    }
                } else {
                    println!("Secrets:           [REDACTED — pass --reveal-secrets or -o <file>]");
                }
            }
            Ok(())
        }

        GuardianCommands::Rescue {
            shares,
            sealed_manifest,
            list,
            key,
            output,
            overwrite,
            verify_gateway,
        } => {
            if key.is_some() && output.is_none() {
                return Err(S3nomiError::invalid_object_key(
                    "-o <dest_path> is required when --key is passed to `guardian rescue`",
                ));
            }

            let (cards, kit_sealed_manifest) = load_share_inputs(shares)?;
            let (claim, k_rec) = combine_guardian_shares(&cards)?;
            let effective_claim = {
                let mut updated = claim.clone();
                if let Some(pm) = args.path_mode {
                    updated.path_mode = pm.into();
                }
                updated
            };
            let first_card = cards
                .first()
                .ok_or_else(|| S3nomiError::guardian_insufficient_shares("No shares supplied"))?;
            let set_badge = first_card.set_badge.clone();
            let threshold = first_card.threshold;
            let total = first_card.total;
            let fp = vault_fingerprint_from_key(&effective_claim.vault_key);

            let explicit_sealed: Option<Zeroizing<Vec<u8>>> = match sealed_manifest.as_deref() {
                Some(path) => {
                    let path_str = path.to_str().ok_or_else(|| {
                        S3nomiError::filesystem_security(
                            "Sealed manifest path contains invalid UTF-8",
                        )
                    })?;
                    let (mut file, _) = open_verified_regular_file_read(
                        path_str,
                        (MAX_GUARDIAN_MANIFEST_BYTES + 4096) as u64,
                    )
                    .map_err(|e| S3nomiError::new(e.code, scrub_diagnostic_inline(&e.message)))?;
                    let mut buf = Zeroizing::new(Vec::new());
                    file.read_to_end(&mut buf).map_err(|e| {
                        let safe_disp = scrub_diagnostic_inline(&path.display().to_string());
                        S3nomiError::filesystem_security(format!(
                            "Failed reading sealed manifest '{safe_disp}': {e}"
                        ))
                    })?;
                    Some(buf)
                }
                None => kit_sealed_manifest,
            };

            let mut gateway_verified = None;
            let (mode_label, objects_meta, downloaded_key, saved_path) =
                if let Some(ref sealed_bytes) = explicit_sealed {
                    let (session, imported) = mount_guardian_offline_manifest_session(
                        &effective_claim,
                        &k_rec,
                        sealed_bytes,
                    )?;
                    let listed_objects = imported.objects;
                    if !args.oob_seed.is_empty() {
                        session.set_custom_oob_bootstrap_seeds(args.oob_seed.clone())?;
                    }
                    let (dl_key, dl_path) = if let Some(ref k) = key {
                        let out_path = output.as_deref().ok_or_else(|| {
                            S3nomiError::invalid_object_key("-o <dest_path> is required with --key")
                        })?;
                        let out_str = out_path.to_str().ok_or_else(|| {
                            S3nomiError::filesystem_security(
                                "Output destination path contains invalid UTF-8",
                            )
                        })?;
                        let saved = session.download_object_to_path_mode(
                            k.clone(),
                            out_str.to_string(),
                            *overwrite,
                            None,
                            false,
                        )?;
                        (Some(scrub(k)), Some(scrub(&saved)))
                    } else {
                        (None, None)
                    };

                    if *verify_gateway {
                        let live = build_recovered_live_session_from_claim(&effective_claim)?;
                        if !args.oob_seed.is_empty() {
                            live.set_custom_oob_bootstrap_seeds(args.oob_seed.clone())?;
                        }
                        live.verify_and_connect()?;
                        live.verify_active_bucket_vault_epoch(Some(
                            effective_claim.bucket.clone(),
                        ))?;
                        state.save_vault_epoch()?;
                        gateway_verified = Some(true);
                    }

                    (
                        "offline_manifest_oob".to_string(),
                        listed_objects,
                        dl_key,
                        dl_path,
                    )
                } else {
                    let session = build_recovered_live_session_from_claim(&effective_claim)?;
                    if !args.oob_seed.is_empty() {
                        session.set_custom_oob_bootstrap_seeds(args.oob_seed.clone())?;
                    }
                    session.verify_and_connect()?;
                    session
                        .verify_active_bucket_vault_epoch(Some(effective_claim.bucket.clone()))?;
                    state.save_vault_epoch()?;
                    gateway_verified = Some(true);

                    let (dl_key, dl_path) = if let Some(ref k) = key {
                        let out_path = output.as_deref().ok_or_else(|| {
                            S3nomiError::invalid_object_key("-o <dest_path> is required with --key")
                        })?;
                        let out_str = out_path.to_str().ok_or_else(|| {
                            S3nomiError::filesystem_security(
                                "Output destination path contains invalid UTF-8",
                            )
                        })?;
                        let saved = session.download_object_to_path_mode(
                            k.clone(),
                            out_str.to_string(),
                            *overwrite,
                            Some(effective_claim.bucket.clone()),
                            false,
                        )?;
                        (Some(scrub(k)), Some(scrub(&saved)))
                    } else {
                        (None, None)
                    };

                    let listed = if *list || key.is_none() {
                        session.list_objects()
                    } else {
                        Vec::new()
                    };
                    ("live_gateway".to_string(), listed, dl_key, dl_path)
                };

            let items: Vec<GuardianRescueItemOutput> = objects_meta
                .iter()
                .map(|o| GuardianRescueItemOutput {
                    key: scrub(&o.key),
                    size_bytes: o.size_bytes.max(o.file_length),
                    data_map: scrub(&o.data_map),
                    is_standalone: o.is_standalone,
                })
                .collect();

            let out = GuardianRescueOutput {
                mode: mode_label,
                set_badge,
                threshold,
                total,
                endpoint: scrub(&effective_claim.endpoint),
                tenant: scrub(&effective_claim.tenant),
                bucket: scrub(&effective_claim.bucket),
                path_mode: effective_claim.path_mode.as_wire_str().to_string(),
                vault_fingerprint: fp,
                gateway_verified,
                object_count: items.len(),
                objects: items,
                downloaded_key: downloaded_key.clone(),
                saved_path: saved_path.clone(),
            };

            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!(
                    "RESCUE ({}) Set {} ({}-of-{}) -> {}/{} ({} objects, fingerprint={})",
                    out.mode,
                    out.set_badge,
                    out.threshold,
                    out.total,
                    out.tenant,
                    out.bucket,
                    out.object_count,
                    out.vault_fingerprint
                );
                if let (Some(k), Some(p)) = (downloaded_key, saved_path) {
                    println!("RECOVERED OBJECT: {k} -> {p}");
                } else if *list || !out.objects.is_empty() {
                    for o in &out.objects {
                        println!("{:>12}  {}  {}", o.size_bytes, o.data_map, o.key);
                    }
                }
            }
            Ok(())
        }
    }
}
