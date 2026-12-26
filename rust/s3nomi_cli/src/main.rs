mod auth;
mod cli;
mod guardian_cmds;
mod onboarding_cmds;
mod output;
mod release_cmds;
mod share_cmds;
mod vault_cmds;

#[cfg(test)]
mod tests;

use auth::{configure_global_transport, CliStateStore};
use clap::Parser;
use cli::{Cli, Commands};
use output::scrub_error;
use rust_lib_s3nomi_app::errors::S3nomiError;
use rust_lib_s3nomi_app::oob_read::{
    resolve_oob_bootstrap_peers_for_ipv6, set_oob_ipv4_only_global, OobBootstrapSource,
};
use std::process::ExitCode;

/// Applies global IPv4-only Out-of-Band QUIC policy (`--ipv4-only` / `S3NOMI_IPV4_ONLY` /
/// route-asymmetry detection) and fails closed if custom bootstrap seeds contain only `/ip6/`
/// multiaddrs while IPv4-only mode is enforced.
fn configure_oob_ipv4_only_policy(
    cli_ipv4_only: bool,
    oob_seeds: &[String],
) -> Result<(), S3nomiError> {
    let effective_ipv6 = set_oob_ipv4_only_global(cli_ipv4_only);
    if !effective_ipv6 && !oob_seeds.is_empty() {
        let source = OobBootstrapSource::from_endpoint_and_custom_seeds(None, oob_seeds)?;
        if matches!(source, OobBootstrapSource::CustomSeeds(_)) {
            let _ = resolve_oob_bootstrap_peers_for_ipv6(&source, false)?;
        }
    }
    Ok(())
}

#[inline(never)]
fn dispatch(cli: Cli) -> Result<(), S3nomiError> {
    configure_oob_ipv4_only_policy(cli.ipv4_only, &cli.global.oob_seed)?;
    configure_global_transport(&cli.global)?;
    let state = CliStateStore::open(cli.global.state_dir.as_deref())?;

    match &cli.command {
        Commands::Put {
            local_path,
            target,
            standalone,
            sync,
            verify_on_commit,
            overwrite,
            datamap_mode,
        } => vault_cmds::cmd_put(
            &cli.global,
            local_path,
            target,
            vault_cmds::PutOptions {
                standalone: *standalone,
                sync: *sync,
                verify_on_commit: *verify_on_commit,
                overwrite: *overwrite,
                datamap_mode: *datamap_mode,
            },
            &state,
        ),
        Commands::Mb {
            bucket,
            datamap_mode,
        } => vault_cmds::cmd_mb_with_state(&cli.global, bucket, *datamap_mode, Some(&state)),
        Commands::DatamapEncryption { action } => {
            vault_cmds::cmd_datamap_encryption_with_state(&cli.global, action, Some(&state))
        }
        Commands::Get {
            target,
            output,
            raw_ciphertext,
            force_gateway_https,
            overwrite,
        } => vault_cmds::cmd_get(
            &cli.global,
            target,
            output,
            *raw_ciphertext,
            *force_gateway_https,
            *overwrite,
            &state,
        ),
        Commands::Ls { target, versions } => {
            vault_cmds::cmd_ls_with_state(&cli.global, target.as_deref(), *versions, Some(&state))
        }
        Commands::Cp { src, dst } => vault_cmds::cmd_cp(&cli.global, src, dst, &state),
        Commands::Rm {
            target,
            recursive,
            version_id,
        } => vault_cmds::cmd_rm(
            &cli.global,
            target,
            *recursive,
            version_id.as_deref(),
            &state,
        ),
        Commands::Sync {
            src,
            dst,
            delete,
            standalone,
            overwrite,
        } => vault_cmds::cmd_sync(
            &cli.global,
            src,
            dst,
            *delete,
            *standalone,
            *overwrite,
            &state,
        ),
        Commands::Versioning { action } => {
            vault_cmds::cmd_versioning_with_state(&cli.global, action, Some(&state))
        }
        Commands::Manifest { action } => {
            vault_cmds::cmd_manifest_with_state(&cli.global, action, Some(&state))
        }
        Commands::Status { target } => {
            vault_cmds::cmd_status(&cli.global, target.as_deref(), &state)
        }
        Commands::Notices { ack } => {
            vault_cmds::cmd_notices_with_state(&cli.global, ack.as_deref(), Some(&state))
        }
        Commands::Doctor { offline, profile } => {
            release_cmds::cmd_doctor(&cli.global, *offline, profile.as_deref(), &state)
        }
        Commands::Share { action } => share_cmds::cmd_share(&cli.global, action, &state),
        Commands::OpenShare {
            share_url,
            output,
            gateway_endpoint,
            overwrite,
        } => share_cmds::cmd_open_share(
            &cli.global,
            share_url,
            output,
            gateway_endpoint.as_deref(),
            *overwrite,
        ),
        Commands::AuditWeb {
            web_origin,
            manifest,
            surface,
            require_p2p_witness,
            skip_p2p_witness,
        } => release_cmds::cmd_audit_web(
            &cli.global,
            web_origin.as_deref(),
            manifest.as_deref(),
            *surface,
            *require_p2p_witness,
            *skip_p2p_witness,
            &state,
        ),
        Commands::SignRelease {
            keygen,
            verify_embedded_root,
            print_rust_pubkey,
            version,
            monotonic_seq,
            min_allowed_seq,
            issued_at,
            expires_at,
            expires_in_days,
            artifacts_dir,
            targets,
            web_assets_manifest,
            shared_libs,
            signing_key_file,
            signing_key_stdin,
            out_dir,
            overwrite,
        } => release_cmds::cmd_sign_release(
            &cli.global,
            keygen.as_deref(),
            *verify_embedded_root,
            *print_rust_pubkey,
            version.as_deref(),
            *monotonic_seq,
            *min_allowed_seq,
            *issued_at,
            *expires_at,
            *expires_in_days,
            artifacts_dir.as_deref(),
            targets,
            web_assets_manifest.as_deref(),
            shared_libs,
            signing_key_file.as_deref(),
            *signing_key_stdin,
            out_dir,
            *overwrite,
        ),
        Commands::SignFfiLib {
            shared_libs,
            signing_key_file,
            signing_key_stdin,
            verify_embedded_root,
            out_dir,
        } => release_cmds::cmd_sign_ffi_lib(
            &cli.global,
            shared_libs,
            signing_key_file.as_deref(),
            *signing_key_stdin,
            *verify_embedded_root,
            out_dir.as_deref(),
        ),
        Commands::SelfVerify {
            manifest,
            artifacts_dir,
            shared_lib,
            shared_lib_sig,
            offline,
            require_p2p_witness,
        } => release_cmds::cmd_self_verify(
            &cli.global,
            manifest.as_deref(),
            artifacts_dir.as_deref(),
            shared_lib.as_deref(),
            shared_lib_sig.as_deref(),
            *offline,
            *require_p2p_witness,
        ),
        Commands::Update {
            manifest,
            staging_dir,
            target,
            archive_url,
            require_p2p_witness,
            check_only,
            apply,
            install_target,
            yes,
        } => release_cmds::cmd_update(
            &cli.global,
            release_cmds::UpdateCommandOptions {
                manifest: manifest.as_deref(),
                staging_dir: staging_dir.as_deref(),
                target_override: target.as_deref(),
                archive_url_override: archive_url.as_deref(),
                require_p2p_witness: *require_p2p_witness,
                check_only: *check_only,
                apply: *apply,
                install_target: install_target.as_deref(),
                yes: *yes,
            },
            &state,
        ),
        Commands::Guardian { action } => guardian_cmds::cmd_guardian(&cli.global, action, &state),
        Commands::Claim {
            input,
            bip39_stdin,
            seal_profile,
            export_complete_kit,
            offline,
            allow_low_entropy_pin,
            overwrite,
        } => onboarding_cmds::cmd_claim(
            &cli.global,
            input.as_deref(),
            *bip39_stdin,
            seal_profile.as_deref(),
            export_complete_kit.as_deref(),
            *offline,
            *allow_low_entropy_pin,
            *overwrite,
            &state,
        ),
        Commands::Pair {
            site_origin,
            timeout_secs,
            poll_interval_ms,
            seal_profile,
            export_complete_kit,
            offline,
            allow_low_entropy_pin,
            overwrite,
            send_code,
            send_kit,
        } => onboarding_cmds::cmd_pair(
            &cli.global,
            site_origin.as_deref(),
            *timeout_secs,
            *poll_interval_ms,
            seal_profile.as_deref(),
            export_complete_kit.as_deref(),
            *offline,
            *allow_low_entropy_pin,
            *overwrite,
            send_code.as_deref(),
            send_kit.as_deref(),
            &state,
        ),
        Commands::Rotate {
            site_origin,
            lang,
            save_kit,
            offline,
            allow_low_entropy_pin,
            overwrite,
        } => onboarding_cmds::cmd_rotate(
            &cli.global,
            site_origin.as_deref(),
            lang,
            save_kit.as_deref(),
            *offline,
            *allow_low_entropy_pin,
            *overwrite,
            &state,
        ),
    }
}

#[inline(never)]
fn parse_cli() -> Cli {
    Cli::parse()
}

#[inline(never)]
fn run_cli() -> ExitCode {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let _ = rust_lib_s3nomi_app::updater::sweep_stale_old_update_binaries(exe_dir);
        }
    }

    let cli = parse_cli();
    let json_mode = cli.global.json;
    match dispatch(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let safe_msg = scrub_error(&err.message);
            if json_mode {
                let payload = serde_json::json!({
                    "error": true,
                    "code": format!("{:?}", err.code),
                    "message": safe_msg,
                });
                eprintln!("{payload}");
            } else {
                eprintln!("ERROR [{:?}]: {safe_msg}", err.code);
            }
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    // Run CLI parsing and dispatch on a 16 MiB stack so unoptimized debug builds (notably
    // Windows MSVC binaries whose default stack reserve is 1 MiB) never overflow during startup.
    let spawn_res = std::thread::Builder::new()
        .name("s3nomi-cli".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(run_cli);
    match spawn_res {
        Ok(handle) => handle.join().unwrap_or(ExitCode::FAILURE),
        Err(_) => run_cli(),
    }
}
