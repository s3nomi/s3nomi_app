use crate::auth::{parse_s3_target, parse_ttl_secs, CliStateStore, ResolvedCliConfig};
use crate::cli::{GlobalArgs, ShareCommands, DEFAULT_SHARE_ORIGIN};
use crate::output::{emit_advisories_from_client, print_json, scrub};
use crate::vault_cmds::MAX_STANDALONE_SHARE_PLAINTEXT_BYTES;
use rust_lib_s3nomi_app::api::client::{ConnectionConfig, S3nomiSession};
use rust_lib_s3nomi_app::crypto_v3::{
    derive_object_path_bind_tag_hex, verify_object_path_bind_tag_ct, EnvelopeHeaderV3,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3,
};
use rust_lib_s3nomi_app::errors::{S3nomiError, S3nomiErrorCode};
use rust_lib_s3nomi_app::s3_utils::{
    normalize_bucket_name, normalize_object_key, validate_bucket_name, validate_object_key,
};
use serde::Serialize;
use std::path::Path;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct ShareCreateOutput {
    share_id: String,
    bucket: String,
    key: String,
    share_url: String,
    deep_link_url: String,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    max_opens: Option<u64>,
    is_raw_ciphertext: bool,
    has_verified_blake3_etag: bool,
    display_filename: Option<String>,
    output_size_bytes: u64,
}

#[derive(Serialize)]
struct ShareListEntryOutput {
    share_id: String,
    bucket: String,
    key: String,
    created_at_ms: u64,
    expires_at_ms: Option<u64>,
    max_opens: Option<u64>,
    open_count: u64,
    admin_disabled: bool,
    status: String,
}

#[derive(Serialize)]
struct ShareListOutput {
    bucket: String,
    key_filter: Option<String>,
    shares: Vec<ShareListEntryOutput>,
}

#[derive(Serialize)]
struct ShareRevokeOutput {
    share_id: String,
    revoked: bool,
}

#[derive(Serialize)]
struct OpenShareOutput {
    share_id: String,
    share_origin: String,
    saved_path: String,
    display_filename: Option<String>,
    wire_bytes_read: u64,
    output_bytes_written: u64,
    is_raw_ciphertext: bool,
    verified_blake3_etag: bool,
}

fn parse_share_ls_target(
    raw: Option<&str>,
    default_bucket: Option<&str>,
) -> Result<(String, Option<String>), S3nomiError> {
    let Some(raw_str) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        let bucket = default_bucket
            .map(normalize_bucket_name)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                S3nomiError::invalid_bucket_name(
                    "Bucket name is required (pass s3://bucket[/key] or --bucket <name>)",
                )
            })?;
        validate_bucket_name(bucket)?;
        return Ok((bucket.to_string(), None));
    };

    if let Some(rest) = raw_str.strip_prefix("s3://") {
        let (raw_bucket, raw_key) = match rest.split_once('/') {
            Some((b, k)) => (b, k),
            None => (rest, ""),
        };
        let bucket = normalize_bucket_name(raw_bucket);
        if bucket.is_empty() {
            return Err(S3nomiError::invalid_bucket_name(
                "Bucket name in s3:// URI cannot be empty",
            ));
        }
        validate_bucket_name(bucket)?;
        let clean_key = normalize_object_key(raw_key);
        if clean_key.is_empty() {
            return Ok((bucket.to_string(), None));
        }
        validate_object_key(clean_key)?;
        return Ok((bucket.to_string(), Some(clean_key.to_string())));
    }

    let bucket = default_bucket
        .map(normalize_bucket_name)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            S3nomiError::invalid_bucket_name(
                "Bucket name is required (pass s3://bucket[/key] or --bucket <name>)",
            )
        })?;
    validate_bucket_name(bucket)?;
    let clean_key = normalize_object_key(raw_str);
    if clean_key.is_empty() {
        return Ok((bucket.to_string(), None));
    }
    validate_object_key(clean_key)?;
    Ok((bucket.to_string(), Some(clean_key.to_string())))
}

fn effective_web_origin_for_share(
    endpoint: &str,
    explicit_web_origin: Option<&str>,
) -> Option<String> {
    if let Some(w) = explicit_web_origin.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(w.trim_end_matches('/').to_string());
    }
    if let Ok(parsed) = url::Url::parse(endpoint.trim()) {
        if let Some(host) = parsed.host_str() {
            let norm = host.trim_end_matches('.').to_ascii_lowercase();
            if !norm.starts_with('.')
                && (norm == "s3nomi.net"
                    || norm.ends_with(".s3nomi.net")
                    || norm == "s3nomi.link"
                    || norm.ends_with(".s3nomi.link"))
            {
                return Some(DEFAULT_SHARE_ORIGIN.to_string());
            }
        }
    }
    None
}

pub fn cmd_share(
    args: &GlobalArgs,
    action: &ShareCommands,
    state: &CliStateStore,
) -> Result<(), S3nomiError> {
    match action {
        ShareCommands::Create {
            target,
            ttl,
            max_opens,
            include_filename,
            raw_ciphertext,
            reupload_standalone,
            web_origin,
        } => {
            let ttl_secs = match ttl.as_deref() {
                Some(raw) => Some(parse_ttl_secs(raw)?),
                None => None,
            };

            let mut cfg =
                ResolvedCliConfig::resolve_with_state(args, Some(state), true, !*raw_ciphertext)?;
            let default_bucket =
                (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
            let (bucket, key) = parse_s3_target(target, default_bucket)?;
            let http_client = cfg.build_http_client()?;
            let session = cfg.build_session(Some(&bucket))?;

            if *raw_ciphertext && !session.has_vault_key() {
                let _ = http_client.list_buckets_with_quota()?;
                session.select_bucket(bucket.clone());
                session.set_gateway_session_active(true);
            } else {
                session.verify_and_connect()?;
                session.verify_active_bucket_vault_epoch(Some(bucket.clone()))?;
                state.save_vault_epoch()?;
            }

            if *reupload_standalone {
                let wire_key = session.encode_wire_object_key(key.clone(), Some(bucket.clone()))?;
                let head = http_client.head_object(&bucket, &wire_key)?;
                let needs_reupload = !head.is_standalone
                    || head.batch_offset != 0
                    || !rust_lib_s3nomi_app::s3_utils::is_committed_datamap(&head.data_map);
                if needs_reupload {
                    let existing_len = head
                        .content_length
                        .filter(|&l| l > 0)
                        .unwrap_or(head.file_length);
                    if existing_len >= MAX_STANDALONE_SHARE_PLAINTEXT_BYTES {
                        return Err(S3nomiError::object_too_large_for_buffer(format!(
                            "Cannot --reupload-standalone for object >= 18 MiB ({existing_len} bytes)"
                        )));
                    }
                    let payload = session.download_object_to_payload_mode(
                        key.clone(),
                        Some(bucket.clone()),
                        *raw_ciphertext,
                    )?;
                    if (payload.len() as u64) >= MAX_STANDALONE_SHARE_PLAINTEXT_BYTES {
                        return Err(S3nomiError::object_too_large_for_buffer(format!(
                            "Cannot --reupload-standalone for payload >= 18 MiB ({} bytes)",
                            payload.len()
                        )));
                    }
                    if *raw_ciphertext {
                        let raw_bytes = bytes::Bytes::from(payload.get_data().to_vec());
                        if raw_bytes.starts_with(&ENVELOPE_MAGIC_V3) {
                            if raw_bytes.len() < ENVELOPE_HEADER_LEN {
                                return Err(S3nomiError::aead_decryption_failed(
                                    "Cannot --reupload-standalone truncated S3N\\x03 envelope header",
                                ));
                            }
                            let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
                            hdr32.copy_from_slice(&raw_bytes[..ENVELOPE_HEADER_LEN]);
                            let _ = EnvelopeHeaderV3::decode(&hdr32)?;
                            let master_key = Zeroizing::new(session.derive_vault_key()?);
                            let existing_bind = head
                                .s3n_bind
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    S3nomiError::server_object_swap_detected(format!(
                                        "Missing x-amz-meta-s3n-bind tag on S3N\\x03 object '{bucket}/{wire_key}' before --reupload-standalone; refusing to mint a fresh binding tag"
                                    ))
                                })?;
                            if !verify_object_path_bind_tag_ct(
                                &master_key,
                                &bucket,
                                &wire_key,
                                &hdr32,
                                existing_bind,
                            ) {
                                return Err(S3nomiError::server_object_swap_detected(format!(
                                    "Existing x-amz-meta-s3n-bind tag on '{bucket}/{wire_key}' failed verification before --reupload-standalone; refusing to re-bind a possibly swapped object"
                                )));
                            }
                            let bind_tag = derive_object_path_bind_tag_hex(
                                &master_key,
                                &bucket,
                                &wire_key,
                                &hdr32,
                            );
                            let _ = http_client.put_object_with_options_and_bind(
                                &bucket,
                                &wire_key,
                                raw_bytes,
                                true,
                                true,
                                Some(&bind_tag),
                            )?;
                            let _ = session.advance_active_bucket_vault_epoch(Some(bucket.clone()));
                            state.save_vault_epoch()?;
                        } else {
                            let _ = http_client.put_object_with_options(
                                &bucket, &wire_key, raw_bytes, true, true,
                            )?;
                        }
                    } else {
                        let _ = session.upload_payload_with_options(
                            key.clone(),
                            &payload,
                            true,
                            true,
                            Some(bucket.clone()),
                        )?;
                        let _ = session.advance_active_bucket_vault_epoch(Some(bucket.clone()));
                        state.save_vault_epoch()?;
                    }
                }
            }

            let share_origin =
                effective_web_origin_for_share(&http_client.endpoint, web_origin.as_deref());
            let minted = session.create_object_share_link(
                key.clone(),
                Some(bucket.clone()),
                *include_filename,
                ttl_secs,
                *max_opens,
                *raw_ciphertext,
                share_origin,
            )?;

            if minted.share_url.contains("X-Amz-Signature")
                || minted.share_url.contains("X-Amz-Credential")
            {
                return Err(S3nomiError::share_capsule_invalid(
                    "Security invariant violated: share link must never contain S3 presigned URL parameters",
                ));
            }

            emit_advisories_from_client(&http_client);

            let out = ShareCreateOutput {
                share_id: scrub(&minted.share_id),
                bucket: scrub(&minted.bucket),
                key: scrub(&minted.key),
                share_url: minted.share_url.clone(),
                deep_link_url: minted.deep_link_url.clone(),
                created_at_ms: minted.created_at_ms,
                expires_at_ms: minted.expires_at_ms,
                max_opens: minted.max_opens,
                is_raw_ciphertext: minted.is_raw_ciphertext,
                has_verified_blake3_etag: minted.has_verified_blake3_etag,
                display_filename: minted.display_filename.as_deref().map(scrub),
                output_size_bytes: minted.output_size_bytes,
            };

            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!("{}", out.share_url);
                eprintln!(
                    "Share ID: {} | Bucket: {} | Key: {} | Raw: {}",
                    out.share_id, out.bucket, out.key, out.is_raw_ciphertext
                );
            }
            Ok(())
        }
        ShareCommands::Ls { target } => {
            let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, false)?;
            let default_bucket =
                (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
            let (bucket, key_filter) = parse_share_ls_target(target.as_deref(), default_bucket)?;
            let http_client = cfg.build_http_client()?;
            let session = cfg.build_session(Some(&bucket))?;
            if session.has_vault_key() {
                let _ = session.derive_vault_key()?;
            }
            session.select_bucket(bucket.clone());
            session.set_gateway_session_active(true);

            let items =
                session.list_object_share_links(key_filter.clone(), Some(bucket.clone()))?;
            emit_advisories_from_client(&http_client);

            let now_ms = rust_lib_s3nomi_app::utc_time::now_unix_millis().max(0) as u64;
            let shares: Vec<ShareListEntryOutput> = items
                .into_iter()
                .map(|it| {
                    let status = if it.admin_disabled {
                        "AdminDisabled"
                    } else if it.expires_at_ms.is_some_and(|exp| now_ms >= exp) {
                        "Expired"
                    } else if it.max_opens.is_some_and(|m| it.open_count >= m) {
                        "Exhausted"
                    } else {
                        "Active"
                    };
                    ShareListEntryOutput {
                        share_id: scrub(&it.share_id),
                        bucket: scrub(&it.bucket),
                        key: scrub(&it.key),
                        created_at_ms: it.created_at_ms,
                        expires_at_ms: it.expires_at_ms,
                        max_opens: it.max_opens,
                        open_count: it.open_count,
                        admin_disabled: it.admin_disabled,
                        status: status.to_string(),
                    }
                })
                .collect();

            let out = ShareListOutput {
                bucket: scrub(&bucket),
                key_filter: key_filter.as_deref().map(scrub),
                shares,
            };

            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else if out.shares.is_empty() {
                println!("No share links found in bucket '{}'.", out.bucket);
            } else {
                for s in &out.shares {
                    let max_disp = s
                        .max_opens
                        .map(|m| m.to_string())
                        .unwrap_or_else(|| "unlimited".to_string());
                    println!(
                        "{}  opens={}/{}  status={}  bucket={}  key={}",
                        s.share_id, s.open_count, max_disp, s.status, s.bucket, s.key
                    );
                }
            }
            Ok(())
        }
        ShareCommands::Revoke {
            share_id,
            revoke_token,
            target,
        } => {
            let mut cfg = ResolvedCliConfig::resolve_with_state(args, Some(state), true, false)?;
            let default_bucket =
                (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.as_str());
            let http_client = cfg.build_http_client()?;
            if let Some(tok) = revoke_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                http_client.revoke_share_capsule_with_token_b64(share_id, tok)?;
            } else if let Some(tgt) = target.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let (bucket, key) = parse_s3_target(tgt, default_bucket)?;
                let session = cfg.build_session(Some(&bucket))?;
                if session.has_vault_key() {
                    let _ = session.derive_vault_key()?;
                }
                session.select_bucket(bucket.clone());
                session.set_gateway_session_active(true);
                let wire_key = session.encode_wire_object_key(key.clone(), Some(bucket.clone()))?;
                let head_etag = http_client
                    .head_object(&bucket, &wire_key)
                    .ok()
                    .map(|h| rust_lib_s3nomi_app::s3_utils::normalize_etag(&h.etag))
                    .unwrap_or_default();
                let mk = if session.has_vault_key() {
                    Some(zeroize::Zeroizing::new(session.derive_vault_key()?))
                } else {
                    None
                };
                let cap_root = match mk.as_deref() {
                    Some(k) => {
                        rust_lib_s3nomi_app::share_links::derive_share_capability_root_from_master_key(k)
                    }
                    None => {
                        rust_lib_s3nomi_app::share_links::derive_raw_share_capability_root_from_secret(
                            http_client.secret_key.as_str(),
                        )
                    }
                };
                let mut found = false;
                for ver in [head_etag.as_str(), ""] {
                    for slot_idx in 0..rust_lib_s3nomi_app::share_links::MAX_SHARE_SLOTS_PER_OBJECT
                    {
                        let slot =
                            rust_lib_s3nomi_app::share_links::derive_deterministic_share_slot(
                                &cap_root, &bucket, &wire_key, ver, slot_idx,
                            )?;
                        if slot.share_id == share_id.trim() {
                            http_client.revoke_share_capsule(&slot.share_id, &slot.revoke_token)?;
                            found = true;
                            break;
                        }
                    }
                    if found {
                        break;
                    }
                }
                if !found {
                    return Err(S3nomiError::share_link_expired_or_revoked(
                        "Could not derive capability revoke token for this share_id from target object; pass --revoke-token directly",
                    ));
                }
            } else {
                let bucket_opt =
                    (!cfg.default_bucket.is_empty()).then_some(cfg.default_bucket.clone());
                let session = cfg.build_session(bucket_opt.as_deref())?;
                if session.has_vault_key() {
                    let _ = session.derive_vault_key()?;
                }
                session.set_gateway_session_active(true);
                session.revoke_object_share_link(share_id.clone(), bucket_opt)?;
            }
            emit_advisories_from_client(&http_client);

            let out = ShareRevokeOutput {
                share_id: scrub(share_id),
                revoked: true,
            };
            if args.json {
                print_json(&out).map_err(S3nomiError::internal)?;
            } else {
                println!("REVOKED share {}", out.share_id);
            }
            Ok(())
        }
    }
}

pub fn cmd_open_share(
    args: &GlobalArgs,
    share_url: &str,
    dest_path: &Path,
    gateway_endpoint: Option<&str>,
    overwrite: bool,
) -> Result<(), S3nomiError> {
    let proxy_target = gateway_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = share_url.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        });
    if let Some(target) = proxy_target {
        crate::auth::maybe_warn_env_proxy_for_target(args, target);
    }
    let proxy_configured =
        rust_lib_s3nomi_app::s3_utils::privacy_proxy_read_for_endpoint(proxy_target)
            || rust_lib_s3nomi_app::s3_client::explicit_proxy_url_global().is_some()
            || args.proxy.as_deref().is_some_and(|s| !s.trim().is_empty());
    if proxy_configured && !args.allow_direct_udp_with_proxy {
        return Err(S3nomiError::new(
            S3nomiErrorCode::OutOfBandUdpBlocked,
            "open-share streams strictly over direct Autonomi QUIC UDP P2P and refuses to leak UDP packets alongside --proxy / S3NOMI_PROXY, active proxy environment variables (ALL_PROXY/HTTPS_PROXY/HTTP_PROXY), or OS system proxies unless --allow-direct-udp-with-proxy is explicitly passed",
        ));
    }

    let dest_str = dest_path.to_str().ok_or_else(|| {
        S3nomiError::filesystem_security("Destination path contains invalid UTF-8")
    })?;

    let session = S3nomiSession::new(ConnectionConfig::default());
    session.set_allow_enterprise_os_roots(args.allow_enterprise_os_roots);
    if !args.oob_seed.is_empty() {
        session.set_custom_oob_bootstrap_seeds(args.oob_seed.clone())?;
    }

    let opened = session.open_shared_link_capsule(
        share_url.to_string(),
        gateway_endpoint.map(ToString::to_string),
    )?;
    let result = session.download_opened_share_to_path(&opened, dest_str.to_string(), overwrite);
    opened.close();
    let res = result?;

    let out = OpenShareOutput {
        share_id: scrub(&res.share_id),
        share_origin: scrub(&opened.share_origin()),
        saved_path: scrub(&res.saved_path),
        display_filename: res.display_filename.as_deref().map(scrub),
        wire_bytes_read: res.wire_bytes_read,
        output_bytes_written: res.output_bytes_written,
        is_raw_ciphertext: res.is_raw_ciphertext,
        verified_blake3_etag: res.verified_blake3_etag,
    };

    if args.json {
        print_json(&out).map_err(S3nomiError::internal)?;
    } else {
        println!(
            "OPEN-SHARE {} -> {} ({} bytes, raw_ciphertext={}, verified_blake3_etag={})",
            out.share_id,
            out.saved_path,
            out.output_bytes_written,
            out.is_raw_ciphertext,
            out.verified_blake3_etag
        );
    }
    Ok(())
}
