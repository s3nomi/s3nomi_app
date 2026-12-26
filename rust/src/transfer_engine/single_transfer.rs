#[cfg(not(target_arch = "wasm32"))]
use super::context::prepare_download_target_for_mode_preflight;
use super::context::{
    commit_uploaded_object_metadata, diagnose_object_decryption_error,
    ensure_session_bucket_vault_verified_for_write, prepare_upload_target,
    refresh_client_datamap_pubkey_for_bucket, session_master_key_if_siv_needed,
    validate_download_target_path_syntax, validate_single_file_download_key, MultipartAbortGuard,
    PreparedDownloadTarget, PreparedUploadTarget,
};
use super::oob_router::{
    download_raw_gateway_object_to_payload_with_wire_key, resolve_read_route_for_session,
    ObjectReadRoutePlan,
};
#[cfg(not(target_arch = "wasm32"))]
use super::oob_router::{
    stream_raw_gateway_to_downloads_dir_with_wire_key,
    stream_raw_gateway_to_resolved_path_with_wire_key,
};
use super::vault_epoch::{
    maybe_advance_session_bucket_vault_epoch, record_session_commit_verification_disposition,
    verify_committed_datamap_spot_check_with_key, verify_object_s3n_bind_header,
    ObjectBindCheckContext, VaultCommitDisposition,
};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::api::payload::{S3nomiPayload, MAX_PAYLOAD_BUFFER_BYTES};
use crate::crypto_v3::{
    derive_object_path_bind_tag_hex, seal_single_chunk_v3_in_place, seal_v3_in_place,
    EnvelopeHeaderV3, V3WireLayout, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_TAG_LEN,
    STREAM_CHUNK_PLAIN_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::oob_read::ensure_leading_v3_magic;
use crate::s3_client::{PutObjectResult, S3HttpClient};
use crate::s3_utils::{
    is_committed_datamap, is_reserved_vault_sentinel_key, normalize_bucket_name,
    normalize_object_key, sanitize_download_filename,
};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn try_derive_unseal_key(
    session: &S3nomiSession,
) -> Result<Option<Zeroizing<[u8; 32]>>, S3nomiError> {
    match session.derive_vault_key() {
        Ok(key) => Ok(Some(Zeroizing::new(key))),
        Err(e) if e.code == S3nomiErrorCode::MissingVaultKey => Ok(None),
        Err(e) => Err(e),
    }
}

fn derive_v3_bind_tag_if_applicable(
    derived_key: &[u8; 32],
    target_bucket: &str,
    clean_key: &str,
    encrypted_bytes: &[u8],
) -> Option<String> {
    let norm_key = normalize_object_key(clean_key);
    let norm_bucket = normalize_bucket_name(target_bucket);
    if norm_bucket.is_empty()
        || norm_key.is_empty()
        || norm_key.ends_with('/')
        || is_reserved_vault_sentinel_key(norm_key)
        || encrypted_bytes.len() < ENVELOPE_HEADER_LEN
        || !encrypted_bytes.starts_with(&ENVELOPE_MAGIC_V3)
    {
        return None;
    }
    let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
    hdr32.copy_from_slice(&encrypted_bytes[..ENVELOPE_HEADER_LEN]);
    Some(derive_object_path_bind_tag_hex(
        derived_key,
        norm_bucket,
        norm_key,
        &hdr32,
    ))
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
fn make_oob_header_bind_verifier(
    http_client: Option<S3HttpClient>,
    endpoint: String,
    tenant: String,
    target_bucket: String,
    wire_key: String,
    master_key: Zeroizing<[u8; 32]>,
    is_recovery_only: bool,
    catalog_s3n_bind: Option<String>,
    recovery_alt_bind_key: Option<String>,
) -> crate::oob_read::OobHeaderBindVerifier {
    Arc::new(move |hdr32: &[u8; ENVELOPE_HEADER_LEN]| {
        verify_object_s3n_bind_header(
            &ObjectBindCheckContext {
                http_client: http_client.as_ref(),
                endpoint: &endpoint,
                tenant: &tenant,
                target_bucket: &target_bucket,
                clean_key: &wire_key,
                master_key: &master_key,
                is_recovery_only,
                catalog_s3n_bind: catalog_s3n_bind.as_deref(),
                inline_s3n_bind: None,
                recovery_alt_bind_key: recovery_alt_bind_key.as_deref(),
            },
            hdr32,
        )
    })
}

/// Seals an owned plaintext buffer into a v3 envelope (`<= 8 MiB` in-place single-chunk or
/// multi-chunk stream) while zeroizing both `raw_bytes` and `derived_key` (`30.12`).
pub fn seal_raw_object_bytes(
    mut raw: Zeroizing<Vec<u8>>,
    mut derived_key: [u8; 32],
) -> Result<bytes::Bytes, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    if raw.len() <= STREAM_CHUNK_PLAIN_LEN {
        seal_single_chunk_v3_in_place(&mut raw, *key_guard)?;
        Ok(bytes::Bytes::from(std::mem::take(&mut *raw)))
    } else {
        // In-place multi-chunk seal (`32.1`): `seal_v3_slice(&raw)` would allocate a second
        // full-size wire buffer (>2x simultaneous heap peak) on the shared 256 MiB `wasm32`
        // heap while `raw` is still live.
        seal_v3_in_place(&mut raw, *key_guard)?;
        Ok(bytes::Bytes::from(std::mem::take(&mut *raw)))
    }
}

/// Uploads an already-sealed v3 envelope (or 0-byte folder marker), using S3 Multipart Upload
/// with RAII abort cleanup when `encrypted_bytes` spans multiple 8 MiB frames (`30.12`).
pub fn upload_encrypted_envelope(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    upload_encrypted_envelope_with_options(
        http_client,
        target_bucket,
        clean_key,
        encrypted_bytes,
        is_sync,
        false,
    )
}

/// Uploads an already-sealed v3 envelope (or 0-byte folder marker) with explicit `standalone`
/// commit opt-in (`x-s3nomi-standalone: true` + `x-s3nomi-sync: true`) (`35.1`).
pub fn upload_encrypted_envelope_with_options(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
    standalone: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    upload_encrypted_envelope_with_options_and_bind(
        http_client,
        target_bucket,
        clean_key,
        encrypted_bytes,
        is_sync,
        standalone,
        None,
    )
}

pub fn upload_encrypted_envelope_with_options_and_bind(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
    standalone: bool,
    s3n_bind_hex: Option<&str>,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    let payload_len = encrypted_bytes.len() as u64;
    let effective_standalone = standalone && !clean_key.ends_with('/');
    let effective_sync = is_sync || effective_standalone;
    let res = if !clean_key.ends_with('/')
        && encrypted_bytes.len() > ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN
    {
        let header = EnvelopeHeaderV3::decode(&encrypted_bytes[..ENVELOPE_HEADER_LEN])?;
        let layout = V3WireLayout::compute(header, payload_len)?;
        let upload_id = http_client.create_multipart_upload_with_options_and_bind(
            target_bucket,
            clean_key,
            effective_standalone,
            s3n_bind_hex,
        )?;
        let mut abort_guard =
            MultipartAbortGuard::new(http_client, target_bucket, clean_key, &upload_id);
        let mut parts = Vec::with_capacity(layout.total_chunks as usize);
        for chunk_idx in 0..layout.total_chunks {
            if http_client.is_cancelled() {
                return Err(S3nomiError::cancelled());
            }
            let (start, end) = layout.chunk_wire_range(chunk_idx)?;
            let part_number = (chunk_idx as i32) + 1;
            let part_slice = encrypted_bytes.slice(start as usize..end as usize);
            let etag = http_client.upload_part(
                target_bucket,
                clean_key,
                &upload_id,
                part_number,
                part_slice,
            )?;
            parts.push((part_number, etag));
        }
        let complete = http_client.complete_multipart_upload_with_options(
            target_bucket,
            clean_key,
            &upload_id,
            &parts,
            effective_sync,
            effective_standalone,
            payload_len,
        );
        if let Err(err) = complete.as_ref() {
            // `32.3`: an INDETERMINATE `502`/`504`/post-dispatch timeout must NOT trigger the
            // RAII `AbortMultipartUpload` on drop — the gateway may already have committed.
            if crate::s3_client::S3HttpClient::is_indeterminate_commit_error(err) {
                abort_guard.suppress_abort_on_drop();
            }
        }
        let complete = complete?;
        abort_guard.defuse();
        drop(abort_guard);
        complete
    } else {
        http_client.put_object_with_options_and_bind(
            target_bucket,
            clean_key,
            encrypted_bytes,
            effective_sync,
            effective_standalone,
            s3n_bind_hex,
        )?
    };
    Ok((payload_len, res))
}

pub(crate) type PriorShareRevokeTarget = (Zeroizing<[u8; 32]>, Option<String>);

pub(crate) fn capture_prior_standalone_share_revoke_target(
    session: &S3nomiSession,
    target: &PreparedUploadTarget,
) -> Result<Option<PriorShareRevokeTarget>, S3nomiError> {
    if target.clean_key.ends_with('/') || is_reserved_vault_sentinel_key(&target.clean_key) {
        return Ok(None);
    }
    let (known_standalone, cached_etag, has_vk, cached_mk, is_cold_missing) = {
        let inner = session.read_inner();
        let cat_entry = inner
            .catalog
            .get_visible_object_in_bucket(&target.target_bucket, &target.clean_key);
        let known_standalone = cat_entry
            .as_ref()
            .is_some_and(|o| o.is_standalone && o.batch_offset == 0);
        let is_cold_missing =
            cat_entry.is_none() && !inner.catalog.is_bucket_listed(&target.target_bucket);
        let prev_etag = inner
            .oob_state
            .lookup_hydrated_etag(&target.target_bucket, &target.clean_key)
            .map(|e| crate::s3_utils::normalize_etag(&e))
            .filter(|e| !e.is_empty());
        let has_vk = inner.vault_auth.has_vault_key_configured();
        let cached_mk = inner.vault_auth.cached_derived_key().map(Zeroizing::new);
        (
            known_standalone,
            prev_etag,
            has_vk,
            cached_mk,
            is_cold_missing,
        )
    };
    if !known_standalone && !is_cold_missing {
        return Ok(None);
    }
    let prev_etag = if cached_etag.is_some() {
        cached_etag
    } else if target.http_client.is_configured() {
        match target
            .http_client
            .head_object(&target.target_bucket, &target.wire_key)
        {
            Ok(head) => {
                if !head.is_standalone || head.batch_offset != 0 {
                    return Ok(None);
                }
                let e = crate::s3_utils::normalize_etag(&head.etag);
                (!e.is_empty()).then_some(e)
            }
            Err(e) if e.code == S3nomiErrorCode::NotFound => {
                return Ok(None);
            }
            Err(_) => {
                if known_standalone {
                    None
                } else {
                    return Ok(None);
                }
            }
        }
    } else if known_standalone {
        None
    } else {
        return Ok(None);
    };
    let cap_root = if let Some(mk) = cached_mk {
        crate::share_links::derive_share_capability_root_from_master_key(&mk)
    } else if has_vk {
        let mk = Zeroizing::new(session.derive_vault_key()?);
        crate::share_links::derive_share_capability_root_from_master_key(&mk)
    } else {
        crate::share_links::derive_raw_share_capability_root_from_secret(
            target.http_client.secret_key.as_str(),
        )
    };
    Ok(Some((cap_root, prev_etag)))
}

pub(crate) fn best_effort_revoke_prior_standalone_share_links(
    http_client: &S3HttpClient,
    target_bucket: &str,
    wire_key: &str,
    prior: Option<PriorShareRevokeTarget>,
) {
    let Some((cap_root, prev_etag)) = prior else {
        return;
    };
    let mut versions: Vec<&str> = Vec::with_capacity(2);
    if let Some(ref e) = prev_etag {
        if !e.is_empty() {
            versions.push(e.as_str());
        }
    }
    versions.push("");
    let _ = crate::share_links::cascade_revoke_object_share_links(
        http_client,
        &cap_root,
        target_bucket,
        wire_key,
        &versions,
    );
}

fn finish_prepared_upload(
    session: &S3nomiSession,
    target: PreparedUploadTarget,
    encrypted_bytes: bytes::Bytes,
    is_sync: bool,
    standalone: bool,
    s3n_bind_hex: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    let mut target = target;
    if !target.clean_key.ends_with('/') && !is_reserved_vault_sentinel_key(&target.clean_key) {
        ensure_session_bucket_vault_verified_for_write(session, &target.target_bucket)?;
        refresh_client_datamap_pubkey_for_bucket(&mut target.http_client, &target.target_bucket);
    }
    let prior_share_revoke = capture_prior_standalone_share_revoke_target(session, &target)?;
    let (payload_len, mut res) = upload_encrypted_envelope_with_options_and_bind(
        &target.http_client,
        &target.target_bucket,
        &target.wire_key,
        encrypted_bytes,
        is_sync,
        standalone,
        s3n_bind_hex.as_deref(),
    )?;
    if res.s3n_bind.is_none() {
        res.s3n_bind = s3n_bind_hex;
    }
    finalize_session_upload_result(session, &target, payload_len, res, prior_share_revoke)
}

fn finalize_session_upload_result(
    session: &S3nomiSession,
    target: &PreparedUploadTarget,
    payload_len: u64,
    res: PutObjectResult,
    prior_standalone_etag: Option<PriorShareRevokeTarget>,
) -> Result<ObjectMetadata, S3nomiError> {
    let (tenant, custom_seeds, master_key_opt) = {
        let inner = session.read_inner();
        (
            inner.vault_auth.config().tenant.clone(),
            inner.oob_state.custom_bootstrap_seeds().to_vec(),
            inner.vault_auth.cached_derived_key().map(Zeroizing::new),
        )
    };
    if is_committed_datamap(&res.data_map) && !target.clean_key.ends_with('/') {
        let disp = verify_committed_datamap_spot_check_with_key(
            &target.http_client.endpoint,
            &custom_seeds,
            &res.data_map,
            res.batch_offset,
            res.file_length,
            Some(target.http_client.cancel_flag.as_ref()),
            master_key_opt.as_deref(),
        )?;
        record_session_commit_verification_disposition(
            session,
            &target.http_client.endpoint,
            &tenant,
            &target.target_bucket,
            &target.clean_key,
            disp,
        );
    } else if !target.clean_key.ends_with('/') {
        record_session_commit_verification_disposition(
            session,
            &target.http_client.endpoint,
            &tenant,
            &target.target_bucket,
            &target.clean_key,
            VaultCommitDisposition::SpooledPendingCommit,
        );
    }
    let meta = commit_uploaded_object_metadata(
        session,
        &target.target_bucket,
        target.clean_key.clone(),
        &target.wire_key,
        payload_len,
        res,
    );
    best_effort_revoke_prior_standalone_share_links(
        &target.http_client,
        &target.target_bucket,
        &target.wire_key,
        prior_standalone_etag,
    );
    maybe_advance_session_bucket_vault_epoch(session, &target.target_bucket)?;
    Ok(meta)
}

pub fn session_upload_payload(
    session: &S3nomiSession,
    key: &str,
    payload: &S3nomiPayload,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    session_upload_payload_with_options(session, key, payload, is_sync, false, bucket)
}

pub fn session_upload_payload_with_options(
    session: &S3nomiSession,
    key: &str,
    payload: &S3nomiPayload,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    {
        let inner = session.read_inner();
        inner.oob_state.ensure_not_recovery_only("Object upload")?;
    }
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let target = {
        let inner = session.read_inner();
        inner.oob_state.ensure_not_recovery_only("Object upload")?;
        prepare_upload_target(
            &inner.vault_auth,
            &inner.catalog,
            key,
            bucket,
            !payload.is_envelope_encrypted(),
            false,
        )?
    };
    let (encrypted, s3n_bind_hex) = if target.clean_key.ends_with('/') {
        (bytes::Bytes::new(), None)
    } else if payload.is_envelope_encrypted() {
        // Fallible copy (`32.1`): `Bytes::copy_from_slice` performs an infallible allocation of
        // up to `MAX_PAYLOAD_BUFFER_BYTES` (64 MiB); on the shared `wasm32` heap that OOM is a
        // `panic = "abort"` trap. Reserve exactly first and surface `ObjectTooLargeForBuffer`.
        let src = payload.get_data();
        let mut dst: Vec<u8> = Vec::new();
        if !src.is_empty() && dst.try_reserve_exact(src.len()).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {} bytes for envelope upload of '{}'",
                src.len(),
                target.clean_key
            )));
        }
        dst.extend_from_slice(src);
        let bytes = bytes::Bytes::from(dst);
        let key_for_bind = match prewarmed_siv_key {
            Some(k) => Some(k),
            None => session.derive_vault_key().ok().map(Zeroizing::new),
        };
        let bind = key_for_bind.and_then(|k| {
            derive_v3_bind_tag_if_applicable(&k, &target.target_bucket, &target.wire_key, &bytes)
        });
        (bytes, bind)
    } else {
        let derived_key = match prewarmed_siv_key {
            Some(k) => k,
            None => Zeroizing::new(session.derive_vault_key()?),
        };
        let bytes = payload.to_envelope_bytes_with_key(*derived_key)?;
        let bind = derive_v3_bind_tag_if_applicable(
            &derived_key,
            &target.target_bucket,
            &target.wire_key,
            &bytes,
        );
        (bytes, bind)
    };
    finish_prepared_upload(
        session,
        target,
        encrypted,
        is_sync,
        standalone,
        s3n_bind_hex,
    )
}

pub fn session_upload_object(
    session: &S3nomiSession,
    key: &str,
    raw_bytes: Vec<u8>,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    session_upload_object_with_options(session, key, raw_bytes, is_sync, false, bucket)
}

/// Re-uploads an existing externally encrypted raw-ciphertext object (e.g. `.age`, `.gpg`,
/// `rclone`) in place with `x-s3nomi-sync: true` and `x-s3nomi-standalone: true`, preserving
/// original `Content-Type` and user `x-amz-meta-*` headers without wrapping in `S3N\x03`.
///
/// Enforces the `64 MiB` (`MAX_PAYLOAD_BUFFER_BYTES`) ceiling via `HEAD` before downloading.
pub fn session_promote_raw_ciphertext_object_to_standalone(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    const MAX_RAW_PROMOTE_BYTES: u64 = crate::api::payload::MAX_PAYLOAD_BUFFER_BYTES as u64;

    let clean_key = validate_single_file_download_key(key)?;
    let _prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (dl_target, wire_key, upload_target) = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Standalone share promotion")?;
        let (dl, wire) = super::context::prepare_download_target_for_mode_with_wire(
            &inner.vault_auth,
            &inner.catalog,
            &clean_key,
            bucket.clone(),
            /* raw_ciphertext */ true,
            /* check_catalog_not_found */ false,
        )?;
        let up = PreparedUploadTarget {
            http_client: dl.http_client.clone(),
            target_bucket: dl.target_bucket.clone(),
            clean_key: dl.clean_key.clone(),
            wire_key: wire.clone(),
        };
        (dl, wire, up)
    };

    let mut upload_target = upload_target;
    if !upload_target.clean_key.ends_with('/')
        && !is_reserved_vault_sentinel_key(&upload_target.clean_key)
    {
        ensure_session_bucket_vault_verified_for_write(session, &upload_target.target_bucket)?;
        refresh_client_datamap_pubkey_for_bucket(
            &mut upload_target.http_client,
            &upload_target.target_bucket,
        );
    }
    if dl_target.http_client.is_cancelled() {
        return Err(S3nomiError::cancelled());
    }

    let (head, user_meta) = dl_target
        .http_client
        .head_object_with_user_metadata(&dl_target.target_bucket, &wire_key)?;
    let known_len = head.content_length.unwrap_or(head.file_length);
    if known_len > MAX_RAW_PROMOTE_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Object exceeds {} MiB in-memory limit for raw standalone promotion",
            MAX_RAW_PROMOTE_BYTES / (1024 * 1024)
        )));
    }
    if dl_target.http_client.is_cancelled() {
        return Err(S3nomiError::cancelled());
    }

    let prior_share_revoke = capture_prior_standalone_share_revoke_target(session, &upload_target)?;
    let mut raw_bytes = Zeroizing::new(dl_target.http_client.get_object_with_size_hint(
        &dl_target.target_bucket,
        &wire_key,
        known_len,
    )?);
    if dl_target.http_client.is_cancelled() {
        return Err(S3nomiError::cancelled());
    }
    if raw_bytes.len() as u64 > MAX_RAW_PROMOTE_BYTES {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Object exceeds {} MiB in-memory limit for raw standalone promotion",
            MAX_RAW_PROMOTE_BYTES / (1024 * 1024)
        )));
    }

    let payload_len = raw_bytes.len() as u64;
    let body = bytes::Bytes::from(std::mem::take(&mut *raw_bytes));
    let res = upload_target
        .http_client
        .put_raw_ciphertext_standalone_with_metadata(
            &upload_target.target_bucket,
            &upload_target.wire_key,
            body,
            head.content_type.as_deref(),
            &user_meta,
        )?;
    finalize_session_upload_result(
        session,
        &upload_target,
        payload_len,
        res,
        prior_share_revoke,
    )
}

pub fn session_upload_object_with_options(
    session: &S3nomiSession,
    key: &str,
    raw_bytes: Vec<u8>,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    let (target, encrypted, s3n_bind_hex) = {
        let raw = Zeroizing::new(raw_bytes);
        {
            let inner = session.read_inner();
            inner.oob_state.ensure_not_recovery_only("Object upload")?;
        }
        let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
        let target = {
            let inner = session.read_inner();
            inner.oob_state.ensure_not_recovery_only("Object upload")?;
            prepare_upload_target(&inner.vault_auth, &inner.catalog, key, bucket, true, false)?
        };
        let (encrypted, bind) = if target.clean_key.ends_with('/') {
            // Explicitly zeroize caller plaintext buffer before issuing any network I/O (`30.9`).
            drop(raw);
            (bytes::Bytes::new(), None)
        } else {
            let derived_key = match prewarmed_siv_key {
                Some(k) => k,
                None => Zeroizing::new(session.derive_vault_key()?),
            };
            let sealed = seal_raw_object_bytes(raw, *derived_key)?;
            let b = derive_v3_bind_tag_if_applicable(
                &derived_key,
                &target.target_bucket,
                &target.wire_key,
                &sealed,
            );
            (sealed, b)
        };
        (target, encrypted, bind)
    };
    finish_prepared_upload(
        session,
        target,
        encrypted,
        is_sync,
        standalone,
        s3n_bind_hex,
    )
}

pub fn session_upload_file_from_path(
    session: &S3nomiSession,
    key: &str,
    file_path: &str,
    is_sync: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    session_upload_file_from_path_with_options(session, key, file_path, is_sync, false, bucket)
}

pub fn session_upload_file_from_path_with_options(
    session: &S3nomiSession,
    key: &str,
    file_path: &str,
    is_sync: bool,
    standalone: bool,
    bucket: Option<String>,
) -> Result<ObjectMetadata, S3nomiError> {
    {
        let inner = session.read_inner();
        inner.oob_state.ensure_not_recovery_only("File upload")?;
    }
    let prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let target = {
        let inner = session.read_inner();
        inner.oob_state.ensure_not_recovery_only("File upload")?;
        prepare_upload_target(&inner.vault_auth, &inner.catalog, key, bucket, true, false)?
    };
    if target.clean_key.ends_with('/') {
        let _ = S3nomiPayload::from_file(file_path)?;
        return finish_prepared_upload(session, target, bytes::Bytes::new(), is_sync, false, None);
    }

    #[cfg(target_arch = "wasm32")]
    {
        let payload = S3nomiPayload::from_file(file_path)?;
        let derived_key = match prewarmed_siv_key {
            Some(k) => k,
            None => Zeroizing::new(session.derive_vault_key()?),
        };
        let encrypted_bytes = payload.into_envelope_bytes_with_key(*derived_key)?;
        let bind = derive_v3_bind_tag_if_applicable(
            &derived_key,
            &target.target_bucket,
            &target.wire_key,
            &encrypted_bytes,
        );
        finish_prepared_upload(session, target, encrypted_bytes, is_sync, standalone, bind)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use crate::crypto_v3::MAX_STREAM_UPLOAD_BYTES;

        let (mut file, file_len) = crate::fs_security::open_verified_regular_file_read(
            file_path,
            MAX_STREAM_UPLOAD_BYTES,
        )?;
        let derived_key = match prewarmed_siv_key {
            Some(k) => k,
            None => Zeroizing::new(session.derive_vault_key()?),
        };
        if let Some(encrypted_bytes) =
            try_seal_small_file_single_chunk(&mut file, file_path, file_len, *derived_key)?
        {
            let bind = derive_v3_bind_tag_if_applicable(
                &derived_key,
                &target.target_bucket,
                &target.wire_key,
                &encrypted_bytes,
            );
            return finish_prepared_upload(
                session,
                target,
                encrypted_bytes,
                is_sync,
                standalone,
                bind,
            );
        }

        let mut target = target;
        ensure_session_bucket_vault_verified_for_write(session, &target.target_bucket)?;
        refresh_client_datamap_pubkey_for_bucket(&mut target.http_client, &target.target_bucket);
        let prior_share_revoke = capture_prior_standalone_share_revoke_target(session, &target)?;
        let (total_wire, res) = stream_file_multipart_upload_with_options(
            &mut file,
            file_path,
            &target.http_client,
            &target.target_bucket,
            &target.wire_key,
            *derived_key,
            is_sync,
            standalone,
        )?;
        finalize_session_upload_result(session, &target, total_wire, res, prior_share_revoke)
    }
}

/// Attempts to read and seal a local file `<= 8 MiB` into a single-chunk v3 envelope.
/// If the file grew past `8 MiB` concurrently during the read, rewinds `file` to byte `0`
/// and returns `Ok(None)` so the caller can stream via Multipart Upload.
#[cfg(not(target_arch = "wasm32"))]
pub fn try_seal_small_file_single_chunk(
    file: &mut std::fs::File,
    file_path: &str,
    file_len: u64,
    mut derived_key: [u8; 32],
) -> Result<Option<bytes::Bytes>, S3nomiError> {
    use crate::crypto_v3::ENVELOPE_OVERHEAD_LEN;
    use std::io::{Read, Seek, SeekFrom};

    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    if file_len > STREAM_CHUNK_PLAIN_LEN as u64 {
        return Ok(None);
    }

    let cap = (file_len as usize).saturating_add(ENVELOPE_OVERHEAD_LEN);
    let mut raw: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    if cap > 0 && raw.try_reserve_exact(cap).is_err() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {cap} bytes to seal file {file_path}"
        )));
    }
    // Bounded, fallible growth loop (`32.1`): `Read::read_to_end` grows the `Vec` infallibly
    // (doubling strategy); read through a fixed 64 KiB window and `try_reserve` before every
    // extend so allocator pressure becomes a clean error instead of an abort. The read window
    // itself is reserved fallibly too — an infallible `vec![0u8; 64 KiB]` OOM would be a
    // `panic = "abort"` `unreachable` trap on the shared `wasm32` heap.
    const SINGLE_CHUNK_READ_WINDOW_BYTES: usize = 64 * 1024;
    let mut window: Vec<u8> = Vec::new();
    if window
        .try_reserve_exact(SINGLE_CHUNK_READ_WINDOW_BYTES)
        .is_err()
    {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Unable to reserve {SINGLE_CHUNK_READ_WINDOW_BYTES} bytes to seal file {file_path}"
        )));
    }
    window.resize(SINGLE_CHUNK_READ_WINDOW_BYTES, 0);
    let mut reader = file.take((STREAM_CHUNK_PLAIN_LEN as u64) + 1);
    loop {
        match reader.read(&mut window) {
            Ok(0) => break,
            Ok(n) => {
                // Zeroizing relocation growth (`32.13`): `raw` is a live plaintext
                // `Zeroizing<Vec<u8>>` — a direct `try_reserve` that MOVES the block frees the
                // old plaintext buffer unzeroized. Relocate into a fresh exact-capacity vector
                // and zeroize the old allocation instead. Amortize by doubling the current
                // length (bounded by the `8 MiB + 1` sentinel window) so a file that raced past
                // its `file_len` reservation doesn't relocate every 64 KiB window — but ONLY
                // when the existing capacity is insufficient.
                let needed = raw.len() + n;
                if raw.capacity() < needed {
                    let new_cap = needed.max((raw.len() * 2).min(STREAM_CHUNK_PLAIN_LEN + 1));
                    if crate::crypto_v3::try_grow_zeroizing_exact(
                        &mut raw,
                        new_cap,
                        "single-chunk seal read buffer",
                    )
                    .is_err()
                    {
                        return Err(S3nomiError::object_too_large_for_buffer(format!(
                            "Unable to reserve memory while reading file {file_path}"
                        )));
                    }
                }
                raw.extend_from_slice(&window[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(S3nomiError::internal(format!(
                    "Failed to read file {file_path}: {e}"
                )))
            }
        }
    }
    if raw.len() <= STREAM_CHUNK_PLAIN_LEN {
        seal_single_chunk_v3_in_place(&mut raw, *key_guard)?;
        return Ok(Some(bytes::Bytes::from(std::mem::take(&mut *raw))));
    }

    file.seek(SeekFrom::Start(0))
        .map_err(|e| S3nomiError::internal(format!("Failed to seek {file_path}: {e}")))?;
    Ok(None)
}

/// Streams a local file in `8 MiB` v3 AEAD frames via S3 Multipart Upload with 1-byte EOF
/// lookahead and RAII `AbortMultipartUpload` cleanup on error or cancellation (`30.12`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_file_multipart_upload(
    file: &mut std::fs::File,
    file_path: &str,
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    derived_key: [u8; 32],
    is_sync: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    stream_file_multipart_upload_with_options(
        file,
        file_path,
        http_client,
        target_bucket,
        clean_key,
        derived_key,
        is_sync,
        false,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub fn stream_file_multipart_upload_with_options(
    file: &mut std::fs::File,
    file_path: &str,
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_key: &str,
    mut derived_key: [u8; 32],
    is_sync: bool,
    standalone: bool,
) -> Result<(u64, PutObjectResult), S3nomiError> {
    use crate::crypto_v3::{StreamEncryptorV3, DEFAULT_STREAM_CHUNK_SHIFT, MAX_STREAM_PARTS};
    use std::io::Read;

    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let effective_standalone = standalone && !clean_key.ends_with('/');
    let effective_sync = is_sync || effective_standalone;
    let mut encryptor = StreamEncryptorV3::new(*key_guard, DEFAULT_STREAM_CHUNK_SHIFT)?;
    let norm_bucket = normalize_bucket_name(target_bucket);
    let norm_key = normalize_object_key(clean_key);
    let s3n_bind_hex = (!norm_key.ends_with('/') && !is_reserved_vault_sentinel_key(norm_key))
        .then(|| {
            derive_object_path_bind_tag_hex(
                &key_guard,
                norm_bucket,
                norm_key,
                encryptor.header_bytes(),
            )
        });
    let upload_id = http_client.create_multipart_upload_with_options_and_bind(
        target_bucket,
        clean_key,
        effective_standalone,
        s3n_bind_hex.as_deref(),
    )?;
    let mut abort_guard =
        MultipartAbortGuard::new(http_client, target_bucket, clean_key, &upload_id);
    let mut plain_buf: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    // Fallible preallocation (`32.1`): infallible `vec![0u8; 8 MiB]` OOM would abort.
    plain_buf
        .try_reserve_exact(STREAM_CHUNK_PLAIN_LEN)
        .map_err(|_| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {STREAM_CHUNK_PLAIN_LEN} bytes for multipart upload of '{clean_key}'"
            ))
        })?;
    plain_buf.resize(STREAM_CHUNK_PLAIN_LEN, 0);
    let mut parts: Vec<(i32, String)> = Vec::new();
    let mut total_wire_bytes: u64 = 0;
    let mut carry_byte: Option<u8> = None;

    loop {
        if http_client.is_cancelled() {
            return Err(S3nomiError::cancelled());
        }
        plain_buf.resize(STREAM_CHUNK_PLAIN_LEN, 0);
        let mut filled = 0usize;
        if let Some(b) = carry_byte.take() {
            plain_buf[0] = b;
            filled = 1;
        }
        while filled < STREAM_CHUNK_PLAIN_LEN {
            match file.read(&mut plain_buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(S3nomiError::internal(format!(
                        "Failed reading {file_path}: {e}"
                    )))
                }
            }
        }
        plain_buf.truncate(filled);

        let mut lookahead = [0u8; 1];
        let peek_n = loop {
            match file.read(&mut lookahead) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(S3nomiError::internal(format!(
                        "Failed reading {file_path}: {e}"
                    )))
                }
            }
        };
        let is_final = if peek_n == 0 {
            true
        } else {
            carry_byte = Some(lookahead[0]);
            false
        };

        let part_number = (encryptor.next_chunk_index() as i32)
            .checked_add(1)
            .ok_or_else(|| S3nomiError::internal("Multipart part number overflow"))?;
        if part_number > MAX_STREAM_PARTS as i32 {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "File exceeds maximum S3 Multipart Upload limit of {MAX_STREAM_PARTS} parts"
            )));
        }

        let enc_frame = encryptor.encrypt_chunk(&plain_buf, is_final)?;
        plain_buf.zeroize();
        total_wire_bytes = total_wire_bytes.saturating_add(enc_frame.len() as u64);
        let etag = http_client.upload_part(
            target_bucket,
            clean_key,
            &upload_id,
            part_number,
            bytes::Bytes::from(enc_frame),
        )?;
        parts.push((part_number, etag));

        if is_final {
            break;
        }
    }

    let res = http_client.complete_multipart_upload_with_options(
        target_bucket,
        clean_key,
        &upload_id,
        &parts,
        effective_sync,
        effective_standalone,
        total_wire_bytes,
    );
    if let Err(err) = res.as_ref() {
        // `32.3`: an INDETERMINATE `502`/`504`/post-dispatch timeout must NOT trigger the
        // RAII `AbortMultipartUpload` on drop — the gateway may already have committed.
        if crate::s3_client::S3HttpClient::is_indeterminate_commit_error(err) {
            abort_guard.suppress_abort_on_drop();
        }
    }
    let mut res = res?;
    if res.s3n_bind.is_none() {
        res.s3n_bind = s3n_bind_hex;
    }
    abort_guard.defuse();
    drop(abort_guard);
    Ok((total_wire_bytes, res))
}

/// Writes decrypted payload bytes atomically to `trimmed_target` via a sibling `.part` file
/// (`O_NOFOLLOW`, `0600`, `sync_all()`) on native targets, or triggers a browser download on `wasm32`.
pub fn write_downloaded_payload_to_path(
    payload_bytes: &[u8],
    trimmed_target: &str,
    overwrite: bool,
) -> Result<String, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = overwrite;
        super::wasm_dom_download::trigger_wasm_browser_download(payload_bytes, trimmed_target)?;
        Ok(trimmed_target.to_string())
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Write;
        let file_path = std::path::Path::new(trimmed_target);
        let resolved_target =
            crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?;
        let parent_dir = resolved_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let mut part_file =
            crate::fs_security::AtomicPartFile::create_sibling(parent_dir, file_path)?;

        part_file
            .file_mut()?
            .write_all(payload_bytes)
            .map_err(|e| {
                S3nomiError::internal(format!("Failed to write to {}: {e}", file_path.display()))
            })?;
        part_file.sync_and_close()?;
        part_file.commit_to_target(&resolved_target, file_path, overwrite)?;
        Ok(resolved_target.to_string_lossy().to_string())
    }
}

/// Executes `download_object_to_path` across both Native (`.part` streaming) and `wasm32` (DOM `Blob`).
/// Validates and prepares the local destination path **before** running `derive_key` so existing-file
/// or symlink rejections never trigger a redundant 64 MiB Argon2id derivation (`HEAD` parity).
pub fn execute_download_to_path<K>(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    trimmed_target: &str,
    overwrite: bool,
    derive_key: K,
) -> Result<String, S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    execute_download_to_path_with_wire_key(
        target,
        &target.clean_key,
        effective_tenant,
        trimmed_target,
        overwrite,
        None,
        derive_key,
    )
}

pub(crate) fn execute_download_to_path_with_wire_key<K>(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    effective_tenant: &str,
    trimmed_target: &str,
    overwrite: bool,
    recovery_alt_bind_key: Option<&str>,
    derive_key: K,
) -> Result<String, S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    #[cfg(target_arch = "wasm32")]
    {
        let _ = recovery_alt_bind_key;
        ensure_download_fits_in_memory(target.expected_size)?;
        let derived_key = Zeroizing::new(derive_key()?);
        let payload = download_object_to_memory_payload_with_wire_key(
            target,
            wire_key,
            effective_tenant,
            *derived_key,
            None,
        )?;
        write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let resolved_target =
            crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?;
        let derived_key = Zeroizing::new(derive_key()?);
        stream_download_to_resolved_path_with_wire_key(
            target,
            wire_key,
            effective_tenant,
            *derived_key,
            std::path::Path::new(trimmed_target),
            &resolved_target,
            overwrite,
            recovery_alt_bind_key,
        )
    }
}

pub fn session_download_object_to_path(
    session: &S3nomiSession,
    key: &str,
    target_path: &str,
    overwrite: bool,
    bucket: Option<String>,
) -> Result<String, S3nomiError> {
    session_download_object_to_path_mode(session, key, target_path, overwrite, bucket, false)
}

pub fn session_download_object_to_path_mode(
    session: &S3nomiSession,
    key: &str,
    target_path: &str,
    overwrite: bool,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<String, S3nomiError> {
    let _ = validate_single_file_download_key(key)?;
    let trimmed_target = validate_download_target_path_syntax(target_path)?;

    // Pre-validate local destination path BEFORE Argon2id or network/OOB calls so `!overwrite`
    // existing-file or symlink rejections fail immediately without unnecessary key derivation.
    #[cfg(not(target_arch = "wasm32"))]
    let prevalidated_target = {
        // First verify session auth / recovery pre-flight quickly under a read lock when
        // disconnected so unauthenticated calls keep returning auth/not-found before touching FS.
        let inner = session.read_inner();
        if !inner.oob_state.is_recovery_only() {
            let _ = prepare_download_target_for_mode_preflight(
                &inner.vault_auth,
                &inner.catalog,
                key,
                bucket.clone(),
                raw_ciphertext,
                true,
            )?;
        }
        drop(inner);
        crate::fs_security::validate_and_prepare_download_target(trimmed_target, overwrite)?
    };

    let route = resolve_read_route_for_session(session, key, bucket, raw_ciphertext, true)?;

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            expected_etag,
        } => {
            if raw_ciphertext {
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = recovery_alt_bind_key;
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let payload = download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        expected_etag.as_deref(),
                    )?;
                    return write_downloaded_payload_to_path(
                        payload.get_data(),
                        trimmed_target,
                        overwrite,
                    );
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let _ = recovery_alt_bind_key;
                    return stream_raw_gateway_to_resolved_path_with_wire_key(
                        &target,
                        &wire_key,
                        expected_etag.as_deref(),
                        std::path::Path::new(trimmed_target),
                        &prevalidated_target,
                        overwrite,
                    );
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                execute_download_to_path_with_wire_key(
                    &target,
                    &wire_key,
                    &effective_tenant,
                    trimmed_target,
                    overwrite,
                    recovery_alt_bind_key.as_deref(),
                    || session.derive_vault_key(),
                )
            }
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = Zeroizing::new(session.derive_vault_key()?);
                stream_download_to_resolved_path_with_wire_key(
                    &target,
                    &wire_key,
                    &effective_tenant,
                    *derived_key,
                    std::path::Path::new(trimmed_target),
                    &prevalidated_target,
                    overwrite,
                    recovery_alt_bind_key.as_deref(),
                )
            }
        }
        ObjectReadRoutePlan::BlindGatewayChunks {
            target_bucket,
            clean_key: _,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            http_client,
            legacy_get_object_fallback,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::RawCiphertextPassthrough {
                        expected_etag: coords.etag.clone(),
                    },
                };
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let unseal_key = if raw_ciphertext && is_sealed {
                    try_derive_unseal_key(session)?
                } else {
                    derived_key.clone()
                };
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = derived_key.as_ref().map(|k| {
                    make_oob_header_bind_verifier(
                        Some(http_client.clone()),
                        http_client.endpoint.clone(),
                        effective_tenant.clone(),
                        target_bucket.clone(),
                        wire_key.clone(),
                        k.clone(),
                        is_recovery_only,
                        coords.s3n_bind.clone(),
                        recovery_alt_bind_key.clone(),
                    )
                });
                let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(http_client);
                match crate::oob_read::stream_oob_object_with_header_verify_to_atomic_path(
                    &oob_coords,
                    oob_mode,
                    &blind_fetcher,
                    &policy,
                    Some(cancel_flag.as_ref()),
                    verifier,
                    unseal_key.as_deref(),
                    std::path::Path::new(trimmed_target),
                    overwrite,
                ) {
                    Ok(outcome) => {
                        telemetry.record_oob_read_completed();
                        Ok(outcome
                            .committed_path
                            .unwrap_or_else(|| prevalidated_target.to_string_lossy().to_string()))
                    }
                    Err(e)
                        if !is_sealed
                            && crate::oob_read::is_blind_chunks_endpoint_unsupported(&e) =>
                    {
                        if let Some(target) = legacy_get_object_fallback {
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                stream_raw_gateway_to_resolved_path_with_wire_key(
                                    &target,
                                    &wire_key,
                                    coords.etag.as_deref(),
                                    std::path::Path::new(trimmed_target),
                                    &prevalidated_target,
                                    overwrite,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                stream_download_to_resolved_path_with_wire_key(
                                    &target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    std::path::Path::new(trimmed_target),
                                    &prevalidated_target,
                                    overwrite,
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, http_client, cancel_flag);
                let Some(target) = legacy_get_object_fallback else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web downloads of tenant-sealed s3dm1: objects must run through the WASM blind chunk reader",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                if raw_ciphertext {
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let payload = download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        coords.etag.as_deref(),
                    )?;
                    write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite)
                } else {
                    execute_download_to_path_with_wire_key(
                        &target,
                        &wire_key,
                        &effective_tenant,
                        trimmed_target,
                        overwrite,
                        recovery_alt_bind_key.as_deref(),
                        || session.derive_vault_key(),
                    )
                }
            }
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::raw_ciphertext(coords.etag.clone()),
                };
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let unseal_key = if raw_ciphertext && is_sealed {
                    try_derive_unseal_key(session)?
                } else {
                    derived_key.clone()
                };
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = derived_key.as_ref().map(|k| {
                    make_oob_header_bind_verifier(
                        fallback_target.as_ref().map(|t| t.http_client.clone()),
                        endpoint_hint.unwrap_or("").to_string(),
                        effective_tenant.clone(),
                        target_bucket.clone(),
                        wire_key.clone(),
                        k.clone(),
                        is_recovery_only,
                        coords.s3n_bind.clone(),
                        recovery_alt_bind_key.clone(),
                    )
                });

                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::stream_oob_object_with_header_verify_to_atomic_path(
                                &oob_coords,
                                oob_mode,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                verifier,
                                unseal_key.as_deref(),
                                std::path::Path::new(trimmed_target),
                                overwrite,
                            )
                        });

                match oob_res {
                    Ok(outcome) => {
                        telemetry.record_oob_read_completed();
                        Ok(outcome
                            .committed_path
                            .unwrap_or_else(|| prevalidated_target.to_string_lossy().to_string()))
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            S3nomiErrorCode::OutOfBandUdpBlocked
                                | S3nomiErrorCode::OutOfBandP2pFailed
                        ) =>
                    {
                        if let Some(target) = fallback_target {
                            let blind_mode = match &derived_key {
                                Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                                None => crate::oob_read::OobReadMode::RawCiphertextPassthrough {
                                    expected_etag: coords.etag.clone(),
                                },
                            };
                            let blind_verifier = derived_key.as_ref().map(|k| {
                                make_oob_header_bind_verifier(
                                    Some(target.http_client.clone()),
                                    target.http_client.endpoint.clone(),
                                    effective_tenant.clone(),
                                    target_bucket.clone(),
                                    wire_key.clone(),
                                    k.clone(),
                                    is_recovery_only,
                                    coords.s3n_bind.clone(),
                                    recovery_alt_bind_key.clone(),
                                )
                            });
                            let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(
                                target.http_client.clone(),
                            );
                            match crate::oob_read::stream_oob_object_with_header_verify_to_atomic_path(
                                &oob_coords,
                                blind_mode,
                                &blind_fetcher,
                                &policy,
                                Some(cancel_flag.as_ref()),
                                blind_verifier,
                                unseal_key.as_deref(),
                                std::path::Path::new(trimmed_target),
                                overwrite,
                            ) {
                                Ok(outcome) => {
                                    telemetry.record_oob_read_completed();
                                    return Ok(outcome.committed_path.unwrap_or_else(|| {
                                        prevalidated_target.to_string_lossy().to_string()
                                    }));
                                }
                                Err(blind_err)
                                    if !is_sealed
                                        && crate::oob_read::is_blind_chunks_endpoint_unsupported(
                                            &blind_err,
                                        ) => {}
                                Err(blind_err) => return Err(blind_err),
                            }
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                stream_raw_gateway_to_resolved_path_with_wire_key(
                                    &target,
                                    &wire_key,
                                    coords.etag.as_deref(),
                                    std::path::Path::new(trimmed_target),
                                    &prevalidated_target,
                                    overwrite,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                stream_download_to_resolved_path_with_wire_key(
                                    &target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    std::path::Path::new(trimmed_target),
                                    &prevalidated_target,
                                    overwrite,
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        if !raw_ciphertext
                            && matches!(
                                e.code,
                                S3nomiErrorCode::AeadDecryptionFailed
                                    | S3nomiErrorCode::NonV3BespokeCiphertext
                            )
                        {
                            if let (Some(ref target), Some(ref key_guard)) =
                                (&fallback_target, &derived_key)
                            {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    **key_guard,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                if raw_ciphertext {
                    let _ = recovery_alt_bind_key;
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let payload = download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        coords.etag.as_deref(),
                    )?;
                    write_downloaded_payload_to_path(payload.get_data(), trimmed_target, overwrite)
                } else {
                    execute_download_to_path_with_wire_key(
                        &target,
                        &wire_key,
                        &effective_tenant,
                        trimmed_target,
                        overwrite,
                        recovery_alt_bind_key.as_deref(),
                        || session.derive_vault_key(),
                    )
                }
            }
        }
    }
}

/// Executes `download_object_to_downloads_folder` across both Native (`stem (n).ext` non-overwriting
/// `.part` commit) and `wasm32` (DOM `Blob`).
pub fn execute_download_to_downloads_folder<K>(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    dl_dir: &str,
    derive_key: K,
) -> Result<String, S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    execute_download_to_downloads_folder_with_wire_key(
        target,
        &target.clean_key,
        effective_tenant,
        dl_dir,
        None,
        derive_key,
    )
}

pub(crate) fn execute_download_to_downloads_folder_with_wire_key<K>(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    effective_tenant: &str,
    dl_dir: &str,
    recovery_alt_bind_key: Option<&str>,
    derive_key: K,
) -> Result<String, S3nomiError>
where
    K: FnOnce() -> Result<[u8; 32], S3nomiError>,
{
    #[cfg(target_arch = "wasm32")]
    {
        let _ = recovery_alt_bind_key;
        ensure_download_fits_in_memory(target.expected_size)?;
        let derived_key = Zeroizing::new(derive_key()?);
        let sanitized = sanitize_download_filename(&target.clean_key);
        let payload = download_object_to_memory_payload_with_wire_key(
            target,
            wire_key,
            effective_tenant,
            *derived_key,
            None,
        )?;
        let candidate = std::path::Path::new(dl_dir).join(&sanitized);
        write_downloaded_payload_to_path(payload.get_data(), &candidate.to_string_lossy(), false)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let derived_key = Zeroizing::new(derive_key()?);
        stream_download_to_downloads_dir_with_wire_key(
            target,
            wire_key,
            effective_tenant,
            *derived_key,
            dl_dir,
            recovery_alt_bind_key,
        )
    }
}

pub fn session_download_object_to_downloads_folder(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<String, S3nomiError> {
    session_download_object_to_downloads_folder_mode(session, key, bucket, false)
}

pub fn session_download_object_to_downloads_folder_mode(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<String, S3nomiError> {
    let clean_key_check = validate_single_file_download_key(key)?;
    let dl_dir = session.get_downloads_dir();

    #[cfg(not(target_arch = "wasm32"))]
    {
        let inner = session.read_inner();
        if !inner.oob_state.is_recovery_only() {
            let _ = prepare_download_target_for_mode_preflight(
                &inner.vault_auth,
                &inner.catalog,
                key,
                bucket.clone(),
                raw_ciphertext,
                true,
            )?;
        }
        drop(inner);
        let valid_dl_dir = crate::fs_security::validate_downloads_dir_path(&dl_dir)?;
        let probe_candidate =
            crate::fs_security::resolve_download_target_in_dir(&valid_dl_dir, &clean_key_check)?;
        crate::fs_security::verify_path_no_symlinks(&probe_candidate, true)?;
        let _ = crate::fs_security::prepare_canonical_parent_and_leaf(&probe_candidate, true)?;
    }
    #[cfg(target_arch = "wasm32")]
    let _ = clean_key_check;

    let route = resolve_read_route_for_session(session, key, bucket, raw_ciphertext, true)?;

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            expected_etag,
        } => {
            if raw_ciphertext {
                #[cfg(target_arch = "wasm32")]
                {
                    let _ = recovery_alt_bind_key;
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let sanitized = sanitize_download_filename(&target.clean_key);
                    let payload = download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        expected_etag.as_deref(),
                    )?;
                    let candidate = std::path::Path::new(&dl_dir).join(&sanitized);
                    return write_downloaded_payload_to_path(
                        payload.get_data(),
                        &candidate.to_string_lossy(),
                        false,
                    );
                }
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let _ = recovery_alt_bind_key;
                    return stream_raw_gateway_to_downloads_dir_with_wire_key(
                        &target,
                        &wire_key,
                        expected_etag.as_deref(),
                        &dl_dir,
                    );
                }
            }

            execute_download_to_downloads_folder_with_wire_key(
                &target,
                &wire_key,
                &effective_tenant,
                &dl_dir,
                recovery_alt_bind_key.as_deref(),
                || session.derive_vault_key(),
            )
        }
        ObjectReadRoutePlan::BlindGatewayChunks {
            target_bucket,
            clean_key,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            http_client,
            legacy_get_object_fallback,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::RawCiphertextPassthrough {
                        expected_etag: coords.etag.clone(),
                    },
                };
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let unseal_key = if raw_ciphertext && is_sealed {
                    try_derive_unseal_key(session)?
                } else {
                    derived_key.clone()
                };
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = derived_key.as_ref().map(|k| {
                    make_oob_header_bind_verifier(
                        Some(http_client.clone()),
                        http_client.endpoint.clone(),
                        effective_tenant.clone(),
                        target_bucket.clone(),
                        wire_key.clone(),
                        k.clone(),
                        is_recovery_only,
                        coords.s3n_bind.clone(),
                        recovery_alt_bind_key.clone(),
                    )
                });
                let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(http_client);
                match crate::oob_read::stream_oob_object_with_header_verify_to_downloads_dir(
                    &clean_key,
                    &oob_coords,
                    oob_mode,
                    &blind_fetcher,
                    &policy,
                    Some(cancel_flag.as_ref()),
                    verifier,
                    unseal_key.as_deref(),
                    &dl_dir,
                ) {
                    Ok(outcome) => {
                        telemetry.record_oob_read_completed();
                        outcome.committed_path.ok_or_else(|| {
                            S3nomiError::internal(
                                "Blind chunk downloads-folder commit succeeded without target path",
                            )
                        })
                    }
                    Err(e)
                        if !is_sealed
                            && crate::oob_read::is_blind_chunks_endpoint_unsupported(&e) =>
                    {
                        if let Some(target) = legacy_get_object_fallback {
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                stream_raw_gateway_to_downloads_dir_with_wire_key(
                                    &target,
                                    &wire_key,
                                    coords.etag.as_deref(),
                                    &dl_dir,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                stream_download_to_downloads_dir_with_wire_key(
                                    &target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    &dl_dir,
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, http_client, cancel_flag);
                let Some(target) = legacy_get_object_fallback else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web downloads of tenant-sealed s3dm1: objects must run through the WASM blind chunk reader",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                if raw_ciphertext {
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let payload = download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        coords.etag.as_deref(),
                    )?;
                    let sanitized = sanitize_download_filename(&target.clean_key);
                    let candidate = std::path::Path::new(&dl_dir).join(&sanitized);
                    return write_downloaded_payload_to_path(
                        payload.get_data(),
                        &candidate.to_string_lossy(),
                        false,
                    );
                }
                execute_download_to_downloads_folder_with_wire_key(
                    &target,
                    &wire_key,
                    &effective_tenant,
                    &dl_dir,
                    recovery_alt_bind_key.as_deref(),
                    || session.derive_vault_key(),
                )
            }
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::raw_ciphertext(coords.etag.clone()),
                };
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let unseal_key = if raw_ciphertext && is_sealed {
                    try_derive_unseal_key(session)?
                } else {
                    derived_key.clone()
                };
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = derived_key.as_ref().map(|k| {
                    make_oob_header_bind_verifier(
                        fallback_target.as_ref().map(|t| t.http_client.clone()),
                        endpoint_hint.unwrap_or("").to_string(),
                        effective_tenant.clone(),
                        target_bucket.clone(),
                        wire_key.clone(),
                        k.clone(),
                        is_recovery_only,
                        coords.s3n_bind.clone(),
                        recovery_alt_bind_key.clone(),
                    )
                });

                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::stream_oob_object_with_header_verify_to_downloads_dir(
                                &clean_key,
                                &oob_coords,
                                oob_mode,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                verifier,
                                unseal_key.as_deref(),
                                &dl_dir,
                            )
                        });

                match oob_res {
                    Ok(outcome) => {
                        telemetry.record_oob_read_completed();
                        outcome.committed_path.ok_or_else(|| {
                            S3nomiError::internal(
                                "Out-of-Band downloads-folder commit succeeded without target path",
                            )
                        })
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            S3nomiErrorCode::OutOfBandUdpBlocked
                                | S3nomiErrorCode::OutOfBandP2pFailed
                        ) =>
                    {
                        if let Some(target) = fallback_target {
                            let blind_mode = match &derived_key {
                                Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                                None => crate::oob_read::OobReadMode::RawCiphertextPassthrough {
                                    expected_etag: coords.etag.clone(),
                                },
                            };
                            let blind_verifier = derived_key.as_ref().map(|k| {
                                make_oob_header_bind_verifier(
                                    Some(target.http_client.clone()),
                                    target.http_client.endpoint.clone(),
                                    effective_tenant.clone(),
                                    target_bucket.clone(),
                                    wire_key.clone(),
                                    k.clone(),
                                    is_recovery_only,
                                    coords.s3n_bind.clone(),
                                    recovery_alt_bind_key.clone(),
                                )
                            });
                            let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(
                                target.http_client.clone(),
                            );
                            match crate::oob_read::stream_oob_object_with_header_verify_to_downloads_dir(
                                &clean_key,
                                &oob_coords,
                                blind_mode,
                                &blind_fetcher,
                                &policy,
                                Some(cancel_flag.as_ref()),
                                blind_verifier,
                                unseal_key.as_deref(),
                                &dl_dir,
                            ) {
                                Ok(outcome) => {
                                    telemetry.record_oob_read_completed();
                                    return outcome.committed_path.ok_or_else(|| {
                                        S3nomiError::internal(
                                            "Blind chunk downloads-folder commit succeeded without target path",
                                        )
                                    });
                                }
                                Err(blind_err)
                                    if !is_sealed
                                        && crate::oob_read::is_blind_chunks_endpoint_unsupported(
                                            &blind_err,
                                        ) => {}
                                Err(blind_err) => return Err(blind_err),
                            }
                            telemetry.record_gateway_udp_blocked_fallback();
                            if raw_ciphertext {
                                stream_raw_gateway_to_downloads_dir_with_wire_key(
                                    &target,
                                    &wire_key,
                                    coords.etag.as_deref(),
                                    &dl_dir,
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                stream_download_to_downloads_dir_with_wire_key(
                                    &target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    &dl_dir,
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        if !raw_ciphertext
                            && matches!(
                                e.code,
                                S3nomiErrorCode::AeadDecryptionFailed
                                    | S3nomiErrorCode::NonV3BespokeCiphertext
                            )
                        {
                            if let (Some(ref target), Some(ref key_guard)) =
                                (&fallback_target, &derived_key)
                            {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    **key_guard,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                if raw_ciphertext {
                    let _ = recovery_alt_bind_key;
                    ensure_download_fits_in_memory(target.expected_size)?;
                    let sanitized = sanitize_download_filename(&target.clean_key);
                    let payload = download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        coords.etag.as_deref(),
                    )?;
                    let candidate = std::path::Path::new(&dl_dir).join(&sanitized);
                    write_downloaded_payload_to_path(
                        payload.get_data(),
                        &candidate.to_string_lossy(),
                        false,
                    )
                } else {
                    execute_download_to_downloads_folder_with_wire_key(
                        &target,
                        &wire_key,
                        &effective_tenant,
                        &dl_dir,
                        recovery_alt_bind_key.as_deref(),
                        || session.derive_vault_key(),
                    )
                }
            }
        }
    }
}

/// Streams and authenticates an S3 object in `8 MiB` v3 frames into a sibling `.part` file
/// and atomically commits it to pre-validated `resolved_target` (`30.12`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_download_to_resolved_path(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    derived_key: [u8; 32],
    original_file_path: &std::path::Path,
    resolved_target: &std::path::Path,
    overwrite: bool,
) -> Result<String, S3nomiError> {
    stream_download_to_resolved_path_with_wire_key(
        target,
        &target.clean_key,
        effective_tenant,
        derived_key,
        original_file_path,
        resolved_target,
        overwrite,
        None,
    )
}

#[cfg(not(target_arch = "wasm32"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_download_to_resolved_path_with_wire_key(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    original_file_path: &std::path::Path,
    resolved_target: &std::path::Path,
    overwrite: bool,
    recovery_alt_bind_key: Option<&str>,
) -> Result<String, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let parent_dir = resolved_target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let mut part_file =
        crate::fs_security::AtomicPartFile::create_sibling(parent_dir, original_file_path)?;

    let stream_res = target
        .http_client
        .stream_v3_object_to_file_verified(
            &target.target_bucket,
            wire_key,
            target.expected_size,
            *key_guard,
            part_file.file_mut()?,
            &|resp_bind, hdr32| {
                verify_object_s3n_bind_header(
                    &ObjectBindCheckContext {
                        http_client: Some(&target.http_client),
                        endpoint: &target.http_client.endpoint,
                        tenant: effective_tenant,
                        target_bucket: &target.target_bucket,
                        clean_key: wire_key,
                        master_key: &key_guard,
                        is_recovery_only: false,
                        catalog_s3n_bind: None,
                        inline_s3n_bind: resp_bind,
                        recovery_alt_bind_key,
                    },
                    hdr32,
                )
            },
        )
        .and_then(|_| part_file.sync_and_close());
    if let Err(e) = stream_res {
        drop(part_file);
        if matches!(
            e.code,
            S3nomiErrorCode::ServerObjectSwapDetected
                | S3nomiErrorCode::VaultTenantMismatch
                | S3nomiErrorCode::VaultPassphraseMismatch
        ) {
            return Err(e);
        }
        return Err(diagnose_object_decryption_error(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            effective_tenant,
            *key_guard,
            e,
            true,
        ));
    }

    part_file.commit_to_target(resolved_target, original_file_path, overwrite)?;
    Ok(resolved_target.to_string_lossy().to_string())
}

/// Streams and authenticates an S3 object into a sibling `.part` file inside `dl_dir`, then
/// atomically links it into the first non-colliding `stem (n).ext` filename slot (`30.12`).
#[cfg(not(target_arch = "wasm32"))]
pub fn stream_download_to_downloads_dir(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    derived_key: [u8; 32],
    dl_dir: &str,
) -> Result<String, S3nomiError> {
    stream_download_to_downloads_dir_with_wire_key(
        target,
        &target.clean_key,
        effective_tenant,
        derived_key,
        dl_dir,
        None,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn stream_download_to_downloads_dir_with_wire_key(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    dl_dir: &str,
    recovery_alt_bind_key: Option<&str>,
) -> Result<String, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let valid_dl_dir = crate::fs_security::validate_downloads_dir_path(dl_dir)?;
    let probe_candidate =
        crate::fs_security::resolve_download_target_in_dir(&valid_dl_dir, &target.clean_key)?;
    let sanitized = probe_candidate
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| sanitize_download_filename(&target.clean_key));
    let dir = std::path::Path::new(&valid_dl_dir);
    let base = std::path::Path::new(&sanitized);
    let stem = base
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&sanitized);
    let ext = base.extension().and_then(|e| e.to_str());

    crate::fs_security::verify_path_no_symlinks(&probe_candidate, true)?;
    let canonical_probe =
        crate::fs_security::prepare_canonical_parent_and_leaf(&probe_candidate, true)?;
    let canonical_dir = canonical_probe
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(dir);

    let mut part_file =
        crate::fs_security::AtomicPartFile::create_sibling(canonical_dir, &probe_candidate)?;
    let stream_res = target
        .http_client
        .stream_v3_object_to_file_verified(
            &target.target_bucket,
            wire_key,
            target.expected_size,
            *key_guard,
            part_file.file_mut()?,
            &|resp_bind, hdr32| {
                verify_object_s3n_bind_header(
                    &ObjectBindCheckContext {
                        http_client: Some(&target.http_client),
                        endpoint: &target.http_client.endpoint,
                        tenant: effective_tenant,
                        target_bucket: &target.target_bucket,
                        clean_key: wire_key,
                        master_key: &key_guard,
                        is_recovery_only: false,
                        catalog_s3n_bind: None,
                        inline_s3n_bind: resp_bind,
                        recovery_alt_bind_key,
                    },
                    hdr32,
                )
            },
        )
        .and_then(|_| part_file.sync_and_close());
    if let Err(e) = stream_res {
        drop(part_file);
        if matches!(
            e.code,
            S3nomiErrorCode::ServerObjectSwapDetected
                | S3nomiErrorCode::VaultTenantMismatch
                | S3nomiErrorCode::VaultPassphraseMismatch
        ) {
            return Err(e);
        }
        return Err(diagnose_object_decryption_error(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            effective_tenant,
            *key_guard,
            e,
            true,
        ));
    }

    let mut n = 0u32;
    loop {
        let candidate_name = if n == 0 {
            sanitized.clone()
        } else {
            match ext {
                Some(e) => format!("{stem} ({n}).{e}"),
                None => format!("{stem} ({n})"),
            }
        };
        let resolved_candidate = canonical_dir.join(&candidate_name);
        if resolved_candidate.exists() || resolved_candidate.symlink_metadata().is_ok() {
            n = n.saturating_add(1);
            continue;
        }
        match part_file.try_commit_non_overwriting(&resolved_candidate) {
            Ok(()) => return Ok(resolved_candidate.to_string_lossy().to_string()),
            Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                n = n.saturating_add(1);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

pub const fn max_in_memory_wire_bytes() -> u64 {
    (ENVELOPE_HEADER_LEN
        + MAX_PAYLOAD_BUFFER_BYTES
        + (MAX_PAYLOAD_BUFFER_BYTES.div_ceil(STREAM_CHUNK_PLAIN_LEN) + 1) * ENVELOPE_TAG_LEN)
        as u64
}

pub fn ensure_download_fits_in_memory(wire_size: u64) -> Result<(), S3nomiError> {
    if wire_size > max_in_memory_wire_bytes() {
        return Err(S3nomiError::object_too_large_for_buffer(format!(
            "Object too large to buffer in memory ({wire_size} bytes, limit {} MB); use streaming download instead",
            MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
        )));
    }
    Ok(())
}

/// Downloads and decrypts an object `<= 64 MiB` into an in-memory [`S3nomiPayload`].
pub fn download_object_to_memory_payload(
    target: &PreparedDownloadTarget,
    effective_tenant: &str,
    derived_key: [u8; 32],
) -> Result<S3nomiPayload, S3nomiError> {
    download_object_to_memory_payload_with_wire_key(
        target,
        &target.clean_key,
        effective_tenant,
        derived_key,
        None,
    )
}

pub(crate) fn download_object_to_memory_payload_with_wire_key(
    target: &PreparedDownloadTarget,
    wire_key: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    recovery_alt_bind_key: Option<&str>,
) -> Result<S3nomiPayload, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let (enc_bytes, _etag, resp_s3n_bind) = target
        .http_client
        .get_object_with_metadata_and_size_hint(
            &target.target_bucket,
            wire_key,
            target.expected_size,
        )
        .map_err(|e| {
            if wire_key != target.clean_key && e.code == S3nomiErrorCode::NotFound {
                diagnose_object_decryption_error(
                    &target.http_client,
                    &target.target_bucket,
                    &target.clean_key,
                    effective_tenant,
                    *key_guard,
                    e,
                    false,
                )
            } else {
                e
            }
        })?;
    ensure_download_fits_in_memory(enc_bytes.len() as u64)?;
    if !enc_bytes.is_empty()
        && (enc_bytes.len() < ENVELOPE_MAGIC_V3.len()
            || enc_bytes[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3)
    {
        return Err(ensure_leading_v3_magic(&enc_bytes)
            .unwrap_err()
            .with_prefix(format!("Failed to decrypt '{}'", target.clean_key)));
    }
    if enc_bytes.len() >= ENVELOPE_HEADER_LEN && enc_bytes.starts_with(&ENVELOPE_MAGIC_V3) {
        let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
        hdr32.copy_from_slice(&enc_bytes[..ENVELOPE_HEADER_LEN]);
        verify_object_s3n_bind_header(
            &ObjectBindCheckContext {
                http_client: Some(&target.http_client),
                endpoint: &target.http_client.endpoint,
                tenant: effective_tenant,
                target_bucket: &target.target_bucket,
                clean_key: wire_key,
                master_key: &key_guard,
                is_recovery_only: false,
                catalog_s3n_bind: None,
                inline_s3n_bind: resp_s3n_bind.as_deref(),
                recovery_alt_bind_key,
            },
            &hdr32,
        )?;
    }

    let mut payload = S3nomiPayload::new(enc_bytes);
    if let Err(e) = payload.decrypt_envelope_with_key(*key_guard) {
        return Err(diagnose_object_decryption_error(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            effective_tenant,
            *key_guard,
            e,
            false,
        ));
    }
    Ok(payload)
}

pub fn session_download_object_to_payload(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<S3nomiPayload, S3nomiError> {
    session_download_object_to_payload_mode(session, key, bucket, false)
}

pub fn session_download_object_to_payload_mode(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
    raw_ciphertext: bool,
) -> Result<S3nomiPayload, S3nomiError> {
    let route = resolve_read_route_for_session(session, key, bucket, raw_ciphertext, true)?;

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            expected_etag,
        } => {
            ensure_download_fits_in_memory(target.expected_size)?;
            if raw_ciphertext {
                let _ = recovery_alt_bind_key;
                download_raw_gateway_object_to_payload_with_wire_key(
                    &target,
                    &wire_key,
                    expected_etag.as_deref(),
                )
            } else {
                let derived_key = Zeroizing::new(session.derive_vault_key()?);
                download_object_to_memory_payload_with_wire_key(
                    &target,
                    &wire_key,
                    &effective_tenant,
                    *derived_key,
                    recovery_alt_bind_key.as_deref(),
                )
            }
        }
        ObjectReadRoutePlan::BlindGatewayChunks {
            target_bucket,
            clean_key: _,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            http_client,
            legacy_get_object_fallback,
            cancel_flag,
            telemetry,
        } => {
            ensure_download_fits_in_memory(coords.file_length)?;
            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::RawCiphertextPassthrough {
                        expected_etag: coords.etag.clone(),
                    },
                };
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let unseal_key = if raw_ciphertext && is_sealed {
                    try_derive_unseal_key(session)?
                } else {
                    derived_key.clone()
                };
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = derived_key.as_ref().map(|k| {
                    make_oob_header_bind_verifier(
                        Some(http_client.clone()),
                        http_client.endpoint.clone(),
                        effective_tenant.clone(),
                        target_bucket.clone(),
                        wire_key.clone(),
                        k.clone(),
                        is_recovery_only,
                        coords.s3n_bind.clone(),
                        recovery_alt_bind_key.clone(),
                    )
                });
                let mut sink_buf = Zeroizing::new(Vec::new());
                let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(http_client);
                match crate::oob_read::stream_oob_object_with_header_verify_to_writer(
                    &oob_coords,
                    oob_mode,
                    &blind_fetcher,
                    &policy,
                    Some(cancel_flag.as_ref()),
                    verifier,
                    unseal_key.as_deref(),
                    &mut *sink_buf,
                ) {
                    Ok(_) => {
                        if sink_buf.len() > MAX_PAYLOAD_BUFFER_BYTES {
                            return Err(S3nomiError::object_too_large_for_buffer(format!(
                                "Object exceeds {} MB in-memory payload buffer limit",
                                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
                            )));
                        }
                        telemetry.record_oob_read_completed();
                        Ok(S3nomiPayload::new(std::mem::take(&mut *sink_buf)))
                    }
                    Err(e)
                        if !is_sealed
                            && crate::oob_read::is_blind_chunks_endpoint_unsupported(&e) =>
                    {
                        drop(sink_buf);
                        if let Some(target) = legacy_get_object_fallback {
                            telemetry.record_gateway_udp_blocked_fallback();
                            ensure_download_fits_in_memory(target.expected_size)?;
                            if raw_ciphertext {
                                download_raw_gateway_object_to_payload_with_wire_key(
                                    &target,
                                    &wire_key,
                                    coords.etag.as_deref(),
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                download_object_to_memory_payload_with_wire_key(
                                    &target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, http_client, cancel_flag);
                let Some(target) = legacy_get_object_fallback else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web downloads of tenant-sealed s3dm1: objects must run through the WASM blind chunk reader",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                ensure_download_fits_in_memory(target.expected_size)?;
                if raw_ciphertext {
                    download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        coords.etag.as_deref(),
                    )
                } else {
                    let derived_key = Zeroizing::new(session.derive_vault_key()?);
                    download_object_to_memory_payload_with_wire_key(
                        &target,
                        &wire_key,
                        &effective_tenant,
                        *derived_key,
                        recovery_alt_bind_key.as_deref(),
                    )
                }
            }
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            ensure_download_fits_in_memory(coords.file_length)?;

            #[cfg(not(target_arch = "wasm32"))]
            {
                let derived_key = if raw_ciphertext {
                    None
                } else {
                    Some(Zeroizing::new(session.derive_vault_key()?))
                };
                let oob_mode = match &derived_key {
                    Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                    None => crate::oob_read::OobReadMode::raw_ciphertext(coords.etag.clone()),
                };
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let unseal_key = if raw_ciphertext && is_sealed {
                    try_derive_unseal_key(session)?
                } else {
                    derived_key.clone()
                };
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();

                let reserve_cap = (coords.file_length as usize).min(MAX_PAYLOAD_BUFFER_BYTES);
                let mut vec_buf = Vec::new();
                if reserve_cap > 0 && vec_buf.try_reserve_exact(reserve_cap).is_err() {
                    return Err(S3nomiError::object_too_large_for_buffer(format!(
                        "Unable to reserve {reserve_cap} bytes for Out-of-Band payload buffer"
                    )));
                }
                let mut sink_buf = Zeroizing::new(vec_buf);
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = derived_key.as_ref().map(|k| {
                    make_oob_header_bind_verifier(
                        fallback_target.as_ref().map(|t| t.http_client.clone()),
                        endpoint_hint.unwrap_or("").to_string(),
                        effective_tenant.clone(),
                        target_bucket.clone(),
                        wire_key.clone(),
                        k.clone(),
                        is_recovery_only,
                        coords.s3n_bind.clone(),
                        recovery_alt_bind_key.clone(),
                    )
                });

                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::stream_oob_object_with_header_verify_to_writer(
                                &oob_coords,
                                oob_mode,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                verifier,
                                unseal_key.as_deref(),
                                &mut *sink_buf,
                            )
                        });

                match oob_res {
                    Ok(_) => {
                        if sink_buf.len() > MAX_PAYLOAD_BUFFER_BYTES {
                            return Err(S3nomiError::object_too_large_for_buffer(format!(
                                "Object exceeds {} MB in-memory payload buffer limit",
                                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
                            )));
                        }
                        telemetry.record_oob_read_completed();
                        Ok(S3nomiPayload::new(std::mem::take(&mut *sink_buf)))
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            S3nomiErrorCode::OutOfBandUdpBlocked
                                | S3nomiErrorCode::OutOfBandP2pFailed
                        ) =>
                    {
                        drop(sink_buf);
                        if let Some(target) = fallback_target {
                            let blind_mode = match &derived_key {
                                Some(k) => crate::oob_read::OobReadMode::strict_v3_from_key_ref(k),
                                None => crate::oob_read::OobReadMode::RawCiphertextPassthrough {
                                    expected_etag: coords.etag.clone(),
                                },
                            };
                            let blind_verifier = derived_key.as_ref().map(|k| {
                                make_oob_header_bind_verifier(
                                    Some(target.http_client.clone()),
                                    target.http_client.endpoint.clone(),
                                    effective_tenant.clone(),
                                    target_bucket.clone(),
                                    wire_key.clone(),
                                    k.clone(),
                                    is_recovery_only,
                                    coords.s3n_bind.clone(),
                                    recovery_alt_bind_key.clone(),
                                )
                            });
                            let mut blind_buf = Zeroizing::new(Vec::new());
                            let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(
                                target.http_client.clone(),
                            );
                            match crate::oob_read::stream_oob_object_with_header_verify_to_writer(
                                &oob_coords,
                                blind_mode,
                                &blind_fetcher,
                                &policy,
                                Some(cancel_flag.as_ref()),
                                blind_verifier,
                                unseal_key.as_deref(),
                                &mut *blind_buf,
                            ) {
                                Ok(_) => {
                                    if blind_buf.len() > MAX_PAYLOAD_BUFFER_BYTES {
                                        return Err(S3nomiError::object_too_large_for_buffer(
                                            format!(
                                                "Object exceeds {} MB in-memory payload buffer limit",
                                                MAX_PAYLOAD_BUFFER_BYTES / (1024 * 1024)
                                            ),
                                        ));
                                    }
                                    telemetry.record_oob_read_completed();
                                    return Ok(S3nomiPayload::new(std::mem::take(&mut *blind_buf)));
                                }
                                Err(blind_err)
                                    if !is_sealed
                                        && crate::oob_read::is_blind_chunks_endpoint_unsupported(
                                            &blind_err,
                                        ) => {}
                                Err(blind_err) => return Err(blind_err),
                            }
                            drop(blind_buf);
                            telemetry.record_gateway_udp_blocked_fallback();
                            ensure_download_fits_in_memory(target.expected_size)?;
                            if raw_ciphertext {
                                download_raw_gateway_object_to_payload_with_wire_key(
                                    &target,
                                    &wire_key,
                                    coords.etag.as_deref(),
                                )
                            } else {
                                let key_guard = derived_key.ok_or_else(|| {
                                    S3nomiError::missing_vault_key(
                                        "Vault passphrase is required for zero-knowledge encryption/decryption",
                                    )
                                })?;
                                download_object_to_memory_payload_with_wire_key(
                                    &target,
                                    &wire_key,
                                    &effective_tenant,
                                    *key_guard,
                                    recovery_alt_bind_key.as_deref(),
                                )
                            }
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        drop(sink_buf);
                        if !raw_ciphertext
                            && matches!(
                                e.code,
                                S3nomiErrorCode::AeadDecryptionFailed
                                    | S3nomiErrorCode::NonV3BespokeCiphertext
                            )
                        {
                            if let (Some(ref target), Some(ref key_guard)) =
                                (&fallback_target, &derived_key)
                            {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    **key_guard,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band downloads in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                ensure_download_fits_in_memory(target.expected_size)?;
                if raw_ciphertext {
                    let _ = recovery_alt_bind_key;
                    download_raw_gateway_object_to_payload_with_wire_key(
                        &target,
                        &wire_key,
                        coords.etag.as_deref(),
                    )
                } else {
                    let derived_key = Zeroizing::new(session.derive_vault_key()?);
                    download_object_to_memory_payload_with_wire_key(
                        &target,
                        &wire_key,
                        &effective_tenant,
                        *derived_key,
                        recovery_alt_bind_key.as_deref(),
                    )
                }
            }
        }
    }
}

/// Fetches and decrypts only Chunk 0 (`<= 8 MiB`) via HTTP `Range` without buffering the whole object.
pub fn download_first_chunk_preview(
    http_client: &S3HttpClient,
    target_bucket: &str,
    trimmed_key: &str,
    effective_tenant: &str,
    derived_key: [u8; 32],
) -> Result<S3nomiPayload, S3nomiError> {
    download_first_chunk_preview_with_wire_key(
        http_client,
        target_bucket,
        trimmed_key,
        trimmed_key,
        effective_tenant,
        derived_key,
        None,
    )
}

fn download_first_chunk_preview_with_wire_key(
    http_client: &S3HttpClient,
    target_bucket: &str,
    trimmed_key: &str,
    wire_key: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    recovery_alt_bind_key: Option<&str>,
) -> Result<S3nomiPayload, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let end_inclusive = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
    let (range_res, resp_s3n_bind) = http_client
        .get_object_range_with_bind(target_bucket, wire_key, 0, end_inclusive, None)
        .map_err(|e| {
            if wire_key != trimmed_key && e.code == S3nomiErrorCode::NotFound {
                diagnose_object_decryption_error(
                    http_client,
                    target_bucket,
                    trimmed_key,
                    effective_tenant,
                    *key_guard,
                    e,
                    false,
                )
            } else {
                e
            }
        })?;
    if !range_res.bytes.is_empty()
        && (range_res.bytes.len() < ENVELOPE_MAGIC_V3.len()
            || range_res.bytes[..ENVELOPE_MAGIC_V3.len()] != ENVELOPE_MAGIC_V3)
    {
        return Err(ensure_leading_v3_magic(&range_res.bytes)
            .unwrap_err()
            .with_prefix(format!("Failed to decrypt '{trimmed_key}'")));
    }
    if range_res.bytes.len() >= ENVELOPE_HEADER_LEN
        && range_res.bytes.starts_with(&ENVELOPE_MAGIC_V3)
    {
        let mut hdr32 = [0u8; ENVELOPE_HEADER_LEN];
        hdr32.copy_from_slice(&range_res.bytes[..ENVELOPE_HEADER_LEN]);
        verify_object_s3n_bind_header(
            &ObjectBindCheckContext {
                http_client: Some(http_client),
                endpoint: &http_client.endpoint,
                tenant: effective_tenant,
                target_bucket,
                clean_key: wire_key,
                master_key: &key_guard,
                is_recovery_only: false,
                catalog_s3n_bind: None,
                inline_s3n_bind: resp_s3n_bind.as_deref(),
                recovery_alt_bind_key,
            },
            &hdr32,
        )?;
    }
    S3nomiPayload::decrypt_first_chunk_preview(
        &range_res.bytes,
        range_res.total_object_size,
        *key_guard,
    )
    .map_err(|e| {
        diagnose_object_decryption_error(
            http_client,
            target_bucket,
            trimmed_key,
            effective_tenant,
            *key_guard,
            e,
            false,
        )
    })
}

pub fn session_download_first_chunk_preview(
    session: &S3nomiSession,
    key: &str,
    bucket: Option<String>,
) -> Result<S3nomiPayload, S3nomiError> {
    let trimmed_key = normalize_object_key(key);
    if trimmed_key.is_empty() {
        return Err(S3nomiError::invalid_object_key(
            "Object key cannot be empty",
        ));
    }
    let route = resolve_read_route_for_session(session, trimmed_key, bucket, false, false)?;
    let derived_key = Zeroizing::new(session.derive_vault_key()?);

    match route {
        ObjectReadRoutePlan::HttpGatewayFallback {
            target,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            ..
        } => download_first_chunk_preview_with_wire_key(
            &target.http_client,
            &target.target_bucket,
            &target.clean_key,
            &wire_key,
            &effective_tenant,
            *derived_key,
            recovery_alt_bind_key.as_deref(),
        ),
        ObjectReadRoutePlan::BlindGatewayChunks {
            target_bucket,
            clean_key: _,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            http_client,
            legacy_get_object_fallback,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let is_sealed = crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = Some(make_oob_header_bind_verifier(
                    Some(http_client.clone()),
                    http_client.endpoint.clone(),
                    effective_tenant.clone(),
                    target_bucket.clone(),
                    wire_key.clone(),
                    derived_key.clone(),
                    is_recovery_only,
                    coords.s3n_bind.clone(),
                    recovery_alt_bind_key.clone(),
                ));
                let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(http_client);
                match crate::oob_read::read_oob_first_v3_chunk_preview_with_header_verify(
                    &oob_coords,
                    &derived_key,
                    &blind_fetcher,
                    &policy,
                    Some(cancel_flag.as_ref()),
                    verifier,
                ) {
                    Ok(payload) => {
                        telemetry.record_oob_read_completed();
                        Ok(payload)
                    }
                    Err(e)
                        if !is_sealed
                            && crate::oob_read::is_blind_chunks_endpoint_unsupported(&e) =>
                    {
                        if let Some(target) = legacy_get_object_fallback {
                            telemetry.record_gateway_udp_blocked_fallback();
                            download_first_chunk_preview_with_wire_key(
                                &target.http_client,
                                &target.target_bucket,
                                &target.clean_key,
                                &wire_key,
                                &effective_tenant,
                                *derived_key,
                                recovery_alt_bind_key.as_deref(),
                            )
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, http_client, cancel_flag, coords);
                let Some(target) = legacy_get_object_fallback else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web previews of tenant-sealed s3dm1: objects must run through the WASM blind chunk reader",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                download_first_chunk_preview_with_wire_key(
                    &target.http_client,
                    &target.target_bucket,
                    &target.clean_key,
                    &wire_key,
                    &effective_tenant,
                    *derived_key,
                    recovery_alt_bind_key.as_deref(),
                )
            }
        }
        ObjectReadRoutePlan::CommittedOob {
            target_bucket,
            clean_key,
            wire_key,
            recovery_alt_bind_key,
            effective_tenant,
            coords,
            custom_seeds,
            fallback_target,
            cancel_flag,
            telemetry,
        } => {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let endpoint_hint = fallback_target
                    .as_ref()
                    .map(|t| t.http_client.endpoint.as_str());
                let oob_coords = crate::oob_read::OobObjectCoordinates::from(&coords);
                let policy = crate::oob_read::OobRangeRetryPolicy::default();
                let is_recovery_only = session.read_inner().oob_state.is_recovery_only();
                let verifier = Some(make_oob_header_bind_verifier(
                    fallback_target.as_ref().map(|t| t.http_client.clone()),
                    endpoint_hint.unwrap_or("").to_string(),
                    effective_tenant.clone(),
                    target_bucket.clone(),
                    wire_key.clone(),
                    derived_key.clone(),
                    is_recovery_only,
                    coords.s3n_bind.clone(),
                    recovery_alt_bind_key.clone(),
                ));
                let oob_res =
                    super::oob_router::connect_native_oob_fetcher(endpoint_hint, &custom_seeds)
                        .and_then(|fetcher| {
                            crate::oob_read::read_oob_first_v3_chunk_preview_with_header_verify(
                                &oob_coords,
                                &derived_key,
                                fetcher.as_ref(),
                                &policy,
                                Some(cancel_flag.as_ref()),
                                verifier,
                            )
                        });
                match oob_res {
                    Ok(payload) => {
                        telemetry.record_oob_read_completed();
                        Ok(payload)
                    }
                    Err(e)
                        if matches!(
                            e.code,
                            S3nomiErrorCode::OutOfBandUdpBlocked
                                | S3nomiErrorCode::OutOfBandP2pFailed
                        ) =>
                    {
                        if let Some(target) = fallback_target {
                            let is_sealed =
                                crate::s3_utils::is_tenant_sealed_datamap(&coords.datamap);
                            let blind_verifier = Some(make_oob_header_bind_verifier(
                                Some(target.http_client.clone()),
                                target.http_client.endpoint.clone(),
                                effective_tenant.clone(),
                                target_bucket.clone(),
                                wire_key.clone(),
                                derived_key.clone(),
                                is_recovery_only,
                                coords.s3n_bind.clone(),
                                recovery_alt_bind_key.clone(),
                            ));
                            let blind_fetcher = crate::oob_read::HttpGatewayChunkFetcher::new(
                                target.http_client.clone(),
                            );
                            match crate::oob_read::read_oob_first_v3_chunk_preview_with_header_verify(
                                &oob_coords,
                                &derived_key,
                                &blind_fetcher,
                                &policy,
                                Some(cancel_flag.as_ref()),
                                blind_verifier,
                            ) {
                                Ok(payload) => {
                                    telemetry.record_oob_read_completed();
                                    return Ok(payload);
                                }
                                Err(blind_err)
                                    if !is_sealed
                                        && crate::oob_read::is_blind_chunks_endpoint_unsupported(
                                            &blind_err,
                                        ) => {}
                                Err(blind_err) => return Err(blind_err),
                            }
                            telemetry.record_gateway_udp_blocked_fallback();
                            download_first_chunk_preview_with_wire_key(
                                &target.http_client,
                                &target.target_bucket,
                                &target.clean_key,
                                &wire_key,
                                &effective_tenant,
                                *derived_key,
                                recovery_alt_bind_key.as_deref(),
                            )
                        } else {
                            Err(e)
                        }
                    }
                    Err(e) => {
                        if matches!(
                            e.code,
                            S3nomiErrorCode::AeadDecryptionFailed
                                | S3nomiErrorCode::NonV3BespokeCiphertext
                        ) {
                            if let Some(ref target) = fallback_target {
                                return Err(diagnose_object_decryption_error(
                                    &target.http_client,
                                    &target_bucket,
                                    &clean_key,
                                    &effective_tenant,
                                    *derived_key,
                                    e,
                                    false,
                                ));
                            }
                            return Err(e.with_prefix(format!("Failed to decrypt '{clean_key}'")));
                        }
                        Err(e)
                    }
                }
            }

            #[cfg(target_arch = "wasm32")]
            {
                let _ = (target_bucket, clean_key, coords, custom_seeds, cancel_flag);
                let Some(target) = fallback_target else {
                    return Err(S3nomiError::out_of_band_udp_blocked(
                        "Web Out-of-Band previews in Read-Only Offline Recovery mode must run via WebOobWebrtcClient",
                    ));
                };
                telemetry.record_gateway_udp_blocked_fallback();
                download_first_chunk_preview_with_wire_key(
                    &target.http_client,
                    &target.target_bucket,
                    &target.clean_key,
                    &wire_key,
                    &effective_tenant,
                    *derived_key,
                    recovery_alt_bind_key.as_deref(),
                )
            }
        }
    }
}
