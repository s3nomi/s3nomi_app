use super::context::{
    resolve_upload_client_and_bucket, resolve_wire_object_key_in_state,
    session_master_key_if_siv_needed,
};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::encrypt_siv_listing_prefix;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::local_profile::ProfilePathMode;
use crate::s3_client::{run_cancellable_work_queue, S3HttpClient};
use crate::s3_utils::{
    committed_or_spooled_datamap, is_empty_or_slash_only_key, is_reserved_vault_sentinel_key,
    normalize_folder_prefix, normalize_object_key, validate_and_normalize_folder_key,
    validate_bucket_name,
};
use std::collections::{BTreeSet, HashSet};
use zeroize::Zeroizing;

const MAX_DELETE_WORKERS: usize = 16;

/// Writes a 0-byte S3 folder marker (`clean_folder_key` ending with `/`) and returns its metadata.
pub fn put_folder_marker_remote(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_folder_key: String,
) -> Result<ObjectMetadata, S3nomiError> {
    let wire_key = clean_folder_key.clone();
    put_folder_marker_remote_with_wire_key(http_client, target_bucket, clean_folder_key, &wire_key)
}

fn put_folder_marker_remote_with_wire_key(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_folder_key: String,
    wire_folder_key: &str,
) -> Result<ObjectMetadata, S3nomiError> {
    let res = http_client.put_object_advanced(
        target_bucket,
        wire_folder_key,
        bytes::Bytes::new(),
        false,
    )?;
    let data_map = committed_or_spooled_datamap(&res.data_map);
    Ok(ObjectMetadata {
        key: clean_folder_key,
        size_bytes: 0,
        last_modified_epoch_ms: crate::utc_time::now_unix_millis(),
        data_map,
        batch_offset: 0,
        file_length: 0,
        is_standalone: false,
        s3n_bind: None,
    })
}

/// Deletes `keys` in `current_bucket` concurrently via [`run_cancellable_work_queue`],
/// skipping empty/slash-only keys and preserving `.s3nomi-vault-canary.v3` (`30.12`).
pub fn delete_remote_objects_batch(
    http_client: &S3HttpClient,
    current_bucket: &str,
    keys: &[String],
) -> Result<(), S3nomiError> {
    if keys.is_empty() {
        return Ok(());
    }
    if !current_bucket.is_empty() {
        validate_bucket_name(current_bucket)?;
    }

    run_cancellable_work_queue(keys, MAX_DELETE_WORKERS, &http_client.cancel_flag, |k| {
        let clean_k = normalize_object_key(k);
        if !is_empty_or_slash_only_key(clean_k) && !is_reserved_vault_sentinel_key(clean_k) {
            http_client.delete_object(current_bucket, clean_k)?;
        }
        Ok(())
    })
}

/// Combines locally cached prefix keys with remote `ListObjectsV2(prefix)` results into a
/// deterministic `Vec<String>` for recursive folder deletion (`30.12`).
///
/// `32.14` sweep note: this intentionally keeps the **uncapped** `list_objects_paged`
/// (unlike the catalog-ingest path in `context.rs`): a recursive delete MUST observe the
/// complete remote key set — halting at `MAX_ACTIVE_BUCKET_OBJECTS` here would silently
/// orphan every object past the cap instead of deleting it. The result is a bounded
/// `BTreeSet<String>` of keys (no metadata buffering), and the caller deletes the union.
pub fn collect_folder_keys_for_remote_delete(
    http_client: &S3HttpClient,
    target_bucket: &str,
    clean_prefix: &str,
    local_keys: Vec<String>,
) -> Result<Vec<String>, S3nomiError> {
    let mut key_set: BTreeSet<String> = local_keys
        .into_iter()
        .filter(|k| !is_reserved_vault_sentinel_key(normalize_object_key(k)))
        .collect();
    if !target_bucket.trim().is_empty() {
        http_client.list_objects_paged(target_bucket, clean_prefix, |page| {
            for rec in page {
                let k = normalize_object_key(&rec.key).to_string();
                if !is_empty_or_slash_only_key(&k)
                    && !is_reserved_vault_sentinel_key(&k)
                    && k.starts_with(clean_prefix)
                {
                    key_set.insert(k);
                }
            }
            Ok(())
        })?;
    }

    if key_set.is_empty() && !clean_prefix.is_empty() {
        key_set.insert(clean_prefix.to_string());
    }

    Ok(key_set.into_iter().collect())
}

pub fn session_create_folder(
    session: &S3nomiSession,
    folder_path: &str,
    bucket: Option<String>,
) -> Result<bool, S3nomiError> {
    let clean = validate_and_normalize_folder_key(folder_path)?;
    {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Folder creation")?;
    }
    let _prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (http_client, target_bucket, wire_folder_key, is_siv) = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Folder creation")?;
        inner.vault_auth.ensure_recovery_kit_backup_not_pending()?;
        let (http_client, target_bucket) =
            resolve_upload_client_and_bucket(&inner.vault_auth, &inner.catalog, bucket)?;
        // `O(1)` point lookup (`32.13`): replaces the `O(N)` `objs.iter().any(...)` full-vector
        // scan with the `active_object_index` HashMap lookup (bounded scan on inactive buckets).
        if inner
            .catalog
            .get_visible_object_in_bucket(&target_bucket, &clean)
            .is_some()
        {
            return Ok(false);
        }
        let wire_folder = resolve_wire_object_key_in_state(
            &inner.vault_auth,
            &inner.catalog,
            &target_bucket,
            &clean,
            false,
            true,
        )?;
        let is_siv = inner.vault_auth.path_mode() == ProfilePathMode::Siv;
        (http_client, target_bucket, wire_folder, is_siv)
    };
    let folder_marker = put_folder_marker_remote_with_wire_key(
        &http_client,
        &target_bucket,
        clean.clone(),
        &wire_folder_key,
    )?;
    if is_siv {
        session
            .write_inner()
            .catalog
            .remove_raw_wire_key_override(&target_bucket, &clean);
    }
    session.add_object_in_bucket(folder_marker, Some(target_bucket.clone()));
    super::vault_epoch::maybe_advance_session_bucket_vault_epoch(session, &target_bucket)?;
    Ok(true)
}

fn best_effort_cascade_revoke_deleted_keys(
    http_client: &S3HttpClient,
    cap_root: &[u8; 32],
    bucket: &str,
    items: &[(String, Option<String>)],
) {
    for (wk, etag_opt) in items {
        let mut versions: Vec<&str> = Vec::with_capacity(2);
        if let Some(ref e) = etag_opt {
            if !e.is_empty() {
                versions.push(e.as_str());
            }
        }
        versions.push("");
        let _ = crate::share_links::cascade_revoke_object_share_links(
            http_client,
            cap_root,
            bucket,
            wk,
            &versions,
        );
    }
}

pub fn session_delete_remote_objects(
    session: &S3nomiSession,
    keys: &[String],
    bucket: Option<String>,
) -> Result<(), S3nomiError> {
    {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Object deletion")?;
    }
    if !keys.is_empty() {
        let _ = session_master_key_if_siv_needed(session)?;
    }
    let (http_client, current_bucket, wire_keys, pending_revoke_probes, has_vk, cached_mk) = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Object deletion")?;
        let current_bucket = inner.catalog.resolve_target_bucket(bucket);
        let http_client = inner
            .vault_auth
            .require_http_client_for_bucket(&current_bucket)?;
        let has_vk = inner.vault_auth.has_vault_key_configured();
        let cached_mk = inner.vault_auth.cached_derived_key().map(Zeroizing::new);
        let mut wire_keys = Vec::with_capacity(keys.len());
        let mut pending_revoke_probes: Vec<(String, Option<String>, bool)> = Vec::new();
        for raw in keys {
            let clean_k = normalize_object_key(raw);
            if is_empty_or_slash_only_key(clean_k) || is_reserved_vault_sentinel_key(clean_k) {
                continue;
            }
            let wk = resolve_wire_object_key_in_state(
                &inner.vault_auth,
                &inner.catalog,
                &current_bucket,
                clean_k,
                true,
                true,
            )?;
            let cat_entry = inner
                .catalog
                .get_visible_object_in_bucket(&current_bucket, clean_k);
            let is_known_standalone = cat_entry
                .as_ref()
                .is_some_and(|o| o.is_standalone && o.batch_offset == 0);
            let is_cold_missing =
                cat_entry.is_none() && !inner.catalog.is_bucket_listed(&current_bucket);
            if is_known_standalone || is_cold_missing {
                let etag_opt = inner
                    .oob_state
                    .lookup_hydrated_etag(&current_bucket, clean_k)
                    .map(|e| crate::s3_utils::normalize_etag(&e))
                    .filter(|e| !e.is_empty());
                pending_revoke_probes.push((wk.clone(), etag_opt, is_known_standalone));
            }
            wire_keys.push(wk);
        }
        (
            http_client,
            current_bucket,
            wire_keys,
            pending_revoke_probes,
            has_vk,
            cached_mk,
        )
    };
    let mut revoke_targets: Vec<(String, Option<String>)> =
        Vec::with_capacity(pending_revoke_probes.len());
    for (wk, cached_etag, known_standalone) in pending_revoke_probes {
        if let Some(etag) = cached_etag {
            revoke_targets.push((wk, Some(etag)));
        } else if http_client.is_configured() {
            match http_client.head_object(&current_bucket, &wk) {
                Ok(head) => {
                    if head.is_standalone && head.batch_offset == 0 {
                        let e = crate::s3_utils::normalize_etag(&head.etag);
                        revoke_targets.push((wk, (!e.is_empty()).then_some(e)));
                    }
                }
                Err(e) if e.code == S3nomiErrorCode::NotFound => {}
                Err(_) => {
                    if known_standalone {
                        revoke_targets.push((wk, None));
                    }
                }
            }
        } else if known_standalone {
            revoke_targets.push((wk, None));
        }
    }
    let cap_root = if revoke_targets.is_empty() {
        None
    } else if let Some(mk) = cached_mk {
        Some(crate::share_links::derive_share_capability_root_from_master_key(&mk))
    } else if has_vk {
        let mk = Zeroizing::new(session.derive_vault_key()?);
        Some(crate::share_links::derive_share_capability_root_from_master_key(&mk))
    } else {
        Some(
            crate::share_links::derive_raw_share_capability_root_from_secret(
                http_client.secret_key.as_str(),
            ),
        )
    };
    delete_remote_objects_batch(&http_client, &current_bucket, &wire_keys)?;
    if let Some(ref root) = cap_root {
        best_effort_cascade_revoke_deleted_keys(
            &http_client,
            root,
            &current_bucket,
            &revoke_targets,
        );
    }
    let had_deletable = !wire_keys.is_empty();
    if had_deletable {
        super::vault_epoch::maybe_advance_session_bucket_vault_epoch(session, &current_bucket)?;
    }
    Ok(())
}

pub fn session_remove_local_objects(
    session: &S3nomiSession,
    keys: Vec<String>,
    bucket: Option<String>,
) -> usize {
    let key_set: HashSet<String> = keys
        .into_iter()
        .map(|k| normalize_object_key(&k).to_string())
        .filter(|k| !is_empty_or_slash_only_key(k))
        .collect();
    let mut inner = session.write_inner();
    if inner.oob_state.is_recovery_only() {
        return 0;
    }
    let target_bucket = inner.catalog.resolve_target_bucket(bucket);
    inner.remove_keys(&target_bucket, &key_set)
}

pub fn session_delete_objects_batch(
    session: &S3nomiSession,
    keys: Vec<String>,
) -> Result<usize, S3nomiError> {
    let target_bucket = {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Object deletion")?;
        inner.catalog.current_bucket().to_string()
    };
    session_delete_remote_objects(session, &keys, Some(target_bucket.clone()))?;
    Ok(session_remove_local_objects(
        session,
        keys,
        Some(target_bucket),
    ))
}

pub fn session_delete_folder_remote(
    session: &S3nomiSession,
    folder_prefix: &str,
    bucket: Option<String>,
) -> Result<(), S3nomiError> {
    {
        let inner = session.read_inner();
        inner
            .oob_state
            .ensure_not_recovery_only("Folder deletion")?;
    }
    let Some(clean) = normalize_folder_prefix(folder_prefix) else {
        session.read_inner().vault_auth.require_http_client()?;
        return Ok(());
    };
    let _prewarmed_siv_key = session_master_key_if_siv_needed(session)?;
    let (http_client, target_bucket, wire_prefix, local_keys, revoke_targets, has_vk, cached_mk) = {
        let inner = session.read_inner();
        let (http_client, target_bucket) =
            resolve_upload_client_and_bucket(&inner.vault_auth, &inner.catalog, bucket)?;
        let has_vk = inner.vault_auth.has_vault_key_configured();
        let cached_mk = inner.vault_auth.cached_derived_key().map(Zeroizing::new);
        let wire_prefix = if inner.vault_auth.path_mode() == ProfilePathMode::Siv {
            if let Some(mk) = inner.vault_auth.cached_derived_key() {
                encrypt_siv_listing_prefix(&Zeroizing::new(mk), &target_bucket, &clean)?
            } else if !inner.vault_auth.has_vault_key_configured()
                && !inner.vault_auth.is_path_mode_explicit()
            {
                clean.clone()
            } else {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
        } else {
            clean.clone()
        };
        let mut local_wire_keys: Vec<String> = Vec::new();
        let mut revoke_targets: Vec<(String, Option<String>)> = Vec::new();
        if let Some(objs) = inner.catalog.objects_in_bucket(&target_bucket) {
            for o in objs {
                if o.key.starts_with(&clean) {
                    let wk = resolve_wire_object_key_in_state(
                        &inner.vault_auth,
                        &inner.catalog,
                        &target_bucket,
                        &o.key,
                        true,
                        true,
                    )?;
                    if o.is_standalone && o.batch_offset == 0 {
                        let etag_opt = inner
                            .oob_state
                            .lookup_hydrated_coordinates(&target_bucket, &o.key)
                            .map(|h| crate::s3_utils::normalize_etag(&h.etag))
                            .filter(|e| !e.is_empty());
                        revoke_targets.push((wk.clone(), etag_opt));
                    }
                    local_wire_keys.push(wk);
                }
            }
        }
        (
            http_client,
            target_bucket,
            wire_prefix,
            local_wire_keys,
            revoke_targets,
            has_vk,
            cached_mk,
        )
    };
    let cap_root = if let Some(mk) = cached_mk {
        crate::share_links::derive_share_capability_root_from_master_key(&mk)
    } else if has_vk {
        let mk = Zeroizing::new(session.derive_vault_key()?);
        crate::share_links::derive_share_capability_root_from_master_key(&mk)
    } else {
        crate::share_links::derive_raw_share_capability_root_from_secret(
            http_client.secret_key.as_str(),
        )
    };
    let keys_to_delete = collect_folder_keys_for_remote_delete(
        &http_client,
        &target_bucket,
        &wire_prefix,
        local_keys,
    )?;
    delete_remote_objects_batch(&http_client, &target_bucket, &keys_to_delete)?;
    if !revoke_targets.is_empty() {
        best_effort_cascade_revoke_deleted_keys(
            &http_client,
            &cap_root,
            &target_bucket,
            &revoke_targets,
        );
    }
    let had_deletable = keys_to_delete.iter().any(|k| {
        let c = normalize_object_key(k);
        !is_empty_or_slash_only_key(c) && !is_reserved_vault_sentinel_key(c)
    });
    if had_deletable {
        super::vault_epoch::maybe_advance_session_bucket_vault_epoch(session, &target_bucket)?;
    }
    Ok(())
}

pub fn session_remove_local_folder(
    session: &S3nomiSession,
    folder_prefix: &str,
    bucket: Option<String>,
) -> usize {
    let Some(clean) = normalize_folder_prefix(folder_prefix) else {
        return 0;
    };
    let mut inner = session.write_inner();
    if inner.oob_state.is_recovery_only() {
        return 0;
    }
    let target_bucket = inner.catalog.resolve_target_bucket(bucket);
    inner.remove_prefix(&target_bucket, &clean)
}

pub fn session_delete_folder(
    session: &S3nomiSession,
    folder_prefix: &str,
    bucket: Option<String>,
) -> Result<usize, S3nomiError> {
    let target_bucket = session.read_inner().catalog.resolve_target_bucket(bucket);
    session_delete_folder_remote(session, folder_prefix, Some(target_bucket.clone()))?;
    Ok(session_remove_local_folder(
        session,
        folder_prefix,
        Some(target_bucket),
    ))
}
