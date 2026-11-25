use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_client::{run_cancellable_work_queue, ManifestEntry, S3HttpClient};
use crate::s3_utils::{is_committed_datamap, is_endpoint_secure, normalize_manifest_datamap};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

const MAX_CONCURRENT_HEADS: usize = 16;

pub struct DatamapSyncOutcome {
    pub updates: Vec<ObjectMetadata>,
    pub verified_uncommitted_keys: Vec<String>,
}

/// Resolves newly committed Autonomi `autonomi://` datamaps for `pending` objects via
/// `/_s3nomi/manifest/{bucket}`, falling back to bounded concurrent `HEAD` probes via
/// [`run_cancellable_work_queue`] when the manifest endpoint is unavailable (`30.12`).
pub fn collect_datamap_updates_remote(
    http_client: &S3HttpClient,
    endpoint: &str,
    target_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
) -> DatamapSyncOutcome {
    if !http_client.is_configured()
        || !is_endpoint_secure(endpoint)
        || target_bucket.trim().is_empty()
        || pending.is_empty()
        || http_client.is_cancelled()
    {
        return DatamapSyncOutcome {
            updates: Vec::new(),
            verified_uncommitted_keys: Vec::new(),
        };
    }

    if let Ok(manifest_entries) = http_client.get_bucket_manifest(target_bucket) {
        return reconcile_manifest_datamap_entries(
            target_bucket,
            pending,
            overwritten_datamaps,
            manifest_entries,
        );
    }

    if http_client.is_cancelled() {
        return DatamapSyncOutcome {
            updates: Vec::new(),
            verified_uncommitted_keys: Vec::new(),
        };
    }

    let (updates, verified_uncommitted_keys) = collect_datamap_updates_via_head_with_verified(
        http_client,
        target_bucket,
        pending,
        overwritten_datamaps,
    );
    DatamapSyncOutcome {
        updates,
        verified_uncommitted_keys,
    }
}

pub fn reconcile_manifest_datamap_entries(
    target_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
    manifest_entries: Vec<ManifestEntry>,
) -> DatamapSyncOutcome {
    let mut by_key: HashMap<String, ManifestEntry> = HashMap::with_capacity(manifest_entries.len());
    for entry in manifest_entries {
        if entry.is_latest == Some(false) {
            continue;
        }
        match by_key.entry(entry.key.clone()) {
            std::collections::hash_map::Entry::Vacant(v) => {
                v.insert(entry);
            }
            std::collections::hash_map::Entry::Occupied(mut o) => {
                if entry.is_latest == Some(true) && o.get().is_latest != Some(true) {
                    o.insert(entry);
                }
            }
        }
    }

    let mut updates = Vec::new();
    let mut resolved_keys = HashSet::new();
    for obj in pending {
        if let Some(entry) = by_key.get(&obj.key) {
            let normalized = normalize_manifest_datamap(&entry.datamap);
            if is_committed_datamap(&normalized) {
                let size_matches = entry.size == obj.size_bytes;
                let old_dm =
                    overwritten_datamaps.get(&(target_bucket.to_string(), obj.key.clone()));
                let was_overwritten = old_dm.is_some();
                if (entry.is_latest == Some(true) || was_overwritten) && !size_matches {
                    continue;
                }
                if old_dm.is_some_and(|prev| prev == &normalized || prev == &entry.datamap) {
                    continue;
                }
                let mut updated = obj.clone();
                updated.data_map = normalized;
                if entry.batch_offset > 0 {
                    updated.batch_offset = entry.batch_offset;
                }
                if entry.file_length > 0 {
                    updated.file_length = entry.file_length;
                }
                resolved_keys.insert(obj.key.clone());
                updates.push(updated);
            }
        }
    }

    let verified_uncommitted_keys = pending
        .iter()
        .filter(|obj| !resolved_keys.contains(&obj.key))
        .map(|obj| obj.key.clone())
        .collect();

    DatamapSyncOutcome {
        updates,
        verified_uncommitted_keys,
    }
}

/// Concurrent `HEAD` fallback shared across WASM and Native via [`run_cancellable_work_queue`].
pub fn collect_datamap_updates_via_head_with_verified(
    http_client: &S3HttpClient,
    current_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
) -> (Vec<ObjectMetadata>, Vec<String>) {
    if pending.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let updates_mutex: Mutex<Vec<ObjectMetadata>> = Mutex::new(Vec::new());
    let uncommitted_mutex: Mutex<Vec<String>> = Mutex::new(Vec::new());

    let _ = run_cancellable_work_queue(
        pending,
        MAX_CONCURRENT_HEADS,
        &http_client.cancel_flag,
        |obj| match http_client.head_object(current_bucket, &obj.key) {
            Ok(head_res) => {
                if is_committed_datamap(&head_res.data_map) {
                    let old_dm =
                        overwritten_datamaps.get(&(current_bucket.to_string(), obj.key.clone()));
                    let was_overwritten = old_dm.is_some();
                    let normalized_dm = normalize_manifest_datamap(&head_res.data_map);
                    if !(was_overwritten
                        && head_res.file_length > 0
                        && head_res.file_length != obj.size_bytes)
                        && !old_dm.is_some_and(|prev| {
                            prev == &head_res.data_map || prev == &normalized_dm
                        })
                    {
                        let mut updated = obj.clone();
                        updated.data_map = head_res.data_map;
                        if head_res.batch_offset > 0 {
                            updated.batch_offset = head_res.batch_offset;
                        }
                        if head_res.file_length > 0 {
                            updated.file_length = head_res.file_length;
                        }
                        let mut guard = updates_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        guard.push(updated);
                    } else {
                        let mut guard = uncommitted_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        guard.push(obj.key.clone());
                    }
                } else {
                    let mut guard = uncommitted_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push(obj.key.clone());
                }
                Ok(())
            }
            Err(e) if e.code == S3nomiErrorCode::NotFound => Ok(()),
            Err(e) => Err(e),
        },
    );

    (
        updates_mutex
            .into_inner()
            .unwrap_or_else(|e| e.into_inner()),
        uncommitted_mutex
            .into_inner()
            .unwrap_or_else(|e| e.into_inner()),
    )
}

pub fn session_fetch_pending_datamaps(
    session: &S3nomiSession,
    bucket: Option<String>,
) -> Vec<ObjectMetadata> {
    let (http_client, endpoint, target_bucket, pending, overwritten_datamaps) = {
        let inner = session.read_inner();
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        let pending = inner
            .catalog
            .pending_datamap_objects_in_bucket(&target_bucket);
        (
            inner.vault_auth.clone_http_client(),
            inner.vault_auth.config().endpoint.clone(),
            target_bucket,
            pending,
            inner.catalog.overwritten_datamaps().clone(),
        )
    };
    let outcome = collect_datamap_updates_remote(
        &http_client,
        &endpoint,
        &target_bucket,
        &pending,
        &overwritten_datamaps,
    );
    if !outcome.verified_uncommitted_keys.is_empty() {
        session
            .write_inner()
            .mark_verified_uncommitted_keys(&target_bucket, outcome.verified_uncommitted_keys);
    }
    outcome.updates
}

pub fn session_apply_datamap_updates(
    session: &S3nomiSession,
    updates: Vec<ObjectMetadata>,
    bucket: Option<String>,
) -> usize {
    let mut inner = session.write_inner();
    let target_bucket = inner.catalog.resolve_target_bucket(bucket);
    inner.apply_datamap_updates(&target_bucket, updates)
}

pub fn session_update_pending_datamaps(
    session: &S3nomiSession,
    bucket: Option<String>,
) -> Result<usize, S3nomiError> {
    let target_bucket = session.read_inner().catalog.resolve_target_bucket(bucket);
    if target_bucket.trim().is_empty() {
        return Ok(0);
    }
    let updates = session_fetch_pending_datamaps(session, Some(target_bucket.clone()));
    Ok(session_apply_datamap_updates(
        session,
        updates,
        Some(target_bucket),
    ))
}
