use super::context::{resolve_wire_object_key_in_state, session_master_key_if_siv_needed};
use crate::api::client::metrics::ObjectMetadata;
use crate::api::client::session::S3nomiSession;
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_client::{
    run_cancellable_work_queue, ManifestEntry, ResolvedObjectCoordinates, S3HttpClient,
};
use crate::s3_utils::{
    is_committed_datamap, is_endpoint_secure, is_reserved_vault_sentinel_key,
    normalize_bucket_name, normalize_etag, normalize_manifest_datamap, normalize_object_key,
    reject_reserved_vault_sentinel_key, validate_bucket_name, validate_object_key,
};
use crate::session_core::MAX_ACTIVE_BUCKET_OBJECTS;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const MAX_CONCURRENT_HEADS: usize = 16;

/// Maximum number of `HEAD` fallback probes issued in a single datamap polling sweep (`31.1`).
///
/// Prevents sequential `wasm32` `HEAD` sweeps over hundreds of spooled objects from exceeding
/// the 60-second timer window or saturating FRB Web Workers when `/_s3nomi/manifest/{bucket}`
/// is unavailable, while advancing FIFO/round-robin across ticks so tail keys never starve.
pub const MAX_HEAD_PROBES_PER_SWEEP: usize = 128;

const MAX_TRACKED_HEAD_CURSORS: usize = 64;

/// Key-anchored round-robin cursor for bounded `HEAD` fallback sweeps (`31.1`).
///
/// Anchors the next sweep at `next_key` (falling back to `fallback_index % pending.len()` if
/// `next_key` was deleted between sweeps) so neither committed removals ahead of the cursor nor
/// persistently spooled head-of-line objects can skip or starve pending keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadProbeCursor {
    pub next_key: String,
    pub fallback_index: usize,
}

fn head_probe_cursor_registry() -> &'static Mutex<BTreeMap<(String, String), HeadProbeCursor>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<(String, String), HeadProbeCursor>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn normalize_cursor_scope(endpoint: &str, bucket: &str) -> (String, String) {
    (
        endpoint.trim().trim_end_matches('/').to_string(),
        normalize_bucket_name(bucket).to_string(),
    )
}

fn load_head_probe_cursor(endpoint: &str, bucket: &str) -> Option<HeadProbeCursor> {
    let scope = normalize_cursor_scope(endpoint, bucket);
    head_probe_cursor_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(&scope)
        .cloned()
}

fn store_head_probe_cursor(endpoint: &str, bucket: &str, cursor: Option<HeadProbeCursor>) {
    let scope = normalize_cursor_scope(endpoint, bucket);
    if scope.0.is_empty() || scope.1.is_empty() {
        return;
    }
    let mut guard = head_probe_cursor_registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    match cursor {
        Some(next) => {
            if !guard.contains_key(&scope) && guard.len() >= MAX_TRACKED_HEAD_CURSORS {
                if let Some(evict_key) = guard.keys().next().cloned() {
                    guard.remove(&evict_key);
                }
            }
            guard.insert(scope, next);
        }
        None => {
            guard.remove(&scope);
        }
    }
}

pub struct DatamapSyncOutcome {
    pub updates: Vec<ObjectMetadata>,
    pub verified_uncommitted_keys: Vec<String>,
}

/// Resolves newly committed Autonomi `autonomi://` datamaps for `pending` objects via
/// streaming `/_s3nomi/manifest/{bucket}` filtering (`31.1`), falling back to bounded
/// round-robin `HEAD` probes via [`run_cancellable_work_queue`] when the manifest endpoint
/// is unavailable (`30.12`, `31.1`).
pub fn collect_datamap_updates_remote(
    http_client: &S3HttpClient,
    endpoint: &str,
    target_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
) -> DatamapSyncOutcome {
    collect_datamap_updates_remote_with_coords(
        http_client,
        endpoint,
        target_bucket,
        pending,
        overwritten_datamaps,
        &HashMap::new(),
    )
    .0
}

fn wire_lookup_key<'a>(
    logical_key: &'a str,
    wire_by_logical: &'a HashMap<String, String>,
) -> &'a str {
    let clean = normalize_object_key(logical_key);
    wire_by_logical
        .get(clean)
        .map(String::as_str)
        .unwrap_or(clean)
}

fn collect_datamap_updates_remote_with_coords(
    http_client: &S3HttpClient,
    endpoint: &str,
    target_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
    wire_by_logical: &HashMap<String, String>,
) -> (DatamapSyncOutcome, Vec<ResolvedObjectCoordinates>) {
    if !http_client.is_configured()
        || !is_endpoint_secure(endpoint)
        || target_bucket.trim().is_empty()
        || pending.is_empty()
        || http_client.is_cancelled()
    {
        return (
            DatamapSyncOutcome {
                updates: Vec::new(),
                verified_uncommitted_keys: Vec::new(),
            },
            Vec::new(),
        );
    }

    let wanted_keys: HashSet<String> = pending
        .iter()
        .map(|obj| wire_lookup_key(&obj.key, wire_by_logical).to_string())
        .collect();

    if let Ok(by_key) = http_client.get_bucket_manifest_for_keys(target_bucket, &wanted_keys) {
        store_head_probe_cursor(endpoint, target_bucket, None);
        return reconcile_manifest_datamap_by_key_with_coords(
            target_bucket,
            pending,
            overwritten_datamaps,
            &by_key,
            wire_by_logical,
        );
    }

    if http_client.is_cancelled() {
        return (
            DatamapSyncOutcome {
                updates: Vec::new(),
                verified_uncommitted_keys: Vec::new(),
            },
            Vec::new(),
        );
    }

    let mut cursor = load_head_probe_cursor(endpoint, target_bucket);
    let (updates, verified_uncommitted_keys, hydrated_coords) =
        collect_datamap_updates_via_head_bounded_with_coords(
            http_client,
            target_bucket,
            pending,
            overwritten_datamaps,
            MAX_HEAD_PROBES_PER_SWEEP,
            &mut cursor,
            wire_by_logical,
        );
    store_head_probe_cursor(endpoint, target_bucket, cursor);
    (
        DatamapSyncOutcome {
            updates,
            verified_uncommitted_keys,
        },
        hydrated_coords,
    )
}

pub fn reconcile_manifest_datamap_entries(
    target_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
    manifest_entries: Vec<ManifestEntry>,
) -> DatamapSyncOutcome {
    let wanted_keys: HashSet<String> = pending
        .iter()
        .map(|obj| normalize_object_key(&obj.key).to_string())
        .collect();
    let mut by_key: HashMap<String, ManifestEntry> = HashMap::with_capacity(wanted_keys.len());
    for mut entry in manifest_entries {
        if entry.is_latest == Some(false) {
            continue;
        }
        let clean_key = normalize_object_key(&entry.key);
        if !wanted_keys.contains(clean_key) {
            continue;
        }
        if clean_key.len() != entry.key.len() {
            entry.key = clean_key.to_string();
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

    let empty_wire_map = HashMap::new();
    reconcile_manifest_datamap_by_key_with_coords(
        target_bucket,
        pending,
        overwritten_datamaps,
        &by_key,
        &empty_wire_map,
    )
    .0
}

fn reconcile_manifest_datamap_by_key_with_coords(
    target_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
    by_key: &HashMap<String, ManifestEntry>,
    wire_by_logical: &HashMap<String, String>,
) -> (DatamapSyncOutcome, Vec<ResolvedObjectCoordinates>) {
    let mut updates = Vec::new();
    let mut resolved_keys = HashSet::new();
    let mut hydrated_coords = Vec::new();
    for obj in pending {
        let lookup_key = wire_lookup_key(&obj.key, wire_by_logical);
        if let Some(entry) = by_key.get(lookup_key) {
            let normalized = normalize_manifest_datamap(&entry.datamap);
            let clean_etag = normalize_etag(&entry.etag);
            let is_committed = is_committed_datamap(&normalized);
            let size_matches = entry.size == obj.size_bytes;
            let old_dm = overwritten_datamaps.get(&(target_bucket.to_string(), obj.key.clone()));
            let was_overwritten = old_dm.is_some();
            let file_len = if entry.file_length > 0 {
                entry.file_length
            } else {
                entry.size
            };
            let is_standalone =
                entry.standalone && entry.batch_offset == 0 && !obj.key.ends_with('/');
            if is_committed {
                if (entry.is_latest == Some(true) || was_overwritten) && !size_matches {
                    continue;
                }
                if old_dm.is_some_and(|prev| prev == &normalized || prev == &entry.datamap) {
                    continue;
                }
                if !clean_etag.is_empty() {
                    hydrated_coords.push(ResolvedObjectCoordinates {
                        key: obj.key.clone(),
                        size_bytes: entry.size,
                        etag: clean_etag,
                        data_map: normalized.clone(),
                        batch_offset: entry.batch_offset,
                        file_length: file_len,
                        is_standalone,
                        s3n_bind: entry.s3n_bind.clone().or_else(|| obj.s3n_bind.clone()),
                    });
                }
                let mut updated = obj.clone();
                updated.data_map = normalized;
                updated.batch_offset = entry.batch_offset;
                updated.file_length = file_len;
                updated.is_standalone = is_standalone;
                updated.s3n_bind = entry.s3n_bind.clone().or_else(|| obj.s3n_bind.clone());
                resolved_keys.insert(obj.key.clone());
                updates.push(updated);
            } else if !clean_etag.is_empty()
                && !((entry.is_latest == Some(true) || was_overwritten) && !size_matches)
            {
                hydrated_coords.push(ResolvedObjectCoordinates {
                    key: obj.key.clone(),
                    size_bytes: entry.size,
                    etag: clean_etag,
                    data_map: String::new(),
                    batch_offset: entry.batch_offset,
                    file_length: file_len,
                    is_standalone,
                    s3n_bind: entry.s3n_bind.clone().or_else(|| obj.s3n_bind.clone()),
                });
            }
        }
    }

    let verified_uncommitted_keys = pending
        .iter()
        .filter(|obj| !resolved_keys.contains(&obj.key))
        .map(|obj| obj.key.clone())
        .collect();

    (
        DatamapSyncOutcome {
            updates,
            verified_uncommitted_keys,
        },
        hydrated_coords,
    )
}

fn select_head_probe_batch<'a>(
    pending: &'a [ObjectMetadata],
    max_probes: usize,
    cursor: Option<&HeadProbeCursor>,
) -> (usize, Vec<&'a ObjectMetadata>) {
    if pending.is_empty() || max_probes == 0 {
        return (0, Vec::new());
    }
    if pending.len() <= max_probes {
        return (0, pending.iter().collect());
    }
    let start = match cursor {
        Some(c) => pending
            .iter()
            .position(|o| o.key == c.next_key)
            .unwrap_or(c.fallback_index % pending.len()),
        None => 0,
    };
    let batch = (0..max_probes)
        .map(|offset| &pending[(start + offset) % pending.len()])
        .collect();
    (start, batch)
}

fn advance_head_probe_cursor(
    pending: &[ObjectMetadata],
    start: usize,
    max_probes: usize,
    contiguous_completed: usize,
) -> Option<HeadProbeCursor> {
    if pending.is_empty() || max_probes == 0 || pending.len() <= max_probes {
        return None;
    }
    let next_idx = (start + contiguous_completed.min(max_probes)) % pending.len();
    Some(HeadProbeCursor {
        next_key: pending[next_idx].key.clone(),
        fallback_index: next_idx,
    })
}

/// Bounded round-robin `HEAD` fallback shared across WASM and Native (`31.1`).
pub fn collect_datamap_updates_via_head_bounded(
    http_client: &S3HttpClient,
    current_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
    max_probes: usize,
    cursor: &mut Option<HeadProbeCursor>,
) -> (Vec<ObjectMetadata>, Vec<String>) {
    let (updates, verified_uncommitted, _) = collect_datamap_updates_via_head_bounded_with_coords(
        http_client,
        current_bucket,
        pending,
        overwritten_datamaps,
        max_probes,
        cursor,
        &HashMap::new(),
    );
    (updates, verified_uncommitted)
}

fn collect_datamap_updates_via_head_bounded_with_coords(
    http_client: &S3HttpClient,
    current_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
    max_probes: usize,
    cursor: &mut Option<HeadProbeCursor>,
    wire_by_logical: &HashMap<String, String>,
) -> (
    Vec<ObjectMetadata>,
    Vec<String>,
    Vec<ResolvedObjectCoordinates>,
) {
    let (start, batch) = select_head_probe_batch(pending, max_probes, cursor.as_ref());
    if batch.is_empty() {
        *cursor = None;
        return (Vec::new(), Vec::new(), Vec::new());
    }

    let indexed_batch: Vec<(usize, &ObjectMetadata)> = batch.into_iter().enumerate().collect();
    let completed_flags: Vec<AtomicBool> = (0..indexed_batch.len())
        .map(|_| AtomicBool::new(false))
        .collect();
    let updates_mutex: Mutex<Vec<ObjectMetadata>> = Mutex::new(Vec::new());
    let uncommitted_mutex: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let coords_mutex: Mutex<Vec<ResolvedObjectCoordinates>> = Mutex::new(Vec::new());

    let _ = run_cancellable_work_queue(
        &indexed_batch,
        MAX_CONCURRENT_HEADS,
        &http_client.cancel_flag,
        |(batch_idx, obj)| {
            let probe_wire_key = wire_lookup_key(&obj.key, wire_by_logical);
            let res = match http_client.head_object(current_bucket, probe_wire_key) {
                Ok(head_res) => {
                    let clean_etag = normalize_etag(&head_res.etag);
                    let is_committed = is_committed_datamap(&head_res.data_map);
                    let old_dm =
                        overwritten_datamaps.get(&(current_bucket.to_string(), obj.key.clone()));
                    let was_overwritten = old_dm.is_some();
                    let resolved_size = (head_res.file_length > 0)
                        .then_some(head_res.file_length)
                        .or_else(|| head_res.content_length.filter(|&len| len > 0));
                    let file_len = resolved_size.unwrap_or(obj.size_bytes);
                    let is_standalone = head_res.is_standalone
                        && head_res.batch_offset == 0
                        && !obj.key.ends_with('/');
                    if is_committed {
                        let normalized_dm = normalize_manifest_datamap(&head_res.data_map);
                        if !(was_overwritten
                            && head_res.file_length > 0
                            && head_res.file_length != obj.size_bytes)
                            && !old_dm.is_some_and(|prev| {
                                prev == &head_res.data_map || prev == &normalized_dm
                            })
                        {
                            if !clean_etag.is_empty() {
                                let mut cguard =
                                    coords_mutex.lock().unwrap_or_else(|e| e.into_inner());
                                cguard.push(ResolvedObjectCoordinates {
                                    key: obj.key.clone(),
                                    size_bytes: head_res
                                        .content_length
                                        .filter(|&len| len > 0)
                                        .unwrap_or(file_len),
                                    etag: clean_etag,
                                    data_map: normalized_dm,
                                    batch_offset: head_res.batch_offset,
                                    file_length: file_len,
                                    is_standalone,
                                    s3n_bind: head_res
                                        .s3n_bind
                                        .clone()
                                        .or_else(|| obj.s3n_bind.clone()),
                                });
                            }
                            let mut updated = (*obj).clone();
                            updated.data_map = head_res.data_map;
                            updated.batch_offset = head_res.batch_offset;
                            updated.file_length = file_len;
                            updated.is_standalone = is_standalone;
                            updated.s3n_bind = head_res.s3n_bind.or_else(|| obj.s3n_bind.clone());
                            let mut guard = updates_mutex.lock().unwrap_or_else(|e| e.into_inner());
                            guard.push(updated);
                        } else {
                            let mut guard =
                                uncommitted_mutex.lock().unwrap_or_else(|e| e.into_inner());
                            guard.push(obj.key.clone());
                        }
                    } else {
                        if !clean_etag.is_empty()
                            && !(was_overwritten && resolved_size != Some(obj.size_bytes))
                        {
                            let mut cguard = coords_mutex.lock().unwrap_or_else(|e| e.into_inner());
                            cguard.push(ResolvedObjectCoordinates {
                                key: obj.key.clone(),
                                size_bytes: head_res
                                    .content_length
                                    .filter(|&len| len > 0)
                                    .unwrap_or(file_len),
                                etag: clean_etag,
                                data_map: String::new(),
                                batch_offset: head_res.batch_offset,
                                file_length: file_len,
                                is_standalone,
                                s3n_bind: head_res
                                    .s3n_bind
                                    .clone()
                                    .or_else(|| obj.s3n_bind.clone()),
                            });
                        }
                        let mut guard = uncommitted_mutex.lock().unwrap_or_else(|e| e.into_inner());
                        guard.push(obj.key.clone());
                    }
                    Ok(())
                }
                Err(e) if e.code == S3nomiErrorCode::NotFound => Ok(()),
                Err(e) => Err(e),
            };
            if res.is_ok() {
                completed_flags[*batch_idx].store(true, Ordering::Release);
            }
            res
        },
    );

    let contiguous_completed = completed_flags
        .iter()
        .take_while(|done| done.load(Ordering::Acquire))
        .count();
    *cursor = advance_head_probe_cursor(pending, start, max_probes, contiguous_completed);

    (
        updates_mutex
            .into_inner()
            .unwrap_or_else(|e| e.into_inner()),
        uncommitted_mutex
            .into_inner()
            .unwrap_or_else(|e| e.into_inner()),
        coords_mutex.into_inner().unwrap_or_else(|e| e.into_inner()),
    )
}

/// Concurrent `HEAD` fallback shared across WASM and Native via [`run_cancellable_work_queue`].
pub fn collect_datamap_updates_via_head_with_verified(
    http_client: &S3HttpClient,
    current_bucket: &str,
    pending: &[ObjectMetadata],
    overwritten_datamaps: &HashMap<(String, String), String>,
) -> (Vec<ObjectMetadata>, Vec<String>) {
    let mut cursor = None;
    collect_datamap_updates_via_head_bounded(
        http_client,
        current_bucket,
        pending,
        overwritten_datamaps,
        MAX_HEAD_PROBES_PER_SWEEP,
        &mut cursor,
    )
}

pub(crate) fn session_fetch_pending_datamaps_checked(
    session: &S3nomiSession,
    bucket: Option<String>,
) -> Result<Vec<ObjectMetadata>, S3nomiError> {
    let needs_siv_warm = {
        let inner = session.read_inner();
        let tb = inner.catalog.resolve_target_bucket(bucket.clone());
        !inner
            .catalog
            .pending_datamap_objects_in_bucket(&tb)
            .is_empty()
    };
    if needs_siv_warm {
        let _ = session_master_key_if_siv_needed(session)?;
    }
    let (
        http_client,
        endpoint,
        tenant,
        target_bucket,
        pending,
        overwritten_datamaps,
        custom_seeds,
        cancel_flag,
        wire_by_logical,
    ) = {
        let inner = session.read_inner();
        let target_bucket = inner.catalog.resolve_target_bucket(bucket);
        let pending = inner
            .catalog
            .pending_datamap_objects_in_bucket(&target_bucket);
        let client = inner
            .vault_auth
            .clone_http_client_for_bucket(&target_bucket);
        let cancel = client.cancel_flag.clone();
        let cfg = inner.vault_auth.config();
        let mut wire_map = HashMap::with_capacity(pending.len());
        for obj in &pending {
            let clean = normalize_object_key(&obj.key);
            if !clean.is_empty() {
                if let Ok(wk) = resolve_wire_object_key_in_state(
                    &inner.vault_auth,
                    &inner.catalog,
                    &target_bucket,
                    clean,
                    true,
                    true,
                ) {
                    wire_map.insert(clean.to_string(), wk);
                }
            }
        }
        (
            client,
            cfg.endpoint.clone(),
            cfg.tenant.clone(),
            target_bucket,
            pending,
            inner.catalog.overwritten_datamaps().clone(),
            inner.oob_state.custom_bootstrap_seeds().to_vec(),
            cancel,
            wire_map,
        )
    };
    if target_bucket.trim().is_empty() {
        return Ok(Vec::new());
    }
    super::vault_epoch::maybe_verify_session_bucket_vault_epoch(session, &target_bucket)?;
    let (outcome, hydrated_coords) = collect_datamap_updates_remote_with_coords(
        &http_client,
        &endpoint,
        &target_bucket,
        &pending,
        &overwritten_datamaps,
        &wire_by_logical,
    );
    if !hydrated_coords.is_empty() {
        let inner = session.read_inner();
        for coords in hydrated_coords {
            inner
                .oob_state
                .record_hydrated_coordinates(&target_bucket, coords);
        }
    }
    if !outcome.verified_uncommitted_keys.is_empty() {
        session
            .write_inner()
            .mark_verified_uncommitted_keys(&target_bucket, outcome.verified_uncommitted_keys);
    }
    for upd in &outcome.updates {
        if let Some(ref tag) = upd.s3n_bind {
            let bind_key = wire_lookup_key(&upd.key, &wire_by_logical);
            super::vault_epoch::record_object_s3n_bind(
                &endpoint,
                &tenant,
                &target_bucket,
                bind_key,
                Some(tag),
            );
        }
        if is_committed_datamap(&upd.data_map) && !upd.key.ends_with('/') {
            let mk_opt = {
                session
                    .read_inner()
                    .vault_auth
                    .cached_derived_key()
                    .map(zeroize::Zeroizing::new)
            };
            let disp = super::vault_epoch::verify_committed_datamap_spot_check_with_key(
                &endpoint,
                &custom_seeds,
                &upd.data_map,
                upd.batch_offset,
                upd.file_length,
                Some(cancel_flag.as_ref()),
                mk_opt.as_deref(),
            )?;
            super::vault_epoch::record_session_commit_verification_disposition(
                session,
                &endpoint,
                &tenant,
                &target_bucket,
                &upd.key,
                disp,
            );
        }
    }
    Ok(outcome.updates)
}

pub fn session_fetch_pending_datamaps(
    session: &S3nomiSession,
    bucket: Option<String>,
) -> Result<Vec<ObjectMetadata>, S3nomiError> {
    match session_fetch_pending_datamaps_checked(session, bucket) {
        Ok(updates) => Ok(updates),
        Err(err) => {
            crate::api::client::diagnostics::record_diagnostic_error(
                "datamap_sync".to_string(),
                format!(
                    "Fast-mode datamap poll aborted ({})",
                    err.code.as_wire_tag()
                ),
                err.message.clone(),
            );
            if matches!(
                err.code,
                crate::errors::S3nomiErrorCode::ServerFakeCommitDetected
                    | crate::errors::S3nomiErrorCode::ServerRollbackDetected
                    | crate::errors::S3nomiErrorCode::ServerObjectSwapDetected
            ) {
                return Err(err);
            }
            Ok(Vec::new())
        }
    }
}

pub fn session_apply_datamap_updates(
    session: &S3nomiSession,
    updates: Vec<ObjectMetadata>,
    bucket: Option<String>,
) -> usize {
    let (target_bucket, applied) = {
        let mut inner = session.write_inner();
        let tb = inner.catalog.resolve_target_bucket(bucket);
        let cfg = inner.vault_auth.config();
        let endpoint = cfg.endpoint.clone();
        let tenant = cfg.tenant.clone();
        for u in &updates {
            if let Some(ref tag) = u.s3n_bind {
                let wire_key = resolve_wire_object_key_in_state(
                    &inner.vault_auth,
                    &inner.catalog,
                    &tb,
                    &u.key,
                    true,
                    true,
                )
                .unwrap_or_else(|_| u.key.clone());
                super::vault_epoch::record_object_s3n_bind(
                    &endpoint,
                    &tenant,
                    &tb,
                    &wire_key,
                    Some(tag),
                );
            }
        }
        let cnt = inner.apply_datamap_updates(&tb, updates);
        (tb, cnt)
    };
    let _ = target_bucket;
    applied
}

pub fn session_update_pending_datamaps(
    session: &S3nomiSession,
    bucket: Option<String>,
) -> Result<usize, S3nomiError> {
    let target_bucket = session.read_inner().catalog.resolve_target_bucket(bucket);
    if target_bucket.trim().is_empty() {
        return Ok(0);
    }
    let updates = session_fetch_pending_datamaps_checked(session, Some(target_bucket.clone()))?;
    Ok(session_apply_datamap_updates(
        session,
        updates,
        Some(target_bucket),
    ))
}

/// Resolves authoritative committed Autonomi coordinates (`{ data_map, batch_offset, file_length, etag }`)
/// for a single object key via `HEAD /{bucket}/{key}` without issuing `GetObject` (`34.1`).
///
/// Returns `Ok(None)` when the object exists on the gateway and is genuinely still `"spooled"` /
/// uncommitted (no `autonomi://` `DataMap` yet). Propagates `S3nomiErrorCode::NotFound` (`404`)
/// and transport/auth errors.
pub fn resolve_coordinates_for_key_remote(
    http_client: &S3HttpClient,
    target_bucket: &str,
    key: &str,
) -> Result<Option<ResolvedObjectCoordinates>, S3nomiError> {
    resolve_coordinates_with_bind_for_key_remote(http_client, target_bucket, key)
        .map(|opt| opt.map(|(coords, _)| coords))
}

/// Same as [`resolve_coordinates_for_key_remote`], additionally returning the `HEAD`
/// `x-amz-meta-s3n-bind` binding tag (`38.1`).
pub fn resolve_coordinates_with_bind_for_key_remote(
    http_client: &S3HttpClient,
    target_bucket: &str,
    key: &str,
) -> Result<Option<(ResolvedObjectCoordinates, Option<String>)>, S3nomiError> {
    let clean_bucket = normalize_bucket_name(target_bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }
    validate_bucket_name(clean_bucket)?;
    validate_object_key(key)?;
    let clean_key = normalize_object_key(key);
    reject_reserved_vault_sentinel_key(clean_key)?;

    let head = http_client.head_object(clean_bucket, clean_key)?;
    if !is_committed_datamap(&head.data_map) {
        return Ok(None);
    }
    let normalized_dm = normalize_manifest_datamap(&head.data_map);
    // `wasm_http::Response::content_length()` and proxies/servers without an explicit `HEAD`
    // `Content-Length` header report `Some(0)` for 0-body `HEAD` responses (`34.1` R2 audit).
    // Filter strictly positive `Content-Length` before falling back to `x-amz-meta-file-length`.
    let size_bytes = head
        .content_length
        .filter(|&len| len > 0)
        .unwrap_or(head.file_length);
    let file_length = if head.file_length > 0 {
        head.file_length
    } else {
        size_bytes
    };
    let clean_bind = head
        .s3n_bind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    Ok(Some((
        ResolvedObjectCoordinates {
            key: clean_key.to_string(),
            size_bytes,
            etag: normalize_etag(&head.etag),
            data_map: normalized_dm,
            batch_offset: head.batch_offset,
            file_length,
            is_standalone: head.is_standalone
                && head.batch_offset == 0
                && !clean_key.ends_with('/'),
            s3n_bind: clean_bind,
        },
        head.s3n_bind,
    )))
}

/// Resolves authoritative committed Autonomi coordinates for all objects under `prefix` via
/// paginated `GET /_s3nomi/manifest/{bucket}?prefix=<prefix>&limit=10000&versions=true` (`34.1`).
///
/// Uncommitted (`""` / `"spooled"`) and historical (`is_latest == Some(false)`) records are
/// excluded so callers only receive ready-to-fetch `autonomi://` coordinates.
pub fn resolve_coordinates_for_prefix_remote(
    http_client: &S3HttpClient,
    target_bucket: &str,
    prefix: &str,
    max_items: Option<usize>,
) -> Result<HashMap<String, ResolvedObjectCoordinates>, S3nomiError> {
    resolve_coordinates_with_bind_for_prefix_remote(http_client, target_bucket, prefix, max_items)
        .map(|(coords, _)| coords)
}

/// Resolved prefix coordinates paired with optional `s3n_bind` tags (`38.1`).
pub type ResolvedPrefixCoordinatesWithBind = (
    HashMap<String, ResolvedObjectCoordinates>,
    HashMap<String, String>,
);

/// Same as [`resolve_coordinates_for_prefix_remote`], additionally returning each object's
/// manifest `s3n_bind` tag (`38.1`).
pub fn resolve_coordinates_with_bind_for_prefix_remote(
    http_client: &S3HttpClient,
    target_bucket: &str,
    prefix: &str,
    max_items: Option<usize>,
) -> Result<ResolvedPrefixCoordinatesWithBind, S3nomiError> {
    if max_items == Some(0) {
        return Ok((HashMap::new(), HashMap::new()));
    }
    let effective_max = max_items
        .unwrap_or(MAX_ACTIVE_BUCKET_OBJECTS)
        .min(MAX_ACTIVE_BUCKET_OBJECTS);
    let entries =
        http_client.get_bucket_manifest_for_prefix(target_bucket, prefix, Some(effective_max))?;
    let mut resolved = HashMap::with_capacity(entries.len());
    let mut binds = HashMap::with_capacity(entries.len());
    for (clean_key, entry) in entries {
        if entry.is_latest == Some(false) || is_reserved_vault_sentinel_key(&clean_key) {
            continue;
        }
        let normalized_dm = normalize_manifest_datamap(&entry.datamap);
        if !is_committed_datamap(&normalized_dm) {
            continue;
        }
        let size_bytes = if entry.size > 0 {
            entry.size
        } else {
            entry.file_length
        };
        let file_length = if entry.file_length > 0 {
            entry.file_length
        } else {
            entry.size
        };
        let clean_bind = entry
            .s3n_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        if let Some(ref normalized_bind) = clean_bind {
            binds.insert(clean_key.clone(), normalized_bind.clone());
        }
        resolved.insert(
            clean_key.clone(),
            ResolvedObjectCoordinates {
                is_standalone: entry.standalone
                    && entry.batch_offset == 0
                    && !clean_key.ends_with('/'),
                key: clean_key,
                size_bytes,
                etag: normalize_etag(&entry.etag),
                data_map: normalized_dm,
                batch_offset: entry.batch_offset,
                file_length,
                s3n_bind: clean_bind,
            },
        );
    }
    Ok((resolved, binds))
}
