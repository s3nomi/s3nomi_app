use crate::api::client::metrics::{ObjectMetadata, S3FolderListing};
use crate::errors::S3nomiError;
use crate::s3_utils::{
    is_committed_datamap, is_empty_or_slash_only_key, is_vault_canary_key,
    normalize_listing_prefix, normalize_manifest_datamap, normalize_object_key,
    validate_and_normalize_object_key, validate_bucket_name, SPOOLED_DATAMAP,
};
use crate::session_core::QuotaTracker;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Poison sentinel assigned to `sync_bucket` if the active bucket is switched or deleted mid-sync,
/// ensuring any late-arriving pages from a prior stream cannot mutate or prune the new bucket.
const POISONED_SYNC_BUCKET: &str = "\0";

/// Invariant-enforcing multi-bucket object catalog & pending-upload accounting store (`30.11`).
///
/// Privately owns all coupled catalog collections (`buckets`, `deleted_buckets`, `current_bucket`,
/// `objects`, `bucket_objects`, `sync_seen_keys`, `sync_bucket`, `overwritten_datamaps`,
/// `unverified_listed_pending`, `unverified_pre_metrics_bytes`, and `pending_pre_metrics_bytes`)
/// so every insertion, deletion, bucket switch, datamap update, and snapshot/page sync keeps
/// quota and pending-upload accounting strictly synchronized.
#[derive(Clone, Debug, Default)]
pub struct BucketCatalogStore {
    buckets: Vec<String>,
    deleted_buckets: HashSet<String>,
    current_bucket: String,
    objects: Vec<ObjectMetadata>,
    bucket_objects: HashMap<String, Vec<ObjectMetadata>>,
    /// Keys observed remotely during an in-flight streamed sync (`None` when idle).
    sync_seen_keys: Option<HashSet<String>>,
    sync_bucket: String,
    /// Previously committed datamaps for `(bucket, key)` pairs that have since been
    /// overwritten by an uncommitted (`"spooled"`) upload.
    overwritten_datamaps: HashMap<(String, String), String>,
    /// Uncommitted `(bucket, key)` entries inserted from `ListObjectsV2` whose commit status
    /// has not yet been verified against the gateway manifest or `HEAD`.
    unverified_listed_pending: HashSet<(String, String)>,
    /// Pre-metrics `(bucket, key) -> size_bytes` snapshot of local objects not yet verified
    /// by a remote listing after `/metrics` updated `tenant_used_bytes` / `monthly_used_bytes`.
    unverified_pre_metrics_bytes: HashMap<(String, String), u64>,
    /// Staged pre-metrics `(bucket, key) -> size_bytes` snapshot captured when `/metrics` is applied
    /// with `objects_listed == false`, promoted into `unverified_pre_metrics_bytes` on `begin_page_sync`.
    pending_pre_metrics_bytes: HashMap<(String, String), u64>,
}

impl BucketCatalogStore {
    pub fn new(initial_bucket: String) -> Self {
        let buckets = if !initial_bucket.is_empty() {
            vec![initial_bucket.clone()]
        } else {
            Vec::new()
        };
        Self {
            buckets,
            deleted_buckets: HashSet::new(),
            current_bucket: initial_bucket,
            objects: Vec::new(),
            bucket_objects: HashMap::new(),
            sync_seen_keys: None,
            sync_bucket: String::new(),
            overwritten_datamaps: HashMap::new(),
            unverified_listed_pending: HashSet::new(),
            unverified_pre_metrics_bytes: HashMap::new(),
            pending_pre_metrics_bytes: HashMap::new(),
        }
    }

    pub fn buckets(&self) -> &[String] {
        &self.buckets
    }

    pub fn current_bucket(&self) -> &str {
        &self.current_bucket
    }

    pub fn active_objects_len(&self) -> usize {
        self.objects.len()
    }

    pub fn is_bucket_deleted(&self, bucket: &str) -> bool {
        self.deleted_buckets.contains(bucket)
    }

    pub fn resolve_target_bucket(&self, bucket: Option<String>) -> String {
        bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.current_bucket.clone())
    }

    pub fn objects_in_bucket(&self, target_bucket: &str) -> Option<&Vec<ObjectMetadata>> {
        if self.current_bucket == target_bucket {
            Some(&self.objects)
        } else {
            self.bucket_objects.get(target_bucket)
        }
    }

    pub fn list_visible_objects_in_bucket(&self, target_bucket: &str) -> Vec<ObjectMetadata> {
        self.objects_in_bucket(target_bucket)
            .map(|objs| {
                objs.iter()
                    .filter(|o| !is_vault_canary_key(&o.key))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn pending_datamap_objects_in_bucket(&self, target_bucket: &str) -> Vec<ObjectMetadata> {
        self.objects_in_bucket(target_bucket)
            .map(|objs| {
                objs.iter()
                    .filter(|o| !is_vault_canary_key(&o.key) && !is_committed_datamap(&o.data_map))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn overwritten_datamaps(&self) -> &HashMap<(String, String), String> {
        &self.overwritten_datamaps
    }

    pub fn list_folders_and_files(&self, prefix: &str) -> S3FolderListing {
        let clean_prefix = normalize_listing_prefix(prefix);
        let mut subfolders_set = BTreeSet::new();
        let mut files = Vec::new();

        for obj in &self.objects {
            if is_vault_canary_key(&obj.key) {
                continue;
            }
            if obj.key.starts_with(&clean_prefix) {
                let remainder = &obj.key[clean_prefix.len()..];
                if remainder.is_empty() {
                    continue;
                }
                if let Some(slash_idx) = remainder.find('/') {
                    let folder_name = &remainder[..=slash_idx];
                    let full_subfolder = format!("{clean_prefix}{folder_name}");
                    subfolders_set.insert(full_subfolder);
                } else {
                    files.push(obj.clone());
                }
            }
        }

        let subfolders: Vec<String> = subfolders_set.into_iter().collect();
        files.sort_by(|a, b| a.key.cmp(&b.key));

        S3FolderListing {
            current_prefix: clean_prefix,
            subfolders,
            files,
        }
    }

    pub fn local_multi_bucket_used_bytes(&self) -> u64 {
        let active_used: u64 = self.objects.iter().map(|o| o.size_bytes).sum();
        let inactive_used: u64 = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .flat_map(|(_, objs)| objs.iter())
            .map(|o| o.size_bytes)
            .sum();
        active_used.saturating_add(inactive_used)
    }

    pub fn local_multi_bucket_pending_uploads(&self) -> u64 {
        let active_pending = self
            .objects
            .iter()
            .filter(|o| !is_committed_datamap(&o.data_map))
            .count() as u64;
        let inactive_pending = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .flat_map(|(_, objs)| objs.iter())
            .filter(|o| !is_committed_datamap(&o.data_map))
            .count() as u64;
        active_pending.saturating_add(inactive_pending)
    }

    pub fn local_counted_pending_uploads(&self) -> u64 {
        let active_bucket = &self.current_bucket;
        let active_pending = self
            .objects
            .iter()
            .filter(|o| {
                !is_committed_datamap(&o.data_map)
                    && !self
                        .unverified_listed_pending
                        .contains(&(active_bucket.clone(), o.key.clone()))
            })
            .count() as u64;
        let inactive_pending = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != active_bucket)
            .flat_map(|(b, objs)| objs.iter().map(move |o| (b, o)))
            .filter(|(b, o)| {
                !is_committed_datamap(&o.data_map)
                    && !self
                        .unverified_listed_pending
                        .contains(&((*b).clone(), o.key.clone()))
            })
            .count() as u64;
        active_pending.saturating_add(inactive_pending)
    }

    pub fn all_buckets_tracked(&self) -> bool {
        self.buckets.is_empty()
            || self
                .buckets
                .iter()
                .all(|b| b == &self.current_bucket || self.bucket_objects.contains_key(b))
    }

    pub fn clear_pre_metrics_tracking(&mut self) {
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
    }

    pub fn prepare_pre_metrics_for_snapshot(
        &mut self,
        has_used_metrics: bool,
        objects_listed: bool,
    ) {
        if has_used_metrics {
            self.clear_pre_metrics_tracking();
            let active = self.current_bucket.clone();
            if !active.is_empty() {
                let target_map = if objects_listed {
                    &mut self.unverified_pre_metrics_bytes
                } else {
                    &mut self.pending_pre_metrics_bytes
                };
                for o in &self.objects {
                    target_map.insert((active.clone(), o.key.clone()), o.size_bytes);
                }
            }
        } else if objects_listed && !self.pending_pre_metrics_bytes.is_empty() {
            self.unverified_pre_metrics_bytes = std::mem::take(&mut self.pending_pre_metrics_bytes);
        }
    }

    /// Clears cached object listings and per-object sync state (used by `lock_vault`) while
    /// preserving the registered bucket catalog and `current_bucket`.
    pub fn clear_cached_objects(&mut self) {
        self.objects.clear();
        self.bucket_objects.clear();
        self.overwritten_datamaps.clear();
        self.unverified_listed_pending.clear();
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
        self.sync_seen_keys = None;
        self.sync_bucket.clear();
    }

    /// Clears all bucket names, tombstones, cached objects, and sync state (used by
    /// `forget_credentials` and context-switching `update_config`).
    pub fn clear_all(&mut self) {
        self.buckets.clear();
        self.deleted_buckets.clear();
        self.current_bucket.clear();
        self.clear_cached_objects();
    }

    pub fn reset_for_new_context(&mut self, trimmed_bucket: &str) -> bool {
        self.clear_all();
        if !trimmed_bucket.is_empty() && validate_bucket_name(trimmed_bucket).is_ok() {
            self.buckets.push(trimmed_bucket.to_string());
            self.current_bucket = trimmed_bucket.to_string();
            true
        } else {
            false
        }
    }

    pub fn switch_active_bucket(&mut self, new_bucket: String) -> &str {
        if self.current_bucket != new_bucket {
            if self.sync_seen_keys.is_some() {
                // Poison `sync_bucket` so in-flight pages from the previous bucket are ignored
                // even if the user switches back to the original bucket before `finish_page_sync`.
                self.sync_bucket = POISONED_SYNC_BUCKET.to_string();
            }
            let prev_bucket = std::mem::replace(&mut self.current_bucket, new_bucket);
            let prev_objects = std::mem::take(&mut self.objects);
            let next_objects = self
                .bucket_objects
                .remove(&self.current_bucket)
                .unwrap_or_default();
            if !prev_bucket.is_empty() {
                self.bucket_objects.insert(prev_bucket, prev_objects);
                self.clear_pre_metrics_tracking();
            } else {
                self.overwritten_datamaps.retain(|(b, _), _| !b.is_empty());
                self.unverified_listed_pending
                    .retain(|(b, _)| !b.is_empty());
                self.unverified_pre_metrics_bytes
                    .retain(|(b, _), _| !b.is_empty());
                self.pending_pre_metrics_bytes
                    .retain(|(b, _), _| !b.is_empty());
            }
            self.objects = next_objects;
        }
        &self.current_bucket
    }

    pub fn register_and_activate_bucket(&mut self, trimmed_bucket: &str) -> &str {
        self.deleted_buckets.remove(trimmed_bucket);
        if !self.buckets.iter().any(|b| b == trimmed_bucket) {
            self.buckets.push(trimmed_bucket.to_string());
        }
        self.switch_active_bucket(trimmed_bucket.to_string())
    }

    pub fn add_remote_buckets<I, S>(&mut self, remote_buckets: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for raw in remote_buckets {
            let b = raw.as_ref().trim().to_string();
            if !b.is_empty()
                && validate_bucket_name(&b).is_ok()
                && !self.deleted_buckets.contains(&b)
                && !self.buckets.contains(&b)
            {
                self.buckets.push(b);
            }
        }
    }

    pub fn activate_first_bucket_if_empty(&mut self) -> Option<String> {
        if self.current_bucket.is_empty() {
            if let Some(first) = self.buckets.first().cloned() {
                self.switch_active_bucket(first.clone());
                return Some(first);
            }
        }
        None
    }

    pub fn add_bucket_local(&mut self, trimmed_bucket: &str) -> Result<bool, S3nomiError> {
        validate_bucket_name(trimmed_bucket)?;
        if self.buckets.iter().any(|b| b == trimmed_bucket) {
            Ok(false)
        } else {
            self.register_and_activate_bucket(trimmed_bucket);
            Ok(true)
        }
    }

    pub fn select_bucket_local(&mut self, trimmed_bucket: &str) -> bool {
        if self.buckets.iter().any(|b| b == trimmed_bucket) {
            self.switch_active_bucket(trimmed_bucket.to_string());
            true
        } else {
            false
        }
    }

    /// Returns the currently cached keys in `trimmed_bucket` if the bucket exists and is not the
    /// sole remaining bucket in the catalog (`None` when deletion is disallowed or unknown).
    pub fn keys_for_deletable_bucket(&self, trimmed_bucket: &str) -> Option<Vec<String>> {
        if self.buckets.len() <= 1 || !self.buckets.iter().any(|b| b == trimmed_bucket) {
            return None;
        }
        let local_keys = self
            .objects_in_bucket(trimmed_bucket)
            .map(|objs| objs.iter().map(|o| o.key.clone()).collect())
            .unwrap_or_default();
        Some(local_keys)
    }

    /// Removes `trimmed_bucket` and all its catalog/accounting state after remote deletion succeeds,
    /// returning `Some(new_current_bucket)` when removed (`None` if no longer eligible).
    pub fn delete_bucket_local(
        &mut self,
        trimmed_bucket: &str,
        quota: &mut QuotaTracker,
    ) -> Option<String> {
        if self.buckets.len() <= 1 {
            return None;
        }
        let pos = self.buckets.iter().position(|b| b == trimmed_bucket)?;
        let unverified_in_bucket: Vec<String> = self
            .unverified_listed_pending
            .iter()
            .filter(|(b, _)| b == trimmed_bucket)
            .map(|(_, k)| k.clone())
            .collect();
        self.promote_unverified_pending_keys(
            trimmed_bucket,
            unverified_in_bucket.iter().map(String::as_str),
            quota,
        );
        let before_local = self.local_multi_bucket_used_bytes();
        let before_pending = self.local_counted_pending_uploads();
        self.deleted_buckets.insert(trimmed_bucket.to_string());
        self.buckets.remove(pos);
        self.bucket_objects.remove(trimmed_bucket);
        self.overwritten_datamaps
            .retain(|(b, _), _| b != trimmed_bucket);
        self.unverified_listed_pending
            .retain(|(b, _)| b != trimmed_bucket);
        self.unverified_pre_metrics_bytes
            .retain(|(b, _), _| b != trimmed_bucket);
        self.pending_pre_metrics_bytes
            .retain(|(b, _), _| b != trimmed_bucket);
        if self.sync_seen_keys.is_some() && self.sync_bucket == trimmed_bucket {
            self.sync_bucket = POISONED_SYNC_BUCKET.to_string();
        }
        if self.current_bucket == trimmed_bucket {
            self.objects.clear();
            let next_bucket = self.buckets.first().cloned().unwrap_or_default();
            self.current_bucket.clear();
            self.switch_active_bucket(next_bucket);
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        Some(self.current_bucket.clone())
    }

    fn existing_objects_in_bucket_mut(
        &mut self,
        target_bucket: &str,
    ) -> Option<&mut Vec<ObjectMetadata>> {
        if self.current_bucket == target_bucket {
            Some(&mut self.objects)
        } else {
            self.bucket_objects.get_mut(target_bucket)
        }
    }

    fn objects_in_bucket_mut(&mut self, target_bucket: &str) -> Option<&mut Vec<ObjectMetadata>> {
        if self.deleted_buckets.contains(target_bucket) {
            return None;
        }
        if self.current_bucket == target_bucket {
            Some(&mut self.objects)
        } else if !target_bucket.is_empty() && validate_bucket_name(target_bucket).is_ok() {
            if !self.buckets.iter().any(|b| b == target_bucket) {
                self.buckets.push(target_bucket.to_string());
            }
            Some(
                self.bucket_objects
                    .entry(target_bucket.to_string())
                    .or_default(),
            )
        } else {
            None
        }
    }

    fn promote_unverified_pending_keys<'a>(
        &mut self,
        bucket: &str,
        keys: impl IntoIterator<Item = &'a str>,
        quota: &QuotaTracker,
    ) {
        let Some(p) = quota.pending_uploads() else {
            for k in keys {
                self.unverified_listed_pending
                    .remove(&(bucket.to_string(), k.to_string()));
            }
            return;
        };
        let mut matching_keys = Vec::new();
        for k in keys {
            let pair = (bucket.to_string(), k.to_string());
            if self.unverified_listed_pending.contains(&pair) && !matching_keys.contains(&pair) {
                matching_keys.push(pair);
            }
        }
        if matching_keys.is_empty() {
            return;
        }
        let unaccounted = p.saturating_sub(self.local_counted_pending_uploads());
        let remaining_unverified = self
            .unverified_listed_pending
            .len()
            .saturating_sub(matching_keys.len()) as u64;
        let must_promote = unaccounted.saturating_sub(remaining_unverified) as usize;
        for pair in matching_keys.into_iter().take(must_promote) {
            self.unverified_listed_pending.remove(&pair);
        }
    }

    /// Inserts or overwrites normalized non-canary objects in `target_bucket`, keeping
    /// `overwritten_datamaps`, `unverified_listed_pending`, pre-metrics byte maps, `sync_seen_keys`,
    /// and `QuotaTracker` strictly consistent.
    pub fn upsert_objects(
        &mut self,
        target_bucket: &str,
        items: Vec<ObjectMetadata>,
        quota: &mut QuotaTracker,
    ) -> usize {
        let normalized_items: Vec<ObjectMetadata> = items
            .into_iter()
            .filter_map(|mut item| {
                item.key = normalize_object_key(&item.key).to_string();
                if is_empty_or_slash_only_key(&item.key) || is_vault_canary_key(&item.key) {
                    None
                } else {
                    Some(item)
                }
            })
            .collect();
        if normalized_items.is_empty() {
            return 0;
        }
        if self.deleted_buckets.contains(target_bucket)
            || (self.current_bucket != target_bucket
                && (target_bucket.is_empty() || validate_bucket_name(target_bucket).is_err()))
        {
            return 0;
        }

        self.promote_unverified_pending_keys(
            target_bucket,
            normalized_items.iter().map(|i| i.key.as_str()),
            quota,
        );
        let before_local = self.local_multi_bucket_used_bytes();
        let before_pending = self.local_counted_pending_uploads();
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let mut recorded_overwritten: Vec<(String, String)> = Vec::new();
        let mut added_keys: Vec<String> = Vec::with_capacity(normalized_items.len());

        {
            let Some(target_objects) = self.objects_in_bucket_mut(target_bucket) else {
                return 0;
            };
            let mut index: HashMap<String, usize> = target_objects
                .iter()
                .enumerate()
                .map(|(i, o)| (o.key.clone(), i))
                .collect();
            for item in normalized_items {
                let item_key = item.key.clone();
                let item_committed = is_committed_datamap(&item.data_map);
                let mut prev_committed_dm = None;
                if let Some(&idx) = index.get(&item_key) {
                    if is_committed_datamap(&target_objects[idx].data_map) {
                        prev_committed_dm = Some(target_objects[idx].data_map.clone());
                    }
                    target_objects[idx] = item;
                } else {
                    let idx = target_objects.len();
                    index.insert(item_key.clone(), idx);
                    target_objects.push(item);
                }
                if item_committed {
                    recorded_overwritten.retain(|(k, _)| k != &item_key);
                    cleared_overwritten.push(item_key.clone());
                } else if let Some(old_dm) = prev_committed_dm {
                    cleared_overwritten.retain(|k| k != &item_key);
                    recorded_overwritten.retain(|(k, _)| k != &item_key);
                    recorded_overwritten.push((item_key.clone(), old_dm));
                }
                added_keys.push(item_key);
            }
        }

        let upserted_count = added_keys.len();
        for key in cleared_overwritten {
            self.overwritten_datamaps
                .remove(&(target_bucket.to_string(), key));
        }
        for (key, old_dm) in recorded_overwritten {
            self.overwritten_datamaps
                .insert((target_bucket.to_string(), key), old_dm);
        }
        for key in &added_keys {
            let pair = (target_bucket.to_string(), key.clone());
            self.unverified_listed_pending.remove(&pair);
            self.unverified_pre_metrics_bytes.remove(&pair);
            self.pending_pre_metrics_bytes.remove(&pair);
        }
        if self.sync_bucket == target_bucket {
            if let Some(seen) = self.sync_seen_keys.as_mut() {
                for key in added_keys {
                    seen.insert(key);
                }
            }
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        upserted_count
    }

    /// Removes normalized `clean_keys` from `target_bucket` and synchronizes all 6 tracking maps
    /// and `QuotaTracker`, returning the number of removed objects.
    pub fn remove_keys(
        &mut self,
        target_bucket: &str,
        clean_keys: &HashSet<String>,
        quota: &mut QuotaTracker,
    ) -> usize {
        if clean_keys.is_empty() {
            return 0;
        }
        self.promote_unverified_pending_keys(
            target_bucket,
            clean_keys.iter().map(String::as_str),
            quota,
        );
        let before_local = self.local_multi_bucket_used_bytes();
        let before_pending = self.local_counted_pending_uploads();
        let removed_count = if self.current_bucket == target_bucket {
            let initial_len = self.objects.len();
            self.objects.retain(|o| !clean_keys.contains(&o.key));
            initial_len - self.objects.len()
        } else if let Some(objs) = self.bucket_objects.get_mut(target_bucket) {
            let initial_len = objs.len();
            objs.retain(|o| !clean_keys.contains(&o.key));
            initial_len - objs.len()
        } else {
            0
        };
        self.overwritten_datamaps
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        self.unverified_listed_pending
            .retain(|(b, k)| b != target_bucket || !clean_keys.contains(k));
        self.unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        self.pending_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        if self.sync_bucket == target_bucket {
            if let Some(seen) = self.sync_seen_keys.as_mut() {
                seen.retain(|k| !clean_keys.contains(k));
            }
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        removed_count
    }

    /// Removes all objects under `clean_prefix` (already normalized with trailing `/`) from
    /// `target_bucket` and synchronizes all 6 tracking maps and `QuotaTracker`.
    pub fn remove_prefix(
        &mut self,
        target_bucket: &str,
        clean_prefix: &str,
        quota: &mut QuotaTracker,
    ) -> usize {
        let matching_unverified: Vec<String> = self
            .unverified_listed_pending
            .iter()
            .filter(|(b, k)| b == target_bucket && k.starts_with(clean_prefix))
            .map(|(_, k)| k.clone())
            .collect();
        self.promote_unverified_pending_keys(
            target_bucket,
            matching_unverified.iter().map(String::as_str),
            quota,
        );
        let before_local = self.local_multi_bucket_used_bytes();
        let before_pending = self.local_counted_pending_uploads();
        let removed_count = if self.current_bucket == target_bucket {
            let initial_len = self.objects.len();
            self.objects.retain(|o| !o.key.starts_with(clean_prefix));
            initial_len - self.objects.len()
        } else if let Some(objs) = self.bucket_objects.get_mut(target_bucket) {
            let initial_len = objs.len();
            objs.retain(|o| !o.key.starts_with(clean_prefix));
            initial_len - objs.len()
        } else {
            0
        };
        self.overwritten_datamaps
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        self.unverified_listed_pending
            .retain(|(b, k)| b != target_bucket || !k.starts_with(clean_prefix));
        self.unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        self.pending_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        if self.sync_bucket == target_bucket {
            if let Some(seen) = self.sync_seen_keys.as_mut() {
                seen.retain(|k| !k.starts_with(clean_prefix));
            }
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        removed_count
    }

    pub fn begin_page_sync(&mut self) {
        if !self.pending_pre_metrics_bytes.is_empty() {
            self.unverified_pre_metrics_bytes = std::mem::take(&mut self.pending_pre_metrics_bytes);
        }
        self.sync_seen_keys = Some(HashSet::new());
        self.sync_bucket = self.current_bucket.clone();
    }

    pub fn merge_gateway_page(
        &mut self,
        page: Vec<ObjectMetadata>,
        quota: &mut QuotaTracker,
    ) -> usize {
        if self.sync_seen_keys.is_some() && self.sync_bucket != self.current_bucket {
            return self.objects.len();
        }
        let normalized = Self::normalize_remote_listing_records(page);
        self.merge_normalized_remote_records(normalized, true, quota);
        self.objects.len()
    }

    pub fn finish_page_sync(&mut self, complete: bool, quota: &mut QuotaTracker) -> usize {
        let sync_bucket = std::mem::take(&mut self.sync_bucket);
        if let Some(seen) = self.sync_seen_keys.take() {
            // Never prune if the active bucket changed mid-sync or the stream failed.
            if complete && sync_bucket == self.current_bucket {
                self.prune_unseen_in_active_bucket(|k| seen.contains(k), true, quota);
                self.unverified_pre_metrics_bytes.clear();
            }
        }
        self.objects.len()
    }

    /// Unifies full-snapshot object listing merge & unseen-key pruning (`apply_gateway_snapshot`)
    /// onto the exact same merge/prune primitives as streamed `merge_gateway_page`/`finish_page_sync`.
    pub fn merge_snapshot_listing(
        &mut self,
        raw_objects: Vec<ObjectMetadata>,
        objects_listed: bool,
        snapshot_supplied_pending: bool,
        quota: &mut QuotaTracker,
    ) -> usize {
        let normalized_objects = Self::normalize_remote_listing_records(raw_objects);
        let adjust_pending = !snapshot_supplied_pending;

        if objects_listed {
            let remote_keys: HashSet<String> =
                normalized_objects.iter().map(|o| o.key.clone()).collect();
            self.prune_unseen_in_active_bucket(|k| remote_keys.contains(k), adjust_pending, quota);
        }

        self.merge_normalized_remote_records(normalized_objects, adjust_pending, quota);

        if objects_listed {
            self.clear_pre_metrics_tracking();
        }
        self.objects.len()
    }

    fn normalize_remote_listing_records(records: Vec<ObjectMetadata>) -> Vec<ObjectMetadata> {
        records
            .into_iter()
            .filter_map(|mut rec| {
                rec.key = validate_and_normalize_object_key(&rec.key).ok()?;
                if is_vault_canary_key(&rec.key) {
                    None
                } else {
                    Some(rec)
                }
            })
            .collect()
    }

    fn prune_unseen_in_active_bucket<F>(
        &mut self,
        keep_key: F,
        adjust_pending: bool,
        quota: &mut QuotaTracker,
    ) where
        F: Fn(&str) -> bool,
    {
        let active_bucket = self.current_bucket.clone();
        if adjust_pending {
            let pruned_unverified_keys: Vec<String> = self
                .objects
                .iter()
                .filter(|o| {
                    !keep_key(&o.key)
                        && !self
                            .unverified_pre_metrics_bytes
                            .contains_key(&(active_bucket.clone(), o.key.clone()))
                })
                .map(|o| o.key.clone())
                .collect();
            self.promote_unverified_pending_keys(
                &active_bucket,
                pruned_unverified_keys.iter().map(String::as_str),
                quota,
            );
        }

        let before_local = self.local_multi_bucket_used_bytes();
        let before_pending = self.local_counted_pending_uploads();
        let mut unverified_pruned_bytes = 0u64;
        for o in &self.objects {
            if !keep_key(&o.key) {
                if let Some(&pre_bytes) = self
                    .unverified_pre_metrics_bytes
                    .get(&(active_bucket.clone(), o.key.clone()))
                {
                    unverified_pruned_bytes = unverified_pruned_bytes.saturating_add(pre_bytes);
                }
            }
        }
        self.objects.retain(|o| keep_key(&o.key));
        self.overwritten_datamaps
            .retain(|(b, k), _| b != &active_bucket || keep_key(k));
        self.unverified_listed_pending
            .retain(|(b, k)| b != &active_bucket || keep_key(k));
        self.unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != &active_bucket || keep_key(k));

        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(
            before_local.saturating_sub(unverified_pruned_bytes),
            after_local,
        );
        if adjust_pending {
            quota.adjust_local_pending_delta(before_pending, after_pending);
        }
    }

    fn merge_normalized_remote_records(
        &mut self,
        normalized_objects: Vec<ObjectMetadata>,
        adjust_pending: bool,
        quota: &mut QuotaTracker,
    ) {
        if normalized_objects.is_empty() {
            return;
        }
        let active_bucket = self.current_bucket.clone();
        let before_pending = self.local_counted_pending_uploads();
        let mut resolved_unverified_count = 0u64;
        let mut index: HashMap<String, usize> = self
            .objects
            .iter()
            .enumerate()
            .map(|(i, o)| (o.key.clone(), i))
            .collect();

        for mut rec in normalized_objects {
            let rec_key = rec.key.clone();
            if self.sync_bucket == active_bucket {
                if let Some(seen) = self.sync_seen_keys.as_mut() {
                    seen.insert(rec_key.clone());
                }
            }
            let had_pre_metrics = self
                .unverified_pre_metrics_bytes
                .remove(&(active_bucket.clone(), rec_key.clone()))
                .is_some();

            if let Some(&idx) = index.get(&rec_key) {
                let prev_size_bytes = self.objects[idx].size_bytes;
                let prev_committed = if is_committed_datamap(&self.objects[idx].data_map) {
                    Some((prev_size_bytes, self.objects[idx].data_map.clone()))
                } else {
                    None
                };
                let existing = &mut self.objects[idx];
                if is_committed_datamap(&rec.data_map) {
                    existing.data_map = rec.data_map;
                } else if let Some((prev_size, _)) = &prev_committed {
                    if *prev_size != rec.size_bytes {
                        existing.data_map = if rec.data_map.is_empty() {
                            SPOOLED_DATAMAP.to_string()
                        } else {
                            rec.data_map
                        };
                        existing.batch_offset = rec.batch_offset;
                        existing.file_length = if rec.file_length > 0 {
                            rec.file_length
                        } else {
                            rec.size_bytes
                        };
                    }
                } else if existing.data_map.is_empty() && !rec.data_map.is_empty() {
                    existing.data_map = rec.data_map;
                }
                if rec.batch_offset > 0 {
                    existing.batch_offset = rec.batch_offset;
                }
                if rec.file_length > 0 {
                    existing.file_length = rec.file_length;
                }
                let size_changed = prev_size_bytes != rec.size_bytes;
                let new_size_bytes = rec.size_bytes;
                existing.size_bytes = new_size_bytes;
                if rec.last_modified_epoch_ms > 0 || size_changed {
                    existing.last_modified_epoch_ms = rec.last_modified_epoch_ms;
                }
                let now_committed = is_committed_datamap(&existing.data_map);
                if !had_pre_metrics && size_changed {
                    quota.adjust_local_quota_delta(prev_size_bytes, new_size_bytes);
                }
                if now_committed {
                    self.overwritten_datamaps
                        .remove(&(active_bucket.clone(), rec_key.clone()));
                    if self
                        .unverified_listed_pending
                        .remove(&(active_bucket.clone(), rec_key))
                    {
                        resolved_unverified_count += 1;
                    }
                } else {
                    if prev_committed.is_some() {
                        self.unverified_listed_pending
                            .insert((active_bucket.clone(), rec_key.clone()));
                    }
                    if let Some((_, old_dm)) = prev_committed {
                        self.overwritten_datamaps
                            .insert((active_bucket.clone(), rec_key), old_dm);
                    }
                }
            } else {
                if rec.data_map.is_empty() {
                    rec.data_map = SPOOLED_DATAMAP.to_string();
                }
                let now_committed = is_committed_datamap(&rec.data_map);
                if now_committed {
                    self.overwritten_datamaps
                        .remove(&(active_bucket.clone(), rec_key.clone()));
                    if self
                        .unverified_listed_pending
                        .remove(&(active_bucket.clone(), rec_key.clone()))
                    {
                        resolved_unverified_count += 1;
                    }
                } else {
                    self.unverified_listed_pending
                        .insert((active_bucket.clone(), rec_key.clone()));
                }
                index.insert(rec_key, self.objects.len());
                self.objects.push(rec);
            }
        }

        if adjust_pending {
            let after_pending = self.local_counted_pending_uploads();
            quota.adjust_local_pending_delta(before_pending, after_pending);
            quota.reconcile_resolved_unverified_pending(
                before_pending,
                after_pending,
                resolved_unverified_count,
                self.all_buckets_tracked(),
                self.unverified_listed_pending.len(),
                self.local_multi_bucket_pending_uploads(),
            );
        }
    }

    pub fn apply_datamap_updates(
        &mut self,
        target_bucket: &str,
        updates: Vec<ObjectMetadata>,
        quota: &mut QuotaTracker,
    ) -> usize {
        if target_bucket.trim().is_empty() {
            return 0;
        }
        let before_pending = self.local_counted_pending_uploads();
        let mut updated_count = 0;
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let stale_datamaps = self.overwritten_datamaps.clone();

        if let Some(target_objects) = self.existing_objects_in_bucket_mut(target_bucket) {
            for upd in updates {
                let clean_key = normalize_object_key(&upd.key).to_string();
                let candidate_dm = if is_committed_datamap(&upd.data_map) {
                    normalize_manifest_datamap(&upd.data_map)
                } else {
                    upd.data_map.clone()
                };
                if stale_datamaps
                    .get(&(target_bucket.to_string(), clean_key.clone()))
                    .is_some_and(|old_dm| old_dm == &candidate_dm || old_dm == &upd.data_map)
                {
                    continue;
                }
                if let Some(obj) = target_objects.iter_mut().find(|o| o.key == clean_key) {
                    if (upd.size_bytes > 0 && obj.size_bytes != upd.size_bytes)
                        || (upd.last_modified_epoch_ms > 0
                            && obj.last_modified_epoch_ms > upd.last_modified_epoch_ms)
                    {
                        continue;
                    }
                    obj.data_map = candidate_dm;
                    if upd.batch_offset > 0 {
                        obj.batch_offset = upd.batch_offset;
                    }
                    if upd.file_length > 0 {
                        obj.file_length = upd.file_length;
                    }
                    if is_committed_datamap(&obj.data_map) {
                        cleared_overwritten.push(clean_key);
                    }
                    updated_count += 1;
                }
            }
        }

        let mut resolved_unverified_count = 0u64;
        for clean_key in cleared_overwritten {
            self.overwritten_datamaps
                .remove(&(target_bucket.to_string(), clean_key.clone()));
            if self
                .unverified_listed_pending
                .remove(&(target_bucket.to_string(), clean_key))
            {
                resolved_unverified_count += 1;
            }
        }

        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_pending_delta(before_pending, after_pending);
        quota.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified_count,
            self.all_buckets_tracked(),
            self.unverified_listed_pending.len(),
            self.local_multi_bucket_pending_uploads(),
        );
        quota.raise_pending_floor(after_pending);
        updated_count
    }

    pub fn mark_verified_uncommitted_keys<I, S>(
        &mut self,
        target_bucket: &str,
        keys: I,
        quota: &mut QuotaTracker,
    ) where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for key in keys {
            self.unverified_listed_pending
                .remove(&(target_bucket.to_string(), key.as_ref().to_string()));
        }
        let counted = self.local_counted_pending_uploads();
        quota.raise_pending_floor(counted);
    }

    #[cfg(test)]
    pub(crate) fn has_inactive_bucket_entry(&self, bucket: &str) -> bool {
        self.bucket_objects.contains_key(bucket)
    }

    #[cfg(test)]
    pub(crate) fn is_unverified_listed_pending(&self, bucket: &str, key: &str) -> bool {
        self.unverified_listed_pending
            .contains(&(bucket.to_string(), key.to_string()))
    }

    #[cfg(test)]
    pub(crate) fn unverified_pre_metrics_len(&self) -> usize {
        self.unverified_pre_metrics_bytes.len()
    }

    #[cfg(test)]
    pub(crate) fn pending_pre_metrics_len(&self) -> usize {
        self.pending_pre_metrics_bytes.len()
    }

    #[cfg(test)]
    pub(crate) fn sync_bucket(&self) -> &str {
        &self.sync_bucket
    }
}
