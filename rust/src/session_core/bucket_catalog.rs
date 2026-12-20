use crate::api::client::metrics::{ObjectMetadata, S3FolderListing};
use crate::errors::S3nomiError;
use crate::s3_utils::{
    is_committed_datamap, is_empty_or_slash_only_key, is_reserved_vault_sentinel_key,
    normalize_bucket_name, normalize_listing_prefix, normalize_manifest_datamap,
    normalize_object_key, validate_and_normalize_object_key, validate_bucket_name, SPOOLED_DATAMAP,
};
use crate::session_core::QuotaTracker;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

/// Poison sentinel assigned to `sync_bucket` if the active bucket is switched or deleted mid-sync,
/// ensuring any late-arriving pages from a prior stream cannot mutate or prune the new bucket.
const POISONED_SYNC_BUCKET: &str = "\0";

/// Maximum number of inactive buckets whose full `Vec<ObjectMetadata>` stays cached in RAM.
pub const MAX_CACHED_INACTIVE_BUCKETS: usize = 4;

/// Maximum total `ObjectMetadata` entries cached across all inactive buckets in `bucket_objects`.
pub const MAX_CACHED_INACTIVE_OBJECTS: usize = 50_000;

/// Hard ceiling on gateway-page ingestion into the **active** bucket (`objects` /
/// `active_object_index` / `sync_seen_keys`), bounding Web's `256 MiB` WASM heap and native RSS
/// against a single high-volume bucket (`32.5`). Remote page records beyond this cap are skipped
/// cleanly (existing keys still update in place) and `is_active_bucket_ingest_capped()` reports
/// the condition instead of triggering a fatal `panic = "abort"` OOM trap on `wasm32`.
#[cfg(target_arch = "wasm32")]
pub const MAX_ACTIVE_BUCKET_OBJECTS: usize = 100_000;

/// Native counterpart of `MAX_ACTIVE_BUCKET_OBJECTS` (`32.5`): bounded, but generous enough for
/// desktop catalogs without risking unbounded growth from a runaway `ListObjectsV2` stream.
#[cfg(not(target_arch = "wasm32"))]
pub const MAX_ACTIVE_BUCKET_OBJECTS: usize = 1_000_000;

/// Retained quota and pending-upload summary counters for an inactive bucket whose full
/// object vector was evicted from `bucket_objects` to bound native/WASM RSS (`31.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EvictedBucketSummary {
    used_bytes: u64,
    total_pending: u64,
    counted_pending: u64,
}

/// Invariant-enforcing multi-bucket object catalog & pending-upload accounting store (`30.11`).
///
/// Privately owns all coupled catalog collections (`buckets`, `deleted_buckets`, `current_bucket`,
/// `objects`, `active_object_index`, `bucket_objects`, `inactive_bucket_lru`,
/// `evicted_bucket_summaries`, `post_eviction_local_keys`, `sync_seen_keys`, `sync_bucket`,
/// `overwritten_datamaps`, `unverified_listed_pending`, `unverified_pre_metrics_bytes`, and
/// `pending_pre_metrics_bytes`) so every insertion, deletion, bucket switch, datamap update,
/// and snapshot/page sync keeps quota and pending-upload accounting strictly synchronized.
#[derive(Clone, Debug, Default)]
pub struct BucketCatalogStore {
    buckets: Vec<String>,
    deleted_buckets: HashSet<String>,
    current_bucket: String,
    objects: Vec<ObjectMetadata>,
    /// Persistent `key -> index` lookup for `objects` (the active bucket), eliminating per-page
    /// `HashMap` reconstruction during streamed gateway syncs (`31.2`).
    active_object_index: HashMap<String, usize>,
    /// Persistent sorted key set mirroring `active_object_index` keys (`32.5`). Kept in lockstep
    /// with `objects`/`active_object_index` across every `BucketCatalogStore` mutation so
    /// `list_folders_and_files(prefix)` can iterate via `BTreeSet::range` and jump past entire
    /// nested subfolder subtrees in `O(log N)` instead of scanning all `N` active objects.
    active_sorted_keys: BTreeSet<String>,
    /// Set once gateway-page ingestion into the active bucket halts at `MAX_ACTIVE_BUCKET_OBJECTS`
    /// (`32.5`); cleared when the active bucket changes or objects are removed below the cap.
    active_bucket_ingest_capped: bool,
    /// Buckets whose gateway ingest previously halted at `MAX_ACTIVE_BUCKET_OBJECTS` (`32.14`).
    /// While any entry is present the catalog is only *partially* known: `all_buckets_known()` /
    /// `all_buckets_tracked()` report `false` so `reconcile_resolved_unverified_pending` never
    /// zeroes un-ingested `"spooled"` `z_*` uploads, `finish_page_sync` skips pruning, and
    /// `evicted_bucket_summaries` byte floors survive a capped re-sync of a smaller prefix.
    capped_buckets: HashSet<String>,
    /// Buckets whose objects have been authoritatively and completely listed (uncapped full sync),
    /// so brand-new uploads (`cat_entry.is_none()`) can skip pre-upload `HEAD` share-revocation
    /// probes with `0` extra round-trips.
    listed_buckets: HashSet<String>,
    /// Test-only override of `MAX_ACTIVE_BUCKET_OBJECTS` so cap behaviour is exercisable on
    /// native without ingesting the full production ceiling (`32.5`).
    #[cfg(test)]
    test_active_bucket_ingest_cap: Option<usize>,
    bucket_objects: HashMap<String, Vec<ObjectMetadata>>,
    /// LRU order of inactive bucket names currently stored in `bucket_objects` (front = oldest).
    inactive_bucket_lru: VecDeque<String>,
    /// Preserved byte and pending-upload counters for inactive buckets evicted from `bucket_objects`.
    evicted_bucket_summaries: HashMap<String, EvictedBucketSummary>,
    /// Keys upserted locally (`upsert_objects`) into a bucket while it still carries an
    /// `evicted_bucket_summaries` entry, so local uploads add cleanly on top of the evicted
    /// summary without being swallowed by `.max(remote, evicted)`.
    post_eviction_local_keys: HashMap<String, HashSet<String>>,
    /// Keys observed remotely during an in-flight streamed sync (`None` when idle).
    sync_seen_keys: Option<HashSet<String>>,
    sync_bucket: String,
    /// `true` iff the current in-flight streamed sync itself skipped records at
    /// `MAX_ACTIVE_BUCKET_OBJECTS` (`32.14` post-audit fix), kept distinct from the sticky
    /// `active_bucket_ingest_capped` diagnostic so a subsequent complete uncapped re-sync
    /// after remote deletions can prune ghost objects and clear `capped_buckets`.
    sync_ingest_capped: bool,
    /// Bounded buffer (`<= ingest_cap`) of new remote records encountered during an active
    /// page sync while `objects` is temporarily still full of soon-to-be-pruned keys from an
    /// earlier sync; merged after `prune_unseen_in_active_bucket` if the sync finishes uncapped,
    /// or dropped without growing `objects` if the sync caps or aborts.
    sync_staged_new_records: Vec<ObjectMetadata>,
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
    /// Pre-metrics `bucket -> evicted.used_bytes` snapshot for evicted buckets not yet re-synced
    /// after `/metrics` updated `tenant_used_bytes` / `monthly_used_bytes`.
    unverified_evicted_pre_metrics_bytes: HashMap<String, u64>,
    /// Staged pre-metrics `bucket -> evicted.used_bytes` snapshot captured when `/metrics` is applied
    /// with `objects_listed == false`, promoted into `unverified_evicted_pre_metrics_bytes` on `begin_page_sync`.
    pending_evicted_pre_metrics_bytes: HashMap<String, u64>,
    /// Mixed-bucket fallback wire keys (`(bucket, logical_key) -> external_cleartext_wire_key`)
    /// recorded only when a remote gateway listing in `EncryptedSiv` mode yielded a non-SIV
    /// external object key (`decode_wire_key_siv_or_cleartext` returned `false`) (`33.2.3`).
    raw_wire_key_overrides: HashMap<(String, String), String>,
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
            active_object_index: HashMap::new(),
            active_sorted_keys: BTreeSet::new(),
            active_bucket_ingest_capped: false,
            capped_buckets: HashSet::new(),
            listed_buckets: HashSet::new(),
            #[cfg(test)]
            test_active_bucket_ingest_cap: None,
            bucket_objects: HashMap::new(),
            inactive_bucket_lru: VecDeque::new(),
            evicted_bucket_summaries: HashMap::new(),
            post_eviction_local_keys: HashMap::new(),
            sync_seen_keys: None,
            sync_bucket: String::new(),
            sync_ingest_capped: false,
            sync_staged_new_records: Vec::new(),
            overwritten_datamaps: HashMap::new(),
            unverified_listed_pending: HashSet::new(),
            unverified_pre_metrics_bytes: HashMap::new(),
            pending_pre_metrics_bytes: HashMap::new(),
            unverified_evicted_pre_metrics_bytes: HashMap::new(),
            pending_evicted_pre_metrics_bytes: HashMap::new(),
            raw_wire_key_overrides: HashMap::new(),
        }
    }

    /// Returns any recorded mixed-bucket external cleartext wire key override for
    /// `(bucket, logical_key)` (`33.2.3`).
    pub fn raw_wire_key_override(&self, bucket: &str, logical_key: &str) -> Option<&str> {
        let clean_key = normalize_object_key(logical_key);
        self.raw_wire_key_overrides
            .get(&(bucket.to_string(), clean_key.to_string()))
            .map(String::as_str)
    }

    /// Records or removes a mixed-bucket external cleartext wire key override for `(bucket, logical_key)`.
    pub fn record_raw_wire_key_override(
        &mut self,
        bucket: &str,
        logical_key: &str,
        wire_key: String,
    ) {
        let clean_key = normalize_object_key(logical_key).to_string();
        if bucket.is_empty() || clean_key.is_empty() || is_reserved_vault_sentinel_key(&clean_key) {
            return;
        }
        let map_key = (bucket.to_string(), clean_key);
        if !self.raw_wire_key_overrides.contains_key(&map_key)
            && self.raw_wire_key_overrides.len() >= MAX_ACTIVE_BUCKET_OBJECTS
        {
            self.raw_wire_key_overrides.clear();
        }
        self.raw_wire_key_overrides.insert(map_key, wire_key);
    }

    /// Removes any mixed-bucket external cleartext override for `(bucket, logical_key)`
    /// (for instance when a new SIV upload overwrites that logical key).
    pub fn remove_raw_wire_key_override(&mut self, bucket: &str, logical_key: &str) {
        let clean_key = normalize_object_key(logical_key);
        self.raw_wire_key_overrides
            .remove(&(bucket.to_string(), clean_key.to_string()));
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

    /// Returns `true` if `bucket` has completed an uncapped full-bucket listing since the last
    /// clear, delete, or LRU eviction.
    pub fn is_bucket_listed(&self, bucket: &str) -> bool {
        let clean = normalize_bucket_name(bucket);
        !clean.is_empty() && self.listed_buckets.contains(clean)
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
                    .filter(|o| !is_reserved_vault_sentinel_key(&o.key))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// `O(1)` point lookup of a single visible (non-canary) object by exact key (`32.6`).
    ///
    /// On the active bucket this resolves through `active_object_index` instead of cloning
    /// the whole `Vec<ObjectMetadata>` the way `list_visible_objects_in_bucket` does, so
    /// empty-folder creation loops over `E` markers against an `N`-object bucket cost
    /// `O(E)` instead of `O(E × N)` FFI/WASM allocations. Inactive buckets fall back to a
    /// bounded scan of their already-cached vector (no full-catalog clone either).
    ///
    /// The key input is normalized (`32.13`) so callers may pass raw user keys (e.g. a leading
    /// `/`) without silently missing the indexed entry; `normalize_object_key` is idempotent,
    /// so already-clean keys are unaffected.
    pub fn get_visible_object_in_bucket(
        &self,
        target_bucket: &str,
        key: &str,
    ) -> Option<ObjectMetadata> {
        let clean_key = normalize_object_key(key);
        if self.current_bucket == target_bucket {
            let idx = *self.active_object_index.get(clean_key)?;
            let obj = self.objects.get(idx)?;
            if is_reserved_vault_sentinel_key(&obj.key) {
                return None;
            }
            Some(obj.clone())
        } else {
            self.bucket_objects
                .get(target_bucket)?
                .iter()
                .find(|o| o.key == clean_key && !is_reserved_vault_sentinel_key(&o.key))
                .cloned()
        }
    }

    pub fn pending_datamap_objects_in_bucket(&self, target_bucket: &str) -> Vec<ObjectMetadata> {
        self.objects_in_bucket(target_bucket)
            .map(|objs| {
                objs.iter()
                    .filter(|o| {
                        !is_reserved_vault_sentinel_key(&o.key)
                            && !is_committed_datamap(&o.data_map)
                    })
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
        let mut folder_names: BTreeSet<&str> = BTreeSet::new();
        let mut files = Vec::new();

        // Walk the persistent sorted key index (`32.5`) instead of scanning all `N` active
        // objects: iterate `active_sorted_keys.range(clean_prefix..)`, and whenever a new
        // immediate subfolder `sub/` is discovered, restart the range at
        // `<clean_prefix><sub_without_slash>0`. ASCII `'0'` (0x30) immediately follows `'/'`
        // (0x2F), so every key under `<clean_prefix><sub>/` sorts strictly below the jump
        // target while any sibling key `...<sub>x` sorts at or above it — entire nested
        // subtrees are skipped in `O(log N)` seeks. Direct child files are yielded in sorted
        // key order, so no final `files.sort_by` is needed: total cost is `O(S log N + F)`.
        let mut lower_bound: String = clean_prefix.clone();
        loop {
            let mut jump_target: Option<String> = None;
            for key in self.active_sorted_keys.range(lower_bound.clone()..) {
                if !key.starts_with(&clean_prefix) {
                    // Sorted order: every remaining key is outside the requested prefix.
                    break;
                }
                if is_reserved_vault_sentinel_key(key) {
                    continue;
                }
                let remainder = &key[clean_prefix.len()..];
                if remainder.is_empty() {
                    continue;
                }
                if let Some(slash_idx) = remainder.find('/') {
                    let folder_name = &remainder[..=slash_idx];
                    if folder_names.insert(folder_name) {
                        let mut skip = String::with_capacity(clean_prefix.len() + slash_idx + 1);
                        skip.push_str(&clean_prefix);
                        skip.push_str(&remainder[..slash_idx]);
                        skip.push('0');
                        jump_target = Some(skip);
                        break;
                    }
                } else if let Some(&idx) = self.active_object_index.get(key) {
                    files.push(self.objects[idx].clone());
                }
            }
            match jump_target {
                Some(next_bound) => lower_bound = next_bound,
                None => break,
            }
        }

        let subfolders: Vec<String> = folder_names
            .into_iter()
            .map(|folder_name| {
                let mut full = String::with_capacity(clean_prefix.len() + folder_name.len());
                full.push_str(&clean_prefix);
                full.push_str(folder_name);
                full
            })
            .collect();

        S3FolderListing {
            current_prefix: clean_prefix,
            subfolders,
            files,
        }
    }

    fn is_post_eviction_local(&self, bucket: &str, key: &str) -> bool {
        self.post_eviction_local_keys
            .get(bucket)
            .is_some_and(|keys| keys.contains(key))
    }

    fn bucket_used_bytes_from_slice(&self, bucket: &str, objs: &[ObjectMetadata]) -> u64 {
        if let Some(evicted) = self.evicted_bucket_summaries.get(bucket) {
            let local_keys = self.post_eviction_local_keys.get(bucket);
            let mut remote_raw = 0u64;
            let mut local_raw = 0u64;
            for o in objs {
                if local_keys.is_some_and(|keys| keys.contains(&o.key)) {
                    local_raw = local_raw.saturating_add(o.size_bytes);
                } else {
                    remote_raw = remote_raw.saturating_add(o.size_bytes);
                }
            }
            remote_raw.max(evicted.used_bytes).saturating_add(local_raw)
        } else {
            objs.iter().map(|o| o.size_bytes).sum()
        }
    }

    fn bucket_total_pending_from_slice(&self, bucket: &str, objs: &[ObjectMetadata]) -> u64 {
        if let Some(evicted) = self.evicted_bucket_summaries.get(bucket) {
            let local_keys = self.post_eviction_local_keys.get(bucket);
            let mut remote_pending = 0u64;
            let mut local_pending = 0u64;
            for o in objs {
                if !is_committed_datamap(&o.data_map) {
                    if local_keys.is_some_and(|keys| keys.contains(&o.key)) {
                        local_pending = local_pending.saturating_add(1);
                    } else {
                        remote_pending = remote_pending.saturating_add(1);
                    }
                }
            }
            remote_pending
                .max(evicted.total_pending)
                .saturating_add(local_pending)
        } else {
            objs.iter()
                .filter(|o| !is_committed_datamap(&o.data_map))
                .count() as u64
        }
    }

    fn bucket_counted_pending_from_slice(&self, bucket: &str, objs: &[ObjectMetadata]) -> u64 {
        if let Some(evicted) = self.evicted_bucket_summaries.get(bucket) {
            let local_keys = self.post_eviction_local_keys.get(bucket);
            let mut remote_counted = 0u64;
            let mut local_counted = 0u64;
            for o in objs {
                if !is_committed_datamap(&o.data_map)
                    && !self
                        .unverified_listed_pending
                        .contains(&(bucket.to_string(), o.key.clone()))
                {
                    if local_keys.is_some_and(|keys| keys.contains(&o.key)) {
                        local_counted = local_counted.saturating_add(1);
                    } else {
                        remote_counted = remote_counted.saturating_add(1);
                    }
                }
            }
            remote_counted
                .max(evicted.counted_pending)
                .saturating_add(local_counted)
        } else {
            objs.iter()
                .filter(|o| {
                    !is_committed_datamap(&o.data_map)
                        && !self
                            .unverified_listed_pending
                            .contains(&(bucket.to_string(), o.key.clone()))
                })
                .count() as u64
        }
    }

    pub fn local_multi_bucket_used_bytes(&self) -> u64 {
        let active_used = if !self.current_bucket.is_empty() {
            self.bucket_used_bytes_from_slice(&self.current_bucket, &self.objects)
        } else {
            self.objects.iter().map(|o| o.size_bytes).sum()
        };
        let inactive_cached: u64 = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .map(|(b, objs)| self.bucket_used_bytes_from_slice(b, objs))
            .sum();
        let inactive_evicted: u64 = self
            .evicted_bucket_summaries
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket && !self.bucket_objects.contains_key(*b))
            .map(|(_, s)| s.used_bytes)
            .sum();
        active_used
            .saturating_add(inactive_cached)
            .saturating_add(inactive_evicted)
    }

    pub fn local_multi_bucket_pending_uploads(&self) -> u64 {
        let active_pending = if !self.current_bucket.is_empty() {
            self.bucket_total_pending_from_slice(&self.current_bucket, &self.objects)
        } else {
            self.objects
                .iter()
                .filter(|o| !is_committed_datamap(&o.data_map))
                .count() as u64
        };
        let inactive_cached: u64 = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .map(|(b, objs)| self.bucket_total_pending_from_slice(b, objs))
            .sum();
        let inactive_evicted: u64 = self
            .evicted_bucket_summaries
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket && !self.bucket_objects.contains_key(*b))
            .map(|(_, s)| s.total_pending)
            .sum();
        active_pending
            .saturating_add(inactive_cached)
            .saturating_add(inactive_evicted)
    }

    pub fn local_counted_pending_uploads(&self) -> u64 {
        let active_bucket = &self.current_bucket;
        let active_pending = if !active_bucket.is_empty() {
            self.bucket_counted_pending_from_slice(active_bucket, &self.objects)
        } else {
            self.objects
                .iter()
                .filter(|o| {
                    !is_committed_datamap(&o.data_map)
                        && !self
                            .unverified_listed_pending
                            .contains(&(active_bucket.clone(), o.key.clone()))
                })
                .count() as u64
        };
        let inactive_cached: u64 = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != active_bucket)
            .map(|(b, objs)| self.bucket_counted_pending_from_slice(b, objs))
            .sum();
        let inactive_evicted: u64 = self
            .evicted_bucket_summaries
            .iter()
            .filter(|(b, _)| *b != active_bucket && !self.bucket_objects.contains_key(*b))
            .map(|(_, s)| s.counted_pending)
            .sum();
        active_pending
            .saturating_add(inactive_cached)
            .saturating_add(inactive_evicted)
    }

    fn total_unverified_pending_uploads(&self) -> u64 {
        self.local_multi_bucket_pending_uploads()
            .saturating_sub(self.local_counted_pending_uploads())
    }

    pub fn all_buckets_tracked(&self) -> bool {
        if self.buckets.iter().any(|b| self.capped_buckets.contains(b)) {
            return false;
        }
        self.buckets.is_empty()
            || self.buckets.iter().all(|b| {
                !self.evicted_bucket_summaries.contains_key(b)
                    && (b == &self.current_bucket || self.bucket_objects.contains_key(b))
            })
    }

    fn all_buckets_known(&self) -> bool {
        if self.buckets.iter().any(|b| self.capped_buckets.contains(b)) {
            return false;
        }
        self.buckets.is_empty()
            || self.buckets.iter().all(|b| {
                b == &self.current_bucket
                    || self.bucket_objects.contains_key(b)
                    || self.evicted_bucket_summaries.contains_key(b)
            })
    }

    pub fn clear_pre_metrics_tracking(&mut self) {
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
        self.unverified_evicted_pre_metrics_bytes.clear();
        self.pending_evicted_pre_metrics_bytes.clear();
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
                if let Some(evicted) = self.evicted_bucket_summaries.get(&active) {
                    let evicted_map = if objects_listed {
                        &mut self.unverified_evicted_pre_metrics_bytes
                    } else {
                        &mut self.pending_evicted_pre_metrics_bytes
                    };
                    evicted_map.insert(active, evicted.used_bytes);
                }
            }
        } else if objects_listed
            && (!self.pending_pre_metrics_bytes.is_empty()
                || !self.pending_evicted_pre_metrics_bytes.is_empty())
        {
            self.unverified_pre_metrics_bytes = std::mem::take(&mut self.pending_pre_metrics_bytes);
            self.unverified_evicted_pre_metrics_bytes =
                std::mem::take(&mut self.pending_evicted_pre_metrics_bytes);
        }
    }

    fn rebuild_active_object_index(&mut self) {
        self.active_object_index.clear();
        self.active_object_index.reserve(self.objects.len());
        self.active_sorted_keys.clear();
        for (idx, obj) in self.objects.iter().enumerate() {
            self.active_object_index.insert(obj.key.clone(), idx);
            self.active_sorted_keys.insert(obj.key.clone());
        }
    }

    fn touch_inactive_bucket_lru(&mut self, bucket: &str) {
        self.inactive_bucket_lru.retain(|b| b != bucket);
        self.inactive_bucket_lru.push_back(bucket.to_string());
    }

    fn remove_inactive_bucket(&mut self, bucket: &str) -> Option<Vec<ObjectMetadata>> {
        self.inactive_bucket_lru.retain(|b| b != bucket);
        self.bucket_objects.remove(bucket)
    }

    fn evict_inactive_buckets_if_needed(&mut self) {
        let mut total_inactive_objects: usize = self.bucket_objects.values().map(Vec::len).sum();
        while self.bucket_objects.len() > MAX_CACHED_INACTIVE_BUCKETS
            || total_inactive_objects > MAX_CACHED_INACTIVE_OBJECTS
        {
            let Some(victim) = self.inactive_bucket_lru.pop_front() else {
                break;
            };
            if victim == self.current_bucket {
                continue;
            }
            if let Some(objs) = self.bucket_objects.remove(&victim) {
                self.listed_buckets.remove(&victim);
                total_inactive_objects = total_inactive_objects.saturating_sub(objs.len());
                let local_keys = self.post_eviction_local_keys.remove(&victim);
                let mut remote_used = 0u64;
                let mut local_used = 0u64;
                let mut remote_total_pending = 0u64;
                let mut local_total_pending = 0u64;
                let mut remote_counted_pending = 0u64;
                let mut local_counted_pending = 0u64;
                for o in &objs {
                    let is_local = local_keys
                        .as_ref()
                        .is_some_and(|keys| keys.contains(&o.key));
                    let is_pending = !is_committed_datamap(&o.data_map);
                    let is_counted = is_pending
                        && !self
                            .unverified_listed_pending
                            .contains(&(victim.clone(), o.key.clone()));
                    if is_local {
                        local_used = local_used.saturating_add(o.size_bytes);
                        if is_pending {
                            local_total_pending = local_total_pending.saturating_add(1);
                        }
                        if is_counted {
                            local_counted_pending = local_counted_pending.saturating_add(1);
                        }
                    } else {
                        remote_used = remote_used.saturating_add(o.size_bytes);
                        if is_pending {
                            remote_total_pending = remote_total_pending.saturating_add(1);
                        }
                        if is_counted {
                            remote_counted_pending = remote_counted_pending.saturating_add(1);
                        }
                    }
                }
                if remote_used > 0
                    || remote_total_pending > 0
                    || remote_counted_pending > 0
                    || local_used > 0
                    || local_total_pending > 0
                    || local_counted_pending > 0
                    || self.evicted_bucket_summaries.contains_key(&victim)
                {
                    let entry = self
                        .evicted_bucket_summaries
                        .entry(victim.clone())
                        .or_default();
                    entry.used_bytes = entry.used_bytes.max(remote_used).saturating_add(local_used);
                    entry.total_pending = entry
                        .total_pending
                        .max(remote_total_pending)
                        .saturating_add(local_total_pending);
                    entry.counted_pending = entry
                        .counted_pending
                        .max(remote_counted_pending)
                        .saturating_add(local_counted_pending)
                        .min(entry.total_pending);
                }
                self.overwritten_datamaps.retain(|(b, _), _| b != &victim);
                self.unverified_listed_pending.retain(|(b, _)| b != &victim);
                self.unverified_pre_metrics_bytes
                    .retain(|(b, _), _| b != &victim);
                self.pending_pre_metrics_bytes
                    .retain(|(b, _), _| b != &victim);
                self.unverified_evicted_pre_metrics_bytes.remove(&victim);
                self.pending_evicted_pre_metrics_bytes.remove(&victim);
            }
        }
    }

    /// Clears cached object listings and per-object sync state (used by `lock_vault`) while
    /// preserving the registered bucket catalog and `current_bucket`.
    pub fn clear_cached_objects(&mut self) {
        self.objects.clear();
        self.active_object_index.clear();
        self.active_sorted_keys.clear();
        self.active_bucket_ingest_capped = false;
        self.capped_buckets.clear();
        self.bucket_objects.clear();
        self.inactive_bucket_lru.clear();
        self.evicted_bucket_summaries.clear();
        self.post_eviction_local_keys.clear();
        self.overwritten_datamaps.clear();
        self.unverified_listed_pending.clear();
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
        self.unverified_evicted_pre_metrics_bytes.clear();
        self.pending_evicted_pre_metrics_bytes.clear();
        self.raw_wire_key_overrides.clear();
        self.listed_buckets.clear();
        self.sync_seen_keys = None;
        self.sync_bucket.clear();
        self.sync_ingest_capped = false;
        self.sync_staged_new_records.clear();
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
            self.active_object_index.clear();
            self.active_sorted_keys.clear();
            // `32.14`: record the previous active bucket's partial-catalog (capped) state
            // instead of silently dropping it, so `all_buckets_known()` keeps reporting
            // `false` and quota reconciliation never zeroes un-ingested pending uploads.
            if self.active_bucket_ingest_capped && !prev_bucket.is_empty() {
                self.capped_buckets.insert(prev_bucket.clone());
            }
            self.active_bucket_ingest_capped = false;
            let next_objects = self
                .remove_inactive_bucket(&self.current_bucket.clone())
                .unwrap_or_default();
            if !prev_bucket.is_empty() {
                if !prev_objects.is_empty()
                    || !self.evicted_bucket_summaries.contains_key(&prev_bucket)
                {
                    self.touch_inactive_bucket_lru(&prev_bucket);
                    self.bucket_objects.insert(prev_bucket, prev_objects);
                } else {
                    self.listed_buckets.remove(&prev_bucket);
                }
                self.clear_pre_metrics_tracking();
            } else {
                self.overwritten_datamaps.retain(|(b, _), _| !b.is_empty());
                self.unverified_listed_pending
                    .retain(|(b, _)| !b.is_empty());
                self.unverified_pre_metrics_bytes
                    .retain(|(b, _), _| !b.is_empty());
                self.pending_pre_metrics_bytes
                    .retain(|(b, _), _| !b.is_empty());
                self.unverified_evicted_pre_metrics_bytes
                    .retain(|b, _| !b.is_empty());
                self.pending_evicted_pre_metrics_bytes
                    .retain(|b, _| !b.is_empty());
                self.post_eviction_local_keys.remove("");
                self.capped_buckets.remove("");
                self.listed_buckets.remove("");
            }
            self.objects = next_objects;
            self.rebuild_active_object_index();
            // Restore partial-catalog status across bucket switches even when the inactive
            // vector was evicted (`objects.len() == 0`) or canary-filtered below the cap.
            self.active_bucket_ingest_capped = !self.current_bucket.is_empty()
                && self.capped_buckets.contains(&self.current_bucket);
            self.evict_inactive_buckets_if_needed();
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

    /// Registers/activates `target_bucket` and clones `target_bucket`'s cached `ObjectMetadata`
    /// entries (preserving `data_map`, `batch_offset`, `file_length`, `s3n_bind`, `size_bytes`)
    /// along with `raw_wire_key_overrides` from `src` for derived scoped worker sessions (`33.2`).
    pub fn clone_scoped_bucket_state_from(
        &mut self,
        src: &BucketCatalogStore,
        target_bucket: &str,
    ) {
        let clean_bucket = target_bucket.trim();
        if !clean_bucket.is_empty() {
            self.register_and_activate_bucket(clean_bucket);
            self.objects.clear();
            self.active_object_index.clear();
            self.active_sorted_keys.clear();
            self.sync_seen_keys = None;
            self.sync_bucket.clear();
            self.sync_ingest_capped = false;
            self.sync_staged_new_records.clear();
            self.evicted_bucket_summaries.remove(clean_bucket);
            self.post_eviction_local_keys.remove(clean_bucket);
            self.overwritten_datamaps
                .retain(|(b, _), _| b != clean_bucket);
            self.unverified_listed_pending
                .retain(|(b, _)| b != clean_bucket);
            self.unverified_pre_metrics_bytes
                .retain(|(b, _), _| b != clean_bucket);
            self.pending_pre_metrics_bytes
                .retain(|(b, _), _| b != clean_bucket);
            self.unverified_evicted_pre_metrics_bytes
                .remove(clean_bucket);
            self.pending_evicted_pre_metrics_bytes.remove(clean_bucket);

            if let Some(src_objects) = src.objects_in_bucket(clean_bucket) {
                self.objects.reserve(src_objects.len());
                self.active_object_index.reserve(src_objects.len());
                for obj in src_objects {
                    let norm_key = normalize_object_key(&obj.key);
                    if is_empty_or_slash_only_key(norm_key)
                        || is_reserved_vault_sentinel_key(norm_key)
                    {
                        continue;
                    }
                    let mut cloned = obj.clone();
                    if cloned.key != norm_key {
                        cloned.key = norm_key.to_string();
                    }
                    if let Some(&existing_idx) = self.active_object_index.get(&cloned.key) {
                        self.objects[existing_idx] = cloned;
                    } else {
                        let idx = self.objects.len();
                        self.active_sorted_keys.insert(cloned.key.clone());
                        self.active_object_index.insert(cloned.key.clone(), idx);
                        self.objects.push(cloned);
                    }
                }
            }

            if src.capped_buckets.contains(clean_bucket)
                || (src.current_bucket == clean_bucket && src.active_bucket_ingest_capped)
            {
                self.active_bucket_ingest_capped = true;
                self.capped_buckets.insert(clean_bucket.to_string());
                self.listed_buckets.remove(clean_bucket);
            } else {
                self.active_bucket_ingest_capped = false;
                self.capped_buckets.remove(clean_bucket);
                if src.is_bucket_listed(clean_bucket) {
                    self.listed_buckets.insert(clean_bucket.to_string());
                } else {
                    self.listed_buckets.remove(clean_bucket);
                }
            }

            for ((b, k), dm) in &src.overwritten_datamaps {
                if b == clean_bucket {
                    self.overwritten_datamaps
                        .insert((b.clone(), k.clone()), dm.clone());
                }
            }

            self.raw_wire_key_overrides
                .retain(|(b, _), _| b != clean_bucket);
        }

        for ((bkt, logical_key), wire_key) in &src.raw_wire_key_overrides {
            self.record_raw_wire_key_override(bkt, logical_key, wire_key.clone());
        }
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
        let before_unverified = self.total_unverified_pending_uploads();
        self.deleted_buckets.insert(trimmed_bucket.to_string());
        self.buckets.remove(pos);
        self.remove_inactive_bucket(trimmed_bucket);
        self.evicted_bucket_summaries.remove(trimmed_bucket);
        self.capped_buckets.remove(trimmed_bucket);
        self.listed_buckets.remove(trimmed_bucket);
        self.post_eviction_local_keys.remove(trimmed_bucket);
        self.overwritten_datamaps
            .retain(|(b, _), _| b != trimmed_bucket);
        self.unverified_listed_pending
            .retain(|(b, _)| b != trimmed_bucket);
        self.unverified_pre_metrics_bytes
            .retain(|(b, _), _| b != trimmed_bucket);
        self.pending_pre_metrics_bytes
            .retain(|(b, _), _| b != trimmed_bucket);
        self.unverified_evicted_pre_metrics_bytes
            .remove(trimmed_bucket);
        self.pending_evicted_pre_metrics_bytes
            .remove(trimmed_bucket);
        self.raw_wire_key_overrides
            .retain(|(b, _), _| b != trimmed_bucket);
        if self.sync_seen_keys.is_some() && self.sync_bucket == trimmed_bucket {
            self.sync_bucket = POISONED_SYNC_BUCKET.to_string();
        }
        if self.current_bucket == trimmed_bucket {
            self.objects.clear();
            self.active_object_index.clear();
            self.active_sorted_keys.clear();
            self.active_bucket_ingest_capped = false;
            let next_bucket = self.buckets.first().cloned().unwrap_or_default();
            self.current_bucket.clear();
            self.switch_active_bucket(next_bucket);
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        let after_unverified = self.total_unverified_pending_uploads();
        let resolved_unverified = before_unverified.saturating_sub(after_unverified);
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        quota.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified,
            self.all_buckets_known(),
            after_unverified as usize,
            self.local_multi_bucket_pending_uploads(),
        );
        Some(self.current_bucket.clone())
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
            self.touch_inactive_bucket_lru(target_bucket);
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
        let counted_before = self.local_counted_pending_uploads();
        let total_unverified_before = self
            .local_multi_bucket_pending_uploads()
            .saturating_sub(counted_before);
        let unaccounted = p.saturating_sub(counted_before);
        let effective_promoted_count =
            if let Some(evicted) = self.evicted_bucket_summaries.get(bucket) {
                let matching_set: HashSet<&str> =
                    matching_keys.iter().map(|(_, k)| k.as_str()).collect();
                let local_keys = self.post_eviction_local_keys.get(bucket);
                let mut remote_counted_before = 0u64;
                let mut matching_remote_pending = 0u64;
                if let Some(objs) = self.objects_in_bucket(bucket) {
                    for o in objs {
                        if !is_committed_datamap(&o.data_map)
                            && !local_keys.is_some_and(|keys| keys.contains(&o.key))
                        {
                            if !self
                                .unverified_listed_pending
                                .contains(&(bucket.to_string(), o.key.clone()))
                            {
                                remote_counted_before = remote_counted_before.saturating_add(1);
                            } else if matching_set.contains(o.key.as_str()) {
                                matching_remote_pending = matching_remote_pending.saturating_add(1);
                            }
                        }
                    }
                }
                let before_remote = remote_counted_before.max(evicted.counted_pending);
                let after_remote = remote_counted_before
                    .saturating_add(matching_remote_pending)
                    .max(evicted.counted_pending);
                after_remote.saturating_sub(before_remote)
            } else {
                matching_keys.len() as u64
            };
        let remaining_unverified = total_unverified_before.saturating_sub(effective_promoted_count);
        let must_promote = unaccounted.saturating_sub(remaining_unverified) as usize;
        for pair in matching_keys.into_iter().take(must_promote) {
            self.unverified_listed_pending.remove(&pair);
        }
    }

    fn deduct_remote_object_from_evicted_summary(
        &mut self,
        bucket: &str,
        size_bytes: u64,
        was_pending: bool,
        was_counted_pending: bool,
    ) {
        if let Some(evicted) = self.evicted_bucket_summaries.get_mut(bucket) {
            evicted.used_bytes = evicted.used_bytes.saturating_sub(size_bytes);
            if was_pending {
                evicted.total_pending = evicted.total_pending.saturating_sub(1);
            }
            if was_counted_pending {
                evicted.counted_pending = evicted.counted_pending.saturating_sub(1);
            }
            evicted.counted_pending = evicted.counted_pending.min(evicted.total_pending);
        }
        if let Some(pre) = self.unverified_evicted_pre_metrics_bytes.get_mut(bucket) {
            *pre = pre.saturating_sub(size_bytes);
        }
        if let Some(pre) = self.pending_evicted_pre_metrics_bytes.get_mut(bucket) {
            *pre = pre.saturating_sub(size_bytes);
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
                if is_empty_or_slash_only_key(&item.key)
                    || is_reserved_vault_sentinel_key(&item.key)
                {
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
        let before_unverified = self.total_unverified_pending_uploads();
        let is_evicted_target = self.evicted_bucket_summaries.contains_key(target_bucket);
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let mut recorded_overwritten: Vec<(String, String)> = Vec::new();
        let mut added_keys: Vec<String> = Vec::with_capacity(normalized_items.len());
        let mut evicted_deductions: Vec<(u64, bool, bool)> = Vec::new();

        let is_active_target = self.current_bucket == target_bucket;
        if is_active_target {
            let ingest_cap = self.effective_active_bucket_ingest_cap();
            for item in normalized_items {
                let item_key = item.key.clone();
                let item_committed = is_committed_datamap(&item.data_map);
                let mut prev_committed_dm = None;
                let mut prev_remote_for_evicted = None;
                if let Some(&idx) = self.active_object_index.get(&item_key) {
                    if is_committed_datamap(&self.objects[idx].data_map) {
                        prev_committed_dm = Some(self.objects[idx].data_map.clone());
                    } else if is_evicted_target
                        && !self.is_post_eviction_local(target_bucket, &item_key)
                    {
                        let was_counted = !self
                            .unverified_listed_pending
                            .contains(&(target_bucket.to_string(), item_key.clone()));
                        prev_remote_for_evicted =
                            Some((self.objects[idx].size_bytes, true, was_counted));
                    }
                    if prev_remote_for_evicted.is_none()
                        && is_evicted_target
                        && !self.is_post_eviction_local(target_bucket, &item_key)
                    {
                        prev_remote_for_evicted =
                            Some((self.objects[idx].size_bytes, false, false));
                    }
                    self.objects[idx] = item;
                } else {
                    // `32.14`: newly inserted active-bucket keys honour the same
                    // `MAX_ACTIVE_BUCKET_OBJECTS` ingest ceiling as gateway-page merges
                    // so local `upsert_objects` (e.g. post-upload commits, prefix
                    // back-fill) can never grow the active catalog past the cap.
                    if self.objects.len() >= ingest_cap {
                        self.active_bucket_ingest_capped = true;
                        if !target_bucket.is_empty() {
                            self.capped_buckets.insert(target_bucket.to_string());
                        }
                        continue;
                    }
                    let idx = self.objects.len();
                    self.active_object_index.insert(item_key.clone(), idx);
                    self.active_sorted_keys.insert(item_key.clone());
                    self.objects.push(item);
                }
                if is_evicted_target {
                    if let Some(deduction) = prev_remote_for_evicted {
                        evicted_deductions.push(deduction);
                    }
                    self.post_eviction_local_keys
                        .entry(target_bucket.to_string())
                        .or_default()
                        .insert(item_key.clone());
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
        } else {
            let mut local_keys_for_target = if is_evicted_target {
                self.post_eviction_local_keys
                    .remove(target_bucket)
                    .unwrap_or_default()
            } else {
                HashSet::new()
            };
            let unverified_snapshot = if is_evicted_target {
                Some(self.unverified_listed_pending.clone())
            } else {
                None
            };
            let Some(target_objects) = self.objects_in_bucket_mut(target_bucket) else {
                if is_evicted_target && !local_keys_for_target.is_empty() {
                    self.post_eviction_local_keys
                        .insert(target_bucket.to_string(), local_keys_for_target);
                }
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
                    if is_evicted_target && !local_keys_for_target.contains(&item_key) {
                        let prev_pending = !is_committed_datamap(&target_objects[idx].data_map);
                        let prev_counted = prev_pending
                            && unverified_snapshot.as_ref().is_none_or(|set| {
                                !set.contains(&(target_bucket.to_string(), item_key.clone()))
                            });
                        evicted_deductions.push((
                            target_objects[idx].size_bytes,
                            prev_pending,
                            prev_counted,
                        ));
                    }
                    target_objects[idx] = item;
                } else {
                    let idx = target_objects.len();
                    index.insert(item_key.clone(), idx);
                    target_objects.push(item);
                }
                if is_evicted_target {
                    local_keys_for_target.insert(item_key.clone());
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
            if is_evicted_target && !local_keys_for_target.is_empty() {
                self.post_eviction_local_keys
                    .insert(target_bucket.to_string(), local_keys_for_target);
            }
        }

        for (size_bytes, was_pending, was_counted_pending) in evicted_deductions {
            self.deduct_remote_object_from_evicted_summary(
                target_bucket,
                size_bytes,
                was_pending,
                was_counted_pending,
            );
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
        if !is_active_target {
            self.evict_inactive_buckets_if_needed();
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        let after_unverified = self.total_unverified_pending_uploads();
        let resolved_unverified = before_unverified.saturating_sub(after_unverified);
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        quota.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified,
            self.all_buckets_known(),
            after_unverified as usize,
            self.local_multi_bucket_pending_uploads(),
        );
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
        let before_unverified = self.total_unverified_pending_uploads();
        let is_evicted_target = self.evicted_bucket_summaries.contains_key(target_bucket);
        let mut evicted_deductions: Vec<(u64, bool, bool)> = Vec::new();
        let mut inactive_now_empty = false;
        let removed_count = if self.current_bucket == target_bucket {
            if is_evicted_target {
                for o in &self.objects {
                    if clean_keys.contains(&o.key)
                        && !self.is_post_eviction_local(target_bucket, &o.key)
                    {
                        let is_pending = !is_committed_datamap(&o.data_map);
                        let is_counted = is_pending
                            && !self
                                .unverified_listed_pending
                                .contains(&(target_bucket.to_string(), o.key.clone()));
                        evicted_deductions.push((o.size_bytes, is_pending, is_counted));
                    }
                }
            }
            let initial_len = self.objects.len();
            self.objects.retain(|o| !clean_keys.contains(&o.key));
            let removed = initial_len - self.objects.len();
            if removed > 0 {
                self.rebuild_active_object_index();
                if !is_evicted_target
                    && self.objects.len() < self.effective_active_bucket_ingest_cap()
                {
                    self.active_bucket_ingest_capped = false;
                    self.capped_buckets.remove(target_bucket);
                    if self.sync_bucket == target_bucket {
                        self.sync_ingest_capped = false;
                    }
                }
            }
            removed
        } else {
            let local_keys = self.post_eviction_local_keys.get(target_bucket).cloned();
            let unverified_snapshot = if is_evicted_target {
                Some(self.unverified_listed_pending.clone())
            } else {
                None
            };
            if let Some(objs) = self.bucket_objects.get_mut(target_bucket) {
                if is_evicted_target {
                    for o in objs.iter() {
                        if clean_keys.contains(&o.key)
                            && !local_keys
                                .as_ref()
                                .is_some_and(|keys| keys.contains(&o.key))
                        {
                            let is_pending = !is_committed_datamap(&o.data_map);
                            let is_counted = is_pending
                                && unverified_snapshot.as_ref().is_none_or(|set| {
                                    !set.contains(&(target_bucket.to_string(), o.key.clone()))
                                });
                            evicted_deductions.push((o.size_bytes, is_pending, is_counted));
                        }
                    }
                }
                let initial_len = objs.len();
                objs.retain(|o| !clean_keys.contains(&o.key));
                inactive_now_empty = objs.is_empty();
                initial_len - objs.len()
            } else {
                0
            }
        };
        for (size_bytes, was_pending, was_counted_pending) in evicted_deductions {
            self.deduct_remote_object_from_evicted_summary(
                target_bucket,
                size_bytes,
                was_pending,
                was_counted_pending,
            );
        }
        if inactive_now_empty && is_evicted_target {
            self.remove_inactive_bucket(target_bucket);
        }
        if let Some(local_keys) = self.post_eviction_local_keys.get_mut(target_bucket) {
            local_keys.retain(|k| !clean_keys.contains(k));
            if local_keys.is_empty() {
                self.post_eviction_local_keys.remove(target_bucket);
            }
        }
        self.overwritten_datamaps
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        self.unverified_listed_pending
            .retain(|(b, k)| b != target_bucket || !clean_keys.contains(k));
        self.unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        self.pending_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        self.raw_wire_key_overrides
            .retain(|(b, k), _| b != target_bucket || !clean_keys.contains(k));
        if self.sync_bucket == target_bucket {
            if let Some(seen) = self.sync_seen_keys.as_mut() {
                seen.retain(|k| !clean_keys.contains(k));
            }
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        let after_unverified = self.total_unverified_pending_uploads();
        let resolved_unverified = before_unverified.saturating_sub(after_unverified);
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        quota.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified,
            self.all_buckets_known(),
            after_unverified as usize,
            self.local_multi_bucket_pending_uploads(),
        );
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
        let before_unverified = self.total_unverified_pending_uploads();
        let is_evicted_target = self.evicted_bucket_summaries.contains_key(target_bucket);
        let mut evicted_deductions: Vec<(u64, bool, bool)> = Vec::new();
        let mut inactive_now_empty = false;
        let removed_count = if self.current_bucket == target_bucket {
            if is_evicted_target {
                for o in &self.objects {
                    if o.key.starts_with(clean_prefix)
                        && !self.is_post_eviction_local(target_bucket, &o.key)
                    {
                        let is_pending = !is_committed_datamap(&o.data_map);
                        let is_counted = is_pending
                            && !self
                                .unverified_listed_pending
                                .contains(&(target_bucket.to_string(), o.key.clone()));
                        evicted_deductions.push((o.size_bytes, is_pending, is_counted));
                    }
                }
            }
            let initial_len = self.objects.len();
            self.objects.retain(|o| !o.key.starts_with(clean_prefix));
            let removed = initial_len - self.objects.len();
            if removed > 0 {
                self.rebuild_active_object_index();
                if !is_evicted_target
                    && self.objects.len() < self.effective_active_bucket_ingest_cap()
                {
                    self.active_bucket_ingest_capped = false;
                    self.capped_buckets.remove(target_bucket);
                    if self.sync_bucket == target_bucket {
                        self.sync_ingest_capped = false;
                    }
                }
            }
            removed
        } else {
            let local_keys = self.post_eviction_local_keys.get(target_bucket).cloned();
            let unverified_snapshot = if is_evicted_target {
                Some(self.unverified_listed_pending.clone())
            } else {
                None
            };
            if let Some(objs) = self.bucket_objects.get_mut(target_bucket) {
                if is_evicted_target {
                    for o in objs.iter() {
                        if o.key.starts_with(clean_prefix)
                            && !local_keys
                                .as_ref()
                                .is_some_and(|keys| keys.contains(&o.key))
                        {
                            let is_pending = !is_committed_datamap(&o.data_map);
                            let is_counted = is_pending
                                && unverified_snapshot.as_ref().is_none_or(|set| {
                                    !set.contains(&(target_bucket.to_string(), o.key.clone()))
                                });
                            evicted_deductions.push((o.size_bytes, is_pending, is_counted));
                        }
                    }
                }
                let initial_len = objs.len();
                objs.retain(|o| !o.key.starts_with(clean_prefix));
                inactive_now_empty = objs.is_empty();
                initial_len - objs.len()
            } else {
                0
            }
        };
        for (size_bytes, was_pending, was_counted_pending) in evicted_deductions {
            self.deduct_remote_object_from_evicted_summary(
                target_bucket,
                size_bytes,
                was_pending,
                was_counted_pending,
            );
        }
        if inactive_now_empty && is_evicted_target {
            self.remove_inactive_bucket(target_bucket);
        }
        if let Some(local_keys) = self.post_eviction_local_keys.get_mut(target_bucket) {
            local_keys.retain(|k| !k.starts_with(clean_prefix));
            if local_keys.is_empty() {
                self.post_eviction_local_keys.remove(target_bucket);
            }
        }
        self.overwritten_datamaps
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        self.unverified_listed_pending
            .retain(|(b, k)| b != target_bucket || !k.starts_with(clean_prefix));
        self.unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        self.pending_pre_metrics_bytes
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        self.raw_wire_key_overrides
            .retain(|(b, k), _| b != target_bucket || !k.starts_with(clean_prefix));
        if self.sync_bucket == target_bucket {
            if let Some(seen) = self.sync_seen_keys.as_mut() {
                seen.retain(|k| !k.starts_with(clean_prefix));
            }
        }
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        let after_unverified = self.total_unverified_pending_uploads();
        let resolved_unverified = before_unverified.saturating_sub(after_unverified);
        quota.adjust_local_quota_delta(before_local, after_local);
        quota.adjust_local_pending_delta(before_pending, after_pending);
        quota.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified,
            self.all_buckets_known(),
            after_unverified as usize,
            self.local_multi_bucket_pending_uploads(),
        );
        removed_count
    }

    pub fn begin_page_sync(&mut self) {
        if !self.pending_pre_metrics_bytes.is_empty() {
            self.unverified_pre_metrics_bytes = std::mem::take(&mut self.pending_pre_metrics_bytes);
        }
        if !self.pending_evicted_pre_metrics_bytes.is_empty() {
            self.unverified_evicted_pre_metrics_bytes =
                std::mem::take(&mut self.pending_evicted_pre_metrics_bytes);
        }
        self.sync_seen_keys = Some(HashSet::new());
        self.sync_bucket = self.current_bucket.clone();
        self.sync_ingest_capped = false;
        self.sync_staged_new_records.clear();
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

    pub fn finish_page_sync(
        &mut self,
        complete: bool,
        stream_capped: bool,
        quota: &mut QuotaTracker,
    ) -> usize {
        let sync_bucket = std::mem::take(&mut self.sync_bucket);
        let sync_ingest_capped = std::mem::replace(&mut self.sync_ingest_capped, false);
        let staged_new = std::mem::take(&mut self.sync_staged_new_records);
        if let Some(seen) = self.sync_seen_keys.take() {
            // Never mutate cap state or prune if the active bucket changed mid-sync (`sync_bucket`
            // poisoned to `\0`) so a capped stream from `b0` can never taint `b1`.
            if sync_bucket == self.current_bucket {
                let partial_catalog = stream_capped || sync_ingest_capped;
                if partial_catalog {
                    self.active_bucket_ingest_capped = true;
                    if !sync_bucket.is_empty() {
                        self.capped_buckets.insert(sync_bucket.clone());
                        self.listed_buckets.remove(&sync_bucket);
                    }
                } else if complete {
                    // Authoritative uncapped full-bucket sync: clear the partial-catalog latch
                    // BEFORE pruning/reconciling so `all_buckets_known()` and
                    // `reconcile_and_remove_active_evicted_summary` observe completeness, prune
                    // deleted keys, and merge any new keys staged while old keys held slots.
                    self.active_bucket_ingest_capped = false;
                    self.capped_buckets.remove(&sync_bucket);
                    if !sync_bucket.is_empty() {
                        self.listed_buckets.insert(sync_bucket.clone());
                    }
                    self.prune_unseen_in_active_bucket(|k| seen.contains(k), true, true, quota);
                    if !staged_new.is_empty() {
                        self.merge_normalized_remote_records(staged_new, true, quota);
                    }
                    self.unverified_pre_metrics_bytes.clear();
                    self.unverified_evicted_pre_metrics_bytes.clear();
                }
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
            let ingest_cap = self.effective_active_bucket_ingest_cap();
            let already_partial = self.active_bucket_ingest_capped
                || self.capped_buckets.contains(&self.current_bucket);
            let unique_remote_keys: HashSet<String> =
                normalized_objects.iter().map(|o| o.key.clone()).collect();
            if unique_remote_keys.len() > ingest_cap {
                self.active_bucket_ingest_capped = true;
                if !self.current_bucket.is_empty() {
                    self.capped_buckets.insert(self.current_bucket.clone());
                    self.listed_buckets.remove(&self.current_bucket);
                }
            } else if !already_partial {
                if !self.current_bucket.is_empty() {
                    self.listed_buckets.insert(self.current_bucket.clone());
                }
                self.prune_unseen_in_active_bucket(
                    |k| unique_remote_keys.contains(k),
                    adjust_pending,
                    false,
                    quota,
                );
            }
        }

        self.merge_normalized_remote_records(normalized_objects, adjust_pending, quota);

        if objects_listed {
            self.reconcile_and_remove_active_evicted_summary(adjust_pending, quota);
            self.clear_pre_metrics_tracking();
        }
        self.objects.len()
    }

    fn normalize_remote_listing_records(records: Vec<ObjectMetadata>) -> Vec<ObjectMetadata> {
        records
            .into_iter()
            .filter_map(|mut rec| {
                rec.key = validate_and_normalize_object_key(&rec.key).ok()?;
                if is_reserved_vault_sentinel_key(&rec.key) {
                    None
                } else {
                    Some(rec)
                }
            })
            .collect()
    }

    fn clear_active_evicted_summary_for_reconcile(
        &mut self,
        active_bucket: &str,
        adjust_pending: bool,
    ) -> (u64, u64) {
        let Some(evicted) = self.evicted_bucket_summaries.remove(active_bucket) else {
            self.unverified_evicted_pre_metrics_bytes
                .remove(active_bucket);
            self.post_eviction_local_keys.remove(active_bucket);
            return (0, 0);
        };
        let local_keys = self.post_eviction_local_keys.remove(active_bucket);
        let remote_used_after: u64 = self
            .objects
            .iter()
            .filter(|o| {
                !local_keys
                    .as_ref()
                    .is_some_and(|keys| keys.contains(&o.key))
            })
            .map(|o| o.size_bytes)
            .sum();
        let evicted_unverified_pruned = self
            .unverified_evicted_pre_metrics_bytes
            .remove(active_bucket)
            .map(|evicted_pre| {
                remote_used_after.max(evicted.used_bytes).saturating_sub(
                    remote_used_after.max(evicted.used_bytes.saturating_sub(evicted_pre)),
                )
            })
            .unwrap_or(0);
        let resolved_evicted_unverified = if adjust_pending {
            if evicted.counted_pending > 0 {
                let mut promotable: Vec<String> = self
                    .unverified_listed_pending
                    .iter()
                    .filter(|(b, _)| b == active_bucket)
                    .map(|(_, k)| k.clone())
                    .collect();
                promotable.sort();
                for k in promotable
                    .into_iter()
                    .take(evicted.counted_pending as usize)
                {
                    self.unverified_listed_pending
                        .remove(&(active_bucket.to_string(), k));
                }
            }
            let remaining_unverified_in_active = self
                .unverified_listed_pending
                .iter()
                .filter(|(b, _)| b == active_bucket)
                .count() as u64;
            let evicted_unverified = evicted
                .total_pending
                .saturating_sub(evicted.counted_pending);
            evicted_unverified.saturating_sub(remaining_unverified_in_active)
        } else {
            0
        };
        (evicted_unverified_pruned, resolved_evicted_unverified)
    }

    fn reconcile_and_remove_active_evicted_summary(
        &mut self,
        adjust_pending: bool,
        quota: &mut QuotaTracker,
    ) {
        let active_bucket = self.current_bucket.clone();
        // `32.14`: while the active bucket's listing is capped the remote view is only
        // partial, so the evicted byte/pending floor must survive — removing it would
        // under-report `tenant_used_bytes` for objects past the ingest ceiling.
        if self.active_bucket_ingest_capped || self.capped_buckets.contains(&active_bucket) {
            return;
        }
        if !self.evicted_bucket_summaries.contains_key(&active_bucket) {
            self.unverified_evicted_pre_metrics_bytes
                .remove(&active_bucket);
            self.post_eviction_local_keys.remove(&active_bucket);
            return;
        }
        let before_local = self.local_multi_bucket_used_bytes();
        let before_pending = self.local_counted_pending_uploads();
        let (unverified_pruned_bytes, resolved_evicted_unverified) =
            self.clear_active_evicted_summary_for_reconcile(&active_bucket, adjust_pending);
        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(
            before_local.saturating_sub(unverified_pruned_bytes),
            after_local,
        );
        if adjust_pending {
            quota.adjust_local_pending_delta(before_pending, after_pending);
            if resolved_evicted_unverified > 0 {
                quota.reconcile_resolved_unverified_pending(
                    before_pending,
                    after_pending,
                    resolved_evicted_unverified,
                    self.all_buckets_known(),
                    self.total_unverified_pending_uploads() as usize,
                    self.local_multi_bucket_pending_uploads(),
                );
            }
        }
    }

    fn prune_unseen_in_active_bucket<F>(
        &mut self,
        keep_key: F,
        adjust_pending: bool,
        clear_evicted_summary: bool,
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
        let evicted_before = self
            .evicted_bucket_summaries
            .get(&active_bucket)
            .map(|e| e.used_bytes);
        let mut remote_before = 0u64;
        let mut remote_pruned_unverified = 0u64;
        let mut local_pruned_unverified = 0u64;
        for o in &self.objects {
            let is_local = self.is_post_eviction_local(&active_bucket, &o.key);
            if !is_local {
                remote_before = remote_before.saturating_add(o.size_bytes);
            }
            if !keep_key(&o.key) {
                if let Some(&pre_bytes) = self
                    .unverified_pre_metrics_bytes
                    .get(&(active_bucket.clone(), o.key.clone()))
                {
                    if is_local {
                        local_pruned_unverified = local_pruned_unverified.saturating_add(pre_bytes);
                    } else {
                        remote_pruned_unverified =
                            remote_pruned_unverified.saturating_add(pre_bytes);
                    }
                }
            }
        }
        let initial_len = self.objects.len();
        self.objects.retain(|o| keep_key(&o.key));
        if self.objects.len() != initial_len {
            self.rebuild_active_object_index();
        }
        if let Some(local_keys) = self.post_eviction_local_keys.get_mut(&active_bucket) {
            local_keys.retain(|k| keep_key(k));
            if local_keys.is_empty() {
                self.post_eviction_local_keys.remove(&active_bucket);
            }
        }
        self.overwritten_datamaps
            .retain(|(b, k), _| b != &active_bucket || keep_key(k));
        self.unverified_listed_pending
            .retain(|(b, k)| b != &active_bucket || keep_key(k));
        self.unverified_pre_metrics_bytes
            .retain(|(b, k), _| b != &active_bucket || keep_key(k));
        self.raw_wire_key_overrides
            .retain(|(b, k), _| b != &active_bucket || keep_key(k));

        let mut resolved_evicted_unverified = 0u64;
        let unverified_pruned_bytes = if clear_evicted_summary {
            let evicted_pre = self
                .unverified_evicted_pre_metrics_bytes
                .get(&active_bucket)
                .copied()
                .unwrap_or(0);
            let (_, resolved_evicted) =
                self.clear_active_evicted_summary_for_reconcile(&active_bucket, adjust_pending);
            resolved_evicted_unverified = resolved_evicted;
            let evicted_before_val = evicted_before.unwrap_or(0);
            let remote_evicted_unverified_pruned =
                remote_before.max(evicted_before_val).saturating_sub(
                    remote_before
                        .saturating_sub(remote_pruned_unverified)
                        .max(evicted_before_val.saturating_sub(evicted_pre)),
                );
            remote_evicted_unverified_pruned.saturating_add(local_pruned_unverified)
        } else if let Some(evicted_before_val) = evicted_before {
            // While `evicted_bucket_summaries[active_bucket]` remains in place (until
            // `reconcile_and_remove_active_evicted_summary`), only remote unverified bytes
            // above the `evicted.used_bytes` floor reduced `before_local -> after_local`.
            let remote_unverified_pruned = remote_before.max(evicted_before_val).saturating_sub(
                remote_before
                    .saturating_sub(remote_pruned_unverified)
                    .max(evicted_before_val),
            );
            remote_unverified_pruned.saturating_add(local_pruned_unverified)
        } else {
            remote_pruned_unverified.saturating_add(local_pruned_unverified)
        };

        let after_local = self.local_multi_bucket_used_bytes();
        let after_pending = self.local_counted_pending_uploads();
        quota.adjust_local_quota_delta(
            before_local.saturating_sub(unverified_pruned_bytes),
            after_local,
        );
        if adjust_pending {
            quota.adjust_local_pending_delta(before_pending, after_pending);
            if resolved_evicted_unverified > 0 {
                quota.reconcile_resolved_unverified_pending(
                    before_pending,
                    after_pending,
                    resolved_evicted_unverified,
                    self.all_buckets_known(),
                    self.total_unverified_pending_uploads() as usize,
                    self.local_multi_bucket_pending_uploads(),
                );
            }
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
        let evicted_used_opt = self
            .evicted_bucket_summaries
            .get(&active_bucket)
            .map(|e| e.used_bytes);
        let mut remote_used_pre_existing = if evicted_used_opt.is_some() {
            let local_keys = self.post_eviction_local_keys.get(&active_bucket);
            self.objects
                .iter()
                .filter(|o| !local_keys.is_some_and(|keys| keys.contains(&o.key)))
                .map(|o| o.size_bytes)
                .sum()
        } else {
            0
        };
        let mut newly_inserted_remote: HashSet<String> = HashSet::new();

        for mut rec in normalized_objects {
            let rec_key = rec.key.clone();
            // Active-bucket ingestion ceiling (`32.5`): once `objects` reaches
            // `MAX_ACTIVE_BUCKET_OBJECTS`, skip *new* remote keys cleanly instead of growing
            // the WASM linear memory / native RSS unboundedly toward a fatal OOM trap.
            // Existing keys still merge/update in place below.
            let ingest_cap = self.effective_active_bucket_ingest_cap();
            if !self.active_object_index.contains_key(&rec_key) && self.objects.len() >= ingest_cap
            {
                if self.sync_bucket == active_bucket {
                    if let Some(seen) = self.sync_seen_keys.as_mut() {
                        if seen.contains(&rec_key) {
                            if let Some(existing_staged) = self
                                .sync_staged_new_records
                                .iter_mut()
                                .find(|s| s.key == rec_key)
                            {
                                *existing_staged = rec;
                            }
                            continue;
                        }
                        if seen.len() < ingest_cap
                            && self.sync_staged_new_records.len() < ingest_cap
                        {
                            seen.insert(rec_key);
                            self.sync_staged_new_records.push(rec);
                            continue;
                        }
                    }
                    self.sync_ingest_capped = true;
                    self.sync_staged_new_records.clear();
                }
                self.active_bucket_ingest_capped = true;
                if !active_bucket.is_empty() {
                    self.capped_buckets.insert(active_bucket.clone());
                }
                continue;
            }
            if self.sync_bucket == active_bucket {
                if let Some(seen) = self.sync_seen_keys.as_mut() {
                    seen.insert(rec_key.clone());
                }
            }
            let had_pre_metrics = self
                .unverified_pre_metrics_bytes
                .remove(&(active_bucket.clone(), rec_key.clone()))
                .is_some();

            if let Some(&idx) = self.active_object_index.get(&rec_key) {
                let prev_size_bytes = self.objects[idx].size_bytes;
                let prev_committed = if is_committed_datamap(&self.objects[idx].data_map) {
                    Some((prev_size_bytes, self.objects[idx].data_map.clone()))
                } else {
                    None
                };
                let existing = &mut self.objects[idx];
                let mtime_changed = rec.last_modified_epoch_ms > 0
                    && existing.last_modified_epoch_ms > 0
                    && rec.last_modified_epoch_ms != existing.last_modified_epoch_ms;
                if is_committed_datamap(&rec.data_map) {
                    let dm_changed =
                        !existing.data_map.is_empty() && existing.data_map != rec.data_map;
                    existing.data_map = rec.data_map;
                    existing.batch_offset = rec.batch_offset;
                    existing.file_length = if rec.file_length > 0 {
                        rec.file_length
                    } else {
                        rec.size_bytes
                    };
                    existing.is_standalone =
                        rec.is_standalone && rec.batch_offset == 0 && !rec_key.ends_with('/');
                    if let Some(bind) = rec.s3n_bind {
                        existing.s3n_bind = Some(bind);
                    } else if dm_changed || mtime_changed || prev_size_bytes != rec.size_bytes {
                        existing.s3n_bind = None;
                    }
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
                        existing.is_standalone =
                            rec.is_standalone && rec.batch_offset == 0 && !rec_key.ends_with('/');
                        existing.s3n_bind = rec.s3n_bind;
                    } else {
                        if rec.batch_offset > 0 {
                            existing.batch_offset = rec.batch_offset;
                            existing.is_standalone = false;
                        } else if rec.is_standalone && !rec_key.ends_with('/') {
                            existing.is_standalone = true;
                        }
                        if rec.file_length > 0 {
                            existing.file_length = rec.file_length;
                        }
                        if let Some(bind) = rec.s3n_bind {
                            existing.s3n_bind = Some(bind);
                        } else if mtime_changed {
                            existing.s3n_bind = None;
                        }
                    }
                } else {
                    if existing.data_map.is_empty() && !rec.data_map.is_empty() {
                        existing.data_map = rec.data_map;
                    }
                    if rec.batch_offset > 0 {
                        existing.batch_offset = rec.batch_offset;
                        existing.is_standalone = false;
                    } else if prev_size_bytes != rec.size_bytes {
                        existing.is_standalone = rec.is_standalone && !rec_key.ends_with('/');
                    } else if rec.is_standalone && !rec_key.ends_with('/') {
                        existing.is_standalone = true;
                    }
                    if rec.file_length > 0 {
                        existing.file_length = rec.file_length;
                    } else if prev_size_bytes != rec.size_bytes {
                        existing.file_length = rec.size_bytes;
                    }
                    if let Some(bind) = rec.s3n_bind {
                        existing.s3n_bind = Some(bind);
                    } else if prev_size_bytes != rec.size_bytes || mtime_changed {
                        existing.s3n_bind = None;
                    }
                }
                let size_changed = prev_size_bytes != rec.size_bytes;
                let new_size_bytes = rec.size_bytes;
                existing.size_bytes = new_size_bytes;
                if rec.last_modified_epoch_ms > 0 || size_changed {
                    existing.last_modified_epoch_ms = rec.last_modified_epoch_ms;
                }
                let now_committed = is_committed_datamap(&existing.data_map);
                if size_changed {
                    if let Some(evicted_used) = evicted_used_opt {
                        if self.is_post_eviction_local(&active_bucket, &rec_key) {
                            if !had_pre_metrics {
                                quota.adjust_local_quota_delta(prev_size_bytes, new_size_bytes);
                            }
                        } else if !newly_inserted_remote.contains(&rec_key) {
                            let before_remote_eff = remote_used_pre_existing.max(evicted_used);
                            remote_used_pre_existing = remote_used_pre_existing
                                .saturating_sub(prev_size_bytes)
                                .saturating_add(new_size_bytes);
                            let after_remote_eff = remote_used_pre_existing.max(evicted_used);
                            if !had_pre_metrics {
                                quota.adjust_local_quota_delta(before_remote_eff, after_remote_eff);
                            }
                        }
                    } else if !had_pre_metrics {
                        quota.adjust_local_quota_delta(prev_size_bytes, new_size_bytes);
                    }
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
                if evicted_used_opt.is_some() {
                    newly_inserted_remote.insert(rec_key.clone());
                }
                self.active_object_index
                    .insert(rec_key.clone(), self.objects.len());
                self.active_sorted_keys.insert(rec_key);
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
                self.all_buckets_known(),
                self.total_unverified_pending_uploads() as usize,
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
        let stale_datamaps = self.overwritten_datamaps.clone();
        let is_active_target = self.current_bucket == target_bucket;
        let promotable_keys: Vec<String> = {
            let mut keys = Vec::new();
            for upd in &updates {
                let clean_key = normalize_object_key(&upd.key).to_string();
                let candidate_dm = if is_committed_datamap(&upd.data_map) {
                    normalize_manifest_datamap(&upd.data_map)
                } else {
                    upd.data_map.clone()
                };
                if !is_committed_datamap(&candidate_dm) {
                    continue;
                }
                if stale_datamaps
                    .get(&(target_bucket.to_string(), clean_key.clone()))
                    .is_some_and(|old_dm| old_dm == &candidate_dm || old_dm == &upd.data_map)
                {
                    continue;
                }
                let existing_obj = if is_active_target {
                    self.active_object_index
                        .get(&clean_key)
                        .map(|&idx| &self.objects[idx])
                } else {
                    self.bucket_objects
                        .get(target_bucket)
                        .and_then(|objs| objs.iter().find(|o| o.key == clean_key))
                };
                if let Some(obj) = existing_obj {
                    if (upd.size_bytes > 0 && obj.size_bytes != upd.size_bytes)
                        || (upd.last_modified_epoch_ms > 0
                            && obj.last_modified_epoch_ms > upd.last_modified_epoch_ms)
                    {
                        continue;
                    }
                    if !is_committed_datamap(&obj.data_map) {
                        keys.push(clean_key);
                    }
                }
            }
            keys
        };
        let all_buckets_known = self.all_buckets_known();
        if !promotable_keys.is_empty() && all_buckets_known {
            self.promote_unverified_pending_keys(
                target_bucket,
                promotable_keys.iter().map(String::as_str),
                quota,
            );
        }

        let before_pending = self.local_counted_pending_uploads();
        let is_evicted_target = self.evicted_bucket_summaries.contains_key(target_bucket);
        let mut updated_count = 0;
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let mut evicted_pending_deductions: Vec<bool> = Vec::new();

        if is_active_target {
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
                if let Some(&idx) = self.active_object_index.get(&clean_key) {
                    let (was_committed, now_committed) = {
                        let obj = &mut self.objects[idx];
                        if (upd.size_bytes > 0 && obj.size_bytes != upd.size_bytes)
                            || (upd.last_modified_epoch_ms > 0
                                && obj.last_modified_epoch_ms > upd.last_modified_epoch_ms)
                        {
                            continue;
                        }
                        let was_committed = is_committed_datamap(&obj.data_map);
                        obj.data_map = candidate_dm;
                        if let Some(bind) = upd.s3n_bind {
                            obj.s3n_bind = Some(bind);
                        }
                        let now_committed = is_committed_datamap(&obj.data_map);
                        if now_committed {
                            obj.batch_offset = upd.batch_offset;
                            obj.file_length = if upd.file_length > 0 {
                                upd.file_length
                            } else {
                                obj.size_bytes
                            };
                            obj.is_standalone = upd.is_standalone
                                && upd.batch_offset == 0
                                && !clean_key.ends_with('/');
                        } else {
                            if upd.batch_offset > 0 {
                                obj.batch_offset = upd.batch_offset;
                                obj.is_standalone = false;
                            } else if upd.is_standalone && !clean_key.ends_with('/') {
                                obj.is_standalone = true;
                            }
                            if upd.file_length > 0 {
                                obj.file_length = upd.file_length;
                            }
                        }
                        (was_committed, now_committed)
                    };
                    if now_committed {
                        if !was_committed
                            && is_evicted_target
                            && !self.is_post_eviction_local(target_bucket, &clean_key)
                        {
                            let was_counted_pending = !self
                                .unverified_listed_pending
                                .contains(&(target_bucket.to_string(), clean_key.clone()));
                            evicted_pending_deductions.push(was_counted_pending);
                        }
                        cleared_overwritten.push(clean_key);
                    }
                    updated_count += 1;
                }
            }
        } else if let Some(target_objects) = self.bucket_objects.get_mut(target_bucket) {
            let local_keys = self.post_eviction_local_keys.get(target_bucket);
            let unverified_pending = &self.unverified_listed_pending;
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
                    let was_committed = is_committed_datamap(&obj.data_map);
                    obj.data_map = candidate_dm;
                    if let Some(bind) = upd.s3n_bind {
                        obj.s3n_bind = Some(bind);
                    }
                    let now_committed = is_committed_datamap(&obj.data_map);
                    if now_committed {
                        obj.batch_offset = upd.batch_offset;
                        obj.file_length = if upd.file_length > 0 {
                            upd.file_length
                        } else {
                            obj.size_bytes
                        };
                        obj.is_standalone =
                            upd.is_standalone && upd.batch_offset == 0 && !clean_key.ends_with('/');
                    } else {
                        if upd.batch_offset > 0 {
                            obj.batch_offset = upd.batch_offset;
                            obj.is_standalone = false;
                        } else if upd.is_standalone && !clean_key.ends_with('/') {
                            obj.is_standalone = true;
                        }
                        if upd.file_length > 0 {
                            obj.file_length = upd.file_length;
                        }
                    }
                    if now_committed {
                        if !was_committed
                            && is_evicted_target
                            && !local_keys.is_some_and(|keys| keys.contains(&clean_key))
                        {
                            let was_counted_pending = !unverified_pending
                                .contains(&(target_bucket.to_string(), clean_key.clone()));
                            evicted_pending_deductions.push(was_counted_pending);
                        }
                        cleared_overwritten.push(clean_key);
                    }
                    updated_count += 1;
                }
            }
        }

        for was_counted_pending in evicted_pending_deductions {
            self.deduct_remote_object_from_evicted_summary(
                target_bucket,
                0,
                true,
                was_counted_pending,
            );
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
            self.all_buckets_known(),
            self.total_unverified_pending_uploads() as usize,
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
    pub(crate) fn has_evicted_summary(&self, bucket: &str) -> bool {
        self.evicted_bucket_summaries.contains_key(bucket)
    }

    #[cfg(test)]
    pub(crate) fn inactive_bucket_count(&self) -> usize {
        self.bucket_objects.len()
    }

    #[cfg(test)]
    pub(crate) fn inactive_cached_object_count(&self) -> usize {
        self.bucket_objects.values().map(Vec::len).sum()
    }

    #[cfg(test)]
    pub(crate) fn active_object_index_matches_objects(&self) -> bool {
        self.active_object_index.len() == self.objects.len()
            && self
                .objects
                .iter()
                .enumerate()
                .all(|(i, o)| self.active_object_index.get(&o.key).copied() == Some(i))
    }

    #[cfg(test)]
    pub(crate) fn active_sorted_keys_matches_objects(&self) -> bool {
        self.active_sorted_keys.len() == self.objects.len()
            && self
                .objects
                .iter()
                .all(|o| self.active_sorted_keys.contains(&o.key))
            && self
                .active_sorted_keys
                .iter()
                .all(|k| self.active_object_index.contains_key(k))
    }

    /// `true` once gateway-page ingestion into the active bucket halted at
    /// `MAX_ACTIVE_BUCKET_OBJECTS` (`32.5`) instead of growing toward a WASM OOM trap.
    pub fn is_active_bucket_ingest_capped(&self) -> bool {
        self.active_bucket_ingest_capped
    }

    /// Marks whether the active bucket's catalog was capped at `MAX_ACTIVE_BUCKET_OBJECTS`
    /// during an offline recovery manifest import (`34.4`).
    pub fn mark_active_bucket_ingest_capped(&mut self, capped: bool) {
        self.active_bucket_ingest_capped = capped;
        if capped && !self.current_bucket.is_empty() {
            self.capped_buckets.insert(self.current_bucket.clone());
        } else if !capped && !self.current_bucket.is_empty() {
            self.capped_buckets.remove(&self.current_bucket);
        }
    }

    fn effective_active_bucket_ingest_cap(&self) -> usize {
        #[cfg(test)]
        if let Some(cap) = self.test_active_bucket_ingest_cap {
            return cap;
        }
        MAX_ACTIVE_BUCKET_OBJECTS
    }

    #[cfg(test)]
    pub(crate) fn set_test_active_bucket_ingest_cap(&mut self, cap: usize) {
        self.test_active_bucket_ingest_cap = Some(cap);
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
