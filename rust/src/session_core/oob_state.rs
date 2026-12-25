//! Session-scoped Out-of-Band Autonomi P2P telemetry, custom bootstrap multiaddr override state,
//! shared `O(1)` worker-accessible hydrated coordinate cache, and Read-Only Gateway-Offline
//! Sovereign Recovery state (`34.4`).

use crate::api::client::config::ConnectionConfig;
use crate::api::client::diagnostics::redact_diagnostic_text;
use crate::api::client::metrics::ObjectMetadata;
use crate::errors::S3nomiError;
use crate::s3_client::ResolvedObjectCoordinates;
use crate::s3_utils::{
    extract_embedded_ipv4, is_committed_datamap, normalize_bucket_name, normalize_etag,
    normalize_manifest_datamap, normalize_object_key, validate_endpoint_ip,
};
use crate::session_core::MAX_ACTIVE_BUCKET_OBJECTS;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum number of custom Autonomi bootstrap multiaddr overrides accepted per session.
pub const MAX_CUSTOM_OOB_BOOTSTRAP_SEEDS: usize = 64;

/// Atomic per-session Out-of-Band read routing counters shared across parent and derived worker
/// sessions (`34.4`).
#[derive(Debug, Default)]
pub struct OobReadTelemetry {
    oob_reads_completed: AtomicU64,
    gateway_spooled_fallbacks: AtomicU64,
    gateway_udp_blocked_fallbacks: AtomicU64,
}

impl OobReadTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn record_oob_read_completed(&self) {
        self.oob_reads_completed.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_gateway_spooled_fallback(&self) {
        self.gateway_spooled_fallbacks
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_gateway_udp_blocked_fallback(&self) {
        self.gateway_udp_blocked_fallbacks
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.oob_reads_completed.load(Ordering::Relaxed),
            self.gateway_spooled_fallbacks.load(Ordering::Relaxed),
            self.gateway_udp_blocked_fallbacks.load(Ordering::Relaxed),
        )
    }

    pub fn reset(&self) {
        self.oob_reads_completed.store(0, Ordering::Relaxed);
        self.gateway_spooled_fallbacks.store(0, Ordering::Relaxed);
        self.gateway_udp_blocked_fallbacks
            .store(0, Ordering::Relaxed);
    }
}

fn normalize_s3n_bind_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
}

fn zeroize_resolved_coordinates(coords: &mut ResolvedObjectCoordinates) {
    coords.key.zeroize();
    coords.size_bytes = 0;
    coords.etag.zeroize();
    coords.data_map.zeroize();
    coords.batch_offset = 0;
    coords.file_length = 0;
    coords.is_standalone = false;
    if let Some(bind) = coords.s3n_bind.as_mut() {
        bind.zeroize();
    }
    coords.s3n_bind = None;
}

fn scrub_coord_map(map: &RwLock<HashMap<(String, String), ResolvedObjectCoordinates>>) {
    let mut guard = map.write().unwrap_or_else(|e| e.into_inner());
    for ((mut b, mut k), mut v) in guard.drain() {
        b.zeroize();
        k.zeroize();
        zeroize_resolved_coordinates(&mut v);
    }
}

/// Optional S3 gateway credentials and keyless `vk` retained strictly inside primary
/// `OobRecoveryModeState` RAM so Read-Only Offline Manifest Recovery can reseal `.s3nomi-profile.v3`
/// without discarding connection info (never cloned to worker sessions; zeroized on exit/drop).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoverySealableCredentials {
    pub endpoint: String,
    pub access_key: String,
    pub secret_key: String,
    pub vault_key: Option<[u8; 32]>,
}

impl std::fmt::Debug for RecoverySealableCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoverySealableCredentials")
            .field("endpoint", &self.endpoint)
            .field("access_key", &"***REDACTED***")
            .field("secret_key", &"***REDACTED***")
            .field("has_vault_key", &self.vault_key.is_some())
            .finish()
    }
}

/// Active Read-Only Gateway-Offline Sovereign Recovery state (`34.4`).
#[derive(Clone, Debug)]
pub struct OobRecoveryModeState {
    /// `true` when mounted in passphrase-free Raw Ciphertext mode from `.ndjson` / `.json`.
    pub raw_ciphertext_only: bool,
    /// Human-readable archive format identifier (`"sealed_v3"`, `"plain_ndjson"`, `"plain_json_array"`).
    pub archive_format_label: String,
    /// Shared `(bucket, key) -> ResolvedObjectCoordinates` lookup shared across worker sessions.
    pub coordinates: Arc<RwLock<HashMap<(String, String), ResolvedObjectCoordinates>>>,
    /// `true` on the primary session (not derived worker clones) so `Drop` / `lock_vault` /
    /// `forget_credentials` deterministically scrubs the shared coordinate map.
    pub is_primary: bool,
    /// Pre-recovery gateway connection profile (with `passphrase` cleared) restored when exiting
    /// temporary Read-Only Offline Recovery mode (`None` on worker clones; zeroized on lock/forget/drop).
    pub pre_recovery_config: Option<ConnectionConfig>,
    /// Optional S3 credentials & keyless `vk` retained for `.s3nomi-profile.v3` resealing during
    /// decrypted Offline Manifest Recovery (`None` on worker clones or Ciphertext Mode).
    pub sealable_credentials: Option<RecoverySealableCredentials>,
}

/// Session-scoped Out-of-Band routing, telemetry, custom bootstrap seeds, and recovery state (`34.4`).
#[derive(Debug)]
pub struct SessionOobState {
    telemetry: Arc<OobReadTelemetry>,
    custom_bootstrap_seeds: Vec<String>,
    /// Shared `O(1)` coordinate cache populated by `hydrate_prefix_coordinates`, `HEAD` hydration,
    /// sync upload commits, and `apply_datamap_updates` so derived `derive_scoped_worker_session`
    /// workers resolve committed coordinates without cloning `BucketCatalogStore` or re-HEADing.
    hydrated_coordinates: Arc<RwLock<HashMap<(String, String), ResolvedObjectCoordinates>>>,
    recovery_mode: Option<OobRecoveryModeState>,
    is_worker_clone: bool,
}

impl Default for SessionOobState {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionOobState {
    pub fn new() -> Self {
        Self {
            telemetry: Arc::new(OobReadTelemetry::new()),
            custom_bootstrap_seeds: Vec::new(),
            hydrated_coordinates: Arc::new(RwLock::new(HashMap::new())),
            recovery_mode: None,
            is_worker_clone: false,
        }
    }

    /// Creates an `O(1)` worker-session clone sharing the parent session's telemetry counters,
    /// custom bootstrap multiaddrs, hydrated coordinate map, and (if active) Read-Only Recovery
    /// coordinate index without duplicating up to `1,000,000` catalog entries on the WASM heap.
    pub fn clone_for_scoped_worker(&self) -> Self {
        let recovery_mode = self.recovery_mode.as_ref().map(|r| OobRecoveryModeState {
            raw_ciphertext_only: r.raw_ciphertext_only,
            archive_format_label: r.archive_format_label.clone(),
            coordinates: Arc::clone(&r.coordinates),
            is_primary: false,
            pre_recovery_config: None,
            sealable_credentials: None,
        });
        Self {
            telemetry: Arc::clone(&self.telemetry),
            custom_bootstrap_seeds: self.custom_bootstrap_seeds.clone(),
            hydrated_coordinates: Arc::clone(&self.hydrated_coordinates),
            recovery_mode,
            is_worker_clone: true,
        }
    }

    /// Captures an isolated deep-copied snapshot of this `SessionOobState` (including deep-copied
    /// `coordinates` / `hydrated_coordinates`, `pre_recovery_config`, and `sealable_credentials`)
    /// so rolling back a cancelled live QR scan restores Offline Manifest Recovery intact without
    /// aliasing maps scrubbed by `exit_recovery_mode()`.
    pub fn snapshot_for_qr_rollback(&self) -> Self {
        let hydrated_copy = {
            let guard = self
                .hydrated_coordinates
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let recovery_mode = self.recovery_mode.as_ref().map(|r| {
            let coords_copy = {
                let guard = r.coordinates.read().unwrap_or_else(|e| e.into_inner());
                guard.clone()
            };
            OobRecoveryModeState {
                raw_ciphertext_only: r.raw_ciphertext_only,
                archive_format_label: r.archive_format_label.clone(),
                coordinates: Arc::new(RwLock::new(coords_copy)),
                is_primary: true,
                pre_recovery_config: r.pre_recovery_config.clone(),
                sealable_credentials: r.sealable_credentials.clone(),
            }
        });
        Self {
            telemetry: Arc::clone(&self.telemetry),
            custom_bootstrap_seeds: self.custom_bootstrap_seeds.clone(),
            hydrated_coordinates: Arc::new(RwLock::new(hydrated_copy)),
            recovery_mode,
            is_worker_clone: self.is_worker_clone,
        }
    }

    #[inline]
    pub fn telemetry(&self) -> &Arc<OobReadTelemetry> {
        &self.telemetry
    }

    #[inline]
    pub fn custom_bootstrap_seeds(&self) -> &[String] {
        &self.custom_bootstrap_seeds
    }

    pub fn set_custom_bootstrap_seeds(&mut self, seeds: Vec<String>) -> Result<(), S3nomiError> {
        let validated = validate_custom_oob_bootstrap_seeds(&seeds)?;
        self.custom_bootstrap_seeds = validated;
        Ok(())
    }

    #[inline]
    pub fn is_recovery_only(&self) -> bool {
        self.recovery_mode.is_some()
    }

    pub fn is_worker_clone(&self) -> bool {
        self.is_worker_clone
    }

    #[inline]
    pub fn is_recovery_raw_only(&self) -> bool {
        self.recovery_mode
            .as_ref()
            .is_some_and(|r| r.raw_ciphertext_only)
    }

    pub fn recovery_archive_format_label(&self) -> Option<&str> {
        self.recovery_mode
            .as_ref()
            .map(|r| r.archive_format_label.as_str())
    }

    pub fn ensure_not_recovery_only(&self, operation: &str) -> Result<(), S3nomiError> {
        if self.is_recovery_only() {
            return Err(S3nomiError::auth_failed(format!(
                "{operation} is disabled in Read-Only Offline Out-of-Band Recovery mode"
            )));
        }
        Ok(())
    }

    pub fn take_pre_recovery_config(&mut self) -> Option<ConnectionConfig> {
        self.recovery_mode
            .as_mut()
            .and_then(|r| r.pre_recovery_config.take())
    }

    pub fn recovery_sealable_credentials(&self) -> Option<&RecoverySealableCredentials> {
        self.recovery_mode
            .as_ref()
            .and_then(|r| r.sealable_credentials.as_ref())
    }

    pub fn set_recovery_sealable_credentials(
        &mut self,
        creds: Option<RecoverySealableCredentials>,
    ) {
        if let Some(ref mut rec) = self.recovery_mode {
            if let Some(mut prev) = rec.sealable_credentials.take() {
                prev.zeroize();
            }
            rec.sealable_credentials = creds;
        }
    }

    pub fn enter_recovery_mode(
        &mut self,
        raw_ciphertext_only: bool,
        archive_format_label: String,
        bucket: &str,
        coords_by_key: HashMap<String, ResolvedObjectCoordinates>,
        mut pre_recovery_config: Option<ConnectionConfig>,
    ) {
        self.exit_recovery_mode();
        if let Some(ref mut cfg) = pre_recovery_config {
            cfg.passphrase.zeroize();
            cfg.passphrase.clear();
        }
        let clean_bucket = normalize_bucket_name(bucket).to_string();
        let mut map = HashMap::with_capacity(coords_by_key.len());
        for (raw_key, mut coords) in coords_by_key {
            let clean_key = normalize_object_key(&raw_key).to_string();
            coords.key = clean_key.clone();
            coords.etag = normalize_etag(&coords.etag);
            coords.data_map = normalize_manifest_datamap(&coords.data_map);
            map.insert((clean_bucket.clone(), clean_key), coords);
        }
        self.recovery_mode = Some(OobRecoveryModeState {
            raw_ciphertext_only,
            archive_format_label,
            coordinates: Arc::new(RwLock::new(map)),
            is_primary: true,
            pre_recovery_config,
            sealable_credentials: None,
        });
    }

    pub fn exit_recovery_mode_taking_saved_config(&mut self) -> Option<ConnectionConfig> {
        let saved = if let Some(mut prev) = self.recovery_mode.take() {
            if prev.is_primary {
                scrub_coord_map(&prev.coordinates);
            }
            if let Some(mut creds) = prev.sealable_credentials.take() {
                creds.zeroize();
            }
            prev.pre_recovery_config.take()
        } else {
            None
        };
        if !self.is_worker_clone {
            self.clear_hydrated_coordinates();
        }
        saved
    }

    pub fn exit_recovery_mode(&mut self) {
        if let Some(mut saved) = self.exit_recovery_mode_taking_saved_config() {
            saved.zeroize();
        }
    }

    pub fn lookup_recovery_coordinates(
        &self,
        bucket: &str,
        key: &str,
    ) -> Option<ResolvedObjectCoordinates> {
        let rec = self.recovery_mode.as_ref()?;
        let clean_bucket = normalize_bucket_name(bucket);
        let clean_key = normalize_object_key(key);
        let guard = rec.coordinates.read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(&(clean_bucket.to_string(), clean_key.to_string()))
            .cloned()
    }

    pub fn record_hydrated_coordinates(&self, bucket: &str, coords: ResolvedObjectCoordinates) {
        let clean_bucket = normalize_bucket_name(bucket);
        let clean_key = normalize_object_key(&coords.key);
        if clean_bucket.is_empty() || clean_key.is_empty() {
            return;
        }
        let normalized_dm = normalize_manifest_datamap(&coords.data_map);
        let clean_etag = normalize_etag(&coords.etag);
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        let map_key = (clean_bucket.to_string(), clean_key.to_string());
        if !is_committed_datamap(&normalized_dm) && clean_etag.is_empty() {
            if let Some(mut old) = guard.remove(&map_key) {
                zeroize_resolved_coordinates(&mut old);
            }
            return;
        }
        if guard.len() >= MAX_ACTIVE_BUCKET_OBJECTS && !guard.contains_key(&map_key) {
            return;
        }
        let preserved_etag = if !clean_etag.is_empty() {
            clean_etag
        } else {
            guard
                .get(&map_key)
                .map(|prev| prev.etag.clone())
                .unwrap_or_default()
        };
        let preserved_bind = normalize_s3n_bind_opt(coords.s3n_bind.as_deref()).or_else(|| {
            guard
                .get(&map_key)
                .filter(|prev| prev.data_map == normalized_dm)
                .and_then(|prev| prev.s3n_bind.clone())
        });
        guard.insert(
            map_key,
            ResolvedObjectCoordinates {
                key: clean_key.to_string(),
                size_bytes: if coords.size_bytes > 0 {
                    coords.size_bytes
                } else {
                    coords.file_length
                },
                etag: preserved_etag,
                data_map: normalized_dm,
                batch_offset: coords.batch_offset,
                file_length: coords.file_length,
                is_standalone: coords.is_standalone
                    && coords.batch_offset == 0
                    && !clean_key.ends_with('/'),
                s3n_bind: preserved_bind,
            },
        );
    }

    /// Synchronizes `hydrated_coordinates` whenever `ObjectMetadata` entries are upserted or
    /// updated in `BucketCatalogStore`: committed entries populate `hydrated_coordinates`, while
    /// uncommitted (`"spooled"`) overwrites evict any stale pre-overwrite `autonomi://` coordinates.
    pub fn sync_from_object_metadata_batch(&self, bucket: &str, items: &[ObjectMetadata]) {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || items.is_empty() {
            return;
        }
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for obj in items {
            let clean_key = normalize_object_key(&obj.key);
            if clean_key.is_empty() {
                continue;
            }
            let map_key = (clean_bucket.to_string(), clean_key.to_string());
            let normalized_dm = normalize_manifest_datamap(&obj.data_map);
            if is_committed_datamap(&normalized_dm) {
                if guard.len() >= MAX_ACTIVE_BUCKET_OBJECTS && !guard.contains_key(&map_key) {
                    continue;
                }
                let preserved_etag = guard
                    .get(&map_key)
                    .filter(|prev| prev.data_map == normalized_dm)
                    .map(|prev| prev.etag.clone())
                    .unwrap_or_default();
                let preserved_bind =
                    normalize_s3n_bind_opt(obj.s3n_bind.as_deref()).or_else(|| {
                        guard
                            .get(&map_key)
                            .filter(|prev| prev.data_map == normalized_dm)
                            .and_then(|prev| prev.s3n_bind.clone())
                    });
                let file_len = if obj.file_length > 0 {
                    obj.file_length
                } else {
                    obj.size_bytes
                };
                guard.insert(
                    map_key,
                    ResolvedObjectCoordinates {
                        key: clean_key.to_string(),
                        size_bytes: if obj.size_bytes > 0 {
                            obj.size_bytes
                        } else {
                            file_len
                        },
                        etag: preserved_etag,
                        data_map: normalized_dm,
                        batch_offset: obj.batch_offset,
                        file_length: file_len,
                        is_standalone: obj.is_standalone
                            && obj.batch_offset == 0
                            && !clean_key.ends_with('/'),
                        s3n_bind: preserved_bind,
                    },
                );
            } else if let Some(mut old) = guard.remove(&map_key) {
                zeroize_resolved_coordinates(&mut old);
            }
        }
    }

    pub fn evict_hydrated_keys(&self, bucket: &str, keys: &HashSet<String>) {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || keys.is_empty() {
            return;
        }
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for k in keys {
            let clean_key = normalize_object_key(k);
            if let Some(mut old) = guard.remove(&(clean_bucket.to_string(), clean_key.to_string()))
            {
                zeroize_resolved_coordinates(&mut old);
            }
        }
    }

    pub fn evict_hydrated_prefix(&self, bucket: &str, clean_prefix: &str) {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || clean_prefix.is_empty() {
            return;
        }
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(b, k), v| {
            if b == clean_bucket && k.starts_with(clean_prefix) {
                zeroize_resolved_coordinates(v);
                false
            } else {
                true
            }
        });
    }

    pub fn evict_hydrated_bucket(&self, bucket: &str) {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return;
        }
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(b, _), v| {
            if b == clean_bucket {
                zeroize_resolved_coordinates(v);
                false
            } else {
                true
            }
        });
    }

    pub fn prune_absent_hydrated_keys<F>(&self, bucket: &str, mut is_present: F)
    where
        F: FnMut(&str) -> bool,
    {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return;
        }
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|(b, k), v| {
            if b == clean_bucket && !is_present(k) {
                zeroize_resolved_coordinates(v);
                false
            } else {
                true
            }
        });
    }

    /// Reconciles `hydrated_coordinates` against the post-merge `BucketCatalogStore` entries for a
    /// streamed `ListObjectsV2` page (`34.4`): preserves previously hydrated `autonomi://`
    /// coordinates and cached `ETag`s when `ListObjectsV2` (which omits datamap metadata in XML)
    /// reports an unchanged object size, while evicting stale coordinates when an object is
    /// overwritten at a new size or absent from the merged catalog.
    pub fn reconcile_after_gateway_page_merge<F>(
        &self,
        bucket: &str,
        page_keys: &[String],
        mut lookup_merged: F,
    ) where
        F: FnMut(&str) -> Option<ObjectMetadata>,
    {
        let clean_bucket = normalize_bucket_name(bucket);
        if clean_bucket.is_empty() || page_keys.is_empty() {
            return;
        }
        let mut guard = self
            .hydrated_coordinates
            .write()
            .unwrap_or_else(|e| e.into_inner());
        for raw_key in page_keys {
            let clean_key = normalize_object_key(raw_key);
            if clean_key.is_empty() {
                continue;
            }
            let map_key = (clean_bucket.to_string(), clean_key.to_string());
            match lookup_merged(clean_key) {
                Some(merged) => {
                    let normalized_dm = normalize_manifest_datamap(&merged.data_map);
                    if is_committed_datamap(&normalized_dm) {
                        if guard.len() >= MAX_ACTIVE_BUCKET_OBJECTS && !guard.contains_key(&map_key)
                        {
                            continue;
                        }
                        let preserved_etag = guard
                            .get(&map_key)
                            .filter(|prev| prev.data_map == normalized_dm)
                            .map(|prev| prev.etag.clone())
                            .unwrap_or_default();
                        let preserved_bind = normalize_s3n_bind_opt(merged.s3n_bind.as_deref())
                            .or_else(|| {
                                guard
                                    .get(&map_key)
                                    .filter(|prev| prev.data_map == normalized_dm)
                                    .and_then(|prev| prev.s3n_bind.clone())
                            });
                        let file_len = if merged.file_length > 0 {
                            merged.file_length
                        } else {
                            merged.size_bytes
                        };
                        guard.insert(
                            map_key,
                            ResolvedObjectCoordinates {
                                key: clean_key.to_string(),
                                size_bytes: if merged.size_bytes > 0 {
                                    merged.size_bytes
                                } else {
                                    file_len
                                },
                                etag: preserved_etag,
                                data_map: normalized_dm,
                                batch_offset: merged.batch_offset,
                                file_length: file_len,
                                is_standalone: merged.is_standalone
                                    && merged.batch_offset == 0
                                    && !clean_key.ends_with('/'),
                                s3n_bind: preserved_bind,
                            },
                        );
                    } else if let Some(prev) = guard.get(&map_key) {
                        let same_size = prev.size_bytes == merged.size_bytes
                            || prev.file_length == merged.size_bytes;
                        if !same_size {
                            if let Some(mut old) = guard.remove(&map_key) {
                                zeroize_resolved_coordinates(&mut old);
                            }
                        }
                    }
                }
                None => {
                    if let Some(mut old) = guard.remove(&map_key) {
                        zeroize_resolved_coordinates(&mut old);
                    }
                }
            }
        }
    }

    pub fn lookup_hydrated_coordinates(
        &self,
        bucket: &str,
        key: &str,
    ) -> Option<ResolvedObjectCoordinates> {
        let clean_bucket = normalize_bucket_name(bucket);
        let clean_key = normalize_object_key(key);
        let guard = self
            .hydrated_coordinates
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .get(&(clean_bucket.to_string(), clean_key.to_string()))
            .cloned()
    }

    pub fn lookup_hydrated_etag(&self, bucket: &str, key: &str) -> Option<String> {
        self.lookup_hydrated_coordinates(bucket, key)
            .map(|c| c.etag)
            .filter(|e| !e.is_empty())
    }

    pub fn clear_hydrated_coordinates(&self) {
        scrub_coord_map(&self.hydrated_coordinates);
    }
}

impl Zeroize for SessionOobState {
    fn zeroize(&mut self) {
        self.exit_recovery_mode();
        if !self.is_worker_clone {
            self.clear_hydrated_coordinates();
        }
    }
}

impl Drop for SessionOobState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[inline]
fn is_loopback_ip_cross_target(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || extract_embedded_ipv4(v6).is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Validates a `/ip4/<ip>/udp/<port>/webrtc-direct/certhash/u<hash>/p2p/<peer_id>` (or `/ip6/...`)
/// WebRTC Direct bootstrap multiaddr against strict segment grammar, SSRF, and homogeneous
/// loopback invariants (`34.3`, `34.4`).
pub fn validate_webrtc_direct_seed_str(raw: &str) -> Result<(String, bool), S3nomiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(S3nomiError::invalid_endpoint(
            "Autonomi WebRTC Direct bootstrap seed must start with '/ip4/...' or '/ip6/...'",
        ));
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() != 9 {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Autonomi WebRTC Direct bootstrap multiaddr '{}' must match '/ip4|ip6/<ip>/udp/<port>/webrtc-direct/certhash/u<hash>/p2p/<peer_id>'",
            redact_diagnostic_text(trimmed.to_string())
        )));
    }

    let ip_addr: IpAddr = match segments[0] {
        "ip4" => segments[1]
            .parse::<Ipv4Addr>()
            .map(IpAddr::V4)
            .map_err(|_| {
                S3nomiError::invalid_endpoint(format!(
                    "Invalid IPv4 literal '{}' in WebRTC Direct bootstrap multiaddr",
                    redact_diagnostic_text(segments[1].to_string())
                ))
            })?,
        "ip6" => segments[1]
            .parse::<Ipv6Addr>()
            .map(IpAddr::V6)
            .map_err(|_| {
                S3nomiError::invalid_endpoint(format!(
                    "Invalid IPv6 literal '{}' in WebRTC Direct bootstrap multiaddr",
                    redact_diagnostic_text(segments[1].to_string())
                ))
            })?,
        proto => {
            return Err(S3nomiError::invalid_endpoint(format!(
                "Unsupported network protocol '{}' in WebRTC Direct bootstrap multiaddr (expected 'ip4' or 'ip6')",
                redact_diagnostic_text(proto.to_string())
            )));
        }
    };

    if segments[2] != "udp" {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Unsupported transport '{}' in WebRTC Direct bootstrap multiaddr (expected 'udp')",
            redact_diagnostic_text(segments[2].to_string())
        )));
    }
    let port: u16 = segments[3].parse().map_err(|_| {
        S3nomiError::invalid_endpoint(format!(
            "Invalid UDP port '{}' in WebRTC Direct bootstrap multiaddr",
            redact_diagnostic_text(segments[3].to_string())
        ))
    })?;
    if port == 0 {
        return Err(S3nomiError::invalid_endpoint(
            "WebRTC Direct bootstrap UDP port must be non-zero",
        ));
    }

    if segments[4] != "webrtc-direct" {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Expected '/webrtc-direct' segment in bootstrap multiaddr, found '{}'",
            redact_diagnostic_text(segments[4].to_string())
        )));
    }

    let cert_hash = segments[6];
    let valid_certhash = segments[5] == "certhash"
        && cert_hash.len() > 1
        && cert_hash.starts_with('u')
        && cert_hash[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !valid_certhash {
        return Err(S3nomiError::invalid_endpoint(
            "WebRTC Direct bootstrap multiaddr must include a valid '/certhash/u<base64url>' certificate pin",
        ));
    }

    let peer_id = segments[8];
    if segments[7] != "p2p"
        || peer_id.is_empty()
        || !peer_id.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Err(S3nomiError::invalid_endpoint(
            "WebRTC Direct bootstrap multiaddr must end with '/p2p/<peer_id>'",
        ));
    }

    validate_endpoint_ip(ip_addr)?;
    let ip_proto = segments[0];
    let canonical = format!(
        "/{ip_proto}/{ip_addr}/udp/{port}/webrtc-direct/certhash/{cert_hash}/p2p/{peer_id}"
    );
    Ok((canonical, is_loopback_ip_cross_target(ip_addr)))
}

/// Validates and canonicalizes a list of custom Autonomi bootstrap multiaddr overrides (`34.4`):
/// - Native (`not(target_arch = "wasm32")`): validates QUIC multiaddrs / `ip:port` seeds via
///   [`crate::oob_read::parse_custom_quic_seeds`].
/// - Web (`wasm32`): validates certificate-pinned WebRTC Direct multiaddrs via
///   [`validate_webrtc_direct_seed_str`].
pub fn validate_custom_oob_bootstrap_seeds(
    raw_seeds: &[String],
) -> Result<Vec<String>, S3nomiError> {
    let non_empty: Vec<String> = raw_seeds
        .iter()
        .flat_map(|s| s.split([',', ';', '\n', '\r']))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if non_empty.is_empty() {
        return Ok(Vec::new());
    }
    if non_empty.len() > MAX_CUSTOM_OOB_BOOTSTRAP_SEEDS {
        return Err(S3nomiError::invalid_endpoint(format!(
            "Too many custom Autonomi bootstrap multiaddrs ({} > {})",
            non_empty.len(),
            MAX_CUSTOM_OOB_BOOTSTRAP_SEEDS
        )));
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let parsed = crate::oob_read::parse_custom_quic_seeds(&non_empty)?;
        Ok(parsed.into_iter().map(|m| m.to_string()).collect())
    }

    #[cfg(target_arch = "wasm32")]
    {
        let mut out = Vec::with_capacity(non_empty.len());
        let mut loopback_mode: Option<bool> = None;
        for seed in &non_empty {
            let (canonical, is_loop) = validate_webrtc_direct_seed_str(seed)?;
            if let Some(prev_loop) = loopback_mode {
                if prev_loop != is_loop {
                    return Err(S3nomiError::invalid_endpoint(
                        "Custom Autonomi WebRTC Direct bootstrap seeds cannot mix loopback and public addresses",
                    ));
                }
            } else {
                loopback_mode = Some(is_loop);
            }
            if !out.contains(&canonical) {
                out.push(canonical);
            }
        }
        Ok(out)
    }
}
