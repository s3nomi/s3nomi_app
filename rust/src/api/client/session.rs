#![allow(unused_imports)]
use super::*;
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    committed_or_spooled_datamap, is_committed_datamap as s3_is_committed_datamap,
    is_empty_or_slash_only_key, is_vault_canary_key,
    normalize_folder_prefix as s3_normalize_folder_prefix, normalize_listing_prefix,
    normalize_manifest_datamap as s3_normalize_manifest_datamap, normalize_object_key,
    sanitize_download_filename, validate_and_normalize_folder_key,
    validate_and_normalize_object_key, SPOOLED_DATAMAP, VAULT_CANARY_OBJECT_KEY,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::{
    escape_shell_double_quoted, unescape_shell_double_quoted,
    validate_tenant_name as s3_validate_tenant_name,
};
use std::cmp::Ordering;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Result of the network phase of a gateway sync, applied to the session afterwards.
#[derive(Debug, Clone, Default)]
pub struct GatewaySnapshot {
    pub buckets: Vec<String>,
    pub objects: Vec<ObjectMetadata>,
    /// True only when `objects` is the complete, successfully fetched remote listing
    /// (so objects absent from it may be pruned locally).
    pub objects_listed: bool,
    pub datamap_updates: Vec<ObjectMetadata>,
    pub tenant_used_bytes: Option<u64>,
    pub tenant_quota_bytes: Option<u64>,
    pub tenant_monthly_used_bytes: Option<u64>,
    pub tenant_monthly_quota_bytes: Option<u64>,
    pub pending_uploads: Option<u64>,
    pub spool_used_bytes: Option<u64>,
    pub spool_max_bytes: Option<u64>,
}

pub(super) struct S3nomiSessionInner {
    pub(super) config: ConnectionConfig,
    pub(super) derived_key: Option<Zeroizing<[u8; 32]>>,
    pub(super) http_client: S3HttpClient,
    pub(super) metrics_token: Option<Zeroizing<String>>,
    pub(super) buckets: Vec<String>,
    pub(super) deleted_buckets: std::collections::HashSet<String>,
    pub(super) current_bucket: String,
    pub(super) objects: Vec<ObjectMetadata>,
    pub(super) bucket_objects: std::collections::HashMap<String, Vec<ObjectMetadata>>,
    pub(super) total_quota_bytes: u64,
    pub(super) server_quota_synced: bool,
    pub(super) tenant_used_bytes: Option<u64>,
    pub(super) monthly_used_bytes: Option<u64>,
    pub(super) monthly_quota_bytes: Option<u64>,
    pub(super) pending_uploads: Option<u64>,
    pub(super) spool_used_bytes: Option<u64>,
    pub(super) spool_max_bytes: Option<u64>,
    pub(super) design_system: AppDesignSystem,
    pub(super) theme_mode: AppThemeMode,
    pub(super) color_preset: AppColorPreset,
    pub(super) screen_layout_pref: AppScreenLayoutPreference,
    pub(super) spawned_server: Option<LocalServerInfo>,
    pub(super) fast_mode: bool,
    /// Keys observed remotely during an in-flight streamed sync (None when idle).
    pub(super) sync_seen_keys: Option<std::collections::HashSet<String>>,
    pub(super) sync_bucket: String,
    /// Previously committed datamaps for `(bucket, key)` pairs that have since been
    /// overwritten by an uncommitted (`"spooled"`) upload.
    pub(super) overwritten_datamaps: std::collections::HashMap<(String, String), String>,
    /// Uncommitted `(bucket, key)` entries inserted from `ListObjectsV2` whose commit status
    /// has not yet been verified against the gateway manifest or `HEAD`.
    pub(super) unverified_listed_pending: std::collections::HashSet<(String, String)>,
    /// Pre-metrics `(bucket, key) -> size_bytes` snapshot of local objects not yet verified
    /// by a remote listing after `/metrics` updated `tenant_used_bytes` / `monthly_used_bytes`.
    pub(super) unverified_pre_metrics_bytes: std::collections::HashMap<(String, String), u64>,
    /// Staged pre-metrics `(bucket, key) -> size_bytes` snapshot captured when `/metrics` is applied
    /// with `objects_listed == false`, promoted into `unverified_pre_metrics_bytes` on `begin_object_sync`.
    pub(super) pending_pre_metrics_bytes: std::collections::HashMap<(String, String), u64>,
    /// True when this session was constructed as a background transfer worker (`with_derived_key`),
    /// so endpoint-wide cancellation permanently stops it rather than auto-recovering.
    pub(super) is_worker_session: bool,
    /// True when `set_transfer_cancelled(true)` was explicitly invoked on this session.
    pub(super) explicitly_cancelled: bool,
    /// True only when this session has an active, verified (or pre-seeded) gateway connection
    /// with an unlocked vault key — cleared on connection failure, `lock_vault()`, `forget_credentials()`,
    /// or unverified startup profile restoration (`29.30`).
    pub(super) gateway_session_active: bool,
    /// True once per-bucket vault canary verification has been activated on this session (`29.5`, `29.34`).
    pub(super) vault_canary_guard_enabled: bool,
    /// `(normalized_endpoint, trimmed_tenant, blake3_hash(derived_key))` binding for `verified_vault_buckets`.
    pub(super) verified_vault_context: Option<(String, String, [u8; 32])>,
    /// Buckets verified or initialized under `verified_vault_context`.
    pub(super) verified_vault_buckets: std::collections::HashSet<String>,
    /// Optional session-scoped writable Downloads directory override checked before
    /// the process-global `get_platform_downloads_dir()` fallback (30.4).
    pub(super) downloads_dir_override: Option<String>,
}

impl Zeroize for S3nomiSessionInner {
    fn zeroize(&mut self) {
        self.config.zeroize();
        if let Some(key) = self.derived_key.as_mut() {
            key.zeroize();
        }
        self.derived_key = None;
        self.http_client.zeroize();
        if let Some(tok) = self.metrics_token.as_mut() {
            tok.zeroize();
        }
        self.metrics_token = None;
        if let Some(srv) = self.spawned_server.as_mut() {
            srv.zeroize();
        }
        self.clear_verified_vault_cache();
        self.vault_canary_guard_enabled = false;
    }
}

#[flutter_rust_bridge::frb(opaque)]
pub struct S3nomiSession {
    pub(super) inner: std::sync::RwLock<S3nomiSessionInner>,
}

impl Zeroize for S3nomiSession {
    fn zeroize(&mut self) {
        self.write_inner().zeroize();
    }
}

impl Drop for S3nomiSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for S3nomiSession {}

impl S3nomiSessionInner {
    pub(super) fn compute_key_commitment(derived_key: &[u8; 32]) -> [u8; 32] {
        *blake3::hash(derived_key).as_bytes()
    }

    pub(super) fn normalized_endpoint_key(&self) -> String {
        self.config
            .endpoint
            .trim()
            .trim_end_matches('/')
            .to_string()
    }

    pub(super) fn spawned_server_matches_endpoint(&self, endpoint: &str) -> bool {
        let Some(srv) = self.spawned_server.as_ref() else {
            return false;
        };
        let active_ep = endpoint.trim().trim_end_matches('/');
        if active_ep.is_empty() {
            return true;
        }
        let srv_ep = srv.endpoint.trim().trim_end_matches('/');
        if active_ep.eq_ignore_ascii_case(srv_ep) {
            return true;
        }
        if srv.port > 0 {
            let p = srv.port;
            let loopback_aliases = [
                format!("http://127.0.0.1:{p}"),
                format!("http://localhost:{p}"),
                format!("http://[::1]:{p}"),
            ];
            return loopback_aliases
                .iter()
                .any(|alias| active_ep.eq_ignore_ascii_case(alias));
        }
        false
    }

    pub(super) fn spawned_server_matches_active_endpoint(&self) -> bool {
        self.spawned_server_matches_endpoint(&self.config.endpoint)
    }

    pub(super) fn clear_verified_vault_cache(&mut self) {
        if let Some((mut ep, mut ten, mut kh)) = self.verified_vault_context.take() {
            ep.zeroize();
            ten.zeroize();
            kh.zeroize();
        }
        self.verified_vault_buckets.clear();
    }

    pub(super) fn is_bucket_vault_verified(&self, bucket: &str, key_hash: &[u8; 32]) -> bool {
        let clean_bucket = crate::s3_utils::normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return false;
        }
        let Some((ref ep, ref ten, ref kh)) = self.verified_vault_context else {
            return false;
        };
        ep == &self.normalized_endpoint_key()
            && ten == self.config.tenant.trim()
            && kh == key_hash
            && self.verified_vault_buckets.contains(clean_bucket)
    }

    pub(super) fn record_bucket_vault_verified(
        &mut self,
        bucket: &str,
        tenant: &str,
        key_hash: [u8; 32],
    ) {
        let clean_bucket = crate::s3_utils::normalize_bucket_name(bucket);
        if clean_bucket.is_empty() {
            return;
        }
        let ep = self.normalized_endpoint_key();
        let clean_tenant = tenant.trim().to_string();
        let matches_ctx = self
            .verified_vault_context
            .as_ref()
            .is_some_and(|(e, t, k)| e == &ep && t == &clean_tenant && k == &key_hash);
        if !matches_ctx {
            self.clear_verified_vault_cache();
            self.verified_vault_context = Some((ep, clean_tenant, key_hash));
        }
        self.verified_vault_buckets.insert(clean_bucket.to_string());
    }

    pub(super) fn apply_resolved_gateway_tenant(&mut self, resolved_tenant: &str) {
        let clean = resolved_tenant.trim();
        if clean.is_empty() {
            return;
        }
        if self.config.tenant != clean {
            if self
                .verified_vault_context
                .as_ref()
                .is_some_and(|(_, ten, _)| ten != clean)
            {
                self.clear_verified_vault_cache();
            }
            self.config.tenant = clean.to_string();
        }
    }

    pub(super) fn resolve_and_verify_gateway_tenant(
        configured_tenant: &str,
        gateway_tenant: Option<&str>,
    ) -> Result<String, S3nomiError> {
        let user_tid = configured_tenant.trim();
        if !user_tid.is_empty() {
            validate_tenant_name(user_tid)?;
        }
        if let Some(srv_tid) = gateway_tenant.map(str::trim).filter(|s| !s.is_empty()) {
            if user_tid.is_empty() || user_tid == srv_tid {
                return Ok(srv_tid.to_string());
            }
            if user_tid.eq_ignore_ascii_case(srv_tid) {
                return Err(S3nomiError::new(
                    S3nomiErrorCode::TenantIdCaseMismatch,
                    format!(
                        "Tenant ID capitalization mismatch: entered '{user_tid}', but these S3 credentials belong to gateway tenant '{srv_tid}'. Enter '{srv_tid}' with exact capitalization or leave Tenant ID blank to auto-detect."
                    ),
                ));
            }
            return Err(S3nomiError::new(
                S3nomiErrorCode::TenantIdMismatch,
                format!(
                    "Tenant ID mismatch: entered '{user_tid}', but these S3 credentials belong to gateway tenant '{srv_tid}'. Enter '{srv_tid}' or leave Tenant ID blank to auto-detect."
                ),
            ));
        }
        Ok(user_tid.to_string())
    }

    pub(super) fn has_vault_key_configured(&self) -> bool {
        self.derived_key
            .as_ref()
            .is_some_and(|k| k.iter().any(|&b| b != 0))
            || !self.config.passphrase.trim().is_empty()
    }

    pub(super) fn effective_metrics_token(&self) -> Option<Zeroizing<String>> {
        if let Some(tok) = self
            .metrics_token
            .as_deref()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            return Some(Zeroizing::new(tok.to_string()));
        }
        std::env::var("S3NOMI_METRICS_TOKEN")
            .ok()
            .map(|mut s| {
                let trimmed = s.trim().to_string();
                s.zeroize();
                trimmed
            })
            .filter(|s| !s.is_empty())
            .map(Zeroizing::new)
    }

    pub(super) fn mark_existing_objects_pre_metrics(&mut self) {
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
        let active = self.current_bucket.clone();
        if !active.is_empty() {
            for o in &self.objects {
                self.unverified_pre_metrics_bytes
                    .insert((active.clone(), o.key.clone()), o.size_bytes);
            }
        }
    }

    pub(super) fn stage_existing_objects_pre_metrics(&mut self) {
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
        let active = self.current_bucket.clone();
        if !active.is_empty() {
            for o in &self.objects {
                self.pending_pre_metrics_bytes
                    .insert((active.clone(), o.key.clone()), o.size_bytes);
            }
        }
    }

    pub(super) fn apply_metrics_status(&mut self, status: &ConnectionStatus) {
        self.unverified_pre_metrics_bytes.clear();
        self.pending_pre_metrics_bytes.clear();
        if let Some(quota) = status.tenant_quota_bytes.filter(|&q| q > 0) {
            self.total_quota_bytes = quota;
            self.server_quota_synced = true;
        } else {
            self.server_quota_synced = false;
            self.total_quota_bytes = if self.spawned_server_matches_active_endpoint() {
                20 * 1024 * 1024 * 1024
            } else {
                100 * 1024 * 1024 * 1024
            };
        }
        self.tenant_used_bytes = status.tenant_used_bytes;
        self.monthly_used_bytes = status.tenant_monthly_used_bytes;
        self.monthly_quota_bytes = status.tenant_monthly_quota_bytes;
        self.pending_uploads = status.pending_uploads;
        self.spool_used_bytes = status.spool_used_bytes;
        self.spool_max_bytes = status.spool_max_bytes;
    }

    pub(super) fn local_multi_bucket_used_bytes(&self) -> u64 {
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

    pub(super) fn local_multi_bucket_pending_uploads(&self) -> u64 {
        let active_pending = self
            .objects
            .iter()
            .filter(|o| !S3nomiSession::is_committed_datamap(&o.data_map))
            .count() as u64;
        let inactive_pending = self
            .bucket_objects
            .iter()
            .filter(|(b, _)| *b != &self.current_bucket)
            .flat_map(|(_, objs)| objs.iter())
            .filter(|o| !S3nomiSession::is_committed_datamap(&o.data_map))
            .count() as u64;
        active_pending.saturating_add(inactive_pending)
    }

    pub(super) fn local_counted_pending_uploads(&self) -> u64 {
        let active_bucket = &self.current_bucket;
        let active_pending = self
            .objects
            .iter()
            .filter(|o| {
                !S3nomiSession::is_committed_datamap(&o.data_map)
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
                !S3nomiSession::is_committed_datamap(&o.data_map)
                    && !self
                        .unverified_listed_pending
                        .contains(&((*b).clone(), o.key.clone()))
            })
            .count() as u64;
        active_pending.saturating_add(inactive_pending)
    }

    pub(super) fn adjust_local_quota_delta(&mut self, before_local: u64, after_local: u64) {
        if after_local > before_local {
            let added = after_local - before_local;
            if let Some(used) = self.tenant_used_bytes {
                self.tenant_used_bytes = Some(used.saturating_add(added));
            }
            if let Some(monthly) = self.monthly_used_bytes {
                self.monthly_used_bytes = Some(monthly.saturating_add(added));
            }
        } else if before_local > after_local {
            let removed = before_local - after_local;
            if let Some(used) = self.tenant_used_bytes {
                self.tenant_used_bytes = Some(used.saturating_sub(removed));
            }
            if let Some(monthly) = self.monthly_used_bytes {
                self.monthly_used_bytes = Some(monthly.saturating_sub(removed));
            }
        }
    }

    pub(super) fn adjust_local_pending_delta(&mut self, before_pending: u64, after_pending: u64) {
        if after_pending > before_pending {
            let added = after_pending - before_pending;
            if let Some(pending) = self.pending_uploads {
                self.pending_uploads = Some(pending.saturating_add(added));
            }
        } else if before_pending > after_pending {
            let removed = before_pending - after_pending;
            if let Some(pending) = self.pending_uploads {
                self.pending_uploads = Some(pending.saturating_sub(removed));
            }
        }
    }

    pub(super) fn promote_unverified_pending_keys<'a>(
        &mut self,
        bucket: &str,
        keys: impl IntoIterator<Item = &'a str>,
    ) {
        let Some(p) = self.pending_uploads else {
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

    pub(super) fn reconcile_resolved_unverified_pending(
        &mut self,
        before_pending: u64,
        after_pending: u64,
        resolved_unverified_count: u64,
    ) {
        if resolved_unverified_count == 0 {
            return;
        }
        let all_buckets_tracked = self.buckets.is_empty()
            || self
                .buckets
                .iter()
                .all(|b| b == &self.current_bucket || self.bucket_objects.contains_key(b));
        if all_buckets_tracked && self.unverified_listed_pending.is_empty() {
            let actual_pending = self.local_multi_bucket_pending_uploads();
            if let Some(p) = self.pending_uploads {
                self.pending_uploads = Some(p.min(actual_pending));
            }
        } else if before_pending == after_pending {
            let counted_plus_unverified =
                after_pending.saturating_add(self.unverified_listed_pending.len() as u64);
            if let Some(p) = self.pending_uploads {
                if p > counted_plus_unverified {
                    let dec = (p - counted_plus_unverified).min(resolved_unverified_count);
                    self.pending_uploads = Some(p.saturating_sub(dec));
                }
            }
        }
    }

    pub(super) fn switch_active_bucket(&mut self, new_bucket: String) {
        if self.current_bucket != new_bucket {
            if self.sync_seen_keys.is_some() {
                // Poison sync_bucket so in-flight pages from the previous bucket are ignored
                // even if the user later switches back to the original bucket before finish_object_sync.
                self.sync_bucket = "\0".to_string();
            }
            let prev_bucket = std::mem::replace(&mut self.current_bucket, new_bucket);
            let prev_objects = std::mem::take(&mut self.objects);
            let next_objects = self
                .bucket_objects
                .remove(&self.current_bucket)
                .unwrap_or_default();
            if !prev_bucket.is_empty() {
                self.bucket_objects.insert(prev_bucket, prev_objects);
                self.unverified_pre_metrics_bytes.clear();
                self.pending_pre_metrics_bytes.clear();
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
        self.config.bucket = self.current_bucket.clone();
    }

    pub(super) fn resolve_target_bucket(&self, bucket: Option<String>) -> String {
        bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| self.current_bucket.clone())
    }

    pub(super) fn objects_in_bucket(&self, target_bucket: &str) -> Option<&Vec<ObjectMetadata>> {
        if self.current_bucket == target_bucket {
            Some(&self.objects)
        } else {
            self.bucket_objects.get(target_bucket)
        }
    }

    pub(super) fn existing_objects_in_bucket_mut(
        &mut self,
        target_bucket: &str,
    ) -> Option<&mut Vec<ObjectMetadata>> {
        if self.current_bucket == target_bucket {
            Some(&mut self.objects)
        } else {
            self.bucket_objects.get_mut(target_bucket)
        }
    }

    pub(super) fn objects_in_bucket_mut(
        &mut self,
        target_bucket: &str,
    ) -> Option<&mut Vec<ObjectMetadata>> {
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

    pub(super) fn clone_http_client(&self) -> S3HttpClient {
        let mut client = self.http_client.clone();
        if !self.is_worker_session && !self.explicitly_cancelled && client.is_cancelled() {
            client.cancel_flag = crate::s3_client::current_endpoint_cancel_flag(&client.endpoint);
        }
        client
    }

    pub(super) fn require_http_client(&self) -> Result<S3HttpClient, S3nomiError> {
        if !self.http_client.is_configured() {
            if self.config.endpoint.trim().is_empty() {
                return Err(S3nomiError::invalid_endpoint(
                    "Not connected to an S3nomi gateway",
                ));
            }
            return Err(S3nomiError::auth_failed(
                "Not connected to an S3nomi gateway",
            ));
        }
        if !is_endpoint_secure(&self.config.endpoint) {
            return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
        }
        Ok(self.clone_http_client())
    }
}

impl S3nomiSession {
    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, S3nomiSessionInner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn write_inner(&self) -> std::sync::RwLockWriteGuard<'_, S3nomiSessionInner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn new(mut config: ConnectionConfig) -> Self {
        let trimmed = config.bucket.trim().to_string();
        let initial_bucket = if !trimmed.is_empty() && validate_bucket_name(&trimmed).is_ok() {
            trimmed.clone()
        } else {
            String::new()
        };
        config.bucket = trimmed;

        let initial_buckets = if !initial_bucket.is_empty() {
            vec![initial_bucket.clone()]
        } else {
            Vec::new()
        };

        let initially_ready = is_endpoint_secure(&config.endpoint)
            && !config.access_key.trim().is_empty()
            && !config.secret_key.trim().is_empty()
            && !config.passphrase.trim().is_empty();

        let http_client = S3HttpClient::new(
            config.endpoint.clone(),
            config.access_key.clone(),
            config.secret_key.clone(),
        );

        Self {
            inner: std::sync::RwLock::new(S3nomiSessionInner {
                config,
                derived_key: None,
                http_client,
                metrics_token: None,
                buckets: initial_buckets,
                deleted_buckets: std::collections::HashSet::new(),
                current_bucket: initial_bucket,
                objects: Vec::new(),
                bucket_objects: std::collections::HashMap::new(),
                total_quota_bytes: 100 * 1024 * 1024 * 1024, // 100 GiB (s3nomi-onboard default)
                server_quota_synced: false,
                tenant_used_bytes: None,
                monthly_used_bytes: None,
                monthly_quota_bytes: None,
                pending_uploads: None,
                spool_used_bytes: None,
                spool_max_bytes: None,
                design_system: AppDesignSystem::Auto,
                theme_mode: AppThemeMode::System,
                color_preset: AppColorPreset::OceanBlue,
                screen_layout_pref: AppScreenLayoutPreference::Auto,
                spawned_server: None,
                fast_mode: true,
                sync_seen_keys: None,
                sync_bucket: String::new(),
                overwritten_datamaps: std::collections::HashMap::new(),
                unverified_listed_pending: std::collections::HashSet::new(),
                unverified_pre_metrics_bytes: std::collections::HashMap::new(),
                pending_pre_metrics_bytes: std::collections::HashMap::new(),
                is_worker_session: false,
                explicitly_cancelled: false,
                gateway_session_active: initially_ready,
                vault_canary_guard_enabled: false,
                verified_vault_context: None,
                verified_vault_buckets: std::collections::HashSet::new(),
                downloads_dir_override: None,
            }),
        }
    }

    /// Sets (or clears when `path` is `None`) a session-scoped writable Downloads directory override,
    /// checked before the process-global `get_platform_downloads_dir()` fallback.
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_downloads_dir_override(&self, path: Option<String>) -> Result<(), S3nomiError> {
        let validated = match path {
            Some(raw) => Some(validate_downloads_dir_path(&raw)?),
            None => None,
        };
        let mut inner = self.write_inner();
        inner.downloads_dir_override = validated;
        Ok(())
    }

    /// Resolves the effective Downloads directory for this session, preferring any session-scoped
    /// override before falling back to `get_platform_downloads_dir()`.
    #[flutter_rust_bridge::frb(sync)]
    pub fn get_downloads_dir(&self) -> String {
        if let Some(override_dir) = self.read_inner().downloads_dir_override.clone() {
            return override_dir;
        }
        get_platform_downloads_dir()
    }

    /// Creates a session initialized with a pre-derived 256-bit vault encryption key,
    /// avoiding passing cleartext passphrases across background worker isolates.
    #[flutter_rust_bridge::frb(sync)]
    pub fn with_derived_key(mut config: ConnectionConfig, mut derived_key: [u8; 32]) -> Self {
        config.passphrase.zeroize();
        let session = Self::new(config);
        session.set_derived_key(derived_key);
        {
            let mut inner = session.write_inner();
            inner.is_worker_session = true;
            inner.gateway_session_active = is_endpoint_secure(&inner.config.endpoint)
                && inner.http_client.is_configured()
                && inner.has_vault_key_configured();
        }
        derived_key.zeroize();
        session
    }

    /// Updates the session's pre-derived 256-bit vault encryption key in-place.
    /// Rejects all-zero 32-byte keys (`[0u8; 32]`) so a zeroized buffer can never be installed.
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_derived_key(&self, mut derived_key: [u8; 32]) {
        let mut inner = self.write_inner();
        inner.config.passphrase.zeroize();
        inner.config.passphrase.clear();
        if derived_key.iter().any(|&b| b != 0) {
            let new_hash = S3nomiSessionInner::compute_key_commitment(&derived_key);
            if inner
                .verified_vault_context
                .as_ref()
                .is_some_and(|(_, _, kh)| kh != &new_hash)
            {
                inner.clear_verified_vault_cache();
            }
            inner.derived_key = Some(Zeroizing::new(derived_key));
        } else {
            inner.clear_verified_vault_cache();
            inner.derived_key = None;
            inner.gateway_session_active = false;
        }
        derived_key.zeroize();
    }

    /// Returns whether the gateway session is currently active and unlocked (`29.30`, `29.49`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_gateway_session_active(&self) -> bool {
        let inner = self.read_inner();
        inner.gateway_session_active
            && is_endpoint_secure(&inner.config.endpoint)
            && inner.http_client.is_configured()
            && inner.has_vault_key_configured()
    }

    /// Explicitly marks the gateway session active or inactive (e.g., `false` after restoring
    /// persisted startup credentials before the user clicks Connect).
    #[flutter_rust_bridge::frb(sync)]
    pub fn set_gateway_session_active(&self, active: bool) {
        let mut inner = self.write_inner();
        inner.gateway_session_active = active
            && is_endpoint_secure(&inner.config.endpoint)
            && inner.http_client.is_configured()
            && inner.has_vault_key_configured();
    }

    /// Exports the cached 256-bit Argon2id vault key as a 64-character lowercase hex string
    /// for opt-in OS Keychain storage (`None` if not yet derived).
    #[flutter_rust_bridge::frb(sync)]
    pub fn export_cached_vault_key_hex(&self) -> Option<String> {
        let inner = self.read_inner();
        inner
            .derived_key
            .as_ref()
            .filter(|k| k.iter().any(|&b| b != 0))
            .map(|k| hex::encode(&**k))
    }

    /// Imports a 64-character hex-encoded 256-bit vault key from the OS Keychain, zeroizing
    /// the hex string buffer immediately and rejecting malformed or all-zero keys.
    #[flutter_rust_bridge::frb(sync)]
    pub fn import_vault_key_hex(&self, mut hex_key: String) -> Result<(), S3nomiError> {
        let trimmed = Zeroizing::new(hex_key.trim().to_string());
        hex_key.zeroize();
        if trimmed.len() != 64 {
            return Err(S3nomiError::missing_vault_key(
                "Vault key hex must be exactly 64 hex characters (32 bytes)",
            ));
        }
        let mut decoded = Zeroizing::new([0u8; 32]);
        hex::decode_to_slice(trimmed.as_bytes(), &mut *decoded).map_err(|_| {
            S3nomiError::missing_vault_key("Vault key hex contains invalid hexadecimal characters")
        })?;
        if decoded.iter().all(|&b| b == 0) {
            return Err(S3nomiError::missing_vault_key(
                "All-zero vault key is rejected",
            ));
        }
        self.set_derived_key(*decoded);
        Ok(())
    }

    /// Locks the zero-knowledge vault in-place (`29.4`, `29.32`): aborts active transfers,
    /// zeroizes `passphrase` and `derived_key` in Rust memory, clears cached object listings,
    /// and marks the gateway session inactive while preserving non-secret profile settings.
    #[flutter_rust_bridge::frb(sync)]
    pub fn lock_vault(&self) {
        let mut inner = self.write_inner();
        inner.explicitly_cancelled = false;
        let _ = inner.http_client.cancel_and_reset();
        inner.config.passphrase.zeroize();
        inner.config.passphrase.clear();
        if let Some(mut key) = inner.derived_key.take() {
            key.zeroize();
        }
        inner.objects.clear();
        inner.bucket_objects.clear();
        inner.overwritten_datamaps.clear();
        inner.unverified_listed_pending.clear();
        inner.unverified_pre_metrics_bytes.clear();
        inner.pending_pre_metrics_bytes.clear();
        inner.sync_seen_keys = None;
        inner.sync_bucket.clear();
        inner.clear_verified_vault_cache();
        inner.vault_canary_guard_enabled = false;
        inner.gateway_session_active = false;
    }

    /// Zeroizes all S3 credentials (`access_key`, `secret_key`), `passphrase`, `derived_key`,
    /// `http_client`, `metrics_token`, and cached bucket/object state in-place (`29.4`, `29.32`),
    /// retaining only non-sensitive endpoint/tenant/bucket & UI preferences.
    #[flutter_rust_bridge::frb(sync)]
    pub fn forget_credentials(&self) {
        let mut inner = self.write_inner();
        inner.explicitly_cancelled = false;
        let _ = inner.http_client.cancel_and_reset();
        inner.config.access_key.zeroize();
        inner.config.access_key.clear();
        inner.config.secret_key.zeroize();
        inner.config.secret_key.clear();
        inner.config.passphrase.zeroize();
        inner.config.passphrase.clear();
        if let Some(mut key) = inner.derived_key.take() {
            key.zeroize();
        }
        if let Some(mut tok) = inner.metrics_token.take() {
            tok.zeroize();
        }
        if let Some(srv) = inner.spawned_server.as_mut() {
            srv.access_key.zeroize();
            srv.access_key.clear();
            srv.secret_key.zeroize();
            srv.secret_key.clear();
        }
        inner.http_client.zeroize();
        inner.http_client =
            S3HttpClient::new(inner.config.endpoint.clone(), String::new(), String::new());
        inner.buckets.clear();
        inner.deleted_buckets.clear();
        inner.current_bucket.clear();
        inner.objects.clear();
        inner.bucket_objects.clear();
        inner.overwritten_datamaps.clear();
        inner.unverified_listed_pending.clear();
        inner.unverified_pre_metrics_bytes.clear();
        inner.pending_pre_metrics_bytes.clear();
        inner.sync_seen_keys = None;
        inner.sync_bucket.clear();
        inner.server_quota_synced = false;
        inner.total_quota_bytes = if inner.spawned_server_matches_active_endpoint() {
            20 * 1024 * 1024 * 1024
        } else {
            100 * 1024 * 1024 * 1024
        };
        inner.tenant_used_bytes = None;
        inner.monthly_used_bytes = None;
        inner.monthly_quota_bytes = None;
        inner.pending_uploads = None;
        inner.spool_used_bytes = None;
        inner.spool_max_bytes = None;
        inner.clear_verified_vault_cache();
        inner.vault_canary_guard_enabled = false;
        inner.gateway_session_active = false;
    }

    /// Returns whether this session has an active 256-bit vault encryption key configured
    /// (either already derived/cached in memory or derivable from a configured passphrase).
    #[flutter_rust_bridge::frb(sync)]
    pub fn has_vault_key(&self) -> bool {
        self.read_inner().has_vault_key_configured()
    }

    #[cfg(test)]
    #[flutter_rust_bridge::frb(ignore)]
    pub(crate) fn is_derived_key_cached(&self) -> bool {
        self.read_inner()
            .derived_key
            .as_ref()
            .is_some_and(|k| k.iter().any(|&b| b != 0))
    }

    /// Signals all in-flight S3 HTTP operations associated with this session (and its
    /// endpoint across worker isolates) to abort immediately, while installing a fresh
    /// cancellation token so subsequent operations on this session proceed normally.
    #[flutter_rust_bridge::frb(sync)]
    pub fn cancel_active_transfers(&self) {
        let mut inner = self.write_inner();
        inner.explicitly_cancelled = false;
        let _ = inner.http_client.cancel_and_reset();
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn set_transfer_cancelled(&self, cancelled: bool) {
        let mut inner = self.write_inner();
        if !inner.is_worker_session
            && !inner.explicitly_cancelled
            && inner.http_client.is_cancelled()
        {
            inner.http_client.cancel_flag =
                crate::s3_client::current_endpoint_cancel_flag(&inner.http_client.endpoint);
        }
        inner.explicitly_cancelled = cancelled;
        inner.http_client.set_cancelled(cancelled);
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn is_transfer_cancelled(&self) -> bool {
        self.read_inner().clone_http_client().is_cancelled()
    }

    /// Returns `true` if the Argon2id vault master key has already been derived and cached
    /// in memory for the current `(passphrase, tenant)` configuration.
    #[flutter_rust_bridge::frb(sync)]
    pub fn has_cached_vault_key(&self) -> bool {
        self.read_inner()
            .derived_key
            .as_ref()
            .map(|k| k.iter().any(|&b| b != 0))
            .unwrap_or(false)
    }

    /// Asynchronously derives and caches the 256-bit Argon2id vault master key on FRB's
    /// background worker pool / Web Worker so the UI thread never blocks on 64 MiB Argon2id.
    pub fn warm_vault_key(&self) -> Result<[u8; 32], S3nomiError> {
        self.derive_vault_key()
    }

    /// Returns the session's 256-bit vault encryption key derived once in Rust and cached.
    #[flutter_rust_bridge::frb(sync)]
    pub fn derive_vault_key(&self) -> Result<[u8; 32], S3nomiError> {
        let (passphrase, tenant) = {
            let inner = self.read_inner();
            if let Some(key) = inner
                .derived_key
                .as_ref()
                .filter(|k| k.iter().any(|&b| b != 0))
            {
                return Ok(**key);
            }
            if inner.config.passphrase.trim().is_empty() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            if inner.config.tenant.trim().is_empty() {
                return Err(S3nomiError::invalid_tenant_name(
                    "Tenant ID is required for domain-separated Argon2id key derivation",
                ));
            }
            (
                Zeroizing::new(inner.config.passphrase.clone()),
                inner.config.tenant.trim().to_string(),
            )
        };

        let derived = Zeroizing::new(
            crate::api::payload::S3nomiPayload::derive_key_from_passphrase_sync(
                &passphrase,
                &tenant,
            )?,
        );
        let mut inner = self.write_inner();
        if let Some(existing) = inner
            .derived_key
            .as_ref()
            .filter(|k| k.iter().any(|&b| b != 0))
        {
            if inner.config.tenant.trim() == tenant {
                return Ok(**existing);
            }
        }
        if inner.config.passphrase.as_str() == passphrase.as_str()
            && inner.config.tenant.trim() == tenant
        {
            inner.derived_key = Some(derived.clone());
        } else if inner.config.passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        } else if inner.config.tenant.trim().is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        Ok(*derived)
    }

    /// Encrypts a payload in-place using the session's pre-derived 256-bit vault key
    /// without exposing the cleartext passphrase to Dart.
    #[flutter_rust_bridge::frb(sync)]
    pub fn encrypt_payload_envelope(
        &self,
        payload: &mut crate::api::payload::S3nomiPayload,
    ) -> Result<(), S3nomiError> {
        let key = Zeroizing::new(self.derive_vault_key()?);
        payload.encrypt_envelope_with_key(*key)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_metrics_token(&self, mut token: Option<String>) {
        let cleaned = token
            .as_ref()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new);
        if let Some(t) = token.as_mut() {
            t.zeroize();
        }
        self.write_inner().metrics_token = cleaned;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_metrics_token(&self) -> Option<String> {
        self.read_inner()
            .metrics_token
            .as_ref()
            .map(|t| (**t).clone())
    }

    /// Returns whether per-bucket vault canary verification is active on this session (`29.5`, `29.34`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn is_vault_canary_enforcement_active(&self) -> bool {
        self.read_inner().vault_canary_guard_enabled
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub(super) fn verify_or_init_bucket_vault_internal(
        &self,
        http_client: &S3HttpClient,
        bucket: &str,
        effective_tenant: &str,
        derived_key: [u8; 32],
        create_canary_if_empty: bool,
    ) -> Result<BucketVaultStatus, S3nomiError> {
        use crate::api::payload::{
            S3nomiPayload, ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN,
            STREAM_FRAME_WIRE_LEN,
        };

        let clean_bucket = crate::s3_utils::normalize_bucket_name(bucket).to_string();
        if clean_bucket.is_empty() {
            let mut k = derived_key;
            k.zeroize();
            return Ok(BucketVaultStatus::UninitializedEmptyVault);
        }
        validate_bucket_name(&clean_bucket)?;
        let key_guard = Zeroizing::new(derived_key);
        let key_hash = S3nomiSessionInner::compute_key_commitment(&key_guard);

        if !create_canary_if_empty {
            let inner = self.read_inner();
            if inner.is_bucket_vault_verified(&clean_bucket, &key_hash) {
                return Ok(BucketVaultStatus::VerifiedExistingVault);
            }
        } else {
            let inner = self.read_inner();
            if inner.is_bucket_vault_verified(&clean_bucket, &key_hash) {
                return Ok(BucketVaultStatus::VerifiedExistingVault);
            }
        }

        // 1. Inspect the bucket's leading objects (`max-keys=16`):
        //    - Rejects cross-tenant `403 AccessDenied`
        //    - Accepts unmaterialized lazy buckets (`404 NoSuchBucket` -> empty page)
        //    - Detects `.s3nomi-vault-canary.v3` or pre-canary encrypted v3 objects in 1 round-trip
        let page = http_client.list_objects_page(&clean_bucket, None, 16)?;
        let listed_has_canary = page.objects.iter().any(|o| is_vault_canary_key(&o.key));

        if listed_has_canary || !page.objects.is_empty() {
            if let Some(canary_bytes) =
                http_client.get_object_optional(&clean_bucket, VAULT_CANARY_OBJECT_KEY, 65_536)?
            {
                if !canary_bytes.is_empty() {
                    if let Err(err) = S3nomiPayload::verify_vault_canary_v3(
                        &canary_bytes,
                        *key_guard,
                        &clean_bucket,
                        effective_tenant,
                    ) {
                        let mut inner = self.write_inner();
                        inner.verified_vault_buckets.remove(&clean_bucket);
                        if inner.current_bucket == clean_bucket {
                            inner.gateway_session_active = false;
                        }
                        return Err(err);
                    }
                    self.write_inner().record_bucket_vault_verified(
                        &clean_bucket,
                        effective_tenant,
                        key_hash,
                    );
                    return Ok(BucketVaultStatus::VerifiedExistingVault);
                }
            } else if listed_has_canary {
                // Canary was listed moments ago; if missing on GET (concurrent delete), fall through to object check.
            }

            // 2. Pre-canary non-empty bucket fallback (`29.5` Root Cause #2):
            //    Verify Chunk 0 AEAD authentication against an existing encrypted v3 object in the bucket.
            if let Some(sample) = page.objects.iter().find(|o| {
                !is_vault_canary_key(&o.key)
                    && !o.key.ends_with('/')
                    && o.size_bytes >= (ENVELOPE_OVERHEAD_LEN as u64)
            }) {
                let chunk0_end = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
                match http_client.get_object_range(&clean_bucket, &sample.key, 0, chunk0_end, None)
                {
                    Ok(range)
                        if range.bytes.len() >= ENVELOPE_OVERHEAD_LEN
                            && range.bytes[..4] == ENVELOPE_MAGIC_V3 =>
                    {
                        if S3nomiPayload::decrypt_first_chunk_preview(
                            &range.bytes,
                            range.total_object_size,
                            *key_guard,
                        )
                        .is_err()
                        {
                            let mut inner = self.write_inner();
                            inner.verified_vault_buckets.remove(&clean_bucket);
                            if inner.current_bucket == clean_bucket {
                                inner.gateway_session_active = false;
                            }
                            return Err(S3nomiError::vault_passphrase_mismatch(format!(
                                "Vault passphrase mismatch for bucket '{clean_bucket}': failed to decrypt existing encrypted object '{}'. Enter the passphrase used when this vault was created.",
                                sample.key
                            )));
                        }
                        if create_canary_if_empty {
                            let canary_wire = S3nomiPayload::build_vault_canary_v3(
                                *key_guard,
                                &clean_bucket,
                                effective_tenant,
                            )?;
                            let _ = http_client.put_object_advanced(
                                &clean_bucket,
                                VAULT_CANARY_OBJECT_KEY,
                                canary_wire,
                                false,
                            )?;
                        }
                        self.write_inner().record_bucket_vault_verified(
                            &clean_bucket,
                            effective_tenant,
                            key_hash,
                        );
                        return Ok(BucketVaultStatus::VerifiedExistingVault);
                    }
                    Ok(_) => {}
                    Err(e) if e.code == S3nomiErrorCode::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
        }

        // 3. Bucket is empty / uninitialized: write `.s3nomi-vault-canary.v3` when requested.
        if create_canary_if_empty {
            let canary_wire =
                S3nomiPayload::build_vault_canary_v3(*key_guard, &clean_bucket, effective_tenant)?;
            let _ = http_client.put_object_advanced(
                &clean_bucket,
                VAULT_CANARY_OBJECT_KEY,
                canary_wire,
                false,
            )?;
            self.write_inner().record_bucket_vault_verified(
                &clean_bucket,
                effective_tenant,
                key_hash,
            );
            return Ok(BucketVaultStatus::VerifiedExistingVault);
        }

        Ok(BucketVaultStatus::UninitializedEmptyVault)
    }

    /// Pre-flight check for `ConnectionView` (`29.5`, `29.8`, `29.47`): enforces secure transport
    /// (`HTTPS` or loopback), authenticates S3 credentials (`ListBuckets`), checks bucket access,
    /// derives the Argon2id master key, and probes whether the target bucket already contains a
    /// verified vault canary / encrypted object (`VerifiedExistingVault`) or is a brand-new vault
    /// requiring double-entry passphrase confirmation (`UninitializedEmptyVault`).
    pub fn probe_bucket_vault_status(&self) -> Result<BucketVaultStatus, S3nomiError> {
        let res = self.probe_bucket_vault_status_impl();
        if res.is_err() {
            self.write_inner().gateway_session_active = false;
        }
        res
    }

    fn probe_bucket_vault_status_impl(&self) -> Result<BucketVaultStatus, S3nomiError> {
        let (endpoint, bucket, tenant, http_client, has_vault_key) = {
            let inner = self.read_inner();
            (
                inner.config.endpoint.clone(),
                inner.config.bucket.trim().to_string(),
                inner.config.tenant.clone(),
                inner.clone_http_client(),
                inner.has_vault_key_configured(),
            )
        };

        ensure_endpoint_secure_transport(&endpoint)?;
        if !tenant.trim().is_empty() {
            validate_tenant_name(tenant.trim())?;
        }
        if !bucket.is_empty() {
            validate_bucket_name(&bucket)?;
        }
        if !http_client.is_configured() {
            return Err(S3nomiError::auth_failed(
                "AWS Access Key ID and Secret Access Key are required to authenticate with S3nomi",
            ));
        }
        if !has_vault_key {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }

        let (remote_buckets, quota_hdrs) = http_client.list_buckets_with_quota()?;
        let effective_tenant = S3nomiSessionInner::resolve_and_verify_gateway_tenant(
            &tenant,
            quota_hdrs.tenant_id.as_deref(),
        )?;

        let target_bucket = if !bucket.is_empty() {
            bucket
        } else {
            remote_buckets
                .iter()
                .map(|b| b.trim().to_string())
                .find(|b| !b.is_empty() && validate_bucket_name(b).is_ok())
                .unwrap_or_default()
        };

        {
            let mut inner = self.write_inner();
            inner.vault_canary_guard_enabled = true;
            inner.apply_resolved_gateway_tenant(&effective_tenant);
        }

        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        if target_bucket.is_empty() {
            return Ok(BucketVaultStatus::UninitializedEmptyVault);
        }
        self.verify_or_init_bucket_vault_internal(
            &http_client,
            &target_bucket,
            &effective_tenant,
            *derived_key,
            false,
        )
    }

    /// Verifies (and optionally initializes if empty) the per-bucket v3 vault canary for `bucket`
    /// (defaulting to `current_bucket`), rejecting mismatched passphrases before uploads (`29.5`, `29.34`).
    pub fn verify_bucket_vault(
        &self,
        bucket: Option<String>,
        create_canary_if_empty: bool,
    ) -> Result<BucketVaultStatus, S3nomiError> {
        let (http_client, target_bucket, effective_tenant) = {
            let mut inner = self.write_inner();
            inner.vault_canary_guard_enabled = true;
            if inner.http_client.is_configured() && !inner.has_vault_key_configured() {
                return Err(S3nomiError::missing_vault_key(
                    "Vault passphrase is required for zero-knowledge encryption/decryption",
                ));
            }
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            let effective_tenant = inner.config.tenant.trim().to_string();
            (http_client, target_bucket, effective_tenant)
        };
        if target_bucket.trim().is_empty() {
            return Ok(BucketVaultStatus::UninitializedEmptyVault);
        }
        let derived_key = Zeroizing::new(self.derive_vault_key()?);
        self.verify_or_init_bucket_vault_internal(
            &http_client,
            &target_bucket,
            &effective_tenant,
            *derived_key,
            create_canary_if_empty,
        )
    }

    /// Explicitly writes and binds the per-bucket `.s3nomi-vault-canary.v3` sentinel on initial vault
    /// creation after the user confirms their new Master Passphrase (`29.5`).
    pub fn initialize_bucket_vault_canary(
        &self,
        bucket: Option<String>,
    ) -> Result<bool, S3nomiError> {
        let target_bucket = self.read_inner().resolve_target_bucket(bucket);
        if target_bucket.trim().is_empty() {
            return Ok(false);
        }
        let _ = self.verify_bucket_vault(Some(target_bucket), true)?;
        Ok(true)
    }

    /// Verifies S3 credentials (`access_key` + `secret_key`) via a SigV4-authenticated
    /// `ListBuckets` (`GET /`) request, verifies access to `config.bucket` if non-empty
    /// via `list_objects_page(bucket, None, 1)` (accepting `200 OK` or `404 NoSuchBucket`
    /// for a new lazy bucket while rejecting `403 AccessDenied`), verifies or initializes
    /// the per-bucket `.s3nomi-vault-canary.v3` key sentinel (`29.5`), and fetches `/metrics`
    /// (with an optional Bearer token) to populate spool and tenant quota telemetry
    /// without failing the S3 connection if `/metrics` returns `401` or `403`.
    pub fn verify_and_connect(&self) -> Result<ConnectionStatus, S3nomiError> {
        let result = self.verify_and_connect_impl();
        let mut inner = self.write_inner();
        inner.gateway_session_active = result.is_ok()
            && is_endpoint_secure(&inner.config.endpoint)
            && inner.http_client.is_configured()
            && inner.has_vault_key_configured();
        result
    }

    fn verify_and_connect_impl(&self) -> Result<ConnectionStatus, S3nomiError> {
        let (endpoint, bucket, tenant, http_client, token, has_vault_key) = {
            let inner = self.read_inner();
            (
                inner.config.endpoint.clone(),
                inner.config.bucket.trim().to_string(),
                inner.config.tenant.clone(),
                inner.clone_http_client(),
                inner.effective_metrics_token(),
                inner.has_vault_key_configured(),
            )
        };

        ensure_endpoint_secure_transport(&endpoint)?;
        if !tenant.trim().is_empty() {
            validate_tenant_name(tenant.trim())?;
        }
        if !bucket.is_empty() {
            validate_bucket_name(&bucket)?;
        }

        if !http_client.is_configured() {
            return Err(S3nomiError::auth_failed(
                "AWS Access Key ID and Secret Access Key are required to authenticate with S3nomi",
            ));
        }

        if !has_vault_key {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }

        let (remote_buckets, quota_hdrs) = http_client.list_buckets_with_quota()?;
        let effective_tenant = S3nomiSessionInner::resolve_and_verify_gateway_tenant(
            &tenant,
            quota_hdrs.tenant_id.as_deref(),
        )?;

        let remote_bucket_set: std::collections::HashSet<String> = remote_buckets
            .iter()
            .map(|b| b.trim().to_string())
            .filter(|b| !b.is_empty())
            .collect();

        if !bucket.is_empty() && !remote_bucket_set.contains(&bucket) {
            http_client.list_objects_page(&bucket, None, 1)?;
        }

        let active_bucket_for_canary = {
            let mut inner = self.write_inner();
            inner.vault_canary_guard_enabled = true;
            inner.apply_resolved_gateway_tenant(&effective_tenant);
            for b in remote_buckets {
                let b = b.trim().to_string();
                if !b.is_empty()
                    && validate_bucket_name(&b).is_ok()
                    && !inner.deleted_buckets.contains(&b)
                    && !inner.buckets.contains(&b)
                {
                    inner.buckets.push(b);
                }
            }
            if !bucket.is_empty() {
                inner.deleted_buckets.remove(&bucket);
                if !inner.buckets.contains(&bucket) {
                    inner.buckets.push(bucket.clone());
                }
                inner.switch_active_bucket(bucket);
            } else if inner.current_bucket.is_empty() {
                if let Some(first) = inner.buckets.first().cloned() {
                    inner.switch_active_bucket(first);
                }
            }
            inner.current_bucket.clone()
        };

        // Pre-warm and cache the tenant-salted Argon2id vault master key on the background worker
        // thread AFTER `ListBuckets` has populated `inner.config.tenant` (when blank in the UI).
        let derived_key = Zeroizing::new(self.derive_vault_key()?);

        // Verify per-bucket `.s3nomi-vault-canary.v3` (or pre-existing encrypted v3 object header)
        // before permitting gateway session activation (`29.5`). For already-materialized empty
        // buckets, initialize the canary immediately; unmaterialized lazy buckets stay lazy until
        // first object write or explicit `initialize_bucket_vault_canary()`.
        if !active_bucket_for_canary.is_empty() {
            let is_materialized_remotely = remote_bucket_set.contains(&active_bucket_for_canary);
            self.verify_or_init_bucket_vault_internal(
                &http_client,
                &active_bucket_for_canary,
                &effective_tenant,
                *derived_key,
                is_materialized_remotely,
            )?;
        }

        match http_client.fetch_metrics(token.as_deref().map(String::as_str)) {
            Ok((200, body)) => {
                let mut parsed = parse_metrics_response_for_tenant(200, &body, &effective_tenant);
                if parsed.tenant_used_bytes.is_none() {
                    parsed.tenant_used_bytes = quota_hdrs.used_bytes;
                }
                if parsed.tenant_quota_bytes.is_none() {
                    parsed.tenant_quota_bytes = quota_hdrs.quota_bytes;
                }
                if parsed.tenant_monthly_used_bytes.is_none() {
                    parsed.tenant_monthly_used_bytes = quota_hdrs.monthly_used_bytes;
                }
                if parsed.tenant_monthly_quota_bytes.is_none() {
                    parsed.tenant_monthly_quota_bytes = quota_hdrs.monthly_quota_bytes;
                }
                self.write_inner().apply_metrics_status(&parsed);
                if parsed.is_connected {
                    Ok(parsed)
                } else {
                    Ok(ConnectionStatus {
                        is_connected: true,
                        message: "Connected to S3nomi Gateway! S3 credentials verified."
                            .to_string(),
                        spool_used_bytes: parsed.spool_used_bytes,
                        spool_max_bytes: parsed.spool_max_bytes,
                        pending_uploads: parsed.pending_uploads,
                        tenant_used_bytes: parsed.tenant_used_bytes,
                        tenant_quota_bytes: parsed.tenant_quota_bytes,
                        tenant_monthly_used_bytes: parsed.tenant_monthly_used_bytes,
                        tenant_monthly_quota_bytes: parsed.tenant_monthly_quota_bytes,
                    })
                }
            }
            _ => {
                let restricted = ConnectionStatus {
                    is_connected: true,
                    message:
                        "Connected to S3nomi Gateway! S3 credentials verified (metrics telemetry restricted)."
                            .to_string(),
                    spool_used_bytes: None,
                    spool_max_bytes: None,
                    pending_uploads: None,
                    tenant_used_bytes: quota_hdrs.used_bytes,
                    tenant_quota_bytes: quota_hdrs.quota_bytes,
                    tenant_monthly_used_bytes: quota_hdrs.monthly_used_bytes,
                    tenant_monthly_quota_bytes: quota_hdrs.monthly_quota_bytes,
                };
                self.write_inner().apply_metrics_status(&restricted);
                Ok(restricted)
            }
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_fast_mode(&self) -> bool {
        self.read_inner().fast_mode
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_fast_mode(&self, enabled: bool) {
        self.write_inner().fast_mode = enabled;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_spawned_server(&self) -> Option<LocalServerInfo> {
        self.read_inner().spawned_server.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_spawned_server(&self, server: Option<LocalServerInfo>) {
        let prev = {
            let mut inner = self.write_inner();
            let prev = inner.spawned_server.take();
            if server.is_some() && !inner.server_quota_synced {
                inner.total_quota_bytes = 20 * 1024 * 1024 * 1024; // 20 GiB (--quota-gb 20 in start_local_s3nomi_gateway)
            }
            inner.spawned_server = server.clone();
            prev
        };
        if let Some(prev) = prev {
            match &server {
                Some(next) => {
                    if prev.port != next.port {
                        let _ = shutdown_and_cleanup_local_server(prev.port, prev.pid);
                    } else if prev.pid > 0 && prev.pid != next.pid {
                        let _ = stop_local_s3nomi_gateway(prev.pid);
                    }
                }
                None => {
                    let _ = shutdown_and_cleanup_local_server(prev.port, prev.pid);
                }
            }
        }
    }

    /// Gracefully stops the session's spawned local `s3nomi` daemon while preserving its
    /// Fjall database (`s3nomi.db`), `spool/`, and `credentials.env` across restarts (`29.9`, `29.68`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn stop_spawned_server(&self) -> bool {
        let srv = self.write_inner().spawned_server.take();
        if let Some(mut srv) = srv {
            let stopped = stop_local_server_preserving_data(srv.port, srv.pid).unwrap_or(false);
            srv.zeroize();
            stopped
        } else {
            false
        }
    }

    /// Explicitly stops the session's spawned local server AND permanently deletes its temporary
    /// `s3nomi_srv_{port}` directory (`s3nomi.db` and `spool/`). Used only for explicit sandbox resets
    /// and test suite teardown (`29.9`).
    #[flutter_rust_bridge::frb(sync)]
    pub fn shutdown_and_cleanup_server(&self) -> bool {
        let srv = self.write_inner().spawned_server.take();
        if let Some(mut srv) = srv {
            let cleaned = shutdown_and_cleanup_local_server(srv.port, srv.pid).unwrap_or(false);
            srv.zeroize();
            cleaned
        } else {
            false
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_theme_mode(&self) -> AppThemeMode {
        self.read_inner().theme_mode
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_theme_mode(&self, mode: AppThemeMode) {
        self.write_inner().theme_mode = mode;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_color_preset(&self) -> AppColorPreset {
        self.read_inner().color_preset
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_color_preset(&self, preset: AppColorPreset) {
        self.write_inner().color_preset = preset;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_screen_layout_preference(&self) -> AppScreenLayoutPreference {
        self.read_inner().screen_layout_pref
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_screen_layout_preference(&self, pref: AppScreenLayoutPreference) {
        self.write_inner().screen_layout_pref = pref;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn resolve_screen_layout(&self, width_dp: f64) -> AppScreenMode {
        match self.read_inner().screen_layout_pref {
            AppScreenLayoutPreference::DesktopTablet => AppScreenMode::DesktopTablet,
            AppScreenLayoutPreference::CompactMobile => AppScreenMode::CompactMobile,
            AppScreenLayoutPreference::Auto => resolve_screen_mode(width_dp),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_design_system(&self) -> AppDesignSystem {
        self.read_inner().design_system
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_design_system(&self, system: AppDesignSystem) {
        self.write_inner().design_system = system;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn active_design_system(&self, os_name: String) -> AppDesignSystem {
        resolve_design_system(self.read_inner().design_system, os_name)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_config(&self) -> ConnectionConfig {
        self.read_inner().config.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn update_config(&self, mut config: ConnectionConfig) {
        let http_client = S3HttpClient::new(
            config.endpoint.clone(),
            config.access_key.clone(),
            config.secret_key.clone(),
        );
        let mut inner = self.write_inner();
        let endpoint_changed = config.endpoint.trim().trim_end_matches('/')
            != inner.config.endpoint.trim().trim_end_matches('/');
        let tenant_changed = config.tenant.trim() != inner.config.tenant.trim();
        let access_key_changed = config.access_key.trim() != inner.config.access_key.trim();
        let secret_key_changed = config.secret_key.trim() != inner.config.secret_key.trim();
        let context_changed = endpoint_changed || tenant_changed || access_key_changed;
        let creds_or_tenant_changed = context_changed || secret_key_changed;
        let new_pass_trimmed = config.passphrase.trim();
        let derived_key = if !new_pass_trimmed.is_empty() {
            if config.passphrase == inner.config.passphrase
                && !tenant_changed
                && inner.derived_key.is_some()
            {
                inner.derived_key.clone()
            } else {
                None
            }
        } else if !creds_or_tenant_changed && inner.config.passphrase.trim().is_empty() {
            inner.derived_key.clone()
        } else {
            None
        };
        let trimmed_bucket = config.bucket.trim().to_string();

        if context_changed {
            inner.buckets.clear();
            inner.bucket_objects.clear();
            inner.objects.clear();
            inner.deleted_buckets.clear();
            inner.overwritten_datamaps.clear();
            inner.unverified_listed_pending.clear();
            inner.unverified_pre_metrics_bytes.clear();
            inner.pending_pre_metrics_bytes.clear();
            inner.sync_seen_keys = None;
            inner.sync_bucket.clear();
            inner.server_quota_synced = false;
            inner.total_quota_bytes = if inner.spawned_server_matches_endpoint(&config.endpoint) {
                20 * 1024 * 1024 * 1024
            } else {
                100 * 1024 * 1024 * 1024
            };
            inner.tenant_used_bytes = None;
            inner.monthly_used_bytes = None;
            inner.monthly_quota_bytes = None;
            inner.pending_uploads = None;
            inner.spool_used_bytes = None;
            inner.spool_max_bytes = None;

            if !trimmed_bucket.is_empty() && validate_bucket_name(&trimmed_bucket).is_ok() {
                inner.buckets.push(trimmed_bucket.clone());
                inner.current_bucket = trimmed_bucket.clone();
                config.bucket = trimmed_bucket;
            } else if trimmed_bucket.is_empty() {
                inner.current_bucket.clear();
                config.bucket.clear();
            } else {
                inner.current_bucket.clear();
                config.bucket = trimmed_bucket;
            }
        } else if !trimmed_bucket.is_empty() && validate_bucket_name(&trimmed_bucket).is_ok() {
            inner.deleted_buckets.remove(&trimmed_bucket);
            if !inner.buckets.contains(&trimmed_bucket) {
                inner.buckets.push(trimmed_bucket.clone());
            }
            inner.switch_active_bucket(trimmed_bucket.clone());
            config.bucket = trimmed_bucket;
        } else if trimmed_bucket.is_empty() {
            config.bucket = inner.current_bucket.clone();
        } else {
            config.bucket = trimmed_bucket;
        }

        if context_changed || secret_key_changed || derived_key.is_none() {
            inner.clear_verified_vault_cache();
        }
        if context_changed || secret_key_changed {
            inner.vault_canary_guard_enabled = false;
        }
        inner.derived_key = derived_key;
        inner.http_client = http_client;
        inner.explicitly_cancelled = false;
        inner.config = config;
        if context_changed
            || secret_key_changed
            || !is_endpoint_secure(&inner.config.endpoint)
            || !inner.http_client.is_configured()
            || !inner.has_vault_key_configured()
        {
            inner.gateway_session_active = is_endpoint_secure(&inner.config.endpoint)
                && inner.http_client.is_configured()
                && inner.has_vault_key_configured()
                && !context_changed
                && !secret_key_changed;
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_buckets(&self) -> Vec<String> {
        self.read_inner().buckets.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn current_bucket(&self) -> String {
        self.read_inner().current_bucket.clone()
    }

    pub fn add_bucket(&self, name: String) -> Result<bool, S3nomiError> {
        let trimmed = name.trim().to_string();
        validate_bucket_name(&trimmed)?;
        let mut inner = self.write_inner();
        if inner.buckets.contains(&trimmed) {
            Ok(false)
        } else {
            // s3nomi provisions buckets lazily on the first object write (PutObject);
            // PUT /{bucket} (CreateBucket) is not supported and returns 501 NotImplemented.
            inner.deleted_buckets.remove(&trimmed);
            inner.buckets.push(trimmed.clone());
            inner.switch_active_bucket(trimmed);
            Ok(true)
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn select_bucket(&self, name: String) -> bool {
        let trimmed = name.trim().to_string();
        let mut inner = self.write_inner();
        if inner.buckets.contains(&trimmed) {
            inner.switch_active_bucket(trimmed);
            true
        } else {
            false
        }
    }

    pub fn delete_bucket(&self, name: String) -> Result<bool, S3nomiError> {
        let trimmed = name.trim();
        let (http_client, local_keys) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            if inner.buckets.len() <= 1 || !inner.buckets.iter().any(|b| b == trimmed) {
                return Ok(false);
            }
            let local_keys: Vec<String> = if inner.current_bucket == trimmed {
                inner.objects.iter().map(|o| o.key.clone()).collect()
            } else {
                inner
                    .bucket_objects
                    .get(trimmed)
                    .map(|objs| objs.iter().map(|o| o.key.clone()).collect())
                    .unwrap_or_default()
            };
            (http_client, local_keys)
        };
        http_client.delete_all_objects_in_bucket(trimmed, &local_keys)?;
        let mut inner = self.write_inner();
        if inner.buckets.len() <= 1 {
            return Ok(false);
        }
        if let Some(pos) = inner.buckets.iter().position(|b| b == trimmed) {
            let unverified_in_bucket: Vec<String> = inner
                .unverified_listed_pending
                .iter()
                .filter(|(b, _)| b == trimmed)
                .map(|(_, k)| k.clone())
                .collect();
            inner.promote_unverified_pending_keys(
                trimmed,
                unverified_in_bucket.iter().map(String::as_str),
            );
            let before_local = inner.local_multi_bucket_used_bytes();
            let before_pending = inner.local_counted_pending_uploads();
            inner.deleted_buckets.insert(trimmed.to_string());
            inner.verified_vault_buckets.remove(trimmed);
            inner.buckets.remove(pos);
            inner.bucket_objects.remove(trimmed);
            inner.overwritten_datamaps.retain(|(b, _), _| b != trimmed);
            inner
                .unverified_listed_pending
                .retain(|(b, _)| b != trimmed);
            inner
                .unverified_pre_metrics_bytes
                .retain(|(b, _), _| b != trimmed);
            inner
                .pending_pre_metrics_bytes
                .retain(|(b, _), _| b != trimmed);
            if inner.sync_seen_keys.is_some() && inner.sync_bucket == trimmed {
                inner.sync_bucket = "\0".to_string();
            }
            if inner.current_bucket == trimmed {
                inner.objects.clear();
                let next_bucket = inner.buckets.first().cloned().unwrap_or_default();
                inner.current_bucket.clear();
                inner.switch_active_bucket(next_bucket);
            }
            let after_local = inner.local_multi_bucket_used_bytes();
            let after_pending = inner.local_counted_pending_uploads();
            inner.adjust_local_quota_delta(before_local, after_local);
            inner.adjust_local_pending_delta(before_pending, after_pending);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_list_objects")]
    pub fn list_objects(&self) -> Vec<ObjectMetadata> {
        self.list_objects_in_bucket(None)
    }

    #[flutter_rust_bridge::frb(sync, name = "list_objects")]
    pub fn list_objects_in_bucket(&self, bucket: Option<String>) -> Vec<ObjectMetadata> {
        let inner = self.read_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        inner
            .objects_in_bucket(&target_bucket)
            .map(|objs| {
                objs.iter()
                    .filter(|o| !is_vault_canary_key(&o.key))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_add_object")]
    pub fn add_object(&self, item: ObjectMetadata) {
        self.add_object_in_bucket(item, None);
    }

    #[flutter_rust_bridge::frb(sync, name = "add_object")]
    pub fn add_object_in_bucket(&self, item: ObjectMetadata, bucket: Option<String>) {
        self.add_objects_batch_in_bucket(vec![item], bucket);
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_add_objects_batch")]
    pub fn add_objects_batch(&self, items: Vec<ObjectMetadata>) {
        self.add_objects_batch_in_bucket(items, None);
    }

    #[flutter_rust_bridge::frb(sync, name = "add_objects_batch")]
    pub fn add_objects_batch_in_bucket(&self, items: Vec<ObjectMetadata>, bucket: Option<String>) {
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
            return;
        }
        let mut inner = self.write_inner();
        let target_bucket = inner.resolve_target_bucket(bucket);
        if inner.deleted_buckets.contains(&target_bucket)
            || (inner.current_bucket != target_bucket
                && (target_bucket.is_empty() || validate_bucket_name(&target_bucket).is_err()))
        {
            return;
        }
        inner.promote_unverified_pending_keys(
            &target_bucket,
            normalized_items.iter().map(|i| i.key.as_str()),
        );
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_counted_pending_uploads();
        let mut cleared_overwritten: Vec<String> = Vec::new();
        let mut recorded_overwritten: Vec<(String, String)> = Vec::new();
        let mut added_keys: Vec<String> = Vec::with_capacity(normalized_items.len());
        {
            let Some(target_objects) = inner.objects_in_bucket_mut(&target_bucket) else {
                return;
            };
            let mut index: std::collections::HashMap<String, usize> = target_objects
                .iter()
                .enumerate()
                .map(|(i, o)| (o.key.clone(), i))
                .collect();
            for item in normalized_items {
                let item_key = item.key.clone();
                let item_committed = Self::is_committed_datamap(&item.data_map);
                let mut prev_committed_dm = None;
                if let Some(&idx) = index.get(&item_key) {
                    if Self::is_committed_datamap(&target_objects[idx].data_map) {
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
        for key in cleared_overwritten {
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), key));
        }
        for (key, old_dm) in recorded_overwritten {
            inner
                .overwritten_datamaps
                .insert((target_bucket.clone(), key), old_dm);
        }
        for key in &added_keys {
            inner
                .unverified_listed_pending
                .remove(&(target_bucket.clone(), key.clone()));
            inner
                .unverified_pre_metrics_bytes
                .remove(&(target_bucket.clone(), key.clone()));
            inner
                .pending_pre_metrics_bytes
                .remove(&(target_bucket.clone(), key.clone()));
        }
        if inner.sync_bucket == target_bucket {
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                for key in added_keys {
                    seen.insert(key);
                }
            }
        }
        let after_local = inner.local_multi_bucket_used_bytes();
        let after_pending = inner.local_counted_pending_uploads();
        inner.adjust_local_quota_delta(before_local, after_local);
        inner.adjust_local_pending_delta(before_pending, after_pending);
    }

    #[flutter_rust_bridge::frb(ignore, name = "_rust_remove_object")]
    pub fn remove_object(&self, key: String) -> Result<bool, S3nomiError> {
        self.remove_object_in_bucket(key, None)
    }

    #[flutter_rust_bridge::frb(name = "remove_object")]
    pub fn remove_object_in_bucket(
        &self,
        key: String,
        bucket: Option<String>,
    ) -> Result<bool, S3nomiError> {
        let clean_key = normalize_object_key(&key).to_string();
        if is_vault_canary_key(&clean_key) {
            return Err(S3nomiError::invalid_object_key(format!(
                "Object key '{VAULT_CANARY_OBJECT_KEY}' is reserved for S3nomi vault key verification"
            )));
        }
        let (http_client, target_bucket) = {
            let inner = self.read_inner();
            let http_client = inner.require_http_client()?;
            let target_bucket = inner.resolve_target_bucket(bucket);
            let exists = inner
                .objects_in_bucket(&target_bucket)
                .map(|objs| objs.iter().any(|o| o.key == clean_key))
                .unwrap_or(false);
            if is_empty_or_slash_only_key(&clean_key) || !exists {
                return Ok(false);
            }
            (http_client, target_bucket)
        };
        http_client.delete_object(&target_bucket, &clean_key)?;
        let mut inner = self.write_inner();
        if inner
            .objects_in_bucket(&target_bucket)
            .is_some_and(|objs| objs.iter().any(|o| o.key == clean_key))
        {
            inner.promote_unverified_pending_keys(
                &target_bucket,
                std::iter::once(clean_key.as_str()),
            );
        }
        let before_local = inner.local_multi_bucket_used_bytes();
        let before_pending = inner.local_counted_pending_uploads();
        let removed_opt = if inner.current_bucket == target_bucket {
            if let Some(pos) = inner.objects.iter().position(|o| o.key == clean_key) {
                let removed = inner.objects.remove(pos);
                inner
                    .overwritten_datamaps
                    .remove(&(target_bucket.clone(), clean_key.clone()));
                if inner.sync_bucket == target_bucket {
                    if let Some(seen) = inner.sync_seen_keys.as_mut() {
                        seen.remove(&clean_key);
                    }
                }
                Some(removed)
            } else {
                None
            }
        } else if let Some(pos) = inner
            .bucket_objects
            .get(&target_bucket)
            .and_then(|objs| objs.iter().position(|o| o.key == clean_key))
        {
            let removed = inner
                .bucket_objects
                .get_mut(&target_bucket)
                .map(|objs| objs.remove(pos));
            inner
                .overwritten_datamaps
                .remove(&(target_bucket.clone(), clean_key.clone()));
            if inner.sync_bucket == target_bucket {
                if let Some(seen) = inner.sync_seen_keys.as_mut() {
                    seen.remove(&clean_key);
                }
            }
            removed
        } else {
            None
        };

        if removed_opt.is_some() {
            inner
                .unverified_listed_pending
                .remove(&(target_bucket.clone(), clean_key.clone()));
            inner
                .unverified_pre_metrics_bytes
                .remove(&(target_bucket.clone(), clean_key.clone()));
            inner
                .pending_pre_metrics_bytes
                .remove(&(target_bucket, clean_key));
            let after_local = inner.local_multi_bucket_used_bytes();
            let after_pending = inner.local_counted_pending_uploads();
            inner.adjust_local_quota_delta(before_local, after_local);
            inner.adjust_local_pending_delta(before_pending, after_pending);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[flutter_rust_bridge::frb(ignore)]
    pub fn remove_object_by_key(&self, key: String) -> Result<bool, S3nomiError> {
        self.remove_object(key)
    }

    /// Convenience wrapper (not exposed over FFI) running `fetch_gateway_metadata`,
    /// `apply_gateway_snapshot`, and paged object streaming via `for_each_gateway_object_page`
    /// without buffering the entire bucket catalog into a single `Vec`.
    #[flutter_rust_bridge::frb(ignore)]
    pub fn sync_from_gateway(&self) -> Result<usize, S3nomiError> {
        let meta = self.fetch_gateway_metadata()?;
        self.apply_gateway_snapshot(meta);
        if !self.current_bucket().trim().is_empty() {
            let source = self.object_stream_source();
            self.begin_object_sync();
            let res = for_each_gateway_object_page(&source, |page| {
                self.apply_object_page(page);
                Ok(())
            });
            self.finish_object_sync(res.is_ok());
            res?;
        }
        Ok(self.read_inner().objects.len())
    }

    /// Local-state phase of a gateway sync; fast, so the write lock is held briefly.
    /// Returns the resulting number of known objects.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_gateway_snapshot(&self, snapshot: GatewaySnapshot) -> usize {
        {
            let mut inner = self.write_inner();
            for b in snapshot.buckets {
                let b = b.trim().to_string();
                if !b.is_empty()
                    && validate_bucket_name(&b).is_ok()
                    && !inner.deleted_buckets.contains(&b)
                    && !inner.buckets.contains(&b)
                {
                    inner.buckets.push(b);
                }
            }
            if inner.current_bucket.is_empty() {
                if let Some(first) = inner.buckets.first().cloned() {
                    inner.switch_active_bucket(first);
                }
            }

            if let Some(quota) = snapshot.tenant_quota_bytes {
                if quota > 0 {
                    inner.total_quota_bytes = quota;
                    inner.server_quota_synced = true;
                }
            }
            if snapshot.tenant_used_bytes.is_some() || snapshot.tenant_monthly_used_bytes.is_some()
            {
                if snapshot.objects_listed {
                    inner.mark_existing_objects_pre_metrics();
                } else {
                    inner.stage_existing_objects_pre_metrics();
                }
            } else if snapshot.objects_listed && !inner.pending_pre_metrics_bytes.is_empty() {
                inner.unverified_pre_metrics_bytes =
                    std::mem::take(&mut inner.pending_pre_metrics_bytes);
            }
            if let Some(used) = snapshot.tenant_used_bytes {
                inner.tenant_used_bytes = Some(used);
            }
            if let Some(monthly_used) = snapshot.tenant_monthly_used_bytes {
                inner.monthly_used_bytes = Some(monthly_used);
            }
            if let Some(monthly_quota) = snapshot.tenant_monthly_quota_bytes {
                inner.monthly_quota_bytes = Some(monthly_quota);
            }
            if let Some(pending) = snapshot.pending_uploads {
                inner.pending_uploads = Some(pending);
            }
            if let Some(spool_used) = snapshot.spool_used_bytes {
                inner.spool_used_bytes = Some(spool_used);
            }
            if let Some(spool_max) = snapshot.spool_max_bytes {
                inner.spool_max_bytes = Some(spool_max);
            }

            let normalized_objects: Vec<ObjectMetadata> = snapshot
                .objects
                .into_iter()
                .filter_map(|mut rec| {
                    rec.key = validate_and_normalize_object_key(&rec.key).ok()?;
                    if is_vault_canary_key(&rec.key) {
                        None
                    } else {
                        Some(rec)
                    }
                })
                .collect();

            // Only prune when the remote listing was fully and successfully retrieved;
            // a failed/skipped listing must never wipe local state.
            if snapshot.objects_listed {
                let remote_keys: std::collections::HashSet<&str> =
                    normalized_objects.iter().map(|o| o.key.as_str()).collect();
                let active_bucket = inner.current_bucket.clone();
                if snapshot.pending_uploads.is_none() {
                    let pruned_unverified_keys: Vec<String> = inner
                        .objects
                        .iter()
                        .filter(|o| {
                            !remote_keys.contains(o.key.as_str())
                                && !inner
                                    .unverified_pre_metrics_bytes
                                    .contains_key(&(active_bucket.clone(), o.key.clone()))
                        })
                        .map(|o| o.key.clone())
                        .collect();
                    inner.promote_unverified_pending_keys(
                        &active_bucket,
                        pruned_unverified_keys.iter().map(String::as_str),
                    );
                }
                let before_local = inner.local_multi_bucket_used_bytes();
                let before_pending = inner.local_counted_pending_uploads();
                let mut unverified_pruned_bytes = 0u64;
                for o in &inner.objects {
                    if !remote_keys.contains(o.key.as_str()) {
                        if let Some(&pre_bytes) = inner
                            .unverified_pre_metrics_bytes
                            .get(&(active_bucket.clone(), o.key.clone()))
                        {
                            unverified_pruned_bytes =
                                unverified_pruned_bytes.saturating_add(pre_bytes);
                        }
                    }
                }
                inner
                    .objects
                    .retain(|o| remote_keys.contains(o.key.as_str()));
                inner
                    .overwritten_datamaps
                    .retain(|(b, k), _| b != &active_bucket || remote_keys.contains(k.as_str()));
                inner
                    .unverified_listed_pending
                    .retain(|(b, k)| b != &active_bucket || remote_keys.contains(k.as_str()));
                inner
                    .unverified_pre_metrics_bytes
                    .retain(|(b, k), _| b != &active_bucket || remote_keys.contains(k.as_str()));
                let after_local = inner.local_multi_bucket_used_bytes();
                let after_pending = inner.local_counted_pending_uploads();
                inner.adjust_local_quota_delta(
                    before_local.saturating_sub(unverified_pruned_bytes),
                    after_local,
                );
                if snapshot.pending_uploads.is_none() {
                    inner.adjust_local_pending_delta(before_pending, after_pending);
                }
            }

            let active_bucket = inner.current_bucket.clone();
            let before_upsert_pending = inner.local_counted_pending_uploads();
            let mut resolved_unverified_count = 0u64;
            for mut rec in normalized_objects {
                let mut prev_committed = None;
                let now_committed;
                let was_new;
                let rec_key = rec.key.clone();
                let had_pre_metrics = inner
                    .unverified_pre_metrics_bytes
                    .remove(&(active_bucket.clone(), rec_key.clone()))
                    .is_some();
                let mut size_delta: Option<(u64, u64)> = None;
                if let Some(existing) = inner.objects.iter_mut().find(|o| o.key == rec.key) {
                    was_new = false;
                    let prev_size_bytes = existing.size_bytes;
                    if Self::is_committed_datamap(&existing.data_map) {
                        prev_committed = Some((existing.size_bytes, existing.data_map.clone()));
                    }
                    if Self::is_committed_datamap(&rec.data_map) {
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
                    existing.size_bytes = rec.size_bytes;
                    if rec.last_modified_epoch_ms > 0 || size_changed {
                        existing.last_modified_epoch_ms = rec.last_modified_epoch_ms;
                    }
                    if !had_pre_metrics && size_changed {
                        size_delta = Some((prev_size_bytes, rec.size_bytes));
                    }
                    now_committed = Self::is_committed_datamap(&existing.data_map);
                } else {
                    was_new = true;
                    if rec.data_map.is_empty() {
                        rec.data_map = SPOOLED_DATAMAP.to_string();
                    }
                    now_committed = Self::is_committed_datamap(&rec.data_map);
                    inner.objects.push(rec);
                }
                if let Some((before_sz, after_sz)) = size_delta {
                    inner.adjust_local_quota_delta(before_sz, after_sz);
                }
                if inner.sync_bucket == active_bucket {
                    if let Some(seen) = inner.sync_seen_keys.as_mut() {
                        seen.insert(rec_key.clone());
                    }
                }
                if now_committed {
                    inner
                        .overwritten_datamaps
                        .remove(&(active_bucket.clone(), rec_key.clone()));
                    if inner
                        .unverified_listed_pending
                        .remove(&(active_bucket.clone(), rec_key))
                    {
                        resolved_unverified_count += 1;
                    }
                } else {
                    if was_new || prev_committed.is_some() {
                        inner
                            .unverified_listed_pending
                            .insert((active_bucket.clone(), rec_key.clone()));
                    }
                    if let Some((_, old_dm)) = prev_committed {
                        inner
                            .overwritten_datamaps
                            .insert((active_bucket.clone(), rec_key), old_dm);
                    }
                }
            }
            let after_upsert_pending = inner.local_counted_pending_uploads();
            if snapshot.pending_uploads.is_none() {
                inner.adjust_local_pending_delta(before_upsert_pending, after_upsert_pending);
                inner.reconcile_resolved_unverified_pending(
                    before_upsert_pending,
                    after_upsert_pending,
                    resolved_unverified_count,
                );
            }
            if snapshot.objects_listed {
                inner.unverified_pre_metrics_bytes.clear();
                inner.pending_pre_metrics_bytes.clear();
            }
        }

        self.apply_datamap_updates(snapshot.datamap_updates);

        self.read_inner().objects.len()
    }

    /// Network phase for gateway metadata (`list_buckets` and `/metrics` only).
    /// Pair with `stream_gateway_objects` for paginated object listing and
    /// `fetch_pending_datamaps` for datamap resolution.
    pub fn fetch_gateway_metadata(&self) -> Result<GatewaySnapshot, S3nomiError> {
        let (http_client, token, tenant) = {
            let inner = self.read_inner();
            (
                inner.require_http_client()?,
                inner.effective_metrics_token(),
                inner.config.tenant.clone(),
            )
        };
        let (buckets, quota_hdrs) = http_client.list_buckets_with_quota()?;
        let effective_tenant = S3nomiSessionInner::resolve_and_verify_gateway_tenant(
            &tenant,
            quota_hdrs.tenant_id.as_deref(),
        )?;
        if !effective_tenant.is_empty() {
            self.write_inner()
                .apply_resolved_gateway_tenant(&effective_tenant);
        }
        let mut snapshot = GatewaySnapshot {
            buckets,
            objects: Vec::new(),
            objects_listed: false,
            datamap_updates: Vec::new(),
            tenant_used_bytes: quota_hdrs.used_bytes,
            tenant_quota_bytes: quota_hdrs.quota_bytes,
            tenant_monthly_used_bytes: quota_hdrs.monthly_used_bytes,
            tenant_monthly_quota_bytes: quota_hdrs.monthly_quota_bytes,
            ..GatewaySnapshot::default()
        };
        if let Ok((200, body)) = http_client.fetch_metrics(token.as_deref().map(String::as_str)) {
            let parsed = parse_metrics_response_for_tenant(200, &body, &effective_tenant);
            if parsed.tenant_used_bytes.is_some() {
                snapshot.tenant_used_bytes = parsed.tenant_used_bytes;
            }
            if parsed.tenant_quota_bytes.is_some() {
                snapshot.tenant_quota_bytes = parsed.tenant_quota_bytes;
            }
            if parsed.tenant_monthly_used_bytes.is_some() {
                snapshot.tenant_monthly_used_bytes = parsed.tenant_monthly_used_bytes;
            }
            if parsed.tenant_monthly_quota_bytes.is_some() {
                snapshot.tenant_monthly_quota_bytes = parsed.tenant_monthly_quota_bytes;
            }
            snapshot.pending_uploads = parsed.pending_uploads;
            snapshot.spool_used_bytes = parsed.spool_used_bytes;
            snapshot.spool_max_bytes = parsed.spool_max_bytes;
        }
        Ok(snapshot)
    }

    /// Snapshot of what is needed to stream the current bucket's listing. Returned as an
    /// opaque handle so `secret_key` stays in Rust memory while releasing the session lock.
    #[flutter_rust_bridge::frb(sync)]
    pub fn object_stream_source(&self) -> GatewayListSource {
        let inner = self.read_inner();
        GatewayListSource::new(
            inner.config.endpoint.clone(),
            inner.config.access_key.clone(),
            inner.config.secret_key.clone(),
            inner.current_bucket.clone(),
        )
    }

    /// Starts a streamed object sync: resets the set of keys seen remotely.
    #[flutter_rust_bridge::frb(sync)]
    pub fn begin_object_sync(&self) {
        let mut inner = self.write_inner();
        if !inner.pending_pre_metrics_bytes.is_empty() {
            inner.unverified_pre_metrics_bytes =
                std::mem::take(&mut inner.pending_pre_metrics_bytes);
        }
        inner.sync_seen_keys = Some(std::collections::HashSet::new());
        inner.sync_bucket = inner.current_bucket.clone();
    }

    /// Merges one streamed page of remote objects into local state.
    #[flutter_rust_bridge::frb(sync)]
    pub fn apply_object_page(&self, page: Vec<ObjectMetadata>) -> usize {
        let mut inner = self.write_inner();
        if inner.sync_seen_keys.is_some() && inner.sync_bucket != inner.current_bucket {
            return inner.objects.len();
        }
        let before_pending = inner.local_counted_pending_uploads();
        let mut resolved_unverified_count = 0u64;
        let mut index: std::collections::HashMap<String, usize> = inner
            .objects
            .iter()
            .enumerate()
            .map(|(i, o)| (o.key.clone(), i))
            .collect();
        for mut rec in page {
            let Ok(clean_key) = validate_and_normalize_object_key(&rec.key) else {
                continue;
            };
            if is_vault_canary_key(&clean_key) {
                continue;
            }
            rec.key = clean_key;
            if let Some(seen) = inner.sync_seen_keys.as_mut() {
                seen.insert(rec.key.clone());
            }
            if let Some(&i) = index.get(&rec.key) {
                let active_bucket = inner.current_bucket.clone();
                let rec_key = rec.key.clone();
                let had_pre_metrics = inner
                    .unverified_pre_metrics_bytes
                    .remove(&(active_bucket.clone(), rec_key.clone()))
                    .is_some();
                let prev_size_bytes = inner.objects[i].size_bytes;
                let prev_committed = if Self::is_committed_datamap(&inner.objects[i].data_map) {
                    Some((prev_size_bytes, inner.objects[i].data_map.clone()))
                } else {
                    None
                };
                let existing = &mut inner.objects[i];
                if Self::is_committed_datamap(&rec.data_map) {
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
                let now_committed = Self::is_committed_datamap(&existing.data_map);
                if !had_pre_metrics && size_changed {
                    inner.adjust_local_quota_delta(prev_size_bytes, new_size_bytes);
                }
                if now_committed {
                    inner
                        .overwritten_datamaps
                        .remove(&(active_bucket.clone(), rec_key.clone()));
                    if inner
                        .unverified_listed_pending
                        .remove(&(active_bucket, rec_key))
                    {
                        resolved_unverified_count += 1;
                    }
                } else {
                    if prev_committed.is_some() {
                        inner
                            .unverified_listed_pending
                            .insert((active_bucket.clone(), rec_key.clone()));
                    }
                    if let Some((_, old_dm)) = prev_committed {
                        inner
                            .overwritten_datamaps
                            .insert((active_bucket, rec_key), old_dm);
                    }
                }
            } else {
                let active_bucket = inner.current_bucket.clone();
                let rec_key = rec.key.clone();
                inner
                    .unverified_pre_metrics_bytes
                    .remove(&(active_bucket.clone(), rec_key.clone()));
                if rec.data_map.is_empty() {
                    rec.data_map = SPOOLED_DATAMAP.to_string();
                }
                if Self::is_committed_datamap(&rec.data_map) {
                    inner
                        .overwritten_datamaps
                        .remove(&(active_bucket.clone(), rec_key.clone()));
                    inner
                        .unverified_listed_pending
                        .remove(&(active_bucket, rec_key));
                } else {
                    inner
                        .unverified_listed_pending
                        .insert((active_bucket, rec_key));
                }
                index.insert(rec.key.clone(), inner.objects.len());
                inner.objects.push(rec);
            }
        }
        let after_pending = inner.local_counted_pending_uploads();
        inner.adjust_local_pending_delta(before_pending, after_pending);
        inner.reconcile_resolved_unverified_pending(
            before_pending,
            after_pending,
            resolved_unverified_count,
        );
        inner.objects.len()
    }

    /// Ends a streamed object sync. Prunes local objects absent from the remote
    /// listing only when `complete` is true (i.e. the stream finished without error).
    #[flutter_rust_bridge::frb(sync)]
    pub fn finish_object_sync(&self, complete: bool) -> usize {
        let mut inner = self.write_inner();
        let sync_bucket = std::mem::take(&mut inner.sync_bucket);
        if let Some(seen) = inner.sync_seen_keys.take() {
            // Never prune if the active bucket changed mid-sync.
            if complete && sync_bucket == inner.current_bucket {
                let pruned_unverified_keys: Vec<String> = inner
                    .objects
                    .iter()
                    .filter(|o| {
                        !seen.contains(&o.key)
                            && !inner
                                .unverified_pre_metrics_bytes
                                .contains_key(&(sync_bucket.clone(), o.key.clone()))
                    })
                    .map(|o| o.key.clone())
                    .collect();
                inner.promote_unverified_pending_keys(
                    &sync_bucket,
                    pruned_unverified_keys.iter().map(String::as_str),
                );
                let before_local = inner.local_multi_bucket_used_bytes();
                let before_pending = inner.local_counted_pending_uploads();
                let mut unverified_pruned_bytes = 0u64;
                for o in &inner.objects {
                    if !seen.contains(&o.key) {
                        if let Some(&pre_bytes) = inner
                            .unverified_pre_metrics_bytes
                            .get(&(sync_bucket.clone(), o.key.clone()))
                        {
                            unverified_pruned_bytes =
                                unverified_pruned_bytes.saturating_add(pre_bytes);
                        }
                    }
                }
                inner.objects.retain(|o| seen.contains(&o.key));
                inner
                    .overwritten_datamaps
                    .retain(|(b, k), _| b != &sync_bucket || seen.contains(k));
                inner
                    .unverified_listed_pending
                    .retain(|(b, k)| b != &sync_bucket || seen.contains(k));
                inner
                    .unverified_pre_metrics_bytes
                    .retain(|(b, k), _| b != &sync_bucket || seen.contains(k));
                let after_local = inner.local_multi_bucket_used_bytes();
                let after_pending = inner.local_counted_pending_uploads();
                inner.adjust_local_quota_delta(
                    before_local.saturating_sub(unverified_pruned_bytes),
                    after_local,
                );
                inner.adjust_local_pending_delta(before_pending, after_pending);
                inner.unverified_pre_metrics_bytes.clear();
            }
        }
        inner.objects.len()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_quota_info(&self) -> StorageQuotaInfo {
        let inner = self.read_inner();
        let local_used = inner.local_multi_bucket_used_bytes();
        let total_used = inner
            .tenant_used_bytes
            .map(|u| u.max(local_used))
            .unwrap_or(local_used);
        let local_pending = inner.local_multi_bucket_pending_uploads();
        let local_counted_pending = inner.local_counted_pending_uploads();
        let total_pending = inner
            .pending_uploads
            .map(|p| p.max(local_counted_pending))
            .unwrap_or(local_pending);
        calculate_tenant_quota(
            total_used,
            inner.total_quota_bytes,
            inner.monthly_used_bytes.unwrap_or(0),
            inner.monthly_quota_bytes.unwrap_or(0),
            total_pending,
        )
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_folders_and_files(&self, prefix: String) -> S3FolderListing {
        let clean_prefix = normalize_listing_prefix(&prefix);

        let mut subfolders_set = std::collections::BTreeSet::new();
        let mut files = Vec::new();

        {
            let inner = self.read_inner();
            for obj in &inner.objects {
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
                        let full_subfolder = format!("{}{}", clean_prefix, folder_name);
                        subfolders_set.insert(full_subfolder);
                    } else {
                        files.push(obj.clone());
                    }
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
}
