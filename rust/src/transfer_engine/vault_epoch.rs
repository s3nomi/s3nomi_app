//! Multi-device `.s3nomi-vault-epoch.v3` anti-rollback state, `x-amz-meta-s3n-bind` verification
//! gate, and Out-of-Band 1-chunk Autonomi `Verify-on-Commit` coordinator helpers (`38.1`).

use crate::api::client::session::S3nomiSession;
use crate::crypto_v3::{
    build_vault_epoch_v3, merge_and_bump_vault_epoch, open_vault_epoch_v3,
    verify_object_path_bind_tag_ct, verify_vault_epoch_not_regressed, ENVELOPE_HEADER_LEN,
    MAX_VAULT_EPOCH_PLAINTEXT_BYTES,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    is_reserved_vault_sentinel_key, normalize_bucket_name, normalize_object_key,
    privacy_proxy_read_for_endpoint, VAULT_EPOCH_OBJECT_KEY,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, OnceLock};
use zeroize::{Zeroize, Zeroizing};

/// Out-of-band 1-chunk Autonomi `Verify-on-Commit` disposition (`38.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultCommitDisposition {
    #[default]
    SpooledPendingCommit,
    VerifiedViaOutOfBandP2p,
    SkippedPrivacyProxyActive,
    CommittedUnverifiedNoUdp,
}

const MAX_CACHED_OBJECT_BINDS: usize = 50_000;
const MAX_CACHED_COMMIT_DISPOSITIONS: usize = 8_192;
const MAX_VAULT_EPOCH_CAS_RETRIES: usize = 8;

#[derive(Default)]
struct VaultEpochRegistry {
    client_instance_id: String,
    persisted_clocks: BTreeMap<(String, String, String), u64>,
    observed_remote_clocks: BTreeMap<(String, String, String), BTreeMap<String, u64>>,
    object_binds: HashMap<(String, String, String, String), String>,
    last_dispositions: HashMap<(String, String, String, String), VaultCommitDisposition>,
}

fn generate_random_client_instance_id() -> String {
    let mut entropy = [0u8; 16];
    if getrandom::getrandom(&mut entropy).is_err() {
        let now_bytes = crate::utc_time::now_unix_millis().to_le_bytes();
        let stack_addr = (&entropy as *const [u8; 16] as usize).to_le_bytes();
        let mut h = blake3::Hasher::new();
        h.update(b"s3nomi-epoch-fallback-dev-id-v1:");
        h.update(&now_bytes);
        h.update(&stack_addr);
        let out = h.finalize();
        entropy.copy_from_slice(&out.as_bytes()[..16]);
    }
    hex::encode(entropy)
}

fn registry() -> &'static Mutex<VaultEpochRegistry> {
    static REGISTRY: OnceLock<Mutex<VaultEpochRegistry>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        Mutex::new(VaultEpochRegistry {
            client_instance_id: generate_random_client_instance_id(),
            persisted_clocks: BTreeMap::new(),
            observed_remote_clocks: BTreeMap::new(),
            object_binds: HashMap::new(),
            last_dispositions: HashMap::new(),
        })
    })
}

#[inline]
fn normalize_endpoint_scope(endpoint: &str) -> String {
    endpoint.trim().trim_end_matches('/').to_string()
}

#[inline]
fn epoch_scope_key(endpoint: &str, tenant: &str, bucket: &str) -> (String, String, String) {
    (
        normalize_endpoint_scope(endpoint),
        tenant.to_string(),
        normalize_bucket_name(bucket).to_string(),
    )
}

#[inline]
fn object_scope_key(
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    key: &str,
) -> (String, String, String, String) {
    (
        normalize_endpoint_scope(endpoint),
        tenant.to_string(),
        normalize_bucket_name(bucket).to_string(),
        normalize_object_key(key).to_string(),
    )
}

#[cfg(test)]
std::thread_local! {
    static TEST_CLIENT_INSTANCE_ID: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Returns this process's active 128-bit CSPRNG `client_instance_id` hex string (`38.1`).
pub fn current_vault_epoch_client_instance_id() -> String {
    #[cfg(test)]
    if let Some(id) = TEST_CLIENT_INSTANCE_ID.with(|cell| cell.borrow().clone()) {
        return id;
    }
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .client_instance_id
        .clone()
}

/// Seeds this process's persistent `client_instance_id` (for example, from a durable CLI
/// state-dir device ID file) so repeated invocations reuse a single vault epoch slot.
pub fn set_vault_epoch_client_instance_id(device_id: &str) -> Result<(), S3nomiError> {
    let trimmed = device_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(S3nomiError::internal(
            "Invalid vault epoch client_instance_id",
        ));
    }
    #[cfg(test)]
    {
        let used_thread_local = TEST_CLIENT_INSTANCE_ID.with(|cell| {
            let mut borrow = cell.borrow_mut();
            if borrow.is_some() {
                *borrow = Some(trimmed.to_string());
                true
            } else {
                false
            }
        });
        if used_thread_local {
            return Ok(());
        }
    }
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .client_instance_id = trimmed.to_string();
    Ok(())
}

/// Returns the local persisted monotonic `.s3nomi-vault-epoch.v3` clock for
/// `(endpoint, tenant, bucket)`, or `0` if not yet initialized (`38.1`).
pub fn persisted_bucket_vault_epoch_clock(endpoint: &str, tenant: &str, bucket: &str) -> u64 {
    let scope = epoch_scope_key(endpoint, tenant, bucket);
    if scope.2.is_empty() {
        return 0;
    }
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .persisted_clocks
        .get(&scope)
        .copied()
        .unwrap_or(0)
}

/// Returns the highest local persisted `.s3nomi-vault-epoch.v3` clock across any tenant for
/// `(endpoint, bucket)`, used when HTTP data-plane callers (`CopyObject`) lack an explicit tenant.
pub fn max_persisted_bucket_vault_epoch_clock_for_endpoint(endpoint: &str, bucket: &str) -> u64 {
    let clean_ep = normalize_endpoint_scope(endpoint);
    let clean_bucket = normalize_bucket_name(bucket);
    if clean_ep.is_empty() || clean_bucket.is_empty() {
        return 0;
    }
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .persisted_clocks
        .iter()
        .filter(|((ep, _, b), _)| ep == &clean_ep && b == clean_bucket)
        .map(|(_, &clk)| clk)
        .max()
        .unwrap_or(0)
}

/// Updates the local persisted `.s3nomi-vault-epoch.v3` clock monotonically via `max`.
pub fn record_bucket_vault_epoch_clock(
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    clock: u64,
) -> u64 {
    let scope = epoch_scope_key(endpoint, tenant, bucket);
    if scope.2.is_empty() {
        return 0;
    }
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    let entry = guard.persisted_clocks.entry(scope).or_insert(0);
    *entry = (*entry).max(clock);
    *entry
}

/// Clears the persisted epoch clock & cached bind tags for `(endpoint, tenant, bucket)` (`38.1`).
pub fn clear_bucket_vault_epoch_state(endpoint: &str, tenant: &str, bucket: &str) {
    let scope = epoch_scope_key(endpoint, tenant, bucket);
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    guard.persisted_clocks.remove(&scope);
    guard.observed_remote_clocks.remove(&scope);
    guard
        .object_binds
        .retain(|(e, t, b, _), _| !(e == &scope.0 && t == &scope.1 && b == &scope.2));
    guard
        .last_dispositions
        .retain(|(e, t, b, _), _| !(e == &scope.0 && t == &scope.1 && b == &scope.2));
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedEpochScopeEntry {
    endpoint: String,
    tenant: String,
    bucket: String,
    clock: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedVaultEpochStateJson {
    v: u32,
    client_instance_id: String,
    clocks: Vec<PersistedEpochScopeEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clear_endpoint: Option<String>,
}

/// Serializes the persisted multi-device `client_instance_id` and per-`(endpoint, tenant, bucket)`
/// clocks into JSON for durable local app persistence (`AppPersistenceService`, `38.1`).
pub fn export_persisted_vault_epoch_state_json() -> Result<String, S3nomiError> {
    #[cfg(test)]
    let thread_override = TEST_CLIENT_INSTANCE_ID.with(|cell| cell.borrow().clone());
    let guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    let clocks = guard
        .persisted_clocks
        .iter()
        .filter(|(_, &clk)| clk > 0)
        .map(
            |((endpoint, tenant, bucket), &clock)| PersistedEpochScopeEntry {
                endpoint: endpoint.clone(),
                tenant: tenant.clone(),
                bucket: bucket.clone(),
                clock,
            },
        )
        .collect();
    #[cfg(test)]
    let client_instance_id = thread_override.unwrap_or_else(|| guard.client_instance_id.clone());
    #[cfg(not(test))]
    let client_instance_id = guard.client_instance_id.clone();
    let doc = PersistedVaultEpochStateJson {
        v: 1,
        client_instance_id,
        clocks,
        clear_endpoint: None,
    };
    serde_json::to_string(&doc)
        .map_err(|e| S3nomiError::internal(format!("Failed serializing vault epoch state: {e}")))
}

/// Restores persisted `client_instance_id` and per-`(endpoint, tenant, bucket)` monotonic clocks
/// from durable local storage (`38.1`).
pub fn set_persisted_vault_epoch_state_json(json: &str) -> Result<(), S3nomiError> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed: PersistedVaultEpochStateJson = serde_json::from_str(trimmed).map_err(|e| {
        S3nomiError::internal(format!("Malformed persisted vault epoch state JSON: {e}"))
    })?;
    if parsed.v != 1 {
        return Err(S3nomiError::internal(format!(
            "Unsupported persisted vault epoch state version {}",
            parsed.v
        )));
    }
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(raw_ep) = parsed
        .clear_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let norm_ep = normalize_endpoint_scope(raw_ep);
        guard.persisted_clocks.retain(|(e, _, _), _| e != &norm_ep);
        guard
            .observed_remote_clocks
            .retain(|(e, _, _), _| e != &norm_ep);
        guard.object_binds.retain(|(e, _, _, _), _| e != &norm_ep);
        guard
            .last_dispositions
            .retain(|(e, _, _, _), _| e != &norm_ep);
    }
    let dev = parsed.client_instance_id.trim();
    if !dev.is_empty() && dev.len() <= 128 && dev.bytes().all(|b| b.is_ascii_graphic()) {
        #[cfg(test)]
        {
            let used_thread_local = TEST_CLIENT_INSTANCE_ID.with(|cell| {
                let mut borrow = cell.borrow_mut();
                if borrow.is_some() {
                    *borrow = Some(dev.to_string());
                    true
                } else {
                    false
                }
            });
            if !used_thread_local {
                guard.client_instance_id = dev.to_string();
            }
        }
        #[cfg(not(test))]
        {
            guard.client_instance_id = dev.to_string();
        }
    }
    for entry in parsed.clocks {
        let scope = epoch_scope_key(&entry.endpoint, &entry.tenant, &entry.bucket);
        if !scope.2.is_empty() && entry.clock > 0 {
            let slot = guard.persisted_clocks.entry(scope).or_insert(0);
            *slot = (*slot).max(entry.clock);
        }
    }
    Ok(())
}

/// Records (or clears if `None` on overwrite) a known `x-amz-meta-s3n-bind` tag for `(endpoint,
/// tenant, bucket, key)` (`38.1`).
pub fn record_object_s3n_bind(
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    key: &str,
    s3n_bind: Option<&str>,
) {
    let scope = object_scope_key(endpoint, tenant, bucket, key);
    if scope.2.is_empty() || scope.3.is_empty() || is_reserved_vault_sentinel_key(&scope.3) {
        return;
    }
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    match s3n_bind.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tag) => {
            if !guard.object_binds.contains_key(&scope)
                && guard.object_binds.len() >= MAX_CACHED_OBJECT_BINDS
            {
                guard.object_binds.clear();
            }
            guard.object_binds.insert(scope, tag.to_ascii_lowercase());
        }
        None => {
            guard.object_binds.remove(&scope);
        }
    }
}

/// Evicts any cached `x-amz-meta-s3n-bind` tags for `(endpoint, *, bucket, key)` across tenants
/// (e.g. after `S3HttpClient::copy_object` overwrites a destination key).
pub fn invalidate_object_s3n_binds_for_endpoint_key(endpoint: &str, bucket: &str, key: &str) {
    let clean_ep = normalize_endpoint_scope(endpoint);
    let clean_bucket = normalize_bucket_name(bucket);
    let clean_key = normalize_object_key(key);
    if clean_bucket.is_empty() || clean_key.is_empty() {
        return;
    }
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    guard
        .object_binds
        .retain(|(e, _, b, k), _| !(e == &clean_ep && b == clean_bucket && k == clean_key));
}

/// Looks up a previously observed `x-amz-meta-s3n-bind` tag for `(endpoint, tenant, bucket, key)`.
pub fn lookup_object_s3n_bind(
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    key: &str,
) -> Option<String> {
    let scope = object_scope_key(endpoint, tenant, bucket, key);
    if scope.2.is_empty() || scope.3.is_empty() {
        return None;
    }
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .object_binds
        .get(&scope)
        .cloned()
}

/// Records the latest Out-of-Band `Verify-on-Commit` disposition for `(endpoint, tenant, bucket, key)`.
pub fn record_commit_verification_disposition(
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    key: &str,
    disposition: VaultCommitDisposition,
) {
    let scope = object_scope_key(endpoint, tenant, bucket, key);
    if scope.2.is_empty() || scope.3.is_empty() {
        return;
    }
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    if !guard.last_dispositions.contains_key(&scope)
        && guard.last_dispositions.len() >= MAX_CACHED_COMMIT_DISPOSITIONS
    {
        guard.last_dispositions.clear();
    }
    guard.last_dispositions.insert(scope, disposition);
}

/// Records the latest `Verify-on-Commit` disposition for both `(endpoint, tenant, bucket, key)`
/// and `session`'s session-level `latest_commit_verification_disposition` (`38.1`).
pub(crate) fn record_session_commit_verification_disposition(
    session: &S3nomiSession,
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    key: &str,
    disposition: VaultCommitDisposition,
) {
    record_commit_verification_disposition(endpoint, tenant, bucket, key, disposition);
    session.set_latest_commit_verification_disposition_internal(Some(disposition.into()));
}

/// Returns the most recently recorded `VaultCommitDisposition` for `(endpoint, tenant, bucket, key)`.
pub fn latest_commit_verification_disposition(
    endpoint: &str,
    tenant: &str,
    bucket: &str,
    key: &str,
) -> Option<VaultCommitDisposition> {
    let scope = object_scope_key(endpoint, tenant, bucket, key);
    if scope.2.is_empty() || scope.3.is_empty() {
        return None;
    }
    registry()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .last_dispositions
        .get(&scope)
        .copied()
}

#[cfg(test)]
pub(crate) fn set_vault_epoch_client_instance_id_for_tests(device_id: Option<&str>) {
    TEST_CLIENT_INSTANCE_ID.with(|cell| {
        *cell.borrow_mut() = device_id.map(str::to_string);
    });
}

/// Verifies remote `.s3nomi-vault-epoch.v3` against `(endpoint, tenant, bucket, my_device_id,
/// local_persisted_clock)` during bucket reads/syncs (`38.1`).
///
/// Fails closed with [`S3nomiErrorCode::ServerRollbackDetected`] if `.s3nomi-vault-epoch.v3` was
/// stripped (`404` while `local_clock > 0`), tampered, mismatched in bucket name, or rolled back
/// for this device ID.
pub fn verify_bucket_vault_epoch_not_regressed(
    http_client: &S3HttpClient,
    tenant: &str,
    bucket: &str,
    mut derived_key: [u8; 32],
) -> Result<u64, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let clean_bucket = normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }

    let my_dev_id = current_vault_epoch_client_instance_id();
    let local_clock =
        persisted_bucket_vault_epoch_clock(&http_client.endpoint, tenant, clean_bucket);
    let remote_opt = http_client.get_object_optional_with_etag(
        clean_bucket,
        VAULT_EPOCH_OBJECT_KEY,
        (MAX_VAULT_EPOCH_PLAINTEXT_BYTES + 4096) as u64,
    )?;

    let remote_doc = match remote_opt {
        Some((wire_bytes, _etag)) => {
            Some(open_vault_epoch_v3(&wire_bytes, *key_guard, clean_bucket)?)
        }
        None => None,
    };

    let observed_my = verify_vault_epoch_not_regressed(
        remote_doc.as_ref(),
        clean_bucket,
        &my_dev_id,
        local_clock,
    )?;
    let scope = epoch_scope_key(&http_client.endpoint, tenant, clean_bucket);
    enforce_and_record_observed_remote_clocks(&scope, clean_bucket, remote_doc.as_ref())?;
    if observed_my > local_clock {
        record_bucket_vault_epoch_clock(&http_client.endpoint, tenant, clean_bucket, observed_my);
    }
    Ok(observed_my)
}

fn enforce_and_record_observed_remote_clocks(
    scope: &(String, String, String),
    clean_bucket: &str,
    remote_doc: Option<&crate::crypto_v3::VaultEpochDocumentV1>,
) -> Result<(), S3nomiError> {
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    match remote_doc {
        None => {
            if guard
                .observed_remote_clocks
                .get(scope)
                .is_some_and(|m| !m.is_empty())
            {
                return Err(S3nomiError::server_rollback_detected(format!(
                    "Missing .s3nomi-vault-epoch.v3 on server for bucket '{clean_bucket}' after an authenticated epoch document was already observed"
                )));
            }
        }
        Some(doc) => {
            if let Some(prev_clocks) = guard.observed_remote_clocks.get(scope) {
                if !prev_clocks.is_empty() && doc.clocks.is_empty() {
                    return Err(S3nomiError::server_rollback_detected(format!(
                        "Server cleared device clocks inside .s3nomi-vault-epoch.v3 for bucket '{clean_bucket}'"
                    )));
                }
                let below_lru_cap = doc.clocks.len() < crate::crypto_v3::MAX_VAULT_EPOCH_DEVICES;
                for (dev_id, &prev_clk) in prev_clocks {
                    match doc.clocks.get(dev_id) {
                        Some(&cur_clk) if cur_clk < prev_clk => {
                            return Err(S3nomiError::server_rollback_detected(format!(
                                "Server rolled back bucket '{clean_bucket}' epoch for device '{dev_id}' from {prev_clk} to {cur_clk}"
                            )));
                        }
                        None if below_lru_cap && prev_clk > 0 => {
                            return Err(S3nomiError::server_rollback_detected(format!(
                                "Server dropped device '{dev_id}' (clock {prev_clk}) from .s3nomi-vault-epoch.v3 for bucket '{clean_bucket}'"
                            )));
                        }
                        _ => {}
                    }
                }
            }
            if !doc.clocks.is_empty() {
                let entry = guard
                    .observed_remote_clocks
                    .entry(scope.clone())
                    .or_default();
                for (dev_id, &clk) in &doc.clocks {
                    if clk > 0 {
                        let slot = entry.entry(dev_id.clone()).or_insert(0);
                        *slot = (*slot).max(clk);
                    }
                }
            }
        }
    }
    Ok(())
}

fn record_observed_remote_clocks(
    scope: &(String, String, String),
    doc: &crate::crypto_v3::VaultEpochDocumentV1,
) {
    if doc.clocks.is_empty() {
        return;
    }
    let mut guard = registry().lock().unwrap_or_else(|p| p.into_inner());
    let entry = guard
        .observed_remote_clocks
        .entry(scope.clone())
        .or_default();
    for (dev_id, &clk) in &doc.clocks {
        if clk > 0 {
            let slot = entry.entry(dev_id.clone()).or_insert(0);
            *slot = (*slot).max(clk);
        }
    }
}

/// Performs a coalesced, non-sync (`is_sync = false`, `standalone = false`) conditional update of
/// `.s3nomi-vault-epoch.v3` for `(endpoint, tenant, bucket)` (`38.1`).
///
/// Fetches remote `.s3nomi-vault-epoch.v3` (`ETag`), rejects rollback (`ServerRollbackDetected`),
/// merges component-wise `max` across all paired devices (`<= 64` LRU cap), increments this
/// device's monotonic clock `+1`, and writes via `If-Match: <etag>` or `If-None-Match: *` with
/// up to `8` CAS retries and bounded backoff/jitter on `412 Precondition Failed`.
pub fn advance_bucket_vault_epoch_once(
    http_client: &S3HttpClient,
    tenant: &str,
    bucket: &str,
    mut derived_key: [u8; 32],
) -> Result<u64, S3nomiError> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    let clean_bucket = normalize_bucket_name(bucket);
    if clean_bucket.is_empty() {
        return Err(S3nomiError::invalid_bucket_name(
            "Bucket name cannot be empty",
        ));
    }

    let my_dev_id = current_vault_epoch_client_instance_id();
    for attempt in 0..MAX_VAULT_EPOCH_CAS_RETRIES {
        let local_clock =
            persisted_bucket_vault_epoch_clock(&http_client.endpoint, tenant, clean_bucket);
        let remote_raw = http_client.get_object_optional_with_etag(
            clean_bucket,
            VAULT_EPOCH_OBJECT_KEY,
            (MAX_VAULT_EPOCH_PLAINTEXT_BYTES + 4096) as u64,
        )?;

        let (remote_doc_opt, etag_opt) = match remote_raw {
            Some((wire_bytes, etag)) => {
                let doc = open_vault_epoch_v3(&wire_bytes, *key_guard, clean_bucket)?;
                (Some(doc), Some(etag))
            }
            None => (None, None),
        };

        let scope = epoch_scope_key(&http_client.endpoint, tenant, clean_bucket);
        enforce_and_record_observed_remote_clocks(&scope, clean_bucket, remote_doc_opt.as_ref())?;

        let (merged_doc, next_clock) = merge_and_bump_vault_epoch(
            remote_doc_opt.as_ref(),
            clean_bucket,
            &my_dev_id,
            local_clock,
        )?;
        let sealed_bytes = build_vault_epoch_v3(*key_guard, &merged_doc)?;
        let (if_match_opt, if_none_match_any) = match etag_opt.as_deref() {
            None => (None, true),
            Some("") => (Some("*"), false),
            Some(etag) => (Some(etag), false),
        };

        match http_client.put_object_with_precondition(
            clean_bucket,
            VAULT_EPOCH_OBJECT_KEY,
            bytes::Bytes::from(sealed_bytes),
            false,
            false,
            None,
            if_match_opt,
            if_none_match_any,
        ) {
            Ok(Some(_)) => {
                record_observed_remote_clocks(&scope, &merged_doc);
                record_bucket_vault_epoch_clock(
                    &http_client.endpoint,
                    tenant,
                    clean_bucket,
                    next_clock,
                );
                return Ok(next_clock);
            }
            Ok(None) => {
                if attempt + 1 < MAX_VAULT_EPOCH_CAS_RETRIES {
                    let base_ms = (15u64 << attempt.min(5)).min(250);
                    let mut jitter_byte = [0u8; 1];
                    let jitter_ms = if getrandom::getrandom(&mut jitter_byte).is_ok() {
                        u64::from(jitter_byte[0]) % 35
                    } else {
                        (crate::utc_time::now_unix_millis().rem_euclid(35)) as u64
                    };
                    crate::s3_client::cancel::cancellable_sleep(
                        std::time::Duration::from_millis(base_ms + jitter_ms),
                        &http_client.cancel_flag,
                    );
                    if http_client.is_cancelled() {
                        return Err(S3nomiError::cancelled());
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }

    Err(S3nomiError::stream_interrupted(format!(
        "Concurrent .s3nomi-vault-epoch.v3 update contention on bucket '{clean_bucket}' exceeded {MAX_VAULT_EPOCH_CAS_RETRIES} retries"
    )))
}

fn maybe_advance_session_bucket_vault_epoch_impl(
    session: &S3nomiSession,
    target_bucket: &str,
    skip_worker_scoped: bool,
    require_active_coord_or_clock: bool,
) -> Result<(), S3nomiError> {
    let clean_bucket = normalize_bucket_name(target_bucket);
    if clean_bucket.is_empty() {
        return Ok(());
    }
    let (should_advance, http_client, tenant) = {
        let inner = session.read_inner();
        if inner.oob_state.is_recovery_only() || !inner.vault_auth.has_vault_key_configured() {
            return Ok(());
        }
        if skip_worker_scoped && inner.vault_auth.is_worker_scoped_session() {
            return Ok(());
        }
        let cfg = inner.vault_auth.config();
        let client = inner.vault_auth.clone_http_client_for_bucket(clean_bucket);
        if !client.is_configured() {
            return Ok(());
        }
        let local_clk =
            persisted_bucket_vault_epoch_clock(&cfg.endpoint, &cfg.tenant, clean_bucket);
        let is_active_coord = inner.vault_auth.is_vault_canary_guard_enabled()
            && inner.vault_auth.is_gateway_session_active();
        let allowed = !require_active_coord_or_clock || is_active_coord || local_clk > 0;
        (allowed, client, cfg.tenant.clone())
    };
    if !should_advance {
        return Ok(());
    }
    let key_guard = Zeroizing::new(session.derive_vault_key()?);
    let _ = advance_bucket_vault_epoch_once(&http_client, &tenant, clean_bucket, *key_guard)?;
    Ok(())
}

/// Automatically advances `.s3nomi-vault-epoch.v3` for direct non-worker `S3nomiSession` writes,
/// skipping worker-scoped sessions (`is_worker_scoped_session == true`) so multi-file batches
/// coalesce into a single coordinator epoch bump (`38.1`).
pub(crate) fn maybe_advance_session_bucket_vault_epoch(
    session: &S3nomiSession,
    target_bucket: &str,
) -> Result<(), S3nomiError> {
    maybe_advance_session_bucket_vault_epoch_impl(session, target_bucket, true, true)
}

/// Performs a single coalesced coordinator-level `.s3nomi-vault-epoch.v3` bump after a completed
/// user upload or delete batch (`38.1`).
pub(crate) fn maybe_advance_session_bucket_vault_epoch_coalesced(
    session: &S3nomiSession,
    target_bucket: &str,
) -> Result<(), S3nomiError> {
    maybe_advance_session_bucket_vault_epoch_impl(session, target_bucket, false, false)
}

/// Verifies `.s3nomi-vault-epoch.v3` on bucket sync/read, including on newly paired devices
/// where `local_persisted_clock == 0` (`404` on a brand-new empty bucket is valid when
/// `local_persisted_clock == 0`, while an existing `.s3nomi-vault-epoch.v3` is always AEAD-verified
/// and adopted as the session's anti-rollback floor) (`38.1`).
pub(crate) fn maybe_verify_session_bucket_vault_epoch(
    session: &S3nomiSession,
    target_bucket: &str,
) -> Result<(), S3nomiError> {
    let clean_bucket = normalize_bucket_name(target_bucket);
    if clean_bucket.is_empty() {
        return Ok(());
    }
    let (http_client, tenant) = {
        let inner = session.read_inner();
        if inner.oob_state.is_recovery_only() || !inner.vault_auth.has_vault_key_configured() {
            return Ok(());
        }
        let cfg = inner.vault_auth.config();
        let client = inner.vault_auth.clone_http_client_for_bucket(clean_bucket);
        if !client.is_configured() {
            return Ok(());
        }
        (client, cfg.tenant.clone())
    };
    let key_guard = Zeroizing::new(session.derive_vault_key()?);
    let _ =
        verify_bucket_vault_epoch_not_regressed(&http_client, &tenant, clean_bucket, *key_guard)?;
    Ok(())
}

/// Context passed into [`verify_object_s3n_bind_header`] when authenticating the leading `32 B`
/// `EnvelopeHeaderV3` of an `S3N\x03` read (`38.1`).
pub struct ObjectBindCheckContext<'a> {
    pub http_client: Option<&'a S3HttpClient>,
    pub endpoint: &'a str,
    pub tenant: &'a str,
    pub target_bucket: &'a str,
    pub clean_key: &'a str,
    pub master_key: &'a [u8; 32],
    pub is_recovery_only: bool,
    pub catalog_s3n_bind: Option<&'a str>,
    pub inline_s3n_bind: Option<&'a str>,
    /// Optional fallback object key checked strictly when `is_recovery_only == true` on
    /// authenticated `.s3nomi-manifest.v3` archives (`33.2.3`) so pre-SIV sealed manifests remain
    /// readable under an `EncryptedSiv` recovery default without relaxing live gateway checks.
    pub recovery_alt_bind_key: Option<&'a str>,
}

fn verify_bind_tag_with_optional_recovery_alt(
    ctx: &ObjectBindCheckContext<'_>,
    clean_bucket: &str,
    primary_key: &str,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
    normalized_tag: &str,
) -> bool {
    if verify_object_path_bind_tag_ct(
        ctx.master_key,
        clean_bucket,
        primary_key,
        header_32b,
        normalized_tag,
    ) {
        return true;
    }
    if ctx.is_recovery_only {
        if let Some(alt_raw) = ctx.recovery_alt_bind_key {
            let clean_alt = normalize_object_key(alt_raw);
            if !clean_alt.is_empty()
                && clean_alt != primary_key
                && !is_reserved_vault_sentinel_key(clean_alt)
                && verify_object_path_bind_tag_ct(
                    ctx.master_key,
                    clean_bucket,
                    clean_alt,
                    header_32b,
                    normalized_tag,
                )
            {
                return true;
            }
        }
    }
    false
}

fn run_blocking_http_probe<T: Send, F: FnOnce() -> T + Send>(op: F) -> Result<T, S3nomiError> {
    #[cfg(not(target_arch = "wasm32"))]
    if tokio::runtime::Handle::try_current().is_ok() {
        return std::thread::scope(|s| {
            let handle = std::thread::Builder::new()
                .name("s3nomi-vault-probe".to_string())
                .stack_size(crate::oob_read::client_pool::NATIVE_WORKER_STACK_BYTES)
                .spawn_scoped(s, op)
                .map_err(|e| {
                    S3nomiError::internal(format!("Failed to spawn vault HTTP probe thread: {e}"))
                })?;
            match handle.join() {
                Ok(val) => Ok(val),
                Err(panic_payload) => std::panic::resume_unwind(panic_payload),
            }
        });
    }
    Ok(op())
}

fn map_s3n_bind_mismatch_or_canary_error(
    ctx: &ObjectBindCheckContext<'_>,
    clean_bucket: &str,
    clean_key: &str,
    swap_msg: String,
) -> S3nomiError {
    let swap_err = S3nomiError::server_object_swap_detected(swap_msg);
    if !ctx.is_recovery_only {
        if let Some(client) = ctx.http_client.filter(|c| c.is_configured()) {
            let master_key_copy = *ctx.master_key;
            if let Ok(diag) = run_blocking_http_probe(|| {
                super::context::diagnose_object_decryption_error(
                    client,
                    clean_bucket,
                    clean_key,
                    ctx.tenant,
                    master_key_copy,
                    S3nomiError::aead_decryption_failed("x-amz-meta-s3n-bind verification failed"),
                    false,
                )
            }) {
                if matches!(
                    diag.code,
                    S3nomiErrorCode::VaultTenantMismatch | S3nomiErrorCode::VaultPassphraseMismatch
                ) {
                    return diag;
                }
            }
        }
    }
    swap_err
}

/// Constant-time verification of `x-amz-meta-s3n-bind` against `(master_key, clean_bucket,
/// clean_key, header_32b)` (`38.1`).
///
/// - Always verifies whenever any `Some(tag)` is present (from `GET` headers, `HEAD`, manifest,
///   catalog, or upload cache), failing closed with [`S3nomiErrorCode::ServerObjectSwapDetected`].
/// - Unconditionally requires `s3n_bind.is_some()` on all live (non-recovery-only) reads
///   regardless of local epoch clock (performing at most one `HeadObject` hydration probe if
///   `catalog_s3n_bind` and `inline_s3n_bind` were both absent, and failing closed if stripped!).
/// - Allows `s3n_bind == None` only on offline-recovery manifests (`is_recovery_only == true`).
pub fn verify_object_s3n_bind_header(
    ctx: &ObjectBindCheckContext<'_>,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
) -> Result<(), S3nomiError> {
    let clean_key = normalize_object_key(ctx.clean_key);
    let clean_bucket = normalize_bucket_name(ctx.target_bucket);
    if clean_key.is_empty()
        || clean_key.ends_with('/')
        || clean_bucket.is_empty()
        || is_reserved_vault_sentinel_key(clean_key)
    {
        return Ok(());
    }

    // 1. Live wire `inline_s3n_bind` (when present on GET / GetObjectRange / manifest) is
    //    authoritative: once verified under `master_key`, update the local cache and succeed
    //    without rejecting against stale pre-overwrite `catalog_s3n_bind` / `cached_bind` tags.
    if let Some(live_tag) = ctx.inline_s3n_bind.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized_tag = live_tag.to_ascii_lowercase();
        if !verify_bind_tag_with_optional_recovery_alt(
            ctx,
            clean_bucket,
            clean_key,
            header_32b,
            &normalized_tag,
        ) {
            return Err(map_s3n_bind_mismatch_or_canary_error(
                ctx,
                clean_bucket,
                clean_key,
                format!(
                    "Object '{clean_key}' failed x-amz-meta-s3n-bind verification in bucket '{clean_bucket}' (possible gateway ciphertext or DataMap swap)"
                ),
            ));
        }
        record_object_s3n_bind(
            ctx.endpoint,
            ctx.tenant,
            clean_bucket,
            clean_key,
            Some(&normalized_tag),
        );
        return Ok(());
    }

    // 2. When `inline_s3n_bind` is absent (e.g., Out-of-Band P2P reads), check `catalog_s3n_bind`
    //    or `cached_bind` first (`0` extra HEAD requests on the happy path). If a cached/catalog
    //    tag mismatches on a live (non-recovery-only) session, re-probe live `HeadObject` once in
    //    case another paired device legitimately overwrote the key since the last catalog sync.
    let cached_bind = lookup_object_s3n_bind(ctx.endpoint, ctx.tenant, clean_bucket, clean_key);
    let fallback_tag = ctx
        .catalog_s3n_bind
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(cached_bind.as_deref());

    if let Some(tag) = fallback_tag {
        let normalized_tag = tag.to_ascii_lowercase();
        if verify_bind_tag_with_optional_recovery_alt(
            ctx,
            clean_bucket,
            clean_key,
            header_32b,
            &normalized_tag,
        ) {
            record_object_s3n_bind(
                ctx.endpoint,
                ctx.tenant,
                clean_bucket,
                clean_key,
                Some(&normalized_tag),
            );
            return Ok(());
        }

        if !ctx.is_recovery_only {
            if let Some(client) = ctx.http_client.filter(|c| c.is_configured()) {
                match run_blocking_http_probe(|| client.head_object(clean_bucket, clean_key)) {
                    Ok(Ok(head)) => {
                        if let Some(head_tag) = head
                            .s3n_bind
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            let normalized_head = head_tag.to_ascii_lowercase();
                            if verify_object_path_bind_tag_ct(
                                ctx.master_key,
                                clean_bucket,
                                clean_key,
                                header_32b,
                                &normalized_head,
                            ) {
                                record_object_s3n_bind(
                                    ctx.endpoint,
                                    ctx.tenant,
                                    clean_bucket,
                                    clean_key,
                                    Some(&normalized_head),
                                );
                                return Ok(());
                            }
                        }
                    }
                    Ok(Err(err)) if err.code != S3nomiErrorCode::NotFound => {
                        return Err(err);
                    }
                    Ok(Err(_)) => {}
                    Err(spawn_err) => {
                        return Err(spawn_err);
                    }
                }
            }
        }

        return Err(map_s3n_bind_mismatch_or_canary_error(
            ctx,
            clean_bucket,
            clean_key,
            format!(
                "Object '{clean_key}' failed x-amz-meta-s3n-bind verification in bucket '{clean_bucket}' (possible gateway ciphertext or DataMap swap)"
            ),
        ));
    }

    if ctx.is_recovery_only {
        return Ok(());
    }

    if let Some(client) = ctx.http_client.filter(|c| c.is_configured()) {
        let head = run_blocking_http_probe(|| client.head_object(clean_bucket, clean_key))??;
        if let Some(head_tag) = head
            .s3n_bind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let normalized_tag = head_tag.to_ascii_lowercase();
            if !verify_object_path_bind_tag_ct(
                ctx.master_key,
                clean_bucket,
                clean_key,
                header_32b,
                &normalized_tag,
            ) {
                return Err(map_s3n_bind_mismatch_or_canary_error(
                    ctx,
                    clean_bucket,
                    clean_key,
                    format!(
                        "Object '{clean_key}' failed HeadObject x-amz-meta-s3n-bind verification in bucket '{clean_bucket}'"
                    ),
                ));
            }
            record_object_s3n_bind(
                ctx.endpoint,
                ctx.tenant,
                clean_bucket,
                clean_key,
                Some(&normalized_tag),
            );
            return Ok(());
        }
    }
    Err(S3nomiError::server_object_swap_detected(format!(
        "Missing required x-amz-meta-s3n-bind binding tag for '{clean_key}' in bucket '{clean_bucket}'"
    )))
}

/// Validates a `CopyObject` source object's `x-amz-meta-s3n-bind` tag(s) in constant time before
/// minting a destination `x-amz-meta-s3n-bind` (`38.1`).
///
/// Fails closed with [`S3nomiErrorCode::ServerObjectSwapDetected`] if any present tag fails
/// verification OR if both `head_bind` and `range_bind` are absent regardless of local epoch clock
/// so stripped-bind ciphertexts can never be laundered via `CopyObject`.
#[allow(clippy::too_many_arguments)]
pub fn verify_copy_source_s3n_bind_header(
    _endpoint: &str,
    src_bucket: &str,
    src_key: &str,
    header_32b: &[u8; ENVELOPE_HEADER_LEN],
    head_bind: Option<&str>,
    range_bind: Option<&str>,
    master_key: &[u8; 32],
) -> Result<(), S3nomiError> {
    let clean_bucket = normalize_bucket_name(src_bucket);
    let clean_key = normalize_object_key(src_key);
    if clean_key.is_empty()
        || clean_key.ends_with('/')
        || clean_bucket.is_empty()
        || is_reserved_vault_sentinel_key(clean_key)
    {
        return Ok(());
    }

    let head_clean = head_bind.map(str::trim).filter(|s| !s.is_empty());
    let range_clean = range_bind.map(str::trim).filter(|s| !s.is_empty());
    for tag in [head_clean, range_clean].into_iter().flatten() {
        let normalized_tag = tag.to_ascii_lowercase();
        if !verify_object_path_bind_tag_ct(
            master_key,
            clean_bucket,
            clean_key,
            header_32b,
            &normalized_tag,
        ) {
            return Err(S3nomiError::server_object_swap_detected(format!(
                "Source object '{clean_key}' failed x-amz-meta-s3n-bind verification prior to CopyObject"
            )));
        }
    }

    let effective_src_bind = head_clean.or(range_clean);
    if effective_src_bind.is_none() {
        return Err(S3nomiError::server_object_swap_detected(format!(
            "Missing required x-amz-meta-s3n-bind binding tag for '{clean_key}' in bucket '{clean_bucket}' prior to CopyObject"
        )));
    }
    Ok(())
}

/// Executes the Out-of-Band 1-chunk Autonomi `Verify-on-Commit` cryptographic spot-check (`38.1`).
///
/// Behavior:
/// - Uncommitted / `"spooled"` datamap -> `Ok(SpooledPendingCommit)` (`0` network I/O).
/// - `privacy_proxy_read_for_endpoint(Some(endpoint)) == true` -> `Ok(SkippedPrivacyProxyActive)` (`0` UDP probes!).
/// - No P2P bootstrap peers / `OutOfBandUdpBlocked` (hermetic loopback mocks without `--devnet`
///   or `TestOobFetcherGuard`) -> `Ok(CommittedUnverifiedNoUdp)` cleanly without failing upload.
/// - Active P2P (`TestOobFetcherGuard` or live QUIC peers) + valid 1-chunk `XorName` +
///   `self_encryption` check -> `Ok(VerifiedViaOutOfBandP2p)`.
/// - Fabricated/corrupt `autonomi://` `DataMap` or missing/corrupt chunk while P2P peers are
///   reachable -> fails closed with `Err(S3nomiErrorCode::ServerFakeCommitDetected)`.
pub fn verify_committed_datamap_spot_check(
    endpoint: &str,
    custom_seeds: &[String],
    datamap: &str,
    batch_offset: u64,
    file_length: u64,
    cancel_flag: Option<&AtomicBool>,
) -> Result<VaultCommitDisposition, S3nomiError> {
    verify_committed_datamap_spot_check_with_key(
        endpoint,
        custom_seeds,
        datamap,
        batch_offset,
        file_length,
        cancel_flag,
        None,
    )
}

/// Variant of [`verify_committed_datamap_spot_check`] that unseals tenant-sealed `s3dm1:` /
/// `autonomi-sealed://s3dm1:` DataMaps strictly in client RAM using `master_key` before running
/// the Out-of-Band 1-chunk Autonomi spot-check.
pub fn verify_committed_datamap_spot_check_with_key(
    endpoint: &str,
    custom_seeds: &[String],
    datamap: &str,
    batch_offset: u64,
    file_length: u64,
    cancel_flag: Option<&AtomicBool>,
    master_key: Option<&[u8; 32]>,
) -> Result<VaultCommitDisposition, S3nomiError> {
    if cancel_flag.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)) {
        return Err(S3nomiError::cancelled());
    }
    let trimmed_dm = datamap.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    if trimmed_dm.is_empty() || trimmed_dm.eq_ignore_ascii_case("spooled") {
        return Ok(VaultCommitDisposition::SpooledPendingCommit);
    }
    if privacy_proxy_read_for_endpoint(Some(endpoint)) {
        return Ok(VaultCommitDisposition::SkippedPrivacyProxyActive);
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        if !super::oob_router::check_oob_bootstrap_available(endpoint, custom_seeds)? {
            return Ok(VaultCommitDisposition::CommittedUnverifiedNoUdp);
        }

        let unsealed_dm = crate::s3_utils::unseal_datamap_uri_if_sealed(trimmed_dm, master_key)?;
        let fetcher =
            match super::oob_router::connect_native_oob_fetcher(Some(endpoint), custom_seeds) {
                Ok(f) => f,
                Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                    return Ok(VaultCommitDisposition::CommittedUnverifiedNoUdp);
                }
                Err(e) => return Err(e),
            };

        let policy = crate::oob_read::OobRangeRetryPolicy::default();
        match crate::oob_read::client_pool::run_on_oob_runtime(
            crate::oob_read::verify_committed_datamap_spot_check_async(
                &unsealed_dm,
                batch_offset,
                file_length,
                fetcher.as_ref(),
                &policy,
                cancel_flag,
            ),
        ) {
            Ok(_) => Ok(VaultCommitDisposition::VerifiedViaOutOfBandP2p),
            Err(e) if e.code == S3nomiErrorCode::OutOfBandNotCommitted => {
                Ok(VaultCommitDisposition::SpooledPendingCommit)
            }
            Err(e) if e.code == S3nomiErrorCode::OutOfBandUdpBlocked => {
                Ok(VaultCommitDisposition::CommittedUnverifiedNoUdp)
            }
            Err(e) => Err(e),
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        let _ = (endpoint, custom_seeds);
        let unsealed_dm = crate::s3_utils::unseal_datamap_uri_if_sealed(trimmed_dm, master_key)?;
        validate_autonomi_datamap_uri_pure(&unsealed_dm, batch_offset, file_length)?;
        Ok(VaultCommitDisposition::CommittedUnverifiedNoUdp)
    }
}

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn validate_autonomi_datamap_uri_pure(
    trimmed_dm: &str,
    batch_offset: u64,
    file_length: u64,
) -> Result<(), S3nomiError> {
    const MAX_WASM_DATAMAP_URI_BYTES: usize = 64 * 1024 * 1024;
    const MAX_DATAMAP_CHUNKS: usize = 1_048_576;

    #[derive(Deserialize)]
    struct JsonChunkInfoView {
        index: u64,
        dst_hash: String,
        src_hash: String,
        src_size: u64,
    }

    #[derive(Deserialize)]
    struct JsonDataMapView {
        chunk_identifiers: Vec<JsonChunkInfoView>,
        #[serde(default)]
        child: Option<usize>,
    }

    fn is_hex_32(raw: &str) -> bool {
        let clean = raw.strip_prefix("0x").unwrap_or(raw);
        clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit())
    }

    fn validate_chunk_table(
        indices_and_sizes: &[(u64, u64)],
        is_child: bool,
        batch_offset: u64,
        file_length: u64,
    ) -> Result<(), S3nomiError> {
        if indices_and_sizes.is_empty() {
            return Err(S3nomiError::server_fake_commit_detected(
                "Committed Autonomi DataMap contains zero chunks",
            ));
        }
        let mut seen = vec![false; indices_and_sizes.len()];
        let mut total_src_size = 0u64;
        for &(idx, sz) in indices_and_sizes {
            let Ok(idx_usize) = usize::try_from(idx) else {
                return Err(S3nomiError::server_fake_commit_detected(
                    "Committed Autonomi DataMap chunk index out of bounds",
                ));
            };
            let Some(slot) = seen.get_mut(idx_usize) else {
                return Err(S3nomiError::server_fake_commit_detected(
                    "Committed Autonomi DataMap chunk index out of bounds",
                ));
            };
            if *slot {
                return Err(S3nomiError::server_fake_commit_detected(
                    "Committed Autonomi DataMap contains duplicate chunk index",
                ));
            }
            *slot = true;
            total_src_size = total_src_size.checked_add(sz).ok_or_else(|| {
                S3nomiError::server_fake_commit_detected(
                    "Committed Autonomi DataMap total chunk size overflow",
                )
            })?;
        }
        let end = batch_offset.checked_add(file_length).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected(
                "Committed object batch_offset + file_length arithmetic overflow",
            )
        })?;
        if !is_child && end > total_src_size {
            return Err(S3nomiError::server_fake_commit_detected(format!(
                "Committed object range [{}..{}) exceeds Autonomi DataMap container size {total_src_size}",
                batch_offset, end
            )));
        }
        Ok(())
    }

    fn validate_json_view(
        view: JsonDataMapView,
        batch_offset: u64,
        file_length: u64,
    ) -> Result<(), S3nomiError> {
        if view.chunk_identifiers.is_empty() || view.chunk_identifiers.len() > MAX_DATAMAP_CHUNKS {
            return Err(S3nomiError::server_fake_commit_detected(
                "Committed Autonomi DataMap has invalid chunk count",
            ));
        }
        let mut entries = Vec::with_capacity(view.chunk_identifiers.len());
        for c in &view.chunk_identifiers {
            if !is_hex_32(&c.dst_hash) || !is_hex_32(&c.src_hash) {
                return Err(S3nomiError::server_fake_commit_detected(
                    "Committed Autonomi DataMap contains malformed chunk hash",
                ));
            }
            entries.push((c.index, c.src_size));
        }
        validate_chunk_table(&entries, view.child.is_some(), batch_offset, file_length)
    }

    if trimmed_dm.contains('\u{FEFF}') {
        return Err(S3nomiError::server_fake_commit_detected(
            "Committed Autonomi DataMap contains unexpected BOM character",
        ));
    }
    if trimmed_dm.starts_with("enc:") || trimmed_dm.starts_with("raw:") {
        return Err(S3nomiError::server_fake_commit_detected(
            "Committed object returned opaque server-sealed datamap token instead of Autonomi DataMap",
        ));
    }
    if trimmed_dm == "autonomi://"
        || trimmed_dm.starts_with("autonomi://datamap/")
        || trimmed_dm.starts_with("autonomi://folder-marker/")
    {
        return Err(S3nomiError::server_fake_commit_detected(
            "Committed object returned synthetic or empty autonomi:// URI",
        ));
    }
    let body = if let Some(rest) = trimmed_dm.strip_prefix("autonomi://") {
        rest.trim()
    } else if trimmed_dm.starts_with('{') {
        trimmed_dm
    } else {
        return Err(S3nomiError::server_fake_commit_detected(
            "Committed DataMap coordinate must begin with 'autonomi://'",
        ));
    };
    if body.is_empty() || body.len() > MAX_WASM_DATAMAP_URI_BYTES {
        return Err(S3nomiError::server_fake_commit_detected(
            "Committed Autonomi DataMap URI payload is empty or oversized",
        ));
    }

    if body.starts_with('{') {
        let view = serde_json::from_str::<JsonDataMapView>(body).map_err(|_| {
            S3nomiError::server_fake_commit_detected(
                "Committed object returned malformed or fabricated Autonomi DataMap JSON",
            )
        })?;
        return validate_json_view(view, batch_offset, file_length);
    }

    if body.len().is_multiple_of(2) && body.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut decoded = Zeroizing::new(Vec::new());
        if decoded.try_reserve_exact(body.len() / 2).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(
                "Unable to allocate decode buffer for hex DataMap",
            ));
        }
        decoded.resize(body.len() / 2, 0);
        hex::decode_to_slice(body, &mut decoded).map_err(|_| {
            S3nomiError::server_fake_commit_detected(
                "Committed Autonomi DataMap contains malformed hex",
            )
        })?;
        if let Ok(view) = serde_json::from_slice::<JsonDataMapView>(&decoded) {
            return validate_json_view(view, batch_offset, file_length);
        }
        // Binary bincode v1 layout:
        // [1B version=1][8B LE count][count * (8B index + 32B dst + 32B src + 8B src_size)][1B child_tag (+ 8B LE depth)]
        let bytes = &decoded[..];
        let mut cur = 0usize;
        let ver = *bytes.get(cur).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected("Truncated binary Autonomi DataMap")
        })?;
        cur += 1;
        if ver != 1 {
            return Err(S3nomiError::server_fake_commit_detected(
                "Unsupported binary Autonomi DataMap version",
            ));
        }
        let count_raw = bytes.get(cur..cur + 8).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected("Truncated binary Autonomi DataMap count")
        })?;
        cur += 8;
        let count_arr: [u8; 8] = count_raw.try_into().map_err(|_| {
            S3nomiError::server_fake_commit_detected("Malformed binary Autonomi DataMap count")
        })?;
        let count = usize::try_from(u64::from_le_bytes(count_arr)).map_err(|_| {
            S3nomiError::server_fake_commit_detected("Binary Autonomi DataMap chunk count overflow")
        })?;
        if count == 0 || count > MAX_DATAMAP_CHUNKS {
            return Err(S3nomiError::server_fake_commit_detected(
                "Binary Autonomi DataMap chunk count invalid",
            ));
        }
        let entries_bytes = count.checked_mul(80).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected("Binary Autonomi DataMap size overflow")
        })?;
        let entries_end = cur.checked_add(entries_bytes).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected("Binary Autonomi DataMap offset overflow")
        })?;
        let table = bytes.get(cur..entries_end).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected(
                "Truncated binary Autonomi DataMap chunk table",
            )
        })?;
        cur = entries_end;
        let mut entries = Vec::with_capacity(count);
        for chunk_rec in table.chunks_exact(80) {
            let idx_arr: [u8; 8] = chunk_rec[0..8].try_into().map_err(|_| {
                S3nomiError::server_fake_commit_detected("Malformed binary DataMap index")
            })?;
            let sz_arr: [u8; 8] = chunk_rec[72..80].try_into().map_err(|_| {
                S3nomiError::server_fake_commit_detected("Malformed binary DataMap chunk size")
            })?;
            entries.push((u64::from_le_bytes(idx_arr), u64::from_le_bytes(sz_arr)));
        }
        let child_tag = *bytes.get(cur).ok_or_else(|| {
            S3nomiError::server_fake_commit_detected("Truncated binary Autonomi DataMap trailer")
        })?;
        cur += 1;
        let is_child = match child_tag {
            0 if cur == bytes.len() => false,
            1 if cur + 8 == bytes.len() => true,
            _ => {
                return Err(S3nomiError::server_fake_commit_detected(
                    "Malformed binary Autonomi DataMap child trailer",
                ));
            }
        };
        return validate_chunk_table(&entries, is_child, batch_offset, file_length);
    }

    Err(S3nomiError::server_fake_commit_detected(
        "Unrecognized autonomi:// DataMap encoding",
    ))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod probe_thread_stack_tests {
    use super::run_blocking_http_probe;

    #[inline(never)]
    fn probe_four_mib_stack_frame() -> u8 {
        let mut frame = [0u8; 4 * 1024 * 1024];
        frame[0] = std::hint::black_box(0x42);
        frame[frame.len() / 2] = std::hint::black_box(0x24);
        frame[frame.len() - 1] = std::hint::black_box(0x99);
        let probe_ref = std::hint::black_box(&frame);
        std::hint::black_box(
            probe_ref[0] ^ probe_ref[probe_ref.len() / 2] ^ probe_ref[probe_ref.len() - 1],
        )
    }

    #[test]
    fn blocking_http_probe_inside_tokio_runtime_executes_four_mib_stack_frame() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_stack_size(1024 * 1024)
            .enable_all()
            .build()
            .expect("build constrained tokio runtime");
        let checksum = rt
            .block_on(async {
                tokio::spawn(async { run_blocking_http_probe(probe_four_mib_stack_frame) })
                    .await
                    .expect("join tokio task")
            })
            .expect("probe must succeed on dedicated 8 MiB stack");
        assert_eq!(checksum, 0x42 ^ 0x24 ^ 0x99);
    }
}
