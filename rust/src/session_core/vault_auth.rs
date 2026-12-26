use crate::api::client::config::{
    ActiveBucketDataMapPosture, BucketVaultStatus, ConnectionConfig, DataMapEncryptionPostureMode,
    GuardianQuorumProgress, PassphraseRating, PassphraseStrengthInfo, VaultUnlockPosture,
};
use crate::crypto_v3::{
    build_vault_canary_v3, ct_eq_bytes, decode_tenant_datamap_pubkey_b64,
    derive_tenant_datamap_keypair_v1, open_first_chunk_v3_preview,
    tenant_datamap_pubkey_fingerprint_hex, verify_vault_canary_v3, MlockedSecret32,
    ENVELOPE_HEADER_LEN, ENVELOPE_MAGIC_V3, ENVELOPE_OVERHEAD_LEN, STREAM_FRAME_WIRE_LEN,
};
use crate::errors::{S3nomiError, S3nomiErrorCode};
use crate::guardian_recovery::{parse_guardian_share_v1_frame, GuardianShareCardV1};
use crate::local_profile::ProfilePathMode;
use crate::s3_client::{
    cached_bucket_datamap_policy, clear_bucket_datamap_policies_for_client,
    clear_bucket_datamap_policy, parse_structured_http_error_prefix, record_bucket_datamap_policy,
    BucketDataMapPolicyMode, S3HttpClient, TenantQuotaHeaders,
};
use crate::s3_utils::{
    ensure_endpoint_secure_transport, is_endpoint_secure, is_reserved_vault_sentinel_key,
    is_strict_dns_datamap_bucket_name, is_vault_canary_key, normalize_bucket_name,
    validate_bucket_name, validate_tenant_name, INSECURE_ENDPOINT_ERROR, VAULT_CANARY_OBJECT_KEY,
};
use std::collections::HashSet;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub enum KeyDerivationPrep {
    Cached([u8; 32]),
    NeedDerive {
        passphrase: Zeroizing<String>,
        tenant: String,
    },
}

pub struct ConfigChangeDiff {
    pub context_changed: bool,
    pub secret_key_changed: bool,
    pub credentials_changed: bool,
    pub next_derived_key: Option<Zeroizing<[u8; 32]>>,
    pub next_keyless_vault_key: Option<Zeroizing<[u8; 32]>>,
}

pub struct GatewayPreflightInput {
    pub endpoint: String,
    pub configured_bucket: String,
    pub configured_tenant: String,
    pub http_client: S3HttpClient,
    pub metrics_token: Option<Zeroizing<String>>,
    pub has_vault_key: bool,
}

pub struct GatewayPreflightOutput {
    pub http_client: S3HttpClient,
    pub configured_bucket: String,
    pub remote_buckets: Vec<String>,
    pub quota_hdrs: TenantQuotaHeaders,
    pub effective_tenant: String,
    pub metrics_token: Option<Zeroizing<String>>,
}

pub struct BucketVaultVerifyFailure {
    pub error: S3nomiError,
    pub invalidate_bucket_cache: bool,
}

pub enum StagedGuardianShareStatus {
    Incomplete(GuardianQuorumProgress),
    ReadyToCombine {
        cards: Vec<GuardianShareCardV1>,
        manifest: Option<Zeroizing<Vec<u8>>>,
        progress: GuardianQuorumProgress,
    },
}

#[inline]
fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Encapsulates S3/vault credentials, cached 256-bit Argon2id master key, `S3HttpClient`
/// cancellation lifecycle, gateway tenant pre-flight, and per-bucket `.s3nomi-vault-canary.v3`
/// verification cache (`30.11`).
pub struct VaultAuthState {
    config: ConnectionConfig,
    derived_key: Option<MlockedSecret32>,
    cached_datamap_pubkey_b64: Option<String>,
    cached_datamap_fingerprint_short: Option<String>,
    cached_datamap_pubkey_error: Option<String>,
    keyless_vault_key: Option<MlockedSecret32>,
    path_mode: ProfilePathMode,
    path_mode_explicit: bool,
    unlock_posture: VaultUnlockPosture,
    pending_recovery_kit_save_gate: bool,
    http_client: S3HttpClient,
    metrics_token: Option<Zeroizing<String>>,
    is_worker_session: bool,
    is_worker_scoped_session: bool,
    explicitly_cancelled: bool,
    transfer_group_id: Option<String>,
    gateway_session_active: bool,
    vault_canary_guard_enabled: bool,
    /// `(normalized_endpoint, trimmed_tenant, blake3_hash(derived_key))` binding for `verified_vault_buckets`.
    verified_vault_context: Option<(String, String, [u8; 32])>,
    verified_vault_buckets: HashSet<String>,
    pending_guardian_shares: Vec<GuardianShareCardV1>,
    pending_guardian_manifest: Option<Zeroizing<Vec<u8>>>,
    pending_unsealed_guardian_manifest: Option<Zeroizing<Vec<u8>>>,
    qr_scan_checkpoint: Option<QrScanRollbackCheckpoint>,
}

impl Zeroize for VaultAuthState {
    fn zeroize(&mut self) {
        self.config.zeroize();
        if let Some(key) = self.derived_key.as_mut() {
            key.zeroize();
        }
        self.derived_key = None;
        self.cached_datamap_pubkey_b64 = None;
        self.cached_datamap_fingerprint_short = None;
        self.cached_datamap_pubkey_error = None;
        if let Some(vk) = self.keyless_vault_key.as_mut() {
            vk.zeroize();
        }
        self.keyless_vault_key = None;
        self.path_mode = ProfilePathMode::Siv;
        self.path_mode_explicit = false;
        self.pending_recovery_kit_save_gate = false;
        self.http_client.zeroize();
        if let Some(tok) = self.metrics_token.as_mut() {
            tok.zeroize();
        }
        self.metrics_token = None;
        if let Some(mut gid) = self.transfer_group_id.take() {
            gid.zeroize();
        }
        self.clear_verified_vault_cache();
        self.clear_staged_guardian_shares();
        self.clear_qr_scan_rollback_checkpoint();
        self.vault_canary_guard_enabled = false;
        self.gateway_session_active = false;
        if !self.is_worker_session {
            #[cfg(not(target_arch = "wasm32"))]
            {
                let _ = crate::oob_read::scrub_oob_chunk_caches();
            }
        }
    }
}

impl Drop for VaultAuthState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultAuthState {}

impl VaultAuthState {
    pub fn new(config: ConnectionConfig) -> Self {
        let initially_ready = is_endpoint_secure(&config.endpoint)
            && !config.access_key.trim().is_empty()
            && !config.secret_key.trim().is_empty()
            && !config.passphrase.trim().is_empty();
        let http_client = S3HttpClient::new(
            config.endpoint.clone(),
            config.access_key.clone(),
            config.secret_key.clone(),
        );
        let default_path_mode = ProfilePathMode::Siv;
        Self {
            config,
            derived_key: None,
            cached_datamap_pubkey_b64: None,
            cached_datamap_fingerprint_short: None,
            cached_datamap_pubkey_error: None,
            keyless_vault_key: None,
            path_mode: default_path_mode,
            path_mode_explicit: false,
            unlock_posture: VaultUnlockPosture::EphemeralRamOnly,
            pending_recovery_kit_save_gate: false,
            http_client,
            metrics_token: None,
            is_worker_session: false,
            is_worker_scoped_session: false,
            explicitly_cancelled: false,
            transfer_group_id: None,
            gateway_session_active: initially_ready,
            vault_canary_guard_enabled: false,
            verified_vault_context: None,
            verified_vault_buckets: HashSet::new(),
            pending_guardian_shares: Vec::new(),
            pending_guardian_manifest: None,
            pending_unsealed_guardian_manifest: None,
            qr_scan_checkpoint: None,
        }
    }

    pub fn compute_key_commitment(derived_key: &[u8; 32]) -> [u8; 32] {
        *blake3::hash(derived_key).as_bytes()
    }

    pub fn config(&self) -> &ConnectionConfig {
        &self.config
    }

    pub fn set_config_bucket(&mut self, bucket: String) {
        self.config.bucket = bucket;
    }

    pub fn normalized_endpoint_key(&self) -> String {
        self.config
            .endpoint
            .trim()
            .trim_end_matches('/')
            .to_string()
    }

    pub const fn is_worker_session(&self) -> bool {
        self.is_worker_session
    }

    pub const fn is_worker_scoped_session(&self) -> bool {
        self.is_worker_scoped_session
    }

    pub fn mark_as_worker_session(&mut self) {
        self.is_worker_session = true;
        self.gateway_session_active = self.is_ready_for_gateway_session();
    }

    pub fn mark_as_worker_scoped_session(&mut self) {
        self.is_worker_session = true;
        self.is_worker_scoped_session = true;
        self.gateway_session_active = self.is_ready_for_gateway_session();
    }

    pub fn set_transfer_group_id(&mut self, group_id: String) {
        self.is_worker_session = true;
        self.is_worker_scoped_session = true;
        self.gateway_session_active = self.is_ready_for_gateway_session();
        let clean_gid = group_id.trim().to_string();
        if clean_gid.is_empty() {
            if let Some(mut prev) = self.transfer_group_id.take() {
                prev.zeroize();
            }
            return;
        }
        let ep = self.normalized_endpoint_key();
        let clean_bucket = normalize_bucket_name(&self.config.bucket).to_string();
        self.http_client.cancel_flag =
            crate::s3_client::register_transfer_group_flag(&ep, &clean_bucket, &clean_gid);
        self.transfer_group_id = Some(clean_gid);
    }

    pub fn copy_cached_secrets_into(&self, target: &mut VaultAuthState) {
        if let Some(ref key) = self.derived_key {
            if key.is_non_zero() {
                target.set_derived_key(*key.expose());
            }
        }
        if let Some(ref vk) = self.keyless_vault_key {
            if vk.is_non_zero() {
                target.set_keyless_vault_key(Some(*vk.expose()));
            }
        }
        target.path_mode = self.path_mode;
        target.path_mode_explicit = self.path_mode_explicit;
        target.unlock_posture = self.unlock_posture;
        target.pending_recovery_kit_save_gate = self.pending_recovery_kit_save_gate;
        if let Some(ref tok) = self.metrics_token {
            target.metrics_token = Some(tok.clone());
        }
        if self.vault_canary_guard_enabled {
            target.vault_canary_guard_enabled = true;
        }
        if let Some(ref ctx) = self.verified_vault_context {
            target.verified_vault_context = Some(ctx.clone());
            target.verified_vault_buckets = self.verified_vault_buckets.clone();
        }
    }

    pub const fn get_unlock_posture(&self) -> VaultUnlockPosture {
        self.unlock_posture
    }

    pub fn set_unlock_posture(&mut self, posture: VaultUnlockPosture) {
        self.unlock_posture = posture;
    }

    pub const fn path_mode(&self) -> ProfilePathMode {
        self.path_mode
    }

    pub const fn is_path_mode_explicit(&self) -> bool {
        self.path_mode_explicit
    }

    pub fn set_path_mode(&mut self, mode: ProfilePathMode) {
        self.path_mode = mode;
        self.path_mode_explicit = true;
    }

    pub fn set_path_mode_default(&mut self, mode: ProfilePathMode) {
        self.path_mode = mode;
        self.path_mode_explicit = false;
    }

    pub fn cached_derived_key(&self) -> Option<[u8; 32]> {
        self.derived_key
            .as_ref()
            .filter(|k| k.is_non_zero())
            .map(|k| *k.expose())
    }

    pub const fn is_recovery_kit_backup_required(&self) -> bool {
        self.pending_recovery_kit_save_gate
    }

    pub fn set_recovery_kit_backup_required(&mut self, required: bool) {
        self.pending_recovery_kit_save_gate = required;
    }

    pub fn confirm_recovery_kit_backup_saved(&mut self) {
        self.pending_recovery_kit_save_gate = false;
    }

    pub fn ensure_recovery_kit_backup_not_pending(&self) -> Result<(), S3nomiError> {
        if self.pending_recovery_kit_save_gate {
            return Err(S3nomiError::recovery_kit_backup_required(
                "Save and confirm your Complete Recovery Kit before uploading or initializing vault objects",
            ));
        }
        Ok(())
    }

    pub fn keyless_vault_key(&self) -> Option<[u8; 32]> {
        self.keyless_vault_key
            .as_ref()
            .filter(|k| k.is_non_zero())
            .map(|k| *k.expose())
    }

    pub fn set_keyless_vault_key(&mut self, mut vk: Option<[u8; 32]>) {
        if let Some(mut old) = self.keyless_vault_key.take() {
            old.zeroize();
        }
        if let Some(mut key) = vk.take() {
            self.keyless_vault_key = MlockedSecret32::try_new_nonzero(key).ok();
            key.zeroize();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_worker_session(&mut self, is_worker: bool) {
        self.is_worker_session = is_worker;
    }

    fn is_ready_for_gateway_session(&self) -> bool {
        is_endpoint_secure(&self.config.endpoint)
            && self.http_client.is_configured()
            && self.has_vault_key_configured()
    }

    pub fn is_gateway_session_active(&self) -> bool {
        self.gateway_session_active && self.is_ready_for_gateway_session()
    }

    pub fn set_gateway_session_active(&mut self, active: bool) {
        self.gateway_session_active = active && self.is_ready_for_gateway_session();
    }

    pub fn has_vault_key_configured(&self) -> bool {
        self.has_cached_vault_key() || !self.config.passphrase.trim().is_empty()
    }

    pub fn has_cached_vault_key(&self) -> bool {
        self.derived_key.as_ref().is_some_and(|k| k.is_non_zero())
    }

    pub fn export_cached_vault_key_hex(&self) -> Option<String> {
        self.derived_key
            .as_ref()
            .filter(|k| k.is_non_zero())
            .map(|k| hex::encode(k.expose()))
    }

    pub fn set_derived_key(&mut self, mut derived_key: [u8; 32]) {
        self.config.passphrase.zeroize();
        self.config.passphrase.clear();
        if let Some(mut old_vk) = self.keyless_vault_key.take() {
            old_vk.zeroize();
        }
        if let Ok(mlocked) = MlockedSecret32::try_new_nonzero(derived_key) {
            let new_hash = Self::compute_key_commitment(mlocked.expose());
            if self
                .verified_vault_context
                .as_ref()
                .is_some_and(|(_, _, kh)| kh != &new_hash)
            {
                self.clear_verified_vault_cache();
            }
            if let Some(mut old) = self.derived_key.take() {
                old.zeroize();
            }
            self.derived_key = Some(mlocked);
            self.refresh_cached_datamap_pubkey();
        } else {
            self.clear_verified_vault_cache();
            if let Some(mut old) = self.derived_key.take() {
                old.zeroize();
            }
            self.cached_datamap_pubkey_b64 = None;
            self.cached_datamap_fingerprint_short = None;
            self.cached_datamap_pubkey_error = None;
            self.pending_recovery_kit_save_gate = false;
            self.gateway_session_active = false;
        }
        derived_key.zeroize();
    }

    fn refresh_cached_datamap_pubkey(&mut self) {
        match self.derived_key.as_ref() {
            Some(m) => {
                match derive_tenant_datamap_keypair_v1(m.expose()).and_then(|kp| {
                    let pk_b64 = kp.pubkey_b64()?;
                    let fp_hex = kp.fingerprint_hex();
                    let short_fp = fp_hex.chars().take(16).collect::<String>();
                    Ok((pk_b64, short_fp))
                }) {
                    Ok((pk_b64, short_fp)) => {
                        self.cached_datamap_pubkey_b64 = Some(pk_b64);
                        self.cached_datamap_fingerprint_short = Some(short_fp);
                        self.cached_datamap_pubkey_error = None;
                    }
                    Err(e) => {
                        self.cached_datamap_pubkey_b64 = None;
                        self.cached_datamap_fingerprint_short = None;
                        self.cached_datamap_pubkey_error = Some(e.message);
                    }
                }
            }
            None => {
                self.cached_datamap_pubkey_b64 = None;
                self.cached_datamap_fingerprint_short = None;
                self.cached_datamap_pubkey_error = None;
            }
        }
    }

    pub fn prepare_key_derivation(&self) -> Result<KeyDerivationPrep, S3nomiError> {
        if let Some(key) = self.derived_key.as_ref().filter(|k| k.is_non_zero()) {
            return Ok(KeyDerivationPrep::Cached(*key.expose()));
        }
        if self.config.passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }
        if self.config.tenant.trim().is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        Ok(KeyDerivationPrep::NeedDerive {
            passphrase: Zeroizing::new(self.config.passphrase.clone()),
            tenant: self.config.tenant.trim().to_string(),
        })
    }

    pub fn commit_derived_key_after_kdf(
        &mut self,
        passphrase: &str,
        tenant: &str,
        derived: Zeroizing<[u8; 32]>,
    ) -> Result<[u8; 32], S3nomiError> {
        if let Some(existing) = self.derived_key.as_ref().filter(|k| k.is_non_zero()) {
            if self.config.tenant.trim() == tenant {
                return Ok(*existing.expose());
            }
        }
        if self.config.passphrase.as_str() == passphrase && self.config.tenant.trim() == tenant {
            let mlocked = MlockedSecret32::try_new_nonzero(*derived).map_err(|_| {
                S3nomiError::missing_vault_key("Derived vault master key must not be all zeros")
            })?;
            let kp = derive_tenant_datamap_keypair_v1(mlocked.expose())?;
            let pk_b64 = kp.pubkey_b64()?;
            let short_fp = kp.fingerprint_hex().chars().take(16).collect::<String>();
            self.cached_datamap_pubkey_b64 = Some(pk_b64);
            self.cached_datamap_fingerprint_short = Some(short_fp);
            self.cached_datamap_pubkey_error = None;
            self.derived_key = Some(mlocked);
        } else if self.config.passphrase.trim().is_empty() {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        } else if self.config.tenant.trim().is_empty() {
            return Err(S3nomiError::invalid_tenant_name(
                "Tenant ID is required for domain-separated Argon2id key derivation",
            ));
        }
        Ok(*derived)
    }

    pub fn set_metrics_token(&mut self, mut token: Option<String>) {
        let cleaned = token
            .as_ref()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(Zeroizing::new);
        if let Some(t) = token.as_mut() {
            t.zeroize();
        }
        if let Some(mut prev) = self.metrics_token.take() {
            prev.zeroize();
        }
        self.metrics_token = cleaned;
    }

    pub fn metrics_token(&self) -> Option<String> {
        self.metrics_token.as_ref().map(|t| (**t).clone())
    }

    pub fn effective_metrics_token(&self) -> Option<Zeroizing<String>> {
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

    pub const fn is_vault_canary_guard_enabled(&self) -> bool {
        self.vault_canary_guard_enabled
    }

    pub fn enable_vault_canary_guard(&mut self) {
        self.vault_canary_guard_enabled = true;
    }

    pub fn clear_verified_vault_cache(&mut self) {
        if let Some((mut ep, mut ten, mut kh)) = self.verified_vault_context.take() {
            ep.zeroize();
            ten.zeroize();
            kh.zeroize();
        }
        for mut b in self.verified_vault_buckets.drain() {
            b.zeroize();
        }
    }

    pub fn remove_verified_vault_bucket(&mut self, bucket: &str) {
        self.verified_vault_buckets.remove(bucket);
    }

    pub fn invalidate_bucket_verification(&mut self, clean_bucket: &str, is_active_bucket: bool) {
        self.verified_vault_buckets.remove(clean_bucket);
        if is_active_bucket {
            self.gateway_session_active = false;
        }
    }

    pub fn is_bucket_vault_verified(&self, bucket: &str, key_hash: &[u8; 32]) -> bool {
        let clean_bucket = normalize_bucket_name(bucket);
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

    pub fn should_verify_bucket_vault_for_write(&self, clean_bucket: &str) -> bool {
        if !self.vault_canary_guard_enabled || self.is_worker_session {
            return false;
        }
        if let Some(ref key) = self.derived_key {
            let kh = Self::compute_key_commitment(key.expose());
            !self.is_bucket_vault_verified(clean_bucket, &kh)
        } else {
            true
        }
    }

    pub fn record_bucket_vault_verified(&mut self, bucket: &str, tenant: &str, key_hash: [u8; 32]) {
        let clean_bucket = normalize_bucket_name(bucket);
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

    pub fn apply_resolved_gateway_tenant(&mut self, resolved_tenant: &str) {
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

    pub fn resolve_and_verify_gateway_tenant(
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

    pub fn active_bucket_datamap_posture_nonblocking(
        &self,
        bucket_override: Option<&str>,
    ) -> ActiveBucketDataMapPosture {
        let clean_bucket =
            normalize_bucket_name(bucket_override.unwrap_or(&self.config.bucket)).to_string();
        if clean_bucket.is_empty() {
            let mode = if self.derived_key.is_some() {
                DataMapEncryptionPostureMode::Unconfigured
            } else {
                DataMapEncryptionPostureMode::Unkeyed
            };
            return ActiveBucketDataMapPosture {
                bucket: clean_bucket,
                mode,
                key_fingerprint_short: self.cached_datamap_fingerprint_short.clone(),
            };
        }
        match cached_bucket_datamap_policy(
            &self.http_client.endpoint,
            &self.http_client.access_key,
            &clean_bucket,
        ) {
            Some(BucketDataMapPolicyMode::GatewayInterop) => ActiveBucketDataMapPosture {
                bucket: clean_bucket,
                mode: DataMapEncryptionPostureMode::GatewayInterop,
                key_fingerprint_short: None,
            },
            Some(BucketDataMapPolicyMode::TenantSealed) => ActiveBucketDataMapPosture {
                bucket: clean_bucket,
                mode: DataMapEncryptionPostureMode::TenantSealed,
                key_fingerprint_short: self.cached_datamap_fingerprint_short.clone(),
            },
            None | Some(BucketDataMapPolicyMode::Unconfigured) => {
                if self.derived_key.is_some() {
                    ActiveBucketDataMapPosture {
                        bucket: clean_bucket,
                        mode: DataMapEncryptionPostureMode::Unconfigured,
                        key_fingerprint_short: self.cached_datamap_fingerprint_short.clone(),
                    }
                } else {
                    ActiveBucketDataMapPosture {
                        bucket: clean_bucket,
                        mode: DataMapEncryptionPostureMode::Unkeyed,
                        key_fingerprint_short: None,
                    }
                }
            }
        }
    }

    pub fn is_http_client_configured(&self) -> bool {
        self.http_client.is_configured()
    }

    fn attach_datamap_pubkey_for_bucket(&self, client: &mut S3HttpClient, bucket: &str) {
        let clean_bucket = normalize_bucket_name(bucket);
        if !clean_bucket.is_empty()
            && matches!(
                cached_bucket_datamap_policy(&client.endpoint, &client.access_key, clean_bucket),
                Some(
                    BucketDataMapPolicyMode::GatewayInterop | BucketDataMapPolicyMode::Unconfigured
                )
            )
        {
            client.datamap_pubkey = None;
            client.datamap_pubkey_error = None;
            client.datamap_pubkey_explicit = false;
            return;
        }
        if let Some(ref err_msg) = self.cached_datamap_pubkey_error {
            client.datamap_pubkey = None;
            client.datamap_pubkey_error = Some(err_msg.clone());
            client.datamap_pubkey_explicit = false;
            return;
        }
        if self.derived_key.is_some() && self.cached_datamap_pubkey_b64.is_none() {
            client.datamap_pubkey = None;
            client.datamap_pubkey_error = Some(
                "Tenant DataMap public key derivation failed for the unlocked vault key"
                    .to_string(),
            );
            client.datamap_pubkey_explicit = false;
            return;
        }
        client.datamap_pubkey = self.cached_datamap_pubkey_b64.clone();
        client.datamap_pubkey_error = None;
        client.datamap_pubkey_explicit = false;
    }

    pub fn clone_http_client(&self) -> S3HttpClient {
        let mut client = self.http_client.clone();
        if !self.is_worker_session
            && !self.explicitly_cancelled
            && self.transfer_group_id.is_none()
            && client.is_cancelled()
        {
            client.cancel_flag = crate::s3_client::current_endpoint_cancel_flag(&client.endpoint);
        }
        self.attach_datamap_pubkey_for_bucket(&mut client, &self.config.bucket);
        client
    }

    pub fn clone_http_client_for_bucket(&self, target_bucket: &str) -> S3HttpClient {
        let mut client = self.http_client.clone();
        self.attach_datamap_pubkey_for_bucket(&mut client, target_bucket);
        if self.is_worker_session || self.explicitly_cancelled || self.transfer_group_id.is_some() {
            return client;
        }
        let clean_bucket = normalize_bucket_name(target_bucket);
        if !clean_bucket.is_empty() {
            client.cancel_flag =
                crate::s3_client::current_bucket_cancel_flag(&client.endpoint, clean_bucket);
        } else if client.is_cancelled() {
            client.cancel_flag = crate::s3_client::current_endpoint_cancel_flag(&client.endpoint);
        }
        client
    }

    pub fn require_http_client(&self) -> Result<S3HttpClient, S3nomiError> {
        if !self.http_client.is_configured() {
            if self.config.endpoint.trim().is_empty() {
                return Err(S3nomiError::invalid_endpoint(
                    "Not connected to an s3nomi gateway",
                ));
            }
            return Err(S3nomiError::auth_failed(
                "Not connected to an s3nomi gateway",
            ));
        }
        if !is_endpoint_secure(&self.config.endpoint) {
            return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
        }
        Ok(self.clone_http_client())
    }

    pub fn require_http_client_for_bucket(
        &self,
        target_bucket: &str,
    ) -> Result<S3HttpClient, S3nomiError> {
        if !self.http_client.is_configured() {
            if self.config.endpoint.trim().is_empty() {
                return Err(S3nomiError::invalid_endpoint(
                    "Not connected to an s3nomi gateway",
                ));
            }
            return Err(S3nomiError::auth_failed(
                "Not connected to an s3nomi gateway",
            ));
        }
        if !is_endpoint_secure(&self.config.endpoint) {
            return Err(S3nomiError::insecure_endpoint(INSECURE_ENDPOINT_ERROR));
        }
        Ok(self.clone_http_client_for_bucket(target_bucket))
    }

    pub fn cancel_active_transfers(&mut self) {
        self.explicitly_cancelled = false;
        let _ = self.http_client.cancel_and_reset();
    }

    pub fn set_transfer_cancelled(&mut self, cancelled: bool) {
        if !self.is_worker_session
            && !self.explicitly_cancelled
            && self.transfer_group_id.is_none()
            && self.http_client.is_cancelled()
        {
            self.http_client.cancel_flag =
                crate::s3_client::current_endpoint_cancel_flag(&self.http_client.endpoint);
        }
        self.explicitly_cancelled = cancelled;
        self.http_client.set_cancelled(cancelled);
    }

    pub fn lock_vault(&mut self) {
        self.explicitly_cancelled = false;
        let _ = self.http_client.cancel_and_reset();
        if !self.is_worker_session {
            self.http_client.clear_advisory_headers();
            clear_bucket_datamap_policies_for_client(
                &self.http_client.endpoint,
                &self.http_client.access_key,
            );
        }
        self.config.passphrase.zeroize();
        self.config.passphrase.clear();
        if let Some(mut key) = self.derived_key.take() {
            key.zeroize();
        }
        self.cached_datamap_pubkey_b64 = None;
        self.cached_datamap_fingerprint_short = None;
        self.cached_datamap_pubkey_error = None;
        if let Some(mut vk) = self.keyless_vault_key.take() {
            vk.zeroize();
        }
        self.pending_recovery_kit_save_gate = false;
        self.clear_verified_vault_cache();
        self.clear_staged_guardian_shares();
        self.clear_qr_scan_rollback_checkpoint();
        self.vault_canary_guard_enabled = false;
        self.gateway_session_active = false;
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = crate::oob_read::scrub_oob_chunk_caches();
        }
    }

    pub fn forget_credentials(&mut self) {
        self.explicitly_cancelled = false;
        let _ = self.http_client.cancel_and_reset();
        if !self.is_worker_session {
            self.http_client.clear_advisory_headers();
            clear_bucket_datamap_policies_for_client(
                &self.http_client.endpoint,
                &self.http_client.access_key,
            );
        }
        self.config.access_key.zeroize();
        self.config.access_key.clear();
        self.config.secret_key.zeroize();
        self.config.secret_key.clear();
        self.config.passphrase.zeroize();
        self.config.passphrase.clear();
        if let Some(mut key) = self.derived_key.take() {
            key.zeroize();
        }
        self.cached_datamap_pubkey_b64 = None;
        self.cached_datamap_fingerprint_short = None;
        self.cached_datamap_pubkey_error = None;
        if let Some(mut vk) = self.keyless_vault_key.take() {
            vk.zeroize();
        }
        self.path_mode = ProfilePathMode::Siv;
        self.path_mode_explicit = false;
        self.pending_recovery_kit_save_gate = false;
        if let Some(mut tok) = self.metrics_token.take() {
            tok.zeroize();
        }
        self.http_client.zeroize();
        self.http_client =
            S3HttpClient::new(self.config.endpoint.clone(), String::new(), String::new());
        self.clear_verified_vault_cache();
        self.clear_staged_guardian_shares();
        self.clear_qr_scan_rollback_checkpoint();
        self.vault_canary_guard_enabled = false;
        self.gateway_session_active = false;
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = crate::oob_read::scrub_oob_chunk_caches();
        }
    }

    pub fn classify_config_change(&self, next: &ConnectionConfig) -> ConfigChangeDiff {
        let endpoint_changed = next.endpoint.trim().trim_end_matches('/')
            != self.config.endpoint.trim().trim_end_matches('/');
        let tenant_changed = next.tenant.trim() != self.config.tenant.trim();
        let access_key_changed = next.access_key.trim() != self.config.access_key.trim();
        let secret_key_changed = next.secret_key.trim() != self.config.secret_key.trim();
        let credentials_changed = access_key_changed || secret_key_changed;
        let vault_identity_changed = endpoint_changed
            || tenant_changed
            || (self.config.tenant.trim().is_empty() && credentials_changed);
        let context_changed = vault_identity_changed;
        let new_pass_trimmed = next.passphrase.trim();
        let cached_master = self
            .derived_key
            .as_ref()
            .filter(|k| k.is_non_zero())
            .map(|k| Zeroizing::new(*k.expose()));
        let next_derived_key = if !new_pass_trimmed.is_empty() {
            if next.passphrase == self.config.passphrase && !tenant_changed {
                cached_master
            } else {
                None
            }
        } else if !vault_identity_changed && self.config.passphrase.trim().is_empty() {
            cached_master
        } else {
            None
        };
        let next_keyless_vault_key = if !vault_identity_changed
            && new_pass_trimmed.is_empty()
            && self.config.passphrase.trim().is_empty()
            && next_derived_key.is_some()
        {
            self.keyless_vault_key
                .as_ref()
                .filter(|k| k.is_non_zero())
                .map(|k| Zeroizing::new(*k.expose()))
        } else {
            None
        };
        ConfigChangeDiff {
            context_changed,
            secret_key_changed,
            credentials_changed,
            next_derived_key,
            next_keyless_vault_key,
        }
    }

    pub fn apply_updated_config(&mut self, config: ConnectionConfig, diff: ConfigChangeDiff) {
        let auth_or_context_changed =
            diff.context_changed || diff.credentials_changed || diff.secret_key_changed;
        if auth_or_context_changed {
            // Cancel and reset the outgoing client before replacing it so every
            // in-flight worker holding an Arc clone of the outgoing CancelToken
            // aborts immediately, while the replacement client receives a fresh
            // uncancelled token for the new endpoint/credentials.
            let _ = self.http_client.cancel_and_reset();
            if !self.is_worker_session {
                self.http_client.clear_advisory_headers();
                #[cfg(not(target_arch = "wasm32"))]
                {
                    let _ = crate::oob_read::scrub_oob_chunk_caches();
                }
            }
            if let Some(mut tok) = self.metrics_token.take() {
                tok.zeroize();
            }
        }
        let http_client = S3HttpClient::new(
            config.endpoint.clone(),
            config.access_key.clone(),
            config.secret_key.clone(),
        );
        if auth_or_context_changed && !self.is_worker_session {
            http_client.clear_advisory_headers();
            clear_bucket_datamap_policies_for_client(
                &self.http_client.endpoint,
                &self.http_client.access_key,
            );
        }
        if auth_or_context_changed || diff.next_derived_key.is_none() {
            self.clear_verified_vault_cache();
        }
        if diff.context_changed {
            self.clear_staged_guardian_shares();
            self.vault_canary_guard_enabled = false;
        }
        if diff.context_changed || diff.next_derived_key.is_none() {
            self.pending_recovery_kit_save_gate = false;
        }
        if let Some(mut prev_key) = self.derived_key.take() {
            prev_key.zeroize();
        }
        self.derived_key = diff.next_derived_key.and_then(|mut k| {
            let out = MlockedSecret32::try_new_nonzero(*k).ok();
            k.zeroize();
            out
        });
        self.refresh_cached_datamap_pubkey();
        if let Some(mut prev_vk) = self.keyless_vault_key.take() {
            prev_vk.zeroize();
        }
        self.keyless_vault_key = diff.next_keyless_vault_key.and_then(|mut k| {
            let out = MlockedSecret32::try_new_nonzero(*k).ok();
            k.zeroize();
            out
        });
        self.http_client.zeroize();
        self.http_client = http_client;
        self.explicitly_cancelled = false;
        self.config.zeroize();
        self.config = config;
        if !self.path_mode_explicit && diff.context_changed && self.derived_key.is_none() {
            self.path_mode = ProfilePathMode::Siv;
        }
        if diff.context_changed || diff.credentials_changed || !self.is_ready_for_gateway_session()
        {
            self.gateway_session_active = self.is_ready_for_gateway_session()
                && !diff.context_changed
                && !diff.credentials_changed;
        }
    }

    pub fn snapshot_gateway_preflight(&self) -> GatewayPreflightInput {
        GatewayPreflightInput {
            endpoint: self.config.endpoint.clone(),
            configured_bucket: self.config.bucket.trim().to_string(),
            configured_tenant: self.config.tenant.clone(),
            http_client: self.clone_http_client(),
            metrics_token: self.effective_metrics_token(),
            has_vault_key: self.has_vault_key_configured(),
        }
    }

    /// Shared gateway pre-flight (`30.11`): validates transport security, tenant & bucket syntax,
    /// S3 credentials, and vault key presence, then executes `ListBuckets` (`GET /`) and verifies
    /// the gateway-reported `tenant_id` against `configured_tenant`.
    pub fn resolve_and_verify_gateway_preflight(
        input: GatewayPreflightInput,
    ) -> Result<GatewayPreflightOutput, S3nomiError> {
        ensure_endpoint_secure_transport(&input.endpoint)?;
        if !input.configured_tenant.trim().is_empty() {
            validate_tenant_name(input.configured_tenant.trim())?;
        }
        if !input.configured_bucket.is_empty() {
            validate_bucket_name(&input.configured_bucket)?;
        }
        if !input.http_client.is_configured() {
            return Err(S3nomiError::auth_failed(
                "AWS Access Key ID and Secret Access Key are required to authenticate with s3nomi",
            ));
        }
        if !input.has_vault_key {
            return Err(S3nomiError::missing_vault_key(
                "Vault passphrase is required for zero-knowledge encryption/decryption",
            ));
        }

        let (remote_buckets, quota_hdrs) = input.http_client.list_buckets_with_quota()?;
        let effective_tenant = Self::resolve_and_verify_gateway_tenant(
            &input.configured_tenant,
            quota_hdrs.tenant_id.as_deref(),
        )?;

        Ok(GatewayPreflightOutput {
            http_client: input.http_client,
            configured_bucket: input.configured_bucket,
            remote_buckets,
            quota_hdrs,
            effective_tenant,
            metrics_token: input.metrics_token,
        })
    }

    pub fn clear_staged_guardian_shares(&mut self) {
        let mut taken = std::mem::take(&mut self.pending_guardian_shares);
        for card in &mut taken {
            card.zeroize();
        }
        taken.clear();
        drop(taken);
        if let Some(mut manifest) = self.pending_guardian_manifest.take() {
            manifest.zeroize();
        }
        self.clear_pending_guardian_offline_manifest();
    }

    pub fn set_pending_unsealed_guardian_manifest(&mut self, manifest: Option<Zeroizing<Vec<u8>>>) {
        self.clear_pending_guardian_offline_manifest();
        self.pending_unsealed_guardian_manifest = manifest.filter(|m| !m.is_empty());
    }

    pub fn take_pending_unsealed_guardian_manifest(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.pending_unsealed_guardian_manifest.take()
    }

    pub fn clear_pending_guardian_offline_manifest(&mut self) {
        if let Some(mut manifest) = self.pending_unsealed_guardian_manifest.take() {
            manifest.zeroize();
        }
    }

    pub fn has_pending_unsealed_guardian_manifest(&self) -> bool {
        self.pending_unsealed_guardian_manifest
            .as_ref()
            .is_some_and(|m| !m.is_empty())
    }

    pub fn staged_guardian_quorum_progress(&self) -> Option<GuardianQuorumProgress> {
        let first = self.pending_guardian_shares.first()?;
        let collected = u8::try_from(self.pending_guardian_shares.len()).unwrap_or(u8::MAX);
        Some(GuardianQuorumProgress {
            set_code: hex::encode(&first.set_id[..2]).to_ascii_uppercase(),
            collected_shares: collected,
            required_threshold: first.threshold,
            total_shares: first.total,
            has_manifest_sidecar: self.pending_guardian_manifest.is_some(),
        })
    }

    pub fn stage_guardian_share(
        &mut self,
        card: GuardianShareCardV1,
        manifest_bytes: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<StagedGuardianShareStatus, S3nomiError> {
        let incoming_parsed = parse_guardian_share_v1_frame(&card.wire)?;
        let incoming_manifest = manifest_bytes.filter(|m| !m.is_empty());

        if let Some(existing) = self.pending_guardian_shares.first() {
            let existing_parsed = parse_guardian_share_v1_frame(&existing.wire)?;
            let same_ct = ct_eq_slice(
                existing_parsed.sealed_claim_ciphertext,
                incoming_parsed.sealed_claim_ciphertext,
            );
            if !ct_eq_bytes(&existing.set_id, &card.set_id)
                || existing.threshold != card.threshold
                || existing.total != card.total
                || !same_ct
            {
                return Err(S3nomiError::guardian_set_mismatch(format!(
                    "Staged guardian share belongs to set {} ({}-of-{}), but incoming share belongs to set {} ({}-of-{}) or carries mismatched claim ciphertext",
                    existing.set_badge,
                    existing.threshold,
                    existing.total,
                    card.set_badge,
                    card.threshold,
                    card.total,
                )));
            }
            if self
                .pending_guardian_shares
                .iter()
                .any(|s| s.share_index == card.share_index)
            {
                return Err(S3nomiError::guardian_duplicate_share(format!(
                    "Guardian share #{} for set {} is already staged; provide a distinct helper share",
                    card.share_index, card.set_badge
                )));
            }
        }

        let threshold = usize::from(card.threshold);
        self.pending_guardian_shares.push(card);
        if self.pending_guardian_manifest.is_none() {
            self.pending_guardian_manifest = incoming_manifest;
        }

        let progress = self.staged_guardian_quorum_progress().ok_or_else(|| {
            S3nomiError::internal("Staged guardian quorum progress missing after staging share")
        })?;

        if self.pending_guardian_shares.len() < threshold {
            return Ok(StagedGuardianShareStatus::Incomplete(progress));
        }

        let cards = std::mem::take(&mut self.pending_guardian_shares);
        let manifest = self.pending_guardian_manifest.take();
        Ok(StagedGuardianShareStatus::ReadyToCombine {
            cards,
            manifest,
            progress,
        })
    }
}

struct QrScanRollbackCheckpoint {
    config: ConnectionConfig,
    derived_key: Option<Zeroizing<[u8; 32]>>,
    keyless_vault_key: Option<Zeroizing<[u8; 32]>>,
    path_mode: ProfilePathMode,
    path_mode_explicit: bool,
    unlock_posture: VaultUnlockPosture,
    pending_recovery_kit_save_gate: bool,
    metrics_token: Option<Zeroizing<String>>,
    gateway_session_active: bool,
    vault_canary_guard_enabled: bool,
    verified_vault_context: Option<(String, String, [u8; 32])>,
    verified_vault_buckets: HashSet<String>,
    pending_guardian_shares: Vec<GuardianShareCardV1>,
    pending_guardian_manifest: Option<Zeroizing<Vec<u8>>>,
    pending_unsealed_guardian_manifest: Option<Zeroizing<Vec<u8>>>,
}

impl Zeroize for QrScanRollbackCheckpoint {
    fn zeroize(&mut self) {
        self.config.zeroize();
        if let Some(mut k) = self.derived_key.take() {
            k.zeroize();
        }
        if let Some(mut vk) = self.keyless_vault_key.take() {
            vk.zeroize();
        }
        if let Some(mut tok) = self.metrics_token.take() {
            tok.zeroize();
        }
        if let Some((_, _, mut h)) = self.verified_vault_context.take() {
            h.zeroize();
        }
        for mut b in self.verified_vault_buckets.drain() {
            b.zeroize();
        }
        for share in &mut self.pending_guardian_shares {
            share.zeroize();
        }
        self.pending_guardian_shares.clear();
        if let Some(mut m) = self.pending_guardian_manifest.take() {
            m.zeroize();
        }
        if let Some(mut um) = self.pending_unsealed_guardian_manifest.take() {
            um.zeroize();
        }
    }
}

impl Drop for QrScanRollbackCheckpoint {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for QrScanRollbackCheckpoint {}

impl VaultAuthState {
    pub(crate) fn clear_qr_scan_rollback_checkpoint(&mut self) {
        if let Some(mut cp) = self.qr_scan_checkpoint.take() {
            cp.zeroize();
        }
    }

    pub(crate) fn stash_qr_scan_rollback_checkpoint(&mut self) {
        self.clear_qr_scan_rollback_checkpoint();
        let checkpoint = QrScanRollbackCheckpoint {
            config: self.config.clone(),
            derived_key: self
                .derived_key
                .as_ref()
                .filter(|k| k.is_non_zero())
                .map(|k| Zeroizing::new(*k.expose())),
            keyless_vault_key: self
                .keyless_vault_key
                .as_ref()
                .filter(|k| k.is_non_zero())
                .map(|k| Zeroizing::new(*k.expose())),
            path_mode: self.path_mode,
            path_mode_explicit: self.path_mode_explicit,
            unlock_posture: self.unlock_posture,
            pending_recovery_kit_save_gate: self.pending_recovery_kit_save_gate,
            metrics_token: self.metrics_token.clone(),
            gateway_session_active: self.gateway_session_active,
            vault_canary_guard_enabled: self.vault_canary_guard_enabled,
            verified_vault_context: self.verified_vault_context.clone(),
            verified_vault_buckets: self.verified_vault_buckets.clone(),
            pending_guardian_shares: self.pending_guardian_shares.clone(),
            pending_guardian_manifest: self.pending_guardian_manifest.clone(),
            pending_unsealed_guardian_manifest: self.pending_unsealed_guardian_manifest.clone(),
        };
        self.qr_scan_checkpoint = Some(checkpoint);
    }

    pub(crate) fn restore_or_discard_qr_scan_rollback_checkpoint(&mut self, restore: bool) {
        let Some(mut cp) = self.qr_scan_checkpoint.take() else {
            return;
        };
        if !restore {
            cp.zeroize();
            return;
        }

        if let Some(mut prev_key) = self.derived_key.take() {
            prev_key.zeroize();
        }
        self.derived_key = cp.derived_key.take().and_then(|mut k| {
            let out = MlockedSecret32::try_new_nonzero(*k).ok();
            k.zeroize();
            out
        });
        self.refresh_cached_datamap_pubkey();
        if let Some(mut prev_vk) = self.keyless_vault_key.take() {
            prev_vk.zeroize();
        }
        self.keyless_vault_key = cp.keyless_vault_key.take().and_then(|mut k| {
            let out = MlockedSecret32::try_new_nonzero(*k).ok();
            k.zeroize();
            out
        });

        let restored_cfg = std::mem::replace(&mut cp.config, ConnectionConfig::default_config());
        let http_client = S3HttpClient::new(
            restored_cfg.endpoint.clone(),
            restored_cfg.access_key.clone(),
            restored_cfg.secret_key.clone(),
        );
        if !self.is_worker_session {
            http_client.clear_advisory_headers();
        }
        self.http_client.zeroize();
        self.http_client = http_client;
        self.config.zeroize();
        self.config = restored_cfg;

        self.path_mode = cp.path_mode;
        self.path_mode_explicit = cp.path_mode_explicit;
        self.unlock_posture = cp.unlock_posture;
        self.pending_recovery_kit_save_gate = cp.pending_recovery_kit_save_gate;

        if let Some(mut prev_tok) = self.metrics_token.take() {
            prev_tok.zeroize();
        }
        self.metrics_token = cp.metrics_token.take();
        self.gateway_session_active = cp.gateway_session_active;
        self.vault_canary_guard_enabled = cp.vault_canary_guard_enabled;

        self.clear_verified_vault_cache();
        self.verified_vault_context = cp.verified_vault_context.take();
        self.verified_vault_buckets = std::mem::take(&mut cp.verified_vault_buckets);

        self.clear_staged_guardian_shares();
        self.pending_guardian_shares = std::mem::take(&mut cp.pending_guardian_shares);
        self.pending_guardian_manifest = cp.pending_guardian_manifest.take();
        self.pending_unsealed_guardian_manifest = cp.pending_unsealed_guardian_manifest.take();

        cp.zeroize();
    }
}

/// Lock-free network phase for per-bucket `.s3nomi-vault-canary.v3` verification and optional
/// empty-bucket initialization (`29.5`, `30.11`).
pub fn probe_or_init_bucket_vault_remote(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
    create_canary_if_empty: bool,
) -> Result<BucketVaultStatus, BucketVaultVerifyFailure> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();

    // 1. Inspect the bucket's leading objects (`max-keys=16`):
    //    - Rejects cross-tenant `403 AccessDenied`
    //    - Accepts unmaterialized lazy buckets (`404 NoSuchBucket` -> empty page)
    //    - Detects `.s3nomi-vault-canary.v3` or pre-canary encrypted v3 objects in 1 round-trip
    //    Run canary / passphrase verification BEFORE `datamap-key` fingerprint comparison so
    //    wrong-passphrase and wrong-tenant-case attempts still report `VaultPassphraseMismatch`
    //    / `VaultTenantMismatch` instead of a generic key-fingerprint error.
    let page = http_client
        .list_objects_page(clean_bucket, None, 16)
        .map_err(|error| BucketVaultVerifyFailure {
            error,
            invalidate_bucket_cache: false,
        })?;
    let listed_has_canary = page.objects.iter().any(|o| is_vault_canary_key(&o.key));
    let bucket_has_existing_objects = listed_has_canary || !page.objects.is_empty();

    if bucket_has_existing_objects {
        let canary_opt = http_client
            .get_object_optional(clean_bucket, VAULT_CANARY_OBJECT_KEY, 65_536)
            .map_err(|error| BucketVaultVerifyFailure {
                error,
                invalidate_bucket_cache: false,
            })?;
        if let Some(canary_bytes) = canary_opt {
            if !canary_bytes.is_empty() {
                if let Err(error) = verify_vault_canary_v3(
                    &canary_bytes,
                    *key_guard,
                    clean_bucket,
                    effective_tenant,
                ) {
                    return Err(BucketVaultVerifyFailure {
                        error,
                        invalidate_bucket_cache: true,
                    });
                }
                let _ = sync_bucket_datamap_policy_remote(
                    http_client,
                    clean_bucket,
                    &key_guard,
                    create_canary_if_empty,
                    bucket_has_existing_objects,
                )?;
                return Ok(BucketVaultStatus::VerifiedExistingVault);
            }
        }

        // 2. Pre-canary non-empty bucket fallback (`29.5` Root Cause #2):
        //    Verify Chunk 0 AEAD authentication against an existing encrypted v3 object in the bucket.
        if let Some(sample) = page.objects.iter().find(|o| {
            !is_reserved_vault_sentinel_key(&o.key)
                && !o.key.ends_with('/')
                && o.size_bytes >= (ENVELOPE_OVERHEAD_LEN as u64)
        }) {
            let chunk0_end = ((ENVELOPE_HEADER_LEN + STREAM_FRAME_WIRE_LEN) as u64) - 1;
            match http_client.get_object_range(clean_bucket, &sample.key, 0, chunk0_end, None) {
                Ok(range)
                    if range.bytes.len() >= ENVELOPE_OVERHEAD_LEN
                        && range.bytes[..4] == ENVELOPE_MAGIC_V3 =>
                {
                    if open_first_chunk_v3_preview(
                        &range.bytes,
                        range.total_object_size,
                        *key_guard,
                    )
                    .is_err()
                    {
                        return Err(BucketVaultVerifyFailure {
                            error: S3nomiError::vault_passphrase_mismatch(format!(
                                "Vault passphrase mismatch for bucket '{clean_bucket}': failed to decrypt existing encrypted object '{}'. Enter the passphrase used when this vault was created.",
                                sample.key
                            )),
                            invalidate_bucket_cache: true,
                        });
                    }
                    let (effective_dm_client, _) = sync_bucket_datamap_policy_remote(
                        http_client,
                        clean_bucket,
                        &key_guard,
                        create_canary_if_empty,
                        bucket_has_existing_objects,
                    )?;
                    if create_canary_if_empty {
                        put_canary_if_none_match_or_verify_existing(
                            &effective_dm_client,
                            clean_bucket,
                            effective_tenant,
                            *key_guard,
                        )?;
                    }
                    return Ok(BucketVaultStatus::VerifiedExistingVault);
                }
                Ok(_) => {}
                Err(e) if e.code == S3nomiErrorCode::NotFound => {}
                Err(e)
                    if match parse_structured_http_error_prefix(&e.message) {
                        Some((403, Some("TenantSealedDataMap"))) => true,
                        Some((403, None)) => e.message.contains("<Code>TenantSealedDataMap</Code>"),
                        _ => false,
                    } =>
                {
                    let (effective_dm_client, verified_tenant_sealed_now) =
                        sync_bucket_datamap_policy_remote(
                            http_client,
                            clean_bucket,
                            &key_guard,
                            false,
                            true,
                        )?;
                    if !verified_tenant_sealed_now {
                        return Err(BucketVaultVerifyFailure {
                            error: e,
                            invalidate_bucket_cache: false,
                        });
                    }
                    if create_canary_if_empty {
                        put_canary_if_none_match_or_verify_existing(
                            &effective_dm_client,
                            clean_bucket,
                            effective_tenant,
                            *key_guard,
                        )?;
                    }
                    return Ok(BucketVaultStatus::VerifiedExistingVault);
                }
                Err(error) => {
                    return Err(BucketVaultVerifyFailure {
                        error,
                        invalidate_bucket_cache: false,
                    })
                }
            }
        }
    }

    // 3. Bucket is empty / uninitialized: synchronize DataMap policy first (so conflicting
    //    server `fingerprint_hex` fails closed and `gateway_interop` omits `x-s3nomi-datamap-pubkey`),
    //    then conditionally write `.s3nomi-vault-canary.v3` using `If-None-Match: *`.
    let (effective_dm_client, _) = sync_bucket_datamap_policy_remote(
        http_client,
        clean_bucket,
        &key_guard,
        create_canary_if_empty,
        bucket_has_existing_objects,
    )?;
    if create_canary_if_empty {
        put_canary_if_none_match_or_verify_existing(
            &effective_dm_client,
            clean_bucket,
            effective_tenant,
            *key_guard,
        )?;
        if effective_dm_client.datamap_pubkey.is_some()
            && cached_bucket_datamap_policy(
                &effective_dm_client.endpoint,
                &effective_dm_client.access_key,
                clean_bucket,
            )
            .is_none()
        {
            let _ = sync_bucket_datamap_policy_remote(
                http_client,
                clean_bucket,
                &key_guard,
                false,
                bucket_has_existing_objects,
            )?;
        }
        return Ok(BucketVaultStatus::VerifiedExistingVault);
    }

    Ok(BucketVaultStatus::UninitializedEmptyVault)
}

#[inline]
fn is_datamap_policy_endpoint_unsupported(err: &S3nomiError) -> bool {
    matches!(
        parse_structured_http_error_prefix(&err.message),
        Some((501 | 405, _))
    )
}

#[inline]
fn is_non_empty_unconfigured_datamap_conflict(err: &S3nomiError) -> bool {
    matches!(
        parse_structured_http_error_prefix(&err.message),
        Some((409, Some("BucketDataMapPolicyConflict")))
    ) && err.message.contains("non-empty bucket")
}

#[inline]
pub(crate) fn is_datamap_policy_bucket_not_found_404(err: &S3nomiError) -> bool {
    err.code == S3nomiErrorCode::NotFound
        && matches!(
            parse_structured_http_error_prefix(&err.message),
            Some((404, Some("NoSuchBucket" | "NotFound") | None))
        )
}

#[inline]
fn fingerprint_hex_ct_eq(server_fp: Option<&str>, expected_fp: &str) -> bool {
    let server = server_fp.map(str::trim).unwrap_or("").to_ascii_lowercase();
    let expected = expected_fp.to_ascii_lowercase();
    if server.len() != 32 || expected.len() != 32 {
        return false;
    }
    let (Ok(s_arr), Ok(e_arr)) = (
        <[u8; 32]>::try_from(server.as_bytes()),
        <[u8; 32]>::try_from(expected.as_bytes()),
    ) else {
        return false;
    };
    ct_eq_bytes::<32>(&s_arr, &e_arr)
}

#[inline]
fn clear_non_sealed_bucket_datamap_policy(endpoint: &str, access_key: &str, clean_bucket: &str) {
    clear_bucket_datamap_policy(endpoint, access_key, clean_bucket);
}

fn verify_remote_sealed_datamap_policy(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    policy: &crate::s3_client::BucketDataMapPolicy,
    expected_pk: &[u8; crate::crypto_v3::TENANT_DATAMAP_PUBKEY_BYTES],
    derived_fp: &str,
    op_label: &str,
) -> Result<(), BucketVaultVerifyFailure> {
    if policy.mode != BucketDataMapPolicyMode::TenantSealed {
        clear_non_sealed_bucket_datamap_policy(
            &http_client.endpoint,
            &http_client.access_key,
            clean_bucket,
        );
        return Err(BucketVaultVerifyFailure {
            error: S3nomiError::auth_failed(format!(
                "Bucket '{clean_bucket}' tenant-sealed DataMap {op_label} returned unexpected policy mode '{}'",
                policy.mode.as_wire_str()
            )),
            invalidate_bucket_cache: true,
        });
    }
    if !fingerprint_hex_ct_eq(policy.fingerprint_hex.as_deref(), derived_fp) {
        clear_non_sealed_bucket_datamap_policy(
            &http_client.endpoint,
            &http_client.access_key,
            clean_bucket,
        );
        return Err(BucketVaultVerifyFailure {
            error: S3nomiError::auth_failed(format!(
                "Bucket '{clean_bucket}' tenant-sealed DataMap {op_label} fingerprint mismatch: \
                 server fingerprint does not match the unlocked vault master key"
            )),
            invalidate_bucket_cache: true,
        });
    }
    if let Some(ref server_pk_b64) = policy.pubkey {
        let server_pk = match decode_tenant_datamap_pubkey_b64(server_pk_b64.trim()) {
            Ok(pk) => pk,
            Err(_) => {
                clear_non_sealed_bucket_datamap_policy(
                    &http_client.endpoint,
                    &http_client.access_key,
                    clean_bucket,
                );
                return Err(BucketVaultVerifyFailure {
                    error: S3nomiError::auth_failed(format!(
                        "Bucket '{clean_bucket}' tenant-sealed DataMap {op_label} returned an invalid public key"
                    )),
                    invalidate_bucket_cache: true,
                });
            }
        };
        let server_pk_fp = tenant_datamap_pubkey_fingerprint_hex(&server_pk);
        if !ct_eq_bytes(&server_pk, expected_pk)
            || !fingerprint_hex_ct_eq(Some(&server_pk_fp), derived_fp)
        {
            clear_non_sealed_bucket_datamap_policy(
                &http_client.endpoint,
                &http_client.access_key,
                clean_bucket,
            );
            return Err(BucketVaultVerifyFailure {
                error: S3nomiError::auth_failed(format!(
                    "Bucket '{clean_bucket}' tenant-sealed DataMap {op_label} public key mismatch: \
                     server public key does not match the unlocked vault master key"
                )),
                invalidate_bucket_cache: true,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn sync_bucket_datamap_policy_remote_for_test(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    master_key: &[u8; 32],
    register_if_unconfigured: bool,
) -> Result<S3HttpClient, BucketVaultVerifyFailure> {
    sync_bucket_datamap_policy_remote(
        http_client,
        clean_bucket,
        master_key,
        register_if_unconfigured,
        false,
    )
    .map(|(c, _)| c)
}

#[cfg(test)]
pub(crate) fn sync_bucket_datamap_policy_remote_with_existing_objects_for_test(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    master_key: &[u8; 32],
    register_if_unconfigured: bool,
    bucket_has_existing_objects: bool,
) -> Result<S3HttpClient, BucketVaultVerifyFailure> {
    sync_bucket_datamap_policy_remote(
        http_client,
        clean_bucket,
        master_key,
        register_if_unconfigured,
        bucket_has_existing_objects,
    )
    .map(|(c, _)| c)
}

fn sync_bucket_datamap_policy_remote(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    master_key: &[u8; 32],
    register_if_unconfigured: bool,
    bucket_has_existing_objects: bool,
) -> Result<(S3HttpClient, bool), BucketVaultVerifyFailure> {
    let kp = match derive_tenant_datamap_keypair_v1(master_key) {
        Ok(kp) => kp,
        Err(error) => {
            return Err(BucketVaultVerifyFailure {
                error,
                invalidate_bucket_cache: false,
            })
        }
    };
    let derived_fp = kp.fingerprint_hex();
    let derived_pk_b64 = match kp.pubkey_b64() {
        Ok(b64) => b64,
        Err(error) => {
            return Err(BucketVaultVerifyFailure {
                error,
                invalidate_bucket_cache: false,
            })
        }
    };
    let prior_cached =
        cached_bucket_datamap_policy(&http_client.endpoint, &http_client.access_key, clean_bucket);

    match http_client.get_bucket_datamap_policy(clean_bucket) {
        Ok(policy) => match policy.mode {
            BucketDataMapPolicyMode::GatewayInterop => {
                if prior_cached == Some(BucketDataMapPolicyMode::TenantSealed) {
                    clear_non_sealed_bucket_datamap_policy(
                        &http_client.endpoint,
                        &http_client.access_key,
                        clean_bucket,
                    );
                    return Err(BucketVaultVerifyFailure {
                        error: S3nomiError::auth_failed(format!(
                            "Bucket '{clean_bucket}' refused silent DataMap policy downgrade from tenant_sealed to gateway_interop"
                        )),
                        invalidate_bucket_cache: true,
                    });
                }
                record_bucket_datamap_policy(
                    &http_client.endpoint,
                    &http_client.access_key,
                    clean_bucket,
                    BucketDataMapPolicyMode::GatewayInterop,
                );
                Ok((http_client.clone().with_datamap_pubkey(None), false))
            }
            BucketDataMapPolicyMode::TenantSealed => {
                verify_remote_sealed_datamap_policy(
                    http_client,
                    clean_bucket,
                    &policy,
                    kp.pubkey(),
                    &derived_fp,
                    "policy",
                )?;
                if !record_bucket_datamap_policy(
                    &http_client.endpoint,
                    &http_client.access_key,
                    clean_bucket,
                    BucketDataMapPolicyMode::TenantSealed,
                ) {
                    return Err(BucketVaultVerifyFailure {
                        error: S3nomiError::internal(
                            "TenantSealed DataMap policy anchor cache saturated",
                        ),
                        invalidate_bucket_cache: false,
                    });
                }
                Ok((
                    http_client
                        .clone()
                        .with_datamap_pubkey(Some(derived_pk_b64)),
                    true,
                ))
            }
            BucketDataMapPolicyMode::Unconfigured => {
                if prior_cached == Some(BucketDataMapPolicyMode::TenantSealed) {
                    clear_non_sealed_bucket_datamap_policy(
                        &http_client.endpoint,
                        &http_client.access_key,
                        clean_bucket,
                    );
                    return Err(BucketVaultVerifyFailure {
                        error: S3nomiError::auth_failed(format!(
                            "Bucket '{clean_bucket}' refused silent DataMap policy downgrade from tenant_sealed to unconfigured"
                        )),
                        invalidate_bucket_cache: true,
                    });
                }
                if bucket_has_existing_objects {
                    record_bucket_datamap_policy(
                        &http_client.endpoint,
                        &http_client.access_key,
                        clean_bucket,
                        BucketDataMapPolicyMode::Unconfigured,
                    );
                    return Ok((http_client.clone().with_datamap_pubkey(None), false));
                }
                let mut verified_tenant_sealed_now = false;
                if register_if_unconfigured {
                    match http_client.put_bucket_datamap_pubkey(
                        clean_bucket,
                        &derived_pk_b64,
                        Some(&derived_fp),
                    ) {
                        Ok(put_resp) => {
                            verify_remote_sealed_datamap_policy(
                                http_client,
                                clean_bucket,
                                &put_resp,
                                kp.pubkey(),
                                &derived_fp,
                                "registration",
                            )?;
                            if !record_bucket_datamap_policy(
                                &http_client.endpoint,
                                &http_client.access_key,
                                clean_bucket,
                                BucketDataMapPolicyMode::TenantSealed,
                            ) {
                                return Err(BucketVaultVerifyFailure {
                                    error: S3nomiError::internal(
                                        "TenantSealed DataMap policy anchor cache saturated",
                                    ),
                                    invalidate_bucket_cache: false,
                                });
                            }
                            verified_tenant_sealed_now = true;
                        }
                        Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
                            if is_non_empty_unconfigured_datamap_conflict(&e) {
                                if let Ok(rechecked) =
                                    http_client.get_bucket_datamap_policy(clean_bucket)
                                {
                                    match rechecked.mode {
                                        BucketDataMapPolicyMode::Unconfigured => {
                                            if prior_cached
                                                == Some(BucketDataMapPolicyMode::TenantSealed)
                                            {
                                                clear_non_sealed_bucket_datamap_policy(
                                                    &http_client.endpoint,
                                                    &http_client.access_key,
                                                    clean_bucket,
                                                );
                                                return Err(BucketVaultVerifyFailure {
                                                    error: S3nomiError::auth_failed(format!(
                                                        "Bucket '{clean_bucket}' refused silent DataMap policy downgrade from tenant_sealed to unconfigured"
                                                    )),
                                                    invalidate_bucket_cache: true,
                                                });
                                            }
                                            record_bucket_datamap_policy(
                                                &http_client.endpoint,
                                                &http_client.access_key,
                                                clean_bucket,
                                                BucketDataMapPolicyMode::Unconfigured,
                                            );
                                            return Ok((
                                                http_client.clone().with_datamap_pubkey(None),
                                                false,
                                            ));
                                        }
                                        BucketDataMapPolicyMode::TenantSealed => {
                                            verify_remote_sealed_datamap_policy(
                                                http_client,
                                                clean_bucket,
                                                &rechecked,
                                                kp.pubkey(),
                                                &derived_fp,
                                                "policy",
                                            )?;
                                            if !record_bucket_datamap_policy(
                                                &http_client.endpoint,
                                                &http_client.access_key,
                                                clean_bucket,
                                                BucketDataMapPolicyMode::TenantSealed,
                                            ) {
                                                return Err(BucketVaultVerifyFailure {
                                                    error: S3nomiError::internal(
                                                        "TenantSealed DataMap policy anchor cache saturated",
                                                    ),
                                                    invalidate_bucket_cache: false,
                                                });
                                            }
                                            return Ok((
                                                http_client
                                                    .clone()
                                                    .with_datamap_pubkey(Some(derived_pk_b64)),
                                                true,
                                            ));
                                        }
                                        BucketDataMapPolicyMode::GatewayInterop => {}
                                    }
                                }
                            }
                            clear_non_sealed_bucket_datamap_policy(
                                &http_client.endpoint,
                                &http_client.access_key,
                                clean_bucket,
                            );
                            return Err(BucketVaultVerifyFailure {
                                error: e,
                                invalidate_bucket_cache: true,
                            });
                        }
                        Err(e) if e.code == S3nomiErrorCode::AuthFailed => {
                            clear_non_sealed_bucket_datamap_policy(
                                &http_client.endpoint,
                                &http_client.access_key,
                                clean_bucket,
                            );
                            return Err(BucketVaultVerifyFailure {
                                error: e,
                                invalidate_bucket_cache: true,
                            });
                        }
                        Err(e) if is_datamap_policy_bucket_not_found_404(&e) => {}
                        Err(e) if is_datamap_policy_endpoint_unsupported(&e) => {}
                        Err(e) => {
                            return Err(BucketVaultVerifyFailure {
                                error: e,
                                invalidate_bucket_cache: false,
                            });
                        }
                    }
                }
                Ok((
                    http_client
                        .clone()
                        .with_datamap_pubkey(Some(derived_pk_b64)),
                    verified_tenant_sealed_now,
                ))
            }
        },
        Err(e) if e.code == S3nomiErrorCode::InvalidBucketName => {
            if prior_cached == Some(BucketDataMapPolicyMode::TenantSealed) {
                clear_non_sealed_bucket_datamap_policy(
                    &http_client.endpoint,
                    &http_client.access_key,
                    clean_bucket,
                );
                return Err(BucketVaultVerifyFailure {
                    error: S3nomiError::auth_failed(format!(
                        "Bucket '{clean_bucket}' refused silent DataMap policy downgrade from tenant_sealed after InvalidBucketName on /_s3nomi/datamap-key"
                    )),
                    invalidate_bucket_cache: true,
                });
            }
            if !is_strict_dns_datamap_bucket_name(clean_bucket) {
                record_bucket_datamap_policy(
                    &http_client.endpoint,
                    &http_client.access_key,
                    clean_bucket,
                    BucketDataMapPolicyMode::Unconfigured,
                );
                return Ok((http_client.clone().with_datamap_pubkey(None), false));
            }
            Err(BucketVaultVerifyFailure {
                error: e,
                invalidate_bucket_cache: true,
            })
        }
        Err(e) if e.code == S3nomiErrorCode::AlreadyExists => {
            clear_non_sealed_bucket_datamap_policy(
                &http_client.endpoint,
                &http_client.access_key,
                clean_bucket,
            );
            Err(BucketVaultVerifyFailure {
                error: e,
                invalidate_bucket_cache: true,
            })
        }
        Err(e)
            if is_datamap_policy_bucket_not_found_404(&e)
                || is_datamap_policy_endpoint_unsupported(&e) =>
        {
            if prior_cached == Some(BucketDataMapPolicyMode::TenantSealed) {
                clear_non_sealed_bucket_datamap_policy(
                    &http_client.endpoint,
                    &http_client.access_key,
                    clean_bucket,
                );
                return Err(BucketVaultVerifyFailure {
                    error: S3nomiError::auth_failed(format!(
                        "Bucket '{clean_bucket}' refused silent DataMap policy downgrade from tenant_sealed after 404/405/501 on /_s3nomi/datamap-key"
                    )),
                    invalidate_bucket_cache: true,
                });
            }
            // Older servers, unmaterialized buckets, or legacy mocks without `/_s3nomi/datamap-key`:
            // degrade gracefully and still carry `x-s3nomi-datamap-pubkey` on uploads.
            Ok((
                http_client
                    .clone()
                    .with_datamap_pubkey(Some(derived_pk_b64)),
                false,
            ))
        }
        Err(e) => Err(BucketVaultVerifyFailure {
            error: e,
            invalidate_bucket_cache: false,
        }),
    }
}

fn put_canary_if_none_match_or_verify_existing(
    http_client: &S3HttpClient,
    clean_bucket: &str,
    effective_tenant: &str,
    mut derived_key: [u8; 32],
) -> Result<(), BucketVaultVerifyFailure> {
    let key_guard = Zeroizing::new(derived_key);
    derived_key.zeroize();
    let canary_wire =
        build_vault_canary_v3(*key_guard, clean_bucket, effective_tenant).map_err(|error| {
            BucketVaultVerifyFailure {
                error,
                invalidate_bucket_cache: false,
            }
        })?;
    match http_client
        .put_object_with_precondition(
            clean_bucket,
            VAULT_CANARY_OBJECT_KEY,
            canary_wire,
            false,
            false,
            None,
            None,
            true,
        )
        .map_err(|error| BucketVaultVerifyFailure {
            error,
            invalidate_bucket_cache: false,
        })? {
        Some(_) => Ok(()),
        None => {
            let existing = http_client
                .get_object_optional(clean_bucket, VAULT_CANARY_OBJECT_KEY, 65_536)
                .map_err(|error| BucketVaultVerifyFailure {
                    error,
                    invalidate_bucket_cache: false,
                })?
                .ok_or_else(|| BucketVaultVerifyFailure {
                    error: S3nomiError::internal(format!(
                        "Conditional {VAULT_CANARY_OBJECT_KEY} create returned 412 PreconditionFailed but sentinel could not be read back"
                    )),
                    invalidate_bucket_cache: true,
                })?;
            if existing.is_empty() {
                return Err(BucketVaultVerifyFailure {
                    error: S3nomiError::vault_passphrase_mismatch(format!(
                        "Bucket '{clean_bucket}' has an empty {VAULT_CANARY_OBJECT_KEY} sentinel after concurrent create"
                    )),
                    invalidate_bucket_cache: true,
                });
            }
            if let Err(error) =
                verify_vault_canary_v3(&existing, *key_guard, clean_bucket, effective_tenant)
            {
                return Err(BucketVaultVerifyFailure {
                    error,
                    invalidate_bucket_cache: true,
                });
            }
            Ok(())
        }
    }
}

pub fn evaluate_passphrase_strength_info(passphrase: &str) -> PassphraseStrengthInfo {
    if passphrase.trim().is_empty() {
        return PassphraseStrengthInfo {
            rating: PassphraseRating::Weak,
            score: 0,
            feedback:
                "Passphrase is empty. Zero-knowledge encryption requires a strong passphrase."
                    .to_string(),
            is_acceptable: false,
        };
    }
    let len = passphrase.len();

    let has_lower = passphrase.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = passphrase.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = passphrase.chars().any(|c| c.is_ascii_digit());
    let has_symbol = passphrase.chars().any(|c| !c.is_ascii_alphanumeric());

    let mut score = 0u8;
    if len >= 8 {
        score += 1;
    }
    if len >= 12 {
        score += 1;
    }
    let varieties = [has_lower, has_upper, has_digit, has_symbol]
        .iter()
        .filter(|&&v| v)
        .count();
    if varieties >= 3 {
        score += 1;
    }
    if varieties == 4 && len >= 14 {
        score += 1;
    }

    let (rating, feedback, is_acceptable) = match score {
        0 | 1 => (
            PassphraseRating::Weak,
            "Weak: Passphrase should be at least 12 characters with mixed letters, numbers, and symbols.".to_string(),
            false,
        ),
        2 => (
            PassphraseRating::Fair,
            "Fair: Moderate protection. Recommended: 12+ characters with symbols.".to_string(),
            true,
        ),
        3 => (
            PassphraseRating::Good,
            "Good: Strong zero-knowledge protection for your vault.".to_string(),
            true,
        ),
        _ => (
            PassphraseRating::Strong,
            "Strong: Excellent high-entropy cryptographic passphrase.".to_string(),
            true,
        ),
    };

    PassphraseStrengthInfo {
        rating,
        score,
        feedback,
        is_acceptable,
    }
}

/// Checks whether `bucket` contains any objects or a `.s3nomi-vault-canary.v3` sentinel
/// without deriving or verifying a vault key (used for pre-passphrase `m: conn` setup UI).
///
/// Never marks the bucket cryptographically verified on [`VaultAuthState`]; full canary
/// verification runs when the user submits their passphrase via `verify_and_connect()`.
pub fn probe_bucket_vault_presence_without_key(
    http_client: &S3HttpClient,
    bucket: &str,
) -> Result<BucketVaultStatus, S3nomiError> {
    let clean_bucket = normalize_bucket_name(bucket).to_string();
    if clean_bucket.is_empty() {
        return Ok(BucketVaultStatus::UninitializedEmptyVault);
    }
    validate_bucket_name(&clean_bucket)?;

    let page = http_client.list_objects_page(&clean_bucket, None, 16)?;
    if !page.objects.is_empty()
        || http_client
            .get_object_optional(&clean_bucket, VAULT_CANARY_OBJECT_KEY, 65_536)?
            .is_some_and(|bytes| !bytes.is_empty())
    {
        return Ok(BucketVaultStatus::VerifiedExistingVault);
    }
    Ok(BucketVaultStatus::UninitializedEmptyVault)
}
