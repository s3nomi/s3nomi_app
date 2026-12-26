use crate::errors::S3nomiError;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ConnectionConfig {
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
    pub passphrase: String,
}

impl std::fmt::Debug for ConnectionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionConfig")
            .field("endpoint", &self.endpoint)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key)
            .field("secret_key", &"***REDACTED***")
            .field("passphrase", &"***REDACTED***")
            .finish()
    }
}

#[cfg(test)]
pub(crate) use crate::s3_utils::ensure_endpoint_secure_transport;

#[flutter_rust_bridge::frb(sync)]
pub fn validate_endpoint(endpoint: &str) -> Result<(), S3nomiError> {
    crate::s3_utils::validate_endpoint(endpoint)
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_endpoint_secure(endpoint: &str) -> bool {
    crate::s3_utils::is_endpoint_secure(endpoint)
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_bucket_name(name: &str) -> Result<(), S3nomiError> {
    crate::s3_utils::validate_bucket_name(name)
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_tenant_name(name: &str) -> Result<(), S3nomiError> {
    crate::s3_utils::validate_tenant_name(name)
}

#[flutter_rust_bridge::frb(sync)]
pub fn default_local_server_tenant() -> String {
    crate::s3_utils::DEFAULT_LOCAL_SERVER_TENANT.to_string()
}

#[flutter_rust_bridge::frb(sync)]
pub fn default_local_server_bucket() -> String {
    crate::s3_utils::DEFAULT_LOCAL_SERVER_BUCKET.to_string()
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_object_key(key: &str) -> Result<(), S3nomiError> {
    crate::s3_utils::validate_object_key(key)
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_upload_file_key(key: String) -> Result<String, S3nomiError> {
    crate::s3_utils::validate_upload_file_key(&key)
}

#[flutter_rust_bridge::frb(sync)]
pub fn normalize_s3_folder_prefix(prefix: String) -> String {
    crate::s3_utils::normalize_folder_prefix(&prefix).unwrap_or_default()
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_committed_datamap(datamap: String) -> bool {
    crate::s3_utils::is_committed_datamap(&datamap)
}

#[flutter_rust_bridge::frb(sync)]
pub fn sanitize_download_filename(key: String) -> String {
    crate::s3_utils::sanitize_download_filename(&key)
}

#[flutter_rust_bridge::frb(sync)]
pub fn sanitize_bridge_download_filename(path_or_name: String, fallback: String) -> String {
    crate::s3_utils::sanitize_bridge_download_filename(&path_or_name, &fallback)
}

#[flutter_rust_bridge::frb(sync)]
pub fn sanitize_local_path_segment(segment: String, fallback: String) -> String {
    crate::s3_utils::sanitize_local_path_segment(&segment, &fallback)
}

#[flutter_rust_bridge::frb(sync)]
pub fn sanitize_download_path_for_os(rel_path: String, os_name: String) -> String {
    crate::s3_utils::sanitize_download_relative_path(&rel_path, &os_name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BucketVaultStatus {
    VerifiedExistingVault,
    UninitializedEmptyVault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataMapEncryptionPostureMode {
    TenantSealed,
    GatewayInterop,
    Unconfigured,
    Unkeyed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveBucketDataMapPosture {
    pub bucket: String,
    pub mode: DataMapEncryptionPostureMode,
    pub key_fingerprint_short: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassphraseRating {
    Weak,
    Fair,
    Good,
    Strong,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseStrengthInfo {
    pub rating: PassphraseRating,
    pub score: u8,
    pub feedback: String,
    pub is_acceptable: bool,
}

#[flutter_rust_bridge::frb(sync)]
pub fn evaluate_passphrase_strength(passphrase: &str) -> PassphraseStrengthInfo {
    crate::session_core::evaluate_passphrase_strength_info(passphrase)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassphrasePqMarginTier {
    Below80Bits,
    Moderate80To127Bits,
    QuantumSafe128Plus,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassphrasePqMargin {
    pub classical_bits: u32,
    pub grover_pq_bits: u32,
    pub tier: PassphrasePqMarginTier,
}

impl From<crate::crypto_v3::EntropyPqMarginTier> for PassphrasePqMarginTier {
    fn from(tier: crate::crypto_v3::EntropyPqMarginTier) -> Self {
        match tier {
            crate::crypto_v3::EntropyPqMarginTier::Below80Bits => Self::Below80Bits,
            crate::crypto_v3::EntropyPqMarginTier::Moderate80To127Bits => Self::Moderate80To127Bits,
            crate::crypto_v3::EntropyPqMarginTier::QuantumSafe128Plus => Self::QuantumSafe128Plus,
        }
    }
}

impl From<crate::crypto_v3::EntropyPqMargin> for PassphrasePqMargin {
    fn from(margin: crate::crypto_v3::EntropyPqMargin) -> Self {
        Self {
            classical_bits: margin.classical_bits,
            grover_pq_bits: margin.grover_pq_bits,
            tier: margin.tier.into(),
        }
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn generate_quantum_safe_passphrase() -> Result<String, S3nomiError> {
    let mut generated = crate::crypto_v3::generate_quantum_safe_passphrase()?;
    Ok(std::mem::take(&mut *generated))
}

#[flutter_rust_bridge::frb(sync)]
pub fn estimate_passphrase_pq_bits(passphrase: &str) -> PassphrasePqMargin {
    crate::crypto_v3::estimate_passphrase_pq_bits(passphrase).into()
}

impl ConnectionConfig {
    #[flutter_rust_bridge::frb(sync)]
    pub fn default_config() -> Self {
        Self {
            endpoint: "http://127.0.0.1:8080".to_string(),
            tenant: String::new(),
            bucket: String::new(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: String::new(),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_valid(&self) -> bool {
        is_endpoint_secure(&self.endpoint)
            && validate_tenant_name(self.tenant.trim()).is_ok()
            && validate_bucket_name(self.bucket.trim()).is_ok()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
            && !self.passphrase.trim().is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppDesignSystem {
    Auto,
    Material,
    Cupertino,
    Fluent,
}

#[flutter_rust_bridge::frb(sync)]
pub fn resolve_design_system(preference: AppDesignSystem, os_name: String) -> AppDesignSystem {
    crate::session_core::resolve_design_system_for_os(preference, &os_name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppThemeMode {
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppColorPreset {
    OceanBlue,
    ForestEmerald,
    NordicSlate,
    SunsetAmber,
    RoyalPurple,
    HighContrastMono,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColorPresetDetails {
    pub preset: AppColorPreset,
    pub name: String,
    pub description: String,
    pub primary_hex_light: String,
    pub primary_hex_dark: String,
    pub accent_hex: String,
    pub wcag_rating: String,
    pub contrast_ratio_light: String,
    pub contrast_ratio_dark: String,
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_preset_details(preset: AppColorPreset) -> ColorPresetDetails {
    crate::session_core::preset_details(preset)
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_all_preset_details() -> Vec<ColorPresetDetails> {
    crate::session_core::all_preset_details()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppScreenMode {
    DesktopTablet,
    CompactMobile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppScreenLayoutPreference {
    Auto,
    DesktopTablet,
    CompactMobile,
}

#[flutter_rust_bridge::frb(sync)]
pub fn resolve_screen_mode(width_dp: f64) -> AppScreenMode {
    crate::session_core::resolve_screen_mode_for_width(width_dp)
}

/// Bucket versioning mode exposed in `SettingsVaultSecuritySection` and `s3nomi-cli` (`38.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BucketVersioningMode {
    #[default]
    Unversioned,
    EconomicCoalesced,
    StrictS3,
}

/// Sanitized zero-email statutory/account notice returned by `GET /_s3nomi/notices` (`38.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AccountNoticeItem {
    pub notice_id: String,
    pub created_at_ms: u64,
    pub kind: String,
    #[serde(default)]
    pub share_id: Option<String>,
    #[serde(default)]
    pub bucket: Option<String>,
    #[serde(default)]
    pub reason_code: Option<String>,
    #[serde(default)]
    pub restore_eligible_after_ms: Option<u64>,
    #[serde(default)]
    pub acknowledged: bool,
}

/// Persistent lifecycle state of the server-wide scheduled Zulu maintenance banner.
///
/// Never auto-expires on wall-clock overrun; transitions strictly on explicit `all_clear`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceWindowState {
    #[default]
    Active,
    AllClear,
}

/// Validated zero-PII scheduled Zulu maintenance status observed via `x-s3nomi-maintenance`,
/// `GET /_s3nomi/maintenance`, or `GET /_s3nomi/notices`.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MaintenanceWindowStatus {
    pub state: MaintenanceWindowState,
    pub notice_id: String,
    pub revision: u64,
    pub starts_at_zulu: String,
    pub ends_at_zulu: String,
    #[serde(default)]
    pub announced_at_zulu: String,
    #[serde(default)]
    pub cleared_at_zulu: Option<String>,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default)]
    pub operator_note: Option<String>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub backup_manifests_reminder: bool,
    #[serde(default)]
    pub manifest_backup_guidance: String,
}

/// Out-of-band 1-chunk Autonomi `Verify-on-Commit` disposition (`38.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CommitVerificationDisposition {
    #[default]
    SpooledPendingCommit,
    CommittedVerifiedP2p,
    CommittedUnverifiedNoUdp,
    CommittedSkippedPrivacyProxy,
}

impl From<crate::transfer_engine::vault_epoch::VaultCommitDisposition>
    for CommitVerificationDisposition
{
    #[inline]
    fn from(d: crate::transfer_engine::vault_epoch::VaultCommitDisposition) -> Self {
        match d {
            crate::transfer_engine::vault_epoch::VaultCommitDisposition::SpooledPendingCommit => {
                Self::SpooledPendingCommit
            }
            crate::transfer_engine::vault_epoch::VaultCommitDisposition::VerifiedViaOutOfBandP2p => {
                Self::CommittedVerifiedP2p
            }
            crate::transfer_engine::vault_epoch::VaultCommitDisposition::CommittedUnverifiedNoUdp => {
                Self::CommittedUnverifiedNoUdp
            }
            crate::transfer_engine::vault_epoch::VaultCommitDisposition::SkippedPrivacyProxyActive => {
                Self::CommittedSkippedPrivacyProxy
            }
        }
    }
}

impl From<CommitVerificationDisposition>
    for crate::transfer_engine::vault_epoch::VaultCommitDisposition
{
    #[inline]
    fn from(d: CommitVerificationDisposition) -> Self {
        match d {
            CommitVerificationDisposition::SpooledPendingCommit => Self::SpooledPendingCommit,
            CommitVerificationDisposition::CommittedVerifiedP2p => Self::VerifiedViaOutOfBandP2p,
            CommitVerificationDisposition::CommittedUnverifiedNoUdp => {
                Self::CommittedUnverifiedNoUdp
            }
            CommitVerificationDisposition::CommittedSkippedPrivacyProxy => {
                Self::SkippedPrivacyProxyActive
            }
        }
    }
}

/// Decentralized Autonomi `ML-DSA-65` `Pointer` witness verification disposition (`39.2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UpdateWitnessDisposition {
    #[default]
    VerifiedP2p,
    UnverifiedNoUdp,
    SkippedPrivacyProxy,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<crate::updater::WitnessDisposition> for UpdateWitnessDisposition {
    #[inline]
    fn from(d: crate::updater::WitnessDisposition) -> Self {
        match d {
            crate::updater::WitnessDisposition::VerifiedP2p => Self::VerifiedP2p,
            crate::updater::WitnessDisposition::UnverifiedNoUdp => Self::UnverifiedNoUdp,
            crate::updater::WitnessDisposition::SkippedPrivacyProxy => Self::SkippedPrivacyProxy,
        }
    }
}

/// Compiled-in 2-of-2 (`Ed25519 + ML-DSA-65`) offline release root attestation summary (`39.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReleaseAttestationInfo {
    pub updater_supported: bool,
    pub compiled_version: String,
    pub compiled_monotonic_seq: u64,
    pub ed25519_pubkey_hex: String,
    pub ml_dsa_65_pubkey_blake3_hex: String,
    pub root_composite_blake3_hex: String,
    pub autonomi_pointer_address_hex: String,
    pub default_manifest_url: String,
    pub codeberg_mirror_url: String,
    pub persisted_max_seen_seq: u64,
}

/// Verified release update check summary returned by `S3nomiSession::check_for_updates` (`39.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateCheckReport {
    pub update_available: bool,
    pub compiled_version: String,
    pub compiled_monotonic_seq: u64,
    pub latest_version: String,
    pub latest_monotonic_seq: u64,
    pub min_allowed_seq: u64,
    pub current_epoch_revoked: bool,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub manifest_blake3_hex: String,
    pub target_key: String,
    pub target_filename: Option<String>,
    pub target_size: Option<u64>,
    pub target_blake3_hex: Option<String>,
    pub target_sha256_hex: Option<String>,
    pub witness_disposition: UpdateWitnessDisposition,
    pub stale_manifest_warning: Option<String>,
    pub codeberg_mirror_url: String,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<crate::updater::UpdateCheckOutcome> for UpdateCheckReport {
    fn from(outcome: crate::updater::UpdateCheckOutcome) -> Self {
        let target = outcome.target_entry;
        Self {
            update_available: outcome.verified.update_available,
            compiled_version: crate::updater::COMPILED_APP_VERSION.to_string(),
            compiled_monotonic_seq: crate::updater::COMPILED_MONOTONIC_SEQ,
            latest_version: outcome.verified.manifest.version,
            latest_monotonic_seq: outcome.verified.manifest.monotonic_seq,
            min_allowed_seq: outcome.verified.manifest.min_allowed_seq,
            current_epoch_revoked: outcome.verified.current_epoch_revoked,
            issued_at_unix: outcome.verified.manifest.issued_at_unix,
            expires_at_unix: outcome.verified.manifest.expires_at_unix,
            manifest_blake3_hex: outcome.verified.manifest_blake3_hex,
            target_key: outcome.target_key,
            target_filename: target.as_ref().map(|t| t.filename.clone()),
            target_size: target.as_ref().map(|t| t.size),
            target_blake3_hex: target.as_ref().map(|t| t.blake3.clone()),
            target_sha256_hex: target.as_ref().map(|t| t.sha256.clone()),
            witness_disposition: outcome.witness_disposition.into(),
            stale_manifest_warning: outcome.verified.stale_manifest_warning,
            codeberg_mirror_url: crate::updater::CODEBERG_RELEASES_MIRROR_URL.to_string(),
        }
    }
}

/// Verified staged Android `.apk` package summary returned by
/// `S3nomiSession::download_and_stage_android_apk_update`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagedApkUpdateReport {
    pub version: String,
    pub monotonic_seq: u64,
    pub target_key: String,
    pub filename: String,
    pub staged_apk_path: String,
    pub apk_size: u64,
    pub apk_sha256_hex: String,
    pub apk_blake3_hex: String,
    pub witness_disposition: UpdateWitnessDisposition,
}

#[cfg(not(target_arch = "wasm32"))]
impl From<crate::updater::DownloadedAndroidApkOutcome> for StagedApkUpdateReport {
    fn from(outcome: crate::updater::DownloadedAndroidApkOutcome) -> Self {
        Self {
            version: outcome.staged.version,
            monotonic_seq: outcome.staged.monotonic_seq,
            target_key: outcome.staged.target_key,
            filename: outcome.staged.filename,
            staged_apk_path: outcome.staged.apk_path.to_string_lossy().to_string(),
            apk_size: outcome.staged.apk_size,
            apk_sha256_hex: outcome.staged.apk_sha256_hex,
            apk_blake3_hex: outcome.staged.apk_blake3_hex,
            witness_disposition: outcome.witness_disposition.into(),
        }
    }
}

#[cfg(target_arch = "wasm32")]
static WASM_PERSISTED_UPDATER_MAX_SEQ: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Returns compiled-in 2-of-2 (`Ed25519 + ML-DSA-65`) offline release attestation metadata (`39.2`).
#[flutter_rust_bridge::frb(sync)]
pub fn compiled_release_attestation_info() -> ReleaseAttestationInfo {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let root = crate::updater::RELEASE_ROOT_PUBKEY;
        let updater_supported = !cfg!(target_os = "ios")
            && !crate::updater::is_store_build_env_value(option_env!("S3NOMI_STORE_BUILD"));
        ReleaseAttestationInfo {
            updater_supported,
            compiled_version: crate::updater::COMPILED_APP_VERSION.to_string(),
            compiled_monotonic_seq: crate::updater::COMPILED_MONOTONIC_SEQ,
            ed25519_pubkey_hex: root.ed25519_pubkey_hex(),
            ml_dsa_65_pubkey_blake3_hex: root.ml_dsa_65_pubkey_blake3_hex(),
            root_composite_blake3_hex: root.composite_blake3_hex(),
            autonomi_pointer_address_hex: root.autonomi_pointer_address_hex(),
            default_manifest_url: crate::updater::DEFAULT_RELEASE_MANIFEST_URL.to_string(),
            codeberg_mirror_url: crate::updater::CODEBERG_RELEASES_MIRROR_URL.to_string(),
            persisted_max_seen_seq: crate::updater::export_persisted_updater_max_seq(),
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        ReleaseAttestationInfo {
            updater_supported: false,
            compiled_version: env!("CARGO_PKG_VERSION").to_string(),
            compiled_monotonic_seq: 1,
            ed25519_pubkey_hex: String::new(),
            ml_dsa_65_pubkey_blake3_hex: String::new(),
            root_composite_blake3_hex: String::new(),
            autonomi_pointer_address_hex: String::new(),
            default_manifest_url: "https://releases.s3nomi.net/latest.json".to_string(),
            codeberg_mirror_url: "https://codeberg.org/s3nomi/s3nomi_app/releases".to_string(),
            persisted_max_seen_seq: export_persisted_updater_max_seq(),
        }
    }
}

/// Exports the persisted highest verified `monotonic_seq` floor for durable local storage (`39.2`).
#[flutter_rust_bridge::frb(sync)]
pub fn export_persisted_updater_max_seq() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::updater::export_persisted_updater_max_seq()
    }
    #[cfg(target_arch = "wasm32")]
    {
        WASM_PERSISTED_UPDATER_MAX_SEQ.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Restores the persisted highest verified `monotonic_seq` floor monotonically via `max` (`39.2`).
#[flutter_rust_bridge::frb(sync)]
pub fn restore_persisted_updater_max_seq(seq: u64) -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::updater::restore_persisted_updater_max_seq(seq)
    }
    #[cfg(target_arch = "wasm32")]
    {
        WASM_PERSISTED_UPDATER_MAX_SEQ
            .fetch_max(seq, std::sync::atomic::Ordering::AcqRel)
            .max(seq)
    }
}

/// High-assurance local vault unlock posture (`33.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VaultUnlockPosture {
    ColdKitOrGuardian,
    SealedLocalProfile,
    #[default]
    EphemeralRamOnly,
}

/// Keyless object-key path obfuscation mode (`33.1`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeylessPathMode {
    #[default]
    Siv,
    Cleartext,
}

impl From<crate::local_profile::ProfilePathMode> for KeylessPathMode {
    #[inline]
    fn from(pm: crate::local_profile::ProfilePathMode) -> Self {
        match pm {
            crate::local_profile::ProfilePathMode::Siv => Self::Siv,
            crate::local_profile::ProfilePathMode::Cleartext => Self::Cleartext,
        }
    }
}

impl From<KeylessPathMode> for crate::local_profile::ProfilePathMode {
    #[inline]
    fn from(pm: KeylessPathMode) -> Self {
        match pm {
            KeylessPathMode::Siv => Self::Siv,
            KeylessPathMode::Cleartext => Self::Cleartext,
        }
    }
}

impl From<crate::guardian_recovery::GuardianPathMode> for KeylessPathMode {
    #[inline]
    fn from(pm: crate::guardian_recovery::GuardianPathMode) -> Self {
        match pm {
            crate::guardian_recovery::GuardianPathMode::Siv => Self::Siv,
            crate::guardian_recovery::GuardianPathMode::Cleartext => Self::Cleartext,
        }
    }
}

/// Object path obfuscation mode for gateway & S3 wire object keys (`33.2.3`).
///
/// Defaults to [`ObjectPathEncryptionMode::EncryptedSiv`] for fresh app sessions and
/// Keyless vaults so directory names and filenames never touch the untrusted gateway in plaintext.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ObjectPathEncryptionMode {
    #[default]
    EncryptedSiv,
    Cleartext,
}

impl From<crate::local_profile::ProfilePathMode> for ObjectPathEncryptionMode {
    #[inline]
    fn from(pm: crate::local_profile::ProfilePathMode) -> Self {
        match pm {
            crate::local_profile::ProfilePathMode::Siv => Self::EncryptedSiv,
            crate::local_profile::ProfilePathMode::Cleartext => Self::Cleartext,
        }
    }
}

impl From<ObjectPathEncryptionMode> for crate::local_profile::ProfilePathMode {
    #[inline]
    fn from(mode: ObjectPathEncryptionMode) -> Self {
        match mode {
            ObjectPathEncryptionMode::EncryptedSiv => Self::Siv,
            ObjectPathEncryptionMode::Cleartext => Self::Cleartext,
        }
    }
}

/// Non-secret pairing slot summary returned by `S3nomiSession::start_pairing_code_session` (`33.2.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartedPairingCodeInfo {
    pub formatted_code: String,
    pub slot_id: String,
    pub expires_in_secs: u64,
    pub site_origin: String,
}

/// Non-secret quorum progress when staging `S3G\x01` Family Guardian shares inside
/// `S3nomiSession` `ZeroizeOnDrop` Rust RAM (`33.2`, `40.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct GuardianQuorumProgress {
    /// Short uppercase 4-hex set fingerprint (e.g. `"A4F9"` from `hex::encode(&set_id[..2]).to_uppercase()`).
    pub set_code: String,
    pub collected_shares: u8,
    pub required_threshold: u8,
    pub total_shares: u8,
    pub has_manifest_sidecar: bool,
}

/// Non-secret summary metadata for a minted `T`-of-`N` `S3G\x01` Family Guardian set (`40.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MintedGuardianSetSummary {
    pub set_badge: String,
    pub threshold: u8,
    pub total: u8,
    pub includes_manifest_snapshot: bool,
    pub manifest_object_count: u64,
}

/// Non-secret summary metadata for an opaque `S3G\x01` Family Guardian share stored in the
/// local `0600` `O_NOFOLLOW` `"Family Shares Held"` drawer (`40.2`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldGuardianShareInfo {
    pub share_id: String,
    pub nickname: String,
    pub set_badge: String,
    pub share_index: u8,
    pub threshold: u8,
    pub total: u8,
    pub has_manifest_snapshot: bool,
    pub saved_at_unix: u64,
}

/// Outcome returned when `S3nomiSession::poll_and_apply_pairing_code` receives a sealed pairing
/// payload or `stage_guardian_share_or_unlock` stages/combines a Guardian share (`33.2.2`, `40.2.2`).
///
/// Secret `S3G\x01` share and manifest bytes stay strictly inside `S3nomiSession` `ZeroizeOnDrop`
/// Rust memory and never cross FFI into Dart.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingConsumeOutcome {
    pub unlocked_profile: Option<UnlockedProfileSummary>,
    pub guardian_quorum_progress: Option<GuardianQuorumProgress>,
    pub reseal_profile_recommended: bool,
    pub has_pending_offline_manifest: bool,
}

/// Non-secret summary returned after unlocking a vault via Recovery Kit, BIP-39, Guardian
/// shares, or `.s3nomi-profile.v3` (`33.1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnlockedProfileSummary {
    pub endpoint: String,
    pub tenant: String,
    pub bucket: String,
    pub access_key: String,
    pub path_mode: KeylessPathMode,
    pub posture: VaultUnlockPosture,
    pub requires_recovery_kit_backup: bool,
    pub requires_vault_passphrase: bool,
    pub vault_fingerprint: String,
    pub upgraded_security_epoch: bool,
    pub low_entropy_pin_warning: bool,
}

/// Complete keyless Recovery Kit export bundle (`kit_json`, `setup_token`, `claim_qr_uri`,
/// 24-word English BIP-39 phrase, and non-secret `vault_fingerprint`) (`33.1`).
///
/// Redacts all secret material in `fmt::Debug` and zeroizes all buffers on drop.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ExportedRecoveryKitBundle {
    pub kit_json: String,
    pub setup_token: String,
    pub claim_qr_uri: String,
    pub bip39_words: Vec<String>,
    pub vault_fingerprint: String,
}

impl std::fmt::Debug for ExportedRecoveryKitBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportedRecoveryKitBundle")
            .field("kit_json", &"***REDACTED***")
            .field("setup_token", &"***REDACTED***")
            .field("claim_qr_uri", &"***REDACTED***")
            .field("bip39_words_count", &self.bip39_words.len())
            .field("vault_fingerprint", &self.vault_fingerprint)
            .finish()
    }
}

/// Returns the binary's compiled-in `.s3nomi-profile.v3` anti-downgrade `COMPILED_SECURITY_EPOCH` (`33.1`).
#[flutter_rust_bridge::frb(sync)]
pub fn get_compiled_security_epoch() -> u32 {
    crate::local_profile::COMPILED_SECURITY_EPOCH
}

/// Validates a Local Unlock Passphrase for `.s3nomi-profile.v3` (`33.1`).
///
/// Returns `Ok(true)` if a lower-entropy tablet PIN warning should be shown (`allow_low_entropy_tablet_pin == true`
/// and the passphrase falls below the high-entropy floor), `Ok(false)` when strong, or `Err` when rejected.
#[flutter_rust_bridge::frb(sync)]
pub fn validate_local_unlock_passphrase(
    passphrase: String,
    allow_low_entropy_tablet_pin: bool,
) -> Result<bool, S3nomiError> {
    let guard = Zeroizing::new(passphrase);
    crate::local_profile::validate_local_profile_passphrase(&guard, allow_low_entropy_tablet_pin)
}

/// Encodes a 64-hex-character non-zero 256-bit vault key into 24 standard English BIP-39 words (`33.1`).
#[flutter_rust_bridge::frb(sync)]
pub fn encode_vault_key_bip39_words(mut vault_key_hex: String) -> Result<Vec<String>, S3nomiError> {
    let trimmed = Zeroizing::new(vault_key_hex.trim().to_string());
    vault_key_hex.zeroize();
    if trimmed.len() != 64 {
        return Err(S3nomiError::missing_vault_key(
            "Vault key hex must be exactly 64 hex characters (32 bytes)",
        ));
    }
    let mut vk = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(trimmed.as_bytes(), &mut *vk).map_err(|_| {
        S3nomiError::missing_vault_key("Vault key hex contains invalid hexadecimal characters")
    })?;
    let words = crate::crypto_v3::encode_bip39_24_words(&vk)?;
    Ok(words
        .into_iter()
        .map(|mut w| std::mem::take(&mut *w))
        .collect())
}

/// Validates a 24-word English BIP-39 phrase (word membership, 8-bit SHA-256 checksum, and non-zero key) (`33.1`).
#[flutter_rust_bridge::frb(sync)]
pub fn validate_bip39_24_words(phrase: String) -> Result<(), S3nomiError> {
    let guard = Zeroizing::new(phrase);
    let _ = crate::crypto_v3::decode_bip39_24_words(&guard)?;
    Ok(())
}

/// Returns `true` when a symlink-free sealed `.s3nomi-profile.v3` file exists on disk (`33.1`).
pub fn has_native_sealed_profile(custom_path: Option<String>) -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = custom_path;
        false
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        crate::fs_security::resolve_sealed_profile_target(custom_path.as_deref())
            .is_ok_and(|path| crate::fs_security::sealed_profile_exists(&path))
    }
}

/// Securely zero-overwrites and deletes any native `.s3nomi-profile.v3` file (`33.1`).
pub fn delete_native_sealed_profile(custom_path: Option<String>) -> Result<bool, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = custom_path;
        Ok(false)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let path = crate::fs_security::resolve_sealed_profile_target(custom_path.as_deref())?;
        crate::fs_security::secure_delete_sealed_profile(&path)
    }
}

/// Reads a bounded local secret/recovery file (`.s3nomi-kit`, `.s3nomi-profile.v3`,
/// `.s3nomi-guardian`, `.s3nomi-guardian-kit`, `.s3nomi-manifest.v3`) using
/// `fs_security::open_verified_regular_file_read` (`O_NOFOLLOW`, regular-file & `(dev, ino)`
/// verification, and strict `max_bytes` cap checked before allocation) (`33.1`).
pub fn read_verified_local_secret_file(
    path: String,
    max_bytes: u64,
) -> Result<Vec<u8>, S3nomiError> {
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (path, max_bytes);
        Err(S3nomiError::internal(
            "Local filesystem secret reads are unavailable in browser WASM",
        ))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        use std::io::Read;
        const MAX_LOCAL_SECRET_FILE_BYTES: u64 = 64 * 1024 * 1024;
        if max_bytes == 0 || max_bytes > MAX_LOCAL_SECRET_FILE_BYTES {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Local secret file size cap ({max_bytes} bytes) must be within 1..={MAX_LOCAL_SECRET_FILE_BYTES} bytes"
            )));
        }
        let trimmed = path.trim();
        let (file, size_bytes) =
            crate::fs_security::open_verified_regular_file_read(trimmed, max_bytes)?;
        if size_bytes > max_bytes {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Local secret file size ({size_bytes} bytes) exceeds {max_bytes}-byte cap"
            )));
        }
        let initial_cap = usize::try_from(size_bytes).map_err(|_| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Local secret file size ({size_bytes} bytes) exceeds addressable memory"
            ))
        })?;
        let max_usize = usize::try_from(max_bytes).map_err(|_| {
            S3nomiError::object_too_large_for_buffer(format!(
                "Local secret file cap ({max_bytes} bytes) exceeds addressable memory"
            ))
        })?;
        let mut raw_buf = Vec::new();
        if raw_buf.try_reserve_exact(initial_cap).is_err() {
            return Err(S3nomiError::object_too_large_for_buffer(format!(
                "Unable to reserve {initial_cap} bytes for local secret file"
            )));
        }
        let mut buf = Zeroizing::new(raw_buf);
        let mut stream = file.take(max_bytes + 1);
        let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
        loop {
            let read_len = stream.read(&mut *chunk).map_err(|e| {
                S3nomiError::filesystem_security(format!(
                    "Failed reading local secret file '{trimmed}': {e}"
                ))
            })?;
            if read_len == 0 {
                break;
            }
            if buf.len().saturating_add(read_len) > max_usize {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Local secret file exceeded {max_bytes}-byte cap while reading"
                )));
            }
            if buf.try_reserve(read_len).is_err() {
                return Err(S3nomiError::object_too_large_for_buffer(format!(
                    "Unable to grow buffer for local secret file past {} bytes",
                    buf.len()
                )));
            }
            buf.extend_from_slice(&chunk[..read_len]);
        }
        Ok(std::mem::take(&mut *buf))
    }
}
