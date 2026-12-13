use crate::errors::S3nomiError;
use zeroize::{Zeroize, ZeroizeOnDrop};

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
            crate::crypto_v3::EntropyPqMarginTier::Moderate80To127Bits => {
                Self::Moderate80To127Bits
            }
            crate::crypto_v3::EntropyPqMarginTier::QuantumSafe128Plus => {
                Self::QuantumSafe128Plus
            }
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
