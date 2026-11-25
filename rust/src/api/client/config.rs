#![allow(unused_imports)]
use super::*;
use crate::s3_client::S3HttpClient;
use crate::s3_utils::{
    committed_or_spooled_datamap, is_committed_datamap as s3_is_committed_datamap,
    is_empty_or_slash_only_key, normalize_folder_prefix as s3_normalize_folder_prefix,
    normalize_listing_prefix, normalize_manifest_datamap as s3_normalize_manifest_datamap,
    normalize_object_key, validate_and_normalize_folder_key, validate_and_normalize_object_key,
    SPOOLED_DATAMAP,
};
#[cfg(not(target_arch = "wasm32"))]
use crate::s3_utils::{
    escape_shell_double_quoted, unescape_shell_double_quoted,
    validate_tenant_name as s3_validate_tenant_name,
};
use std::cmp::Ordering;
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

pub(crate) use crate::s3_utils::{ensure_endpoint_secure_transport, INSECURE_ENDPOINT_ERROR};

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
    if preference != AppDesignSystem::Auto {
        return preference;
    }
    let lower = os_name.to_lowercase();
    if lower.contains("windows") {
        AppDesignSystem::Fluent
    } else if lower.contains("macos") || lower.contains("darwin") || lower.contains("ios") {
        AppDesignSystem::Cupertino
    } else {
        AppDesignSystem::Material
    }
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
    match preset {
        AppColorPreset::OceanBlue => ColorPresetDetails {
            preset,
            name: "Ocean Blue (Autonomi Default)".to_string(),
            description: "S3nomi signature deep blue and cyan with high readability".to_string(),
            primary_hex_light: "#1565C0".to_string(),
            primary_hex_dark: "#90CAF9".to_string(),
            accent_hex: "#00ACC1".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "8.4:1".to_string(),
            contrast_ratio_dark: "12.1:1".to_string(),
        },
        AppColorPreset::ForestEmerald => ColorPresetDetails {
            preset,
            name: "Forest Emerald".to_string(),
            description: "Deep forest green with tranquil high contrast".to_string(),
            primary_hex_light: "#1B5E20".to_string(),
            primary_hex_dark: "#81C784".to_string(),
            accent_hex: "#00897B".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "9.3:1".to_string(),
            contrast_ratio_dark: "10.5:1".to_string(),
        },
        AppColorPreset::NordicSlate => ColorPresetDetails {
            preset,
            name: "Nordic Slate".to_string(),
            description: "Neutral architectural slate and cool steel".to_string(),
            primary_hex_light: "#263238".to_string(),
            primary_hex_dark: "#B0BEC5".to_string(),
            accent_hex: "#546E7A".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "12.8:1".to_string(),
            contrast_ratio_dark: "11.2:1".to_string(),
        },
        AppColorPreset::SunsetAmber => ColorPresetDetails {
            preset,
            name: "Sunset Amber".to_string(),
            description: "Rich bronze and amber with high contrast".to_string(),
            primary_hex_light: "#BF360C".to_string(),
            primary_hex_dark: "#FFB74D".to_string(),
            accent_hex: "#FF8F00".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "7.9:1".to_string(),
            contrast_ratio_dark: "10.8:1".to_string(),
        },
        AppColorPreset::RoyalPurple => ColorPresetDetails {
            preset,
            name: "Royal Purple".to_string(),
            description: "Regal deep violet and lavender".to_string(),
            primary_hex_light: "#4A148C".to_string(),
            primary_hex_dark: "#CE93D8".to_string(),
            accent_hex: "#8E24AA".to_string(),
            wcag_rating: "WCAG AAA".to_string(),
            contrast_ratio_light: "11.4:1".to_string(),
            contrast_ratio_dark: "9.8:1".to_string(),
        },
        AppColorPreset::HighContrastMono => ColorPresetDetails {
            preset,
            name: "High Contrast Monochrome".to_string(),
            description: "Maximum black and white contrast for extreme accessibility".to_string(),
            primary_hex_light: "#000000".to_string(),
            primary_hex_dark: "#FFFFFF".to_string(),
            accent_hex: "#616161".to_string(),
            wcag_rating: "WCAG AAA (Maximum)".to_string(),
            contrast_ratio_light: "21.0:1".to_string(),
            contrast_ratio_dark: "21.0:1".to_string(),
        },
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_all_preset_details() -> Vec<ColorPresetDetails> {
    vec![
        get_preset_details(AppColorPreset::OceanBlue),
        get_preset_details(AppColorPreset::ForestEmerald),
        get_preset_details(AppColorPreset::NordicSlate),
        get_preset_details(AppColorPreset::SunsetAmber),
        get_preset_details(AppColorPreset::RoyalPurple),
        get_preset_details(AppColorPreset::HighContrastMono),
    ]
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
    if width_dp >= 800.0 {
        AppScreenMode::DesktopTablet
    } else {
        AppScreenMode::CompactMobile
    }
}
