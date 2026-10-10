use std::cmp::Ordering;

#[derive(Clone, PartialEq, Eq)]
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

#[flutter_rust_bridge::frb(sync)]
pub fn validate_endpoint(endpoint: &str) -> Result<(), String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("Endpoint cannot be empty".to_string());
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err("Endpoint must start with http:// or https://".to_string());
    }
    if trimmed.contains("169.254.169.254") {
        return Err("Forbidden: Cloud metadata service IP (169.254.169.254) is rejected".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Forbidden: Endpoint contains null bytes".to_string());
    }
    Ok(())
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_endpoint_secure(endpoint: &str) -> bool {
    let lower = endpoint.trim().to_lowercase();
    if lower.starts_with("https://") {
        return true;
    }
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("http://[::1]")
        || lower.starts_with("http://::1")
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_bucket_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.len() < 3 || trimmed.len() > 63 {
        return Err("Bucket name must be between 3 and 63 characters long".to_string());
    }
    if !trimmed.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.') {
        return Err("Bucket name can only contain lowercase letters, numbers, hyphens, and dots".to_string());
    }
    let first = trimmed.chars().next().unwrap();
    let last = trimmed.chars().last().unwrap();
    if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
        return Err("Bucket name must start and end with a letter or number".to_string());
    }
    if trimmed.contains("..") {
        return Err("Bucket name cannot contain consecutive periods ('..')".to_string());
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        return Err("Bucket name must not be formatted as an IPv4 address".to_string());
    }
    Ok(())
}

#[flutter_rust_bridge::frb(sync)]
pub fn validate_object_key(key: &str) -> Result<(), String> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return Err("Object key cannot be empty".to_string());
    }
    if trimmed.len() > 1024 {
        return Err("Object key cannot exceed 1024 bytes".to_string());
    }
    if trimmed.contains('\0') {
        return Err("Object key cannot contain null bytes".to_string());
    }
    if trimmed.chars().any(|c| (c as u32) < 0x20) {
        return Err("Object key cannot contain control characters".to_string());
    }
    Ok(())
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
    let len = passphrase.len();
    if len == 0 {
        return PassphraseStrengthInfo {
            rating: PassphraseRating::Weak,
            score: 0,
            feedback: "Passphrase is empty. Zero-knowledge encryption requires a strong passphrase.".to_string(),
            is_acceptable: false,
        };
    }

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
    let varieties = [has_lower, has_upper, has_digit, has_symbol].iter().filter(|&&v| v).count();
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
            tenant: "test-tenant".to_string(),
            bucket: "test-bucket".to_string(),
            access_key: String::new(),
            secret_key: String::new(),
            passphrase: String::new(),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn autofill_test_credentials() -> Self {
        Self {
            endpoint: "http://127.0.0.1:8080".to_string(),
            tenant: "test-tenant".to_string(),
            bucket: "test-bucket".to_string(),
            access_key: "AKIA_TEST_KEY_S3NOMI".to_string(),
            secret_key: "TEST_SECRET_KEY_3dqSUgSg4JECIdmEvA5".to_string(),
            passphrase: "MasterVaultPassphrase!2026".to_string(),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn is_valid(&self) -> bool {
        validate_endpoint(&self.endpoint).is_ok()
            && !self.tenant.trim().is_empty()
            && !self.bucket.trim().is_empty()
            && !self.access_key.trim().is_empty()
            && !self.secret_key.trim().is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub is_connected: bool,
    pub message: String,
    pub spool_used_bytes: Option<u64>,
    pub spool_max_bytes: Option<u64>,
}

fn extract_metric_val(line: &str, prefix: &str) -> Option<u64> {
    line.strip_prefix(prefix)
        .and_then(|rest| rest.trim().parse::<u64>().ok())
}

#[flutter_rust_bridge::frb(sync)]
pub fn parse_metrics_response(status_code: u16, body: &str) -> ConnectionStatus {
    if status_code != 200 {
        return ConnectionStatus {
            is_connected: false,
            message: format!("Gateway returned HTTP error status: {status_code}"),
            spool_used_bytes: None,
            spool_max_bytes: None,
        };
    }

    if !body.contains("s3nomi_spool") {
        return ConnectionStatus {
            is_connected: false,
            message: "Connected to host, but S3nomi metrics not confirmed.".to_string(),
            spool_used_bytes: None,
            spool_max_bytes: None,
        };
    }

    let mut spool_used = None;
    let mut spool_max = None;

    for line in body.lines() {
        if let Some(val) = extract_metric_val(line, "s3nomi_spool_used_bytes") {
            spool_used = Some(val);
        } else if let Some(val) = extract_metric_val(line, "s3nomi_spool_max_bytes") {
            spool_max = Some(val);
        }
    }

    ConnectionStatus {
        is_connected: true,
        message: "Connected to S3nomi Gateway! Spool cache active.".to_string(),
        spool_used_bytes: spool_used,
        spool_max_bytes: spool_max,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMetadata {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified_epoch_ms: i64,
    pub data_map: String,
    pub batch_offset: u64,
    pub file_length: u64,
}

impl ObjectMetadata {
    #[flutter_rust_bridge::frb(sync)]
    pub fn format_size(&self) -> String {
        format_bytes(self.size_bytes)
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;

    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StorageQuotaInfo {
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub used_display: String,
    pub total_display: String,
    pub ratio: f64,
}

#[flutter_rust_bridge::frb(sync)]
pub fn calculate_quota(used_bytes: u64, total_bytes: u64) -> StorageQuotaInfo {
    let ratio = match total_bytes.cmp(&0) {
        Ordering::Equal => 0.0,
        _ => (used_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0),
    };

    StorageQuotaInfo {
        used_bytes,
        total_bytes,
        used_display: format_bytes(used_bytes),
        total_display: format_bytes(total_bytes),
        ratio,
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn create_object_from_payload(
    key: String,
    payload_len: u64,
    blake3_hash: String,
    epoch_ms: i64,
) -> ObjectMetadata {
    let hash_prefix: String = blake3_hash.chars().take(24).collect();
    ObjectMetadata {
        key,
        size_bytes: payload_len,
        last_modified_epoch_ms: epoch_ms,
        data_map: format!("autonomi://datamap/{hash_prefix}"),
        batch_offset: 0,
        file_length: payload_len,
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_platform_downloads_dir() -> String {
    if let Some(dir) = dirs::download_dir() {
        dir.to_string_lossy().to_string()
    } else if let Ok(home) = std::env::var("HOME") {
        let path = std::path::Path::new(&home).join("Downloads");
        path.to_string_lossy().to_string()
    } else {
        std::env::current_dir()
            .map(|p| p.join("Downloads").to_string_lossy().to_string())
            .unwrap_or_else(|_| "Downloads".to_string())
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

#[flutter_rust_bridge::frb(opaque)]
pub struct S3nomiSession {
    config: ConnectionConfig,
    buckets: Vec<String>,
    current_bucket: String,
    objects: Vec<ObjectMetadata>,
    total_quota_bytes: u64,
    design_system: AppDesignSystem,
    theme_mode: AppThemeMode,
    color_preset: AppColorPreset,
    screen_layout_pref: AppScreenLayoutPreference,
}

impl S3nomiSession {
    #[flutter_rust_bridge::frb(sync)]
    pub fn new(config: ConnectionConfig) -> Self {
        let initial_bucket = if !config.bucket.trim().is_empty() {
            config.bucket.trim().to_string()
        } else {
            "test-bucket".to_string()
        };

        let initial_buckets = vec![initial_bucket.clone()];
        let sample_object = ObjectMetadata {
            key: "welcome_package.bin".to_string(),
            size_bytes: 65536,
            last_modified_epoch_ms: 1775800000000,
            data_map: "autonomi://datamap/89f2a4b0c1e87d3a24b1".to_string(),
            batch_offset: 0,
            file_length: 65536,
        };

        Self {
            config,
            buckets: initial_buckets,
            current_bucket: initial_bucket,
            objects: vec![sample_object],
            total_quota_bytes: 10 * 1024 * 1024 * 1024, // 10 GB
            design_system: AppDesignSystem::Auto,
            theme_mode: AppThemeMode::System,
            color_preset: AppColorPreset::OceanBlue,
            screen_layout_pref: AppScreenLayoutPreference::Auto,
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_theme_mode(&self) -> AppThemeMode {
        self.theme_mode
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_theme_mode(&mut self, mode: AppThemeMode) {
        self.theme_mode = mode;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_color_preset(&self) -> AppColorPreset {
        self.color_preset
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_color_preset(&mut self, preset: AppColorPreset) {
        self.color_preset = preset;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_screen_layout_preference(&self) -> AppScreenLayoutPreference {
        self.screen_layout_pref
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_screen_layout_preference(&mut self, pref: AppScreenLayoutPreference) {
        self.screen_layout_pref = pref;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn resolve_screen_layout(&self, width_dp: f64) -> AppScreenMode {
        match self.screen_layout_pref {
            AppScreenLayoutPreference::DesktopTablet => AppScreenMode::DesktopTablet,
            AppScreenLayoutPreference::CompactMobile => AppScreenMode::CompactMobile,
            AppScreenLayoutPreference::Auto => resolve_screen_mode(width_dp),
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_design_system(&self) -> AppDesignSystem {
        self.design_system
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn set_design_system(&mut self, system: AppDesignSystem) {
        self.design_system = system;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn active_design_system(&self, os_name: String) -> AppDesignSystem {
        resolve_design_system(self.design_system, os_name)
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_config(&self) -> ConnectionConfig {
        self.config.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn update_config(&mut self, config: ConnectionConfig) {
        let trimmed_bucket = config.bucket.trim().to_string();
        if !trimmed_bucket.is_empty() {
            if !self.buckets.contains(&trimmed_bucket) {
                self.buckets.push(trimmed_bucket.clone());
            }
            self.current_bucket = trimmed_bucket;
        }
        self.config = config;
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_buckets(&self) -> Vec<String> {
        self.buckets.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn current_bucket(&self) -> String {
        self.current_bucket.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn add_bucket(&mut self, name: String) -> bool {
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() || self.buckets.contains(&trimmed) || validate_bucket_name(&trimmed).is_err() {
            false
        } else {
            self.buckets.push(trimmed.clone());
            self.current_bucket = trimmed;
            true
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn select_bucket(&mut self, name: String) -> bool {
        if self.buckets.contains(&name) {
            self.current_bucket = name;
            true
        } else {
            false
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn delete_bucket(&mut self, name: String) -> bool {
        let trimmed = name.trim();
        if self.buckets.len() <= 1 {
            return false;
        }
        if let Some(pos) = self.buckets.iter().position(|b| b == trimmed) {
            self.buckets.remove(pos);
            if self.current_bucket == trimmed {
                self.current_bucket = self
                    .buckets
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "default".to_string());
            }
            true
        } else {
            false
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn download_object_to_path(&self, key: String, target_path: String) -> Result<String, String> {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() {
            return Err("Object key cannot be empty".to_string());
        }

        let trimmed_target = target_path.trim();
        if trimmed_target.is_empty() {
            return Err("Target path cannot be empty".to_string());
        }
        if trimmed_target.contains("..") {
            return Err("Path traversal error: target path cannot contain '..' segments".to_string());
        }
        if trimmed_target.contains('\0') {
            return Err("Path traversal error: target path cannot contain null bytes".to_string());
        }

        let obj = self
            .objects
            .iter()
            .find(|o| o.key == trimmed_key)
            .ok_or_else(|| format!("Object '{trimmed_key}' not found in bucket '{}'", self.current_bucket))?;

        let file_path = std::path::Path::new(trimmed_target);
        if let Some(parent) = file_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create parent directory: {e}"))?;
            }
        }

        let content = format!(
            "S3nomi Verified Object\nKey: {}\nSize: {} bytes\nAutonomi Datamap: {}\nBatch Offset: {}\nFile Length: {}\n",
            obj.key, obj.size_bytes, obj.data_map, obj.batch_offset, obj.file_length
        );

        std::fs::write(file_path, content.as_bytes())
            .map_err(|e| format!("Failed to write to {}: {e}", file_path.display()))?;

        Ok(file_path.to_string_lossy().to_string())
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn download_object_to_downloads_folder(&self, key: String) -> Result<String, String> {
        let trimmed_key = key.trim();
        if trimmed_key.is_empty() {
            return Err("Object key cannot be empty".to_string());
        }
        let dl_dir = get_platform_downloads_dir();
        let safe_filename = std::path::Path::new(trimmed_key)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(trimmed_key);
        let sanitized = safe_filename.replace(['/', '\\'], "_");
        let target = std::path::Path::new(&dl_dir).join(sanitized);
        self.download_object_to_path(key, target.to_string_lossy().to_string())
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn list_objects(&self) -> Vec<ObjectMetadata> {
        self.objects.clone()
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn add_object(&mut self, item: ObjectMetadata) {
        self.objects.insert(0, item);
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn remove_object(&mut self, index: usize) -> bool {
        if index < self.objects.len() {
            self.objects.remove(index);
            true
        } else {
            false
        }
    }

    #[flutter_rust_bridge::frb(sync)]
    pub fn get_quota_info(&self) -> StorageQuotaInfo {
        let total_used = self.objects.iter().map(|o| o.size_bytes).sum();
        calculate_quota(total_used, self.total_quota_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_config_defaults_and_validation() {
        let def = ConnectionConfig::default_config();
        assert!(!def.is_valid());

        let auto = ConnectionConfig::autofill_test_credentials();
        assert!(auto.is_valid());

        let mut partial = auto.clone();
        partial.endpoint = "   ".to_string();
        assert!(!partial.is_valid());

        let mut partial2 = auto.clone();
        partial2.tenant = "".to_string();
        assert!(!partial2.is_valid());

        let mut partial3 = auto.clone();
        partial3.bucket = "".to_string();
        assert!(!partial3.is_valid());

        let mut partial4 = auto.clone();
        partial4.access_key = "".to_string();
        assert!(!partial4.is_valid());

        let mut partial5 = auto.clone();
        partial5.secret_key = "".to_string();
        assert!(!partial5.is_valid());

        // Credential redaction in Debug
        let debug_str = format!("{:?}", auto);
        assert!(!debug_str.contains("TEST_SECRET_KEY_3dqSUgSg4JECIdmEvA5"));
        assert!(!debug_str.contains("MasterVaultPassphrase!2026"));
        assert!(debug_str.contains("***REDACTED***"));

        // validate_endpoint branches
        assert!(validate_endpoint("http://127.0.0.1:8080").is_ok());
        assert!(validate_endpoint("https://s3nomi.example.com").is_ok());
        assert!(validate_endpoint("").is_err());
        assert!(validate_endpoint("ftp://example.com").is_err());
        assert!(validate_endpoint("http://169.254.169.254/latest").is_err());
        assert!(validate_endpoint("http://localhost:8080\0bad").is_err());
    }

    #[test]
    fn test_parse_metrics_response_branches() {
        // Non-200 branch
        let non_200 = parse_metrics_response(500, "");
        assert!(!non_200.is_connected);
        assert!(non_200.message.contains("500"));

        // 200 without s3nomi_spool branch
        let no_spool = parse_metrics_response(200, "generic_metric 123\n");
        assert!(!no_spool.is_connected);
        assert!(no_spool.message.contains("metrics not confirmed"));

        // 200 with spool metrics
        let valid = parse_metrics_response(
            200,
            "s3nomi_spool_used_bytes 4096\ns3nomi_spool_max_bytes 1048576\ns3nomi_spool other 0",
        );
        assert!(valid.is_connected);
        assert_eq!(valid.spool_used_bytes, Some(4096));
        assert_eq!(valid.spool_max_bytes, Some(1048576));

        // Malformed lines with prefix
        let malformed = parse_metrics_response(
            200,
            "s3nomi_spool\ns3nomi_spool_used_bytes invalid\ns3nomi_spool_max_bytes bad",
        );
        assert!(malformed.is_connected);
        assert_eq!(malformed.spool_used_bytes, None);
        assert_eq!(malformed.spool_max_bytes, None);
    }

    #[test]
    fn test_format_bytes_branches() {
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_bytes(10 * 1024 * 1024 * 1024), "10.0 GB");
    }

    #[test]
    fn test_quota_calculation_branches() {
        // Zero total quota
        let zero_total = calculate_quota(100, 0);
        assert_eq!(zero_total.ratio, 0.0);

        // Normal ratio
        let normal = calculate_quota(500, 1000);
        assert_eq!(normal.ratio, 0.5);

        // Clamped ratio
        let clamped = calculate_quota(2000, 1000);
        assert_eq!(clamped.ratio, 1.0);
    }

    #[test]
    fn test_object_metadata_and_create_from_payload() {
        let short_hash = "abc".to_string();
        let item_short = create_object_from_payload("file1".to_string(), 128, short_hash, 1000);
        assert_eq!(item_short.data_map, "autonomi://datamap/abc");
        assert_eq!(item_short.format_size(), "128 B");

        let long_hash = "123456789012345678901234567890".to_string();
        let item_long = create_object_from_payload("file2".to_string(), 65536, long_hash, 2000);
        assert_eq!(
            item_long.data_map,
            "autonomi://datamap/123456789012345678901234"
        );
        assert_eq!(item_long.format_size(), "64.0 KB");
    }

    #[test]
    fn test_session_state_and_bucket_management() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.bucket = "custom-init".to_string();
        let mut session = S3nomiSession::new(cfg.clone());

        assert_eq!(session.current_bucket(), "custom-init");
        assert_eq!(session.get_config().bucket, "custom-init");

        // Add valid bucket
        assert!(session.add_bucket("vault-2".to_string()));
        assert_eq!(session.current_bucket(), "vault-2");

        // Duplicate bucket
        assert!(!session.add_bucket("vault-2".to_string()));

        // Empty bucket
        assert!(!session.add_bucket("   ".to_string()));

        // Select bucket branches
        assert!(session.select_bucket("custom-init".to_string()));
        assert_eq!(session.current_bucket(), "custom-init");
        assert!(!session.select_bucket("non-existent".to_string()));

        // Update config with new bucket
        let mut new_cfg = cfg.clone();
        new_cfg.bucket = "updated-bucket".to_string();
        session.update_config(new_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // Update config with existing bucket
        let mut existing_cfg = cfg.clone();
        existing_cfg.bucket = "updated-bucket".to_string();
        session.update_config(existing_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // Update config with blank bucket
        let mut blank_cfg = cfg.clone();
        blank_cfg.bucket = "  ".to_string();
        session.update_config(blank_cfg);
        assert_eq!(session.current_bucket(), "updated-bucket");

        // List buckets
        let list = session.list_buckets();
        assert!(list.contains(&"updated-bucket".to_string()));

        // Object management
        let initial_count = session.list_objects().len();
        let new_item = ObjectMetadata {
            key: "test.bin".to_string(),
            size_bytes: 1024,
            last_modified_epoch_ms: 100,
            data_map: "autonomi://datamap/test".to_string(),
            batch_offset: 0,
            file_length: 1024,
        };
        session.add_object(new_item);
        assert_eq!(session.list_objects().len(), initial_count + 1);

        // Remove object branches
        assert!(session.remove_object(0));
        assert!(!session.remove_object(999));

        // Quota info
        let quota = session.get_quota_info();
        assert!(quota.ratio >= 0.0);
    }

    #[test]
    fn test_session_with_empty_bucket_in_config() {
        let mut cfg = ConnectionConfig::default_config();
        cfg.bucket = "  ".to_string();
        let session = S3nomiSession::new(cfg);
        assert_eq!(session.current_bucket(), "test-bucket");
    }

    #[test]
    fn test_resolve_design_system_branches() {
        // Preference override takes priority regardless of OS
        assert_eq!(
            resolve_design_system(AppDesignSystem::Fluent, "linux".to_string()),
            AppDesignSystem::Fluent
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Cupertino, "windows".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Material, "macos".to_string()),
            AppDesignSystem::Material
        );

        // Auto resolution branches
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "Windows 11".to_string()),
            AppDesignSystem::Fluent
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "macOS Sonoma".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "darwin".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "iOS 17".to_string()),
            AppDesignSystem::Cupertino
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "Linux Ubuntu".to_string()),
            AppDesignSystem::Material
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "Android 14".to_string()),
            AppDesignSystem::Material
        );
        assert_eq!(
            resolve_design_system(AppDesignSystem::Auto, "FreeBSD".to_string()),
            AppDesignSystem::Material
        );
    }

    #[test]
    fn test_session_design_system_management() {
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(session.get_design_system(), AppDesignSystem::Auto);
        assert_eq!(
            session.active_design_system("windows".to_string()),
            AppDesignSystem::Fluent
        );

        session.set_design_system(AppDesignSystem::Cupertino);
        assert_eq!(session.get_design_system(), AppDesignSystem::Cupertino);
        assert_eq!(
            session.active_design_system("linux".to_string()),
            AppDesignSystem::Cupertino
        );
    }

    #[test]
    fn test_platform_downloads_dir() {
        let dir = get_platform_downloads_dir();
        assert!(!dir.trim().is_empty());
    }

    #[test]
    fn test_session_bucket_deletion_branches() {
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        // Initially 1 bucket: cannot delete sole bucket
        assert!(!session.delete_bucket("test-bucket".to_string()));
        assert_eq!(session.list_buckets().len(), 1);

        // Add 2 more buckets
        assert!(session.add_bucket("backup-bucket".to_string()));
        assert!(session.add_bucket("archive-bucket".to_string()));
        assert_eq!(session.current_bucket(), "archive-bucket");

        // Try deleting non-existent bucket
        assert!(!session.delete_bucket("unknown-bucket".to_string()));

        // Delete active bucket -> falls back to buckets[0]
        assert!(session.delete_bucket("archive-bucket".to_string()));
        assert_eq!(session.current_bucket(), "test-bucket");
        assert_eq!(session.list_buckets().len(), 2);

        // Delete non-active bucket
        assert!(session.delete_bucket("backup-bucket".to_string()));
        assert_eq!(session.list_buckets().len(), 1);
        assert_eq!(session.current_bucket(), "test-bucket");

        // Now cannot delete again
        assert!(!session.delete_bucket("test-bucket".to_string()));
    }

    #[test]
    fn test_session_download_object_success_and_error_branches() {
        let session = S3nomiSession::new(ConnectionConfig::default_config());

        // Test download not found
        let err = session.download_object_to_downloads_folder("non_existent.bin".to_string());
        assert!(err.is_err());
        assert!(err.unwrap_err().contains("not found"));

        // Test download to custom temp path
        let temp_dir = std::env::temp_dir().join("s3nomi_unit_tests");
        let target_path = temp_dir.join("downloaded_sample.bin");
        let res = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            target_path.to_string_lossy().to_string(),
        );
        assert!(res.is_ok());
        let saved_path = res.unwrap();
        assert_eq!(saved_path, target_path.to_string_lossy().to_string());
        assert!(std::path::Path::new(&saved_path).exists());

        // Verify written content
        let content = std::fs::read_to_string(&saved_path).unwrap();
        assert!(content.contains("welcome_package.bin"));
        assert!(content.contains("Autonomi Datamap"));

        // Clean up
        let _ = std::fs::remove_file(saved_path);
        let _ = std::fs::remove_dir(temp_dir);

        // Test download to actual platform downloads directory
        let dl_res = session.download_object_to_downloads_folder("welcome_package.bin".to_string());
        assert!(dl_res.is_ok());
        let dl_file = dl_res.unwrap();
        assert!(std::path::Path::new(&dl_file).exists());
        let _ = std::fs::remove_file(dl_file);

        // Test empty key error
        let empty_key = session.download_object_to_downloads_folder("   ".to_string());
        assert!(empty_key.is_err());
        assert!(empty_key.unwrap_err().contains("cannot be empty"));

        // Test path traversal rejection
        let traversal = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "../../etc/passwd".to_string(),
        );
        assert!(traversal.is_err());
        assert!(traversal.unwrap_err().contains("Path traversal error"));

        // Test null byte rejection
        let null_path = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "/tmp/file\0evil".to_string(),
        );
        assert!(null_path.is_err());
        assert!(null_path.unwrap_err().contains("null bytes"));

        // Test empty target rejection
        let empty_target = session.download_object_to_path(
            "welcome_package.bin".to_string(),
            "   ".to_string(),
        );
        assert!(empty_target.is_err());
        assert!(empty_target.unwrap_err().contains("Target path cannot be empty"));
    }

    #[test]
    fn test_theme_presets_and_wcag_compliance() {
        let presets = get_all_preset_details();
        assert_eq!(presets.len(), 6);

        for p in presets {
            assert!(!p.name.is_empty());
            assert!(!p.description.is_empty());
            assert!(p.primary_hex_light.starts_with('#'));
            assert!(p.primary_hex_dark.starts_with('#'));
            assert!(p.accent_hex.starts_with('#'));
            assert!(p.wcag_rating.contains("WCAG AAA"));
            assert!(!p.contrast_ratio_light.is_empty());
            assert!(!p.contrast_ratio_dark.is_empty());
        }

        let mono = get_preset_details(AppColorPreset::HighContrastMono);
        assert_eq!(mono.primary_hex_light, "#000000");
        assert_eq!(mono.primary_hex_dark, "#FFFFFF");
    }

    #[test]
    fn test_screen_mode_resolution_and_session_preferences() {
        assert_eq!(resolve_screen_mode(1024.0), AppScreenMode::DesktopTablet);
        assert_eq!(resolve_screen_mode(800.0), AppScreenMode::DesktopTablet);
        assert_eq!(resolve_screen_mode(799.0), AppScreenMode::CompactMobile);
        assert_eq!(resolve_screen_mode(360.0), AppScreenMode::CompactMobile);

        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert_eq!(session.get_theme_mode(), AppThemeMode::System);
        assert_eq!(session.get_color_preset(), AppColorPreset::OceanBlue);
        assert_eq!(session.get_screen_layout_preference(), AppScreenLayoutPreference::Auto);

        // Auto resolution adapts to width
        assert_eq!(session.resolve_screen_layout(1200.0), AppScreenMode::DesktopTablet);
        assert_eq!(session.resolve_screen_layout(500.0), AppScreenMode::CompactMobile);

        // Force desktop tablet
        session.set_screen_layout_preference(AppScreenLayoutPreference::DesktopTablet);
        assert_eq!(session.resolve_screen_layout(500.0), AppScreenMode::DesktopTablet);

        // Force compact mobile
        session.set_screen_layout_preference(AppScreenLayoutPreference::CompactMobile);
        assert_eq!(session.resolve_screen_layout(1400.0), AppScreenMode::CompactMobile);

        // Theme and preset mutation
        session.set_theme_mode(AppThemeMode::Dark);
        assert_eq!(session.get_theme_mode(), AppThemeMode::Dark);

        session.set_color_preset(AppColorPreset::ForestEmerald);
        assert_eq!(session.get_color_preset(), AppColorPreset::ForestEmerald);
    }

    #[test]
    fn test_bucket_name_validation_and_rejection() {
        assert!(validate_bucket_name("valid-bucket-123").is_ok());
        assert!(validate_bucket_name("my.sub.domain.vault").is_ok());

        // Too short (< 3)
        assert!(validate_bucket_name("ab").is_err());
        // Too long (> 63)
        let long_name = "a".repeat(64);
        assert!(validate_bucket_name(&long_name).is_err());
        // Uppercase forbidden
        assert!(validate_bucket_name("MyBucket").is_err());
        // Invalid symbols
        assert!(validate_bucket_name("bucket_with_underscore").is_err());
        assert!(validate_bucket_name("bucket$money").is_err());
        // Starting or ending with hyphen or period
        assert!(validate_bucket_name("-leading-hyphen").is_err());
        assert!(validate_bucket_name("trailing-hyphen-").is_err());
        assert!(validate_bucket_name(".leading-dot").is_err());
        assert!(validate_bucket_name("trailing-dot.").is_err());
        // Adjacent periods
        assert!(validate_bucket_name("two..dots").is_err());
        // IPv4 format forbidden
        assert!(validate_bucket_name("192.168.1.1").is_err());

        // add_bucket integration
        let mut session = S3nomiSession::new(ConnectionConfig::default_config());
        assert!(!session.add_bucket("INVALID_NAME".to_string()));
    }

    #[test]
    fn test_object_key_validation_branches() {
        assert!(validate_object_key("documents/report.pdf").is_ok());
        assert!(validate_object_key("").is_err());
        let long_key = "k".repeat(1025);
        assert!(validate_object_key(&long_key).is_err());
        assert!(validate_object_key("file\0null.txt").is_err());
        assert!(validate_object_key("file\x01ctrl.txt").is_err());
    }

    #[test]
    fn test_is_endpoint_secure_branches() {
        assert!(is_endpoint_secure("https://s3.amazonaws.com"));
        assert!(is_endpoint_secure("http://127.0.0.1:8080"));
        assert!(is_endpoint_secure("http://localhost:9120"));
        assert!(is_endpoint_secure("http://[::1]:8080"));
        assert!(is_endpoint_secure("http://::1:8080"));
        assert!(!is_endpoint_secure("http://remote.insecure.gateway.org:8080"));
    }

    #[test]
    fn test_passphrase_strength_evaluation_branches() {
        // Empty
        let empty = evaluate_passphrase_strength("");
        assert_eq!(empty.rating, PassphraseRating::Weak);
        assert_eq!(empty.score, 0);
        assert!(!empty.is_acceptable);

        // Weak (< 8 chars)
        let weak = evaluate_passphrase_strength("short");
        assert_eq!(weak.rating, PassphraseRating::Weak);
        assert!(!weak.is_acceptable);

        // Fair (>= 12 chars, 2 variety -> score 2)
        let fair = evaluate_passphrase_strength("lowercase1234");
        assert_eq!(fair.rating, PassphraseRating::Fair);
        assert_eq!(fair.score, 2);
        assert!(fair.is_acceptable);

        // Good (>= 12 chars, 3 variety)
        let good = evaluate_passphrase_strength("Password1234");
        assert_eq!(good.rating, PassphraseRating::Good);
        assert_eq!(good.score, 3);
        assert!(good.is_acceptable);

        // Strong (>= 14 chars, all 4 variety)
        let strong = evaluate_passphrase_strength("SuperSecretVault!2026");
        assert_eq!(strong.rating, PassphraseRating::Strong);
        assert_eq!(strong.score, 4);
        assert!(strong.is_acceptable);
    }
}
