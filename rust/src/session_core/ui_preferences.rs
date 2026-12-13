use crate::api::client::config::{
    AppColorPreset, AppDesignSystem, AppScreenLayoutPreference, AppScreenMode, AppThemeMode,
    ColorPresetDetails,
};

/// Lightweight, non-secret UI presentation preferences isolated from catalog/vault locks (`30.11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiPreferences {
    design_system: AppDesignSystem,
    theme_mode: AppThemeMode,
    color_preset: AppColorPreset,
    screen_layout_pref: AppScreenLayoutPreference,
    allow_enterprise_os_roots: bool,
    privacy_proxy_read: bool,
}

impl Default for UiPreferences {
    fn default() -> Self {
        Self::new()
    }
}

impl UiPreferences {
    pub const fn new() -> Self {
        Self {
            design_system: AppDesignSystem::Auto,
            theme_mode: AppThemeMode::System,
            color_preset: AppColorPreset::OceanBlue,
            screen_layout_pref: AppScreenLayoutPreference::Auto,
            allow_enterprise_os_roots: false,
            privacy_proxy_read: false,
        }
    }

    pub const fn design_system(&self) -> AppDesignSystem {
        self.design_system
    }

    pub fn set_design_system(&mut self, system: AppDesignSystem) {
        self.design_system = system;
    }

    pub fn active_design_system(&self, os_name: &str) -> AppDesignSystem {
        resolve_design_system_for_os(self.design_system, os_name)
    }

    pub const fn theme_mode(&self) -> AppThemeMode {
        self.theme_mode
    }

    pub fn set_theme_mode(&mut self, mode: AppThemeMode) {
        self.theme_mode = mode;
    }

    pub const fn color_preset(&self) -> AppColorPreset {
        self.color_preset
    }

    pub fn set_color_preset(&mut self, preset: AppColorPreset) {
        self.color_preset = preset;
    }

    pub const fn screen_layout_preference(&self) -> AppScreenLayoutPreference {
        self.screen_layout_pref
    }

    pub fn set_screen_layout_preference(&mut self, pref: AppScreenLayoutPreference) {
        self.screen_layout_pref = pref;
    }

    pub const fn allow_enterprise_os_roots(&self) -> bool {
        self.allow_enterprise_os_roots
    }

    pub fn set_allow_enterprise_os_roots(&mut self, allow: bool) {
        self.allow_enterprise_os_roots = allow;
    }

    pub const fn privacy_proxy_read(&self) -> bool {
        self.privacy_proxy_read
    }

    pub fn set_privacy_proxy_read(&mut self, enabled: bool) {
        self.privacy_proxy_read = enabled;
    }

    pub fn resolve_screen_layout(&self, width_dp: f64) -> AppScreenMode {
        match self.screen_layout_pref {
            AppScreenLayoutPreference::DesktopTablet => AppScreenMode::DesktopTablet,
            AppScreenLayoutPreference::CompactMobile => AppScreenMode::CompactMobile,
            AppScreenLayoutPreference::Auto => resolve_screen_mode_for_width(width_dp),
        }
    }
}

pub fn resolve_design_system_for_os(preference: AppDesignSystem, os_name: &str) -> AppDesignSystem {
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

pub fn resolve_screen_mode_for_width(width_dp: f64) -> AppScreenMode {
    if width_dp >= 800.0 {
        AppScreenMode::DesktopTablet
    } else {
        AppScreenMode::CompactMobile
    }
}

pub fn preset_details(preset: AppColorPreset) -> ColorPresetDetails {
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

pub fn all_preset_details() -> Vec<ColorPresetDetails> {
    vec![
        preset_details(AppColorPreset::OceanBlue),
        preset_details(AppColorPreset::ForestEmerald),
        preset_details(AppColorPreset::NordicSlate),
        preset_details(AppColorPreset::SunsetAmber),
        preset_details(AppColorPreset::RoyalPurple),
        preset_details(AppColorPreset::HighContrastMono),
    ]
}
