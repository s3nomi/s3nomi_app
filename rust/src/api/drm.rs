use crate::api::client::AppColorPreset;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultFileInfo {
    pub path: String,
    pub category: String,
    pub summary: String,
    pub line_count: usize,
    pub size_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct DrmViewportFrame {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub total_lines: usize,
    pub visible_lines: usize,
    pub line_height: u32,
    pub line_offset: usize,
    pub tenant_id: String,
    pub timestamp: u64,
    pub watermark_detected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForensicVerificationResult {
    pub verified: bool,
    pub tenant_id: String,
    pub timestamp: u64,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrmPaletteInfo {
    pub bg_hex: String,
    pub gutter_bg_hex: String,
    pub gutter_border_hex: String,
    pub gutter_text_hex: String,
    pub is_dark: bool,
}

#[flutter_rust_bridge::frb(sync)]
pub fn get_drm_palette_info(
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> DrmPaletteInfo {
    let is_dark_bool = is_dark.unwrap_or(true);
    let palette = crate::drm::syntax::DrmCodePalette::for_preset(preset, is_dark_bool);
    DrmPaletteInfo {
        bg_hex: format!("#{:02x}{:02x}{:02x}", palette.bg.0, palette.bg.1, palette.bg.2),
        gutter_bg_hex: format!("#{:02x}{:02x}{:02x}", palette.gutter_bg.0, palette.gutter_bg.1, palette.gutter_bg.2),
        gutter_border_hex: format!("#{:02x}{:02x}{:02x}", palette.gutter_border.0, palette.gutter_border.1, palette.gutter_border.2),
        gutter_text_hex: format!("#{:02x}{:02x}{:02x}", palette.gutter_text.0, palette.gutter_text.1, palette.gutter_text.2),
        is_dark: is_dark_bool,
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn list_vault_files() -> Vec<VaultFileInfo> {
    crate::drm::vault::list_vault_files()
        .into_iter()
        .map(|f| VaultFileInfo {
            path: f.path,
            category: f.category,
            summary: f.summary,
            line_count: f.line_count,
            size_bytes: f.original_size,
        })
        .collect()
}

pub fn render_drm_viewport_from_vault(
    file_path: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> Result<DrmViewportFrame, String> {
    let now = chrono::Utc::now().timestamp() as u64;
    let mut code_zeroizing = crate::drm::vault::decrypt_vault_file(&file_path)?;
    let rasterizer = crate::drm::rasterizer::DrmRasterizer::new();
    let palette = crate::drm::syntax::DrmCodePalette::for_preset(preset, is_dark.unwrap_or(true));
    let output = rasterizer.render_viewport(
        std::mem::take(&mut *code_zeroizing),
        &tenant_id,
        now,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        &palette,
    );

    let watermark_detected = crate::drm::watermark::extract_forensic_watermark(
        &output.pixels,
        output.width,
        output.height,
    )
    .is_ok();

    Ok(DrmViewportFrame {
        pixels: output.pixels,
        width: output.width,
        height: output.height,
        total_lines: output.total_lines,
        visible_lines: output.visible_lines,
        line_height: output.line_height,
        line_offset: output.line_offset,
        tenant_id,
        timestamp: now,
        watermark_detected,
    })
}

pub fn render_drm_viewport_from_code(
    code: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> Result<DrmViewportFrame, String> {
    let now = chrono::Utc::now().timestamp() as u64;
    let rasterizer = crate::drm::rasterizer::DrmRasterizer::new();
    let palette = crate::drm::syntax::DrmCodePalette::for_preset(preset, is_dark.unwrap_or(true));
    let output = rasterizer.render_viewport(
        code,
        &tenant_id,
        now,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        &palette,
    );

    let watermark_detected = crate::drm::watermark::extract_forensic_watermark(
        &output.pixels,
        output.width,
        output.height,
    )
    .is_ok();

    Ok(DrmViewportFrame {
        pixels: output.pixels,
        width: output.width,
        height: output.height,
        total_lines: output.total_lines,
        visible_lines: output.visible_lines,
        line_height: output.line_height,
        line_offset: output.line_offset,
        tenant_id,
        timestamp: now,
        watermark_detected,
    })
}

#[flutter_rust_bridge::frb(sync)]
pub fn verify_forensic_watermark(
    frame: DrmViewportFrame,
    expected_tenant_id: String,
) -> Result<ForensicVerificationResult, String> {
    let extracted = crate::drm::watermark::extract_forensic_watermark(
        &frame.pixels,
        frame.width,
        frame.height,
    )?;

    let normalized_expected =
        crate::drm::watermark::WatermarkPayload::normalize_tenant_id(&expected_tenant_id);
    if extracted.tenant_id == normalized_expected {
        Ok(ForensicVerificationResult {
            verified: true,
            tenant_id: extracted.tenant_id.clone(),
            timestamp: extracted.timestamp,
            message: format!(
                "Forensic watermark valid: tenant matches '{}', authenticated at timestamp {}",
                extracted.tenant_id, extracted.timestamp
            ),
        })
    } else {
        Err(format!(
            "Tenant mismatch: extracted '{}', expected '{}'",
            extracted.tenant_id, normalized_expected
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_vault_files() {
        let files = list_vault_files();
        assert!(!files.is_empty());
        assert!(files.iter().any(|f| f.path == "src/gateway.rs"));
        assert!(files.iter().any(|f| f.path == "tests/integration_test.rs"));
        assert!(files.iter().any(|f| f.path == "src/batcher.rs"));
    }

    #[test]
    fn test_render_drm_viewport_from_vault_and_verify_watermark() {
        let tenant = "tenant-safe-sec-42";
        let frame = render_drm_viewport_from_vault(
            "src/gateway.rs".to_string(),
            tenant.to_string(),
            0,
            900,
            600,
            14.0,
            Some(AppColorPreset::NordicSlate),
            Some(true),
        )
        .expect("Failed to render vault viewport");

        assert_eq!(frame.width, 900);
        assert_eq!(frame.height, 600);
        assert_eq!(frame.pixels.len(), 900 * 600 * 4);
        assert!(frame.total_lines > 2000, "gateway.rs has >2000 lines");
        assert!(frame.watermark_detected);

        let verification = verify_forensic_watermark(frame, tenant.to_string())
            .expect("Watermark verification must succeed");
        assert!(verification.verified);
        assert_eq!(verification.tenant_id, tenant);
    }

    #[test]
    fn test_render_drm_viewport_from_code() {
        let code = r#"
pub struct SecretKey {
    bytes: [u8; 32],
}
"#
        .to_string();

        let tenant = "tenant-custom-99";
        let frame = render_drm_viewport_from_code(
            code.clone(),
            tenant.to_string(),
            0,
            800,
            400,
            14.0,
            Some(AppColorPreset::RoyalPurple),
            Some(false),
        )
        .expect("Failed to render code viewport");

        assert_eq!(frame.width, 800);
        assert_eq!(frame.height, 400);
        assert!(frame.watermark_detected);

        // Oversized tenant ID (> 256 bytes) verifies cleanly via normalized comparison
        let long_tenant = "🔐".repeat(80); // 320 bytes
        let long_frame = render_drm_viewport_from_code(
            code,
            long_tenant.clone(),
            0,
            800,
            400,
            14.0,
            Some(AppColorPreset::RoyalPurple),
            Some(true),
        )
        .expect("Failed to render oversized tenant viewport");
        let verified = verify_forensic_watermark(long_frame, long_tenant)
            .expect("Oversized tenant watermark verification must succeed");
        assert!(verified.verified);
        assert_eq!(verified.tenant_id, "🔐".repeat(64));
    }

    #[test]
    fn test_get_drm_palette_info() {
        let info_dark = get_drm_palette_info(Some(AppColorPreset::OceanBlue), Some(true));
        assert!(info_dark.is_dark);
        assert_eq!(info_dark.bg_hex, "#0f172a");

        let info_light = get_drm_palette_info(Some(AppColorPreset::OceanBlue), Some(false));
        assert!(!info_light.is_dark);
        assert_eq!(info_light.bg_hex, "#f8fafc");
    }
}
