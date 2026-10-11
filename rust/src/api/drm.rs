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

#[flutter_rust_bridge::frb(sync)]
pub fn render_drm_viewport_from_vault(
    file_path: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
) -> Result<DrmViewportFrame, String> {
    let now = chrono::Utc::now().timestamp() as u64;
    let code_zeroizing = crate::drm::vault::decrypt_vault_file(&file_path)?;
    let rasterizer = crate::drm::rasterizer::DrmRasterizer::new();
    let output = rasterizer.render_viewport(
        code_zeroizing.to_string(),
        &tenant_id,
        now,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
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
pub fn render_drm_viewport_from_code(
    code: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
) -> Result<DrmViewportFrame, String> {
    let now = chrono::Utc::now().timestamp() as u64;
    let rasterizer = crate::drm::rasterizer::DrmRasterizer::new();
    let output = rasterizer.render_viewport(
        code,
        &tenant_id,
        now,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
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

    if extracted.tenant_id == expected_tenant_id {
        Ok(ForensicVerificationResult {
            verified: true,
            tenant_id: extracted.tenant_id,
            timestamp: extracted.timestamp,
            message: format!(
                "Forensic watermark valid: tenant matches '{}', authenticated at timestamp {}",
                expected_tenant_id, extracted.timestamp
            ),
        })
    } else {
        Err(format!(
            "Tenant mismatch: extracted '{}', expected '{}'",
            extracted.tenant_id, expected_tenant_id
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
            code,
            tenant.to_string(),
            0,
            800,
            400,
            14.0,
        )
        .expect("Failed to render code viewport");

        assert_eq!(frame.width, 800);
        assert_eq!(frame.height, 400);
        assert!(frame.watermark_detected);
    }
}
