use crate::api::client::{AppColorPreset, S3nomiError, S3nomiErrorCode, S3nomiSession};
use crate::api::payload::S3nomiPayload;
use std::fmt::Write as _;
use zeroize::{Zeroize, Zeroizing};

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
        bg_hex: crate::s3_utils::format_rgb_hex(palette.bg.0, palette.bg.1, palette.bg.2),
        gutter_bg_hex: crate::s3_utils::format_rgb_hex(
            palette.gutter_bg.0,
            palette.gutter_bg.1,
            palette.gutter_bg.2,
        ),
        gutter_border_hex: crate::s3_utils::format_rgb_hex(
            palette.gutter_border.0,
            palette.gutter_border.1,
            palette.gutter_border.2,
        ),
        gutter_text_hex: crate::s3_utils::format_rgb_hex(
            palette.gutter_text.0,
            palette.gutter_text.1,
            palette.gutter_text.2,
        ),
        is_dark: is_dark_bool,
    }
}

#[flutter_rust_bridge::frb(sync)]
pub fn is_vault_standalone_fallback() -> bool {
    crate::drm::vault::is_standalone_fallback_vault()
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

fn format_payload_for_drm(bytes: &[u8]) -> Zeroizing<String> {
    if bytes.is_empty() {
        return Zeroizing::new(String::new());
    }
    if let Ok(decoded) = std::str::from_utf8(bytes) {
        let has_binary_control = decoded
            .chars()
            .any(|c| ((c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == '\x7f');
        if !has_binary_control {
            return Zeroizing::new(decoded.to_string());
        }
    }

    let mut out = Zeroizing::new(String::new());
    let _ = writeln!(out, "// Binary S3 Object Payload ({} bytes)", bytes.len());
    let preview_len = bytes.len().min(4096);
    for offset in (0..preview_len).step_by(16) {
        let end = (offset + 16).min(preview_len);
        let chunk = &bytes[offset..end];
        let mut hex_part = String::with_capacity(48);
        for (i, &b) in chunk.iter().enumerate() {
            if i > 0 {
                hex_part.push(' ');
            }
            let _ = write!(hex_part, "{b:02x}");
        }
        while hex_part.len() < 47 {
            hex_part.push(' ');
        }
        let mut ascii_part: String = chunk
            .iter()
            .map(|&b| {
                if (32..=126).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let _ = writeln!(out, "{offset:08x}  {hex_part}  |{ascii_part}|");
        hex_part.zeroize();
        ascii_part.zeroize();
    }
    if bytes.len() > preview_len {
        let _ = writeln!(
            out,
            "// ... ({} more bytes truncated)",
            bytes.len() - preview_len
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_zeroizing_code_to_frame(
    mut code_zeroizing: Zeroizing<String>,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> Result<DrmViewportFrame, S3nomiError> {
    crate::drm::vault::verify_runtime_integrity()?;
    let now = chrono::Utc::now().timestamp().max(0) as u64;
    let normalized_tenant =
        crate::drm::watermark::WatermarkPayload::normalize_tenant_id(&tenant_id).to_string();
    let rasterizer = crate::drm::rasterizer::DrmRasterizer::new();
    let palette = crate::drm::syntax::DrmCodePalette::for_preset(preset, is_dark.unwrap_or(true));
    let output = rasterizer.render_viewport(
        std::mem::take(&mut *code_zeroizing),
        &normalized_tenant,
        now,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        &palette,
    );

    let watermark_detected = output.watermark_embedded;

    Ok(DrmViewportFrame {
        pixels: output.pixels,
        width: output.width,
        height: output.height,
        total_lines: output.total_lines,
        visible_lines: output.visible_lines,
        line_height: output.line_height,
        line_offset: output.line_offset,
        tenant_id: normalized_tenant,
        timestamp: now,
        watermark_detected,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn render_drm_viewport_from_vault(
    file_path: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> Result<DrmViewportFrame, S3nomiError> {
    let code_zeroizing = crate::drm::vault::decrypt_vault_file(&file_path)?;
    render_zeroizing_code_to_frame(
        code_zeroizing,
        tenant_id,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        preset,
        is_dark,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn render_drm_viewport_from_payload(
    payload: &S3nomiPayload,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> Result<DrmViewportFrame, S3nomiError> {
    crate::drm::vault::verify_runtime_integrity()?;
    let formatted = format_payload_for_drm(payload.get_data());
    render_zeroizing_code_to_frame(
        formatted,
        tenant_id,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        preset,
        is_dark,
    )
}

#[flutter_rust_bridge::frb(ignore, name = "_rust_render_drm_viewport_from_s3_object")]
#[allow(clippy::too_many_arguments)]
pub fn render_drm_viewport_from_s3_object(
    session: &S3nomiSession,
    object_key: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
) -> Result<DrmViewportFrame, S3nomiError> {
    render_drm_viewport_from_s3_object_in_bucket(
        session,
        object_key,
        tenant_id,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        preset,
        is_dark,
        None,
    )
}

#[flutter_rust_bridge::frb(name = "renderDrmViewportFromS3Object")]
#[allow(clippy::too_many_arguments)]
pub fn render_drm_viewport_from_s3_object_in_bucket(
    session: &S3nomiSession,
    object_key: String,
    tenant_id: String,
    line_offset: usize,
    viewport_width: u32,
    viewport_height: u32,
    font_size: f32,
    preset: Option<AppColorPreset>,
    is_dark: Option<bool>,
    bucket: Option<String>,
) -> Result<DrmViewportFrame, S3nomiError> {
    crate::drm::vault::verify_runtime_integrity()?;
    let payload =
        match session.download_object_to_payload_in_bucket(object_key.clone(), bucket.clone()) {
            Ok(p) => p,
            Err(e) if e.code == S3nomiErrorCode::ObjectTooLargeForBuffer => {
                session.download_object_first_chunk_preview_in_bucket(object_key, bucket)?
            }
            Err(e) => return Err(e),
        };
    let effective_tenant = if tenant_id.trim().is_empty() {
        let cfg = session.get_config();
        let cfg_tenant = cfg.tenant.trim();
        if cfg_tenant.is_empty() {
            "s3nomi-licensed-tenant".to_string()
        } else {
            cfg_tenant.to_string()
        }
    } else {
        tenant_id
    };
    render_drm_viewport_from_payload(
        &payload,
        effective_tenant,
        line_offset,
        viewport_width,
        viewport_height,
        font_size,
        preset,
        is_dark,
    )
}

#[flutter_rust_bridge::frb(sync)]
pub fn verify_forensic_watermark(
    frame: DrmViewportFrame,
    expected_tenant_id: String,
) -> Result<ForensicVerificationResult, S3nomiError> {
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
        Err(S3nomiError::tenant_id_mismatch(format!(
            "Tenant mismatch: extracted '{}', expected '{}'",
            extracted.tenant_id, normalized_expected
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::client::ConnectionConfig;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn test_list_vault_files() {
        let files = list_vault_files();
        assert!(!files.is_empty());
        if !is_vault_standalone_fallback() {
            assert!(files.iter().any(|f| f.path == "src/gateway.rs"));
            assert!(files.iter().any(|f| f.path == "tests/integration_test.rs"));
            assert!(files.iter().any(|f| f.path == "src/batcher.rs"));
        } else {
            assert!(files.iter().any(|f| f.path == "src/lib.rs"));
            assert!(files.iter().any(|f| f.path == "Cargo.toml"));
        }
    }

    #[test]
    fn test_render_drm_viewport_from_vault_and_verify_watermark() {
        let tenant = "tenant-safe-sec-42";
        let target_path = if !is_vault_standalone_fallback() {
            "src/gateway.rs".to_string()
        } else {
            "src/s3_client.rs".to_string()
        };
        let frame = render_drm_viewport_from_vault(
            target_path,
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
        if !is_vault_standalone_fallback() {
            assert!(frame.total_lines > 2000, "gateway.rs has >2000 lines");
        } else {
            assert!(frame.total_lines > 500, "s3_client.rs has >500 lines");
        }
        assert!(frame.watermark_detected);

        let verification = verify_forensic_watermark(frame.clone(), tenant.to_string())
            .expect("Watermark verification must succeed");
        assert!(verification.verified);
        assert_eq!(verification.tenant_id, tenant);

        let mismatch = verify_forensic_watermark(frame, "wrong-tenant".to_string());
        assert!(mismatch.is_err());
        assert!(mismatch.unwrap_err().contains("Tenant mismatch"));
    }

    #[test]
    fn test_render_drm_viewport_from_payload_utf8_binary_and_truncation() {
        let code_payload =
            S3nomiPayload::new(b"\npub struct SecretKey {\n    bytes: [u8; 32],\n}\n".to_vec());

        let tenant = "tenant-custom-99";
        let frame = render_drm_viewport_from_payload(
            &code_payload,
            tenant.to_string(),
            0,
            800,
            400,
            14.0,
            Some(AppColorPreset::RoyalPurple),
            Some(false),
        )
        .expect("Failed to render payload viewport");

        assert_eq!(frame.width, 800);
        assert_eq!(frame.height, 400);
        assert_eq!(frame.total_lines, 4);
        assert!(frame.watermark_detected);

        // Oversized tenant ID (> 256 bytes) verifies cleanly via normalized comparison
        let long_tenant = "🔐".repeat(80); // 320 bytes
        let long_frame = render_drm_viewport_from_payload(
            &code_payload,
            long_tenant.clone(),
            0,
            800,
            400,
            14.0,
            Some(AppColorPreset::RoyalPurple),
            Some(true),
        )
        .expect("Failed to render oversized tenant viewport");
        assert_eq!(long_frame.tenant_id, "🔐".repeat(64));
        let verified = verify_forensic_watermark(long_frame, long_tenant)
            .expect("Oversized tenant watermark verification must succeed");
        assert!(verified.verified);
        assert_eq!(verified.tenant_id, "🔐".repeat(64));

        // Padded and blank tenant IDs are normalized in DrmViewportFrame.tenant_id and watermark
        let blank_frame = render_drm_viewport_from_payload(
            &code_payload,
            "   ".to_string(),
            0,
            800,
            400,
            14.0,
            None,
            None,
        )
        .expect("Failed to render blank tenant viewport");
        assert_eq!(blank_frame.tenant_id, "anonymous-tenant");
        let verified_blank = verify_forensic_watermark(blank_frame, "   ".to_string())
            .expect("Blank tenant watermark verification must succeed");
        assert_eq!(verified_blank.tenant_id, "anonymous-tenant");

        // Empty payload produces 0 lines
        let empty_payload = S3nomiPayload::new(Vec::new());
        let empty_frame = render_drm_viewport_from_payload(
            &empty_payload,
            tenant.to_string(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        )
        .expect("Empty payload frame");
        assert_eq!(empty_frame.total_lines, 0);

        // Valid UTF-8 containing binary control character (e.g. NUL 0x00 or DEL 0x7F) falls back to hex/ASCII dump
        let ctrl_payload = S3nomiPayload::new(b"hello\x00world".to_vec());
        let ctrl_frame = render_drm_viewport_from_payload(
            &ctrl_payload,
            tenant.to_string(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        )
        .expect("Control char payload frame");
        assert_eq!(ctrl_frame.total_lines, 2);

        let del_payload = S3nomiPayload::new(b"hello\x7fworld".to_vec());
        let del_frame = render_drm_viewport_from_payload(
            &del_payload,
            tenant.to_string(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        )
        .expect("DEL control char payload frame");
        assert_eq!(del_frame.total_lines, 2);

        // Invalid UTF-8 > 4096 bytes formats 256 hex rows + header + truncation line = 258 lines
        let mut large_binary = vec![0xFFu8; 4100];
        large_binary[0] = b'A';
        let large_bin_payload = S3nomiPayload::new(large_binary);
        let large_bin_frame = render_drm_viewport_from_payload(
            &large_bin_payload,
            tenant.to_string(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        )
        .expect("Large binary payload frame");
        assert_eq!(large_bin_frame.total_lines, 258);
    }

    #[test]
    fn test_render_drm_viewport_from_s3_object_end_to_end() {
        let mut enc_payload =
            S3nomiPayload::new(b"fn zero_knowledge_s3() -> u32 {\n    42\n}".to_vec());
        enc_payload
            .encrypt_envelope("StrongVaultPass!2026", "config-tenant-id")
            .expect("encrypt envelope");
        let body_bytes = enc_payload.into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock S3");
        let port = listener.local_addr().unwrap().port();
        let body_for_server = body_bytes.clone();

        let handle = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 2048];
                    let _ = stream.read(&mut req_buf);
                    let resp_header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_for_server.len()
                    );
                    let _ = stream.write_all(resp_header.as_bytes());
                    let _ = stream.write_all(&body_for_server);
                    let _ = stream.flush();
                }
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "  config-tenant-id  ".to_string(),
            bucket: "drm-bucket".to_string(),
            access_key: "ak".to_string(),
            secret_key: "sk".to_string(),
            passphrase: "StrongVaultPass!2026".to_string(),
        });
        session.add_object(crate::api::client::ObjectMetadata {
            key: "src/secret_mod.rs".to_string(),
            size_bytes: 40,
            last_modified_epoch_ms: 0,
            data_map: "autonomi://dm".to_string(),
            batch_offset: 0,
            file_length: 40,
        });

        // 1. Explicit tenant_id
        let frame1 = render_drm_viewport_from_s3_object(
            &session,
            "src/secret_mod.rs".to_string(),
            "explicit-tenant".to_string(),
            0,
            640,
            360,
            14.0,
            Some(AppColorPreset::OceanBlue),
            Some(true),
        )
        .expect("render from s3 object with explicit tenant");
        assert_eq!(frame1.total_lines, 3);
        assert_eq!(frame1.tenant_id, "explicit-tenant");
        assert!(frame1.watermark_detected);

        // 2. Empty tenant_id falls back to session config tenant
        let frame2 = render_drm_viewport_from_s3_object(
            &session,
            "src/secret_mod.rs".to_string(),
            "   ".to_string(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        )
        .expect("render from s3 object with config tenant fallback");
        assert_eq!(frame2.tenant_id, "config-tenant-id");

        // 3. Both explicit and config tenant empty falls back to s3nomi-licensed-tenant
        let derived_key = session.derive_vault_key().expect("derive vault key");
        let anon_session = S3nomiSession::with_derived_key(
            ConnectionConfig {
                endpoint: format!("http://127.0.0.1:{port}"),
                tenant: "   ".to_string(),
                bucket: "drm-bucket".to_string(),
                access_key: "ak".to_string(),
                secret_key: "sk".to_string(),
                passphrase: String::new(),
            },
            derived_key,
        );
        anon_session.add_object(crate::api::client::ObjectMetadata {
            key: "src/secret_mod.rs".to_string(),
            size_bytes: 40,
            last_modified_epoch_ms: 0,
            data_map: "autonomi://dm".to_string(),
            batch_offset: 0,
            file_length: 40,
        });
        let frame3 = render_drm_viewport_from_s3_object(
            &anon_session,
            "src/secret_mod.rs".to_string(),
            String::new(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        )
        .expect("render from s3 object with default tenant fallback");
        assert_eq!(frame3.tenant_id, "s3nomi-licensed-tenant");

        // 4. Missing object key propagates error
        let missing_err = render_drm_viewport_from_s3_object(
            &session,
            "does_not_exist.rs".to_string(),
            "explicit-tenant".to_string(),
            0,
            640,
            360,
            14.0,
            None,
            None,
        );
        assert!(missing_err.is_err());

        let _ = handle.join();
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

    fn run_drm_scroll_pipeline_check(frames: usize, deep_limit: usize, print_report: bool) {
        assert!(frames > 0, "frames must be >= 1");
        use crate::drm::rasterizer::DrmRasterizer;
        use crate::drm::syntax::{
            advance_block_comment_state, tokenize_line_with_state, DrmCodePalette,
        };
        use crate::drm::vault::decrypt_vault_file;
        use std::time::{Duration, Instant};

        let width = 1280u32;
        let height = 800u32;
        let font_size = 13.5f32;

        let bench_path = if !is_vault_standalone_fallback() {
            "src/gateway.rs"
        } else {
            "src/s3_client.rs"
        };

        // Warmup 1 frame (populates static font + ASCII glyph table)
        let warm = render_drm_viewport_from_vault(
            bench_path.to_string(),
            "bench-tenant-01".to_string(),
            0,
            width,
            height,
            font_size,
            Some(AppColorPreset::OceanBlue),
            Some(true),
        )
        .expect("warmup frame");
        let total_lines = warm.total_lines;
        let max_offset = total_lines.saturating_sub(warm.visible_lines);

        // 1. End-to-end vault scroll pass across 0..max_offset
        let mut frame_times = Vec::with_capacity(frames);
        let t_total_start = Instant::now();
        for i in 0..frames {
            let offset = (i * max_offset) / frames.max(1);
            let t0 = Instant::now();
            let frame = render_drm_viewport_from_vault(
                bench_path.to_string(),
                "bench-tenant-01".to_string(),
                offset,
                width,
                height,
                font_size,
                Some(AppColorPreset::OceanBlue),
                Some(true),
            )
            .expect("bench frame");
            assert!(frame.watermark_detected);
            frame_times.push(t0.elapsed());
        }
        let total_elapsed = t_total_start.elapsed();
        frame_times.sort();
        let avg_ms = total_elapsed.as_secs_f64() * 1000.0 / frames as f64;
        let p50_ms = frame_times[frames / 2].as_secs_f64() * 1000.0;
        let p95_ms = frame_times[((frames * 95) / 100).min(frames - 1)].as_secs_f64() * 1000.0;
        let max_ms = frame_times[frames - 1].as_secs_f64() * 1000.0;
        let fps = 1000.0 / avg_ms;

        // 2. Phase-by-phase breakdown at deep scroll offset
        let deep_offset = deep_limit.min(max_offset);
        let t_v0 = Instant::now();
        let code = decrypt_vault_file(bench_path).expect("decrypt");
        let vault_ms = t_v0.elapsed().as_secs_f64() * 1000.0;

        // Compare old full-tokenize pre-scan vs new advance_block_comment_state pre-scan on 0..deep_offset
        let lines: Vec<&str> = code.lines().collect();
        let t_pre_old = Instant::now();
        let mut in_block_old = false;
        for &l in &lines[0..deep_offset] {
            let _ = tokenize_line_with_state(l, &mut in_block_old);
        }
        let pre_scan_old_ms = t_pre_old.elapsed().as_secs_f64() * 1000.0;

        let t_pre_new = Instant::now();
        let mut in_block_new = false;
        for &l in &lines[0..deep_offset] {
            advance_block_comment_state(l, &mut in_block_new);
        }
        let pre_scan_new_ms = t_pre_new.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(in_block_old, in_block_new);

        let t_r0 = Instant::now();
        let rasterizer = DrmRasterizer::new();
        let palette = DrmCodePalette::for_preset(Some(AppColorPreset::OceanBlue), true);
        let output = rasterizer.render_viewport(
            code.to_string(),
            "bench-tenant-01",
            1775894100,
            deep_offset,
            width,
            height,
            font_size,
            &palette,
        );
        let raster_and_wm_apply_ms = t_r0.elapsed().as_secs_f64() * 1000.0;
        assert!(output.watermark_embedded);

        // 3. 1080p full-HD scroll frame at deep offset
        let t_hd0 = Instant::now();
        let hd_frame = render_drm_viewport_from_vault(
            bench_path.to_string(),
            "bench-tenant-01".to_string(),
            deep_offset,
            1920,
            1080,
            font_size,
            Some(AppColorPreset::OceanBlue),
            Some(true),
        )
        .expect("1080p frame");
        let hd_ms = t_hd0.elapsed().as_secs_f64() * 1000.0;
        assert!(hd_frame.watermark_detected);

        if print_report {
            println!(
                "\n=== DRM SCROLL BENCHMARK ({width}x{height}, {frames} frames, total_lines={total_lines}) ===\n\
                 Total {frames}-frame scroll time : {:>8.2} ms\n\
                 Mean frame latency         : {:>8.2} ms ({:>6.1} FPS)\n\
                 Median (p50) latency       : {:>8.2} ms\n\
                 p95 frame latency          : {:>8.2} ms\n\
                 Max frame latency          : {:>8.2} ms\n\
                 --- Deep Offset (line {deep_offset}) Breakdown ---\n\
                 Vault decrypt + anti-debug : {:>8.2} ms\n\
                 Pre-scan 0..{deep_offset} (old)     : {:>8.2} ms\n\
                 Pre-scan 0..{deep_offset} (new)     : {:>8.4} ms\n\
                 Rasterize + WM embed       : {:>8.2} ms\n\
                 1920x1080 deep frame total : {:>8.2} ms ({:>6.1} FPS)\n\
                 ==========================================================================",
                total_elapsed.as_secs_f64() * 1000.0,
                avg_ms,
                fps,
                p50_ms,
                p95_ms,
                max_ms,
                vault_ms,
                pre_scan_old_ms,
                pre_scan_new_ms,
                raster_and_wm_apply_ms,
                hd_ms,
                1000.0 / hd_ms,
            );
        }
        let _ = Duration::ZERO;
    }

    #[test]
    fn test_drm_scroll_pipeline_smoke() {
        run_drm_scroll_pipeline_check(2, 250, false);
    }

    #[test]
    #[ignore = "50-frame HD/FHD throughput benchmark; run with `cargo test -- --ignored bench_drm_scroll_pipeline`"]
    fn bench_drm_scroll_pipeline() {
        run_drm_scroll_pipeline_check(50, 6500, true);
    }

    #[test]
    fn test_render_drm_viewport_from_s3_object_in_bucket_survives_bucket_switch() {
        let mut enc_payload =
            S3nomiPayload::new(b"fn cross_bucket_drm() -> usize {\n    777\n}".to_vec());
        enc_payload
            .encrypt_envelope("StrongVaultPass!2026", "tenant-alpha")
            .expect("encrypt envelope");
        let body_bytes = enc_payload.into_bytes();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock S3");
        let port = listener.local_addr().unwrap().port();

        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                assert!(
                    req.starts_with("GET /bucket-origin/src/lib.rs "),
                    "Expected GET request for bucket-origin, got: {req}"
                );
                let resp_header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_bytes.len()
                );
                let _ = stream.write_all(resp_header.as_bytes());
                let _ = stream.write_all(&body_bytes);
                let _ = stream.flush();
            }
        });

        let session = S3nomiSession::new(ConnectionConfig {
            endpoint: format!("http://127.0.0.1:{port}"),
            tenant: "tenant-alpha".to_string(),
            bucket: "bucket-origin".to_string(),
            access_key: "ak".to_string(),
            secret_key: "sk".to_string(),
            passphrase: "StrongVaultPass!2026".to_string(),
        });
        // Add an object in bucket-other and switch active bucket to it before rendering
        session.add_object_in_bucket(
            crate::api::client::ObjectMetadata {
                key: "other.rs".to_string(),
                size_bytes: 10,
                last_modified_epoch_ms: 0,
                data_map: "spooled".to_string(),
                batch_offset: 0,
                file_length: 0,
            },
            Some("bucket-other".to_string()),
        );
        session.select_bucket("bucket-other".to_string());
        assert_eq!(session.current_bucket(), "bucket-other");

        let frame = render_drm_viewport_from_s3_object_in_bucket(
            &session,
            "src/lib.rs".to_string(),
            "tenant-alpha".to_string(),
            0,
            640,
            360,
            14.0,
            Some(AppColorPreset::OceanBlue),
            Some(true),
            Some("bucket-origin".to_string()),
        )
        .expect("render from explicit bucket");
        assert_eq!(frame.total_lines, 3);
        assert!(frame.watermark_detected);

        let _ = handle.join();
    }
}
