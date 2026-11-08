use crate::drm::syntax::{tokenize_line_with_state, DrmCodePalette, RgbaColor};
use crate::drm::watermark::apply_forensic_watermark;
use fontdue::{Font, FontSettings};
use std::sync::OnceLock;
use zeroize::Zeroize;

const FONT_BYTES: &[u8] = include_bytes!("../../assets/LiberationMono-Regular.ttf");
static EMBEDDED_FONT: OnceLock<Font> = OnceLock::new();

pub struct DrmRasterOutput {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub total_lines: usize,
    pub visible_lines: usize,
    pub line_height: u32,
    pub line_offset: usize,
}

pub struct DrmRasterizer {
    font: &'static Font,
}

impl DrmRasterizer {
    pub fn new() -> Self {
        let font = EMBEDDED_FONT.get_or_init(|| {
            Font::from_bytes(FONT_BYTES, FontSettings::default())
                .expect("Failed to load embedded LiberationMono font")
        });
        Self { font }
    }

    /// Renders a viewport of code into an RGBA pixel buffer.
    ///
    /// The input `code` is wiped from memory using `Zeroize` as soon as layout completes.
    pub fn render_viewport(
        &self,
        mut code: String,
        tenant_id: &str,
        timestamp: u64,
        line_offset: usize,
        width: u32,
        height: u32,
        font_size: f32,
        palette: &DrmCodePalette,
    ) -> DrmRasterOutput {
        let width = width.clamp(1, 8192);
        let height = height.clamp(1, 8192);
        let font_size = if font_size.is_finite() {
            font_size.clamp(6.0, 72.0)
        } else {
            14.0
        };

        let lines: Vec<&str> = code.lines().collect();
        let total_lines = lines.len();

        let line_height = (font_size * 1.55).ceil() as u32;
        let baseline_offset = (font_size * 1.15).round() as i32;

        // Monospace character advance width from 'M'
        let char_advance = {
            let metrics = self.font.metrics('M', font_size);
            metrics.advance_width.ceil() as u32
        };
        let char_advance = std::cmp::max(6, char_advance);

        // Gutter layout: digits in total_lines + 2 spaces padding
        let digits = if total_lines == 0 {
            1
        } else {
            (total_lines as f64).log10().floor() as usize + 1
        };
        let gutter_chars = std::cmp::max(3, digits);
        let gutter_width = ((gutter_chars + 2) as u32) * char_advance;

        let visible_lines = if line_height > 0 {
            (height / line_height) as usize + 2
        } else {
            1
        };

        let start_line = std::cmp::min(line_offset, total_lines.saturating_sub(1));
        let end_line = std::cmp::min(start_line + visible_lines, total_lines);

        // Allocate RGBA pixel buffer
        let total_pixels = (width as usize) * (height as usize);
        let total_bytes = total_pixels * 4;
        let mut pixels = vec![0u8; total_bytes];

        // 1. Fill background
        let bg = palette.bg;
        for i in 0..total_pixels {
            let idx = i * 4;
            pixels[idx] = bg.0;
            pixels[idx + 1] = bg.1;
            pixels[idx + 2] = bg.2;
            pixels[idx + 3] = bg.3;
        }

        // 2. Fill gutter background and vertical border
        let gutter_bg = palette.gutter_bg;
        let gutter_border = palette.gutter_border;
        let clamped_gutter_width = gutter_width.min(width);
        for y in 0..height {
            for x in 0..clamped_gutter_width {
                let idx = ((y * width + x) * 4) as usize;
                if idx + 3 < pixels.len() {
                    pixels[idx] = gutter_bg.0;
                    pixels[idx + 1] = gutter_bg.1;
                    pixels[idx + 2] = gutter_bg.2;
                    pixels[idx + 3] = gutter_bg.3;
                }
            }
            if gutter_width > 0 && gutter_width < width {
                let idx = ((y * width + (gutter_width - 1)) * 4) as usize;
                if idx + 3 < pixels.len() {
                    pixels[idx] = gutter_border.0;
                    pixels[idx + 1] = gutter_border.1;
                    pixels[idx + 2] = gutter_border.2;
                    pixels[idx + 3] = gutter_border.3;
                }
            }
        }

        // 3. Render visible code lines (tracking multi-line block comment state from top of file)
        let mut in_block_comment = false;
        for line_idx in 0..start_line {
            let _ = tokenize_line_with_state(lines[line_idx], &mut in_block_comment);
        }

        for line_idx in start_line..end_line {
            let rel_line = line_idx - start_line;
            let line_y = (rel_line as u32) * line_height;
            if line_y >= height {
                break;
            }

            // A. Draw line number in gutter
            let line_num_str = format!("{:>width$}", line_idx + 1, width = gutter_chars);
            let mut num_x = char_advance;
            for c in line_num_str.chars() {
                self.draw_glyph(
                    &mut pixels,
                    width,
                    height,
                    c,
                    font_size,
                    num_x as i32,
                    line_y as i32 + baseline_offset,
                    palette.gutter_text,
                );
                num_x += char_advance;
            }

            // B. Draw syntax-highlighted tokens
            let line_content = lines[line_idx];
            let spans = tokenize_line_with_state(line_content, &mut in_block_comment);
            let mut text_x = (gutter_width + char_advance) as i32;

            for span in spans {
                let color = span.kind.resolve_color(palette);
                for c in span.text.chars() {
                    if text_x >= width as i32 {
                        break;
                    }
                    if c == '\t' {
                        text_x += (char_advance * 4) as i32;
                    } else if c == ' ' {
                        text_x += char_advance as i32;
                    } else {
                        self.draw_glyph(
                            &mut pixels,
                            width,
                            height,
                            c,
                            font_size,
                            text_x,
                            line_y as i32 + baseline_offset,
                            color,
                        );
                        text_x += char_advance as i32;
                    }
                }
            }
        }

        // 4. Draw subtle analog-deterrent micro-badge in bottom-right corner (low opacity)
        let badge_text = format!(
            "S3NOMI DRM PROTECTED • TENANT: {} • TS: {}",
            tenant_id, timestamp
        );
        let badge_chars = badge_text.chars().count() as u32;
        let badge_width = badge_chars * char_advance;
        let badge_x = if width > badge_width + 16 {
            (width - badge_width - 16) as i32
        } else {
            16
        };
        let badge_y = if height > line_height + 8 {
            (height - 8) as i32
        } else {
            height as i32 - 2
        };
        let mut bx = badge_x;
        let badge_color = palette.badge;
        for c in badge_text.chars() {
            self.draw_glyph(
                &mut pixels,
                width,
                height,
                c,
                (font_size * 0.75).round(),
                bx,
                badge_y,
                badge_color,
            );
            bx += (char_advance as f32 * 0.75).round() as i32;
        }

        // 5. Invalidate / zeroize the plaintext code string in memory
        code.zeroize();

        // 6. Apply steganographic forensic watermark into pixel buffer
        apply_forensic_watermark(&mut pixels, width, height, tenant_id, timestamp);

        DrmRasterOutput {
            pixels,
            width,
            height,
            total_lines,
            visible_lines,
            line_height,
            line_offset: start_line,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_glyph(
        &self,
        pixels: &mut [u8],
        buf_width: u32,
        buf_height: u32,
        c: char,
        font_size: f32,
        origin_x: i32,
        baseline_y: i32,
        color: RgbaColor,
    ) {
        let (metrics, bitmap) = self.font.rasterize(c, font_size);
        if metrics.width == 0 || metrics.height == 0 {
            return;
        }

        let glyph_x = origin_x + metrics.xmin;
        let glyph_y = baseline_y - metrics.height as i32 - metrics.ymin;

        for gy in 0..metrics.height {
            let target_y = glyph_y + gy as i32;
            if target_y < 0 || target_y >= buf_height as i32 {
                continue;
            }

            for gx in 0..metrics.width {
                let target_x = glyph_x + gx as i32;
                if target_x < 0 || target_x >= buf_width as i32 {
                    continue;
                }

                let src_alpha = bitmap[gy * metrics.width + gx] as u32;
                if src_alpha == 0 {
                    continue;
                }

                let alpha = (src_alpha * (color.3 as u32)) / 255;
                if alpha == 0 {
                    continue;
                }

                let dst_idx = ((target_y as u32 * buf_width + target_x as u32) * 4) as usize;
                if dst_idx + 3 >= pixels.len() {
                    continue;
                }

                let inv_alpha = 255 - alpha;
                let dst_r = pixels[dst_idx] as u32;
                let dst_g = pixels[dst_idx + 1] as u32;
                let dst_b = pixels[dst_idx + 2] as u32;

                pixels[dst_idx] = ((color.0 as u32 * alpha + dst_r * inv_alpha) / 255) as u8;
                pixels[dst_idx + 1] = ((color.1 as u32 * alpha + dst_g * inv_alpha) / 255) as u8;
                pixels[dst_idx + 2] = ((color.2 as u32 * alpha + dst_b * inv_alpha) / 255) as u8;
                pixels[dst_idx + 3] = 0xff;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::client::AppColorPreset;
    use crate::drm::watermark::extract_forensic_watermark;

    #[test]
    fn test_rasterizer_renders_code_frame_with_watermark() {
        let rasterizer = DrmRasterizer::new();
        let code = r#"
// S3nomi DRM test
pub fn test_fn() -> bool {
    let x = 42;
    true
}
"#
        .to_string();

        let tenant = "tenant-audit-77";
        let ts = 1775894100;
        let palette = DrmCodePalette::for_preset(Some(AppColorPreset::OceanBlue), true);
        let output = rasterizer.render_viewport(code, tenant, ts, 0, 800, 400, 14.0, &palette);

        assert_eq!(output.width, 800);
        assert_eq!(output.height, 400);
        assert_eq!(output.pixels.len(), 800 * 400 * 4);
        assert_eq!(output.total_lines, 6);

        // Verify watermark extracted from rasterized pixel buffer
        let extracted = extract_forensic_watermark(&output.pixels, output.width, output.height)
            .expect("Watermark must be extractable from rendered pixels");
        assert_eq!(extracted.tenant_id, tenant);
        assert_eq!(extracted.timestamp, ts);
    }

    #[test]
    fn test_rasterizer_palette_light_and_dark_rendering() {
        let rasterizer = DrmRasterizer::new();
        let code = "fn main() { println!(\"theme test\"); }".to_string();

        let palette_dark = DrmCodePalette::for_preset(Some(AppColorPreset::ForestEmerald), true);
        let palette_light = DrmCodePalette::for_preset(Some(AppColorPreset::ForestEmerald), false);

        let out_dark = rasterizer.render_viewport(code.clone(), "t1", 100, 0, 400, 200, 14.0, &palette_dark);
        let out_light = rasterizer.render_viewport(code, "t1", 100, 0, 400, 200, 14.0, &palette_light);

        // Check far-right background pixel (outside gutter and text)
        let check_x = 350;
        let check_y = 50;
        let idx = ((check_y * 400 + check_x) * 4) as usize;

        // Dark forest emerald bg should match palette_dark.bg
        // Note: LSB bits may vary slightly due to watermark, so check high 6 bits
        assert_eq!(out_dark.pixels[idx] >> 2, palette_dark.bg.0 >> 2);
        assert_eq!(out_dark.pixels[idx + 1] >> 2, palette_dark.bg.1 >> 2);
        assert_eq!(out_dark.pixels[idx + 2] >> 2, palette_dark.bg.2 >> 2);

        // Light forest emerald bg should match palette_light.bg
        assert_eq!(out_light.pixels[idx] >> 2, palette_light.bg.0 >> 2);
        assert_eq!(out_light.pixels[idx + 1] >> 2, palette_light.bg.1 >> 2);
        assert_eq!(out_light.pixels[idx + 2] >> 2, palette_light.bg.2 >> 2);

        // Dark and light outputs must differ substantially
        assert_ne!(out_dark.pixels[idx], out_light.pixels[idx]);
    }

    #[test]
    fn test_rasterizer_edge_cases_and_tabs() {
        let rasterizer = DrmRasterizer::new();
        let palette = DrmCodePalette::for_preset(None, true);

        // Empty code
        let empty_out = rasterizer.render_viewport("".to_string(), "t1", 100, 0, 400, 200, 14.0, &palette);
        assert_eq!(empty_out.total_lines, 0);

        // Tabs and spaces
        let tabbed_code = "\t\tlet x = 10;\n    let y = 20;".to_string();
        let tab_out = rasterizer.render_viewport(tabbed_code, "tenant", 12345, 0, 500, 250, 14.0, &palette);
        assert_eq!(tab_out.total_lines, 2);

        // Very small viewport (height <= line_height + 8)
        let small_out = rasterizer.render_viewport("fn small() {}".to_string(), "t", 1, 0, 80, 16, 12.0, &palette);
        assert_eq!(small_out.width, 80);
        assert_eq!(small_out.height, 16);

        // Degenerate zero dimensions and invalid font sizes are safely clamped
        let clamped_out = rasterizer.render_viewport(
            "fn safe() {}".to_string(),
            "t",
            1,
            0,
            0,
            0,
            f32::NAN,
            &palette,
        );
        assert_eq!(clamped_out.width, 1);
        assert_eq!(clamped_out.height, 1);
        assert_eq!(clamped_out.pixels.len(), 4);
        assert!(clamped_out.line_height > 0);

        // Oversized line_offset clamps to last line (total_lines - 1) so at least 1 line renders
        let offset_clamped = rasterizer.render_viewport(
            "line 1\nline 2\nline 3".to_string(),
            "t",
            1,
            999,
            400,
            200,
            14.0,
            &palette,
        );
        assert_eq!(offset_clamped.total_lines, 3);
        assert_eq!(offset_clamped.line_offset, 2);
    }
}
