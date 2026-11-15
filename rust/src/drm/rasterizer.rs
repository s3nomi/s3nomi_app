use crate::drm::syntax::{
    advance_block_comment_state, tokenize_line_with_state, DrmCodePalette, RgbaColor,
};
use crate::drm::watermark::apply_forensic_watermark;
use ab_glyph_rasterizer::{point, Point, Rasterizer};
use skrifa::instance::{LocationRef, Size};
use skrifa::outline::{DrawSettings, OutlinePen};
use skrifa::{FontRef, MetadataProvider};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};
use zeroize::Zeroize;

const FONT_BYTES: &[u8] = include_bytes!("../../assets/LiberationMono-Regular.ttf");
static EMBEDDED_FONT: OnceLock<FontRef<'static>> = OnceLock::new();
static GLYPH_TABLES: OnceLock<RwLock<HashMap<u32, Arc<FontSizeGlyphTable>>>> = OnceLock::new();

#[derive(Clone, Copy, Debug, Default)]
struct GlyphMetrics {
    width: usize,
    height: usize,
    xmin: i32,
    ymin: i32,
    advance_width: f32,
}

#[derive(Clone, Copy)]
enum OutlineSegment {
    Line(Point, Point),
    Quad(Point, Point, Point),
    Cubic(Point, Point, Point, Point),
}

struct OutlineCollector {
    start: Point,
    current: Point,
    min_x: f32,
    min_y: f32,
    max_x: f32,
    max_y: f32,
    segments: Vec<OutlineSegment>,
}

impl OutlineCollector {
    fn new() -> Self {
        Self {
            start: point(0.0, 0.0),
            current: point(0.0, 0.0),
            min_x: f32::INFINITY,
            min_y: f32::INFINITY,
            max_x: f32::NEG_INFINITY,
            max_y: f32::NEG_INFINITY,
            segments: Vec::new(),
        }
    }

    #[inline]
    fn include_point(&mut self, x: f32, y: f32) {
        self.min_x = self.min_x.min(x);
        self.min_y = self.min_y.min(y);
        self.max_x = self.max_x.max(x);
        self.max_y = self.max_y.max(y);
    }
}

impl OutlinePen for OutlineCollector {
    fn move_to(&mut self, x: f32, y: f32) {
        let p = point(x, y);
        self.include_point(x, y);
        self.start = p;
        self.current = p;
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let p = point(x, y);
        self.include_point(x, y);
        if (p.x - self.current.x).abs() > f32::EPSILON
            || (p.y - self.current.y).abs() > f32::EPSILON
        {
            self.segments.push(OutlineSegment::Line(self.current, p));
            self.current = p;
        }
    }

    fn quad_to(&mut self, cx0: f32, cy0: f32, x: f32, y: f32) {
        let c0 = point(cx0, cy0);
        let p = point(x, y);
        self.include_point(cx0, cy0);
        self.include_point(x, y);
        self.segments.push(OutlineSegment::Quad(self.current, c0, p));
        self.current = p;
    }

    fn curve_to(&mut self, cx0: f32, cy0: f32, cx1: f32, cy1: f32, x: f32, y: f32) {
        let c0 = point(cx0, cy0);
        let c1 = point(cx1, cy1);
        let p = point(x, y);
        self.include_point(cx0, cy0);
        self.include_point(cx1, cy1);
        self.include_point(x, y);
        self.segments
            .push(OutlineSegment::Cubic(self.current, c0, c1, p));
        self.current = p;
    }

    fn close(&mut self) {
        if (self.current.x - self.start.x).abs() > f32::EPSILON
            || (self.current.y - self.start.y).abs() > f32::EPSILON
        {
            self.segments
                .push(OutlineSegment::Line(self.current, self.start));
            self.current = self.start;
        }
    }
}

fn rasterize_glyph(font: &FontRef<'static>, c: char, font_size: f32) -> (GlyphMetrics, Box<[u8]>) {
    let size = Size::new(font_size);
    let location = LocationRef::default();
    let charmap = font.charmap();
    let glyph_id = charmap.map(c).unwrap_or_default();
    let advance_width = font
        .glyph_metrics(size, location)
        .advance_width(glyph_id)
        .unwrap_or(font_size * 0.6);

    let Some(outline) = font.outline_glyphs().get(glyph_id) else {
        return (
            GlyphMetrics {
                advance_width,
                ..GlyphMetrics::default()
            },
            Box::new([]),
        );
    };

    let mut collector = OutlineCollector::new();
    if outline
        .draw(DrawSettings::unhinted(size, location), &mut collector)
        .is_err()
        || collector.segments.is_empty()
        || !collector.min_x.is_finite()
        || !collector.min_y.is_finite()
    {
        return (
            GlyphMetrics {
                advance_width,
                ..GlyphMetrics::default()
            },
            Box::new([]),
        );
    }

    let xmin = collector.min_x.floor() as i32;
    let ymin = collector.min_y.floor() as i32;
    let xmax = collector.max_x.ceil() as i32;
    let ymax = collector.max_y.ceil() as i32;
    let width = (xmax - xmin).max(0) as usize;
    let height = (ymax - ymin).max(0) as usize;
    if width == 0 || height == 0 {
        return (
            GlyphMetrics {
                advance_width,
                ..GlyphMetrics::default()
            },
            Box::new([]),
        );
    }

    let map_pt = |p: Point| point(p.x - xmin as f32, ymax as f32 - p.y);
    let mut rasterizer = Rasterizer::new(width, height);
    for seg in collector.segments {
        match seg {
            OutlineSegment::Line(a, b) => rasterizer.draw_line(map_pt(a), map_pt(b)),
            OutlineSegment::Quad(a, b, c) => {
                rasterizer.draw_quad(map_pt(a), map_pt(b), map_pt(c));
            }
            OutlineSegment::Cubic(a, b, c, d) => {
                rasterizer.draw_cubic(map_pt(a), map_pt(b), map_pt(c), map_pt(d));
            }
        }
    }

    let mut bitmap = vec![0u8; width * height];
    rasterizer.for_each_pixel_2d(|x, y, alpha| {
        let idx = (y as usize) * width + (x as usize);
        if let Some(slot) = bitmap.get_mut(idx) {
            *slot = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
        }
    });

    (
        GlyphMetrics {
            width,
            height,
            xmin,
            ymin,
            advance_width,
        },
        bitmap.into_boxed_slice(),
    )
}

struct CachedGlyph {
    metrics: GlyphMetrics,
    bitmap: Box<[u8]>,
}

struct FontSizeGlyphTable {
    ascii: Box<[CachedGlyph; 128]>,
    non_ascii: RwLock<HashMap<char, Arc<CachedGlyph>>>,
}

impl FontSizeGlyphTable {
    fn new(font: &'static FontRef<'static>, font_size: f32) -> Self {
        let ascii_vec: Vec<CachedGlyph> = (0u8..128u8)
            .map(|b| {
                let c = b as char;
                let (metrics, bitmap) = rasterize_glyph(font, c, font_size);
                CachedGlyph { metrics, bitmap }
            })
            .collect();
        let ascii: Box<[CachedGlyph; 128]> = ascii_vec
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("128 ASCII entries"));
        Self {
            ascii,
            non_ascii: RwLock::new(HashMap::new()),
        }
    }

    #[inline]
    fn get_non_ascii(
        &self,
        font: &'static FontRef<'static>,
        c: char,
        font_size: f32,
    ) -> Arc<CachedGlyph> {
        if let Ok(guard) = self.non_ascii.read() {
            if let Some(existing) = guard.get(&c) {
                return Arc::clone(existing);
            }
        }
        let (metrics, bitmap) = rasterize_glyph(font, c, font_size);
        let cached = Arc::new(CachedGlyph { metrics, bitmap });
        if let Ok(mut guard) = self.non_ascii.write() {
            guard.insert(c, Arc::clone(&cached));
        }
        cached
    }
}

fn get_glyph_table(font: &'static FontRef<'static>, font_size: f32) -> Arc<FontSizeGlyphTable> {
    let key = font_size.to_bits();
    let cache = GLYPH_TABLES.get_or_init(|| RwLock::new(HashMap::new()));
    if let Ok(guard) = cache.read() {
        if let Some(table) = guard.get(&key) {
            return Arc::clone(table);
        }
    }
    let table = Arc::new(FontSizeGlyphTable::new(font, font_size));
    if let Ok(mut guard) = cache.write() {
        return Arc::clone(guard.entry(key).or_insert_with(|| Arc::clone(&table)));
    }
    table
}

pub struct DrmRasterOutput {
    pub pixels: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub total_lines: usize,
    pub visible_lines: usize,
    pub line_height: u32,
    pub line_offset: usize,
    pub watermark_embedded: bool,
}

pub struct DrmRasterizer {
    font: &'static FontRef<'static>,
}

impl Default for DrmRasterizer {
    fn default() -> Self {
        Self::new()
    }
}

impl DrmRasterizer {
    pub fn new() -> Self {
        let font = EMBEDDED_FONT.get_or_init(|| {
            FontRef::from_index(FONT_BYTES, 0)
                .expect("Failed to load embedded LiberationMono font")
        });
        Self { font }
    }

    /// Renders a viewport of code into an RGBA pixel buffer.
    ///
    /// The input `code` is wiped from memory using `Zeroize` as soon as layout completes.
    #[allow(clippy::too_many_arguments)]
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

        let code_glyphs = get_glyph_table(self.font, font_size);
        let badge_font_size = (font_size * 0.75).round().max(6.0);
        let badge_glyphs = get_glyph_table(self.font, badge_font_size);

        let lines: Vec<&str> = code.lines().collect();
        let total_lines = lines.len();

        let line_height = (font_size * 1.55).ceil() as u32;
        let baseline_offset = (font_size * 1.15).round() as i32;

        // Monospace character advance width from cached 'M'
        let char_advance = std::cmp::max(
            3,
            code_glyphs.ascii[b'M' as usize].metrics.advance_width.ceil() as u32,
        );

        // Gutter layout: digits in total_lines + 2 spaces padding
        let digits = if total_lines == 0 {
            1
        } else {
            (total_lines as f64).log10().floor() as usize + 1
        };
        let gutter_chars = std::cmp::max(3, digits);
        let gutter_width = ((gutter_chars + 2) as u32) * char_advance;

        let visible_lines = height
            .checked_div(line_height)
            .map_or(1, |v| v as usize + 2);

        let start_line = std::cmp::min(line_offset, total_lines.saturating_sub(1));
        let end_line = std::cmp::min(start_line + visible_lines, total_lines);

        // Allocate RGBA pixel buffer
        let total_pixels = (width as usize) * (height as usize);
        let total_bytes = total_pixels * 4;
        let mut pixels = vec![0u8; total_bytes];

        // 1 & 2. Build template first row (gutter + border + background) and replicate via exponential copy_within
        let row_bytes = (width as usize) * 4;
        let bg_bytes = [palette.bg.0, palette.bg.1, palette.bg.2, palette.bg.3];
        let gutter_bg_bytes = [
            palette.gutter_bg.0,
            palette.gutter_bg.1,
            palette.gutter_bg.2,
            palette.gutter_bg.3,
        ];
        let gutter_border_bytes = [
            palette.gutter_border.0,
            palette.gutter_border.1,
            palette.gutter_border.2,
            palette.gutter_border.3,
        ];
        let clamped_gutter_width = gutter_width.min(width) as usize;

        if height > 0 && width > 0 {
            let first_row = &mut pixels[0..row_bytes];
            for chunk in first_row[0..clamped_gutter_width * 4].chunks_exact_mut(4) {
                chunk.copy_from_slice(&gutter_bg_bytes);
            }
            for chunk in first_row[clamped_gutter_width * 4..row_bytes].chunks_exact_mut(4) {
                chunk.copy_from_slice(&bg_bytes);
            }
            if gutter_width > 0 && gutter_width < width {
                let border_idx = ((gutter_width - 1) as usize) * 4;
                first_row[border_idx..border_idx + 4].copy_from_slice(&gutter_border_bytes);
            }

            let mut filled_rows = 1usize;
            let total_rows = height as usize;
            while filled_rows < total_rows {
                let copy_rows = filled_rows.min(total_rows - filled_rows);
                pixels.copy_within(0..copy_rows * row_bytes, filled_rows * row_bytes);
                filled_rows += copy_rows;
            }
        }

        // 3. Render visible code lines (tracking multi-line block comment state from top of file)
        let mut in_block_comment = false;
        for &line_str in &lines[0..start_line] {
            advance_block_comment_state(line_str, &mut in_block_comment);
        }

        for (rel_line, &line_content) in lines[start_line..end_line].iter().enumerate() {
            let line_idx = start_line + rel_line;
            let line_y = (rel_line as u32) * line_height;
            if line_y >= height {
                break;
            }
            let baseline_y = line_y as i32 + baseline_offset;

            // A. Draw line number in gutter
            let line_num_str = format!("{:>width$}", line_idx + 1, width = gutter_chars);
            let mut num_x = char_advance as i32;
            for c in line_num_str.bytes() {
                if c != b' ' {
                    Self::blit_glyph(
                        &mut pixels,
                        width,
                        height,
                        &code_glyphs.ascii[c as usize],
                        num_x,
                        baseline_y,
                        palette.gutter_text,
                    );
                }
                num_x += char_advance as i32;
            }

            // B. Draw syntax-highlighted tokens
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
                        self.draw_cached_glyph(
                            &mut pixels,
                            width,
                            height,
                            &code_glyphs,
                            c,
                            font_size,
                            text_x,
                            baseline_y,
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
        let badge_advance_u32 = (char_advance as f32 * 0.75).round().max(3.0) as u32;
        let badge_width = badge_chars * badge_advance_u32;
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
        let badge_advance = badge_advance_u32 as i32;
        for c in badge_text.chars() {
            if c != ' ' {
                self.draw_cached_glyph(
                    &mut pixels,
                    width,
                    height,
                    &badge_glyphs,
                    c,
                    badge_font_size,
                    bx,
                    badge_y,
                    badge_color,
                );
            }
            bx += badge_advance;
        }

        // 5. Invalidate / zeroize the plaintext code string in memory
        code.zeroize();

        // 6. Apply steganographic forensic watermark into pixel buffer
        let watermark_embedded =
            apply_forensic_watermark(&mut pixels, width, height, tenant_id, timestamp);

        DrmRasterOutput {
            pixels,
            width,
            height,
            total_lines,
            visible_lines,
            line_height,
            line_offset: start_line,
            watermark_embedded,
        }
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn draw_cached_glyph(
        &self,
        pixels: &mut [u8],
        buf_width: u32,
        buf_height: u32,
        table: &FontSizeGlyphTable,
        c: char,
        font_size: f32,
        origin_x: i32,
        baseline_y: i32,
        color: RgbaColor,
    ) {
        if (c as u32) < 128 {
            Self::blit_glyph(
                pixels,
                buf_width,
                buf_height,
                &table.ascii[c as usize],
                origin_x,
                baseline_y,
                color,
            );
        } else {
            let glyph = table.get_non_ascii(self.font, c, font_size);
            Self::blit_glyph(
                pixels,
                buf_width,
                buf_height,
                &glyph,
                origin_x,
                baseline_y,
                color,
            );
        }
    }

    #[inline(always)]
    fn blit_glyph(
        pixels: &mut [u8],
        buf_width: u32,
        buf_height: u32,
        glyph: &CachedGlyph,
        origin_x: i32,
        baseline_y: i32,
        color: RgbaColor,
    ) {
        let metrics = &glyph.metrics;
        if metrics.width == 0 || metrics.height == 0 || color.3 == 0 {
            return;
        }

        let glyph_x = origin_x + metrics.xmin;
        let glyph_y = baseline_y - metrics.height as i32 - metrics.ymin;

        let gy_start = (-glyph_y).max(0) as usize;
        let gy_end = ((buf_height as i32 - glyph_y).max(0) as usize).min(metrics.height);
        let gx_start = (-glyph_x).max(0) as usize;
        let gx_end = ((buf_width as i32 - glyph_x).max(0) as usize).min(metrics.width);
        if gy_start >= gy_end || gx_start >= gx_end {
            return;
        }

        let stride = (buf_width as usize) * 4;
        let color_r = color.0 as u32;
        let color_g = color.1 as u32;
        let color_b = color.2 as u32;
        let color_a = color.3 as u32;
        let opaque_bytes = [color.0, color.1, color.2, 0xff];

        for gy in gy_start..gy_end {
            let target_y = (glyph_y + gy as i32) as usize;
            let row_byte_start = target_y * stride;
            let bmp_row = &glyph.bitmap[gy * metrics.width..gy * metrics.width + gx_end];

            for (gx, &pixel_alpha) in bmp_row.iter().enumerate().take(gx_end).skip(gx_start) {
                let src_alpha = pixel_alpha as u32;
                if src_alpha == 0 {
                    continue;
                }
                let alpha = if color_a == 255 {
                    src_alpha
                } else {
                    (src_alpha * color_a) / 255
                };
                if alpha == 0 {
                    continue;
                }

                let dst_idx = row_byte_start + (((glyph_x + gx as i32) as usize) * 4);
                if alpha == 255 {
                    pixels[dst_idx..dst_idx + 4].copy_from_slice(&opaque_bytes);
                } else {
                    let inv_alpha = 255 - alpha;
                    let dst_r = pixels[dst_idx] as u32;
                    let dst_g = pixels[dst_idx + 1] as u32;
                    let dst_b = pixels[dst_idx + 2] as u32;

                    pixels[dst_idx] = ((color_r * alpha + dst_r * inv_alpha) / 255) as u8;
                    pixels[dst_idx + 1] = ((color_g * alpha + dst_g * inv_alpha) / 255) as u8;
                    pixels[dst_idx + 2] = ((color_b * alpha + dst_b * inv_alpha) / 255) as u8;
                    pixels[dst_idx + 3] = 0xff;
                }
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
