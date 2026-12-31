//! Standalone pure-Rust screenshot pipeline: downscaling + PNG/WebP encoding (`image`),
//! 64-bit `dHash` settle/stuck detection, `8×8` SSIM visual regression heatmaps,
//! and Set-of-Mark `[1]..[N]` overlay rendering (`#![forbid(unsafe_code)]`).

use image::imageops::FilterType;
use image::{DynamicImage, GenericImageView, ImageFormat, RgbaImage};
use papz_mobile_core::UiNode;
use serde::Serialize;
use std::io::Cursor;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VisionError {
    #[error("image decode/encode failed: {0}")]
    Image(String),
    #[error("visual regression SSIM comparison failed (invalid PNG inputs)")]
    SsimFailed,
}

/// Result of an `8×8` luminance SSIM visual-regression comparison + thermal heatmap PNG.
#[derive(Debug, Clone)]
pub struct SsimDiffResult {
    pub mean_ssim: f64,
    pub min_block_ssim: f64,
    pub changed_blocks: u32,
    pub total_blocks: u32,
    pub heatmap_png: Vec<u8>,
}

/// Encoded screenshot ready for MCP image transport or disk output.
#[derive(Debug, Clone)]
pub struct EncodedImage {
    pub bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub mime_type: &'static str,
    pub dhash: String,
}

/// Annotated Set-of-Mark screenshot plus its numbered legend mapping `[1]..[N] -> ref_id`.
#[derive(Debug, Clone)]
pub struct AnnotatedScreen {
    pub image: EncodedImage,
    pub marks: Vec<SetOfMarkEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SetOfMarkEntry {
    pub mark: usize,
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub center_x: i32,
    pub center_y: i32,
}

/// Downscales and encodes a raw device PNG screenshot into WebP or PNG.
pub fn encode_for_agent(
    raw_png: &[u8],
    format: &str,
    _quality: u8,
    max_dimension: u32,
) -> Result<EncodedImage, VisionError> {
    let img = image::load_from_memory(raw_png).map_err(|e| VisionError::Image(e.to_string()))?;
    let dhash = compute_dhash_from_image(&img);

    let resized = resize_to_max(img, max_dimension);
    let (width, height) = resized.dimensions();

    let is_png = format.eq_ignore_ascii_case("png");
    let (img_fmt, mime_type) = if is_png {
        (ImageFormat::Png, "image/png")
    } else {
        (ImageFormat::WebP, "image/webp")
    };

    let mut buf = Cursor::new(Vec::with_capacity((width * height / 4) as usize));
    resized
        .write_to(&mut buf, img_fmt)
        .map_err(|e| VisionError::Image(e.to_string()))?;

    Ok(EncodedImage {
        bytes: buf.into_inner(),
        width,
        height,
        mime_type,
        dhash,
    })
}

/// Computes the 64-bit `dHash` hex string of a PNG/WebP frame.
pub fn compute_dhash(image_bytes: &[u8]) -> Result<String, VisionError> {
    let img = image::load_from_memory(image_bytes).map_err(|e| VisionError::Image(e.to_string()))?;
    Ok(compute_dhash_from_image(&img))
}

/// Computes Hamming distance (`0..=64`) between two 16-hex-char `dHash` strings.
#[must_use]
pub fn dhash_distance(a: &str, b: &str) -> u32 {
    match (u64::from_str_radix(a.trim(), 16), u64::from_str_radix(b.trim(), 16)) {
        (Ok(va), Ok(vb)) => (va ^ vb).count_ones(),
        _ => 64,
    }
}

/// Runs an `8×8` block luminance SSIM visual regression diff + thermal heatmap PNG generator.
pub fn compare_visual_regression(
    baseline_png: &[u8],
    current_png: &[u8],
) -> Result<SsimDiffResult, VisionError> {
    let base_img = image::load_from_memory(baseline_png)
        .map_err(|_| VisionError::SsimFailed)?
        .into_rgba8();
    let curr_raw = image::load_from_memory(current_png).map_err(|_| VisionError::SsimFailed)?;
    let (w, h) = base_img.dimensions();
    if w < 8 || h < 8 {
        return Err(VisionError::SsimFailed);
    }
    let curr_img = if curr_raw.dimensions() == (w, h) {
        curr_raw.into_rgba8()
    } else {
        curr_raw.resize_exact(w, h, FilterType::Triangle).into_rgba8()
    };

    let base_px = base_img.as_raw();
    let curr_px = curr_img.as_raw();
    let mut heat = curr_px.clone();

    // Standard Wang et al. SSIM luminance constants for 8-bit [0, 255].
    const C1: f64 = 6.5025;
    const C2: f64 = 58.5225;
    const BLOCK: u32 = 8;

    let bx_count = w / BLOCK;
    let by_count = h / BLOCK;
    let total_blocks = bx_count.saturating_mul(by_count);
    if total_blocks == 0 {
        return Err(VisionError::SsimFailed);
    }

    let mut sum_ssim = 0.0f64;
    let mut min_ssim = 1.0f64;
    let mut changed_blocks = 0u32;

    for by in 0..by_count {
        for bx in 0..bx_count {
            let mut sx = 0.0f64;
            let mut sy = 0.0f64;
            let mut sx2 = 0.0f64;
            let mut sy2 = 0.0f64;
            let mut sxy = 0.0f64;

            for dy in 0..BLOCK {
                let y = by * BLOCK + dy;
                let row = (y as usize) * (w as usize) * 4;
                for dx in 0..BLOCK {
                    let off = row + ((bx * BLOCK + dx) as usize) * 4;
                    let lx = luma(base_px[off], base_px[off + 1], base_px[off + 2]);
                    let ly = luma(curr_px[off], curr_px[off + 1], curr_px[off + 2]);
                    sx += lx;
                    sy += ly;
                    sx2 += lx * lx;
                    sy2 += ly * ly;
                    sxy += lx * ly;
                }
            }

            let n = (BLOCK * BLOCK) as f64;
            let ux = sx / n;
            let uy = sy / n;
            let vx = (sx2 / n - ux * ux).max(0.0);
            let vy = (sy2 / n - uy * uy).max(0.0);
            let cov = sxy / n - ux * uy;
            let num = (2.0 * ux * uy + C1) * (2.0 * cov + C2);
            let den = (ux * ux + uy * uy + C1) * (vx + vy + C2);
            let ssim = (num / den).clamp(-1.0, 1.0);

            sum_ssim += ssim;
            if ssim < min_ssim {
                min_ssim = ssim;
            }
            if ssim < 0.98 {
                changed_blocks += 1;
                let severity = ((1.0 - ssim) / 0.35).clamp(0.0, 1.0);
                let overlay = [
                    255u8,
                    ((1.0 - severity) * 180.0) as u8,
                    0u8,
                ];
                let alpha = 0.35 + severity * 0.45;
                for dy in 0..BLOCK {
                    let y = by * BLOCK + dy;
                    let row = (y as usize) * (w as usize) * 4;
                    for dx in 0..BLOCK {
                        let off = row + ((bx * BLOCK + dx) as usize) * 4;
                        for c in 0..3 {
                            let orig = f64::from(heat[off + c]);
                            let blended = orig * (1.0 - alpha) + f64::from(overlay[c]) * alpha;
                            heat[off + c] = blended.round().clamp(0.0, 255.0) as u8;
                        }
                    }
                }
            }
        }
    }

    let heat_img = RgbaImage::from_raw(w, h, heat).ok_or(VisionError::SsimFailed)?;
    let mut png_buf = Cursor::new(Vec::with_capacity((w * h / 4) as usize));
    heat_img
        .write_to(&mut png_buf, ImageFormat::Png)
        .map_err(|e| VisionError::Image(e.to_string()))?;

    Ok(SsimDiffResult {
        mean_ssim: sum_ssim / (total_blocks as f64),
        min_block_ssim: min_ssim,
        changed_blocks,
        total_blocks,
        heatmap_png: png_buf.into_inner(),
    })
}

/// Draws numbered Set-of-Mark `[1]..[N]` boxes and crisp bitmap badges onto a screenshot.
pub fn annotate_set_of_mark(
    raw_png: &[u8],
    nodes: &[UiNode],
    format: &str,
    quality: u8,
    max_dimension: u32,
    max_marks: usize,
) -> Result<AnnotatedScreen, VisionError> {
    let img = image::load_from_memory(raw_png)
        .map_err(|e| VisionError::Image(e.to_string()))?
        .into_rgba8();
    let (width, height) = img.dimensions();
    let mut rgba = img.into_raw();

    let cap = max_marks.clamp(1, 99);
    let mut marks = Vec::new();
    let palette: [[u8; 4]; 6] = [
        [239, 68, 68, 255],   // red
        [37, 99, 235, 255],   // blue
        [16, 185, 129, 255],  // emerald
        [217, 119, 6, 255],   // amber
        [147, 51, 234, 255],  // purple
        [8, 145, 178, 255],   // cyan
    ];

    for node in nodes.iter().filter(|n| n.is_interactive() && !n.bounds.is_empty()) {
        if marks.len() >= cap {
            break;
        }
        let mark_idx = marks.len() + 1;
        let color = palette[(mark_idx - 1) % palette.len()];

        let x0 = node.bounds.left.clamp(0, width as i32 - 1) as u32;
        let y0 = node.bounds.top.clamp(0, height as i32 - 1) as u32;
        let x1 = node.bounds.right.clamp(0, width as i32) as u32;
        let y1 = node.bounds.bottom.clamp(0, height as i32) as u32;
        if x1 <= x0 || y1 <= y0 {
            continue;
        }

        draw_rect_outline(&mut rgba, width, height, x0, y0, x1, y1, 3, color);

        let badge_text = mark_idx.to_string();
        let scale = (height / 240).clamp(2, 5);
        let glyph_w = (badge_text.len() as u32) * (4 * scale) - scale;
        let glyph_h = 5 * scale;
        let pad = scale * 2;
        let bx0 = x0;
        let by0 = y0.saturating_sub(glyph_h / 2);
        let bx1 = (bx0 + glyph_w + pad * 2).min(width);
        let by1 = (by0 + glyph_h + pad * 2).min(height);
        fill_rect(&mut rgba, width, height, bx0, by0, bx1, by1, color);

        draw_bitmap_digits(
            &mut rgba,
            width,
            height,
            bx0 + pad,
            by0 + pad,
            scale,
            &badge_text,
            [255, 255, 255, 255],
        );

        let (cx, cy) = node.bounds.center();
        marks.push(SetOfMarkEntry {
            mark: mark_idx,
            ref_id: node.ref_id.clone(),
            role: node.role.clone(),
            label: node.label.clone(),
            center_x: cx,
            center_y: cy,
        });
    }

    let annotated_img = RgbaImage::from_raw(width, height, rgba)
        .ok_or_else(|| VisionError::Image("invalid RGBA buffer dimensions".to_string()))?;
    let mut png_buf = Cursor::new(Vec::with_capacity((width * height / 4) as usize));
    annotated_img
        .write_to(&mut png_buf, ImageFormat::Png)
        .map_err(|e| VisionError::Image(e.to_string()))?;

    let encoded = encode_for_agent(&png_buf.into_inner(), format, quality, max_dimension)?;
    Ok(AnnotatedScreen {
        image: encoded,
        marks,
    })
}

fn resize_to_max(img: DynamicImage, max_dimension: u32) -> DynamicImage {
    if max_dimension == 0 {
        return img;
    }
    let (w, h) = img.dimensions();
    let longest = w.max(h);
    if longest <= max_dimension {
        return img;
    }
    let scale = f64::from(max_dimension) / f64::from(longest);
    let new_w = ((f64::from(w) * scale).round() as u32).max(1);
    let new_h = ((f64::from(h) * scale).round() as u32).max(1);
    img.resize_exact(new_w, new_h, FilterType::Triangle)
}

fn compute_dhash_from_image(img: &DynamicImage) -> String {
    let gray = img.resize_exact(9, 8, FilterType::Triangle).into_luma8();
    let mut bits = 0u64;
    for y in 0..8u32 {
        for x in 0..8u32 {
            let left = gray.get_pixel(x, y)[0];
            let right = gray.get_pixel(x + 1, y)[0];
            bits = (bits << 1) | u64::from(left > right);
        }
    }
    format!("{bits:016x}")
}

#[inline]
fn luma(r: u8, g: u8, b: u8) -> f64 {
    0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b)
}

#[allow(clippy::too_many_arguments)]
fn fill_rect(
    rgba: &mut [u8],
    w: u32,
    h: u32,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    color: [u8; 4],
) {
    let x1 = x1.min(w);
    let y1 = y1.min(h);
    for y in y0..y1 {
        let row = (y as usize) * (w as usize) * 4;
        for x in x0..x1 {
            let off = row + (x as usize) * 4;
            rgba[off..off + 4].copy_from_slice(&color);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_rect_outline(
    rgba: &mut [u8],
    w: u32,
    h: u32,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    thickness: u32,
    color: [u8; 4],
) {
    let t = thickness.max(1);
    fill_rect(rgba, w, h, x0, y0, x1, (y0 + t).min(y1), color);
    fill_rect(rgba, w, h, x0, y1.saturating_sub(t).max(y0), x1, y1, color);
    fill_rect(rgba, w, h, x0, y0, (x0 + t).min(x1), y1, color);
    fill_rect(rgba, w, h, x1.saturating_sub(t).max(x0), y0, x1, y1, color);
}

#[allow(clippy::too_many_arguments)]
fn draw_bitmap_digits(
    rgba: &mut [u8],
    w: u32,
    h: u32,
    x: u32,
    y: u32,
    scale: u32,
    text: &str,
    color: [u8; 4],
) {
    const DIGITS: [[u8; 5]; 10] = [
        [0b111, 0b101, 0b101, 0b101, 0b111], // 0
        [0b010, 0b110, 0b010, 0b010, 0b111], // 1
        [0b111, 0b001, 0b111, 0b100, 0b111], // 2
        [0b111, 0b001, 0b111, 0b001, 0b111], // 3
        [0b101, 0b101, 0b111, 0b001, 0b001], // 4
        [0b111, 0b100, 0b111, 0b001, 0b111], // 5
        [0b111, 0b100, 0b111, 0b101, 0b111], // 6
        [0b111, 0b001, 0b010, 0b010, 0b010], // 7
        [0b111, 0b101, 0b111, 0b101, 0b111], // 8
        [0b111, 0b101, 0b111, 0b001, 0b111], // 9
    ];
    let mut cursor_x = x;
    for ch in text.chars() {
        if let Some(d) = ch.to_digit(10) {
            let glyph = DIGITS[d as usize];
            for (row_idx, row_bits) in glyph.iter().enumerate() {
                for col_idx in 0..3u32 {
                    if (row_bits >> (2 - col_idx)) & 1 == 1 {
                        let px = cursor_x + col_idx * scale;
                        let py = y + (row_idx as u32) * scale;
                        fill_rect(rgba, w, h, px, py, px + scale, py + scale, color);
                    }
                }
            }
            cursor_x += 4 * scale;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::Rect;

    fn solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut raw = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            raw.extend_from_slice(&rgba);
        }
        let img = RgbaImage::from_raw(w, h, raw).unwrap();
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    #[test]
    fn encode_annotate_and_ssim_work_end_to_end() {
        let png = solid_png(200, 400, [245, 247, 250, 255]);
        let encoded = encode_for_agent(&png, "webp", 80, 160).expect("encode webp");
        assert_eq!(encoded.mime_type, "image/webp");
        assert_eq!(encoded.height, 160);
        assert_eq!(encoded.width, 80);

        let node = UiNode {
            ref_id: "e1".to_string(),
            role: "button".to_string(),
            label: "Save".to_string(),
            content_desc: String::new(),
            resource_id: "btn_save".to_string(),
            class_name: "android.widget.Button".to_string(),
            package: "com.example.test".to_string(),
            bounds: Rect::new(20, 100, 180, 180),
            depth: 2,
            clickable: true,
            editable: false,
            scrollable: false,
            checkable: false,
            checked: false,
            enabled: true,
            focused: false,
            selected: false,
            password: false,
        };
        let som = annotate_set_of_mark(&png, &[node], "png", 85, 0, 20).expect("annotate");
        assert_eq!(som.marks.len(), 1);
        assert_eq!(som.marks[0].ref_id, "e1");

        let diff = compare_visual_regression(&png, &som.image.bytes).expect("ssim");
        assert!(diff.changed_blocks > 0);
        assert!(diff.heatmap_png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(dhash_distance("0000000000000000", "0000000000000003"), 2);
    }
}
