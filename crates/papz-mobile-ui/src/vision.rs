//! High-speed screenshot pipeline backed by public `piccy` (SIMD Lanczos3 downscaling,
//! lossy quality-controlled WebP/PNG encoding, 64-bit `dHash`, `8×8` SSIM visual regression
//! thermal heatmaps) plus crisp Set-of-Mark `[1]..[N]` overlay rendering (`#![forbid(unsafe_code)]`).

use image::{ImageFormat, RgbaImage};
use papz_mobile_core::UiNode;
pub use piccy::diff::SsimDiffResult;
use piccy::diff::compare_png_ssim_heatmap;
use piccy::{analyze_image, process_image, ProcessOptions};
use serde::Serialize;
use std::io::Cursor;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VisionError {
    #[error("piccy image processing failed (code {0})")]
    Piccy(u32),
    #[error("image decode/encode failed: {0}")]
    Image(String),
    #[error("visual regression SSIM comparison failed (invalid PNG inputs)")]
    SsimFailed,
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

/// Downscales and encodes a raw device PNG screenshot into lossy WebP or fast PNG via `piccy`.
pub fn encode_for_agent(
    raw_png: &[u8],
    format: &str,
    quality: u8,
    max_dimension: u32,
) -> Result<EncodedImage, VisionError> {
    let fmt = if format.eq_ignore_ascii_case("png") {
        "png"
    } else {
        "webp"
    };
    let mime_type = if fmt == "png" {
        "image/png"
    } else {
        "image/webp"
    };

    let dhash = analyze_image(raw_png).map(|a| a.dhash).unwrap_or_default();
    let opts = ProcessOptions {
        format: fmt.to_string(),
        quality: quality.clamp(40, 100),
        max_dimension,
        png_compression: "fast".to_string(),
        ..ProcessOptions::default()
    };
    let processed = process_image(raw_png, &opts).map_err(VisionError::Piccy)?;
    Ok(EncodedImage {
        bytes: processed.bytes,
        width: processed.width,
        height: processed.height,
        mime_type,
        dhash,
    })
}

/// Wraps an already-encoded on-device WebP screenshot (`SCREENCAP_WEBP`) with its `piccy` `dHash`.
pub fn wrap_preencoded_webp(width: u32, height: u32, webp_bytes: Vec<u8>) -> EncodedImage {
    let dhash = analyze_image(&webp_bytes).map(|a| a.dhash).unwrap_or_default();
    EncodedImage {
        bytes: webp_bytes,
        width,
        height,
        mime_type: "image/webp",
        dhash,
    }
}

/// Computes the 64-bit `dHash` hex string of a PNG/WebP frame via `piccy::analyze_image`.
pub fn compute_dhash(image_bytes: &[u8]) -> Result<String, VisionError> {
    let analysis = analyze_image(image_bytes).map_err(VisionError::Piccy)?;
    Ok(analysis.dhash)
}

/// Computes Hamming distance (`0..=64`) between two 16-hex-char `dHash` strings.
#[must_use]
pub fn dhash_distance(a: &str, b: &str) -> u32 {
    match (u64::from_str_radix(a.trim(), 16), u64::from_str_radix(b.trim(), 16)) {
        (Ok(va), Ok(vb)) => (va ^ vb).count_ones(),
        _ => 64,
    }
}

/// Runs `piccy`'s SIMD `8×8` SSIM visual regression diff + thermal heatmap PNG generator.
pub fn compare_visual_regression(
    baseline_png: &[u8],
    current_png: &[u8],
) -> Result<SsimDiffResult, VisionError> {
    compare_png_ssim_heatmap(baseline_png, current_png).ok_or(VisionError::SsimFailed)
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
