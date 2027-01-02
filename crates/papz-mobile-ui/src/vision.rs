//! High-speed screenshot pipeline backed by public `piccy` (SIMD Lanczos3 downscaling,
//! lossy quality-controlled WebP/PNG encoding, 64-bit `dHash`, `8×8` SSIM visual regression
//! thermal heatmaps) plus crisp Set-of-Mark `[1]..[N]` overlay rendering (`#![forbid(unsafe_code)]`).

use crate::report::{build_visual_diff_strip as compose_visual_diff_strip, ReportError};
pub use crate::report::{build_contact_sheet, build_visual_diff_strip, ContactTile};
use image::metadata::Orientation;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, RgbaImage};
pub use papz_mobile_core::{CoordScaleHint, CoordUnit, CropRegion};
use papz_mobile_core::{Platform, Rect, UiNode, UiSnapshot};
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
    #[error("invalid crop region: {0}")]
    InvalidCropRegion(String),
    #[error("visual regression SSIM comparison failed (invalid PNG inputs)")]
    SsimFailed,
    #[error("report composition failed: {0}")]
    Report(#[from] ReportError),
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
    /// Coordinate unit of `marks[*].center_x` / `center_y` (`PhysicalPx` on Android,
    /// `LogicalPt` on iOS).
    pub coord_unit: CoordUnit,
    /// Scale factor applied when projecting `UiNode.bounds` onto the oriented screenshot pixels
    /// (`1.0` for Android 1:1 pixels, `2.0` for Retina iPad, `3.0` for Retina iPhone Pro).
    pub scale_factor: f32,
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

/// Resolves EXIF orientation from the image decoder, falling back to `piccy::probe_image`
/// (`kamadak-exif`) so PNG `eXIf` chunks emitted after `IDAT` (e.g., Apple ImageIO /
/// `XCUIScreen.main.screenshot().pngRepresentation`) are honored alongside pre-`IDAT` chunks.
fn detect_exif_orientation(bytes: &[u8], decoder: &mut impl ImageDecoder) -> Orientation {
    let decoder_orientation = decoder.orientation().unwrap_or(Orientation::NoTransforms);
    if decoder_orientation != Orientation::NoTransforms {
        return decoder_orientation;
    }
    piccy::probe_image(bytes)
        .ok()
        .and_then(|probe| u8::try_from(probe.orientation).ok())
        .and_then(Orientation::from_exif)
        .unwrap_or(Orientation::NoTransforms)
}

#[must_use]
fn oriented_dimensions(raw_w: u32, raw_h: u32, orientation: Orientation) -> (u32, u32) {
    match orientation {
        Orientation::Rotate90
        | Orientation::Rotate270
        | Orientation::Rotate90FlipH
        | Orientation::Rotate270FlipH => (raw_h, raw_w),
        _ => (raw_w, raw_h),
    }
}

/// Decodes a raw PNG/JPEG/WebP screenshot and applies its EXIF orientation so pixel coordinates
/// match upright logical display coordinates and `piccy`'s auto-oriented output.
pub(crate) fn decode_oriented_image(bytes: &[u8]) -> Result<DynamicImage, VisionError> {
    let mut decoder = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| VisionError::Image(e.to_string()))?
        .into_decoder()
        .map_err(|e| VisionError::Image(e.to_string()))?;
    let orientation = detect_exif_orientation(bytes, &mut decoder);
    let mut img =
        DynamicImage::from_decoder(decoder).map_err(|e| VisionError::Image(e.to_string()))?;
    img.apply_orientation(orientation);
    Ok(img)
}

/// Reads the upright post-EXIF dimensions of a raw PNG/JPEG/WebP screenshot without decoding
/// pixel data.
fn oriented_image_dimensions(bytes: &[u8]) -> Result<(u32, u32), VisionError> {
    let mut decoder = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| VisionError::Image(e.to_string()))?
        .into_decoder()
        .map_err(|e| VisionError::Image(e.to_string()))?;
    let (raw_w, raw_h) = decoder.dimensions();
    let orientation = detect_exif_orientation(bytes, &mut decoder);
    Ok(oriented_dimensions(raw_w, raw_h, orientation))
}

/// Crops a raw PNG screenshot to `rect` (clamped to image bounds) and returns the cropped
/// lossless PNG bytes alongside the exact clamped `CropRegion`.
pub fn crop_png_bytes(png_bytes: &[u8], rect: Rect) -> Result<(Vec<u8>, CropRegion), VisionError> {
    let img = decode_oriented_image(png_bytes)?;
    let orig_w = img.width();
    let orig_h = img.height();

    let x0 = rect.left.clamp(0, orig_w as i32) as u32;
    let y0 = rect.top.clamp(0, orig_h as i32) as u32;
    let x1 = rect.right.clamp(0, orig_w as i32) as u32;
    let y1 = rect.bottom.clamp(0, orig_h as i32) as u32;
    if x1 <= x0 || y1 <= y0 {
        return Err(VisionError::InvalidCropRegion(format!(
            "crop rect [{},{}..{},{}] has zero area inside {}x{} image",
            rect.left, rect.top, rect.right, rect.bottom, orig_w, orig_h
        )));
    }

    let crop_w = x1 - x0;
    let crop_h = y1 - y0;
    let cropped = img.crop_imm(x0, y0, crop_w, crop_h);
    let mut png_buf = Cursor::new(Vec::with_capacity((crop_w * crop_h / 4).max(1024) as usize));
    cropped
        .write_to(&mut png_buf, ImageFormat::Png)
        .map_err(|e| VisionError::Image(e.to_string()))?;

    Ok((
        png_buf.into_inner(),
        CropRegion {
            x: x0,
            y: y0,
            width: crop_w,
            height: crop_h,
        },
    ))
}

/// Computes the deterministic coordinate-mapping hint from output image pixels back to native
/// device pixels, accounting for both optional cropping and downscaling.
#[must_use]
pub fn compute_coord_scale_hint(
    orig_w: u32,
    orig_h: u32,
    out_w: u32,
    out_h: u32,
    crop: Option<CropRegion>,
) -> CoordScaleHint {
    let (crop_x, crop_y, src_w, src_h) = match crop {
        Some(region) => (region.x, region.y, region.width, region.height),
        None => (0, 0, orig_w, orig_h),
    };
    let scale_x = if out_w == 0 {
        1.0
    } else {
        src_w as f32 / out_w as f32
    };
    let scale_y = if out_h == 0 {
        1.0
    } else {
        src_h as f32 / out_h as f32
    };
    CoordScaleHint {
        orig_width: orig_w,
        orig_height: orig_h,
        out_width: out_w,
        out_height: out_h,
        crop_x,
        crop_y,
        scale_x,
        scale_y,
    }
}

/// Optionally crops and encodes a raw PNG screenshot for agent transport, returning both the
/// encoded image and its exact `CoordScaleHint` for tap-coordinate reconstruction.
pub fn crop_and_prepare_screenshot(
    raw_png: &[u8],
    crop: Option<Rect>,
    format: &str,
    quality: u8,
    max_dimension: u32,
) -> Result<(EncodedImage, CoordScaleHint), VisionError> {
    let (orig_w, orig_h) = oriented_image_dimensions(raw_png)?;

    let (encoded, applied_crop) = if let Some(rect) = crop {
        let (cropped_png, region) = crop_png_bytes(raw_png, rect)?;
        let encoded = encode_for_agent(&cropped_png, format, quality, max_dimension)?;
        (encoded, Some(region))
    } else {
        let encoded = encode_for_agent(raw_png, format, quality, max_dimension)?;
        (encoded, None)
    };

    let hint =
        compute_coord_scale_hint(orig_w, orig_h, encoded.width, encoded.height, applied_crop);
    Ok((encoded, hint))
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

/// Runs `compare_visual_regression` and composes a 3-up `Baseline | Current | Heatmap` strip PNG.
pub fn compare_and_build_diff_strip(
    baseline_png: &[u8],
    current_png: &[u8],
) -> Result<(SsimDiffResult, Vec<u8>), VisionError> {
    let diff = compare_visual_regression(baseline_png, current_png)?;
    let strip = compose_visual_diff_strip(
        baseline_png,
        current_png,
        &diff.heatmap_png,
        diff.mean_ssim,
    )?;
    Ok((diff, strip))
}

/// Resolves `(scale_x, scale_y, coord_unit)` to project `snapshot.nodes[*].bounds` onto an
/// oriented screenshot of size `img_w x img_h` pixels while keeping tap coordinates in the
/// snapshot's native coordinate space (`PhysicalPx` on Android, `LogicalPt` on iOS).
#[must_use]
pub fn resolve_snapshot_pixel_scale(
    snapshot: &UiSnapshot,
    img_w: u32,
    img_h: u32,
) -> (f64, f64, CoordUnit) {
    let coord_unit = snapshot.coord_unit.unwrap_or(match snapshot.platform {
        Platform::Ios => CoordUnit::LogicalPt,
        Platform::Android => CoordUnit::PhysicalPx,
    });

    let explicit_scale = snapshot
        .scale_factor
        .filter(|s| s.is_finite() && *s > 0.0)
        .map(f64::from);

    if snapshot.screen_width > 0 && snapshot.screen_height > 0 && img_w > 0 && img_h > 0 {
        let same_orientation = (img_w > img_h) == (snapshot.screen_width > snapshot.screen_height)
            || img_w == img_h
            || snapshot.screen_width == snapshot.screen_height;
        if same_orientation {
            let sx = f64::from(img_w) / f64::from(snapshot.screen_width);
            let sy = f64::from(img_h) / f64::from(snapshot.screen_height);
            return (sx, sy, coord_unit);
        }
    }

    match coord_unit {
        CoordUnit::LogicalPt => {
            let sf = explicit_scale.unwrap_or(1.0);
            (sf, sf, CoordUnit::LogicalPt)
        }
        CoordUnit::PhysicalPx => (1.0, 1.0, CoordUnit::PhysicalPx),
    }
}

/// Projects a node's bounds into clamped pixel coordinates `[x0, y0, x1, y1)` on an oriented
/// screenshot of dimensions `img_w x img_h`.
#[must_use]
fn map_node_bounds_to_pixels(
    bounds: Rect,
    scale_x: f64,
    scale_y: f64,
    img_w: u32,
    img_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    if img_w == 0
        || img_h == 0
        || !scale_x.is_finite()
        || !scale_y.is_finite()
        || scale_x <= 0.0
        || scale_y <= 0.0
    {
        return None;
    }
    let max_x = f64::from(img_w);
    let max_y = f64::from(img_h);
    let x0 = (f64::from(bounds.left) * scale_x).round().clamp(0.0, max_x) as u32;
    let y0 = (f64::from(bounds.top) * scale_y).round().clamp(0.0, max_y) as u32;
    let x1 = (f64::from(bounds.right) * scale_x).round().clamp(0.0, max_x) as u32;
    let y1 = (f64::from(bounds.bottom) * scale_y).round().clamp(0.0, max_y) as u32;
    if x1 <= x0 || y1 <= y0 {
        return None;
    }
    Some((x0, y0, x1, y1))
}

/// Draws numbered Set-of-Mark `[1]..[N]` boxes and crisp bitmap badges onto a screenshot using
/// `1:1` pixel bounds (preserving Android behavior and backwards compatibility).
///
/// For iOS logical-point snapshots (`2.0x` iPad, `3.0x` iPhone), prefer
/// [`annotate_set_of_mark_for_snapshot`] or [`annotate_set_of_mark_scaled`] so boxes render at
/// physical Retina pixel coordinates while `SetOfMarkEntry.center_x` / `center_y` remain in
/// tap-ready logical points.
pub fn annotate_set_of_mark(
    raw_png: &[u8],
    nodes: &[UiNode],
    format: &str,
    quality: u8,
    max_dimension: u32,
    max_marks: usize,
) -> Result<AnnotatedScreen, VisionError> {
    annotate_set_of_mark_scaled(
        raw_png,
        nodes,
        1.0,
        1.0,
        CoordUnit::PhysicalPx,
        format,
        quality,
        max_dimension,
        max_marks,
    )
}

/// Draws numbered Set-of-Mark `[1]..[N]` boxes onto an EXIF-oriented screenshot by projecting
/// `nodes[*].bounds` with `(scale_x, scale_y)` into physical pixels, while preserving tap-ready
/// `SetOfMarkEntry.center_x` / `center_y` in the original `node.bounds` coordinate space.
#[allow(clippy::too_many_arguments)]
pub fn annotate_set_of_mark_scaled(
    raw_png: &[u8],
    nodes: &[UiNode],
    scale_x: f32,
    scale_y: f32,
    coord_unit: CoordUnit,
    format: &str,
    quality: u8,
    max_dimension: u32,
    max_marks: usize,
) -> Result<AnnotatedScreen, VisionError> {
    let img = decode_oriented_image(raw_png)?.into_rgba8();
    let sx = if scale_x.is_finite() && scale_x > 0.0 {
        f64::from(scale_x)
    } else {
        1.0
    };
    let sy = if scale_y.is_finite() && scale_y > 0.0 {
        f64::from(scale_y)
    } else {
        1.0
    };
    render_set_of_mark_rgba(
        img,
        nodes,
        sx,
        sy,
        coord_unit,
        format,
        quality,
        max_dimension,
        max_marks,
    )
}

/// Draws numbered Set-of-Mark `[1]..[N]` boxes onto an EXIF-oriented screenshot using `snapshot`
/// metadata to automatically map logical points (iOS `2.0x`/`3.0x` Retina) or physical pixels
/// (Android `1:1`) onto screenshot pixels while returning tap-ready centers in `snapshot`'s
/// native coordinate space.
pub fn annotate_set_of_mark_for_snapshot(
    raw_png: &[u8],
    snapshot: &UiSnapshot,
    format: &str,
    quality: u8,
    max_dimension: u32,
    max_marks: usize,
) -> Result<AnnotatedScreen, VisionError> {
    let img = decode_oriented_image(raw_png)?.into_rgba8();
    let (img_w, img_h) = img.dimensions();
    let (scale_x, scale_y, coord_unit) = resolve_snapshot_pixel_scale(snapshot, img_w, img_h);
    render_set_of_mark_rgba(
        img,
        &snapshot.nodes,
        scale_x,
        scale_y,
        coord_unit,
        format,
        quality,
        max_dimension,
        max_marks,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_set_of_mark_rgba(
    img: RgbaImage,
    nodes: &[UiNode],
    scale_x: f64,
    scale_y: f64,
    coord_unit: CoordUnit,
    format: &str,
    quality: u8,
    max_dimension: u32,
    max_marks: usize,
) -> Result<AnnotatedScreen, VisionError> {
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

    // Scale box outline slightly on Retina screenshots so borders stay crisp after downscaling.
    let stroke = (3.0 * scale_x.max(scale_y).clamp(1.0, 2.0)).round() as u32;

    for node in nodes.iter().filter(|n| n.is_interactive() && !n.bounds.is_empty()) {
        if marks.len() >= cap {
            break;
        }
        let Some((x0, y0, x1, y1)) =
            map_node_bounds_to_pixels(node.bounds, scale_x, scale_y, width, height)
        else {
            continue;
        };

        let mark_idx = marks.len() + 1;
        let color = palette[(mark_idx - 1) % palette.len()];

        draw_rect_outline(&mut rgba, width, height, x0, y0, x1, y1, stroke, color);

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

        // Always report tap-ready center coordinates in `node.bounds`' native space
        // (logical points on iOS, physical pixels on Android) to avoid 2x/3x tap overshoot.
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
        coord_unit,
        scale_factor: ((scale_x + scale_y) * 0.5) as f32,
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

/// Gemini vision tile dimension (`768×768` pixels = 258 tokens per tile).
pub const GEMINI_TILE_PX: u32 = 768;
/// Tokens charged per Gemini vision tile.
pub const GEMINI_TOKENS_PER_TILE: u32 = 258;
/// Padding (px) added around dirty bounding rects so surrounding labels remain crisp.
pub const DIRTY_CROP_PAD_PX: u32 = 24;

/// Token-budgeted VLM observation preset shared across `papz`, `papz-mobile`, and `papz-desktop`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationPreset {
    /// Whole screen downscaled to `<= 768 px` long edge (**1 Gemini tile = 258 tokens**).
    Overview,
    /// Balanced default: `<= 1280 px` long edge (**2 Gemini tiles = 516 tokens**).
    #[default]
    Agent,
    /// 1:1 native-resolution crop of changed 64×64 screen tiles (+ 24 px padding, ~**1 tile = 258 tok**).
    DirtyCrop,
    /// **GUI-Geass Dual-View**: `768 px overview` (258 tok) + `1:1 dirty_crop` (258 tok) = **516 tok**.
    Dual,
    /// Native 1:1 lossless WebP capture.
    Native,
}

impl ObservationPreset {
    /// Parses a preset string (`overview`, `agent`, `dirty_crop`, `dual`, `native`).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "overview" => Some(Self::Overview),
            "agent" => Some(Self::Agent),
            "dirty_crop" | "dirty-crop" | "dirty" => Some(Self::DirtyCrop),
            "dual" | "dual_view" | "gui_geass" => Some(Self::Dual),
            "native" | "full" => Some(Self::Native),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Agent => "agent",
            Self::DirtyCrop => "dirty_crop",
            Self::Dual => "dual",
            Self::Native => "native",
        }
    }
}

/// Single lossless WebP image inside an [`ObservationBundle`].
#[derive(Debug, Clone)]
pub struct ObservationImage {
    pub role: &'static str,
    pub image: EncodedImage,
    pub coord_hint: CoordScaleHint,
    pub est_gemini_tiles: u32,
    pub est_gemini_tokens: u32,
}

/// Complete token-budgeted observation bundle returned for `preset` captures.
#[derive(Debug, Clone)]
pub struct ObservationBundle {
    pub preset: ObservationPreset,
    pub unchanged: bool,
    pub surface_width: u32,
    pub surface_height: u32,
    pub total_est_gemini_tokens: u32,
    pub images: Vec<ObservationImage>,
    /// Upright RGBA8888 frame pixels retained by session state for next-frame smart-diff.
    pub upright_rgba: Vec<u8>,
}

/// Estimates Gemini vision tile count (`768×768` grid).
#[must_use]
pub fn estimate_gemini_tiles(width: u32, height: u32) -> u32 {
    if width == 0 || height == 0 {
        return 0;
    }
    if width <= 384 && height <= 384 {
        return 1;
    }
    width.div_ceil(GEMINI_TILE_PX) * height.div_ceil(GEMINI_TILE_PX)
}

/// Estimates Gemini vision token cost (`258 * tiles`).
#[must_use]
pub fn estimate_gemini_tokens(width: u32, height: u32) -> u32 {
    estimate_gemini_tiles(width, height) * GEMINI_TOKENS_PER_TILE
}

fn encode_rgba_lossless_webp(rgba: &RgbaImage) -> Result<EncodedImage, VisionError> {
    let mut buf = Cursor::new(Vec::with_capacity(((rgba.width() * rgba.height()) / 4).max(512) as usize));
    DynamicImage::ImageRgba8(rgba.clone())
        .write_to(&mut buf, ImageFormat::WebP)
        .map_err(|e| VisionError::Image(e.to_string()))?;
    let bytes = buf.into_inner();
    let dhash = analyze_image(&bytes).map(|a| a.dhash).unwrap_or_default();
    Ok(EncodedImage {
        bytes,
        width: rgba.width(),
        height: rgba.height(),
        mime_type: "image/webp",
        dhash,
    })
}

fn scale_rgba_to_max_edge(img: &RgbaImage, max_edge: u32) -> RgbaImage {
    let (w, h) = img.dimensions();
    let long = w.max(h);
    if long <= max_edge {
        return img.clone();
    }
    let ratio = f64::from(max_edge) / f64::from(long);
    let nw = ((f64::from(w) * ratio).round() as u32).max(1);
    let nh = ((f64::from(h) * ratio).round() as u32).max(1);
    image::imageops::resize(img, nw, nh, image::imageops::FilterType::Triangle)
}

/// Computes the union bounding box of changed 64×64 tiles between two equal-sized RGBA frames.
/// Returns `Ok(None)` when the two frames are pixel-identical (`UNCHANGED`).
fn diff_rgba_dirty_region(
    prev: &[u8],
    curr: &[u8],
    w: u32,
    h: u32,
) -> Option<CropRegion> {
    let expected = (w as usize) * (h as usize) * 4;
    if prev.len() != expected || curr.len() != expected {
        return Some(CropRegion {
            x: 0,
            y: 0,
            width: w,
            height: h,
        });
    }
    let stride = (w as usize) * 4;
    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    let mut changed = false;

    for ty in (0..h).step_by(64) {
        let th = (h - ty).min(64);
        for tx in (0..w).step_by(64) {
            let tw = (w - tx).min(64);
            let row_bytes = (tw as usize) * 4;
            let mut tile_dirty = false;
            for row in 0..th {
                let off = ((ty + row) as usize) * stride + (tx as usize) * 4;
                if prev[off..off + row_bytes] != curr[off..off + row_bytes] {
                    tile_dirty = true;
                    break;
                }
            }
            if tile_dirty {
                changed = true;
                min_x = min_x.min(tx);
                min_y = min_y.min(ty);
                max_x = max_x.max(tx + tw);
                max_y = max_y.max(ty + th);
            }
        }
    }

    if !changed {
        return None;
    }
    let x0 = min_x.saturating_sub(DIRTY_CROP_PAD_PX);
    let y0 = min_y.saturating_sub(DIRTY_CROP_PAD_PX);
    let x1 = max_x.saturating_add(DIRTY_CROP_PAD_PX).min(w);
    let y1 = max_y.saturating_add(DIRTY_CROP_PAD_PX).min(h);
    Some(CropRegion {
        x: x0,
        y: y0,
        width: x1.saturating_sub(x0),
        height: y1.saturating_sub(y0),
    })
}

/// Builds a token-budgeted lossless WebP [`ObservationBundle`] from raw device PNG/WebP bytes,
/// optionally comparing against `prev_frame` (`(width, height, rgba)`) to short-circuit identical
/// frames (`unchanged: true`, 0 tokens) and extract exact 1:1 `dirty_crop` / GUI-Geass `dual` ROIs.
pub fn build_observation_bundle(
    raw_bytes: &[u8],
    prev_frame: Option<(u32, u32, &[u8])>,
    preset: ObservationPreset,
) -> Result<ObservationBundle, VisionError> {
    let rgba = decode_oriented_image(raw_bytes)?.into_rgba8();
    let (w, h) = rgba.dimensions();
    let curr_slice = rgba.as_raw();

    // 1. Smart-diff against prior frame: short-circuit zero tokens when pixels are identical.
    let dirty_region = if let Some((pw, ph, prev_rgba)) = prev_frame {
        if pw == w && ph == h {
            match diff_rgba_dirty_region(prev_rgba, curr_slice, w, h) {
                None => {
                    return Ok(ObservationBundle {
                        preset,
                        unchanged: true,
                        surface_width: w,
                        surface_height: h,
                        total_est_gemini_tokens: 0,
                        images: Vec::new(),
                        upright_rgba: curr_slice.to_vec(),
                    });
                }
                Some(region) => Some(region),
            }
        } else {
            None
        }
    } else {
        None
    };

    // 2. Encode tile-aligned lossless WebP image(s) for the selected preset.
    let encode_scaled = |role: &'static str, max_edge: u32| -> Result<ObservationImage, VisionError> {
        let scaled = scale_rgba_to_max_edge(&rgba, max_edge);
        let img = encode_rgba_lossless_webp(&scaled)?;
        let tiles = estimate_gemini_tiles(img.width, img.height);
        let hint = compute_coord_scale_hint(w, h, img.width, img.height, None);
        Ok(ObservationImage {
            role,
            image: img,
            coord_hint: hint,
            est_gemini_tiles: tiles,
            est_gemini_tokens: tiles * GEMINI_TOKENS_PER_TILE,
        })
    };

    let encode_crop = |region: CropRegion| -> Result<ObservationImage, VisionError> {
        let cropped = image::imageops::crop_imm(&rgba, region.x, region.y, region.width, region.height).to_image();
        let scaled = scale_rgba_to_max_edge(&cropped, GEMINI_TILE_PX);
        let img = encode_rgba_lossless_webp(&scaled)?;
        let tiles = estimate_gemini_tiles(img.width, img.height);
        let hint = compute_coord_scale_hint(w, h, img.width, img.height, Some(region));
        Ok(ObservationImage {
            role: "dirty_crop",
            image: img,
            coord_hint: hint,
            est_gemini_tiles: tiles,
            est_gemini_tokens: tiles * GEMINI_TOKENS_PER_TILE,
        })
    };

    let mut images = Vec::new();
    match preset {
        ObservationPreset::Overview => images.push(encode_scaled("overview", GEMINI_TILE_PX)?),
        ObservationPreset::Agent => images.push(encode_scaled("agent", 1280)?),
        ObservationPreset::Native => images.push(encode_scaled("native", u32::MAX)?),
        ObservationPreset::DirtyCrop => {
            if let Some(reg) = dirty_region {
                images.push(encode_crop(reg)?);
            } else {
                images.push(encode_scaled("agent_fallback", 1280)?);
            }
        }
        ObservationPreset::Dual => {
            images.push(encode_scaled("overview", GEMINI_TILE_PX)?);
            if let Some(reg) = dirty_region {
                images.push(encode_crop(reg)?);
            }
        }
    }

    let total_est_gemini_tokens = images.iter().map(|i| i.est_gemini_tokens).sum();
    Ok(ObservationBundle {
        preset,
        unchanged: false,
        surface_width: w,
        surface_height: h,
        total_est_gemini_tokens,
        images,
        upright_rgba: curr_slice.to_vec(),
    })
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

        let (diff2, strip) = compare_and_build_diff_strip(&png, &som.image.bytes).expect("strip");
        assert_eq!(diff2.changed_blocks, diff.changed_blocks);
        assert!(strip.starts_with(b"\x89PNG\r\n\x1a\n"));
    }

    #[test]
    fn crop_png_bytes_clamps_bounds_and_rejects_empty_regions() {
        let png = solid_png(200, 400, [10, 20, 30, 255]);

        // Partially out-of-bounds rect clamps cleanly.
        let (cropped_bytes, region) =
            crop_png_bytes(&png, Rect::new(-20, 100, 120, 500)).expect("clamped crop");
        assert_eq!(
            region,
            CropRegion {
                x: 0,
                y: 100,
                width: 120,
                height: 300
            }
        );
        let decoded = image::load_from_memory(&cropped_bytes).unwrap();
        assert_eq!(decoded.width(), 120);
        assert_eq!(decoded.height(), 300);

        // Zero-area and completely off-screen rects fail cleanly.
        assert!(matches!(
            crop_png_bytes(&png, Rect::new(50, 50, 50, 100)),
            Err(VisionError::InvalidCropRegion(_))
        ));
        assert!(matches!(
            crop_png_bytes(&png, Rect::new(300, 500, 400, 600)),
            Err(VisionError::InvalidCropRegion(_))
        ));
    }

    #[test]
    fn crop_and_prepare_screenshot_computes_exact_coord_scale_hint() {
        let png = solid_png(200, 400, [120, 130, 140, 255]);

        // Uncropped 1:1.
        let (img_1x, hint_1x) =
            crop_and_prepare_screenshot(&png, None, "png", 90, 0).expect("1:1");
        assert_eq!(img_1x.width, 200);
        assert_eq!(img_1x.height, 400);
        assert!(hint_1x.format_one_line().contains("1:1"));

        // Uncropped 2x downscale.
        let (img_half, hint_half) =
            crop_and_prepare_screenshot(&png, None, "webp", 80, 200).expect("downscale");
        assert_eq!(img_half.width, 100);
        assert_eq!(img_half.height, 200);
        assert_eq!(hint_half.to_device_coords(50.0, 100.0), (100, 200));
        let line_half = hint_half.format_one_line();
        assert!(line_half.contains("image=100x200"));
        assert!(line_half.contains("device=200x400"));
        assert!(line_half.contains("2.000"));

        // Cropped + 2x downscale.
        let (img_crop, hint_crop) = crop_and_prepare_screenshot(
            &png,
            Some(Rect::new(40, 80, 160, 320)),
            "webp",
            80,
            120,
        )
        .expect("cropped downscale");
        assert_eq!(img_crop.width, 60);
        assert_eq!(img_crop.height, 120);
        assert_eq!(hint_crop.crop_x, 40);
        assert_eq!(hint_crop.crop_y, 80);
        assert_eq!(hint_crop.to_device_coords(30.0, 60.0), (100, 200));
        let line_crop = hint_crop.format_one_line();
        assert!(line_crop.contains("crop=(40,80)"));
        assert!(line_crop.contains("device_x=40+round(x*2.000)"));
    }

    fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in chunk_type.iter().chain(data.iter()) {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn exif_orientation_payload(orientation: u16) -> Vec<u8> {
        let mut payload = Vec::with_capacity(26);
        payload.extend_from_slice(b"MM\x00\x2A\x00\x00\x00\x08");
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&0x0112u16.to_be_bytes());
        payload.extend_from_slice(&3u16.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&orientation.to_be_bytes());
        payload.extend_from_slice(&0u16.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload
    }

    fn inject_png_exif_chunk(png: &[u8], orientation: u16, after_idat: bool) -> Vec<u8> {
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png.len() >= 45);
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");

        let data = exif_orientation_payload(orientation);
        let mut chunk = Vec::with_capacity(12 + data.len());
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(b"eXIf");
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(&png_crc32(b"eXIf", &data).to_be_bytes());

        // Offset 33 = 8-byte PNG signature + 25-byte IHDR chunk; `len - 12` = right before IEND.
        let insert_at = if after_idat { png.len() - 12 } else { 33 };
        let mut out = Vec::with_capacity(png.len() + chunk.len());
        out.extend_from_slice(&png[..insert_at]);
        out.extend_from_slice(&chunk);
        out.extend_from_slice(&png[insert_at..]);
        out
    }

    fn bottom_right_red_png(w: u32, h: u32, orientation: u16, after_idat: bool) -> Vec<u8> {
        let mut img = RgbaImage::from_pixel(w, h, image::Rgba([255, 255, 255, 255]));
        // Paint bottom-right quadrant pure red in raw buffer; under Orientation=3 (180°),
        // upright coordinates place this red block at the top-left quadrant.
        for y in (h / 2)..h {
            for x in (w / 2)..w {
                img.put_pixel(x, y, image::Rgba([255, 0, 0, 255]));
            }
        }
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Png).unwrap();
        inject_png_exif_chunk(&buf.into_inner(), orientation, after_idat)
    }

    #[test]
    fn exif_orientation_180_normalizes_decode_crop_and_set_of_mark() {
        for after_idat in [false, true] {
            let png = bottom_right_red_png(40, 20, 3, after_idat);

            // 1. Direct oriented decode moves raw bottom-right red block to upright top-left.
            let decoded = decode_oriented_image(&png)
                .expect("decode oriented PNG")
                .into_rgba8();
            assert_eq!(decoded.dimensions(), (40, 20));
            assert_eq!(decoded.get_pixel(0, 0).0, [255, 0, 0, 255]);
            assert_eq!(decoded.get_pixel(39, 19).0, [255, 255, 255, 255]);

            // 2. Cropping upright top-left captures the red pixels (not white raw top-left).
            let (cropped_bytes, region) =
                crop_png_bytes(&png, Rect::new(0, 0, 20, 10)).expect("crop oriented PNG");
            assert_eq!(
                region,
                CropRegion {
                    x: 0,
                    y: 0,
                    width: 20,
                    height: 10
                }
            );
            let cropped = image::load_from_memory(&cropped_bytes)
                .expect("decode cropped PNG")
                .into_rgba8();
            assert_eq!(cropped.get_pixel(2, 2).0, [255, 0, 0, 255]);

            // 3. Set-of-Mark draws the box onto the upright coordinate frame (bottom-right) while
            // preserving the rotated red quadrant in the upright top-left.
            let node = UiNode {
                ref_id: "e1".to_string(),
                role: "button".to_string(),
                label: "Action".to_string(),
                content_desc: String::new(),
                resource_id: "btn_action".to_string(),
                class_name: "UIButton".to_string(),
                package: "com.example.ios".to_string(),
                bounds: Rect::new(22, 12, 38, 19),
                depth: 1,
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
            let som = annotate_set_of_mark(&png, &[node], "png", 95, 0, 10)
                .expect("annotate oriented PNG");
            assert_eq!(som.marks.len(), 1);
            let annotated = image::load_from_memory(&som.image.bytes)
                .expect("decode annotated PNG")
                .into_rgba8();
            assert_eq!(annotated.dimensions(), (40, 20));
            assert_eq!(annotated.get_pixel(0, 0).0, [255, 0, 0, 255]);
            // First palette color [239, 68, 68, 255] drawn on bottom-right upright box border.
            assert_eq!(annotated.get_pixel(22, 12).0, [239, 68, 68, 255]);
        }
    }

    #[test]
    fn exif_orientation_90_swaps_coord_scale_hint_dimensions() {
        let png = bottom_right_red_png(40, 20, 6, true);
        let (encoded, hint) =
            crop_and_prepare_screenshot(&png, None, "png", 95, 0).expect("oriented 90 shot");
        assert_eq!(encoded.width, 20);
        assert_eq!(encoded.height, 40);
        assert_eq!(hint.orig_width, 20);
        assert_eq!(hint.orig_height, 40);
        assert_eq!(hint.to_device_coords(10.0, 20.0), (10, 20));
    }

    fn make_button_node(ref_id: &str, label: &str, bounds: Rect, class_name: &str) -> UiNode {
        UiNode {
            ref_id: ref_id.to_string(),
            role: "button".to_string(),
            label: label.to_string(),
            content_desc: String::new(),
            resource_id: format!("btn_{ref_id}"),
            class_name: class_name.to_string(),
            package: "com.example.app".to_string(),
            bounds,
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
        }
    }

    #[test]
    fn set_of_mark_android_1080x2400_preserves_1_to_1_pixels() {
        let png = solid_png(1080, 2400, [240, 240, 240, 255]);
        let btn = make_button_node(
            "e1",
            "Continue",
            Rect::new(100, 1800, 980, 1944),
            "android.widget.Button",
        );
        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.app".to_string()),
            screen_width: 1080,
            screen_height: 2400,
            total_raw_nodes: 1,
            nodes: vec![btn],
            display_id: None,
            scale_factor: Some(2.625),
            coord_unit: Some(CoordUnit::PhysicalPx),
            blocking_dialog: None,
            keyboard_visible: false,
        };

        let som = annotate_set_of_mark_for_snapshot(&png, &snap, "png", 95, 0, 20)
            .expect("android 1:1 annotate");
        assert_eq!(som.coord_unit, CoordUnit::PhysicalPx);
        assert!((som.scale_factor - 1.0).abs() < 1e-4);
        assert_eq!(som.marks.len(), 1);
        assert_eq!(som.marks[0].center_x, 540);
        assert_eq!(som.marks[0].center_y, 1872);

        let annotated = image::load_from_memory(&som.image.bytes)
            .expect("decode android annotated")
            .into_rgba8();
        assert_eq!(annotated.dimensions(), (1080, 2400));
        // Box border drawn at exact 1:1 Android pixel coordinates [100, 1800..980, 1944].
        assert_eq!(annotated.get_pixel(100, 1800).0, [239, 68, 68, 255]);
        assert_eq!(annotated.get_pixel(979, 1943).0, [239, 68, 68, 255]);
        // Interior remains untouched background.
        assert_eq!(annotated.get_pixel(540, 1872).0, [240, 240, 240, 255]);
    }

    #[test]
    fn set_of_mark_ipad_2x_scales_boxes_to_pixels_and_keeps_logical_centers() {
        // iPad 768x1024 logical points on 1536x2048 physical pixels (2.0x Retina).
        let png = solid_png(1536, 2048, [245, 245, 245, 255]);
        let btn = make_button_node(
            "e1",
            "Settings",
            Rect::new(200, 400, 320, 444),
            "XCUIElementTypeButton",
        );
        let snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.example.ipad".to_string()),
            screen_width: 768,
            screen_height: 1024,
            total_raw_nodes: 1,
            nodes: vec![btn],
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: Some(CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
        };

        let som = annotate_set_of_mark_for_snapshot(&png, &snap, "png", 95, 0, 20)
            .expect("ipad 2x annotate");
        assert_eq!(som.coord_unit, CoordUnit::LogicalPt);
        assert!((som.scale_factor - 2.0).abs() < 1e-4);
        assert_eq!(som.marks.len(), 1);
        // Tap-ready center MUST remain in logical points (260, 422), NOT 2x physical (520, 844)!
        assert_eq!(som.marks[0].center_x, 260);
        assert_eq!(som.marks[0].center_y, 422);

        let annotated = image::load_from_memory(&som.image.bytes)
            .expect("decode ipad annotated")
            .into_rgba8();
        assert_eq!(annotated.dimensions(), (1536, 2048));
        // Box border drawn at 2.0x physical pixels: [400, 800..640, 888].
        assert_eq!(annotated.get_pixel(400, 800).0, [239, 68, 68, 255]);
        assert_eq!(annotated.get_pixel(639, 887).0, [239, 68, 68, 255]);
        // Unscaled logical coordinate (200, 400) must remain untouched background.
        assert_eq!(annotated.get_pixel(200, 400).0, [245, 245, 245, 255]);
    }

    #[test]
    fn set_of_mark_ipad_2x_exif_orientation_3_upside_down_maps_upright_and_logical_centers() {
        // Upside-down iPad (EXIF Orientation=3, post-IDAT eXIf like Apple ImageIO):
        // raw bottom-right red quadrant rotates 180° into upright top-left (0..768, 0..1024).
        let png = bottom_right_red_png(1536, 2048, 3, true);
        let btn = make_button_node(
            "e1",
            "Confirm",
            Rect::new(420, 620, 560, 664),
            "XCUIElementTypeButton",
        );
        let snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.example.ipad".to_string()),
            screen_width: 768,
            screen_height: 1024,
            total_raw_nodes: 1,
            nodes: vec![btn],
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: Some(CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
        };

        let som = annotate_set_of_mark_for_snapshot(&png, &snap, "png", 95, 0, 20)
            .expect("ipad 2x exif3 annotate");
        assert_eq!(som.coord_unit, CoordUnit::LogicalPt);
        assert!((som.scale_factor - 2.0).abs() < 1e-4);
        assert_eq!(som.marks.len(), 1);
        // Logical center stays (490, 642), never doubled to (980, 1284).
        assert_eq!(som.marks[0].center_x, 490);
        assert_eq!(som.marks[0].center_y, 642);

        let annotated = image::load_from_memory(&som.image.bytes)
            .expect("decode ipad exif3 annotated")
            .into_rgba8();
        assert_eq!(annotated.dimensions(), (1536, 2048));
        // Upright top-left preserves rotated red quadrant; upright bottom-right has 2x overlay box.
        assert_eq!(annotated.get_pixel(10, 10).0, [255, 0, 0, 255]);
        // Logical [420, 620..560, 664] * 2.0 -> physical [840, 1240..1120, 1328].
        assert_eq!(annotated.get_pixel(840, 1240).0, [239, 68, 68, 255]);
        assert_eq!(annotated.get_pixel(1119, 1327).0, [239, 68, 68, 255]);
        // Unscaled logical coordinate (420, 620) lies in the upright top-left red quadrant (untouched).
        assert_eq!(annotated.get_pixel(420, 620).0, [255, 0, 0, 255]);
    }

    #[test]
    fn set_of_mark_iphone_pro_3x_scales_boxes_to_pixels_and_keeps_logical_centers() {
        // iPhone Pro 393x852 logical points on 1179x2556 physical pixels (3.0x Retina).
        let png = solid_png(1179, 2556, [250, 250, 250, 255]);
        let btn = make_button_node(
            "e1",
            "Pay Now",
            Rect::new(40, 700, 353, 748),
            "XCUIElementTypeButton",
        );
        let snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.example.iphone".to_string()),
            screen_width: 393,
            screen_height: 852,
            total_raw_nodes: 1,
            nodes: vec![btn],
            display_id: None,
            scale_factor: Some(3.0),
            coord_unit: Some(CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
        };

        let som = annotate_set_of_mark_for_snapshot(&png, &snap, "png", 95, 0, 20)
            .expect("iphone 3x annotate");
        assert_eq!(som.coord_unit, CoordUnit::LogicalPt);
        assert!((som.scale_factor - 3.0).abs() < 1e-4);
        assert_eq!(som.marks.len(), 1);
        // Tap-ready center MUST remain in logical points (196, 724), NOT 3x physical (588, 2172)!
        assert_eq!(som.marks[0].center_x, 196);
        assert_eq!(som.marks[0].center_y, 724);

        let annotated = image::load_from_memory(&som.image.bytes)
            .expect("decode iphone annotated")
            .into_rgba8();
        assert_eq!(annotated.dimensions(), (1179, 2556));
        // Logical [40, 700..353, 748] * 3.0 -> physical [120, 2100..1059, 2244].
        assert_eq!(annotated.get_pixel(120, 2100).0, [239, 68, 68, 255]);
        assert_eq!(annotated.get_pixel(1058, 2243).0, [239, 68, 68, 255]);
        // Unscaled logical coordinate (40, 700) must remain untouched background.
        assert_eq!(annotated.get_pixel(40, 700).0, [250, 250, 250, 255]);
    }

    #[test]
    fn observation_bundle_smart_diff_unchanged_and_gui_geass_dual_view() {
        let frame1 = solid_png(1080, 2400, [24, 24, 27, 255]);
        let b1 = build_observation_bundle(&frame1, None, ObservationPreset::Overview)
            .expect("overview bundle");
        assert!(!b1.unchanged);
        assert_eq!(b1.images.len(), 1);
        assert_eq!(b1.images[0].est_gemini_tokens, 258);
        assert!(b1.images[0].image.bytes.starts_with(b"RIFF"));

        // Identical frame short-circuits to 0 vision tokens.
        let b_same = build_observation_bundle(
            &frame1,
            Some((b1.surface_width, b1.surface_height, &b1.upright_rgba)),
            ObservationPreset::Dual,
        )
        .expect("unchanged bundle");
        assert!(b_same.unchanged);
        assert_eq!(b_same.total_est_gemini_tokens, 0);
        assert!(b_same.images.is_empty());

        // Mutate a toast/banner region and verify GUI-Geass dual view = overview (258) + dirty_crop (258) = 516 tok.
        let mut img2 = image::load_from_memory(&frame1).unwrap().into_rgba8();
        for y in 1800..1920 {
            for x in 120..420 {
                img2.put_pixel(x, y, image::Rgba([239, 68, 68, 255]));
            }
        }
        let mut png2 = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img2)
            .write_to(&mut png2, ImageFormat::Png)
            .unwrap();
        let b_dual = build_observation_bundle(
            png2.get_ref(),
            Some((b1.surface_width, b1.surface_height, &b1.upright_rgba)),
            ObservationPreset::Dual,
        )
        .expect("dual bundle");
        assert!(!b_dual.unchanged);
        assert_eq!(b_dual.images.len(), 2);
        assert_eq!(b_dual.images[0].role, "overview");
        assert_eq!(b_dual.images[0].est_gemini_tokens, 258);
        assert_eq!(b_dual.images[1].role, "dirty_crop");
        assert_eq!(b_dual.images[1].est_gemini_tokens, 258);
        assert_eq!(b_dual.total_est_gemini_tokens, 516);
    }
}
