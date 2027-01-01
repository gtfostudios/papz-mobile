//! Mobile UI & accessibility auditor (Material Design 48dp touch targets, unlabeled controls,
//! clipped/off-screen bounds, overlapping interactive hit areas, Jetpack Compose semantics
//! checks, and optional WCAG 2.1 pixel contrast auditing backed by `piccy::diff::wcag_*`).

use std::collections::HashMap;

use image::RgbaImage;
use papz_mobile_core::{Platform, Rect, UiNode, UiSnapshot};
pub use piccy::diff::{
    wcag_contrast_ratio, wcag_passes_aa, wcag_passes_aaa, wcag_relative_luminance,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Error,
    Warn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub severity: AuditSeverity,
    pub rule: String,
    pub ref_id: String,
    pub detail: String,
}

/// Measured WCAG 2.1 text-vs-background contrast result for a single visible text-bearing node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WcagContrastResult {
    pub ref_id: String,
    pub label: String,
    pub fg_rgb: [u8; 3],
    pub bg_rgb: [u8; 3],
    pub contrast_ratio: f64,
    pub large_text: bool,
    pub passes_aa: bool,
    pub passes_aaa: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobileAuditReport {
    pub density_dpi: u32,
    pub interactive_nodes: usize,
    pub errors: usize,
    pub warnings: usize,
    pub findings: Vec<AuditFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wcag_checks: Vec<WcagContrastResult>,
}

/// Backwards-compatible alias for callers expecting `AuditReport`.
pub type AuditReport = MobileAuditReport;

/// Runs fast deterministic mobile layout and accessibility checks against a `UiSnapshot`.
#[must_use]
pub fn audit_mobile_ui(snapshot: &UiSnapshot, density_dpi: u32) -> MobileAuditReport {
    audit_mobile_ui_with_screenshot(snapshot, density_dpi, None, 0, 0, false)
}

/// Runs layout/a11y checks plus optional WCAG 2.1 pixel-level contrast auditing against a
/// PNG/WebP screenshot, inferring density DPI from `snapshot.scale_factor` (fallback `420`).
#[must_use]
pub fn audit_snapshot_with_screenshot(
    snapshot: &UiSnapshot,
    screenshot_bytes: Option<&[u8]>,
    screen_width: u32,
    screen_height: u32,
    include_wcag: bool,
) -> AuditReport {
    let inferred_dpi = snapshot
        .scale_factor
        .filter(|s| s.is_finite() && *s > 0.0)
        .map(|s| (s * 160.0).round().clamp(120.0, 640.0) as u32)
        .unwrap_or(420);
    audit_mobile_ui_with_screenshot(
        snapshot,
        inferred_dpi,
        screenshot_bytes,
        screen_width,
        screen_height,
        include_wcag,
    )
}

/// Runs layout/a11y checks plus optional WCAG 2.1 pixel-level contrast auditing with explicit DPI.
#[must_use]
pub fn audit_mobile_ui_with_screenshot(
    snapshot: &UiSnapshot,
    density_dpi: u32,
    screenshot_bytes: Option<&[u8]>,
    screen_width: u32,
    screen_height: u32,
    include_wcag: bool,
) -> MobileAuditReport {
    let dpi = if density_dpi == 0 { 420 } else { density_dpi };
    let mut findings = Vec::new();
    let interactive: Vec<_> = snapshot
        .nodes
        .iter()
        .filter(|n| n.is_interactive() && !n.bounds.is_empty())
        .collect();

    // 1. Structural & touch-target accessibility checks on interactive nodes.
    for node in &interactive {
        // Touch target minimum size (Material 3 / WCAG 2.5.8: 48dp recommended, <36dp error).
        if node.clickable || node.checkable {
            let (w_dp, h_dp) = node.bounds.dp_size(dpi);
            if w_dp < 36.0 || h_dp < 36.0 {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    rule: "tap-target-too-small".to_string(),
                    ref_id: node.ref_id.clone(),
                    detail: format!(
                        "{} {:?} is {:.1}x{:.1}dp (minimum 48x48dp, critical <36dp)",
                        node.role, node.label, w_dp, h_dp
                    ),
                });
            } else if w_dp < 48.0 || h_dp < 48.0 {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Warn,
                    rule: "tap-target-below-48dp".to_string(),
                    ref_id: node.ref_id.clone(),
                    detail: format!(
                        "{} {:?} is {:.1}x{:.1}dp (recommended >=48x48dp)",
                        node.role, node.label, w_dp, h_dp
                    ),
                });
            }
        }

        // Unlabeled interactive control (hurts TalkBack / VoiceOver and AI grounding).
        // Skip leaf switches/checkboxes nested inside a labeled clickable row container
        // (standard Android Preference / Compose toggleable row semantics).
        let enclosed_by_labeled_row = node.checkable
            && !node.clickable
            && snapshot.nodes.iter().any(|p| {
                p.depth < node.depth
                    && p.clickable
                    && !p.scrollable
                    && !p.label.is_empty()
                    && p.bounds.left <= node.bounds.left
                    && p.bounds.top <= node.bounds.top
                    && p.bounds.right >= node.bounds.right
                    && p.bounds.bottom >= node.bounds.bottom
            });
        if (node.clickable || node.editable || node.checkable)
            && !node.scrollable
            && !enclosed_by_labeled_row
            && node.label.is_empty()
            && node.content_desc.is_empty()
        {
            findings.push(AuditFinding {
                severity: AuditSeverity::Warn,
                rule: "missing-a11y-label".to_string(),
                ref_id: node.ref_id.clone(),
                detail: format!(
                    "interactive {} (id={:?}) has no visible text or contentDescription",
                    node.role, node.resource_id
                ),
            });
        }

        // Clipped / off-screen interactive control.
        let view_w = if screen_width > 0 {
            screen_width
        } else {
            snapshot.screen_width
        };
        let view_h = if screen_height > 0 {
            screen_height
        } else {
            snapshot.screen_height
        };
        if view_w > 0 && view_h > 0 {
            let sw = view_w as i32;
            let sh = view_h as i32;
            if node.bounds.left < 0
                || node.bounds.top < 0
                || node.bounds.right > sw
                || node.bounds.bottom > sh
            {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Warn,
                    rule: "clipped-bounds".to_string(),
                    ref_id: node.ref_id.clone(),
                    detail: format!(
                        "{} extends outside {}x{} viewport: [{},{}..{},{}]",
                        node.role,
                        sw,
                        sh,
                        node.bounds.left,
                        node.bounds.top,
                        node.bounds.right,
                        node.bounds.bottom
                    ),
                });
            }
        }
    }

    // 2. Heavily overlapping peer interactive controls (likely z-order/layout bug).
    for i in 0..interactive.len() {
        for j in (i + 1)..interactive.len() {
            let a = interactive[i];
            let b = interactive[j];
            // Skip nested parent/child containers (only flag peers at similar tree depth).
            if a.depth != b.depth || a.scrollable || b.scrollable {
                continue;
            }
            let iou = a.bounds.iou(&b.bounds);
            if iou > 0.45 {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Warn,
                    rule: "overlapping-targets".to_string(),
                    ref_id: format!("{}+{}", a.ref_id, b.ref_id),
                    detail: format!(
                        "{} and {} overlap heavily (IoU={:.2})",
                        a.ref_id, b.ref_id, iou
                    ),
                });
            }
        }
    }

    // 3. Jetpack Compose semantics & accessibility checks.
    run_compose_audit(snapshot, &interactive, &mut findings);

    // 4. Optional WCAG 2.1 contrast audit against decoded PNG/WebP screenshot pixels.
    let mut wcag_checks = Vec::new();
    if include_wcag {
        if let Some(bytes) = screenshot_bytes {
            if let Ok(decoded) = image::load_from_memory(bytes) {
                let rgba = decoded.to_rgba8();
                run_wcag_contrast_audit(
                    snapshot,
                    &rgba,
                    screen_width,
                    screen_height,
                    dpi,
                    &mut wcag_checks,
                    &mut findings,
                );
            }
        }
    }

    let errors = findings
        .iter()
        .filter(|f| f.severity == AuditSeverity::Error)
        .count();
    let warnings = findings.len() - errors;

    MobileAuditReport {
        density_dpi: dpi,
        interactive_nodes: interactive.len(),
        errors,
        warnings,
        findings,
        wcag_checks,
    }
}

fn is_explicit_compose_class(class_name: &str) -> bool {
    class_name.contains("androidx.compose.") || class_name.contains("ComposeView")
}

/// Detects whether `snapshot` represents a Jetpack Compose hierarchy.
///
/// Checks both explicit Compose classes (`androidx.compose.*` / `ComposeView`) and pruned
/// Android Compose semantics trees where `parse_android_ui_xml` stripped unlabeled `ComposeView`
/// wrappers, leaving interactive `android.view.View` semantics nodes.
fn is_compose_hierarchy(snapshot: &UiSnapshot) -> bool {
    if snapshot
        .nodes
        .iter()
        .any(|n| is_explicit_compose_class(&n.class_name))
    {
        return true;
    }

    if snapshot.platform != Platform::Android {
        return false;
    }

    let has_classic_widget_containers = snapshot.nodes.iter().any(|n| {
        matches!(
            n.class_name.as_str(),
            "android.widget.LinearLayout"
                | "android.widget.RelativeLayout"
                | "android.widget.FrameLayout"
                | "androidx.constraintlayout.widget.ConstraintLayout"
                | "androidx.recyclerview.widget.RecyclerView"
        )
    });
    let compose_view_interactive = snapshot
        .nodes
        .iter()
        .filter(|n| {
            n.package != "com.android.systemui"
                && n.class_name == "android.view.View"
                && (n.clickable || n.checkable || n.scrollable)
        })
        .count();

    compose_view_interactive >= 2
        || (compose_view_interactive >= 1 && !has_classic_widget_containers)
}

fn bounds_overlap(a: &Rect, b: &Rect) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let x_overlap = a.right.min(b.right) - a.left.max(b.left);
    let y_overlap = a.bottom.min(b.bottom) - a.top.max(b.top);
    x_overlap > 0 && y_overlap > 0
}

fn run_compose_audit(
    snapshot: &UiSnapshot,
    interactive: &[&UiNode],
    findings: &mut Vec<AuditFinding>,
) {
    if !is_compose_hierarchy(snapshot) {
        return;
    }

    // 1. compose_missing_test_tags: >=3 interactive (clickable/editable) nodes with zero resource_id.
    let compose_interactive: Vec<&UiNode> = interactive
        .iter()
        .copied()
        .filter(|n| (n.clickable || n.editable) && n.package != "com.android.systemui")
        .collect();
    if compose_interactive.len() >= 3
        && compose_interactive
            .iter()
            .all(|n| n.resource_id.trim().is_empty())
    {
        findings.push(AuditFinding {
            severity: AuditSeverity::Warn,
            rule: "compose_missing_test_tags".to_string(),
            ref_id: "screen".to_string(),
            detail: format!(
                "Compose screen has {} interactive nodes and none expose resource_id/testTag; add Modifier.semantics {{ testTagsAsResourceId = true }} on the root container and Modifier.testTag(...) on controls for deterministic AI QA",
                compose_interactive.len()
            ),
        });
    }

    // 2. compose_unmerged_touch_target: clickable Compose container with overlapping immediate
    //    clickable children (unmerged icon+label causing duplicate TalkBack focus stops).
    for (idx, parent) in snapshot.nodes.iter().enumerate() {
        if !parent.enabled
            || !parent.clickable
            || parent.scrollable
            || parent.editable
            || parent.bounds.is_empty()
            || parent.package == "com.android.systemui"
        {
            continue;
        }

        let mut overlapping_children: Vec<&str> = Vec::new();
        let mut skip_below_depth: Option<u16> = None;
        for child in snapshot.nodes.iter().skip(idx + 1) {
            if child.depth <= parent.depth {
                break;
            }
            if let Some(d) = skip_below_depth {
                if child.depth > d {
                    continue;
                }
                skip_below_depth = None;
            }
            if child.enabled && child.clickable && !child.scrollable && !child.bounds.is_empty() {
                if bounds_overlap(&parent.bounds, &child.bounds) {
                    overlapping_children.push(child.ref_id.as_str());
                }
                skip_below_depth = Some(child.depth);
            }
        }

        if !overlapping_children.is_empty() {
            findings.push(AuditFinding {
                severity: AuditSeverity::Warn,
                rule: "compose_unmerged_touch_target".to_string(),
                ref_id: parent.ref_id.clone(),
                detail: format!(
                    "clickable Compose container {} (id={:?}) has {} overlapping immediate clickable child(ren) [{}]; merge icon+label into a single touch target with Modifier.semantics(mergeDescendants = true) and remove redundant child clickable modifiers to avoid duplicate TalkBack focus stops",
                    parent.ref_id,
                    parent.resource_id,
                    overlapping_children.len(),
                    overlapping_children.join(", ")
                ),
            });
        }
    }

    // 3. compose_missing_content_desc: clickable Compose nodes with empty text and content_desc.
    for node in interactive {
        if node.clickable
            && !node.scrollable
            && !node.editable
            && node.package != "com.android.systemui"
            && node.label.is_empty()
            && node.content_desc.is_empty()
        {
            findings.push(AuditFinding {
                severity: AuditSeverity::Warn,
                rule: "compose_missing_content_desc".to_string(),
                ref_id: node.ref_id.clone(),
                detail: format!(
                    "clickable Compose {} (id={:?}) has empty text and contentDescription; provide contentDescription on Icon(...) or Modifier.semantics {{ contentDescription = \"...\" }}",
                    node.role, node.resource_id
                ),
            });
        }
    }
}

#[derive(Default, Clone, Copy)]
struct ColorBucket {
    count: u32,
    sum_r: u64,
    sum_g: u64,
    sum_b: u64,
}

impl ColorBucket {
    fn add(&mut self, rgb: [u8; 3]) {
        self.count = self.count.saturating_add(1);
        self.sum_r += u64::from(rgb[0]);
        self.sum_g += u64::from(rgb[1]);
        self.sum_b += u64::from(rgb[2]);
    }

    fn mean_rgb(&self) -> [u8; 3] {
        if self.count == 0 {
            return [0, 0, 0];
        }
        let n = u64::from(self.count);
        [
            ((self.sum_r + n / 2) / n).min(255) as u8,
            ((self.sum_g + n / 2) / n).min(255) as u8,
            ((self.sum_b + n / 2) / n).min(255) as u8,
        ]
    }
}

/// Quantizes an 8-bit RGB triplet into a 5-bit-per-channel bucket key (`0..32768`) so minor
/// anti-aliasing/WebP noise merges cleanly while low-contrast foreground hues remain distinct.
#[inline]
fn quantize_rgb5(rgb: [u8; 3]) -> u16 {
    (u16::from(rgb[0] >> 3) << 10) | (u16::from(rgb[1] >> 3) << 5) | u16::from(rgb[2] >> 3)
}

fn is_text_bearing_node(node: &UiNode) -> bool {
    if node.bounds.is_empty() || node.password {
        return false;
    }
    let label = node.label.trim();
    if label.is_empty() || label == "[PASSWORD]" {
        return false;
    }
    // Images and list/scroll containers rarely render their accessibility label as text pixels.
    !matches!(
        node.role.to_ascii_lowercase().as_str(),
        "image" | "list" | "scroll"
    )
}

/// Infers WCAG 2.1 large-text status (`>= 18pt / 24dp` regular or `>= 14pt bold`) from node role
/// and logical height in `dp`. Interactive buttons/inputs default to normal text even when 48dp tall.
fn infer_is_large_text(node: &UiNode, density_dpi: u32) -> bool {
    let role_lc = node.role.to_ascii_lowercase();
    if role_lc == "heading" {
        return true;
    }
    if role_lc != "text" {
        return false;
    }
    if node.label.contains('\n') || node.label.chars().count() > 40 {
        return false;
    }
    let (_, h_dp) = node.bounds.dp_size(density_dpi);
    h_dp >= 28.0
}

fn map_bounds_to_image(
    bounds: Rect,
    logical_w: u32,
    logical_h: u32,
    img_w: u32,
    img_h: u32,
) -> Option<(u32, u32, u32, u32)> {
    if logical_w == 0 || logical_h == 0 || img_w == 0 || img_h == 0 {
        return None;
    }
    let sx = f64::from(img_w) / f64::from(logical_w);
    let sy = f64::from(img_h) / f64::from(logical_h);
    let x0 = (f64::from(bounds.left) * sx)
        .floor()
        .clamp(0.0, f64::from(img_w)) as u32;
    let y0 = (f64::from(bounds.top) * sy)
        .floor()
        .clamp(0.0, f64::from(img_h)) as u32;
    let x1 = (f64::from(bounds.right) * sx)
        .ceil()
        .clamp(0.0, f64::from(img_w)) as u32;
    let y1 = (f64::from(bounds.bottom) * sy)
        .ceil()
        .clamp(0.0, f64::from(img_h)) as u32;
    if x1.saturating_sub(x0) < 4 || y1.saturating_sub(y0) < 4 {
        return None;
    }
    Some((x0, y0, x1, y1))
}

/// Estimates `(foreground_rgb, background_rgb)` within `[x0..x1, y0..y1]` by clustering the node's
/// perimeter ring for background fill and locating the strongest contrasting interior cluster for
/// text ink. Returns `None` if the interior is completely uniform (no visible glyph pixels).
fn estimate_fg_bg_rgb(
    img: &RgbaImage,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
) -> Option<([u8; 3], [u8; 3])> {
    let w = x1 - x0;
    let h = y1 - y0;
    let step = (w.max(h) / 128).max(1);

    // 1. Cluster perimeter pixels (1px inset when large enough to skip 1px card/button outlines).
    let ring_inset = if w >= 8 && h >= 8 { 1 } else { 0 };
    let rx0 = x0 + ring_inset;
    let ry0 = y0 + ring_inset;
    let rx1 = x1 - ring_inset;
    let ry1 = y1 - ring_inset;

    let mut perim_buckets: HashMap<u16, ColorBucket> = HashMap::new();
    let mut record_perim = |x: u32, y: u32| {
        let px = img.get_pixel(x, y).0;
        if px[3] < 32 {
            return;
        }
        let rgb = [px[0], px[1], px[2]];
        perim_buckets.entry(quantize_rgb5(rgb)).or_default().add(rgb);
    };
    let mut x = rx0;
    while x < rx1 {
        record_perim(x, ry0);
        record_perim(x, ry1 - 1);
        x += step;
    }
    let mut y = ry0;
    while y < ry1 {
        record_perim(rx0, y);
        record_perim(rx1 - 1, y);
        y += step;
    }

    let bg_rgb = perim_buckets
        .values()
        .max_by_key(|b| b.count)?
        .mean_rgb();
    let bg_key = quantize_rgb5(bg_rgb);

    // 2. Cluster interior pixels to locate text foreground strokes.
    let inset = if w >= 6 && h >= 6 { 1 } else { 0 };
    let ix0 = x0 + inset;
    let iy0 = y0 + inset;
    let ix1 = x1 - inset;
    let iy1 = y1 - inset;

    let mut interior_buckets: HashMap<u16, ColorBucket> = HashMap::new();
    let mut total_samples: u32 = 0;
    let mut farthest_exact: Option<([u8; 3], f64)> = None;

    let mut py = iy0;
    while py < iy1 {
        let mut px_x = ix0;
        while px_x < ix1 {
            let px = img.get_pixel(px_x, py).0;
            if px[3] >= 32 {
                let rgb = [px[0], px[1], px[2]];
                interior_buckets
                    .entry(quantize_rgb5(rgb))
                    .or_default()
                    .add(rgb);
                total_samples = total_samples.saturating_add(1);
                if rgb != bg_rgb {
                    let ratio = wcag_contrast_ratio(rgb, bg_rgb);
                    if farthest_exact.is_none_or(|(_, best)| ratio > best) {
                        farthest_exact = Some((rgb, ratio));
                    }
                }
            }
            px_x += step;
        }
        py += step;
    }

    if total_samples == 0 {
        return None;
    }

    // 3. Pick the highest-contrast interior cluster with non-noise pixel support (avoids AA halos).
    let non_bg_samples: u32 = interior_buckets
        .iter()
        .filter(|(k, _)| **k != bg_key)
        .map(|(_, b)| b.count)
        .sum();
    let min_support = (non_bg_samples / 50).clamp(2, 16);

    let best_cluster = interior_buckets
        .iter()
        .filter(|(k, b)| **k != bg_key && b.count >= min_support)
        .map(|(_, b)| {
            let rgb = b.mean_rgb();
            (rgb, wcag_contrast_ratio(rgb, bg_rgb), b.count)
        })
        .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.2.cmp(&b.2)));

    if let Some((fg_rgb, ratio, _)) = best_cluster {
        if ratio > 1.01 {
            return Some((fg_rgb, bg_rgb));
        }
    }

    // Fallback for ultra-low-contrast text where fg & bg fall into the same 5-bit bucket.
    if let Some((fg_rgb, ratio)) = farthest_exact {
        if ratio > 1.005 {
            return Some((fg_rgb, bg_rgb));
        }
    }

    None
}

fn run_wcag_contrast_audit(
    snapshot: &UiSnapshot,
    img: &RgbaImage,
    screen_width: u32,
    screen_height: u32,
    density_dpi: u32,
    wcag_checks: &mut Vec<WcagContrastResult>,
    findings: &mut Vec<AuditFinding>,
) {
    let (img_w, img_h) = img.dimensions();
    if img_w == 0 || img_h == 0 {
        return;
    }
    let logical_w = if screen_width > 0 {
        screen_width
    } else if snapshot.screen_width > 0 {
        snapshot.screen_width
    } else {
        img_w
    };
    let logical_h = if screen_height > 0 {
        screen_height
    } else if snapshot.screen_height > 0 {
        snapshot.screen_height
    } else {
        img_h
    };

    for node in &snapshot.nodes {
        if !is_text_bearing_node(node) {
            continue;
        }
        if node.bounds.visible_fraction(logical_w, logical_h) < 0.10 {
            continue;
        }
        let Some((x0, y0, x1, y1)) =
            map_bounds_to_image(node.bounds, logical_w, logical_h, img_w, img_h)
        else {
            continue;
        };
        let Some((fg_rgb, bg_rgb)) = estimate_fg_bg_rgb(img, x0, y0, x1, y1) else {
            continue;
        };

        let large_text = infer_is_large_text(node, density_dpi);
        let contrast_ratio = wcag_contrast_ratio(fg_rgb, bg_rgb);
        let passes_aa = wcag_passes_aa(fg_rgb, bg_rgb, large_text);
        let passes_aaa = wcag_passes_aaa(fg_rgb, bg_rgb, large_text);

        wcag_checks.push(WcagContrastResult {
            ref_id: node.ref_id.clone(),
            label: node.label.clone(),
            fg_rgb,
            bg_rgb,
            contrast_ratio,
            large_text,
            passes_aa,
            passes_aaa,
        });

        if !passes_aa {
            let required = if large_text { 3.0 } else { 4.5 };
            let critical_cutoff = if large_text { 2.0 } else { 3.0 };
            let (severity, rule) = if contrast_ratio < critical_cutoff {
                (AuditSeverity::Error, "wcag-contrast-too-low")
            } else {
                (AuditSeverity::Warn, "wcag-contrast-aa")
            };
            findings.push(AuditFinding {
                severity,
                rule: rule.to_string(),
                ref_id: node.ref_id.clone(),
                detail: format!(
                    "{} {:?} contrast {:.2}:1 (fg #{:02x}{:02x}{:02x} on bg #{:02x}{:02x}{:02x}) fails WCAG 2.1 AA ({:.1}:1 required{})",
                    node.role,
                    node.label,
                    contrast_ratio,
                    fg_rgb[0],
                    fg_rgb[1],
                    fg_rgb[2],
                    bg_rgb[0],
                    bg_rgb[1],
                    bg_rgb[2],
                    required,
                    if large_text { ", large text" } else { "" }
                ),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::ImageFormat;
    use papz_mobile_core::Platform;
    use std::io::Cursor;

    fn make_node(ref_id: &str, role: &str, label: &str, bounds: Rect, clickable: bool) -> UiNode {
        UiNode {
            ref_id: ref_id.to_string(),
            role: role.to_string(),
            label: label.to_string(),
            content_desc: String::new(),
            resource_id: String::new(),
            class_name: String::new(),
            package: "com.gtfostudios.test".to_string(),
            bounds,
            depth: 2,
            clickable,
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

    fn paint_box(img: &mut RgbaImage, x0: u32, y0: u32, x1: u32, y1: u32, rgba: [u8; 4]) {
        for y in y0..y1.min(img.height()) {
            for x in x0..x1.min(img.width()) {
                img.put_pixel(x, y, image::Rgba(rgba));
            }
        }
    }

    fn encode_png(img: &RgbaImage) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    #[test]
    fn audit_flags_small_unlabeled_and_clipped_controls() {
        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.gtfostudios.test".to_string()),
            screen_width: 1080,
            screen_height: 2400,
            total_raw_nodes: 2,
            display_id: None,
            scale_factor: None,
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![UiNode {
                ref_id: "e1".to_string(),
                role: "button".to_string(),
                label: String::new(),
                content_desc: String::new(),
                resource_id: "icon_close".to_string(),
                class_name: "android.widget.ImageButton".to_string(),
                package: "com.gtfostudios.test".to_string(),
                bounds: Rect::new(1040, 10, 1100, 70),
                depth: 3,
                clickable: true,
                editable: false,
                scrollable: false,
                checkable: false,
                checked: false,
                enabled: true,
                focused: false,
                selected: false,
                password: false,
            }],
        };

        let report = audit_mobile_ui(&snap, 480);
        assert_eq!(report.errors, 1); // 60px @ 480dpi = 20dp < 36dp
        assert_eq!(report.warnings, 2); // missing label + clipped right edge
        assert!(report.wcag_checks.is_empty());
    }

    #[test]
    fn wcag_audit_detects_high_and_low_contrast_on_downscaled_screenshot() {
        // Logical screen: 800x1200 @ 320dpi (2.0x scale). Screenshot is 2x downscaled: 400x600.
        let mut img = RgbaImage::from_pixel(400, 600, image::Rgba([24, 24, 27, 255]));

        // Node e1: High-contrast button (logical [40, 40..440, 160] -> img [20, 20..220, 80])
        // Dark bg #101014 with crisp white #ffffff "text" block in interior (~19:1 -> PASS).
        paint_box(&mut img, 20, 20, 220, 80, [16, 16, 20, 255]);
        paint_box(&mut img, 60, 40, 180, 60, [255, 255, 255, 255]);

        // Node e2: Very low-contrast normal text (logical [40, 240..440, 290] -> img [20, 120..220, 145])
        // Gray #888888 text on #aaaaaa bg (~1.53:1 < 3.0 -> Error).
        paint_box(&mut img, 20, 120, 220, 145, [170, 170, 170, 255]);
        paint_box(&mut img, 40, 128, 180, 137, [136, 136, 136, 255]);

        // Node e3: Borderline AA failure on normal text (logical [40, 360..440, 410] -> img [20, 180..220, 205])
        // #767676 on #dddddd (~3.33:1: >=3.0 but <4.5 -> Warn for normal text).
        paint_box(&mut img, 20, 180, 220, 205, [221, 221, 221, 255]);
        paint_box(&mut img, 40, 188, 180, 197, [118, 118, 118, 255]);

        // Node e4: Large heading text with same ~3.33:1 contrast (logical height 80px @ 320dpi = 40dp >= 28dp -> PASS AA!).
        paint_box(&mut img, 20, 240, 220, 280, [221, 221, 221, 255]);
        paint_box(&mut img, 40, 252, 180, 268, [118, 118, 118, 255]);

        let png = encode_png(&img);
        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.gtfostudios.test".to_string()),
            screen_width: 800,
            screen_height: 1200,
            total_raw_nodes: 4,
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![
                make_node("e1", "button", "Continue", Rect::new(40, 40, 440, 160), true),
                make_node("e2", "text", "Muted caption", Rect::new(40, 240, 440, 290), false),
                make_node("e3", "text", "Secondary label", Rect::new(40, 360, 440, 410), false),
                make_node("e4", "text", "Welcome", Rect::new(40, 480, 440, 560), false),
            ],
        };

        let report = audit_snapshot_with_screenshot(&snap, Some(&png), 800, 1200, true);
        assert_eq!(report.wcag_checks.len(), 4);

        let e1 = report.wcag_checks.iter().find(|c| c.ref_id == "e1").unwrap();
        assert!(e1.passes_aa);
        assert!(e1.passes_aaa);
        assert!(e1.contrast_ratio > 15.0);

        let e2 = report.wcag_checks.iter().find(|c| c.ref_id == "e2").unwrap();
        assert!(!e2.passes_aa);
        assert!(e2.contrast_ratio < 2.0);

        let e3 = report.wcag_checks.iter().find(|c| c.ref_id == "e3").unwrap();
        assert!(!e3.large_text);
        assert!(!e3.passes_aa);
        assert!(e3.contrast_ratio > 3.0 && e3.contrast_ratio < 4.5);

        let e4 = report.wcag_checks.iter().find(|c| c.ref_id == "e4").unwrap();
        assert!(e4.large_text);
        assert!(e4.passes_aa);

        assert!(report
            .findings
            .iter()
            .any(|f| f.ref_id == "e2" && f.severity == AuditSeverity::Error && f.rule == "wcag-contrast-too-low"));
        assert!(report
            .findings
            .iter()
            .any(|f| f.ref_id == "e3" && f.severity == AuditSeverity::Warn && f.rule == "wcag-contrast-aa"));
        assert!(!report.findings.iter().any(|f| f.ref_id == "e1" || f.ref_id == "e4"));

        // Disabled include_wcag leaves wcag_checks empty.
        let skipped = audit_snapshot_with_screenshot(&snap, Some(&png), 800, 1200, false);
        assert!(skipped.wcag_checks.is_empty());
        assert_eq!(skipped.findings.len(), 0);

        // WebP screenshots are also decoded cleanly for WCAG contrast auditing.
        let webp = crate::vision::encode_for_agent(&png, "webp", 95, 0).expect("encode webp");
        let webp_report = audit_snapshot_with_screenshot(&snap, Some(&webp.bytes), 800, 1200, true);
        assert_eq!(webp_report.wcag_checks.len(), 4);
        assert!(webp_report
            .findings
            .iter()
            .any(|f| f.ref_id == "e2" && f.severity == AuditSeverity::Error));
    }

    fn parse_fixture(xml: &str, include_all: bool) -> UiSnapshot {
        let policy = papz_mobile_core::PolicyGuard::new(
            &papz_mobile_core::PolicyConfig::default(),
            &papz_mobile_core::NetworkConfig::default(),
        )
        .unwrap();
        crate::xml::parse_android_ui_xml(
            xml,
            &policy,
            crate::xml::ParseUiOptions {
                screen_width: 1080,
                screen_height: 2400,
                include_all,
            },
        )
        .unwrap()
    }

    #[test]
    fn compose_audit_flags_missing_test_tags_unmerged_targets_and_missing_content_desc() {
        // Realistic Compose XML with ComposeView wrapper, >=3 interactive nodes without any
        // resource-id/testTag, an unmerged clickable Row with clickable Icon+Text children,
        // an identical-bounds nested clickable container, and an unlabeled IconButton.
        let compose_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node class="android.widget.FrameLayout" package="com.example.composeapp" bounds="[0,0][1080,2400]">
    <node class="androidx.compose.ui.platform.ComposeView" package="com.example.composeapp" bounds="[0,0][1080,2400]">
      <node class="android.view.View" package="com.example.composeapp" bounds="[0,0][1080,2400]">
        <node class="android.view.View" package="com.example.composeapp" clickable="true" text="" content-desc="" resource-id="" bounds="[48,200][1032,360]">
          <node class="android.view.View" package="com.example.composeapp" clickable="true" text="" content-desc="Settings icon" resource-id="" bounds="[64,220][196,340]" />
          <node class="android.widget.TextView" package="com.example.composeapp" clickable="true" text="Settings" content-desc="" resource-id="" bounds="[220,230][560,330]" />
        </node>
        <node class="android.view.View" package="com.example.composeapp" clickable="true" text="" content-desc="" resource-id="" bounds="[48,400][1032,560]">
          <node class="android.view.View" package="com.example.composeapp" clickable="true" text="Continue" content-desc="" resource-id="" bounds="[48,400][1032,560]" />
        </node>
        <node class="android.view.View" package="com.example.composeapp" clickable="true" text="" content-desc="" resource-id="" bounds="[900,80][1044,224]" />
      </node>
    </node>
  </node>
</hierarchy>"#;

        // Works both with default pruning (ComposeView stripped -> detected via Compose semantics)
        // and with include_all=true (ComposeView explicitly retained).
        for include_all in [false, true] {
            let snap = parse_fixture(compose_xml, include_all);
            let report = audit_mobile_ui(&snap, 420);

            let missing_tags: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule == "compose_missing_test_tags")
                .collect();
            assert_eq!(missing_tags.len(), 1, "include_all={include_all}");
            assert_eq!(missing_tags[0].severity, AuditSeverity::Warn);
            assert!(missing_tags[0].detail.contains("testTagsAsResourceId = true"));
            assert!(missing_tags[0].detail.contains("Modifier.testTag"));

            let unmerged: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule == "compose_unmerged_touch_target")
                .collect();
            assert_eq!(unmerged.len(), 2, "include_all={include_all}");
            assert!(unmerged
                .iter()
                .all(|f| f.severity == AuditSeverity::Warn));

            let missing_desc: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule == "compose_missing_content_desc")
                .collect();
            assert_eq!(missing_desc.len(), 1, "include_all={include_all}");
            assert_eq!(missing_desc[0].severity, AuditSeverity::Warn);
            assert!(missing_desc[0].detail.contains("contentDescription"));
        }
    }

    #[test]
    fn compose_audit_clean_screen_and_classic_views_produce_no_compose_findings() {
        // Negative 1: Well-authored Compose screen with testTags, merged touch target, and
        // labeled IconButton + TextField with trailing clickable clear icon.
        let clean_compose_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node class="androidx.compose.ui.platform.ComposeView" package="com.example.composeapp" resource-id="compose_root" bounds="[0,0][1080,2400]">
    <node class="android.view.View" package="com.example.composeapp" clickable="true" resource-id="row_settings" bounds="[48,200][1032,360]">
      <node class="android.view.View" package="com.example.composeapp" clickable="false" content-desc="Settings icon" bounds="[64,220][196,340]" />
      <node class="android.widget.TextView" package="com.example.composeapp" clickable="false" text="Settings" bounds="[220,230][560,330]" />
    </node>
    <node class="android.view.View" package="com.example.composeapp" clickable="true" content-desc="Close" resource-id="btn_close" bounds="[900,80][1044,224]" />
    <node class="android.widget.EditText" package="com.example.composeapp" clickable="true" text="Email" resource-id="input_email" bounds="[48,400][1032,560]">
      <node class="android.view.View" package="com.example.composeapp" clickable="true" content-desc="Clear email" resource-id="btn_clear" bounds="[900,420][1020,540]" />
    </node>
  </node>
</hierarchy>"#;
        let clean_snap = parse_fixture(clean_compose_xml, false);
        let clean_report = audit_mobile_ui(&clean_snap, 420);
        assert!(
            !clean_report
                .findings
                .iter()
                .any(|f| f.rule.starts_with("compose_")),
            "expected no compose_* findings on clean Compose screen, got: {:?}",
            clean_report.findings
        );

        // Negative 2: Compose screen with fewer than 3 interactive nodes does NOT trigger
        // compose_missing_test_tags.
        let small_compose_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node class="androidx.compose.ui.platform.ComposeView" package="com.example.composeapp" bounds="[0,0][1080,2400]">
    <node class="android.view.View" package="com.example.composeapp" clickable="true" text="OK" bounds="[48,200][480,360]" />
    <node class="android.view.View" package="com.example.composeapp" clickable="true" text="Cancel" bounds="[520,200][1032,360]" />
  </node>
</hierarchy>"#;
        let small_snap = parse_fixture(small_compose_xml, false);
        let small_report = audit_mobile_ui(&small_snap, 420);
        assert!(
            !small_report
                .findings
                .iter()
                .any(|f| f.rule == "compose_missing_test_tags"),
            "expected <3 interactive nodes not to trigger compose_missing_test_tags"
        );

        // Negative 3: Classic Android View hierarchy (LinearLayout + Button/ImageButton) with no
        // resource-ids and an unlabeled ImageButton does NOT trigger Compose-specific rules.
        let classic_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node class="android.widget.LinearLayout" package="com.example.legacy" bounds="[0,0][1080,2400]">
    <node class="android.widget.Button" package="com.example.legacy" clickable="true" text="Login" bounds="[48,200][1032,360]" />
    <node class="android.widget.Button" package="com.example.legacy" clickable="true" text="Sign Up" bounds="[48,400][1032,560]" />
    <node class="android.widget.ImageButton" package="com.example.legacy" clickable="true" text="" content-desc="" bounds="[900,80][1044,224]" />
  </node>
</hierarchy>"#;
        let classic_snap = parse_fixture(classic_xml, false);
        let classic_report = audit_mobile_ui(&classic_snap, 420);
        assert!(
            !classic_report
                .findings
                .iter()
                .any(|f| f.rule.starts_with("compose_")),
            "expected no compose_* findings on classic Android View screen, got: {:?}",
            classic_report.findings
        );
        // Generic unlabeled check still catches the unlabeled classic ImageButton.
        assert!(classic_report
            .findings
            .iter()
            .any(|f| f.rule == "missing-a11y-label"));
    }
}
