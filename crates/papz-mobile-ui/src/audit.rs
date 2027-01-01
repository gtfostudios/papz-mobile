//! Mobile UI & accessibility auditor (Material Design 48dp / Apple HIG 44pt touch targets,
//! unlabeled TalkBack/VoiceOver controls, clipped/off-screen bounds, overlapping interactive hit
//! areas, Jetpack Compose semantics checks, and optional WCAG 2.1 pixel contrast auditing backed
//! by `piccy::diff::wcag_*`).

use std::collections::HashMap;

use image::RgbaImage;
use papz_mobile_core::{CoordUnit, Platform, Rect, UiNode, UiSnapshot};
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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditOptions {
    /// Capture/inspect screenshot pixels for WCAG 2.1 text contrast checks.
    #[serde(default)]
    pub include_wcag: bool,
    /// Promote density & blank-media placeholder findings from `Warn` to `Error`.
    #[serde(default)]
    pub strict_density: bool,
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
    audit_mobile_ui_with_options(
        snapshot,
        density_dpi,
        None,
        0,
        0,
        AuditOptions::default(),
    )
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
    audit_mobile_ui_with_options(
        snapshot,
        inferred_dpi,
        screenshot_bytes,
        screen_width,
        screen_height,
        AuditOptions {
            include_wcag,
            strict_density: false,
        },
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
    audit_mobile_ui_with_options(
        snapshot,
        density_dpi,
        screenshot_bytes,
        screen_width,
        screen_height,
        AuditOptions {
            include_wcag,
            strict_density: false,
        },
    )
}

/// Returns `true` when `snapshot.nodes[*].bounds` are already in logical points (`pt`), such as
/// iOS AX snapshots, and therefore must NOT be divided by Retina scale (`density_dpi / 160.0`).
#[inline]
fn uses_logical_points(snapshot: &UiSnapshot) -> bool {
    match snapshot.coord_unit {
        Some(CoordUnit::LogicalPt) => true,
        Some(CoordUnit::PhysicalPx) => false,
        None => snapshot.platform == Platform::Ios,
    }
}

/// Resolves the viewport dimensions in the exact coordinate space of `snapshot.nodes[*].bounds`
/// (logical points on iOS, physical pixels on Android).
///
/// On iOS, callers sometimes pass physical PNG screenshot dimensions (`1536x2048` on a `2.0x`
/// iPad or `1179x2556` on a `3.0x` iPhone) as `(screen_width, screen_height)`. When detected
/// against `snapshot.screen_width`/`screen_height` or the decoded screenshot dimensions, those
/// physical dimensions are divided by the Retina scale factor so bounds clipping and pixel
/// mapping stay aligned in logical points.
fn resolve_audit_viewport(
    snapshot: &UiSnapshot,
    img: Option<&RgbaImage>,
    screen_width: u32,
    screen_height: u32,
    dpi: u32,
) -> (u32, u32) {
    if !uses_logical_points(snapshot) {
        let w = if screen_width > 0 {
            screen_width
        } else if snapshot.screen_width > 0 {
            snapshot.screen_width
        } else {
            img.map_or(0, RgbaImage::width)
        };
        let h = if screen_height > 0 {
            screen_height
        } else if snapshot.screen_height > 0 {
            snapshot.screen_height
        } else {
            img.map_or(0, RgbaImage::height)
        };
        return (w, h);
    }

    let ios_scale = snapshot
        .scale_factor
        .filter(|s| s.is_finite() && *s > 0.0)
        .map(f64::from)
        .unwrap_or_else(|| (f64::from(dpi) / 160.0).max(1.0));

    if screen_width > 0 && screen_height > 0 {
        if snapshot.screen_width > 0 && snapshot.screen_height > 0 {
            let ratio_x = f64::from(screen_width) / f64::from(snapshot.screen_width);
            let ratio_y = f64::from(screen_height) / f64::from(snapshot.screen_height);
            let matches_scaled_snapshot = ios_scale > 1.05
                && (ratio_x - ios_scale).abs() < 0.25
                && (ratio_y - ios_scale).abs() < 0.25;
            let matches_physical_img = img.is_some_and(|rgba| {
                ios_scale > 1.05
                    && screen_width.abs_diff(rgba.width()) <= 2
                    && screen_height.abs_diff(rgba.height()) <= 2
                    && rgba.width() > snapshot.screen_width
            });
            if matches_scaled_snapshot || matches_physical_img {
                return (
                    (f64::from(screen_width) / ios_scale).round() as u32,
                    (f64::from(screen_height) / ios_scale).round() as u32,
                );
            }
            return (screen_width, screen_height);
        }

        if let Some(rgba) = img {
            if ios_scale > 1.05
                && screen_width.abs_diff(rgba.width()) <= 2
                && screen_height.abs_diff(rgba.height()) <= 2
            {
                return (
                    (f64::from(screen_width) / ios_scale).round() as u32,
                    (f64::from(screen_height) / ios_scale).round() as u32,
                );
            }
        }
        return (screen_width, screen_height);
    }

    if snapshot.screen_width > 0 && snapshot.screen_height > 0 {
        return (snapshot.screen_width, snapshot.screen_height);
    }

    if let Some(rgba) = img {
        if ios_scale > 1.05 {
            return (
                (f64::from(rgba.width()) / ios_scale).round() as u32,
                (f64::from(rgba.height()) / ios_scale).round() as u32,
            );
        }
        return rgba.dimensions();
    }

    (0, 0)
}

/// Runs layout, accessibility, deterministic density/blank-media rules, and optional WCAG 2.1
/// pixel-level contrast auditing with explicit [`AuditOptions`].
#[must_use]
pub fn audit_mobile_ui_with_options(
    snapshot: &UiSnapshot,
    density_dpi: u32,
    screenshot_bytes: Option<&[u8]>,
    screen_width: u32,
    screen_height: u32,
    options: AuditOptions,
) -> MobileAuditReport {
    let is_ios = snapshot.platform == Platform::Ios;
    let logical_pt = uses_logical_points(snapshot);
    let dpi = if density_dpi > 0 {
        density_dpi
    } else if let Some(sf) = snapshot.scale_factor.filter(|s| s.is_finite() && *s > 0.0) {
        (sf * 160.0).round().clamp(120.0, 640.0) as u32
    } else if is_ios {
        320
    } else {
        420
    };
    // On iOS (`CoordUnit::LogicalPt`), `UiNode.bounds` are already in logical points (`1pt == 1dp`
    // at baseline 160dpi), so pass `160` internally to prevent double-dividing by Retina 2x/3x.
    let bounds_dpi = if logical_pt { 160 } else { dpi };

    // Decode screenshot once (applying EXIF orientation) so viewport resolution, density/media
    // checks, and WCAG contrast auditing all reuse upright pixels.
    let decoded_rgba: Option<RgbaImage> = screenshot_bytes
        .and_then(|bytes| crate::vision::decode_oriented_image(bytes).ok())
        .map(image::DynamicImage::into_rgba8);

    let (view_w, view_h) =
        resolve_audit_viewport(snapshot, decoded_rgba.as_ref(), screen_width, screen_height, dpi);

    let mut findings = Vec::new();
    let interactive: Vec<_> = snapshot
        .nodes
        .iter()
        .filter(|n| n.is_interactive() && !n.bounds.is_empty())
        .collect();

    // 1. Structural & touch-target accessibility checks on interactive nodes.
    for node in &interactive {
        if is_ios {
            // Apple HIG minimum touch target: 44x44 pt (critical <32 pt).
            if (node.clickable || node.checkable || node.editable) && !node.scrollable {
                let (w_pt, h_pt) = node.bounds.dp_size(bounds_dpi);
                if w_pt < 32.0 || h_pt < 32.0 {
                    findings.push(AuditFinding {
                        severity: AuditSeverity::Error,
                        rule: "tap-target-too-small".to_string(),
                        ref_id: node.ref_id.clone(),
                        detail: format!(
                            "{} {:?} is {:.1}x{:.1}pt (Apple HIG minimum 44x44pt, critical <32pt)",
                            node.role, node.label, w_pt, h_pt
                        ),
                    });
                } else if w_pt < 44.0 || h_pt < 44.0 {
                    findings.push(AuditFinding {
                        severity: AuditSeverity::Warn,
                        rule: "tap-target-below-44pt".to_string(),
                        ref_id: node.ref_id.clone(),
                        detail: format!(
                            "{} {:?} is {:.1}x{:.1}pt (Apple HIG minimum >=44x44pt)",
                            node.role, node.label, w_pt, h_pt
                        ),
                    });
                }
            }
        } else {
            // Material 3 / WCAG 2.5.8 minimum touch target: 48x48 dp (critical <36 dp).
            if node.clickable || node.checkable {
                let (w_dp, h_dp) = node.bounds.dp_size(bounds_dpi);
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
                    && !p.label.trim().is_empty()
                    && p.bounds.left <= node.bounds.left
                    && p.bounds.top <= node.bounds.top
                    && p.bounds.right >= node.bounds.right
                    && p.bounds.bottom >= node.bounds.bottom
            });
        if (node.clickable || node.editable || node.checkable)
            && !node.scrollable
            && !enclosed_by_labeled_row
            && node.label.trim().is_empty()
            && node.content_desc.trim().is_empty()
        {
            let detail = if is_ios {
                format!(
                    "interactive iOS {} (id={:?}) has no VoiceOver accessibilityLabel or visible text",
                    node.role, node.resource_id
                )
            } else {
                format!(
                    "interactive {} (id={:?}) has no visible text or contentDescription",
                    node.role, node.resource_id
                )
            };
            findings.push(AuditFinding {
                severity: AuditSeverity::Warn,
                rule: "missing-a11y-label".to_string(),
                ref_id: node.ref_id.clone(),
                detail,
            });
        }

        // Clipped / off-screen interactive control (checked in logical points on iOS, pixels on Android).
        if view_w > 0 && view_h > 0 {
            let sw = view_w as i32;
            let sh = view_h as i32;
            if node.bounds.left < 0
                || node.bounds.top < 0
                || node.bounds.right > sw
                || node.bounds.bottom > sh
            {
                let detail = if logical_pt {
                    format!(
                        "{} extends outside {}x{}pt logical viewport: [{},{}..{},{}]",
                        node.role,
                        sw,
                        sh,
                        node.bounds.left,
                        node.bounds.top,
                        node.bounds.right,
                        node.bounds.bottom
                    )
                } else {
                    format!(
                        "{} extends outside {}x{} viewport: [{},{}..{},{}]",
                        node.role,
                        sw,
                        sh,
                        node.bounds.left,
                        node.bounds.top,
                        node.bounds.right,
                        node.bounds.bottom
                    )
                };
                findings.push(AuditFinding {
                    severity: AuditSeverity::Warn,
                    rule: "clipped-bounds".to_string(),
                    ref_id: node.ref_id.clone(),
                    detail,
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

    // 4. Deterministic density & blank-media placeholder checks (Warn by default, Error under strict_density).
    run_density_and_media_audit(
        snapshot,
        decoded_rgba.as_ref(),
        view_w,
        view_h,
        bounds_dpi,
        options.strict_density,
        &mut findings,
    );

    // 5. Optional WCAG 2.1 contrast audit against decoded PNG/WebP screenshot pixels.
    let mut wcag_checks = Vec::new();
    if options.include_wcag {
        if let Some(rgba) = decoded_rgba.as_ref() {
            run_wcag_contrast_audit(
                snapshot,
                rgba,
                view_w,
                view_h,
                bounds_dpi,
                &mut wcag_checks,
                &mut findings,
            );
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

fn is_explicit_flutter_class(class_name: &str) -> bool {
    class_name.contains("io.flutter.")
        || class_name.contains("FlutterView")
        || class_name.contains("FlutterSurfaceView")
        || class_name.contains("FlutterTextureView")
}

/// Detects whether `snapshot` represents a Flutter Android accessibility hierarchy.
///
/// Checks explicit Flutter embedding classes (`io.flutter.*` / `FlutterView`) as well as
/// pruned Flutter `AccessibilityBridge` semantics trees where `parse_android_ui_xml` stripped
/// unlabeled `FlutterView` wrappers: Flutter renders static text labels as non-clickable
/// `android.view.View` nodes carrying `content-desc` and emits zero `android.widget.TextView`
/// nodes in the app package (unlike Jetpack Compose, which exposes text semantics as `TextView`).
fn is_flutter_hierarchy(snapshot: &UiSnapshot) -> bool {
    if snapshot
        .nodes
        .iter()
        .any(|n| is_explicit_flutter_class(&n.class_name))
    {
        return true;
    }

    if snapshot.platform != Platform::Android
        || snapshot
            .nodes
            .iter()
            .any(|n| is_explicit_compose_class(&n.class_name))
    {
        return false;
    }

    let app_nodes: Vec<&UiNode> = snapshot
        .nodes
        .iter()
        .filter(|n| n.package != "com.android.systemui" && !n.package.is_empty())
        .collect();

    if app_nodes
        .iter()
        .any(|n| n.class_name == "android.widget.TextView")
    {
        return false;
    }

    let flutter_static_text_views = app_nodes
        .iter()
        .filter(|n| {
            n.class_name == "android.view.View"
                && !n.clickable
                && !n.editable
                && !n.checkable
                && !n.scrollable
                && !n.label.is_empty()
                && n.content_desc.is_empty()
        })
        .count();

    let app_interactive = app_nodes
        .iter()
        .filter(|n| n.clickable || n.editable)
        .count();

    flutter_static_text_views >= 2 && app_interactive >= 1
}

/// Detects whether `snapshot` represents a Jetpack Compose hierarchy.
///
/// Checks both explicit Compose classes (`androidx.compose.*` / `ComposeView`) and pruned
/// Android Compose semantics trees where `parse_android_ui_xml` stripped unlabeled `ComposeView`
/// wrappers, leaving interactive `android.view.View` semantics nodes.
fn is_compose_hierarchy(snapshot: &UiSnapshot) -> bool {
    if is_flutter_hierarchy(snapshot) {
        return false;
    }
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
    let is_flutter = is_flutter_hierarchy(snapshot);
    if !is_flutter && !is_compose_hierarchy(snapshot) {
        return;
    }

    // 1. Missing semantic resource IDs: >=3 interactive (clickable/editable) nodes with zero resource_id.
    //    Emit framework-accurate guidance for Flutter vs Jetpack Compose screens.
    let app_interactive: Vec<&UiNode> = interactive
        .iter()
        .copied()
        .filter(|n| (n.clickable || n.editable) && n.package != "com.android.systemui")
        .collect();
    if app_interactive.len() >= 3
        && app_interactive
            .iter()
            .all(|n| n.resource_id.trim().is_empty())
    {
        if is_flutter {
            findings.push(AuditFinding {
                severity: AuditSeverity::Warn,
                rule: "flutter_missing_semantic_ids".to_string(),
                ref_id: "screen".to_string(),
                detail: format!(
                    "Flutter screen has {} interactive nodes and none expose resource_id/identifier; wrap controls in Semantics(identifier: \"...\", button: true, child: ...) for deterministic AI QA",
                    app_interactive.len()
                ),
            });
        } else {
            findings.push(AuditFinding {
                severity: AuditSeverity::Warn,
                rule: "compose_missing_test_tags".to_string(),
                ref_id: "screen".to_string(),
                detail: format!(
                    "Compose screen has {} interactive nodes and none expose resource_id/testTag; add Modifier.semantics {{ testTagsAsResourceId = true }} on the root container and Modifier.testTag(...) on controls for deterministic AI QA",
                    app_interactive.len()
                ),
            });
        }
    }

    if is_flutter {
        return;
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

#[inline]
fn px_to_dp(px: i32, density_dpi: u32) -> f64 {
    f64::from(px) * 160.0 / f64::from(density_dpi.max(1))
}

#[inline]
fn color_l1_dist(a: [u8; 3], b: [u8; 3]) -> u32 {
    a[0].abs_diff(b[0]) as u32 + a[1].abs_diff(b[1]) as u32 + a[2].abs_diff(b[2]) as u32
}

fn horizontal_overlap_ratio(a: &Rect, b: &Rect) -> f64 {
    let min_w = a.width().min(b.width());
    if min_w <= 0 {
        return 0.0;
    }
    let overlap = (a.right.min(b.right) - a.left.max(b.left)).max(0);
    f64::from(overlap) / f64::from(min_w)
}

fn rect_contains(outer: &Rect, inner: &Rect) -> bool {
    !outer.is_empty()
        && !inner.is_empty()
        && outer.left <= inner.left + 2
        && outer.top <= inner.top + 2
        && outer.right >= inner.right - 2
        && outer.bottom >= inner.bottom - 2
}

#[derive(Debug, Clone, Copy)]
struct DetectedHairline {
    y_start: u32,
    y_end: u32,
    x_start: u32,
    x_end: u32,
    below_bg: [u8; 3],
}

/// Runs the 5 deterministic density & blank-media placeholder rules:
/// 1. `stacked-filter-chips`
/// 2. `excessive-input-gap`
/// 3. `excessive-divider-gap`
/// 4. `excessive-row-or-card-padding`
/// 5. `blank-media-placeholder`
fn run_density_and_media_audit(
    snapshot: &UiSnapshot,
    img: Option<&RgbaImage>,
    screen_width: u32,
    screen_height: u32,
    density_dpi: u32,
    strict_density: bool,
    findings: &mut Vec<AuditFinding>,
) {
    let severity = if strict_density {
        AuditSeverity::Error
    } else {
        AuditSeverity::Warn
    };

    let logical_w = if screen_width > 0 {
        screen_width
    } else if snapshot.screen_width > 0 {
        snapshot.screen_width
    } else {
        img.map_or(1080, RgbaImage::width)
    };
    let logical_h = if screen_height > 0 {
        screen_height
    } else if snapshot.screen_height > 0 {
        snapshot.screen_height
    } else {
        img.map_or(2400, RgbaImage::height)
    };

    // 1. stacked-filter-chips: >=4 sibling filter/toggle chips wrapping across >=2 rows (>84dp).
    check_stacked_filter_chips(snapshot, logical_w, logical_h, density_dpi, severity, findings);

    // 2. excessive-input-gap: stacked editable inputs with vertical border-to-border gap >14dp.
    check_excessive_input_gap(snapshot, density_dpi, severity, findings);

    // 3. excessive-divider-gap: hairline dividers with >12dp dead space below or between switches.
    check_excessive_divider_gap(
        snapshot,
        img,
        logical_w,
        logical_h,
        density_dpi,
        severity,
        findings,
    );

    // 4. excessive-row-or-card-padding: bloated grouped rows (>68dp w/ <36dp text) or >18dp card/header top gap.
    check_excessive_row_or_card_padding(
        snapshot,
        img,
        logical_w,
        logical_h,
        density_dpi,
        severity,
        findings,
    );

    // 5. blank-media-placeholder: >=96x96dp media tiles with near-uniform monochrome interior.
    if let Some(rgba) = img {
        check_blank_media_placeholders(
            snapshot,
            rgba,
            logical_w,
            logical_h,
            density_dpi,
            severity,
            findings,
        );
    }
}

fn check_stacked_filter_chips(
    snapshot: &UiSnapshot,
    logical_w: u32,
    logical_h: u32,
    density_dpi: u32,
    severity: AuditSeverity,
    findings: &mut Vec<AuditFinding>,
) {
    let vp_w_dp = px_to_dp(logical_w as i32, density_dpi).max(320.0);
    let vp_h_dp = px_to_dp(logical_h as i32, density_dpi).max(480.0);

    // Collect interactive chip-like candidates (excluding full-width buttons, switches, bottom nav).
    let mut by_depth: HashMap<u16, Vec<&UiNode>> = HashMap::new();
    for node in &snapshot.nodes {
        if node.package == "com.android.systemui"
            || node.bounds.is_empty()
            || node.scrollable
            || node.editable
            || !(node.clickable || node.checkable)
        {
            continue;
        }
        let role_lc = node.role.to_ascii_lowercase();
        if role_lc == "switch" || node.class_name.contains("Switch") {
            continue;
        }
        let (w_dp, h_dp) = node.bounds.dp_size(density_dpi);
        let top_dp = px_to_dp(node.bounds.top, density_dpi);
        // Bottom nav tabs sit in the bottom 15% of the screen; filter chips live above that.
        if top_dp > vp_h_dp * 0.85 {
            continue;
        }
        let visible_label = node.label.trim();
        let text = if !visible_label.is_empty() {
            visible_label
        } else {
            node.content_desc.trim()
        };
        let is_explicit_chip = node.checkable
            || node.selected
            || matches!(
                role_lc.as_str(),
                "checkbox" | "radio" | "tab" | "toggle" | "chip"
            );
        // Plain button-role chips must have a visible text label and compact pill width
        // (56dp..44% viewport width) so 2x2 half-width action CTA grids (e.g. Resume + Cast to TV)
        // and square 48x48dp icon transport buttons (Rewind/Pause/Forward/Stop) are never flagged.
        let is_compact_button_pill = role_lc == "button"
            && !visible_label.is_empty()
            && f64::from(w_dp) >= 56.0
            && f64::from(w_dp) <= (vp_w_dp * 0.44).min(180.0);
        if (is_explicit_chip || is_compact_button_pill)
            && !text.is_empty()
            && text.chars().count() <= 32
            && w_dp >= 36.0
            && f64::from(w_dp) <= (vp_w_dp * 0.72).min(240.0)
            && (28.0..=56.0).contains(&h_dp)
        {
            by_depth.entry(node.depth).or_default().push(node);
        }
    }

    for mut peers in by_depth.into_values() {
        if peers.len() < 4 {
            continue;
        }
        peers.sort_by_key(|n| (n.bounds.top, n.bounds.left));

        // Partition into tight vertically contiguous spatial clusters (row gap <= 16dp) so
        // unrelated controls (e.g. transport bar + bottom nav) are never merged together.
        let mut clusters: Vec<Vec<&UiNode>> = Vec::new();
        for node in peers {
            let attach = clusters.last().is_some_and(|cluster| {
                let max_bottom = cluster.iter().map(|n| n.bounds.bottom).max().unwrap_or(0);
                px_to_dp(node.bounds.top - max_bottom, density_dpi) <= 16.0
            });
            if attach {
                if let Some(cluster) = clusters.last_mut() {
                    cluster.push(node);
                }
            } else {
                clusters.push(vec![node]);
            }
        }

        for cluster in clusters {
            if cluster.len() < 4 {
                continue;
            }
            // Group into visual rows by center-Y proximity (<= 20dp).
            let mut rows: Vec<(f64, Vec<&UiNode>)> = Vec::new();
            for node in &cluster {
                let cy_dp = px_to_dp((node.bounds.top + node.bounds.bottom) / 2, density_dpi);
                if let Some(row) = rows.iter_mut().find(|(rcy, _)| (*rcy - cy_dp).abs() <= 20.0) {
                    row.1.push(*node);
                } else {
                    rows.push((cy_dp, vec![*node]));
                }
            }
            let row_count = rows.len();
            let has_multi_chip_row = rows.iter().any(|(_, r)| r.len() >= 2);
            let min_top = cluster.iter().map(|n| n.bounds.top).min().unwrap_or(0);
            let max_bottom = cluster.iter().map(|n| n.bounds.bottom).max().unwrap_or(0);
            let combined_h_dp = px_to_dp(max_bottom - min_top, density_dpi);

            if row_count >= 2 && has_multi_chip_row && combined_h_dp > 84.0 {
                let first = cluster[0];
                findings.push(AuditFinding {
                    severity,
                    rule: "stacked-filter-chips".to_string(),
                    ref_id: first.ref_id.clone(),
                    detail: format!(
                        "{} sibling filter chips wrap across {} rows ({:.1}dp > 84dp); replace with a compact dropdown or single-row segmented control",
                        cluster.len(),
                        row_count,
                        combined_h_dp
                    ),
                });
            }
        }
    }
}

fn is_editable_input_node(node: &UiNode) -> bool {
    if node.package == "com.android.systemui" || node.bounds.is_empty() {
        return false;
    }
    let role_lc = node.role.to_ascii_lowercase();
    node.editable
        || node.class_name.contains("EditText")
        || matches!(role_lc.as_str(), "textfield" | "input" | "edittext")
}

fn check_excessive_input_gap(
    snapshot: &UiSnapshot,
    density_dpi: u32,
    severity: AuditSeverity,
    findings: &mut Vec<AuditFinding>,
) {
    let mut inputs: Vec<&UiNode> = snapshot
        .nodes
        .iter()
        .filter(|n| is_editable_input_node(n))
        .collect();
    if inputs.len() < 2 {
        return;
    }
    inputs.sort_by_key(|n| (n.bounds.top, n.bounds.left));

    for pair in inputs.windows(2) {
        let prev = pair[0];
        let curr = pair[1];
        if horizontal_overlap_ratio(&prev.bounds, &curr.bounds) < 0.50 {
            continue;
        }
        let gap_px = curr.bounds.top - prev.bounds.bottom;
        if gap_px <= 0 {
            continue;
        }
        let gap_dp = px_to_dp(gap_px, density_dpi);
        if gap_dp <= 14.0 || gap_dp > 80.0 {
            continue;
        }

        // Guard: skip if an intervening heading, button, or switch separates two distinct form groups.
        let has_intervening_control = snapshot.nodes.iter().any(|n| {
            n.ref_id != prev.ref_id
                && n.ref_id != curr.ref_id
                && !n.bounds.is_empty()
                && n.bounds.top >= prev.bounds.bottom - 2
                && n.bounds.bottom <= curr.bounds.top + 2
                && horizontal_overlap_ratio(&n.bounds, &prev.bounds) >= 0.25
                && (n.clickable || n.checkable || !n.label.trim().is_empty())
        });
        if has_intervening_control {
            continue;
        }

        findings.push(AuditFinding {
            severity,
            rule: "excessive-input-gap".to_string(),
            ref_id: format!("{}+{}", prev.ref_id, curr.ref_id),
            detail: format!(
                "stacked editable inputs {:?} and {:?} have {:.1}dp vertical gap (> 14dp; tighten stacked field spacing to <= 6-10dp)",
                prev.label, curr.label, gap_dp
            ),
        });
    }
}

fn sample_row_mode_rgb(img: &RgbaImage, y: u32, x0: u32, x1: u32, step: u32) -> Option<[u8; 3]> {
    if y >= img.height() || x1 <= x0 {
        return None;
    }
    let mut buckets: HashMap<u16, ColorBucket> = HashMap::new();
    let mut x = x0;
    while x < x1 {
        let px = img.get_pixel(x, y).0;
        let rgb = [px[0], px[1], px[2]];
        buckets.entry(quantize_rgb5(rgb)).or_default().add(rgb);
        x += step.max(1);
    }
    buckets.values().max_by_key(|b| b.count).map(ColorBucket::mean_rgb)
}

fn row_uniform_match_fraction(
    img: &RgbaImage,
    y: u32,
    x0: u32,
    x1: u32,
    target: [u8; 3],
    max_dist: u32,
    step: u32,
) -> f64 {
    if y >= img.height() || x1 <= x0 {
        return 0.0;
    }
    let mut matched = 0u32;
    let mut total = 0u32;
    let mut x = x0;
    while x < x1 {
        let px = img.get_pixel(x, y).0;
        if color_l1_dist([px[0], px[1], px[2]], target) <= max_dist {
            matched += 1;
        }
        total += 1;
        x += step.max(1);
    }
    if total == 0 {
        0.0
    } else {
        f64::from(matched) / f64::from(total)
    }
}

/// Computes the vertical pixel span `[y_min, y_max)` of the active window from non-system UI
/// snapshot nodes so pixel scans automatically ignore dimmed backgrounds behind `ModalBottomSheet`
/// or `Dialog` scrims.
fn active_window_y_bounds_px(
    snapshot: &UiSnapshot,
    logical_h: u32,
    img_h: u32,
) -> (u32, u32) {
    let sy = f64::from(img_h) / f64::from(logical_h.max(1));
    let mut min_top = i32::MAX;
    let mut max_bottom = 0i32;
    for n in &snapshot.nodes {
        if n.package == "com.android.systemui" || n.bounds.is_empty() {
            continue;
        }
        // Ignore full-screen backdrop scrim nodes that cover the entire viewport with no label.
        if n.bounds.top <= 0
            && n.bounds.bottom >= logical_h as i32 - 4
            && n.label.trim().is_empty()
            && !n.scrollable
        {
            continue;
        }
        min_top = min_top.min(n.bounds.top);
        max_bottom = max_bottom.max(n.bounds.bottom);
    }
    if min_top >= max_bottom || min_top == i32::MAX {
        return (0, img_h);
    }
    let y0 = (f64::from(min_top) * sy).floor().clamp(0.0, f64::from(img_h)) as u32;
    let y1 = (f64::from(max_bottom) * sy)
        .ceil()
        .clamp(f64::from(y0), f64::from(img_h)) as u32;
    (y0, y1)
}

/// Scans an image for interior horizontal hairline dividers (`1..=3px` thick, spanning >60% of
/// image width, with identical background color immediately above and below the hairline so card
/// outer borders are excluded). Restricted to `[win_y0, win_y1)` to skip dimmed scrim regions.
fn detect_horizontal_hairlines(
    img: &RgbaImage,
    logical_h: u32,
    density_dpi: u32,
    win_y0: u32,
    win_y1: u32,
) -> Vec<DetectedHairline> {
    let (img_w, img_h) = img.dimensions();
    if img_w < 32 || img_h < 64 {
        return Vec::new();
    }
    let py_to_dp = (f64::from(logical_h) / f64::from(img_h)) * 160.0 / f64::from(density_dpi.max(1));
    let vp_h_dp = f64::from(img_h) * py_to_dp;
    let default_y_min = ((36.0 / py_to_dp).round() as u32).clamp(4, img_h.saturating_sub(8));
    let default_y_max = (((vp_h_dp - 80.0).max(40.0) / py_to_dp).round() as u32)
        .clamp(default_y_min, img_h.saturating_sub(6));
    let y_min = default_y_min.max(win_y0.saturating_add(4)).min(img_h.saturating_sub(6));
    let y_max = default_y_max.min(win_y1.saturating_sub(4)).max(y_min);
    let min_span = ((f64::from(img_w) * 0.60).ceil() as u32).max(16);
    let max_thickness = (3.0_f64.max((2.0 / py_to_dp).ceil())).min(5.0) as u32;

    let mut result = Vec::new();
    let mut y = y_min;
    while y < y_max {
        // Find longest uniform horizontal run on scanline y.
        let mut best_start = 0u32;
        let mut best_len = 0u32;
        let mut best_rgb = [0u8; 3];
        let mut run_start = 0u32;
        let first_px = img.get_pixel(0, y).0;
        let mut run_rgb = [first_px[0], first_px[1], first_px[2]];

        for x in 1..img_w {
            let px = img.get_pixel(x, y).0;
            let rgb = [px[0], px[1], px[2]];
            if color_l1_dist(rgb, run_rgb) > 18 {
                let len = x - run_start;
                if len > best_len {
                    best_len = len;
                    best_start = run_start;
                    best_rgb = run_rgb;
                }
                run_start = x;
                run_rgb = rgb;
            }
        }
        let tail_len = img_w - run_start;
        if tail_len > best_len {
            best_len = tail_len;
            best_start = run_start;
            best_rgb = run_rgb;
        }

        if best_len < min_span {
            y += 1;
            continue;
        }
        let x0 = best_start;
        let x1 = best_start + best_len;
        let step = (best_len / 64).max(1);

        // Measure vertical thickness of this uniform line.
        let mut y_end = y + 1;
        while y_end < y_max && (y_end - y) <= max_thickness + 1 {
            let frac = row_uniform_match_fraction(img, y_end, x0, x1, best_rgb, 18, step);
            if frac >= 0.94 {
                y_end += 1;
            } else {
                break;
            }
        }
        let thickness = y_end - y;
        if thickness < 1 || thickness > max_thickness {
            y = y_end;
            continue;
        }

        // Guard: an interior hairline divider has the SAME background directly above and below it,
        // and the line itself contrasts visibly against that background (excludes card borders).
        let above_y = y.saturating_sub(2);
        let below_y = (y_end + 1).min(img_h - 1);
        if let (Some(above_bg), Some(below_bg)) = (
            sample_row_mode_rgb(img, above_y, x0, x1, step),
            sample_row_mode_rgb(img, below_y, x0, x1, step),
        ) {
            if color_l1_dist(above_bg, below_bg) <= 18
                && color_l1_dist(best_rgb, above_bg) >= 10
                && color_l1_dist(best_rgb, below_bg) >= 10
            {
                result.push(DetectedHairline {
                    y_start: y,
                    y_end,
                    x_start: x0,
                    x_end: x1,
                    below_bg,
                });
            }
        }

        y = y_end;
    }

    result
}

fn is_toggle_row_node(node: &UiNode, density_dpi: u32) -> bool {
    if node.package == "com.android.systemui" || node.bounds.is_empty() {
        return false;
    }
    let role_lc = node.role.to_ascii_lowercase();
    if role_lc == "switch" || node.class_name.contains("Switch") {
        return true;
    }
    let (w_dp, h_dp) = node.bounds.dp_size(density_dpi);
    node.checkable && w_dp >= 160.0 && (36.0..=96.0).contains(&h_dp)
}

fn check_excessive_divider_gap(
    snapshot: &UiSnapshot,
    img: Option<&RgbaImage>,
    logical_w: u32,
    logical_h: u32,
    density_dpi: u32,
    severity: AuditSeverity,
    findings: &mut Vec<AuditFinding>,
) {
    let mut flagged_toggle_divider_ys: Vec<u32> = Vec::new();
    let hairlines = img
        .map(|rgba| {
            let (win_y0, win_y1) = active_window_y_bounds_px(snapshot, logical_h, rgba.height());
            detect_horizontal_hairlines(rgba, logical_h, density_dpi, win_y0, win_y1)
        })
        .unwrap_or_default();

    // 1. Flag hairline dividers drawn between adjacent Switch / Toggleable rows inside a toggle group.
    let mut toggles: Vec<&UiNode> = snapshot
        .nodes
        .iter()
        .filter(|n| is_toggle_row_node(n, density_dpi))
        .collect();
    toggles.sort_by_key(|n| (n.bounds.top, n.bounds.left));

    if toggles.len() >= 2 {
        let img_h = img.map_or(logical_h, RgbaImage::height);
        let sy = f64::from(img_h) / f64::from(logical_h.max(1));

        for pair in toggles.windows(2) {
            let a = pair[0];
            let b = pair[1];
            if a.depth.abs_diff(b.depth) > 1 {
                continue;
            }
            if horizontal_overlap_ratio(&a.bounds, &b.bounds) < 0.40 {
                continue;
            }
            let gap_dp = px_to_dp(b.bounds.top - a.bounds.bottom, density_dpi);
            if gap_dp > 28.0 {
                continue;
            }

            let y_lo_px = ((f64::from(a.bounds.bottom) - 4.0 * f64::from(density_dpi) / 160.0) * sy)
                .floor()
                .max(0.0) as u32;
            let y_hi_px = ((f64::from(b.bounds.top) + 4.0 * f64::from(density_dpi) / 160.0) * sy)
                .ceil() as u32;

            let pixel_divider = hairlines
                .iter()
                .find(|h| h.y_start >= y_lo_px && h.y_start <= y_hi_px);
            let tree_divider = snapshot.nodes.iter().any(|n| {
                n.ref_id != a.ref_id
                    && n.ref_id != b.ref_id
                    && !n.bounds.is_empty()
                    && !n.clickable
                    && !n.checkable
                    && n.label.trim().is_empty()
                    && {
                        let (w_dp, h_dp) = n.bounds.dp_size(density_dpi);
                        h_dp <= 3.0
                            && f64::from(w_dp) >= px_to_dp(logical_w as i32, density_dpi) * 0.50
                            && n.bounds.top >= a.bounds.bottom - 6
                            && n.bounds.bottom <= b.bounds.top + 6
                    }
            });

            if pixel_divider.is_some() || tree_divider {
                if let Some(hl) = pixel_divider {
                    flagged_toggle_divider_ys.push(hl.y_start);
                }
                findings.push(AuditFinding {
                    severity,
                    rule: "excessive-divider-gap".to_string(),
                    ref_id: format!("{}+{}", a.ref_id, b.ref_id),
                    detail: format!(
                        "hairline divider drawn between adjacent toggle rows {:?} and {:?}; omit dividers between switches inside a toggle group",
                        a.label, b.label
                    ),
                });
            }
        }
    }

    // 2. Measure uniform empty background rows directly underneath each detected hairline divider.
    if let Some(rgba) = img {
        let (_, img_h) = rgba.dimensions();
        let py_to_dp =
            (f64::from(logical_h) / f64::from(img_h.max(1))) * 160.0 / f64::from(density_dpi.max(1));
        let max_scan_px = ((64.0 / py_to_dp).ceil() as u32).max(8);

        for hl in &hairlines {
            if flagged_toggle_divider_ys.contains(&hl.y_start) {
                continue;
            }
            let inset_x0 = hl.x_start.saturating_add(4);
            let inset_x1 = hl.x_end.saturating_sub(4);
            if inset_x1 <= inset_x0 + 8 {
                continue;
            }
            let step = ((inset_x1 - inset_x0) / 64).max(1);

            let mut empty_rows = 0u32;
            let mut hit_content = false;
            let mut scan_y = hl.y_end;
            let scan_limit = (hl.y_end + max_scan_px).min(img_h);

            while scan_y < scan_limit {
                let frac =
                    row_uniform_match_fraction(rgba, scan_y, inset_x0, inset_x1, hl.below_bg, 16, step);
                if frac >= 0.985 {
                    empty_rows += 1;
                    scan_y += 1;
                } else {
                    // Distinguish real content from a uniform transition to outer canvas background.
                    let row_mode = sample_row_mode_rgb(rgba, scan_y, inset_x0, inset_x1, step);
                    let is_uniform_other_bg = row_mode.is_some_and(|mode| {
                        row_uniform_match_fraction(rgba, scan_y, inset_x0, inset_x1, mode, 14, step)
                            >= 0.98
                    });
                    hit_content = !is_uniform_other_bg;
                    break;
                }
            }

            let dead_dp = f64::from(empty_rows) * py_to_dp;
            // Account for standard 10dp row padding + ~4-6dp font ascent/line-height top bearing
            // (~14-18.5dp measured ink-to-hairline distance on clean rows); flag >21dp dead space.
            if hit_content && dead_dp > 21.0 {
                let y_dp = f64::from(hl.y_start) * py_to_dp;
                findings.push(AuditFinding {
                    severity,
                    rule: "excessive-divider-gap".to_string(),
                    ref_id: format!("divider@y{:.0}dp", y_dp),
                    detail: format!(
                        "horizontal divider at y={:.0}dp has {:.1}dp empty background dead space underneath (> 21dp ink-to-hairline; tighten post-divider top padding to <= 8-10dp)",
                        y_dp, dead_dp
                    ),
                });
            }
        }
    }
}

fn check_excessive_row_or_card_padding(
    snapshot: &UiSnapshot,
    img: Option<&RgbaImage>,
    logical_w: u32,
    logical_h: u32,
    density_dpi: u32,
    severity: AuditSeverity,
    findings: &mut Vec<AuditFinding>,
) {
    let vp_w_dp = px_to_dp(logical_w as i32, density_dpi).max(320.0);

    // 4a. Grouped vertical list/settings/label rows where total height > 68dp while inner text < 36dp.
    let wide_rows: Vec<&UiNode> = snapshot
        .nodes
        .iter()
        .filter(|n| {
            if n.package == "com.android.systemui"
                || n.bounds.is_empty()
                || n.scrollable
                || n.editable
            {
                return false;
            }
            let (w_dp, h_dp) = n.bounds.dp_size(density_dpi);
            f64::from(w_dp) >= vp_w_dp * 0.65 && (44.0..=140.0).contains(&h_dp)
        })
        .collect();

    for row in &wide_rows {
        let (_, row_h_dp) = row.bounds.dp_size(density_dpi);
        if row_h_dp <= 68.0 {
            continue;
        }
        // Require row to be either interactive (clickable/checkable) or part of a grouped stack
        // of >=2 peer rows at the same depth so standalone hero/empty cards are never flagged.
        let has_stacked_peer = wide_rows.iter().any(|other| {
            other.ref_id != row.ref_id
                && other.depth == row.depth
                && horizontal_overlap_ratio(&row.bounds, &other.bounds) >= 0.70
                && {
                    let gap = (other.bounds.top - row.bounds.bottom)
                        .max(row.bounds.top - other.bounds.bottom);
                    gap >= -2 && px_to_dp(gap.max(0), density_dpi) <= 20.0
                }
        });
        if !(row.clickable || row.checkable || has_stacked_peer) {
            continue;
        }

        // Guard: skip rows hosting large media thumbnails (>=56x56dp) or stacked vertical action buttons.
        let has_large_media_child = snapshot.nodes.iter().any(|c| {
            c.ref_id != row.ref_id
                && rect_contains(&row.bounds, &c.bounds)
                && c.role.eq_ignore_ascii_case("image")
                && {
                    let (cw, ch) = c.bounds.dp_size(density_dpi);
                    cw >= 56.0 && ch >= 56.0
                }
        });
        if has_large_media_child {
            continue;
        }

        // Check enclosed child text nodes first (unmerged hierarchy).
        let child_texts: Vec<&UiNode> = snapshot
            .nodes
            .iter()
            .filter(|c| {
                c.ref_id != row.ref_id
                    && c.depth > row.depth
                    && rect_contains(&row.bounds, &c.bounds)
                    && !c.label.trim().is_empty()
                    && !c.role.eq_ignore_ascii_case("image")
            })
            .collect();

        if !child_texts.is_empty() {
            let min_t = child_texts.iter().map(|c| c.bounds.top).min().unwrap_or(0);
            let max_b = child_texts
                .iter()
                .map(|c| c.bounds.bottom)
                .max()
                .unwrap_or(0);
            let text_h_dp = px_to_dp(max_b - min_t, density_dpi);
            if text_h_dp > 0.0 && text_h_dp < 36.0 {
                let row_label = if !row.label.trim().is_empty() {
                    row.label.as_str()
                } else {
                    child_texts[0].label.as_str()
                };
                findings.push(AuditFinding {
                    severity,
                    rule: "excessive-row-or-card-padding".to_string(),
                    ref_id: row.ref_id.clone(),
                    detail: format!(
                        "grouped row {:?} is {:.1}dp tall (> 68dp) while inner text spans only {:.1}dp (< 36dp); tighten row vertical padding to 10dp",
                        row_label, row_h_dp, text_h_dp
                    ),
                });
            }
            continue;
        }

        // Merged leaf row fallback (Compose `mergeDescendants = true`): measure vertical ink span in screenshot.
        if let Some(rgba) = img {
            if !row.label.trim().is_empty() && row.label.lines().count() <= 2 {
                if let Some((x0, y0, x1, y1)) = map_bounds_to_image(
                    row.bounds,
                    logical_w,
                    logical_h,
                    rgba.width(),
                    rgba.height(),
                ) {
                    if let Some(ink_h_dp) =
                        measure_row_ink_height_dp(rgba, x0, y0, x1, y1, logical_h, density_dpi)
                    {
                        if ink_h_dp > 4.0 && ink_h_dp < 36.0 {
                            findings.push(AuditFinding {
                                severity,
                                rule: "excessive-row-or-card-padding".to_string(),
                                ref_id: row.ref_id.clone(),
                                detail: format!(
                                    "grouped row {:?} is {:.1}dp tall (> 68dp) while rendered text ink spans only {:.1}dp (< 36dp); tighten row vertical padding to 10dp",
                                    row.label, row_h_dp, ink_h_dp
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    // 4b-1. Section-header-to-card/row gap > 18dp (catches double-stacked header + card top spacing).
    let active_min_top_dp = snapshot
        .nodes
        .iter()
        .filter(|n| {
            n.package != "com.android.systemui"
                && !n.bounds.is_empty()
                && !(n.bounds.top <= 0 && n.bounds.bottom >= logical_h as i32 - 4 && n.label.trim().is_empty())
        })
        .map(|n| px_to_dp(n.bounds.top, density_dpi))
        .fold(f64::INFINITY, f64::min);

    for header in &snapshot.nodes {
        if header.package == "com.android.systemui"
            || header.bounds.is_empty()
            || header.clickable
            || header.checkable
            || header.editable
        {
            continue;
        }
        let role_lc = header.role.to_ascii_lowercase();
        if role_lc != "text" && role_lc != "heading" {
            continue;
        }
        let text = header.label.trim();
        let (_, h_dp) = header.bounds.dp_size(density_dpi);
        let left_dp = px_to_dp(header.bounds.left, density_dpi);
        let top_dp = px_to_dp(header.bounds.top, density_dpi);
        // Guard: exclude 20sp+ bold sheet/screen titles (h_dp >= 25dp) or the top title inside a
        // modal bottom sheet / centered dialog (active window starting >= 200dp down screen).
        let is_modal_top_title = active_min_top_dp.is_finite()
            && active_min_top_dp >= 200.0
            && (top_dp - active_min_top_dp) <= 40.0;
        if text.is_empty()
            || text.chars().count() > 36
            || text.contains('\n')
            || h_dp >= 25.0
            || left_dp > 40.0
            || top_dp < 56.0
            || is_modal_top_title
        {
            continue;
        }

        // Guard: exclude key-value row labels (e.g., ZincValueRow "Loaded Data" | "8 rules · 7 labels")
        // where a sibling non-clickable text node shares the same horizontal row on the right.
        let header_cy = (header.bounds.top + header.bounds.bottom) / 2;
        let has_inline_value_sibling = snapshot.nodes.iter().any(|other| {
            other.ref_id != header.ref_id
                && other.package != "com.android.systemui"
                && !other.bounds.is_empty()
                && !other.clickable
                && !other.checkable
                && !other.label.trim().is_empty()
                && other.bounds.left >= header.bounds.right - 4
                && {
                    let ocy = (other.bounds.top + other.bounds.bottom) / 2;
                    px_to_dp((ocy - header_cy).abs(), density_dpi) <= 16.0
                }
        });
        if has_inline_value_sibling {
            continue;
        }

        // Only evaluate headers directly above a wide grouped card or interactive row (>=65% viewport width).
        let nearest_card_or_row = snapshot
            .nodes
            .iter()
            .filter(|n| {
                n.ref_id != header.ref_id
                    && n.package != "com.android.systemui"
                    && !n.bounds.is_empty()
                    && n.bounds.top >= header.bounds.bottom
                    && {
                        let (nw_dp, nh_dp) = n.bounds.dp_size(density_dpi);
                        f64::from(nw_dp) >= vp_w_dp * 0.65
                            && nh_dp >= 44.0
                            && (n.clickable || n.checkable || nh_dp >= 64.0)
                    }
            })
            .min_by_key(|n| n.bounds.top);

        if let Some(target) = nearest_card_or_row {
            let gap_dp = px_to_dp(target.bounds.top - header.bounds.bottom, density_dpi);
            // Allow extra headroom (~8dp floating-label clearance) when the next node is an EditText.
            let max_gap_dp = if is_editable_input_node(target) { 24.0 } else { 18.0 };
            if gap_dp > max_gap_dp && gap_dp <= 56.0 {
                // Guard: skip if another visible node already occupies the space between header and target.
                let occupied = snapshot.nodes.iter().any(|n| {
                    n.ref_id != header.ref_id
                        && n.ref_id != target.ref_id
                        && !n.bounds.is_empty()
                        && n.bounds.top >= header.bounds.bottom - 2
                        && n.bounds.bottom <= target.bounds.top + 2
                        && (!n.label.trim().is_empty() || n.clickable || n.checkable)
                });
                if !occupied {
                    findings.push(AuditFinding {
                        severity,
                        rule: "excessive-row-or-card-padding".to_string(),
                        ref_id: header.ref_id.clone(),
                        detail: format!(
                            "section header {:?} has {:.1}dp dead vertical gap before next card/row (> {:.0}dp; target 6-12dp header-to-card spacing)",
                            text, gap_dp, max_gap_dp
                        ),
                    });
                }
            }
        }
    }

    // 4b-2. Card top border to first visible ink/chip > 21dp (pixel scan for double-stacked card top padding).
    if let Some(rgba) = img {
        check_card_top_dead_space_pixels(snapshot, rgba, logical_h, density_dpi, severity, findings);
    }
}

fn measure_row_ink_height_dp(
    img: &RgbaImage,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    logical_h: u32,
    density_dpi: u32,
) -> Option<f64> {
    let w = x1.saturating_sub(x0);
    let h = y1.saturating_sub(y0);
    if w < 24 || h < 16 {
        return None;
    }
    let step = (w / 64).max(1);
    let bg = sample_row_mode_rgb(img, y0 + 2.min(h - 1), x0 + 4, x1 - 4, step)?;
    // Sample central horizontal text band (15%..72%) to avoid leading icons and trailing switches.
    let tx0 = x0 + (w * 15 / 100);
    let tx1 = x0 + (w * 72 / 100);
    let mut first_ink: Option<u32> = None;
    let mut last_ink: Option<u32> = None;

    for y in (y0 + 2)..y1.saturating_sub(2) {
        let mut has_ink = false;
        let mut x = tx0;
        while x < tx1 {
            let px = img.get_pixel(x, y).0;
            if color_l1_dist([px[0], px[1], px[2]], bg) > 24 {
                has_ink = true;
                break;
            }
            x += step;
        }
        if has_ink {
            first_ink.get_or_insert(y);
            last_ink = Some(y);
        }
    }

    let (top, bot) = (first_ink?, last_ink?);
    let py_to_dp =
        (f64::from(logical_h) / f64::from(img.height().max(1))) * 160.0 / f64::from(density_dpi.max(1));
    Some(f64::from(bot - top + 1) * py_to_dp)
}

fn check_card_top_dead_space_pixels(
    snapshot: &UiSnapshot,
    img: &RgbaImage,
    logical_h: u32,
    density_dpi: u32,
    severity: AuditSeverity,
    findings: &mut Vec<AuditFinding>,
) {
    let (img_w, img_h) = img.dimensions();
    if img_w < 32 || img_h < 64 {
        return;
    }
    let py_to_dp = (f64::from(logical_h) / f64::from(img_h)) * 160.0 / f64::from(density_dpi.max(1));
    let vp_h_dp = f64::from(img_h) * py_to_dp;
    let (win_y0, win_y1) = active_window_y_bounds_px(snapshot, logical_h, img_h);
    let default_y_min = ((48.0 / py_to_dp).round() as u32).clamp(4, img_h.saturating_sub(8));
    let default_y_max = (((vp_h_dp - 80.0).max(52.0) / py_to_dp).round() as u32)
        .clamp(default_y_min, img_h.saturating_sub(8));
    let y_min = default_y_min.max(win_y0.saturating_add(2)).min(img_h.saturating_sub(8));
    let y_max = default_y_max.min(win_y1.saturating_sub(4)).max(y_min);
    let min_span = ((f64::from(img_w) * 0.65).ceil() as u32).max(24);
    let max_scan_px = ((60.0 / py_to_dp).ceil() as u32).max(12);
    let min_card_height_px = ((72.0 / py_to_dp).ceil() as u32).max(16);

    let mut y = y_min;
    while y < y_max {
        // Locate a card top border: uniform horizontal edge spanning >=65% width where canvas above
        // transitions to a distinct, brighter/neutral card surface below (e.g., #000000 -> #121214).
        let x0 = img_w / 10;
        let x1 = img_w - x0;
        let step = ((x1 - x0) / 48).max(1);

        let above_y = y.saturating_sub(2);
        let below_y = (y + 2).min(img_h - 1);
        let below_y2 = (y + 4).min(img_h - 1);
        let (Some(above_bg), Some(below_bg)) = (
            sample_row_mode_rgb(img, above_y, x0, x1, step),
            sample_row_mode_rgb(img, below_y, x0, x1, step),
        ) else {
            y += 1;
            continue;
        };

        let above_uniform = row_uniform_match_fraction(img, above_y, x0, x1, above_bg, 12, step);
        let below_uniform = row_uniform_match_fraction(img, below_y, x0, x1, below_bg, 12, step);
        // Ensure below_bg is genuine card interior fill (not a 1px border line at y+2).
        let below2_matches = row_uniform_match_fraction(img, below_y2, x0, x1, below_bg, 12, step);
        let border_line_rgb = sample_row_mode_rgb(img, y, x0, x1, step).unwrap_or(below_bg);
        let border_uniform = row_uniform_match_fraction(img, y, x0, x1, border_line_rgb, 14, step);

        // Distinct card fill below vs canvas above, with a crisp horizontal top edge at y (not still canvas).
        let is_card_top = above_uniform >= 0.96
            && below_uniform >= 0.96
            && below2_matches >= 0.94
            && border_uniform >= 0.94
            && color_l1_dist(border_line_rgb, above_bg) >= 8
            && color_l1_dist(above_bg, below_bg) >= 12
            && (x1 - x0) >= min_span
            && below_bg[0] as u32 + below_bg[1] as u32 + below_bg[2] as u32
                > above_bg[0] as u32 + above_bg[1] as u32 + above_bg[2] as u32;

        if !is_card_top {
            y += 1;
            continue;
        }

        // Guard 1: verify this box is a real multi-line card (>= 72dp tall), NOT a 48-56dp button
        // or OutlinedTextField (whose centered 16sp text naturally sits ~18-20dp from top edge).
        let probe_bottom_y = (y + min_card_height_px).min(img_h - 1);
        let returned_to_canvas_early = (y + 4..probe_bottom_y).any(|py| {
            row_uniform_match_fraction(img, py, x0, x1, above_bg, 16, step) >= 0.94
        });
        if returned_to_canvas_early {
            y += 4;
            continue;
        }

        // Guard 2: skip borders aligned with a clickable single-control button or EditText node.
        let y_dp = f64::from(y) * py_to_dp;
        let aligns_with_button_or_input = snapshot.nodes.iter().any(|n| {
            if n.package == "com.android.systemui" || n.bounds.is_empty() {
                return false;
            }
            let n_top_dp = px_to_dp(n.bounds.top, density_dpi);
            let (_, nh_dp) = n.bounds.dp_size(density_dpi);
            (n_top_dp - y_dp).abs() <= 6.0
                && (is_editable_input_node(n)
                    || ((n.clickable || n.checkable) && nh_dp < 72.0))
        });
        if aligns_with_button_or_input {
            y += 4;
            continue;
        }

        // Skip border pixels (1..3px) then count uniform card-bg dead rows before first ink/chip.
        let mut scan_y = y + 1;
        while scan_y < (y + 4).min(img_h)
            && row_uniform_match_fraction(img, scan_y, x0, x1, below_bg, 12, step) < 0.96
        {
            scan_y += 1;
        }
        let interior_start = scan_y;
        let mut empty_rows = 0u32;
        let mut hit_content = false;
        let scan_limit = (interior_start + max_scan_px).min(img_h);

        while scan_y < scan_limit {
            let frac = row_uniform_match_fraction(img, scan_y, x0, x1, below_bg, 14, step);
            if frac >= 0.985 {
                empty_rows += 1;
                scan_y += 1;
            } else {
                // Verify we hit actual content (not the card's bottom border returning to canvas).
                let row_mode = sample_row_mode_rgb(img, scan_y, x0, x1, step);
                let is_back_to_canvas = row_mode.is_some_and(|m| color_l1_dist(m, above_bg) <= 18);
                hit_content = !is_back_to_canvas;
                break;
            }
        }

        let top_dead_dp = f64::from(empty_rows) * py_to_dp;
        // Account for 10-14dp card top padding + ~5dp font ascent (~15-19dp ink distance);
        // flag >21dp dead top padding (capped at <=48dp to avoid centered empty-state cards).
        if hit_content && top_dead_dp > 21.0 && top_dead_dp <= 48.0 {
            findings.push(AuditFinding {
                severity,
                rule: "excessive-row-or-card-padding".to_string(),
                ref_id: format!("card@y{:.0}dp", y_dp),
                detail: format!(
                    "card top border at y={:.0}dp has {:.1}dp dead vertical padding before first visible content (> 21dp; avoid stacking card top padding with 48dp action alignment)",
                    y_dp, top_dead_dp
                ),
            });
        }

        // Advance past this card's top padding region so we don't re-trigger on the same border.
        y = (scan_y + 2).max(y + 4);
    }
}

fn is_media_keyword(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    [
        "poster",
        "cover",
        "artwork",
        "thumbnail",
        "backdrop",
        "album",
        "book",
        "movie",
        "episode",
        "show",
        "media",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

fn is_empty_state_copy(text: &str) -> bool {
    let lc = text.to_ascii_lowercase();
    [
        "empty",
        "nothing here",
        "all clear",
        "no items",
        "no results",
        "sign in",
        "welcome",
    ]
    .iter()
    .any(|kw| lc.contains(kw))
}

/// Computes `(max_channel_std, unique_rgb5_buckets)` over a cropped interior region.
fn region_color_variance(img: &RgbaImage, x0: u32, y0: u32, x1: u32, y1: u32) -> Option<(f64, usize)> {
    let w = x1.saturating_sub(x0);
    let h = y1.saturating_sub(y0);
    if w < 8 || h < 8 {
        return None;
    }
    let step = (w.max(h) / 48).max(1);
    let mut n = 0.0_f64;
    let mut sum = [0.0_f64; 3];
    let mut sum_sq = [0.0_f64; 3];
    let mut buckets: HashMap<u16, u32> = HashMap::new();

    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            let px = img.get_pixel(x, y).0;
            let rgb = [px[0], px[1], px[2]];
            *buckets.entry(quantize_rgb5(rgb)).or_default() += 1;
            for c in 0..3 {
                let v = f64::from(rgb[c]);
                sum[c] += v;
                sum_sq[c] += v * v;
            }
            n += 1.0;
            x += step;
        }
        y += step;
    }

    if n < 16.0 {
        return None;
    }
    let mut max_std = 0.0_f64;
    for c in 0..3 {
        let mean = sum[c] / n;
        let var = (sum_sq[c] / n - mean * mean).max(0.0);
        max_std = max_std.max(var.sqrt());
    }
    Some((max_std, buckets.len()))
}

fn check_blank_media_placeholders(
    snapshot: &UiSnapshot,
    img: &RgbaImage,
    logical_w: u32,
    logical_h: u32,
    density_dpi: u32,
    severity: AuditSeverity,
    findings: &mut Vec<AuditFinding>,
) {
    let (img_w, img_h) = img.dimensions();
    if img_w == 0 || img_h == 0 {
        return;
    }
    let vp_w_dp = px_to_dp(logical_w as i32, density_dpi).max(320.0);
    let vp_h_dp = px_to_dp(logical_h as i32, density_dpi).max(480.0);

    // Precompute large tile nodes (>=96x96dp, non-fullscreen) for peer-grid/carousel detection.
    let large_tiles: Vec<&UiNode> = snapshot
        .nodes
        .iter()
        .filter(|n| {
            if n.package == "com.android.systemui" || n.bounds.is_empty() || n.scrollable {
                return false;
            }
            let (w_dp, h_dp) = n.bounds.dp_size(density_dpi);
            w_dp >= 96.0
                && h_dp >= 96.0
                && !(f64::from(w_dp) >= vp_w_dp * 0.92 && f64::from(h_dp) >= vp_h_dp * 0.55)
        })
        .collect();

    for node in &large_tiles {
        let (w_dp, h_dp) = node.bounds.dp_size(density_dpi);
        let role_lc = node.role.to_ascii_lowercase();
        if is_empty_state_copy(&node.label) || is_empty_state_copy(&node.content_desc) {
            continue;
        }

        let explicit_media = role_lc == "image"
            || node.class_name.contains("ImageView")
            || is_media_keyword(&node.resource_id)
            || is_media_keyword(&node.content_desc)
            || is_media_keyword(&node.label);

        let has_matching_tile_peer = node.clickable
            && large_tiles.iter().any(|other| {
                if other.ref_id == node.ref_id || other.depth != node.depth || !other.clickable {
                    return false;
                }
                let (ow, oh) = other.bounds.dp_size(density_dpi);
                let aspect = w_dp / h_dp.max(1.0);
                (w_dp - ow).abs() <= 10.0
                    && (h_dp - oh).abs() <= 10.0
                    && (0.45..=2.2).contains(&aspect)
                    && f64::from(w_dp) <= vp_w_dp * 0.88
            });

        if !explicit_media && !has_matching_tile_peer {
            continue;
        }

        let Some((x0, y0, x1, y1)) =
            map_bounds_to_image(node.bounds, logical_w, logical_h, img_w, img_h)
        else {
            continue;
        };
        let bw = x1 - x0;
        let bh = y1 - y0;
        let ix0 = x0 + (bw / 10).max(2);
        let ix1 = x1.saturating_sub((bw / 10).max(2));
        let iy0 = y0 + (bh / 10).max(2);
        let iy1 = y1.saturating_sub((bh / 10).max(2));

        // Check full inset interior AND upper 60% artwork zone (catches blank poster boxes with
        // a title overlay painted at the bottom edge).
        let upper_y1 = (y0 + (bh * 62 / 100)).min(iy1);
        let full_var = region_color_variance(img, ix0, iy0, ix1, iy1);
        let upper_var = if upper_y1 > iy0 + 8 {
            region_color_variance(img, ix0, iy0, ix1, upper_y1)
        } else {
            None
        };

        let blank_stat = match (full_var, upper_var) {
            (Some((s, b)), _) if s < 4.5 && b <= 3 => Some((s, b)),
            (_, Some((s, b))) if s < 4.5 && b <= 3 && (h_dp * 0.62) >= 72.0 => Some((s, b)),
            _ => None,
        };

        if let Some((std_val, buckets)) = blank_stat {
            let label = if !node.label.trim().is_empty() {
                node.label.as_str()
            } else if !node.content_desc.trim().is_empty() {
                node.content_desc.as_str()
            } else {
                node.resource_id.as_str()
            };
            findings.push(AuditFinding {
                severity,
                rule: "blank-media-placeholder".to_string(),
                ref_id: node.ref_id.clone(),
                detail: format!(
                    "media tile {:?} ({:.0}x{:.0}dp) has near-uniform monochrome interior (std={:.2}, buckets={}); check missing cover artwork or broken image URL",
                    label, w_dp, h_dp, std_val, buckets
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

    #[test]
    fn flutter_screen_emits_flutter_semantics_hint_not_compose_test_tag() {
        // Realistic Flutter Android AccessibilityBridge hierarchy: FlutterView wrapper,
        // static labels as non-clickable android.view.View with content-desc (zero TextViews),
        // and >=3 clickable controls without Semantics(identifier: ...).
        let flutter_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node class="android.widget.FrameLayout" package="com.example.flutterapp" resource-id="android:id/content" bounds="[0,0][1080,2400]">
    <node class="io.flutter.embedding.android.FlutterView" package="com.example.flutterapp" bounds="[0,0][1080,2400]">
      <node class="android.view.View" package="com.example.flutterapp" clickable="false" text="" content-desc="ARENA TITLE" resource-id="" bounds="[48,160][400,220]" />
      <node class="android.view.View" package="com.example.flutterapp" clickable="false" text="" content-desc="READY TO PLAY" resource-id="" bounds="[48,240][480,300]" />
      <node class="android.widget.Button" package="com.example.flutterapp" clickable="true" text="" content-desc="PLAY" resource-id="" bounds="[48,400][480,560]" />
      <node class="android.widget.Button" package="com.example.flutterapp" clickable="true" text="" content-desc="MODE" resource-id="" bounds="[520,400][960,560]" />
      <node class="android.view.View" package="com.example.flutterapp" clickable="true" text="" content-desc="SETTINGS" resource-id="" bounds="[48,600][480,760]" />
    </node>
  </node>
</hierarchy>"#;

        // Works both when FlutterView is pruned (default) and when include_all=true retains it.
        for include_all in [false, true] {
            let snap = parse_fixture(flutter_xml, include_all);
            let report = audit_mobile_ui(&snap, 420);

            assert!(
                !report
                    .findings
                    .iter()
                    .any(|f| f.rule.starts_with("compose_")),
                "include_all={include_all}: Flutter screen must not emit compose_* rules, got: {:?}",
                report.findings
            );
            let flutter_hints: Vec<_> = report
                .findings
                .iter()
                .filter(|f| f.rule == "flutter_missing_semantic_ids")
                .collect();
            assert_eq!(flutter_hints.len(), 1, "include_all={include_all}");
            assert_eq!(flutter_hints[0].severity, AuditSeverity::Warn);
            assert!(flutter_hints[0].detail.contains("Semantics(identifier:"));
            assert!(!flutter_hints[0].detail.contains("Modifier.testTag"));
        }

        // Clean Flutter screen with Semantics(identifier: ...) emits zero missing-ID warnings.
        let clean_flutter_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<hierarchy rotation="0">
  <node class="io.flutter.embedding.android.FlutterView" package="com.example.flutterapp" bounds="[0,0][1080,2400]">
    <node class="android.view.View" package="com.example.flutterapp" clickable="false" text="" content-desc="ARENA TITLE" bounds="[48,160][400,220]" />
    <node class="android.view.View" package="com.example.flutterapp" clickable="false" text="" content-desc="READY TO PLAY" bounds="[48,240][480,300]" />
    <node class="android.widget.Button" package="com.example.flutterapp" clickable="true" text="" content-desc="PLAY" resource-id="btn_play" bounds="[48,400][480,560]" />
    <node class="android.widget.Button" package="com.example.flutterapp" clickable="true" text="" content-desc="MODE" resource-id="btn_mode" bounds="[520,400][960,560]" />
    <node class="android.view.View" package="com.example.flutterapp" clickable="true" text="" content-desc="SETTINGS" resource-id="btn_settings" bounds="[48,600][480,760]" />
  </node>
</hierarchy>"#;
        let clean_snap = parse_fixture(clean_flutter_xml, false);
        let clean_report = audit_mobile_ui(&clean_snap, 420);
        assert!(
            !clean_report
                .findings
                .iter()
                .any(|f| f.rule == "flutter_missing_semantic_ids" || f.rule.starts_with("compose_")),
            "expected no missing-id warnings on labeled Flutter screen, got: {:?}",
            clean_report.findings
        );
    }

    #[test]
    fn density_rule_stacked_filter_chips_and_strict_promotion() {
        // 320dpi => 2px per dp. 5 filter chips wrapping across 2 rows (row1 y=200..296, row2 y=312..408 => 208px = 104dp > 84dp).
        let chip = |id: &str, label: &str, rect: Rect| -> UiNode {
            let mut n = make_node(id, "checkbox", label, rect, true);
            n.checkable = true;
            n
        };
        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.app".to_string()),
            screen_width: 820,
            screen_height: 1800,
            total_raw_nodes: 5,
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![
                chip("c1", "All", Rect::new(24, 200, 180, 296)),
                chip("c2", "Review", Rect::new(196, 200, 396, 296)),
                chip("c3", "Trash", Rect::new(412, 200, 600, 296)),
                chip("c4", "Archived", Rect::new(24, 312, 240, 408)),
                chip("c5", "Unread", Rect::new(256, 312, 460, 408)),
            ],
        };

        let warn_report = audit_mobile_ui_with_options(
            &snap,
            320,
            None,
            820,
            1800,
            AuditOptions {
                include_wcag: false,
                strict_density: false,
            },
        );
        let hit = warn_report
            .findings
            .iter()
            .find(|f| f.rule == "stacked-filter-chips")
            .expect("expected stacked-filter-chips warning");
        assert_eq!(hit.severity, AuditSeverity::Warn);
        assert!(hit.detail.contains("dropdown"));

        let strict_report = audit_mobile_ui_with_options(
            &snap,
            320,
            None,
            820,
            1800,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(strict_report
            .findings
            .iter()
            .any(|f| f.rule == "stacked-filter-chips" && f.severity == AuditSeverity::Error));
        assert!(strict_report.errors >= 1);

        // Negative: 3 chips on a single row (48dp tall) must NOT trigger stacked-filter-chips.
        let clean_snap = UiSnapshot {
            nodes: snap.nodes[..3].to_vec(),
            ..snap
        };
        let clean_report = audit_mobile_ui_with_options(
            &clean_snap,
            320,
            None,
            820,
            1800,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(!clean_report
            .findings
            .iter()
            .any(|f| f.rule == "stacked-filter-chips"));

        // Negative 2: 2x2 half-width action CTA grid (Resume / Cast to TV / Saved / Mark Seen)
        // and 48x48dp icon-only transport buttons must NOT trigger stacked-filter-chips.
        let icon_btn = |id: &str, desc: &str, rect: Rect| -> UiNode {
            let mut n = make_node(id, "button", "", rect, true);
            n.content_desc = desc.to_string();
            n
        };
        let cta_and_transport = UiSnapshot {
            nodes: vec![
                // 2x2 action grid: each 188dp wide (~46% of 410dp viewport), 48dp tall.
                make_node("a1", "button", "Resume", Rect::new(24, 200, 400, 296), true),
                make_node("a2", "button", "Cast to TV", Rect::new(420, 200, 796, 296), true),
                make_node("a3", "button", "Saved", Rect::new(24, 316, 400, 412), true),
                make_node("a4", "button", "Mark Seen", Rect::new(420, 316, 796, 412), true),
                // 48x48dp icon transport controls (96x96px @ 320dpi).
                icon_btn("p1", "Rewind 15s", Rect::new(40, 1200, 136, 1296)),
                icon_btn("p2", "Pause", Rect::new(152, 1200, 248, 1296)),
                icon_btn("p3", "Forward 15s", Rect::new(264, 1200, 360, 1296)),
                icon_btn("p4", "Stop", Rect::new(376, 1200, 472, 1296)),
            ],
            ..clean_snap
        };
        let cta_report = audit_mobile_ui_with_options(
            &cta_and_transport,
            320,
            None,
            820,
            1800,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(
            !cta_report
                .findings
                .iter()
                .any(|f| f.rule == "stacked-filter-chips"),
            "2x2 CTA grid and icon transport bar must not trigger stacked-filter-chips, got: {:?}",
            cta_report.findings
        );
    }

    #[test]
    fn density_rule_excessive_input_gap_flags_over_14dp_and_allows_compact_6dp() {
        // 320dpi => 2px/dp. Two EditText inputs separated by 44px = 22dp (> 14dp).
        let input = |id: &str, label: &str, top: i32, bottom: i32| -> UiNode {
            let mut n = make_node(id, "textfield", label, Rect::new(32, top, 788, bottom), true);
            n.editable = true;
            n.class_name = "android.widget.EditText".to_string();
            n
        };
        let wide_gap_snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.app".to_string()),
            screen_width: 820,
            screen_height: 1800,
            total_raw_nodes: 2,
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![
                input("i1", "From", 200, 312),
                input("i2", "Subject", 356, 468),
            ],
        };

        let r_warn = audit_mobile_ui(&wide_gap_snap, 320);
        assert!(r_warn
            .findings
            .iter()
            .any(|f| f.rule == "excessive-input-gap" && f.severity == AuditSeverity::Warn));

        let r_strict = audit_mobile_ui_with_options(
            &wide_gap_snap,
            320,
            None,
            820,
            1800,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(r_strict
            .findings
            .iter()
            .any(|f| f.rule == "excessive-input-gap" && f.severity == AuditSeverity::Error));

        // Negative: compact 6dp gap (12px @ 320dpi) passes cleanly.
        let tight_snap = UiSnapshot {
            nodes: vec![
                input("i1", "From", 200, 312),
                input("i2", "Subject", 324, 436),
            ],
            ..wide_gap_snap
        };
        let r_clean = audit_mobile_ui_with_options(
            &tight_snap,
            320,
            None,
            820,
            1800,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(!r_clean
            .findings
            .iter()
            .any(|f| f.rule == "excessive-input-gap"));
    }

    #[test]
    fn density_rule_excessive_divider_gap_detects_post_divider_dead_space_and_toggle_dividers() {
        // 160dpi => 1px = 1dp. Card background #121214:
        // - Hairline #1 at y=120..122 with 16dp empty rows (normal 10dp row padding + font ascent) -> PASS
        // - Hairline #2 at y=200..202 with 26dp empty rows (>21dp) before ink at y=228..246 -> FAIL
        // - Hairline #3 at y=360..362 drawn between two Switch rows -> FAIL
        let mut img = RgbaImage::from_pixel(400, 600, image::Rgba([18, 18, 20, 255]));
        paint_box(&mut img, 20, 120, 380, 122, [46, 46, 54, 255]); // clean 10dp-padded row below
        paint_box(&mut img, 40, 138, 220, 154, [244, 244, 245, 255]); // 16dp below hairline -> OK

        paint_box(&mut img, 20, 200, 380, 202, [46, 46, 54, 255]); // 90% width hairline
        paint_box(&mut img, 40, 228, 220, 246, [244, 244, 245, 255]); // 26dp below hairline -> FAIL

        // Also place a hairline between two Switch rows at y=360..362.
        paint_box(&mut img, 20, 360, 380, 362, [46, 46, 54, 255]);
        paint_box(&mut img, 40, 370, 200, 386, [244, 244, 245, 255]); // tight 8dp below switch divider

        let png = encode_png(&img);
        let sw = |id: &str, label: &str, top: i32, bottom: i32| -> UiNode {
            let mut n = make_node(id, "switch", label, Rect::new(20, top, 380, bottom), true);
            n.checkable = true;
            n
        };
        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.app".to_string()),
            screen_width: 400,
            screen_height: 600,
            total_raw_nodes: 4,
            display_id: None,
            scale_factor: Some(1.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![
                make_node("top", "text", "Header", Rect::new(20, 60, 200, 80), false),
                sw("s1", "Skip Inbox", 310, 358),
                sw("s2", "Mark as read", 362, 410),
                make_node("bot", "button", "Save", Rect::new(20, 500, 380, 548), true),
            ],
        };

        let report = audit_mobile_ui_with_options(
            &snap,
            160,
            Some(&png),
            400,
            600,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        let div_hits: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == "excessive-divider-gap")
            .collect();
        assert_eq!(
            div_hits.len(),
            2,
            "expected 1 post-divider gap (y=200) + 1 toggle-group divider finding (and y=120 clean), got: {div_hits:?}"
        );
        assert!(div_hits.iter().all(|f| f.severity == AuditSeverity::Error));
        assert!(div_hits.iter().any(|f| f.detail.contains("empty background")));
        assert!(div_hits.iter().any(|f| f.detail.contains("toggle rows")));
    }

    #[test]
    fn density_rules_ignore_modal_scrim_buttons_value_rows_and_sheet_titles() {
        // 160dpi => 1px = 1dp.
        // 1. Background behind a ModalBottomSheet (y=0..340) has a huge 30dp divider gap at y=160 -> MUST BE IGNORED.
        // 2. Active ModalBottomSheet spans y=360..660 with:
        //    - Sheet title "New Gmail Label" (y=380..406, 26dp tall) above an EditText (y=430..482, 24dp gap) -> MUST PASS.
        //    - Key-value row "Loaded Data" (left) + "8 rules · 7 labels" (right) at y=500..520 above CTA at y=550 -> MUST PASS.
        //    - 52dp solid blue CTA button "Create Label" at y=550..602 with centered text at y=570..586 (20dp from top) -> MUST PASS.
        let mut img = RgbaImage::from_pixel(400, 700, image::Rgba([0, 0, 0, 255]));
        // Dimmed background list behind modal scrim (above y=360) with a 30dp gap after divider:
        paint_box(&mut img, 12, 100, 388, 300, [14, 14, 16, 255]);
        paint_box(&mut img, 20, 160, 380, 162, [40, 40, 48, 255]);
        paint_box(&mut img, 40, 194, 220, 210, [140, 140, 145, 255]);
        // Active modal sheet surface at y=360..680:
        paint_box(&mut img, 0, 360, 400, 680, [12, 12, 14, 255]);
        paint_box(&mut img, 24, 380, 220, 406, [244, 244, 245, 255]);
        // Solid blue 52dp CTA button at y=550..602 with centered white text at y=570..586:
        paint_box(&mut img, 20, 550, 380, 602, [37, 99, 235, 255]);
        paint_box(&mut img, 130, 570, 270, 586, [255, 255, 255, 255]);
        let png = encode_png(&img);

        let mut title = make_node("t_sheet", "text", "New Gmail Label", Rect::new(20, 380, 240, 406), false);
        title.depth = 2;
        let mut input = make_node("i_name", "textfield", "Label name", Rect::new(20, 430, 380, 482), true);
        input.editable = true;
        input.class_name = "android.widget.EditText".to_string();
        let mut kv_key = make_node("k1", "text", "Loaded Data", Rect::new(24, 500, 150, 520), false);
        kv_key.depth = 2;
        let mut kv_val = make_node("v1", "text", "8 rules · 7 labels", Rect::new(220, 500, 376, 520), false);
        kv_val.depth = 2;
        let cta = make_node("b_cta", "button", "Create Label", Rect::new(20, 550, 380, 602), true);

        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.app".to_string()),
            screen_width: 400,
            screen_height: 700,
            total_raw_nodes: 5,
            display_id: None,
            scale_factor: Some(1.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![title, input, kv_key, kv_val, cta],
        };

        let report = audit_mobile_ui_with_options(
            &snap,
            160,
            Some(&png),
            400,
            700,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        let density_hits: Vec<_> = report
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    f.rule.as_str(),
                    "excessive-divider-gap" | "excessive-row-or-card-padding"
                )
            })
            .collect();
        assert!(
            density_hits.is_empty(),
            "expected zero false positives on modal sheet scrim / CTA button / ZincValueRow / sheet title, got: {density_hits:?}"
        );
    }

    #[test]
    fn density_rule_excessive_row_or_card_padding_catches_bloated_rows_and_top_dead_space() {
        // 160dpi => 1px = 1dp.
        // Card top border at y=160 transitioning #000000 canvas -> #121214 card, with 26dp dead top
        // space before white text ink at y=188..204.
        let mut img = RgbaImage::from_pixel(400, 700, image::Rgba([0, 0, 0, 255]));
        paint_box(&mut img, 12, 160, 388, 360, [18, 18, 20, 255]); // card fill
        paint_box(&mut img, 12, 160, 388, 161, [36, 36, 40, 255]); // 1px card top border
        paint_box(&mut img, 28, 188, 220, 204, [244, 244, 245, 255]); // first text 27dp below border
        let png = encode_png(&img);

        let mut header = make_node("h1", "text", "Protection", Rect::new(16, 120, 140, 138), false);
        header.depth = 2;
        // Gap from header bottom (138) to row top (164) is 26dp (> 18dp).
        let mut bloated_row =
            make_node("r1", "button", "", Rect::new(12, 164, 388, 244), true); // 80dp tall (> 68dp)
        bloated_row.depth = 2;
        let mut inner_text =
            make_node("t1", "text", "Connected Mailboxes", Rect::new(28, 194, 240, 214), false); // 20dp tall (< 36dp)
        inner_text.depth = 3;

        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.app".to_string()),
            screen_width: 400,
            screen_height: 700,
            total_raw_nodes: 3,
            display_id: None,
            scale_factor: Some(1.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![header, bloated_row, inner_text],
        };

        let report = audit_mobile_ui_with_options(
            &snap,
            160,
            Some(&png),
            400,
            700,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        let pad_hits: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule == "excessive-row-or-card-padding")
            .collect();
        assert!(
            pad_hits.len() >= 2,
            "expected bloated row + top gap findings, got: {pad_hits:?}"
        );
        assert!(pad_hits.iter().any(|f| f.ref_id == "r1"));
        assert!(pad_hits.iter().any(|f| f.ref_id == "h1" || f.ref_id.starts_with("card@")));
        assert!(pad_hits.iter().all(|f| f.severity == AuditSeverity::Error));

        // Negative: compact 52dp row with 20dp inner text and 8dp header gap passes cleanly.
        let mut compact_img = RgbaImage::from_pixel(400, 700, image::Rgba([0, 0, 0, 255]));
        paint_box(&mut compact_img, 12, 146, 388, 220, [18, 18, 20, 255]);
        paint_box(&mut compact_img, 12, 146, 388, 147, [36, 36, 40, 255]);
        paint_box(&mut compact_img, 28, 156, 220, 174, [244, 244, 245, 255]); // 9dp below top border
        let compact_png = encode_png(&compact_img);

        let mut h_ok = make_node("h1", "text", "Protection", Rect::new(16, 120, 140, 138), false);
        h_ok.depth = 2;
        let mut r_ok = make_node("r1", "button", "", Rect::new(12, 146, 388, 198), true); // 52dp
        r_ok.depth = 2;
        let mut t_ok = make_node("t1", "text", "Connected Mailboxes", Rect::new(28, 160, 240, 180), false);
        t_ok.depth = 3;

        let ok_snap = UiSnapshot {
            nodes: vec![h_ok, r_ok, t_ok],
            ..snap
        };
        let ok_report = audit_mobile_ui_with_options(
            &ok_snap,
            160,
            Some(&compact_png),
            400,
            700,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(!ok_report
            .findings
            .iter()
            .any(|f| f.rule == "excessive-row-or-card-padding"));
    }

    #[test]
    fn density_rule_blank_media_placeholder_flags_monochrome_poster_and_passes_artwork() {
        // 160dpi => 1px = 1dp. Two 140x200dp media poster tiles side by side:
        // Left tile: blank dark #141418 monochrome box -> flagged!
        // Right tile: rich multi-color cover gradient/stripes -> passes!
        let mut img = RgbaImage::from_pixel(400, 600, image::Rgba([0, 0, 0, 255]));
        paint_box(&mut img, 20, 120, 160, 320, [20, 20, 24, 255]); // blank poster
        for y in 120..320u32 {
            for x in 180..320u32 {
                let r = ((x - 180) * 255 / 140) as u8;
                let g = ((y - 120) * 200 / 200) as u8;
                let b = 210u8;
                img.put_pixel(x, y, image::Rgba([r, g, b, 255]));
            }
        }
        let png = encode_png(&img);

        let mut blank_tile =
            make_node("m1", "image", "Missing Cover", Rect::new(20, 120, 160, 320), true);
        blank_tile.resource_id = "poster_1".to_string();
        let mut rich_tile =
            make_node("m2", "image", "Valid Cover", Rect::new(180, 120, 320, 320), true);
        rich_tile.resource_id = "poster_2".to_string();

        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.media".to_string()),
            screen_width: 400,
            screen_height: 600,
            total_raw_nodes: 2,
            display_id: None,
            scale_factor: Some(1.0),
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![blank_tile, rich_tile],
        };

        let r_warn = audit_mobile_ui_with_options(
            &snap,
            160,
            Some(&png),
            400,
            600,
            AuditOptions {
                include_wcag: false,
                strict_density: false,
            },
        );
        let hits: Vec<_> = r_warn
            .findings
            .iter()
            .filter(|f| f.rule == "blank-media-placeholder")
            .collect();
        assert_eq!(hits.len(), 1, "expected only blank tile m1 flagged, got: {hits:?}");
        assert_eq!(hits[0].ref_id, "m1");
        assert_eq!(hits[0].severity, AuditSeverity::Warn);

        let r_strict = audit_mobile_ui_with_options(
            &snap,
            160,
            Some(&png),
            400,
            600,
            AuditOptions {
                include_wcag: false,
                strict_density: true,
            },
        );
        assert!(r_strict
            .findings
            .iter()
            .any(|f| f.rule == "blank-media-placeholder"
                && f.ref_id == "m1"
                && f.severity == AuditSeverity::Error));
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ios_node(
        ref_id: &str,
        role: &str,
        label: &str,
        content_desc: &str,
        bounds: Rect,
        clickable: bool,
        editable: bool,
        checkable: bool,
    ) -> UiNode {
        UiNode {
            ref_id: ref_id.to_string(),
            role: role.to_string(),
            label: label.to_string(),
            content_desc: content_desc.to_string(),
            resource_id: format!("ios_{ref_id}"),
            class_name: match role {
                "button" => "XCUIElementTypeButton",
                "switch" => "XCUIElementTypeSwitch",
                "text_field" => "XCUIElementTypeTextField",
                "link" => "XCUIElementTypeLink",
                "slider" => "XCUIElementTypeSlider",
                _ => "XCUIElementTypeOther",
            }
            .to_string(),
            package: "com.example.ios".to_string(),
            bounds,
            depth: 2,
            clickable,
            editable,
            scrollable: false,
            checkable,
            checked: false,
            enabled: true,
            focused: false,
            selected: false,
            password: false,
        }
    }

    #[test]
    fn ios_hig_valid_44pt_controls_have_zero_false_positives_on_ipad_2x_and_iphone_3x() {
        // iPad 2.0x (768x1024 logical pt, 320dpi) AND iPhone Pro 3.0x (393x852 logical pt, 480dpi):
        // Valid 44x44pt Apple HIG controls MUST NOT be double-divided by Retina scale!
        for (screen_w, screen_h, scale, dpi) in [(768u32, 1024u32, 2.0f32, 320u32), (393, 852, 3.0, 480)] {
            let snap = UiSnapshot {
                platform: Platform::Ios,
                package: Some("com.example.ios".to_string()),
                screen_width: screen_w,
                screen_height: screen_h,
                total_raw_nodes: 5,
                display_id: None,
                scale_factor: Some(scale),
                coord_unit: Some(CoordUnit::LogicalPt),
                blocking_dialog: None,
                keyboard_visible: false,
                nodes: vec![
                    make_ios_node("e1", "button", "Save", "", Rect::new(16, 60, 60, 104), true, false, false),
                    make_ios_node("e2", "switch", "Notifications", "", Rect::new(16, 120, 67, 164), true, false, true),
                    make_ios_node("e3", "text_field", "Email", "", Rect::new(16, 180, 340, 224), true, true, false),
                    make_ios_node("e4", "link", "Privacy Policy", "", Rect::new(16, 240, 160, 284), true, false, false),
                    make_ios_node("e5", "slider", "", "Volume", Rect::new(16, 300, 300, 344), true, false, false),
                ],
            };

            let report = audit_mobile_ui(&snap, dpi);
            assert_eq!(
                report.errors, 0,
                "scale={scale} expected 0 errors for valid 44pt iOS controls, got: {:?}",
                report.findings
            );
            assert_eq!(
                report.warnings, 0,
                "scale={scale} expected 0 warnings for valid 44pt iOS controls, got: {:?}",
                report.findings
            );
            assert_eq!(report.density_dpi, dpi);

            // Passing physical pixel screenshot dimensions (screen_w*scale x screen_h*scale)
            // alongside the logical-point snapshot must ALSO yield zero false positives.
            let phys_w = (screen_w as f32 * scale).round() as u32;
            let phys_h = (screen_h as f32 * scale).round() as u32;
            let report_phys_dims = audit_mobile_ui_with_screenshot(
                &snap,
                dpi,
                None,
                phys_w,
                phys_h,
                false,
            );
            assert_eq!(
                report_phys_dims.findings.len(),
                0,
                "scale={scale} physical viewport dims should normalize to logical pt: {:?}",
                report_phys_dims.findings
            );
        }
    }

    #[test]
    fn ios_hig_catches_sub_44pt_targets_unlabeled_voiceover_clipped_and_overlapping() {
        // iPhone Pro 3.0x: logical 393x852 pt, physical 1179x2556 px.
        let snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.example.ios".to_string()),
            screen_width: 393,
            screen_height: 852,
            total_raw_nodes: 9,
            display_id: None,
            scale_factor: Some(3.0),
            coord_unit: Some(CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![
                // e1: 40x40 pt -> Warn (tap-target-below-44pt), NOT Error (>=32pt).
                make_ios_node("e1", "button", "Info", "", Rect::new(16, 60, 56, 100), true, false, false),
                // e2: 24x24 pt -> Error (tap-target-too-small, <32pt).
                make_ios_node("e2", "button", "Close", "", Rect::new(80, 60, 104, 84), true, false, false),
                // e3..e7: Unlabeled VoiceOver interactive controls (button, switch, text_field, link, slider),
                // all valid >=44pt so ONLY missing-a11y-label triggers on them.
                make_ios_node("e3", "button", "", "", Rect::new(16, 130, 60, 174), true, false, false),
                make_ios_node("e4", "switch", "", "", Rect::new(16, 190, 67, 234), true, false, true),
                make_ios_node("e5", "text_field", "", "", Rect::new(16, 250, 320, 294), true, true, false),
                make_ios_node("e6", "link", "", "", Rect::new(16, 310, 160, 354), true, false, false),
                make_ios_node("e7", "slider", "", "", Rect::new(16, 370, 300, 414), true, false, false),
                // e8: Clipped past 393pt logical right edge (even when caller passes 1179x2556 physical dims!).
                make_ios_node("e8", "button", "Next", "", Rect::new(360, 440, 420, 484), true, false, false),
                // e9 & e10: Heavily overlapping peer interactive targets in logical points (IoU > 0.45).
                make_ios_node("e9", "button", "Cancel", "", Rect::new(20, 520, 140, 564), true, false, false),
                make_ios_node("e10", "button", "Retry", "", Rect::new(28, 522, 148, 566), true, false, false),
            ],
        };

        // Pass physical pixel dims (1179x2556) to verify logical-pt viewport normalization catches e8!
        let report = audit_mobile_ui_with_screenshot(&snap, 480, None, 1179, 2556, false);

        assert!(
            report.findings.iter().any(|f| {
                f.ref_id == "e1"
                    && f.severity == AuditSeverity::Warn
                    && f.rule == "tap-target-below-44pt"
                    && f.detail.contains("40.0x40.0pt")
            }),
            "expected tap-target-below-44pt on e1, got: {:?}",
            report.findings
        );
        assert!(
            report.findings.iter().any(|f| {
                f.ref_id == "e2"
                    && f.severity == AuditSeverity::Error
                    && f.rule == "tap-target-too-small"
                    && f.detail.contains("24.0x24.0pt")
            }),
            "expected tap-target-too-small error on e2, got: {:?}",
            report.findings
        );
        for ref_id in ["e3", "e4", "e5", "e6", "e7"] {
            assert!(
                report.findings.iter().any(|f| {
                    f.ref_id == ref_id
                        && f.severity == AuditSeverity::Warn
                        && f.rule == "missing-a11y-label"
                        && f.detail.contains("VoiceOver")
                }),
                "expected VoiceOver missing-a11y-label on {ref_id}, got: {:?}",
                report.findings
            );
        }
        assert!(
            report.findings.iter().any(|f| {
                f.ref_id == "e8"
                    && f.severity == AuditSeverity::Warn
                    && f.rule == "clipped-bounds"
                    && f.detail.contains("393x852pt")
            }),
            "expected logical clipped-bounds on e8, got: {:?}",
            report.findings
        );
        assert!(
            report.findings.iter().any(|f| {
                f.ref_id == "e9+e10"
                    && f.severity == AuditSeverity::Warn
                    && f.rule == "overlapping-targets"
            }),
            "expected overlapping-targets on e9+e10, got: {:?}",
            report.findings
        );
    }

    #[test]
    fn android_material_48dp_vs_ios_hig_44pt_distinction_holds() {
        // A 45x45 logical unit button passes Apple HIG (44pt) on iOS, while a 45x45dp button
        // (135x135px @ 480dpi) warns on Android Material (48dp).
        let ios_snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.example.ios".to_string()),
            screen_width: 393,
            screen_height: 852,
            total_raw_nodes: 1,
            display_id: None,
            scale_factor: Some(3.0),
            coord_unit: Some(CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![make_ios_node(
                "e1",
                "button",
                "OK",
                "",
                Rect::new(20, 100, 65, 145),
                true,
                false,
                false,
            )],
        };
        let ios_report = audit_mobile_ui(&ios_snap, 480);
        assert_eq!(ios_report.findings.len(), 0, "45pt passes iOS HIG 44pt");

        let android_snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.android".to_string()),
            screen_width: 1080,
            screen_height: 2400,
            total_raw_nodes: 1,
            display_id: None,
            scale_factor: Some(3.0),
            coord_unit: Some(CoordUnit::PhysicalPx),
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![make_node("e1", "button", "OK", Rect::new(60, 300, 195, 435), true)],
        };
        let android_report = audit_mobile_ui(&android_snap, 480);
        assert_eq!(android_report.errors, 0);
        assert!(
            android_report
                .findings
                .iter()
                .any(|f| f.ref_id == "e1" && f.rule == "tap-target-below-48dp"),
            "45dp (135px @ 480dpi) must warn on Android Material 48dp: {:?}",
            android_report.findings
        );
    }

    #[test]
    fn ios_wcag_contrast_maps_logical_points_onto_2x_retina_screenshot() {
        // iPad 2.0x: logical 200x300 pt, physical 400x600 px screenshot.
        let mut img = RgbaImage::from_pixel(400, 600, image::Rgba([255, 255, 255, 255]));
        // Node e1 at logical [20, 40..120, 84] (100x44pt) -> physical [40, 80..240, 168].
        // Paint low-contrast gray #999999 on #bbbbbb (~1.42:1 -> wcag-contrast-too-low Error).
        paint_box(&mut img, 40, 80, 240, 168, [187, 187, 187, 255]);
        paint_box(&mut img, 80, 104, 200, 144, [153, 153, 153, 255]);
        let png = encode_png(&img);

        let snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.example.ios".to_string()),
            screen_width: 200,
            screen_height: 300,
            total_raw_nodes: 1,
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: Some(CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
            nodes: vec![make_ios_node(
                "e1",
                "button",
                "Low Contrast",
                "",
                Rect::new(20, 40, 120, 84),
                true,
                false,
                false,
            )],
        };

        // Pass physical screenshot dimensions (400, 600) to confirm WCAG + clipped checks normalize cleanly.
        let report = audit_snapshot_with_screenshot(&snap, Some(&png), 400, 600, true);
        assert_eq!(report.wcag_checks.len(), 1);
        assert!(!report.wcag_checks[0].passes_aa);
        assert!(report
            .findings
            .iter()
            .any(|f| f.ref_id == "e1" && f.rule == "wcag-contrast-too-low"));
        assert!(!report
            .findings
            .iter()
            .any(|f| f.rule.starts_with("tap-target") || f.rule == "clipped-bounds"));
    }
}
