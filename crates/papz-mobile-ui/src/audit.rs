//! Mobile UI & accessibility auditor (Material Design 48dp touch targets, unlabeled controls,
//! clipped/off-screen bounds, and overlapping interactive hit areas).

use papz_mobile_core::UiSnapshot;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Error,
    Warn,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub severity: AuditSeverity,
    pub rule: &'static str,
    pub ref_id: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MobileAuditReport {
    pub density_dpi: u32,
    pub interactive_nodes: usize,
    pub errors: usize,
    pub warnings: usize,
    pub findings: Vec<AuditFinding>,
}

/// Runs fast deterministic mobile layout and accessibility checks against a `UiSnapshot`.
#[must_use]
pub fn audit_mobile_ui(snapshot: &UiSnapshot, density_dpi: u32) -> MobileAuditReport {
    let dpi = if density_dpi == 0 { 420 } else { density_dpi };
    let mut findings = Vec::new();
    let interactive: Vec<_> = snapshot
        .nodes
        .iter()
        .filter(|n| n.is_interactive() && !n.bounds.is_empty())
        .collect();

    for node in &interactive {
        // 1. Touch target minimum size (Material 3 / WCAG 2.5.8: 48dp recommended, <36dp error).
        if node.clickable || node.checkable {
            let (w_dp, h_dp) = node.bounds.dp_size(dpi);
            if w_dp < 36.0 || h_dp < 36.0 {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Error,
                    rule: "tap-target-too-small",
                    ref_id: node.ref_id.clone(),
                    detail: format!(
                        "{} {:?} is {:.1}x{:.1}dp (minimum 48x48dp, critical <36dp)",
                        node.role, node.label, w_dp, h_dp
                    ),
                });
            } else if w_dp < 48.0 || h_dp < 48.0 {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Warn,
                    rule: "tap-target-below-48dp",
                    ref_id: node.ref_id.clone(),
                    detail: format!(
                        "{} {:?} is {:.1}x{:.1}dp (recommended >=48x48dp)",
                        node.role, node.label, w_dp, h_dp
                    ),
                });
            }
        }

        // 2. Unlabeled interactive control (hurts TalkBack / VoiceOver and AI grounding).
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
                rule: "missing-a11y-label",
                ref_id: node.ref_id.clone(),
                detail: format!(
                    "interactive {} (id={:?}) has no visible text or contentDescription",
                    node.role, node.resource_id
                ),
            });
        }

        // 3. Clipped / off-screen interactive control.
        if snapshot.screen_width > 0 && snapshot.screen_height > 0 {
            let sw = snapshot.screen_width as i32;
            let sh = snapshot.screen_height as i32;
            if node.bounds.left < 0
                || node.bounds.top < 0
                || node.bounds.right > sw
                || node.bounds.bottom > sh
            {
                findings.push(AuditFinding {
                    severity: AuditSeverity::Warn,
                    rule: "clipped-bounds",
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

    // 4. Heavily overlapping peer interactive controls (likely z-order/layout bug).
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
                    rule: "overlapping-targets",
                    ref_id: format!("{}+{}", a.ref_id, b.ref_id),
                    detail: format!(
                        "{} and {} overlap heavily (IoU={:.2})",
                        a.ref_id, b.ref_id, iou
                    ),
                });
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{Platform, Rect, UiNode};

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
    }
}
