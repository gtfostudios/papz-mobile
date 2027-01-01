//! Contact-sheet compositing (backed by `piccy::compose_sheet_images`), 3-up visual regression
//! diff strips, and standalone zero-CDN Dark-Zinc HTML5 QA report rendering.

use std::fmt::Write as _;
use std::io::Cursor;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use image::ImageReader;
use piccy::sheet::{SheetCaptionPos, SheetFit, SheetOptions};
use piccy::{compose_sheet_images, SheetInput};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::audit::{AuditFinding, AuditSeverity, WcagContrastResult};

/// Dark-Zinc palette constants shared by contact sheets and standalone HTML5 QA reports.
const ZINC_CANVAS_BG: [u8; 4] = [9, 9, 11, 255]; // #09090B
const ZINC_CARD_BG: [u8; 4] = [24, 24, 27, 255]; // #18181B
const ZINC_CELL_BG: [u8; 4] = [17, 17, 20, 255]; // #111114
const ZINC_TEXT_FG: [u8; 4] = [228, 228, 231, 255]; // #E4E4E7
const ZINC_TITLE_FG: [u8; 4] = [250, 250, 250, 255]; // #FAFAFA
const EMERALD_FG: [u8; 4] = [52, 211, 153, 255]; // #34D399
const AMBER_FG: [u8; 4] = [251, 191, 36, 255]; // #FBBF24
const RED_FG: [u8; 4] = [248, 113, 113, 255]; // #F87171

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("contact sheet requires at least one tile")]
    EmptyTiles,
    #[error("failed to decode tile image: {0}")]
    Decode(String),
    #[error("piccy sheet compositor failed (code {0})")]
    SheetCompose(u32),
}

/// Single screenshot tile for `build_contact_sheet`.
#[derive(Debug, Clone)]
pub struct ContactTile {
    pub label: String,
    pub image_bytes: Vec<u8>,
    /// Optional caption text color (`[r, g, b, a]`); defaults to Zinc-200 (`#E4E4E7`).
    pub label_color: Option<[u8; 4]>,
}

impl ContactTile {
    #[must_use]
    pub fn new(label: impl Into<String>, image_bytes: Vec<u8>) -> Self {
        Self {
            label: label.into(),
            image_bytes,
            label_color: None,
        }
    }
}

/// Optional device/runtime telemetry metrics surfaced in the HTML QA report summary bar.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QaTelemetryMetrics {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_percent: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_used_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_total_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_jank_percent: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
}

/// Pass/warn/fail outcome for a single QA report case card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QaCaseStatus {
    #[default]
    Pass,
    Warn,
    Fail,
}

impl QaCaseStatus {
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }

    #[must_use]
    const fn css_class(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// Per-case verification data rendered inside an expandable `<details>` card.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QaCaseReport {
    pub id: String,
    pub title: String,
    pub status: QaCaseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssim: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_mime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_strip_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<AuditFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wcag_checks: Vec<WcagContrastResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Input payload for `render_qa_html_report`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QaHtmlReportData {
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_sheet_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<QaTelemetryMetrics>,
    #[serde(default)]
    pub cases: Vec<QaCaseReport>,
}

/// Composes `tiles` into a Dark-Zinc (`#09090B` canvas, `#18181B` card border/caption strip)
/// PNG contact sheet using `piccy::compose_sheet_images`.
///
/// `columns == 0` selects an automatic grid width; `max_tile_width > 0` caps each tile's content
/// width without upscaling smaller tiles.
pub fn build_contact_sheet(
    tiles: &[ContactTile],
    columns: u32,
    max_tile_width: u32,
) -> Result<Vec<u8>, ReportError> {
    if tiles.is_empty() {
        return Err(ReportError::EmptyTiles);
    }

    // Probe natural tile dimensions so `max_tile_width` acts strictly as an upper cap.
    let mut max_src_w = 0u32;
    for tile in tiles {
        let (w, _) = ImageReader::new(Cursor::new(&tile.image_bytes))
            .with_guessed_format()
            .map_err(|e| ReportError::Decode(e.to_string()))?
            .into_dimensions()
            .map_err(|e| ReportError::Decode(e.to_string()))?;
        max_src_w = max_src_w.max(w);
    }

    let cell_width = if max_tile_width > 0 {
        max_src_w.min(max_tile_width)
    } else {
        0
    };

    let inputs: Vec<SheetInput<'_>> = tiles
        .iter()
        .map(|tile| SheetInput {
            bytes: tile.image_bytes.as_slice(),
            label: (!tile.label.trim().is_empty()).then_some(tile.label.as_str()),
            label_color: tile.label_color,
        })
        .collect();

    let opts = SheetOptions {
        columns,
        cell_width,
        cell_height: 0,
        fit: SheetFit::Contain,
        gap: 16,
        border: 20,
        background: ZINC_CANVAS_BG,
        cell_bg: ZINC_CELL_BG,
        caption_height: 36,
        caption_bg: ZINC_CARD_BG,
        caption_fg: ZINC_TEXT_FG,
        caption_font_size: 14.0,
        caption_pos: SheetCaptionPos::Top,
        title: None,
        title_height: 0,
        title_fg: ZINC_TITLE_FG,
        tile_border_color: Some(ZINC_CARD_BG),
        ..SheetOptions::default()
    };

    let sheet = compose_sheet_images(&inputs, &opts, "png", 90, true, "fast")
        .map_err(ReportError::SheetCompose)?;
    Ok(sheet.bytes)
}

/// Composes a 3-up `Baseline | Current | Heatmap` visual regression strip PNG annotated with
/// the computed SSIM score.
pub fn build_visual_diff_strip(
    baseline_png: &[u8],
    current_png: &[u8],
    heatmap_png: &[u8],
    ssim: f64,
) -> Result<Vec<u8>, ReportError> {
    let clamped_ssim = if ssim.is_finite() {
        ssim.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let heatmap_color = if clamped_ssim >= 0.98 {
        EMERALD_FG
    } else if clamped_ssim >= 0.90 {
        AMBER_FG
    } else {
        RED_FG
    };
    let heatmap_label = format!("Heatmap (SSIM {:.4})", clamped_ssim);
    let inputs = [
        SheetInput {
            bytes: baseline_png,
            label: Some("Baseline"),
            label_color: Some(ZINC_TEXT_FG),
        },
        SheetInput {
            bytes: current_png,
            label: Some("Current"),
            label_color: Some(ZINC_TEXT_FG),
        },
        SheetInput {
            bytes: heatmap_png,
            label: Some(heatmap_label.as_str()),
            label_color: Some(heatmap_color),
        },
    ];

    let opts = SheetOptions {
        columns: 3,
        cell_width: 0,
        cell_height: 0,
        fit: SheetFit::Contain,
        gap: 14,
        border: 18,
        background: ZINC_CANVAS_BG,
        cell_bg: ZINC_CELL_BG,
        caption_height: 36,
        caption_bg: ZINC_CARD_BG,
        caption_fg: ZINC_TEXT_FG,
        caption_font_size: 14.0,
        caption_pos: SheetCaptionPos::Top,
        title: Some(format!("Visual Diff | SSIM {:.4}", clamped_ssim)),
        title_height: 40,
        title_fg: ZINC_TITLE_FG,
        tile_border_color: Some(ZINC_CARD_BG),
        ..SheetOptions::default()
    };

    let strip = compose_sheet_images(&inputs, &opts, "png", 90, true, "fast")
        .map_err(ReportError::SheetCompose)?;
    Ok(strip.bytes)
}

/// Escapes untrusted text for safe insertion into HTML element content and quoted attributes.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn detect_image_mime(bytes: &[u8], explicit: Option<&str>) -> &'static str {
    if let Some(raw) = explicit {
        match raw.trim().to_ascii_lowercase().as_str() {
            "image/webp" => return "image/webp",
            "image/png" => return "image/png",
            "image/jpeg" | "image/jpg" => return "image/jpeg",
            _ => {}
        }
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else if bytes.starts_with(b"\xFF\xD8\xFF") {
        "image/jpeg"
    } else {
        "image/png"
    }
}

fn to_data_uri(bytes: &[u8], explicit_mime: Option<&str>) -> String {
    let mime = detect_image_mime(bytes, explicit_mime);
    let b64 = BASE64_STANDARD.encode(bytes);
    format!("data:{mime};base64,{b64}")
}

/// Generates a standalone, zero-CDN, single-file Dark-Zinc HTML5 QA report with inline base64
/// images, summary metrics badges, optional contact sheet preview, and expandable per-case cards.
#[must_use]
pub fn render_qa_html_report(report: &QaHtmlReportData) -> String {
    // 1. Aggregate summary counters across all cases.
    let total_cases = report.cases.len();
    let passed_cases = report
        .cases
        .iter()
        .filter(|c| c.status == QaCaseStatus::Pass)
        .count();
    let warned_cases = report
        .cases
        .iter()
        .filter(|c| c.status == QaCaseStatus::Warn)
        .count();
    let failed_cases = report
        .cases
        .iter()
        .filter(|c| c.status == QaCaseStatus::Fail)
        .count();

    let mut audit_errors = 0usize;
    let mut audit_warnings = 0usize;
    let mut wcag_total = 0usize;
    let mut wcag_failures = 0usize;
    let mut ssim_sum = 0.0f64;
    let mut ssim_count = 0usize;

    for case in &report.cases {
        for f in &case.findings {
            match f.severity {
                AuditSeverity::Error => audit_errors += 1,
                AuditSeverity::Warn => audit_warnings += 1,
            }
        }
        wcag_total += case.wcag_checks.len();
        wcag_failures += case.wcag_checks.iter().filter(|w| !w.passes_aa).count();
        if let Some(s) = case.ssim.filter(|v| v.is_finite()) {
            ssim_sum += s;
            ssim_count += 1;
        }
    }
    let mean_ssim = if ssim_count > 0 {
        Some(ssim_sum / (ssim_count as f64))
    } else {
        None
    };

    let title_text = if report.title.trim().is_empty() {
        "Mobile QA Report"
    } else {
        report.title.trim()
    };
    let title_esc = html_escape(title_text);

    // 2. Emit standalone Dark-Zinc HTML5 document header & inline stylesheet (zero CDN assets).
    let mut html = String::with_capacity(8192);
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title_esc}</title>
<style>
:root {{
  --bg: #09090b;
  --surface: #18181b;
  --surface-alt: #111114;
  --border: #27272a;
  --text: #f4f4f5;
  --muted: #a1a1aa;
  --pass: #10b981;
  --warn: #f59e0b;
  --fail: #ef4444;
  --accent: #3b82f6;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 24px;
  background: var(--bg);
  color: var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  line-height: 1.5;
}}
.container {{ max-width: 1200px; margin: 0 auto; }}
header {{
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: flex-end;
  gap: 16px;
  padding-bottom: 18px;
  border-bottom: 1px solid var(--border);
}}
h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }}
.meta {{ display: flex; flex-wrap: wrap; gap: 10px; color: var(--muted); font-size: 0.85rem; }}
.meta span {{ background: var(--surface); border: 1px solid var(--border); border-radius: 6px; padding: 3px 8px; }}
.badges {{
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin: 20px 0;
}}
.badge {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
}}
.badge .k {{ font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
.badge .v {{ font-size: 1.35rem; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }}
.v.pass {{ color: var(--pass); }}
.v.warn {{ color: var(--warn); }}
.v.fail {{ color: var(--fail); }}
.panel {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 16px;
  margin-bottom: 20px;
}}
.panel h2 {{ margin: 0 0 12px 0; font-size: 1rem; color: var(--text); }}
.sheet-img, .case-img {{
  width: 100%;
  height: auto;
  display: block;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
}}
.telemetry {{
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  font-size: 0.85rem;
}}
.telemetry span {{
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 10px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}}
details.case-card {{
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 10px;
  margin-bottom: 12px;
  overflow: hidden;
}}
details.case-card.fail {{ border-left: 3px solid var(--fail); }}
details.case-card.warn {{ border-left: 3px solid var(--warn); }}
details.case-card.pass {{ border-left: 3px solid var(--pass); }}
details.case-card > summary {{
  list-style: none;
  cursor: pointer;
  padding: 13px 16px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  user-select: none;
}}
details.case-card > summary::-webkit-details-marker {{ display: none; }}
.case-title {{ display: flex; align-items: center; gap: 10px; font-weight: 600; }}
.pill {{
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.04em;
}}
.pill.pass {{ background: rgba(16, 185, 129, 0.16); color: var(--pass); }}
.pill.warn {{ background: rgba(245, 158, 11, 0.16); color: var(--warn); }}
.pill.fail {{ background: rgba(239, 68, 68, 0.16); color: var(--fail); }}
.case-stats {{ display: flex; gap: 10px; font-size: 0.8rem; color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
.case-body {{ padding: 0 16px 16px 16px; border-top: 1px solid var(--border); }}
.case-summary {{ color: var(--muted); margin: 12px 0; }}
.media-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; margin-top: 12px; }}
.media-box figcaption {{ font-size: 0.78rem; color: var(--muted); margin-bottom: 6px; }}
figure {{ margin: 0; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.84rem; }}
th, td {{ text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--border); }}
th {{ color: var(--muted); font-weight: 600; }}
.swatch {{
  display: inline-block;
  width: 12px;
  height: 12px;
  border-radius: 3px;
  border: 1px solid #52525b;
  vertical-align: middle;
  margin-right: 5px;
}}
.finding-list {{ list-style: none; padding: 0; margin: 12px 0 0 0; display: grid; gap: 6px; }}
.finding-list li {{
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 8px 10px;
  font-size: 0.84rem;
}}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }}
pre.notes {{
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px;
  overflow-x: auto;
  font-size: 0.8rem;
  color: var(--muted);
}}
footer {{ margin-top: 24px; color: var(--muted); font-size: 0.78rem; text-align: right; }}
</style>
</head>
<body>
<div class="container">
<header>
  <div>
    <h1>{title_esc}</h1>
  </div>
  <div class="meta">
"#
    );

    if let Some(pkg) = report.app_package.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(html, "<span>app: {}</span>", html_escape(pkg));
    }
    if let Some(model) = report.device_model.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(html, "<span>device: {}</span>", html_escape(model));
    }
    if let Some(serial) = report.device_serial.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(html, "<span>serial: {}</span>", html_escape(serial));
    }
    if let Some(os) = report.os_version.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(html, "<span>os: {}</span>", html_escape(os));
    }
    if let Some(ts) = report.generated_at.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(html, "<span>generated: {}</span>", html_escape(ts));
    }
    html.push_str("  </div>\n</header>\n");

    // 3. Summary metrics badges.
    let pass_cls = if failed_cases == 0 && warned_cases == 0 {
        "pass"
    } else if failed_cases > 0 {
        "fail"
    } else {
        "warn"
    };
    let audit_cls = if audit_errors > 0 {
        "fail"
    } else if audit_warnings > 0 {
        "warn"
    } else {
        "pass"
    };
    let wcag_cls = if wcag_failures > 0 { "fail" } else { "pass" };

    let _ = write!(
        html,
        r#"<section class="badges">
  <div class="badge"><div class="k">Cases</div><div class="v {pass_cls}">{passed_cases}/{total_cases} pass</div></div>
  <div class="badge"><div class="k">Failures / Warnings</div><div class="v {pass_cls}">{failed_cases} fail &middot; {warned_cases} warn</div></div>
  <div class="badge"><div class="k">Audit Findings</div><div class="v {audit_cls}">{audit_errors} err &middot; {audit_warnings} warn</div></div>
  <div class="badge"><div class="k">WCAG 2.1 AA</div><div class="v {wcag_cls}">{wcag_failures}/{wcag_total} fail</div></div>
"#
    );
    if let Some(ssim) = mean_ssim {
        let ssim_cls = if ssim >= 0.98 {
            "pass"
        } else if ssim >= 0.90 {
            "warn"
        } else {
            "fail"
        };
        let _ = writeln!(
            html,
            r#"  <div class="badge"><div class="k">Mean SSIM</div><div class="v {ssim_cls}">{ssim:.4}</div></div>"#
        );
    }
    html.push_str("</section>\n");

    // 4. Optional telemetry strip.
    if let Some(tel) = &report.telemetry {
        let mut pills = Vec::new();
        if let Some(bat) = tel.battery_percent {
            pills.push(format!("battery: {bat}%"));
        }
        if let Some(used) = tel.memory_used_mb {
            if let Some(total) = tel.memory_total_mb {
                pills.push(format!("mem: {used}/{total} MB"));
            } else {
                pills.push(format!("mem: {used} MB"));
            }
        }
        if let Some(fps) = tel.fps.filter(|v| v.is_finite()) {
            pills.push(format!("fps: {fps:.1}"));
        }
        if let Some(jank) = tel.frame_jank_percent.filter(|v| v.is_finite()) {
            pills.push(format!("jank: {jank:.2}%"));
        }
        if let Some(cpu) = tel.cpu_percent.filter(|v| v.is_finite()) {
            pills.push(format!("cpu: {cpu:.1}%"));
        }
        if !pills.is_empty() {
            html.push_str("<section class=\"panel\"><h2>Device Telemetry</h2><div class=\"telemetry\">");
            for pill in pills {
                let _ = write!(html, "<span>{}</span>", html_escape(&pill));
            }
            html.push_str("</div></section>\n");
        }
    }

    // 5. Optional inline contact sheet preview.
    if let Some(sheet) = report
        .contact_sheet_bytes
        .as_deref()
        .filter(|b| !b.is_empty())
    {
        let uri = to_data_uri(sheet, None);
        let _ = write!(
            html,
            r#"<section class="panel">
  <h2>Contact Sheet</h2>
  <img class="sheet-img" src="{uri}" alt="QA Contact Sheet">
</section>
"#
        );
    }

    // 6. Expandable per-case cards.
    html.push_str("<section>\n");
    for case in &report.cases {
        let open_attr = if case.status == QaCaseStatus::Fail {
            " open"
        } else {
            ""
        };
        let status_cls = case.status.css_class();
        let status_lbl = case.status.as_str();
        let id_esc = html_escape(&case.id);
        let case_title_esc = html_escape(if case.title.trim().is_empty() {
            &case.id
        } else {
            &case.title
        });

        let _ = write!(
            html,
            r#"<details class="case-card {status_cls}"{open_attr}>
  <summary>
    <span class="case-title"><span class="pill {status_cls}">{status_lbl}</span><span>{case_title_esc}</span><code>{id_esc}</code></span>
    <span class="case-stats">"#
        );
        if let Some(ms) = case.duration_ms {
            let _ = write!(html, "<span>{ms}ms</span>");
        }
        if let Some(s) = case.ssim.filter(|v| v.is_finite()) {
            let _ = write!(html, "<span>SSIM {s:.4}</span>");
        }
        let _ = write!(html, "<span>{} findings</span>", case.findings.len());
        html.push_str("</span>\n  </summary>\n  <div class=\"case-body\">\n");

        if let Some(summary) = case.summary.as_deref().filter(|s| !s.trim().is_empty()) {
            let _ = writeln!(
                html,
                "    <p class=\"case-summary\">{}</p>",
                html_escape(summary)
            );
        }

        let has_shot = case
            .screenshot_bytes
            .as_deref()
            .is_some_and(|b| !b.is_empty());
        let has_diff = case
            .diff_strip_bytes
            .as_deref()
            .is_some_and(|b| !b.is_empty());
        if has_shot || has_diff {
            html.push_str("    <div class=\"media-grid\">\n");
            if let Some(shot) = case.screenshot_bytes.as_deref().filter(|b| !b.is_empty()) {
                let uri = to_data_uri(shot, case.screenshot_mime.as_deref());
                let _ = writeln!(
                    html,
                    "      <figure class=\"media-box\"><figcaption>Screenshot</figcaption><img class=\"case-img\" src=\"{uri}\" alt=\"Screenshot for {case_title_esc}\"></figure>"
                );
            }
            if let Some(diff) = case.diff_strip_bytes.as_deref().filter(|b| !b.is_empty()) {
                let uri = to_data_uri(diff, None);
                let _ = writeln!(
                    html,
                    "      <figure class=\"media-box\"><figcaption>Visual Diff Strip</figcaption><img class=\"case-img\" src=\"{uri}\" alt=\"Visual diff for {case_title_esc}\"></figure>"
                );
            }
            html.push_str("    </div>\n");
        }

        if !case.findings.is_empty() {
            html.push_str("    <ul class=\"finding-list\">\n");
            for f in &case.findings {
                let sev_cls = match f.severity {
                    AuditSeverity::Error => "fail",
                    AuditSeverity::Warn => "warn",
                };
                let sev_lbl = match f.severity {
                    AuditSeverity::Error => "ERROR",
                    AuditSeverity::Warn => "WARN",
                };
                let _ = writeln!(
                    html,
                    "      <li><span class=\"pill {sev_cls}\">{sev_lbl}</span> <code>{}</code> [<code>{}</code>] {}</li>",
                    html_escape(&f.rule),
                    html_escape(&f.ref_id),
                    html_escape(&f.detail)
                );
            }
            html.push_str("    </ul>\n");
        }

        if !case.wcag_checks.is_empty() {
            html.push_str(
                "    <table><thead><tr><th>Ref</th><th>Label</th><th>FG / BG</th><th>Ratio</th><th>AA</th></tr></thead><tbody>\n",
            );
            for w in &case.wcag_checks {
                let aa_cls = if w.passes_aa { "pass" } else { "fail" };
                let aa_lbl = if w.passes_aa { "PASS" } else { "FAIL" };
                let [fr, fg, fb] = w.fg_rgb;
                let [br, bg, bb] = w.bg_rgb;
                let _ = writeln!(
                    html,
                    "      <tr><td><code>{}</code></td><td>{}</td><td><span class=\"swatch\" style=\"background:rgb({fr},{fg},{fb})\"></span>#{fr:02x}{fg:02x}{fb:02x} on <span class=\"swatch\" style=\"background:rgb({br},{bg},{bb})\"></span>#{br:02x}{bg:02x}{bb:02x}</td><td>{:.2}:1{}</td><td><span class=\"pill {aa_cls}\">{aa_lbl}</span></td></tr>",
                    html_escape(&w.ref_id),
                    html_escape(&w.label),
                    w.contrast_ratio,
                    if w.large_text { " (large)" } else { "" }
                );
            }
            html.push_str("    </tbody></table>\n");
        }

        if let Some(notes) = case.notes.as_deref().filter(|s| !s.trim().is_empty()) {
            let _ = writeln!(
                html,
                "    <pre class=\"notes\">{}</pre>",
                html_escape(notes)
            );
        }

        html.push_str("  </div>\n</details>\n");
    }
    html.push_str("</section>\n<footer>Generated standalone by papz-mobile-ui (zero external assets)</footer>\n</div>\n</body>\n</html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, RgbaImage};

    fn solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
        let img = RgbaImage::from_pixel(w, h, image::Rgba(rgba));
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    #[test]
    fn contact_sheet_builds_dark_zinc_png_and_caps_tile_width() {
        let tiles = vec![
            ContactTile::new("01 Login", solid_png(240, 480, [30, 41, 59, 255])),
            ContactTile::new("02 Home", solid_png(240, 480, [16, 185, 129, 255])),
            ContactTile::new("03 Settings", solid_png(240, 480, [99, 102, 241, 255])),
        ];

        let sheet_bytes = build_contact_sheet(&tiles, 2, 120).expect("build contact sheet");
        assert!(sheet_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let decoded = image::load_from_memory(&sheet_bytes).unwrap().to_rgba8();
        // Top-left corner pixel matches Dark-Zinc #09090B canvas.
        assert_eq!(decoded.get_pixel(0, 0).0, ZINC_CANVAS_BG);
        // Width for 2 columns capped at 120px each should stay compact (< 400px).
        assert!(decoded.width() > 240 && decoded.width() < 400);
        assert!(decoded.height() > 400);

        assert!(matches!(
            build_contact_sheet(&[], 2, 120),
            Err(ReportError::EmptyTiles)
        ));
    }

    #[test]
    fn visual_diff_strip_builds_three_up_png() {
        let base = solid_png(120, 200, [20, 20, 24, 255]);
        let curr = solid_png(120, 200, [30, 30, 42, 255]);
        let heat = solid_png(120, 200, [220, 38, 38, 255]);

        let strip = build_visual_diff_strip(&base, &curr, &heat, 0.9412).expect("3-up strip");
        assert!(strip.starts_with(b"\x89PNG\r\n\x1a\n"));

        let decoded = image::load_from_memory(&strip).unwrap().to_rgba8();
        assert_eq!(decoded.get_pixel(0, 0).0, ZINC_CANVAS_BG);
        // 3 columns of 120px + gaps + outer border -> width > 360px.
        assert!(decoded.width() > 360);
        assert!(decoded.height() > 200);
    }

    #[test]
    fn html_report_is_standalone_zero_cdn_and_escapes_untrusted_strings() {
        let shot = solid_png(64, 96, [15, 23, 42, 255]);
        let sheet = build_contact_sheet(&[ContactTile::new("Step 1", shot.clone())], 1, 64).unwrap();
        let diff = build_visual_diff_strip(&shot, &shot, &shot, 0.995).unwrap();

        let data = QaHtmlReportData {
            title: "Nightly <QA> & \"Smoke\" Test".to_string(),
            generated_at: Some("2027-01-01T00:00:00Z".to_string()),
            device_serial: Some("emulator-5554<script>alert(1)</script>".to_string()),
            device_model: Some("Pixel 9 'Pro'".to_string()),
            app_package: Some("com.example.app".to_string()),
            os_version: Some("Android 16".to_string()),
            contact_sheet_bytes: Some(sheet),
            telemetry: Some(QaTelemetryMetrics {
                battery_percent: Some(87),
                memory_used_mb: Some(1420),
                memory_total_mb: Some(8192),
                frame_jank_percent: Some(1.25),
                fps: Some(59.8),
                cpu_percent: Some(14.2),
            }),
            cases: vec![QaCaseReport {
                id: "case-1".to_string(),
                title: "Checkout <script>evil()</script>".to_string(),
                status: QaCaseStatus::Fail,
                summary: Some("Low contrast CTA & layout warning".to_string()),
                duration_ms: Some(412),
                ssim: Some(0.995),
                screenshot_bytes: Some(shot),
                screenshot_mime: Some("image/png\" onload=\"evil()".to_string()),
                diff_strip_bytes: Some(diff),
                findings: vec![AuditFinding {
                    severity: AuditSeverity::Error,
                    rule: "wcag-contrast-too-low".to_string(),
                    ref_id: "e3".to_string(),
                    detail: "button \"Pay <Now>\" contrast 1.80:1".to_string(),
                }],
                wcag_checks: vec![WcagContrastResult {
                    ref_id: "e3".to_string(),
                    label: "Pay <Now>".to_string(),
                    fg_rgb: [120, 120, 120],
                    bg_rgb: [150, 150, 150],
                    contrast_ratio: 1.80,
                    large_text: false,
                    passes_aa: false,
                    passes_aaa: false,
                }],
                notes: Some("raw log: <b>not html</b>".to_string()),
            }],
        };

        let html = render_qa_html_report(&data);
        assert!(html.starts_with("<!DOCTYPE html>"));
        // Zero external CDN references.
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
        assert!(!html.contains("<script"));
        // Untrusted strings are properly escaped.
        assert!(html.contains("Nightly &lt;QA&gt; &amp; &quot;Smoke&quot; Test"));
        assert!(html.contains("emulator-5554&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Pixel 9 &#39;Pro&#39;"));
        assert!(html.contains("Checkout &lt;script&gt;evil()&lt;/script&gt;"));
        assert!(html.contains("Pay &lt;Now&gt;"));
        assert!(html.contains("raw log: &lt;b&gt;not html&lt;/b&gt;"));
        // Malicious MIME override falls back safely to detected image/png.
        assert!(!html.contains("onload="));
        assert!(html.contains("data:image/png;base64,"));
        // Telemetry & summary badges present.
        assert!(html.contains("battery: 87%"));
        assert!(html.contains("mem: 1420/8192 MB"));
        assert!(html.contains("0.9950"));
    }
}
