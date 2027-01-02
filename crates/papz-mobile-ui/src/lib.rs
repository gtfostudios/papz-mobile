//! `papz-mobile-ui` — Semantic UI tree + diffing, pure-Rust WebP/dHash/SSIM pipeline,
//! Set-of-Mark overlays, contact sheets, zero-CDN HTML5 QA reports, and mobile layout/WCAG 2.1
//! accessibility auditing.

#![forbid(unsafe_code)]

pub mod audit;
pub mod report;
pub mod vision;
pub mod xml;

pub use audit::{
    audit_mobile_ui, audit_mobile_ui_with_options, audit_mobile_ui_with_screenshot,
    audit_snapshot_with_screenshot, wcag_contrast_ratio, wcag_passes_aa, wcag_passes_aaa,
    wcag_relative_luminance, AuditFinding, AuditOptions, AuditReport, AuditSeverity,
    MobileAuditReport, WcagContrastResult,
};
pub use report::{
    build_contact_sheet, build_visual_diff_strip, html_escape, render_qa_html_report, ContactTile,
    QaCaseReport, QaCaseStatus, QaHtmlReportData, QaTelemetryMetrics, ReportError,
};
pub use vision::{
    annotate_set_of_mark, annotate_set_of_mark_for_snapshot, annotate_set_of_mark_scaled,
    build_observation_bundle, compare_and_build_diff_strip, compare_visual_regression,
    compute_coord_scale_hint, compute_dhash, crop_and_prepare_screenshot, crop_png_bytes,
    dhash_distance, encode_for_agent, estimate_gemini_tiles, estimate_gemini_tokens,
    resolve_snapshot_pixel_scale, wrap_preencoded_webp, AnnotatedScreen, CoordScaleHint,
    CoordUnit, CropRegion, EncodedImage, ObservationBundle, ObservationImage, ObservationPreset,
    SetOfMarkEntry, SsimDiffResult, VisionError,
};
pub use xml::{
    find_by_selector, format_best_delta, format_node_line, format_snapshot, format_snapshot_diff,
    parse_android_bounds, parse_android_ui_xml, CompactDelta, ParseUiOptions, UiParseError,
    UiSelector,
};
