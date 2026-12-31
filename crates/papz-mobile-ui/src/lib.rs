//! `papz-mobile-ui` — Semantic UI tree + diffing, pure-Rust WebP/dHash/SSIM pipeline,
//! Set-of-Mark overlays, and mobile layout/accessibility auditing.

#![forbid(unsafe_code)]

pub mod audit;
pub mod vision;
pub mod xml;

pub use audit::{audit_mobile_ui, AuditFinding, AuditSeverity, MobileAuditReport};
pub use vision::{
    annotate_set_of_mark, compare_visual_regression, compute_dhash, dhash_distance,
    encode_for_agent, wrap_preencoded_webp, AnnotatedScreen, EncodedImage, SetOfMarkEntry,
    SsimDiffResult, VisionError,
};
pub use xml::{
    format_node_line, format_snapshot, format_snapshot_diff, parse_android_bounds,
    parse_android_ui_xml, ParseUiOptions, UiParseError,
};
