//! `papz-mobile-ui` — `yabby-xml` semantic UI tree + diffing, `piccy` WebP/dHash/SSIM pipeline,
//! `gtfo-font` Set-of-Mark overlays, and mobile layout/accessibility auditing.

#![forbid(unsafe_code)]

pub mod audit;
pub mod vision;
pub mod xml;

pub use audit::{audit_mobile_ui, AuditFinding, AuditSeverity, MobileAuditReport};
pub use vision::{
    annotate_set_of_mark, compare_visual_regression, compute_dhash, dhash_distance,
    encode_for_agent, AnnotatedScreen, EncodedImage, SetOfMarkEntry, VisionError,
};
pub use xml::{
    format_node_line, format_snapshot, format_snapshot_diff, parse_android_bounds,
    parse_android_ui_xml, ParseUiOptions, UiParseError,
};
