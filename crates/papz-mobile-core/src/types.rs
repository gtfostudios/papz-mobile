//! Platform-agnostic mobile device, geometry, and accessibility tree types.
//!
//! Shared across Android (`papz-mobile-adb`) and future iOS (`papz-mobile-ios`) backends so
//! MCP tools, snapshot diffing, Set-of-Mark annotations, and UI audits remain OS-neutral.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Target mobile operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Android,
    Ios,
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Android => f.write_str("android"),
            Self::Ios => f.write_str("ios"),
        }
    }
}

/// Physical or logical transport used to reach a mobile device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Usb,
    WirelessTcp,
    Emulator,
    Unknown,
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usb => f.write_str("usb"),
            Self::WirelessTcp => f.write_str("wireless"),
            Self::Emulator => f.write_str("emulator"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// Device connection state reported by ADB / CoreDevice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceState {
    Online,
    Offline,
    Unauthorized,
    Recovery,
    Sideload,
    Unknown,
}

impl fmt::Display for DeviceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Online => f.write_str("device"),
            Self::Offline => f.write_str("offline"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::Recovery => f.write_str("recovery"),
            Self::Sideload => f.write_str("sideload"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// Summary metadata for a connected mobile device or simulator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub serial: String,
    pub platform: Platform,
    pub transport: Transport,
    pub state: DeviceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_id: Option<String>,
}

/// Extended runtime details probed on an online device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDetails {
    pub info: DeviceInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_level: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen_width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub density_dpi: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreground_package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub foreground_activity: Option<String>,
}

/// Axis-aligned bounding rectangle in physical device pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    #[must_use]
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    #[must_use]
    pub const fn width(&self) -> i32 {
        let w = self.right - self.left;
        if w > 0 { w } else { 0 }
    }

    #[must_use]
    pub const fn height(&self) -> i32 {
        let h = self.bottom - self.top;
        if h > 0 { h } else { 0 }
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.width() <= 0 || self.height() <= 0
    }

    #[must_use]
    pub const fn center(&self) -> (i32, i32) {
        (
            self.left + (self.right - self.left) / 2,
            self.top + (self.bottom - self.top) / 2,
        )
    }

    /// Converts physical pixel dimensions into density-independent pixels (`dp`).
    #[must_use]
    pub fn dp_size(&self, density_dpi: u32) -> (f32, f32) {
        let scale = if density_dpi == 0 {
            1.0
        } else {
            density_dpi as f32 / 160.0
        };
        (self.width() as f32 / scale, self.height() as f32 / scale)
    }

    #[must_use]
    pub fn intersects(&self, other: &Self) -> bool {
        !self.is_empty()
            && !other.is_empty()
            && self.left < other.right
            && self.right > other.left
            && self.top < other.bottom
            && self.bottom > other.top
    }

    /// Intersection-over-Union ratio (`0.0..=1.0`) for overlap/hit-target checks.
    #[must_use]
    pub fn iou(&self, other: &Self) -> f32 {
        if !self.intersects(other) {
            return 0.0;
        }
        let ix = (self.right.min(other.right) - self.left.max(other.left)).max(0) as f64;
        let iy = (self.bottom.min(other.bottom) - self.top.max(other.top)).max(0) as f64;
        let inter = ix * iy;
        let area_a = (self.width() as f64) * (self.height() as f64);
        let area_b = (other.width() as f64) * (other.height() as f64);
        let union = area_a + area_b - inter;
        if union <= 0.0 {
            0.0
        } else {
            (inter / union) as f32
        }
    }

    /// Fraction (`0.0..=1.0`) of this rectangle lying within the `[0..screen_w, 0..screen_h]` viewport.
    ///
    /// Returns `0.0` if the rectangle is empty or completely off-screen, and `1.0` when viewport
    /// dimensions are unknown (`screen_w == 0 || screen_h == 0`) for non-empty rectangles.
    #[must_use]
    pub fn visible_fraction(&self, screen_w: u32, screen_h: u32) -> f32 {
        if self.is_empty() {
            return 0.0;
        }
        if screen_w == 0 || screen_h == 0 {
            return 1.0;
        }
        let left = i64::from(self.left).max(0);
        let top = i64::from(self.top).max(0);
        let right = i64::from(self.right).min(i64::from(screen_w));
        let bottom = i64::from(self.bottom).min(i64::from(screen_h));
        let inter_w = (right - left).max(0) as f64;
        let inter_h = (bottom - top).max(0) as f64;
        if inter_w <= 0.0 || inter_h <= 0.0 {
            return 0.0;
        }
        let area = (self.width() as f64) * (self.height() as f64);
        if area <= 0.0 {
            0.0
        } else {
            ((inter_w * inter_h) / area).clamp(0.0, 1.0) as f32
        }
    }
}

/// Coordinate space unit used by a platform's accessibility tree and input injection APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordUnit {
    #[default]
    PhysicalPx,
    LogicalPt,
}

impl fmt::Display for CoordUnit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PhysicalPx => f.write_str("px"),
            Self::LogicalPt => f.write_str("pt"),
        }
    }
}

/// Clamped pixel crop region extracted from an original device screenshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CropRegion {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Deterministic mapping from an agent-visible (optionally cropped and downscaled) screenshot
/// back to native device coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct CoordScaleHint {
    pub orig_width: u32,
    pub orig_height: u32,
    pub out_width: u32,
    pub out_height: u32,
    pub crop_x: u32,
    pub crop_y: u32,
    pub scale_x: f32,
    pub scale_y: f32,
}

impl CoordScaleHint {
    /// Maps a point `(x, y)` in the output image back to native device coordinates.
    #[must_use]
    pub fn to_device_coords(&self, x: f32, y: f32) -> (i32, i32) {
        let dx = (self.crop_x as f32 + x * self.scale_x).round() as i32;
        let dy = (self.crop_y as f32 + y * self.scale_y).round() as i32;
        (dx, dy)
    }

    /// Formats a concise single-line coordinate-mapping hint for vision/agent prompts.
    #[must_use]
    pub fn format_one_line(&self) -> String {
        let is_identity_scale =
            (self.scale_x - 1.0).abs() < 1e-4 && (self.scale_y - 1.0).abs() < 1e-4;
        let is_cropped = self.crop_x > 0
            || self.crop_y > 0
            || ((self.out_width as f32 * self.scale_x) - self.orig_width as f32).abs() > 1.5
            || ((self.out_height as f32 * self.scale_y) - self.orig_height as f32).abs() > 1.5;

        if !is_cropped && is_identity_scale {
            return format!(
                "coords: image={}x{} device={}x{} (1:1, tap x,y directly)",
                self.out_width, self.out_height, self.orig_width, self.orig_height
            );
        }

        if is_cropped {
            if is_identity_scale {
                format!(
                    "coords: image={}x{} crop=({},{}) device={}x{} -> device_x={}+x, device_y={}+y",
                    self.out_width,
                    self.out_height,
                    self.crop_x,
                    self.crop_y,
                    self.orig_width,
                    self.orig_height,
                    self.crop_x,
                    self.crop_y
                )
            } else {
                format!(
                    "coords: image={}x{} crop=({},{}) device={}x{} -> device_x={}+round(x*{:.3}), device_y={}+round(y*{:.3})",
                    self.out_width,
                    self.out_height,
                    self.crop_x,
                    self.crop_y,
                    self.orig_width,
                    self.orig_height,
                    self.crop_x,
                    self.scale_x,
                    self.crop_y,
                    self.scale_y
                )
            }
        } else {
            format!(
                "coords: image={}x{} device={}x{} -> device_x=round(x*{:.3}), device_y=round(y*{:.3})",
                self.out_width,
                self.out_height,
                self.orig_width,
                self.orig_height,
                self.scale_x,
                self.scale_y
            )
        }
    }
}

/// Platform-agnostic accessibility / semantics node extracted from a mobile screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNode {
    /// Stable per-snapshot reference (`e1`, `e2`, ...) usable with `mobile_tap` / `mobile_type`.
    pub ref_id: String,
    /// Normalized semantic role (`button`, `text_field`, `checkbox`, `switch`, `text`, `image`, `list`, `view`).
    pub role: String,
    /// Primary human-visible label (from `text` or `content-desc`, scrubbed for secrets & bidi).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    /// Optional secondary content description when distinct from `label`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_desc: String,
    /// Concise resource ID / Compose testTag / iOS accessibilityIdentifier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resource_id: String,
    /// Raw platform class name (e.g. `android.widget.Button`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub class_name: String,
    /// Owning app package / bundle identifier.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package: String,
    pub bounds: Rect,
    pub depth: u16,
    pub clickable: bool,
    pub editable: bool,
    pub scrollable: bool,
    pub checkable: bool,
    pub checked: bool,
    pub enabled: bool,
    pub focused: bool,
    pub selected: bool,
    pub password: bool,
}

impl UiNode {
    /// True when an agent can directly tap, type into, toggle, or scroll this node.
    #[must_use]
    pub const fn is_interactive(&self) -> bool {
        self.enabled && (self.clickable || self.editable || self.checkable || self.scrollable)
    }
}

/// Normalized snapshot of the currently visible mobile screen hierarchy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub platform: Platform,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub screen_width: u32,
    pub screen_height: u32,
    pub total_raw_nodes: usize,
    pub nodes: Vec<UiNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_factor: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coord_unit: Option<CoordUnit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_dialog: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keyboard_visible: bool,
}

impl UiSnapshot {
    /// Looks up a node by its snapshot reference (accepting `"e5"`, `"5"`, or `"[e5]"`).
    #[must_use]
    pub fn find_ref(&self, raw_ref: &str) -> Option<&UiNode> {
        let cleaned = raw_ref.trim().trim_matches(|c| c == '[' || c == ']');
        if let Some(found) = self
            .nodes
            .iter()
            .find(|n| n.ref_id.eq_ignore_ascii_case(cleaned))
        {
            return Some(found);
        }
        // Allow numeric Set-of-Mark indices ("1" -> "e1") as a convenience for vision models.
        if cleaned.chars().all(|c| c.is_ascii_digit()) && !cleaned.is_empty() {
            let prefixed = format!("e{cleaned}");
            return self.nodes.iter().find(|n| n.ref_id == prefixed);
        }
        None
    }
}

/// Normalized hardware / navigation key actions across mobile OSes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MobileKey {
    Back,
    Home,
    Recents,
    Enter,
    Delete,
    Tab,
    Escape,
    Power,
    Wakeup,
    Sleep,
    VolumeUp,
    VolumeDown,
    DpadUp,
    DpadDown,
    DpadLeft,
    DpadRight,
    DpadCenter,
    Raw(u32),
}

impl MobileKey {
    /// Parses common case-insensitive key names or numeric Android keycodes.
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        let norm = input.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "back" | "keycode_back" => Some(Self::Back),
            "home" | "keycode_home" => Some(Self::Home),
            "recents" | "app_switch" | "overview" | "keycode_app_switch" => Some(Self::Recents),
            "enter" | "return" | "keycode_enter" => Some(Self::Enter),
            "del" | "delete" | "backspace" | "keycode_del" => Some(Self::Delete),
            "tab" | "keycode_tab" => Some(Self::Tab),
            "esc" | "escape" | "keycode_escape" => Some(Self::Escape),
            "power" | "keycode_power" => Some(Self::Power),
            "wakeup" | "wake" | "keycode_wakeup" => Some(Self::Wakeup),
            "sleep" | "keycode_sleep" => Some(Self::Sleep),
            "volume_up" | "vol_up" | "keycode_volume_up" => Some(Self::VolumeUp),
            "volume_down" | "vol_down" | "keycode_volume_down" => Some(Self::VolumeDown),
            "up" | "dpad_up" | "keycode_dpad_up" => Some(Self::DpadUp),
            "down" | "dpad_down" | "keycode_dpad_down" => Some(Self::DpadDown),
            "left" | "dpad_left" | "keycode_dpad_left" => Some(Self::DpadLeft),
            "right" | "dpad_right" | "keycode_dpad_right" => Some(Self::DpadRight),
            "center" | "dpad_center" | "keycode_dpad_center" => Some(Self::DpadCenter),
            other => other.parse::<u32>().ok().map(Self::Raw),
        }
    }

    /// Maps a normalized key onto its Android `KEYCODE_*` numeric constant.
    #[must_use]
    pub const fn to_android_keycode(self) -> u32 {
        match self {
            Self::Home => 3,
            Self::Back => 4,
            Self::DpadUp => 19,
            Self::DpadDown => 20,
            Self::DpadLeft => 21,
            Self::DpadRight => 22,
            Self::DpadCenter => 23,
            Self::VolumeUp => 24,
            Self::VolumeDown => 25,
            Self::Power => 26,
            Self::Tab => 61,
            Self::Enter => 66,
            Self::Delete => 67,
            Self::Escape => 111,
            Self::Recents => 187,
            Self::Sleep => 223,
            Self::Wakeup => 224,
            Self::Raw(code) => code,
        }
    }
}

/// High-level swipe direction shortcuts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SwipeDirection {
    Up,
    Down,
    Left,
    Right,
}

impl SwipeDirection {
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "up" => Some(Self::Up),
            "down" => Some(Self::Down),
            "left" => Some(Self::Left),
            "right" => Some(Self::Right),
            _ => None,
        }
    }

    /// Computes safe `(x1, y1, x2, y2)` gesture endpoints inside a viewport avoiding OS edge bars.
    #[must_use]
    pub fn endpoints(self, width: u32, height: u32) -> (i32, i32, i32, i32) {
        let w = width.max(100) as i32;
        let h = height.max(100) as i32;
        let cx = w / 2;
        let cy = h / 2;
        match self {
            // Swipe finger UP to scroll content downward.
            Self::Up => (cx, (h * 72) / 100, cx, (h * 28) / 100),
            Self::Down => (cx, (h * 28) / 100, cx, (h * 72) / 100),
            Self::Left => ((w * 80) / 100, cy, (w * 20) / 100, cy),
            Self::Right => ((w * 20) / 100, cy, (w * 80) / 100, cy),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_visible_fraction_handles_full_partial_offscreen_empty_and_unknown_viewport() {
        // Fully inside viewport.
        let inside = Rect::new(100, 100, 300, 300);
        assert!((inside.visible_fraction(1080, 2400) - 1.0).abs() < 1e-6);

        // Unknown screen dimensions -> 1.0 for non-empty, 0.0 for empty.
        assert!((inside.visible_fraction(0, 2400) - 1.0).abs() < 1e-6);
        assert!((inside.visible_fraction(1080, 0) - 1.0).abs() < 1e-6);
        assert_eq!(Rect::new(10, 10, 10, 50).visible_fraction(0, 0), 0.0);

        // Half clipped off bottom edge: 100x200 rect from y=2300..2500 on 2400px tall screen -> 0.5.
        let half = Rect::new(0, 2300, 100, 2500);
        assert!((half.visible_fraction(1080, 2400) - 0.5).abs() < 1e-6);

        // 5% visible -> 0.05.
        let sliver = Rect::new(0, 2390, 100, 2590);
        assert!((sliver.visible_fraction(1080, 2400) - 0.05).abs() < 1e-6);

        // Completely off-screen -> 0.0.
        let off = Rect::new(1200, 100, 1400, 300);
        assert_eq!(off.visible_fraction(1080, 2400), 0.0);
    }

    #[test]
    fn coord_scale_hint_formats_one_line_and_maps_coordinates() {
        let one_to_one = CoordScaleHint {
            orig_width: 1080,
            orig_height: 2400,
            out_width: 1080,
            out_height: 2400,
            crop_x: 0,
            crop_y: 0,
            scale_x: 1.0,
            scale_y: 1.0,
        };
        assert!(one_to_one.format_one_line().contains("1:1"));

        let cropped_scaled = CoordScaleHint {
            orig_width: 1080,
            orig_height: 2400,
            out_width: 200,
            out_height: 300,
            crop_x: 100,
            crop_y: 400,
            scale_x: 2.0,
            scale_y: 2.0,
        };
        assert_eq!(cropped_scaled.to_device_coords(50.0, 75.0), (200, 550));
        let line = cropped_scaled.format_one_line();
        assert!(line.contains("crop=(100,400)"));
        assert!(line.contains("device_x=100+round(x*2.000)"));
        assert!(line.contains("device_y=400+round(y*2.000)"));
    }

    #[test]
    fn coord_unit_defaults_to_physical_px_and_ui_snapshot_serde_is_backward_compatible() {
        assert_eq!(CoordUnit::default(), CoordUnit::PhysicalPx);
        assert_eq!(CoordUnit::PhysicalPx.to_string(), "px");
        assert_eq!(CoordUnit::LogicalPt.to_string(), "pt");

        let legacy = r#"
platform = "android"
package = "com.example.legacy"
screen_width = 1080
screen_height = 2400
total_raw_nodes = 5
nodes = []
"#;
        let parsed: UiSnapshot = toml::from_str(legacy).unwrap();
        assert_eq!(parsed.display_id, None);
        assert_eq!(parsed.scale_factor, None);
        assert_eq!(parsed.coord_unit, None);
        assert_eq!(parsed.blocking_dialog, None);
        assert!(!parsed.keyboard_visible);

        // New optional/default fields must be omitted when None / false.
        let serialized = toml::to_string(&parsed).unwrap();
        assert!(!serialized.contains("display_id"));
        assert!(!serialized.contains("keyboard_visible"));
        assert!(!serialized.contains("blocking_dialog"));
    }
}
