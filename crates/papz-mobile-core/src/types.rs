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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSnapshot {
    pub platform: Platform,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub screen_width: u32,
    pub screen_height: u32,
    pub total_raw_nodes: usize,
    pub nodes: Vec<UiNode>,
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
