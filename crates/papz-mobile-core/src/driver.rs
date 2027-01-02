//! Clean-room cross-platform mobile driver and optional capability extension traits.
//!
//! Defines the platform-neutral inspection, input, display, media, telemetry, and file-transfer
//! contract shared by Android (`papz-mobile-adb`) and future iOS (`papz-mobile-ios`) backends
//! using native Rust RPITIT futures with zero external async-trait crates.

use crate::types::{DeviceDetails, MobileKey, Platform};
use serde::{Deserialize, Serialize};
use std::future::Future;

/// Advertised runtime capabilities for a concrete mobile device backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DriverCapabilities {
    pub virtual_displays: bool,
    pub video_stream: bool,
    pub audio_inject: bool,
    pub audio_capture: bool,
    pub clipboard: bool,
    pub file_transfer: bool,
    pub telemetry: bool,
    pub ios_native: bool,
}

/// Geometry and label parameters for provisioning a headless virtual display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDisplaySpec {
    pub width: u32,
    pub height: u32,
    pub density_dpi: u32,
    pub name: String,
    /// Enable Android 17+ (API 37+) freeform Desktop Windowing mode (`1 << 17`, omitting
    /// `OWN_CONTENT_ONLY` and `SHOULD_SHOW_SYSTEM_DECORATIONS`).
    #[serde(default)]
    pub desktop_mode: bool,
}

/// Video compression codec for hardware `MediaCodec` streaming (`PMV1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    #[default]
    H264,
    Hevc,
    Av1,
}

impl VideoCodec {
    #[must_use]
    pub const fn as_helper_arg(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
            Self::Av1 => "av1",
        }
    }
}

impl std::fmt::Display for VideoCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_helper_arg())
    }
}

impl std::str::FromStr for VideoCodec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "h264" | "avc" => Ok(Self::H264),
            "hevc" | "h265" => Ok(Self::Hevc),
            "av1" | "av01" => Ok(Self::Av1),
            other => Err(format!(
                "unsupported video codec {other:?}; expected h264, hevc, or av1"
            )),
        }
    }
}

/// Encoding and display parameters for a hardware-accelerated live video stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoStreamConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    pub max_width: u32,
    pub max_fps: u32,
    pub bit_rate_bps: u32,
    #[serde(default)]
    pub codec: VideoCodec,
}

/// Normalized screen orientation states across mobile operating systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceOrientation {
    Portrait,
    LandscapeLeft,
    PortraitUpsideDown,
    LandscapeRight,
}

/// Windowed performance and stability snapshot returned by telemetry-capable drivers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub janky_frame_pct: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p90_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_pss_kb: Option<u64>,
    pub recent_crashes: usize,
}

/// Classification of a captured application stability event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashKind {
    Crash,
    Anr,
    NativeCrash,
}

/// Structured application crash, ANR, or native tombstone entry (secrets redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashEntry {
    pub kind: CrashKind,
    pub timestamp: String,
    pub package: String,
    pub summary: String,
    pub stack_excerpt: String,
}

/// Windowed frame timing and jank statistics parsed from `dumpsys gfxinfo <pkg> framestats`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GfxStats {
    pub package: String,
    pub total_frames: u64,
    pub janky_frames: u64,
    pub janky_pct: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p90_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<f32>,
}

/// Activity Manager launch classification reported by `am start -W`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchState {
    Cold,
    Warm,
    Hot,
    #[default]
    Unknown,
}

/// App startup timing metrics reported by `am start -W [-S]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupMetrics {
    pub component: String,
    pub launch_state: LaunchState,
    pub total_time_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_time_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub this_time_ms: Option<u64>,
}

/// Process memory footprint and object counts parsed from `dumpsys meminfo <pkg>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemInfoMetrics {
    pub package: String,
    pub total_pss_kb: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_rss_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub java_heap_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_heap_kb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub views: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activities: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_contexts: Option<u64>,
}

/// Normalized thermal throttling severity reported by Android `thermalservice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalStatus {
    None,
    Light,
    Moderate,
    Severe,
    Critical,
    Emergency,
    Shutdown,
    #[default]
    Unknown,
}

/// Device battery, charging, and thermal throttling snapshot.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SystemHealth {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_level_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_temp_c: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_status: Option<String>,
    pub plugged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugged_source: Option<String>,
    pub thermal_status: ThermalStatus,
}

/// Metadata entry returned when listing a remote directory on a target device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteFileEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

/// Base platform-agnostic mobile device driver contract for inspection and input.
pub trait DeviceDriver: Send + Sync {
    type Error: std::error::Error + Send + Sync + 'static;

    /// Returns the operating system targeted by this driver.
    fn platform(&self) -> Platform;

    /// Returns the stable transport serial or UDID identifying the bound device.
    fn serial(&self) -> &str;

    /// Returns the feature matrix supported by this driver and connected OS version.
    fn capabilities(&self) -> DriverCapabilities;

    /// Queries extended runtime metadata (OS version, screen geometry, foreground app).
    fn device_details(&self) -> impl Future<Output = Result<DeviceDetails, Self::Error>> + Send;

    /// Captures a lossless PNG frame from the default or specified display.
    fn capture_screenshot_png(
        &self,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;

    /// Dumps the raw platform accessibility hierarchy (Android XML or iOS JSON/XML).
    fn dump_ui_hierarchy(
        &self,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<String, Self::Error>> + Send;

    /// Injects a tap at native device coordinates on the default or specified display.
    fn tap(
        &self,
        x: i32,
        y: i32,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Injects a linear swipe gesture between two native device coordinates.
    fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Enters UTF-8 text into the currently focused editable control.
    fn input_text(
        &self,
        text: &str,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Dispatches a normalized hardware or navigation key event.
    fn press_key(
        &self,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Optional extension for drivers supporting focus-isolated headless virtual displays.
pub trait VirtualDisplayExt: DeviceDriver {
    /// Creates a new virtual display and returns its assigned display ID.
    fn create_virtual_display(
        &self,
        spec: &VirtualDisplaySpec,
    ) -> impl Future<Output = Result<u32, Self::Error>> + Send;

    /// Tears down a previously created virtual display by ID.
    fn destroy_virtual_display(
        &self,
        display_id: u32,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Optional extension for drivers supporting hardware-encoded live video streams.
pub trait VideoStreamExt: DeviceDriver {
    /// Starts streaming encoded video frames according to `config`.
    fn start_video_stream(
        &self,
        config: &VideoStreamConfig,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Stops an active video stream on the default or specified display.
    fn stop_video_stream(
        &self,
        display_id: Option<u32>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Optional extension for clipboard, orientation, and deterministic demo-mode controls.
pub trait SystemStateExt: DeviceDriver {
    /// Reads the current device clipboard contents.
    fn get_clipboard(&self) -> impl Future<Output = Result<String, Self::Error>> + Send;

    /// Replaces the device clipboard contents.
    fn set_clipboard(&self, text: &str) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Applies an explicit screen orientation lock.
    fn set_orientation(
        &self,
        orientation: DeviceOrientation,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Enables or disables clean status-bar demo mode for flake-free visual snapshots.
    fn set_demo_mode(&self, enabled: bool) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

/// Optional extension for frame-jank, memory, and crash/ANR telemetry collection.
pub trait TelemetryExt: DeviceDriver {
    /// Collects a windowed telemetry summary for the active or specified package.
    fn collect_telemetry(
        &self,
        package: Option<&str>,
    ) -> impl Future<Output = Result<TelemetrySummary, Self::Error>> + Send;
}

/// Optional extension for direct host-to-device file transfer without shell escaping.
pub trait FileTransferExt: DeviceDriver {
    /// Uploads raw file bytes to `remote_path` on the target device.
    fn push_file(
        &self,
        local_bytes: &[u8],
        remote_path: &str,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Downloads raw file bytes from `remote_path` on the target device.
    fn pull_file(
        &self,
        remote_path: &str,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;

    /// Lists files and subdirectories at `remote_path`.
    fn list_remote_dir(
        &self,
        remote_path: &str,
    ) -> impl Future<Output = Result<Vec<RemoteFileEntry>, Self::Error>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_capabilities_default_false_and_roundtrip_serde() {
        let caps = DriverCapabilities::default();
        assert!(!caps.virtual_displays);
        assert!(!caps.ios_native);

        let custom = DriverCapabilities {
            virtual_displays: true,
            clipboard: true,
            file_transfer: true,
            telemetry: true,
            ..DriverCapabilities::default()
        };
        let encoded = toml::to_string(&custom).unwrap();
        let decoded: DriverCapabilities = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded, custom);
    }

    #[test]
    fn telemetry_structs_roundtrip_toml_and_preserve_summary_compat() {
        let crash = CrashEntry {
            kind: CrashKind::NativeCrash,
            timestamp: "2026-04-12 14:30:00".to_string(),
            package: "com.example.app".to_string(),
            summary: "signal 11 (SIGSEGV)".to_string(),
            stack_excerpt: "#00 pc 0004a120 libfoo.so".to_string(),
        };
        let encoded = toml::to_string(&crash).unwrap();
        let decoded: CrashEntry = toml::from_str(&encoded).unwrap();
        assert_eq!(decoded, crash);

        let health = SystemHealth {
            battery_level_pct: Some(82),
            battery_temp_c: Some(31.5),
            battery_status: Some("charging".to_string()),
            plugged: true,
            plugged_source: Some("usb".to_string()),
            thermal_status: ThermalStatus::Light,
        };
        let h_enc = toml::to_string(&health).unwrap();
        let h_dec: SystemHealth = toml::from_str(&h_enc).unwrap();
        assert_eq!(h_dec, health);

        let summary: TelemetrySummary = toml::from_str("recent_crashes = 2\n").unwrap();
        assert_eq!(summary.recent_crashes, 2);
        assert_eq!(summary.package, None);
        assert_eq!(summary.total_pss_kb, None);
    }
}
