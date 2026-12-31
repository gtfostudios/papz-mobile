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
}

/// Encoding and display parameters for a hardware-accelerated live video stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoStreamConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    pub max_width: u32,
    pub max_fps: u32,
    pub bit_rate_bps: u32,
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
}
