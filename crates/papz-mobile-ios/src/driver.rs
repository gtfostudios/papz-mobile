//! Unified iOS device driver (`IosDevice`) implementing `papz-mobile-core`'s
//! [`DeviceDriver`], [`SystemStateExt`], and [`TelemetryExt`] traits across macOS iOS Simulators
//! and USB-attached physical iOS devices, plus graceful cross-platform device discovery.

use crate::error::IosError;
#[cfg(feature = "idevice-host")]
use crate::host::coredevice_native::{
    capture_coredevice_screenshot_usb, get_coredevice_ui_style_usb, pull_coredevice_pasteboard_usb,
    rotate_coredevice_orientation_usb, set_coredevice_orientation_usb,
    set_coredevice_pasteboard_usb, set_coredevice_ui_style_usb, NativeImageFormat,
};
use crate::host::coredevice_native::{
    NativeOrientationState, NativeRotationDirection, NativeUiStyle,
};
use crate::host::installer::{AppFilter, InstalledAppInfo};
use crate::host::native_dvt::{DvtSysmonSnapshot, OsTraceEntry, OsTraceFilter};
use crate::host::HostProviderConfig;
use crate::lockdown::LockdownClient;
use crate::rsd::{
    detect_ddi_train, negotiate_ios_capabilities, negotiate_ios_capabilities_for_version,
    product_type_default_scale, DdiTrain, IosCapabilities, RsdHandshake,
};
use crate::simctl::{self, SimAppearance};
use crate::usbmux;
use crate::xctest::{PapzIosRunnerClient, SnapshotRequestOptions, DEFAULT_RUNNER_PORT};
use papz_mobile_core::{
    DeviceDetails, DeviceDriver, DeviceInfo, DeviceOrientation, DeviceState, DriverCapabilities,
    MobileKey, Platform, SystemStateExt, TelemetryExt, TelemetrySummary, Transport, UiSnapshot,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

/// Target iOS runtime kind bound by [`IosDevice`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IosTarget {
    /// macOS CoreSimulator instance identified by Simulator UDID.
    Simulator { udid: String },
    /// Physical iPhone/iPad reachable over `usbmuxd` (Linux, macOS, or Windows).
    PhysicalUsb { udid: String, device_id: u32 },
    /// Direct TCP `PapzIosRunner` endpoint (loopback tunnel, Desktop <-> WSL2 forward, or mock).
    DirectRunner { id: String, host: String, port: u16 },
}

impl IosTarget {
    /// Returns the device or simulator UDID.
    #[must_use]
    pub fn udid(&self) -> &str {
        match self {
            Self::Simulator { udid } | Self::PhysicalUsb { udid, .. } => udid.as_str(),
            Self::DirectRunner { id, .. } => id.as_str(),
        }
    }

    /// Returns the transport classification for [`DeviceInfo`].
    #[must_use]
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Simulator { .. } => Transport::Emulator,
            Self::PhysicalUsb { .. } => Transport::Usb,
            Self::DirectRunner { .. } => Transport::WirelessTcp,
        }
    }
}

/// Discovered iOS Simulator or USB-attached physical iOS device.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosDiscoveredDevice {
    pub target: IosTarget,
    pub info: DeviceInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ddi_train: Option<DdiTrain>,
    pub capabilities: IosCapabilities,
}

/// Ordered backend dispatch route for screenshot capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosScreenshotDispatch {
    /// macOS `xcrun simctl io screenshot` with `PapzIosRunner` fallback.
    SimctlThenRunner,
    /// `PapzIosRunner` HTTP screenshot only (DirectRunner or USB without `idevice-host`).
    RunnerOnly,
    /// `PapzIosRunner` HTTP screenshot with DVT `ScreenshotClient` fallback.
    RunnerThenDvt,
    /// iOS 26/27+ native `CoreDeviceScreenCapture` -> `PapzIosRunner` -> DVT `ScreenshotClient`.
    CoreDeviceThenRunnerThenDvt,
}

/// Ordered backend dispatch route for clipboard read/write (`SystemStateExt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosClipboardDispatch {
    /// macOS `xcrun simctl pbpaste`/`pbcopy` with `PapzIosRunner` fallback.
    SimctlThenRunner,
    /// `PapzIosRunner` HTTP clipboard endpoint.
    RunnerOnly,
    /// iOS 26/27+ native `CoreDevicePasteboard` (`promiseSecondary` + empty-frame skip) -> `PapzIosRunner`.
    CoreDeviceThenRunner,
}

/// Ordered backend dispatch route for device orientation control (`SystemStateExt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosOrientationDispatch {
    /// `PapzIosRunner` orientation endpoint.
    RunnerOnly,
    /// iOS 26/27+ native `CoreDeviceOrientation` (`devicecontrol`) -> `PapzIosRunner`.
    CoreDeviceThenRunner,
}

/// Ordered backend dispatch route for light/dark UI appearance control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosUiStyleDispatch {
    /// macOS `xcrun simctl ui <udid> appearance`.
    Simctl,
    /// iOS 26/27+ native `CoreDeviceConfiguration` (`configuration`).
    CoreDeviceNative,
    /// Unsupported for this target/OS/feature combination.
    Unsupported,
}

/// Ordered backend dispatch route for telemetry collection (`TelemetryExt`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosTelemetryDispatch {
    /// `PapzIosRunner` `/telemetry` (with `/health` 404 fallback).
    RunnerOnly,
    /// `PapzIosRunner` `/telemetry` with DVT `sysmontap` RSD fallback/enrichment.
    RunnerThenDvtSysmon,
}

/// Ordered backend dispatch route for application listing and installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosAppMgmtDispatch {
    /// macOS `xcrun simctl` (`install`/`listapps`).
    Simctl,
    /// USB Lockdown `installation_proxy` + AFC (`idevice-host`).
    UsbInstallationProxy,
    /// Unsupported for this target or missing `idevice-host` feature.
    Unsupported,
}

/// Pure, hardware-independent dispatch plan resolved from an [`IosTarget`], negotiated
/// [`IosCapabilities`], user native-CoreDevice preference, and `idevice-host` availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosDispatchPlan {
    pub screenshot: IosScreenshotDispatch,
    pub clipboard: IosClipboardDispatch,
    pub orientation: IosOrientationDispatch,
    pub ui_style: IosUiStyleDispatch,
    pub telemetry: IosTelemetryDispatch,
    pub app_management: IosAppMgmtDispatch,
}

impl IosDispatchPlan {
    /// Computes the deterministic dispatch plan for `target` and `caps`.
    ///
    /// Accepting `idevice_host_enabled` explicitly keeps dispatch resolution 100% unit-testable
    /// across iOS 17/18 and iOS 26/27+ profiles without physical hardware.
    #[must_use]
    pub fn resolve(
        target: &IosTarget,
        caps: &IosCapabilities,
        prefer_coredevice_native: bool,
        dvt_screenshot_fallback: bool,
        idevice_host_enabled: bool,
    ) -> Self {
        match target {
            IosTarget::Simulator { .. } => Self {
                screenshot: IosScreenshotDispatch::SimctlThenRunner,
                clipboard: IosClipboardDispatch::SimctlThenRunner,
                orientation: IosOrientationDispatch::RunnerOnly,
                ui_style: IosUiStyleDispatch::Simctl,
                telemetry: IosTelemetryDispatch::RunnerOnly,
                app_management: IosAppMgmtDispatch::Simctl,
            },
            IosTarget::DirectRunner { .. } => Self {
                screenshot: IosScreenshotDispatch::RunnerOnly,
                clipboard: IosClipboardDispatch::RunnerOnly,
                orientation: IosOrientationDispatch::RunnerOnly,
                ui_style: IosUiStyleDispatch::Unsupported,
                telemetry: IosTelemetryDispatch::RunnerOnly,
                app_management: IosAppMgmtDispatch::Unsupported,
            },
            IosTarget::PhysicalUsb { .. } => {
                let use_native = idevice_host_enabled && prefer_coredevice_native;
                let screenshot = if use_native && caps.screen_capture_service {
                    IosScreenshotDispatch::CoreDeviceThenRunnerThenDvt
                } else if idevice_host_enabled || dvt_screenshot_fallback {
                    if idevice_host_enabled {
                        IosScreenshotDispatch::RunnerThenDvt
                    } else {
                        IosScreenshotDispatch::RunnerOnly
                    }
                } else {
                    IosScreenshotDispatch::RunnerOnly
                };
                let clipboard = if use_native && caps.pasteboard_pull {
                    IosClipboardDispatch::CoreDeviceThenRunner
                } else {
                    IosClipboardDispatch::RunnerOnly
                };
                let orientation = if use_native && caps.device_control {
                    IosOrientationDispatch::CoreDeviceThenRunner
                } else {
                    IosOrientationDispatch::RunnerOnly
                };
                let ui_style = if use_native && caps.configuration_service {
                    IosUiStyleDispatch::CoreDeviceNative
                } else {
                    IosUiStyleDispatch::Unsupported
                };
                let telemetry = if idevice_host_enabled {
                    IosTelemetryDispatch::RunnerThenDvtSysmon
                } else {
                    IosTelemetryDispatch::RunnerOnly
                };
                let app_management = if idevice_host_enabled {
                    IosAppMgmtDispatch::UsbInstallationProxy
                } else {
                    IosAppMgmtDispatch::Unsupported
                };
                Self {
                    screenshot,
                    clipboard,
                    orientation,
                    ui_style,
                    telemetry,
                    app_management,
                }
            }
        }
    }
}

/// Returns `true` when `err` indicates `PapzIosRunner` could not be reached (connection refused,
/// socket I/O error, or connect/read timeout), qualifying for DVT fallback on physical USB.
#[must_use]
pub fn is_runner_unreachable_error(err: &IosError) -> bool {
    matches!(
        err,
        IosError::RunnerUnavailable(_) | IosError::Io(_) | IosError::Timeout(_)
    )
}

/// Unified iOS driver wrapping a macOS Simulator, a USB-attached physical device, or a direct
/// forwarded `PapzIosRunner` TCP endpoint.
#[derive(Debug, Clone)]
pub struct IosDevice {
    target: IosTarget,
    runner_port: u16,
    scale_factor: Option<f32>,
    product_type: Option<String>,
    os_version: Option<String>,
    ddi_train: DdiTrain,
    rsd_handshake: Option<RsdHandshake>,
    prefer_coredevice_native: bool,
    dvt_screenshot_fallback: bool,
}

impl IosDevice {
    /// Creates a driver targeting a macOS iOS Simulator UDID.
    #[must_use]
    pub fn simulator(udid: impl Into<String>) -> Self {
        Self {
            target: IosTarget::Simulator { udid: udid.into() },
            runner_port: DEFAULT_RUNNER_PORT,
            scale_factor: None,
            product_type: None,
            os_version: None,
            ddi_train: DdiTrain::Unknown,
            rsd_handshake: None,
            prefer_coredevice_native: true,
            dvt_screenshot_fallback: false,
        }
    }

    /// Creates a driver targeting a USB-attached physical iOS device.
    #[must_use]
    pub fn physical_usb(udid: impl Into<String>, device_id: u32) -> Self {
        Self {
            target: IosTarget::PhysicalUsb {
                udid: udid.into(),
                device_id,
            },
            runner_port: DEFAULT_RUNNER_PORT,
            scale_factor: None,
            product_type: None,
            os_version: None,
            ddi_train: DdiTrain::Unknown,
            rsd_handshake: None,
            prefer_coredevice_native: true,
            dvt_screenshot_fallback: false,
        }
    }

    /// Creates a driver targeting a direct TCP `PapzIosRunner` endpoint (e.g., `127.0.0.1:8468`
    /// or a Desktop <-> WSL2 forwarded runner).
    #[must_use]
    pub fn direct_runner(
        id: impl Into<String>,
        host: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            target: IosTarget::DirectRunner {
                id: id.into(),
                host: host.into(),
                port,
            },
            runner_port: port,
            scale_factor: None,
            product_type: None,
            os_version: None,
            ddi_train: DdiTrain::Unknown,
            rsd_handshake: None,
            prefer_coredevice_native: true,
            dvt_screenshot_fallback: false,
        }
    }

    /// Creates a driver from an explicit [`IosTarget`].
    #[must_use]
    pub fn from_target(target: IosTarget) -> Self {
        let runner_port = match &target {
            IosTarget::DirectRunner { port, .. } => *port,
            _ => DEFAULT_RUNNER_PORT,
        };
        Self {
            target,
            runner_port,
            scale_factor: None,
            product_type: None,
            os_version: None,
            ddi_train: DdiTrain::Unknown,
            rsd_handshake: None,
            prefer_coredevice_native: true,
            dvt_screenshot_fallback: false,
        }
    }

    /// Overrides the HTTP port used to contact `PapzIosRunner` (default `8468`).
    #[must_use]
    pub const fn with_runner_port(mut self, port: u16) -> Self {
        self.runner_port = port;
        self
    }

    /// Overrides the logical-point to pixel scale factor (e.g. `2.0` on Retina iPads or `3.0` on Pro iPhones).
    #[must_use]
    pub const fn with_scale_factor(mut self, scale_factor: f32) -> Self {
        self.scale_factor = Some(scale_factor);
        self
    }

    /// Sets the Apple `ProductType` hint (e.g. `iPad7,5`) used for default scale and memory bounds.
    #[must_use]
    pub fn with_product_type(mut self, product_type: impl Into<String>) -> Self {
        let pt = product_type.into();
        if !pt.trim().is_empty() {
            self.product_type = Some(pt);
        }
        self
    }

    /// Sets the detected OS version string (e.g. `"17.7.11"`, `"26.4"`, `"27.0"`) for capability
    /// and dispatch negotiation.
    #[must_use]
    pub fn with_os_version(mut self, os_version: impl Into<String>) -> Self {
        let ver = os_version.into();
        if !ver.trim().is_empty() {
            if self.ddi_train == DdiTrain::Unknown {
                self.ddi_train = detect_ddi_train(&ver);
            }
            self.os_version = Some(ver);
        }
        self
    }

    /// Sets the detected [`DdiTrain`] hint for capability negotiation.
    #[must_use]
    pub const fn with_ddi_train(mut self, ddi_train: DdiTrain) -> Self {
        self.ddi_train = ddi_train;
        self
    }

    /// Attaches a discovered [`RsdHandshake`] so native CoreDevice service dispatch uses the
    /// exact advertised RSD service table.
    #[must_use]
    pub fn with_rsd_handshake(mut self, rsd: RsdHandshake) -> Self {
        if rsd.ddi_train != DdiTrain::Unknown {
            self.ddi_train = rsd.ddi_train;
        }
        if !rsd.product_version.trim().is_empty() {
            self.os_version = Some(rsd.product_version.clone());
        }
        self.rsd_handshake = Some(rsd);
        self
    }

    /// Returns the attached [`RsdHandshake`], if any.
    #[must_use]
    pub fn rsd_handshake(&self) -> Option<&RsdHandshake> {
        self.rsd_handshake.as_ref()
    }

    /// Returns the configured OS version hint, if any.
    #[must_use]
    pub fn os_version(&self) -> Option<&str> {
        self.os_version.as_deref()
    }

    /// Controls whether iOS/iPadOS 26+ targets prefer native CoreDevice services over XCTest.
    #[must_use]
    pub const fn with_prefer_coredevice_native(mut self, prefer: bool) -> Self {
        self.prefer_coredevice_native = prefer;
        self
    }

    /// Enables or disables automatic DVT `ScreenshotClient` fallback on USB targets when
    /// `PapzIosRunner` is unavailable (requires `--features idevice-host`).
    #[must_use]
    pub const fn with_dvt_screenshot_fallback(mut self, enabled: bool) -> Self {
        self.dvt_screenshot_fallback = enabled;
        self
    }

    /// Returns `true` when the crate was built with `--features idevice-host`.
    #[must_use]
    pub const fn host_stack_enabled() -> bool {
        crate::host::host_stack_enabled()
    }

    /// Captures a screenshot directly via DVT `ScreenshotClient` on physical USB devices (zero
    /// companion runner RAM; requires `--features idevice-host`).
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] on non-USB targets or when `idevice-host` is disabled.
    pub async fn capture_dvt_screenshot_png(&self) -> Result<Vec<u8>, IosError> {
        match &self.target {
            IosTarget::PhysicalUsb { udid, .. } => {
                let config = crate::host::HostProviderConfig::from_env()?;
                crate::host::native_dvt::capture_dvt_screenshot_usb(Some(udid), &config).await
            }
            IosTarget::Simulator { .. } | IosTarget::DirectRunner { .. } => {
                Err(IosError::Unsupported(
                    "DVT screenshot capture is only supported on physical USB iOS targets"
                        .to_string(),
                ))
            }
        }
    }

    /// Captures an on-device downscaled/compressed screenshot with optional `if_hash` `304 Not Modified`
    /// short-circuiting via `PapzIosRunner` (`vImageScale_ARGB8888` + hardware JPEG/HEIC/PNG).
    /// Transparently supports legacy `.ipa` runners that ignore query parameters and return full PNG.
    pub async fn capture_screenshot_optimized(
        &self,
        max_dim: u32,
        format: &str,
        quality: u8,
        if_hash: Option<&str>,
    ) -> Result<crate::xctest::IosOptimizedShot, IosError> {
        self.runner_client()
            .screenshot_optimized(max_dim, format, quality, if_hash)
            .await
    }

    /// Captures a screenshot via the standard driver path, falling back to DVT `ScreenshotClient`
    /// on physical USB targets when `--features idevice-host` is compiled in and the runner fails.
    pub async fn capture_screenshot_png_with_dvt_fallback(
        &self,
        display_id: Option<u32>,
    ) -> Result<Vec<u8>, IosError> {
        match self.capture_screenshot_png(display_id).await {
            Ok(png) => Ok(png),
            Err(runner_err)
                if matches!(self.target, IosTarget::PhysicalUsb { .. })
                    && Self::host_stack_enabled() =>
            {
                self.capture_dvt_screenshot_png().await.or(Err(runner_err))
            }
            Err(err) => Err(err),
        }
    }

    /// Returns the underlying [`IosTarget`].
    #[must_use]
    pub fn target(&self) -> &IosTarget {
        &self.target
    }

    /// Returns the effective logical-point scale factor (explicit override -> product default -> `2.0`).
    #[must_use]
    pub fn scale_factor(&self) -> f32 {
        self.scale_factor
            .filter(|s| s.is_finite() && *s > 0.0)
            .unwrap_or_else(|| {
                self.product_type
                    .as_deref()
                    .map_or(2.0, product_type_default_scale)
            })
    }

    /// Computes negotiated [`IosCapabilities`] from known device metadata, attached RSD handshake,
    /// and optional runtime scale.
    #[must_use]
    pub fn ios_capabilities(&self, runtime_scale: Option<f32>) -> IosCapabilities {
        negotiate_ios_capabilities_for_version(
            self.ddi_train,
            self.os_version.as_deref(),
            self.product_type.as_deref(),
            runtime_scale.or(self.scale_factor),
            self.rsd_handshake.as_ref(),
            self.prefer_coredevice_native,
        )
    }

    /// Computes the active [`IosDispatchPlan`] for this device using its known capabilities and
    /// whether `--features idevice-host` was compiled in.
    #[must_use]
    pub fn dispatch_plan(&self) -> IosDispatchPlan {
        let caps = self.ios_capabilities(None);
        IosDispatchPlan::resolve(
            &self.target,
            &caps,
            self.prefer_coredevice_native,
            self.dvt_screenshot_fallback,
            Self::host_stack_enabled(),
        )
    }

    /// Computes an [`IosDispatchPlan`] against an explicit optional [`RsdHandshake`] and
    /// `idevice_host_enabled` override (ideal for deterministic capability routing tests).
    #[must_use]
    pub fn dispatch_plan_for_rsd(
        &self,
        rsd: Option<&RsdHandshake>,
        idevice_host_enabled: bool,
    ) -> IosDispatchPlan {
        let caps = negotiate_ios_capabilities_for_version(
            self.ddi_train,
            self.os_version.as_deref(),
            self.product_type.as_deref(),
            self.scale_factor,
            rsd.or(self.rsd_handshake.as_ref()),
            self.prefer_coredevice_native,
        );
        IosDispatchPlan::resolve(
            &self.target,
            &caps,
            self.prefer_coredevice_native,
            self.dvt_screenshot_fallback,
            idevice_host_enabled,
        )
    }

    /// Performs a one-shot userspace `CoreDeviceProxy` RSD discovery on a physical USB target.
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] on non-USB targets or without `--features idevice-host`.
    pub async fn probe_rsd(&self) -> Result<RsdHandshake, IosError> {
        match &self.target {
            IosTarget::PhysicalUsb { udid, .. } => {
                let config = HostProviderConfig::from_env()?;
                crate::host::tunnel::discover_rsd_over_usb(Some(udid), &config).await
            }
            IosTarget::Simulator { .. } | IosTarget::DirectRunner { .. } => {
                Err(IosError::Unsupported(
                    "RSD discovery is only supported on physical USB iOS targets".to_string(),
                ))
            }
        }
    }

    /// Lists installed applications on the bound iOS target.
    ///
    /// On [`IosTarget::PhysicalUsb`] with `--features idevice-host`, enumerates installed apps
    /// over USB Lockdown via [`crate::host::installer::list_apps_usb`].
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] without `--features idevice-host` or on unsupported targets.
    pub async fn list_packages(&self, filter: AppFilter) -> Result<Vec<InstalledAppInfo>, IosError> {
        match &self.target {
            IosTarget::PhysicalUsb { udid, .. } => {
                let config = HostProviderConfig::from_env()?;
                crate::host::installer::list_apps_usb(Some(udid), filter, &config).await
            }
            IosTarget::Simulator { .. } => Err(IosError::Unsupported(
                "structured list_packages is supported on physical USB targets; use simctl::listapps for Simulator OpenStep plist output"
                    .to_string(),
            )),
            IosTarget::DirectRunner { .. } => Err(IosError::Unsupported(
                "list_packages is not supported over DirectRunner TCP; use a physical USB target"
                    .to_string(),
            )),
        }
    }

    /// Installs an `.ipa` archive or `.app` bundle onto the bound iOS target.
    ///
    /// Routes to `xcrun simctl install` on Simulators and to AFC + `installation_proxy`
    /// ([`crate::host::installer::install_ipa_usb`]) on physical USB targets when built with
    /// `--features idevice-host`.
    ///
    /// # Errors
    /// Returns [`IosError::Protocol`] if `package_path` is missing, or [`IosError::Unsupported`]
    /// on DirectRunner targets or USB builds without `--features idevice-host`.
    pub async fn install_app(&self, package_path: &Path) -> Result<(), IosError> {
        match &self.target {
            IosTarget::Simulator { udid } => simctl::install_app(udid, package_path).await,
            IosTarget::PhysicalUsb { udid, .. } => {
                let config = HostProviderConfig::from_env()?;
                crate::host::installer::install_ipa_usb(Some(udid), package_path, &config).await
            }
            IosTarget::DirectRunner { .. } => Err(IosError::Unsupported(
                "install_app is not supported over DirectRunner TCP; use USB or Simulator"
                    .to_string(),
            )),
        }
    }

    /// Convenience alias for [`Self::install_app`].
    pub async fn install_package(&self, package_path: &Path) -> Result<(), IosError> {
        self.install_app(package_path).await
    }

    /// Captures a raw DVT `sysmontap` snapshot (process count, RAM usage, sanitized CPU %) over
    /// a physical USB userspace RSD tunnel (`--features idevice-host`).
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] on non-USB targets or without `--features idevice-host`.
    pub async fn capture_sysmon_snapshot(
        &self,
        process_filter: Option<&str>,
        interval_ms: u32,
    ) -> Result<DvtSysmonSnapshot, IosError> {
        match &self.target {
            IosTarget::PhysicalUsb { udid, .. } => {
                let config = HostProviderConfig::from_env()?;
                crate::host::native_dvt::capture_sysmon_snapshot_usb(
                    Some(udid),
                    process_filter,
                    interval_ms,
                    &config,
                )
                .await
            }
            IosTarget::Simulator { .. } | IosTarget::DirectRunner { .. } => {
                Err(IosError::Unsupported(
                    "DVT sysmontap capture is only supported on physical USB iOS targets"
                        .to_string(),
                ))
            }
        }
    }

    /// Captures bounded structured syslog entries from `com.apple.os_trace_relay` over USB
    /// (`--features idevice-host`).
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] on non-USB targets or without `--features idevice-host`.
    pub async fn capture_syslog(
        &self,
        filter: &OsTraceFilter,
        duration: Duration,
    ) -> Result<Vec<OsTraceEntry>, IosError> {
        match &self.target {
            IosTarget::PhysicalUsb { udid, .. } => {
                let config = HostProviderConfig::from_env()?;
                crate::host::native_dvt::stream_syslog_usb(Some(udid), filter, duration, &config)
                    .await
            }
            IosTarget::Simulator { .. } | IosTarget::DirectRunner { .. } => {
                Err(IosError::Unsupported(
                    "os_trace_relay syslog capture is only supported on physical USB iOS targets"
                        .to_string(),
                ))
            }
        }
    }

    /// Rotates the device 90 degrees left/right using iOS 26/27+ native CoreDevice
    /// `devicecontrol` when enabled and advertised in RSD.
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] if native CoreDevice orientation is unavailable.
    pub async fn rotate_orientation(
        &self,
        direction: NativeRotationDirection,
    ) -> Result<NativeOrientationState, IosError> {
        match self.dispatch_plan().orientation {
            IosOrientationDispatch::CoreDeviceThenRunner => {
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    let config = HostProviderConfig::from_env()?;
                    return rotate_coredevice_orientation_usb(Some(udid), direction, &config).await;
                }
                let _ = direction;
                Err(IosError::idevice_host_disabled(
                    "CoreDevice OrientationService",
                ))
            }
            IosOrientationDispatch::RunnerOnly => {
                let _ = direction;
                Err(IosError::Unsupported(
                    "relative 90-degree rotate_orientation requires iOS 26/27+ CoreDevice devicecontrol (`idevice-host`)"
                        .to_string(),
                ))
            }
        }
    }

    /// Sets the system light/dark UI appearance via iOS 26/27+ CoreDevice `configuration` on
    /// physical USB targets or `xcrun simctl ui appearance` on macOS Simulators.
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] when neither CoreDevice `configuration` nor `simctl`
    /// is available for this target.
    pub async fn set_ui_style(&self, style: NativeUiStyle) -> Result<(), IosError> {
        match self.dispatch_plan().ui_style {
            IosUiStyleDispatch::Simctl => {
                let IosTarget::Simulator { udid } = &self.target else {
                    return Err(IosError::Unsupported(
                        "simctl appearance requires a Simulator target".to_string(),
                    ));
                };
                let sim_style = match style {
                    NativeUiStyle::Light => SimAppearance::Light,
                    NativeUiStyle::Dark => SimAppearance::Dark,
                };
                simctl::set_appearance(udid, sim_style).await
            }
            IosUiStyleDispatch::CoreDeviceNative => {
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    let config = HostProviderConfig::from_env()?;
                    return set_coredevice_ui_style_usb(Some(udid), style, &config).await;
                }
                Err(IosError::idevice_host_disabled(
                    "CoreDevice ConfigurationService",
                ))
            }
            IosUiStyleDispatch::Unsupported => Err(IosError::Unsupported(
                "system UI appearance toggle requires macOS Simulator (simctl) or iOS 26/27+ CoreDevice configuration (`idevice-host`)"
                    .to_string(),
            )),
        }
    }

    /// Queries the current light/dark UI appearance via iOS 26/27+ CoreDevice `configuration`.
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] when CoreDevice `configuration` is unavailable.
    pub async fn get_ui_style(&self) -> Result<NativeUiStyle, IosError> {
        match self.dispatch_plan().ui_style {
            IosUiStyleDispatch::CoreDeviceNative => {
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    let config = HostProviderConfig::from_env()?;
                    return get_coredevice_ui_style_usb(Some(udid), &config).await;
                }
                Err(IosError::idevice_host_disabled(
                    "CoreDevice ConfigurationService",
                ))
            }
            IosUiStyleDispatch::Simctl | IosUiStyleDispatch::Unsupported => {
                Err(IosError::Unsupported(
                    "querying system UI appearance requires iOS 26/27+ CoreDevice configuration (`idevice-host`)"
                        .to_string(),
                ))
            }
        }
    }

    async fn capture_usb_runner_with_dvt_fallback(&self) -> Result<Vec<u8>, IosError> {
        match self.runner_client().screenshot_png().await {
            Ok(png) => Ok(png),
            Err(err)
                if Self::host_stack_enabled()
                    && (self.dvt_screenshot_fallback || is_runner_unreachable_error(&err)) =>
            {
                self.capture_dvt_screenshot_png().await.or(Err(err))
            }
            Err(err) => Err(err),
        }
    }

    /// Builds a [`PapzIosRunnerClient`] configured for this target's transport and port.
    #[must_use]
    pub fn runner_client(&self) -> PapzIosRunnerClient {
        match &self.target {
            IosTarget::Simulator { .. } => PapzIosRunnerClient::new_local(self.runner_port),
            IosTarget::PhysicalUsb { device_id, .. } => {
                PapzIosRunnerClient::new_usb(*device_id, self.runner_port)
            }
            IosTarget::DirectRunner { host, port, .. } => {
                PapzIosRunnerClient::new_tcp(host.clone(), *port)
            }
        }
    }

    /// Captures a normalized [`UiSnapshot`] with automatic memory-bounded depth/node limits on
    /// constrained devices (e.g., 6th-gen A10 iPad) and explicit optional target `bundle_id`.
    pub async fn snapshot_with_options(
        &self,
        bundle_id: Option<&str>,
    ) -> Result<UiSnapshot, IosError> {
        let caps = self.ios_capabilities(None);
        let opts = SnapshotRequestOptions {
            bundle_id: bundle_id.map(ToString::to_string),
            max_depth: Some(caps.recommended_max_depth),
            max_nodes: Some(caps.recommended_max_nodes),
        };
        let snap = self
            .runner_client()
            .snapshot_with_options(caps.scale_factor, &opts)
            .await?;
        if is_ios_lock_screen_snapshot(&snap)
            && self.launch_app("com.apple.springboard").await.is_ok()
        {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if let Ok(awake_snap) = self
                .runner_client()
                .snapshot_with_options(caps.scale_factor, &opts)
                .await
            {
                return Ok(awake_snap);
            }
        }
        Ok(snap)
    }

    /// Double-taps at logical point `(x, y)`.
    pub async fn double_tap(&self, x: i32, y: i32) -> Result<(), IosError> {
        self.runner_client().double_tap(x as f32, y as f32).await
    }

    /// Long-presses at logical point `(x, y)` for `duration_ms`.
    pub async fn long_press(&self, x: i32, y: i32, duration_ms: u32) -> Result<(), IosError> {
        self.runner_client()
            .long_press(x as f32, y as f32, duration_ms)
            .await
    }

    /// Press-and-drag between two logical points.
    pub async fn drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), IosError> {
        self.runner_client()
            .drag(x1 as f32, y1 as f32, x2 as f32, y2 as f32, duration_ms)
            .await
    }

    /// Two-finger pinch/zoom centered on logical point `(cx, cy)`.
    pub async fn pinch(
        &self,
        cx: i32,
        cy: i32,
        start_dist: u32,
        end_dist: u32,
        duration_ms: u32,
    ) -> Result<(), IosError> {
        let start = start_dist.max(1) as f32;
        let scale = (end_dist.max(1) as f32 / start).clamp(0.1, 10.0);
        let secs = (duration_ms as f32 / 1000.0).max(0.1);
        let velocity = ((scale - 1.0).abs() / secs).max(0.25);
        let signed_velocity = if scale < 1.0 { -velocity } else { velocity };
        self.runner_client()
            .pinch(cx as f32, cy as f32, scale, signed_velocity)
            .await
    }

    /// Types UTF-8 text with optional clear-first flag.
    pub async fn type_text_ex(&self, text: &str, clear: bool) -> Result<(), IosError> {
        self.runner_client().type_text_ex(text, clear).await
    }

    /// Dismisses the on-screen software keyboard if visible.
    pub async fn hide_keyboard(&self) -> Result<(), IosError> {
        self.runner_client().hide_keyboard().await
    }

    /// Launches or activates an iOS app by bundle identifier.
    pub async fn launch_app(&self, bundle_id: &str) -> Result<(), IosError> {
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::launch_app(udid, bundle_id, &[]).await {
                Ok(_) => Ok(()),
                Err(_) => self.runner_client().launch_app(bundle_id).await,
            },
            IosTarget::PhysicalUsb { .. } | IosTarget::DirectRunner { .. } => {
                self.runner_client().launch_app(bundle_id).await
            }
        }
    }

    /// Terminates an iOS app by bundle identifier.
    pub async fn terminate_app(&self, bundle_id: &str) -> Result<(), IosError> {
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::terminate_app(udid, bundle_id).await {
                Ok(()) => Ok(()),
                Err(_) => self.runner_client().terminate_app(bundle_id).await,
            },
            IosTarget::PhysicalUsb { .. } | IosTarget::DirectRunner { .. } => {
                self.runner_client().terminate_app(bundle_id).await
            }
        }
    }

    /// Opens a URL / deep link on the iOS target.
    pub async fn open_url(&self, url: &str) -> Result<(), IosError> {
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::open_url(udid, url).await {
                Ok(()) => Ok(()),
                Err(_) => self.runner_client().open_url(url).await,
            },
            IosTarget::PhysicalUsb { .. } | IosTarget::DirectRunner { .. } => {
                self.runner_client().open_url(url).await
            }
        }
    }
}

impl DeviceDriver for IosDevice {
    type Error = IosError;

    fn platform(&self) -> Platform {
        Platform::Ios
    }

    fn serial(&self) -> &str {
        self.target.udid()
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            virtual_displays: false,
            video_stream: false,
            audio_inject: true,
            audio_capture: true,
            clipboard: true,
            file_transfer: false,
            telemetry: true,
            ios_native: true,
        }
    }

    async fn device_details(&self) -> Result<DeviceDetails, Self::Error> {
        let runner_health = self
            .runner_client()
            .with_timeout(Duration::from_secs(2))
            .health()
            .await
            .ok();

        let (mut info, os_version) = match &self.target {
            IosTarget::Simulator { udid } => {
                let sims = simctl::list_simulators().await.unwrap_or_default();
                if let Some(sim) = sims.into_iter().find(|s| s.udid == *udid) {
                    let state = if sim.is_booted() {
                        DeviceState::Online
                    } else {
                        DeviceState::Offline
                    };
                    let ver = sim.runtime_version();
                    (
                        DeviceInfo {
                            serial: sim.udid,
                            platform: Platform::Ios,
                            transport: Transport::Emulator,
                            state,
                            model: Some(sim.name.clone()),
                            product: Some(sim.runtime),
                            device_name: Some(sim.name),
                            transport_id: None,
                        },
                        ver,
                    )
                } else {
                    (
                        DeviceInfo {
                            serial: udid.clone(),
                            platform: Platform::Ios,
                            transport: Transport::Emulator,
                            state: if runner_health.is_some() {
                                DeviceState::Online
                            } else {
                                DeviceState::Unknown
                            },
                            model: None,
                            product: None,
                            device_name: None,
                            transport_id: None,
                        },
                        None,
                    )
                }
            }
            IosTarget::PhysicalUsb { udid, device_id } => {
                let lockdown_details = match LockdownClient::connect_usb(*device_id).await {
                    Ok(mut lc) => lc.get_device_values().await.ok(),
                    Err(_) => None,
                };
                if let Some(d) = lockdown_details {
                    (
                        DeviceInfo {
                            serial: if d.udid.is_empty() {
                                udid.clone()
                            } else {
                                d.udid
                            },
                            platform: Platform::Ios,
                            transport: Transport::Usb,
                            state: DeviceState::Online,
                            model: non_empty(d.product_type),
                            product: non_empty(d.device_class),
                            device_name: non_empty(d.name),
                            transport_id: Some(device_id.to_string()),
                        },
                        non_empty(d.product_version),
                    )
                } else {
                    (
                        DeviceInfo {
                            serial: udid.clone(),
                            platform: Platform::Ios,
                            transport: Transport::Usb,
                            state: DeviceState::Online,
                            model: None,
                            product: None,
                            device_name: None,
                            transport_id: Some(device_id.to_string()),
                        },
                        None,
                    )
                }
            }
            IosTarget::DirectRunner { id, host, port } => {
                let state = if runner_health.is_some() {
                    DeviceState::Online
                } else {
                    DeviceState::Offline
                };
                let model = runner_health
                    .as_ref()
                    .and_then(|h| h.device_model.clone())
                    .or_else(|| self.product_type.clone());
                let os_ver = runner_health.as_ref().and_then(|h| h.os_version.clone());
                (
                    DeviceInfo {
                        serial: id.clone(),
                        platform: Platform::Ios,
                        transport: Transport::WirelessTcp,
                        state,
                        model,
                        product: Some("iOS Runner".to_string()),
                        device_name: Some(format!("{host}:{port}")),
                        transport_id: Some(format!("{host}:{port}")),
                    },
                    os_ver,
                )
            }
        };

        let (screen_width, screen_height, density_dpi, foreground_package) =
            if let Some(h) = runner_health {
                info.state = DeviceState::Online;
                let dpi = h.scale_factor.map(|s| (s * 160.0).round() as u32);
                (h.screen_width, h.screen_height, dpi, h.bundle_id)
            } else {
                (None, None, None, None)
            };

        Ok(DeviceDetails {
            info,
            os_version,
            api_level: None,
            screen_width,
            screen_height,
            density_dpi,
            foreground_package,
            foreground_activity: None,
        })
    }

    async fn capture_screenshot_png(
        &self,
        _display_id: Option<u32>,
    ) -> Result<Vec<u8>, Self::Error> {
        match self.dispatch_plan().screenshot {
            IosScreenshotDispatch::SimctlThenRunner => {
                let IosTarget::Simulator { udid } = &self.target else {
                    return self.runner_client().screenshot_png().await;
                };
                match simctl::screenshot_png(udid).await {
                    Ok(png) => Ok(png),
                    Err(_) => self.runner_client().screenshot_png().await,
                }
            }
            IosScreenshotDispatch::CoreDeviceThenRunnerThenDvt => {
                // 1. Prefer iOS 26/27+ CoreDevice ScreenCaptureService when advertised.
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    if let Ok(config) = HostProviderConfig::from_env() {
                        if let Ok(png) = capture_coredevice_screenshot_usb(
                            Some(udid),
                            None,
                            NativeImageFormat::Png,
                            &config,
                        )
                        .await
                        {
                            return Ok(png);
                        }
                    }
                }
                // 2. Fall back to PapzIosRunner -> DVT ScreenshotClient.
                self.capture_usb_runner_with_dvt_fallback().await
            }
            IosScreenshotDispatch::RunnerThenDvt => {
                self.capture_usb_runner_with_dvt_fallback().await
            }
            IosScreenshotDispatch::RunnerOnly => self.runner_client().screenshot_png().await,
        }
    }

    async fn dump_ui_hierarchy(&self, _display_id: Option<u32>) -> Result<String, Self::Error> {
        let raw = self.runner_client().snapshot_raw().await?;
        if is_ios_lock_screen_raw(&raw)
            && self.launch_app("com.apple.springboard").await.is_ok()
        {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if let Ok(awake_raw) = self.runner_client().snapshot_raw().await {
                return Ok(awake_raw);
            }
        }
        Ok(raw)
    }

    async fn tap(&self, x: i32, y: i32, _display_id: Option<u32>) -> Result<(), Self::Error> {
        self.runner_client().tap(x as f32, y as f32).await
    }

    async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        _display_id: Option<u32>,
    ) -> Result<(), Self::Error> {
        self.runner_client()
            .swipe(x1 as f32, y1 as f32, x2 as f32, y2 as f32, duration_ms)
            .await
    }

    async fn input_text(&self, text: &str, _display_id: Option<u32>) -> Result<(), Self::Error> {
        self.runner_client().type_text(text).await
    }

    async fn press_key(
        &self,
        key: MobileKey,
        _display_id: Option<u32>,
    ) -> Result<(), Self::Error> {
        if key == MobileKey::Wakeup && self.launch_app("com.apple.springboard").await.is_ok() {
            return Ok(());
        }
        self.runner_client().press_key(key).await
    }
}

/// Returns `true` when an iOS [`UiSnapshot`] shows the SpringBoard Lock Screen / CoverSheet
/// (`"Press home to open"` / `"Swipe up to unlock"` / `call-to-action-label`).
#[must_use]
pub fn is_ios_lock_screen_snapshot(snap: &UiSnapshot) -> bool {
    if snap.package.as_deref() != Some("com.apple.springboard") {
        return false;
    }
    snap.nodes.iter().any(|node| {
        if node.resource_id == "call-to-action-label" {
            return true;
        }
        let label = if !node.label.is_empty() {
            node.label.as_str()
        } else {
            node.content_desc.as_str()
        };
        let lower = label.to_ascii_lowercase();
        lower.contains("press home to open")
            || lower.contains("swipe up to unlock")
            || lower.contains("swipe up to open")
    })
}

/// Returns `true` when a raw `PapzIosRunner` JSON snapshot represents the SpringBoard Lock Screen.
#[must_use]
pub fn is_ios_lock_screen_raw(raw_json: &str) -> bool {
    if !raw_json.contains("com.apple.springboard") {
        return false;
    }
    if raw_json.contains("call-to-action-label") {
        return true;
    }
    let lower = raw_json.to_ascii_lowercase();
    lower.contains("press home to open")
        || lower.contains("swipe up to unlock")
        || lower.contains("swipe up to open")
}

impl SystemStateExt for IosDevice {
    async fn get_clipboard(&self) -> Result<String, Self::Error> {
        match self.dispatch_plan().clipboard {
            IosClipboardDispatch::SimctlThenRunner => {
                let IosTarget::Simulator { udid } = &self.target else {
                    return self.runner_client().get_clipboard().await;
                };
                match simctl::pbpaste(udid).await {
                    Ok(text) => Ok(text),
                    Err(_) => self.runner_client().get_clipboard().await,
                }
            }
            IosClipboardDispatch::CoreDeviceThenRunner => {
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    if let Ok(config) = HostProviderConfig::from_env() {
                        if let Ok(pb) = pull_coredevice_pasteboard_usb(Some(udid), &config).await {
                            if let Some(text) = pb.text {
                                return Ok(text);
                            }
                            if pb.promised_utis.is_empty() {
                                return Ok(String::new());
                            }
                        }
                    }
                }
                self.runner_client().get_clipboard().await
            }
            IosClipboardDispatch::RunnerOnly => self.runner_client().get_clipboard().await,
        }
    }

    async fn set_clipboard(&self, text: &str) -> Result<(), Self::Error> {
        match self.dispatch_plan().clipboard {
            IosClipboardDispatch::SimctlThenRunner => {
                let IosTarget::Simulator { udid } = &self.target else {
                    return self.runner_client().set_clipboard(text).await;
                };
                match simctl::pbcopy(udid, text).await {
                    Ok(()) => Ok(()),
                    Err(_) => self.runner_client().set_clipboard(text).await,
                }
            }
            IosClipboardDispatch::CoreDeviceThenRunner => {
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    if let Ok(config) = HostProviderConfig::from_env() {
                        if set_coredevice_pasteboard_usb(Some(udid), text, &config)
                            .await
                            .is_ok()
                        {
                            return Ok(());
                        }
                    }
                }
                self.runner_client().set_clipboard(text).await
            }
            IosClipboardDispatch::RunnerOnly => self.runner_client().set_clipboard(text).await,
        }
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<(), Self::Error> {
        match self.dispatch_plan().orientation {
            IosOrientationDispatch::CoreDeviceThenRunner => {
                #[cfg(feature = "idevice-host")]
                if let IosTarget::PhysicalUsb { udid, .. } = &self.target {
                    if let Ok(config) = HostProviderConfig::from_env() {
                        if set_coredevice_orientation_usb(Some(udid), orientation, &config)
                            .await
                            .is_ok()
                        {
                            return Ok(());
                        }
                    }
                }
                self.runner_client().set_orientation(orientation).await
            }
            IosOrientationDispatch::RunnerOnly => {
                self.runner_client().set_orientation(orientation).await
            }
        }
    }

    async fn set_demo_mode(&self, enabled: bool) -> Result<(), Self::Error> {
        match &self.target {
            IosTarget::Simulator { udid } => {
                if enabled {
                    simctl::set_demo_status_bar(udid).await
                } else {
                    simctl::clear_status_bar(udid).await
                }
            }
            IosTarget::PhysicalUsb { .. } | IosTarget::DirectRunner { .. } => {
                Err(IosError::Unsupported(
                    "status-bar demo mode is only supported on macOS iOS Simulators via simctl"
                        .to_string(),
                ))
            }
        }
    }
}

impl TelemetryExt for IosDevice {
    async fn collect_telemetry(
        &self,
        package: Option<&str>,
    ) -> Result<TelemetrySummary, Self::Error> {
        let client = self.runner_client();
        match self.dispatch_plan().telemetry {
            IosTelemetryDispatch::RunnerThenDvtSysmon => {
                #[cfg(feature = "idevice-host")]
                {
                    // 1. Prefer runner telemetry when reachable; enrich missing RAM from DVT sysmontap.
                    match client.telemetry(package).await {
                        Ok(mut summary) => {
                            if summary.total_pss_kb.is_none() {
                                if let Ok(snap) = self
                                    .capture_sysmon_snapshot(
                                        package,
                                        crate::host::native_dvt::DEFAULT_SYSMON_INTERVAL_MS,
                                    )
                                    .await
                                {
                                    summary.total_pss_kb =
                                        snap.to_telemetry_summary(package).total_pss_kb;
                                }
                            }
                            Ok(summary)
                        }
                        Err(runner_err) => {
                            // 2. Fall back to native DVT sysmontap over RSD when runner is absent/404.
                            if let Ok(snap) = self
                                .capture_sysmon_snapshot(
                                    package,
                                    crate::host::native_dvt::DEFAULT_SYSMON_INTERVAL_MS,
                                )
                                .await
                            {
                                let mut summary = snap.to_telemetry_summary(package);
                                if summary.package.is_none() {
                                    if let Ok(health) =
                                        client.with_timeout(Duration::from_secs(2)).health().await
                                    {
                                        summary.package = health.bundle_id;
                                    }
                                }
                                return Ok(summary);
                            }
                            if matches!(runner_err, IosError::RunnerHttp { status: 404, .. }) {
                                let health = client.health().await?;
                                return Ok(TelemetrySummary {
                                    package: package.map(ToString::to_string).or(health.bundle_id),
                                    ..TelemetrySummary::default()
                                });
                            }
                            Err(runner_err)
                        }
                    }
                }
                #[cfg(not(feature = "idevice-host"))]
                {
                    match client.telemetry(package).await {
                        Ok(summary) => Ok(summary),
                        Err(IosError::RunnerHttp { status: 404, .. }) => {
                            let health = client.health().await?;
                            Ok(TelemetrySummary {
                                package: package.map(ToString::to_string).or(health.bundle_id),
                                ..TelemetrySummary::default()
                            })
                        }
                        Err(err) => Err(err),
                    }
                }
            }
            IosTelemetryDispatch::RunnerOnly => match client.telemetry(package).await {
                Ok(summary) => Ok(summary),
                Err(IosError::RunnerHttp { status: 404, .. }) => {
                    let health = client.health().await?;
                    Ok(TelemetrySummary {
                        package: package.map(ToString::to_string).or(health.bundle_id),
                        ..TelemetrySummary::default()
                    })
                }
                Err(err) => Err(err),
            },
        }
    }
}

/// Discovers all available iOS targets by combining macOS `xcrun simctl` simulators and
/// `usbmuxd`-attached physical USB devices gracefully.
///
/// Never fails or panics when `xcrun` or `usbmuxd` is absent on the current host.
pub async fn discover_ios_devices() -> Vec<IosDiscoveredDevice> {
    let mut found = Vec::new();

    // 1. Discover macOS iOS Simulators (returns empty Vec cleanly on non-macOS hosts).
    if let Ok(sims) = simctl::list_simulators().await {
        for sim in sims {
            if !sim.is_available {
                continue;
            }
            let os_version = sim.runtime_version();
            let ddi_train = os_version.as_deref().map(detect_ddi_train);
            let state = if sim.is_booted() {
                DeviceState::Online
            } else {
                DeviceState::Offline
            };
            let target = IosTarget::Simulator {
                udid: sim.udid.clone(),
            };
            let capabilities = negotiate_ios_capabilities(
                ddi_train.unwrap_or(DdiTrain::Unknown),
                Some(&sim.name),
                None,
                None,
                true,
            );
            let info = DeviceInfo {
                serial: sim.udid,
                platform: Platform::Ios,
                transport: Transport::Emulator,
                state,
                model: Some(sim.name.clone()),
                product: Some(sim.runtime.clone()),
                device_name: Some(sim.name),
                transport_id: None,
            };
            found.push(IosDiscoveredDevice {
                target,
                info,
                runtime: Some(sim.runtime),
                os_version,
                ddi_train,
                capabilities,
            });
        }
    }

    // 2. Discover USB-attached physical iOS devices via `usbmuxd` (graceful if daemon absent).
    if let Ok(usb_devs) = usbmux::list_usb_devices().await {
        for dev in usb_devs {
            let lockdown_meta = match LockdownClient::connect_usb(dev.device_id).await {
                Ok(lc) => lc
                    .with_timeout(Duration::from_secs(2))
                    .get_device_values()
                    .await
                    .ok(),
                Err(_) => None,
            };

            let (model, product, device_name, os_version, ddi_train) =
                if let Some(meta) = lockdown_meta {
                    let train = {
                        let by_build = detect_ddi_train(&meta.build_version);
                        if by_build != DdiTrain::Unknown {
                            Some(by_build)
                        } else {
                            let by_ver = detect_ddi_train(&meta.product_version);
                            (by_ver != DdiTrain::Unknown).then_some(by_ver)
                        }
                    };
                    (
                        non_empty(meta.product_type),
                        non_empty(meta.device_class),
                        non_empty(meta.name),
                        non_empty(meta.product_version),
                        train,
                    )
                } else {
                    (None, None, None, None, None)
                };

            let capabilities = negotiate_ios_capabilities(
                ddi_train.unwrap_or(DdiTrain::Unknown),
                model.as_deref(),
                None,
                None,
                true,
            );
            let target = IosTarget::PhysicalUsb {
                udid: dev.serial.clone(),
                device_id: dev.device_id,
            };
            let info = DeviceInfo {
                serial: dev.serial,
                platform: Platform::Ios,
                transport: Transport::Usb,
                state: DeviceState::Online,
                model,
                product,
                device_name,
                transport_id: Some(dev.device_id.to_string()),
            };
            found.push(IosDiscoveredDevice {
                target,
                info,
                runtime: None,
                os_version,
                ddi_train,
                capabilities,
            });
        }
    }

    found
}

fn non_empty(s: String) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ios_device_reports_ios_platform_and_native_capabilities() {
        let sim = IosDevice::simulator("11111111-2222-3333-4444-555555555555");
        assert_eq!(sim.platform(), Platform::Ios);
        assert_eq!(sim.serial(), "11111111-2222-3333-4444-555555555555");
        let caps = sim.capabilities();
        assert!(caps.ios_native);
        assert!(caps.clipboard);
        assert!(caps.telemetry);
        assert!(!caps.virtual_displays);

        let usb = IosDevice::physical_usb("00008130-0011223344556677", 7).with_runner_port(9000);
        assert_eq!(usb.platform(), Platform::Ios);
        assert_eq!(usb.serial(), "00008130-0011223344556677");
        assert_eq!(usb.target().transport(), Transport::Usb);
    }

    #[tokio::test]
    async fn discover_ios_devices_never_panics_when_daemons_absent() {
        let devices = discover_ios_devices().await;
        // Succeeds gracefully on Linux/CI hosts without xcrun or usbmuxd.
        let _ = devices;
    }

    fn make_rsd_handshake(version: &str, ddi_train: DdiTrain, service_names: &[&str]) -> RsdHandshake {
        let services: Vec<serde_json::Value> = service_names
            .iter()
            .enumerate()
            .map(|(idx, name)| {
                serde_json::json!({
                    "name": name,
                    "port": 50000u16 + idx as u16,
                    "uses_remote_xpc": true,
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "udid": "00008130-0011223344556677",
            "product_version": version,
            "ddi_train": ddi_train,
            "services": services,
        }))
        .unwrap()
    }

    #[test]
    fn dispatch_plan_chooses_runner_and_dvt_for_ios17_18_usb_targets() {
        let ios17_rsd = make_rsd_handshake(
            "17.7.11",
            DdiTrain::Ios17To18,
            &[
                "com.apple.coredevice.appservice",
                "com.apple.instruments.dtservicehub",
            ],
        );
        let usb = IosDevice::physical_usb("00008130-0011223344556677", 7)
            .with_product_type("iPad7,5")
            .with_rsd_handshake(ios17_rsd);

        let plan = usb.dispatch_plan_for_rsd(None, true);
        assert_eq!(plan.screenshot, IosScreenshotDispatch::RunnerThenDvt);
        assert_eq!(plan.clipboard, IosClipboardDispatch::RunnerOnly);
        assert_eq!(plan.orientation, IosOrientationDispatch::RunnerOnly);
        assert_eq!(plan.ui_style, IosUiStyleDispatch::Unsupported);
        assert_eq!(plan.telemetry, IosTelemetryDispatch::RunnerThenDvtSysmon);
        assert_eq!(plan.app_management, IosAppMgmtDispatch::UsbInstallationProxy);
    }

    #[test]
    fn dispatch_plan_chooses_coredevice_native_first_for_ios26_27_with_advertised_services() {
        let ios27_rsd = make_rsd_handshake(
            "27.0",
            DdiTrain::Ios26Plus,
            &[
                crate::host::coredevice_native::SVC_SCREEN_CAPTURE,
                crate::host::coredevice_native::SVC_PASTEBOARD,
                crate::host::coredevice_native::SVC_ORIENTATION,
                crate::host::coredevice_native::SVC_CONFIGURATION,
            ],
        );
        let usb = IosDevice::physical_usb("00008140-0011223344556677", 9)
            .with_prefer_coredevice_native(true)
            .with_rsd_handshake(ios27_rsd.clone());

        // With idevice-host enabled + prefer_coredevice_native = true: native CoreDevice first.
        let native_plan = usb.dispatch_plan_for_rsd(None, true);
        assert_eq!(
            native_plan.screenshot,
            IosScreenshotDispatch::CoreDeviceThenRunnerThenDvt
        );
        assert_eq!(
            native_plan.clipboard,
            IosClipboardDispatch::CoreDeviceThenRunner
        );
        assert_eq!(
            native_plan.orientation,
            IosOrientationDispatch::CoreDeviceThenRunner
        );
        assert_eq!(native_plan.ui_style, IosUiStyleDispatch::CoreDeviceNative);
        assert_eq!(
            native_plan.telemetry,
            IosTelemetryDispatch::RunnerThenDvtSysmon
        );
        assert_eq!(
            native_plan.app_management,
            IosAppMgmtDispatch::UsbInstallationProxy
        );

        // With prefer_coredevice_native = false: falls back to Runner / DVT cleanly.
        let runner_pref = usb.clone().with_prefer_coredevice_native(false);
        let opt_out_plan = runner_pref.dispatch_plan_for_rsd(None, true);
        assert_eq!(opt_out_plan.screenshot, IosScreenshotDispatch::RunnerThenDvt);
        assert_eq!(opt_out_plan.clipboard, IosClipboardDispatch::RunnerOnly);
        assert_eq!(opt_out_plan.orientation, IosOrientationDispatch::RunnerOnly);
        assert_eq!(opt_out_plan.ui_style, IosUiStyleDispatch::Unsupported);

        // Without idevice-host compiled in: never attempts CoreDevice/DVT/installation_proxy.
        let no_host_plan = usb.dispatch_plan_for_rsd(Some(&ios27_rsd), false);
        assert_eq!(no_host_plan.screenshot, IosScreenshotDispatch::RunnerOnly);
        assert_eq!(no_host_plan.clipboard, IosClipboardDispatch::RunnerOnly);
        assert_eq!(no_host_plan.orientation, IosOrientationDispatch::RunnerOnly);
        assert_eq!(no_host_plan.ui_style, IosUiStyleDispatch::Unsupported);
        assert_eq!(no_host_plan.telemetry, IosTelemetryDispatch::RunnerOnly);
        assert_eq!(no_host_plan.app_management, IosAppMgmtDispatch::Unsupported);
    }

    #[test]
    fn dispatch_plan_routes_per_service_and_handles_simulator_and_direct_runner() {
        // Partial iOS 26.4 RSD advertising pasteboard + configuration, without screencaptureservice.
        let partial_rsd = make_rsd_handshake(
            "26.4",
            DdiTrain::Ios26Plus,
            &[
                crate::host::coredevice_native::SVC_PASTEBOARD,
                crate::host::coredevice_native::SVC_CONFIGURATION,
            ],
        );
        let usb = IosDevice::physical_usb("00008140-0011223344556678", 10);
        let partial_plan = usb.dispatch_plan_for_rsd(Some(&partial_rsd), true);
        assert_eq!(
            partial_plan.screenshot,
            IosScreenshotDispatch::RunnerThenDvt
        );
        assert_eq!(
            partial_plan.clipboard,
            IosClipboardDispatch::CoreDeviceThenRunner
        );
        assert_eq!(
            partial_plan.orientation,
            IosOrientationDispatch::RunnerOnly
        );
        assert_eq!(partial_plan.ui_style, IosUiStyleDispatch::CoreDeviceNative);

        let sim = IosDevice::simulator("SIM-UDID-1");
        let sim_plan = sim.dispatch_plan_for_rsd(None, true);
        assert_eq!(sim_plan.screenshot, IosScreenshotDispatch::SimctlThenRunner);
        assert_eq!(sim_plan.clipboard, IosClipboardDispatch::SimctlThenRunner);
        assert_eq!(sim_plan.ui_style, IosUiStyleDispatch::Simctl);
        assert_eq!(sim_plan.app_management, IosAppMgmtDispatch::Simctl);

        let direct = IosDevice::direct_runner("direct-1", "127.0.0.1", 8468);
        let direct_plan = direct.dispatch_plan_for_rsd(None, true);
        assert_eq!(direct_plan.screenshot, IosScreenshotDispatch::RunnerOnly);
        assert_eq!(direct_plan.clipboard, IosClipboardDispatch::RunnerOnly);
        assert_eq!(direct_plan.ui_style, IosUiStyleDispatch::Unsupported);
        assert_eq!(direct_plan.app_management, IosAppMgmtDispatch::Unsupported);
    }

    #[test]
    fn runner_unreachable_classifier_distinguishes_connectivity_from_http_errors() {
        assert!(is_runner_unreachable_error(&IosError::RunnerUnavailable(
            "refused".to_string()
        )));
        assert!(is_runner_unreachable_error(&IosError::Timeout(
            "timed out".to_string()
        )));
        assert!(is_runner_unreachable_error(&IosError::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused")
        )));
        assert!(!is_runner_unreachable_error(&IosError::RunnerHttp {
            status: 500,
            body: "internal".to_string(),
        }));
    }

    #[test]
    fn lock_screen_detectors_match_home_and_faceid_prompts_only_on_springboard() {
        assert!(is_ios_lock_screen_raw(
            r#"{"bundle_id":"com.apple.springboard","nodes":[{"identifier":"call-to-action-label","label":"Press home to open"}]}"#
        ));
        assert!(is_ios_lock_screen_raw(
            r#"{"bundle_id":"com.apple.springboard","nodes":[{"label":"Swipe up to unlock"}]}"#
        ));
        assert!(!is_ios_lock_screen_raw(
            r#"{"bundle_id":"com.apple.springboard","nodes":[{"label":"Safari"}]}"#
        ));
        assert!(!is_ios_lock_screen_raw(
            r#"{"bundle_id":"com.example.app","nodes":[{"identifier":"call-to-action-label"}]}"#
        ));

        let mut lock_snap = UiSnapshot {
            platform: Platform::Ios,
            package: Some("com.apple.springboard".to_string()),
            screen_width: 768,
            screen_height: 1024,
            total_raw_nodes: 1,
            nodes: vec![papz_mobile_core::UiNode {
                ref_id: "e1".to_string(),
                role: "button".to_string(),
                label: "Press home to open".to_string(),
                content_desc: String::new(),
                resource_id: "call-to-action-label".to_string(),
                class_name: "XCUIElementTypeButton".to_string(),
                package: "com.apple.springboard".to_string(),
                bounds: papz_mobile_core::Rect::new(289, 43, 479, 68),
                depth: 1,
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
            display_id: None,
            scale_factor: Some(2.0),
            coord_unit: Some(papz_mobile_core::CoordUnit::LogicalPt),
            blocking_dialog: None,
            keyboard_visible: false,
        };
        assert!(is_ios_lock_screen_snapshot(&lock_snap));

        lock_snap.package = Some("com.apple.Preferences".to_string());
        assert!(!is_ios_lock_screen_snapshot(&lock_snap));
    }
}
