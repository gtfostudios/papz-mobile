//! Unified iOS device driver (`IosDevice`) implementing `papz-mobile-core`'s
//! [`DeviceDriver`], [`SystemStateExt`], and [`TelemetryExt`] traits across macOS iOS Simulators
//! and USB-attached physical iOS devices, plus graceful cross-platform device discovery.

use crate::error::IosError;
use crate::lockdown::LockdownClient;
use crate::rsd::{
    detect_ddi_train, negotiate_ios_capabilities, product_type_default_scale, DdiTrain,
    IosCapabilities,
};
use crate::simctl;
use crate::usbmux;
use crate::xctest::{PapzIosRunnerClient, SnapshotRequestOptions, DEFAULT_RUNNER_PORT};
use papz_mobile_core::{
    DeviceDetails, DeviceDriver, DeviceInfo, DeviceOrientation, DeviceState, DriverCapabilities,
    MobileKey, Platform, SystemStateExt, TelemetryExt, TelemetrySummary, Transport, UiSnapshot,
};
use serde::{Deserialize, Serialize};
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

/// Unified iOS driver wrapping a macOS Simulator, a USB-attached physical device, or a direct
/// forwarded `PapzIosRunner` TCP endpoint.
#[derive(Debug, Clone)]
pub struct IosDevice {
    target: IosTarget,
    runner_port: u16,
    scale_factor: Option<f32>,
    product_type: Option<String>,
    ddi_train: DdiTrain,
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
            ddi_train: DdiTrain::Unknown,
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
            ddi_train: DdiTrain::Unknown,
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
            ddi_train: DdiTrain::Unknown,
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
            ddi_train: DdiTrain::Unknown,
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

    /// Sets the detected [`DdiTrain`] hint for capability negotiation.
    #[must_use]
    pub const fn with_ddi_train(mut self, ddi_train: DdiTrain) -> Self {
        self.ddi_train = ddi_train;
        self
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

    /// Computes negotiated [`IosCapabilities`] from known device metadata and optional runtime scale.
    #[must_use]
    pub fn ios_capabilities(&self, runtime_scale: Option<f32>) -> IosCapabilities {
        negotiate_ios_capabilities(
            self.ddi_train,
            self.product_type.as_deref(),
            runtime_scale.or(self.scale_factor),
            None,
            self.prefer_coredevice_native,
        )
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
        self.runner_client()
            .snapshot_with_options(caps.scale_factor, &opts)
            .await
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
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::screenshot_png(udid).await {
                Ok(png) => Ok(png),
                Err(_) => self.runner_client().screenshot_png().await,
            },
            IosTarget::PhysicalUsb { .. } => match self.runner_client().screenshot_png().await {
                Ok(png) => Ok(png),
                Err(err) if self.dvt_screenshot_fallback && Self::host_stack_enabled() => {
                    self.capture_dvt_screenshot_png().await.or(Err(err))
                }
                Err(err) => Err(err),
            },
            IosTarget::DirectRunner { .. } => self.runner_client().screenshot_png().await,
        }
    }

    async fn dump_ui_hierarchy(&self, _display_id: Option<u32>) -> Result<String, Self::Error> {
        self.runner_client().snapshot_raw().await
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
        self.runner_client().press_key(key).await
    }
}

impl SystemStateExt for IosDevice {
    async fn get_clipboard(&self) -> Result<String, Self::Error> {
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::pbpaste(udid).await {
                Ok(text) => Ok(text),
                Err(_) => self.runner_client().get_clipboard().await,
            },
            IosTarget::PhysicalUsb { .. } | IosTarget::DirectRunner { .. } => {
                self.runner_client().get_clipboard().await
            }
        }
    }

    async fn set_clipboard(&self, text: &str) -> Result<(), Self::Error> {
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::pbcopy(udid, text).await {
                Ok(()) => Ok(()),
                Err(_) => self.runner_client().set_clipboard(text).await,
            },
            IosTarget::PhysicalUsb { .. } | IosTarget::DirectRunner { .. } => {
                self.runner_client().set_clipboard(text).await
            }
        }
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<(), Self::Error> {
        self.runner_client().set_orientation(orientation).await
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
}
