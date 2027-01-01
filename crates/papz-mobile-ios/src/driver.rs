//! Unified iOS device driver (`IosDevice`) implementing `papz-mobile-core`'s
//! [`DeviceDriver`], [`SystemStateExt`], and [`TelemetryExt`] traits across macOS iOS Simulators
//! and USB-attached physical iOS devices, plus graceful cross-platform device discovery.

use crate::error::IosError;
use crate::lockdown::LockdownClient;
use crate::rsd::{detect_ddi_train, DdiTrain};
use crate::simctl;
use crate::usbmux;
use crate::xctest::{PapzIosRunnerClient, DEFAULT_RUNNER_PORT};
use papz_mobile_core::{
    DeviceDetails, DeviceDriver, DeviceInfo, DeviceOrientation, DeviceState, DriverCapabilities,
    MobileKey, Platform, SystemStateExt, TelemetryExt, TelemetrySummary, Transport,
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
}

impl IosTarget {
    /// Returns the device or simulator UDID.
    #[must_use]
    pub fn udid(&self) -> &str {
        match self {
            Self::Simulator { udid } | Self::PhysicalUsb { udid, .. } => udid.as_str(),
        }
    }

    /// Returns the transport classification for [`DeviceInfo`].
    #[must_use]
    pub const fn transport(&self) -> Transport {
        match self {
            Self::Simulator { .. } => Transport::Emulator,
            Self::PhysicalUsb { .. } => Transport::Usb,
        }
    }
}

/// Discovered iOS Simulator or USB-attached physical iOS device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosDiscoveredDevice {
    pub target: IosTarget,
    pub info: DeviceInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ddi_train: Option<DdiTrain>,
}

/// Unified iOS driver wrapping either a macOS Simulator or a USB-attached physical device.
#[derive(Debug, Clone)]
pub struct IosDevice {
    target: IosTarget,
    runner_port: u16,
    scale_factor: f32,
}

impl IosDevice {
    /// Creates a driver targeting a macOS iOS Simulator UDID.
    #[must_use]
    pub fn simulator(udid: impl Into<String>) -> Self {
        Self {
            target: IosTarget::Simulator { udid: udid.into() },
            runner_port: DEFAULT_RUNNER_PORT,
            scale_factor: 3.0,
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
            scale_factor: 3.0,
        }
    }

    /// Creates a driver from an explicit [`IosTarget`].
    #[must_use]
    pub fn from_target(target: IosTarget) -> Self {
        Self {
            target,
            runner_port: DEFAULT_RUNNER_PORT,
            scale_factor: 3.0,
        }
    }

    /// Overrides the HTTP port used to contact `PapzIosRunner` (default `8468`).
    #[must_use]
    pub const fn with_runner_port(mut self, port: u16) -> Self {
        self.runner_port = port;
        self
    }

    /// Overrides the logical-point to pixel scale factor (e.g. `2.0` or `3.0`).
    #[must_use]
    pub const fn with_scale_factor(mut self, scale_factor: f32) -> Self {
        self.scale_factor = scale_factor;
        self
    }

    /// Returns the underlying [`IosTarget`].
    #[must_use]
    pub fn target(&self) -> &IosTarget {
        &self.target
    }

    /// Returns the configured logical-point scale factor.
    #[must_use]
    pub const fn scale_factor(&self) -> f32 {
        self.scale_factor
    }

    /// Builds a [`PapzIosRunnerClient`] configured for this target's transport and port.
    #[must_use]
    pub fn runner_client(&self) -> PapzIosRunnerClient {
        match &self.target {
            IosTarget::Simulator { .. } => PapzIosRunnerClient::new_local(self.runner_port),
            IosTarget::PhysicalUsb { device_id, .. } => {
                PapzIosRunnerClient::new_usb(*device_id, self.runner_port)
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
            IosTarget::PhysicalUsb { .. } => self.runner_client().screenshot_png().await,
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
            IosTarget::PhysicalUsb { .. } => self.runner_client().get_clipboard().await,
        }
    }

    async fn set_clipboard(&self, text: &str) -> Result<(), Self::Error> {
        match &self.target {
            IosTarget::Simulator { udid } => match simctl::pbcopy(udid, text).await {
                Ok(()) => Ok(()),
                Err(_) => self.runner_client().set_clipboard(text).await,
            },
            IosTarget::PhysicalUsb { .. } => self.runner_client().set_clipboard(text).await,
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
            IosTarget::PhysicalUsb { .. } => Err(IosError::Unsupported(
                "status-bar demo mode is only supported on macOS iOS Simulators via simctl"
                    .to_string(),
            )),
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
