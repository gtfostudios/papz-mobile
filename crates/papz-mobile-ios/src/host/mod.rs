//! Pure-Rust `#![forbid(unsafe_code)]` iOS host stack adapters backed by pinned
//! `idevice = "=0.1.69"` (opt-in behind `--features idevice-host`).
//!
//! All data types, address resolvers, parsers, and protocol invariants compile and run unit tests
//! with default features enabled. Live `idevice` transport calls are feature-gated behind
//! `#[cfg(feature = "idevice-host")]` and return clear [`IosError::Unsupported`] diagnostics when
//! compiled without that feature.

pub mod coredevice_native;
pub mod ddi;
pub mod installer;
pub mod native_dvt;
pub mod tunnel;
pub mod xctest_host;

use crate::error::IosError;
use crate::usbmux::{USBMUXD_ADDR_ENV, USBMUXD_TCP_ADDR, USBMUXD_UNIX_SOCKET};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::SocketAddr;

/// Standard `usbmuxd` socket override environment variable honored by `idevice` and libimobiledevice.
pub const USBMUXD_SOCKET_ADDRESS_ENV: &str = "USBMUXD_SOCKET_ADDRESS";
/// Default label advertised to `lockdownd` and `usbmuxd` by the host adapter layer.
pub const DEFAULT_HOST_LABEL: &str = "papz-mobile-ios";
/// Exact pinned `idevice` crate version integrated behind `--features idevice-host`.
pub const IDEVICE_CRATE_PIN: &str = "0.1.69";

/// Resolved `usbmuxd` endpoint (Unix domain socket on Linux/macOS, or TCP `127.0.0.1:27015` on
/// Windows 11 / WSL2 mirrored networking).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "address", rename_all = "snake_case")]
pub enum UsbmuxdTarget {
    /// Local Unix domain socket path (e.g. `/var/run/usbmuxd`).
    UnixSocket(String),
    /// TCP socket address (e.g. `127.0.0.1:27015` for Windows AMDS or WSL2 mirrored networking).
    TcpSocket(SocketAddr),
}

impl fmt::Display for UsbmuxdTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnixSocket(path) => write!(f, "unix://{path}"),
            Self::TcpSocket(addr) => write!(f, "tcp://{addr}"),
        }
    }
}

/// Which configuration source determined [`HostStackStatus::usbmuxd_target`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsbmuxdConfigSource {
    /// Explicitly configured via `PAPZ_USBMUXD_ADDR`.
    PapzEnv,
    /// Configured via standard `USBMUXD_SOCKET_ADDRESS`.
    StandardEnv,
    /// Default for the current host OS (`/var/run/usbmuxd` on Unix, `127.0.0.1:27015` on Windows).
    PlatformDefault,
}

/// Compile-time capability summary of the `papz-mobile-ios` host stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStackCapabilities {
    /// `true` when compiled with `--features idevice-host`.
    pub idevice_host_compiled: bool,
    /// Pinned `idevice` version string when `idevice-host` is compiled in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_idevice_version: Option<String>,
    /// Zero-admin userspace `CoreDeviceProxy` + `jktcp` tunnel support (iOS 17.4–27+).
    pub userspace_tunnel: bool,
    /// Personalized DDI mounter (`mobile_image_mounter` + `tss`) + `amfi` Developer Mode helpers.
    pub personalized_ddi: bool,
    /// Pure-Rust `XCUITestService` launcher + `usbmuxd` port forwarder.
    pub xctest_launcher: bool,
    /// DVT `ScreenshotClient`, `SysmontapClient`, and `os_trace_relay` log reader.
    pub dvt_screenshot_and_telemetry: bool,
    /// `.ipa` staging + install (`afc` + `installation_proxy`) and app listing.
    pub app_installer: bool,
    /// iOS 26/27+ native CoreDevice adapters (HID, display, screen capture, pasteboard, orientation, config).
    pub coredevice_ios26_native: bool,
}

/// Combined compile-time and environment status of the iOS host stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStackStatus {
    pub capabilities: HostStackCapabilities,
    pub usbmuxd_target: UsbmuxdTarget,
    pub usbmuxd_source: UsbmuxdConfigSource,
}

/// Transport kind reported by `usbmuxd` for an attached iOS device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HostConnectionKind {
    Usb,
    Network { address: String },
    Unknown { description: String },
}

/// Minimal device descriptor returned by `usbmuxd` enumeration through the host adapter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDeviceRef {
    pub udid: String,
    pub device_id: u32,
    pub connection: HostConnectionKind,
}

/// Connection configuration used when building `idevice` providers against `usbmuxd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostProviderConfig {
    pub usbmuxd: UsbmuxdTarget,
    pub label: String,
    pub tag: u32,
}

impl HostProviderConfig {
    /// Resolves `PAPZ_USBMUXD_ADDR` -> `USBMUXD_SOCKET_ADDRESS` -> OS default.
    ///
    /// # Errors
    /// Returns [`IosError::Protocol`] if an environment variable contains an unparseable endpoint.
    pub fn from_env() -> Result<Self, IosError> {
        let (usbmuxd, _) = resolve_usbmuxd_target_from_env()?;
        Ok(Self {
            usbmuxd,
            label: DEFAULT_HOST_LABEL.to_string(),
            tag: 1,
        })
    }

    /// Creates a provider configuration targeting an explicit [`UsbmuxdTarget`].
    #[must_use]
    pub fn with_target(usbmuxd: UsbmuxdTarget) -> Self {
        Self {
            usbmuxd,
            label: DEFAULT_HOST_LABEL.to_string(),
            tag: 1,
        }
    }

    /// Overrides the client label presented to `lockdownd`.
    #[must_use]
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        let label = label.into();
        if !label.trim().is_empty() {
            self.label = label;
        }
        self
    }
}

/// Returns `true` when the crate was compiled with `--features idevice-host`.
#[must_use]
pub const fn host_stack_enabled() -> bool {
    cfg!(feature = "idevice-host")
}

/// Returns the compile-time [`HostStackCapabilities`] for the current build.
#[must_use]
pub fn host_stack_capabilities() -> HostStackCapabilities {
    let enabled = host_stack_enabled();
    HostStackCapabilities {
        idevice_host_compiled: enabled,
        pinned_idevice_version: enabled.then(|| IDEVICE_CRATE_PIN.to_string()),
        userspace_tunnel: enabled,
        personalized_ddi: enabled,
        xctest_launcher: enabled,
        dvt_screenshot_and_telemetry: enabled,
        app_installer: enabled,
        coredevice_ios26_native: enabled,
    }
}

/// Reports whether `idevice-host` is compiled in and how `usbmuxd` is configured from the environment.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `PAPZ_USBMUXD_ADDR` or `USBMUXD_SOCKET_ADDRESS` is malformed.
pub fn host_stack_status() -> Result<HostStackStatus, IosError> {
    let (usbmuxd_target, usbmuxd_source) = resolve_usbmuxd_target_from_env()?;
    Ok(HostStackStatus {
        capabilities: host_stack_capabilities(),
        usbmuxd_target,
        usbmuxd_source,
    })
}

/// Parses a `usbmuxd` endpoint string supporting:
/// - `tcp://127.0.0.1:27015` or `127.0.0.1:27015` / `[::1]:27015` (Windows 11 / WSL2 mirrored mode)
/// - `unix:///var/run/usbmuxd` or `/var/run/usbmuxd` (Linux / macOS)
///
/// # Errors
/// Returns [`IosError::Protocol`] when the input is empty or an invalid TCP socket address.
pub fn parse_usbmuxd_target(raw: &str) -> Result<UsbmuxdTarget, IosError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(IosError::Protocol(
            "usbmuxd address override cannot be empty".to_string(),
        ));
    }

    if let Some(unix_path) = trimmed.strip_prefix("unix://") {
        let path = unix_path.trim();
        if path.is_empty() {
            return Err(IosError::Protocol(
                "unix:// usbmuxd address override missing socket path".to_string(),
            ));
        }
        return Ok(UsbmuxdTarget::UnixSocket(path.to_string()));
    }

    if let Some(tcp_raw) = trimmed.strip_prefix("tcp://") {
        let addr: SocketAddr = tcp_raw.trim().parse().map_err(|e| {
            IosError::Protocol(format!("invalid tcp:// usbmuxd address '{trimmed}': {e}"))
        })?;
        return Ok(UsbmuxdTarget::TcpSocket(addr));
    }

    if trimmed.starts_with('/') {
        return Ok(UsbmuxdTarget::UnixSocket(trimmed.to_string()));
    }

    // Standard libimobiledevice `USBMUXD_SOCKET_ADDRESS` accepts `host:port` (or `UNIX:/path`).
    if let Some(unix_path) = trimmed.strip_prefix("UNIX:") {
        let path = unix_path.trim();
        if path.is_empty() {
            return Err(IosError::Protocol(
                "UNIX: usbmuxd address override missing socket path".to_string(),
            ));
        }
        return Ok(UsbmuxdTarget::UnixSocket(path.to_string()));
    }

    if trimmed.contains(':') {
        let addr: SocketAddr = trimmed.parse().map_err(|e| {
            IosError::Protocol(format!("invalid TCP usbmuxd address '{trimmed}': {e}"))
        })?;
        return Ok(UsbmuxdTarget::TcpSocket(addr));
    }

    Ok(UsbmuxdTarget::UnixSocket(trimmed.to_string()))
}

/// Resolves the active `usbmuxd` target with precedence:
/// `PAPZ_USBMUXD_ADDR` -> `USBMUXD_SOCKET_ADDRESS` -> OS default.
///
/// # Errors
/// Returns [`IosError::Protocol`] if the winning override string cannot be parsed.
pub fn resolve_usbmuxd_target(
    papz_env: Option<&str>,
    standard_env: Option<&str>,
) -> Result<(UsbmuxdTarget, UsbmuxdConfigSource), IosError> {
    if let Some(val) = papz_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok((parse_usbmuxd_target(val)?, UsbmuxdConfigSource::PapzEnv));
    }
    if let Some(val) = standard_env.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok((
            parse_usbmuxd_target(val)?,
            UsbmuxdConfigSource::StandardEnv,
        ));
    }
    Ok((default_usbmuxd_target(), UsbmuxdConfigSource::PlatformDefault))
}

/// Reads `PAPZ_USBMUXD_ADDR` and `USBMUXD_SOCKET_ADDRESS` from process environment and resolves
/// the effective [`UsbmuxdTarget`].
///
/// # Errors
/// Returns [`IosError::Protocol`] if a configured environment variable is malformed.
pub fn resolve_usbmuxd_target_from_env() -> Result<(UsbmuxdTarget, UsbmuxdConfigSource), IosError> {
    let papz = std::env::var(USBMUXD_ADDR_ENV).ok();
    let std_var = std::env::var(USBMUXD_SOCKET_ADDRESS_ENV).ok();
    resolve_usbmuxd_target(papz.as_deref(), std_var.as_deref())
}

/// Returns the platform default `usbmuxd` target (`/var/run/usbmuxd` on Unix, `127.0.0.1:27015` on Windows).
#[must_use]
pub fn default_usbmuxd_target() -> UsbmuxdTarget {
    #[cfg(unix)]
    {
        UsbmuxdTarget::UnixSocket(USBMUXD_UNIX_SOCKET.to_string())
    }
    #[cfg(not(unix))]
    {
        let addr: SocketAddr = USBMUXD_TCP_ADDR
            .parse()
            .expect("USBMUXD_TCP_ADDR is a valid SocketAddr literal");
        UsbmuxdTarget::TcpSocket(addr)
    }
}

/// Converts [`UsbmuxdTarget`] into `idevice::usbmuxd::UsbmuxdAddr`.
///
/// # Errors
/// Returns [`IosError::Unsupported`] if a Unix socket target is requested on a non-Unix host.
#[cfg(feature = "idevice-host")]
pub fn to_idevice_usbmuxd_addr(
    target: &UsbmuxdTarget,
) -> Result<idevice::usbmuxd::UsbmuxdAddr, IosError> {
    match target {
        UsbmuxdTarget::TcpSocket(addr) => Ok(idevice::usbmuxd::UsbmuxdAddr::TcpSocket(*addr)),
        UsbmuxdTarget::UnixSocket(path) => {
            #[cfg(unix)]
            {
                Ok(idevice::usbmuxd::UsbmuxdAddr::UnixSocket(path.clone()))
            }
            #[cfg(not(unix))]
            {
                Err(IosError::Unsupported(format!(
                    "Unix usbmuxd socket '{path}' is not supported on this platform; use TCP {USBMUXD_TCP_ADDR}"
                )))
            }
        }
    }
}

/// Builds an `idevice::provider::UsbmuxdProvider` directly from a known `(udid, device_id)` pair.
///
/// # Errors
/// Returns [`IosError::Unsupported`] if the configured target is unsupported on this platform.
#[cfg(feature = "idevice-host")]
pub fn provider_for_device(
    udid: impl Into<String>,
    device_id: u32,
    config: &HostProviderConfig,
) -> Result<idevice::provider::UsbmuxdProvider, IosError> {
    Ok(idevice::provider::UsbmuxdProvider {
        addr: to_idevice_usbmuxd_addr(&config.usbmuxd)?,
        tag: config.tag,
        udid: udid.into(),
        device_id,
        label: config.label.clone(),
    })
}

/// Lists attached devices reported by `usbmuxd` through the `idevice` host stack.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`, or
/// [`IosError::UsbmuxdUnavailable`] / [`IosError::Io`] if `usbmuxd` cannot be reached.
pub async fn list_usbmuxd_devices(
    config: &HostProviderConfig,
) -> Result<Vec<HostDeviceRef>, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let addr = to_idevice_usbmuxd_addr(&config.usbmuxd)?;
        let mut conn = addr
            .connect(config.tag)
            .await
            .map_err(|e| IosError::from_idevice("usbmuxd connect", e))?;
        let devices = conn
            .get_devices()
            .await
            .map_err(|e| IosError::from_idevice("usbmuxd ListDevices", e))?;
        Ok(devices
            .into_iter()
            .map(|dev| {
                let connection = match dev.connection_type {
                    idevice::usbmuxd::Connection::Usb => HostConnectionKind::Usb,
                    idevice::usbmuxd::Connection::Network(ip) => HostConnectionKind::Network {
                        address: ip.to_string(),
                    },
                    idevice::usbmuxd::Connection::Unknown(desc) => {
                        HostConnectionKind::Unknown { description: desc }
                    }
                };
                HostDeviceRef {
                    udid: dev.udid,
                    device_id: dev.device_id,
                    connection,
                }
            })
            .collect())
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = config;
        Err(IosError::idevice_host_disabled("usbmuxd host enumeration"))
    }
}

/// Resolves a USB-attached device (matching `udid`, or the first USB device when `udid` is `None`)
/// and returns its `idevice::provider::UsbmuxdProvider` alongside the resolved [`HostDeviceRef`].
///
/// Network-only `usbmuxd` entries are skipped unless explicitly selected by `udid` (prevents
/// unintended socket leaks during USB CoreDevice tunneling).
///
/// # Errors
/// Returns [`IosError::UsbmuxdUnavailable`] if `usbmuxd` is unreachable or no matching device exists.
#[cfg(feature = "idevice-host")]
pub async fn build_usbmuxd_provider(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<(idevice::provider::UsbmuxdProvider, HostDeviceRef), IosError> {
    let devices = list_usbmuxd_devices(config).await?;
    let selected = match udid {
        Some(target_udid) => devices
            .iter()
            .find(|d| d.udid == target_udid && d.connection == HostConnectionKind::Usb)
            .or_else(|| devices.iter().find(|d| d.udid == target_udid))
            .cloned()
            .ok_or_else(|| {
                IosError::UsbmuxdUnavailable(format!(
                    "iOS device '{target_udid}' not found on usbmuxd ({})",
                    config.usbmuxd
                ))
            })?,
        None => devices
            .into_iter()
            .find(|d| d.connection == HostConnectionKind::Usb)
            .ok_or_else(|| {
                IosError::UsbmuxdUnavailable(format!(
                    "no USB-attached iOS device found on usbmuxd ({})",
                    config.usbmuxd
                ))
            })?,
    };

    let provider = provider_for_device(selected.udid.clone(), selected.device_id, config)?;
    Ok((provider, selected))
}

// Keep unused-constant warnings away on Unix builds where USBMUXD_TCP_ADDR is only in tests/non-unix.
#[allow(dead_code)]
const _TCP_ADDR_REF: &str = USBMUXD_TCP_ADDR;
#[allow(dead_code)]
const _UNIX_SOCKET_REF: &str = USBMUXD_UNIX_SOCKET;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usbmuxd_target_handles_tcp_and_unix_forms() {
        assert_eq!(
            parse_usbmuxd_target("127.0.0.1:27015").unwrap(),
            UsbmuxdTarget::TcpSocket("127.0.0.1:27015".parse().unwrap())
        );
        assert_eq!(
            parse_usbmuxd_target("tcp://127.0.0.1:27015").unwrap(),
            UsbmuxdTarget::TcpSocket("127.0.0.1:27015".parse().unwrap())
        );
        assert_eq!(
            parse_usbmuxd_target("unix:///var/run/usbmuxd").unwrap(),
            UsbmuxdTarget::UnixSocket("/var/run/usbmuxd".to_string())
        );
        assert_eq!(
            parse_usbmuxd_target("UNIX:/run/usbmuxd.sock").unwrap(),
            UsbmuxdTarget::UnixSocket("/run/usbmuxd.sock".to_string())
        );
        assert_eq!(
            parse_usbmuxd_target("/tmp/custom-usbmuxd").unwrap(),
            UsbmuxdTarget::UnixSocket("/tmp/custom-usbmuxd".to_string())
        );
        assert!(parse_usbmuxd_target("   ").is_err());
        assert!(parse_usbmuxd_target("tcp://not-an-addr").is_err());
    }

    #[test]
    fn resolve_usbmuxd_target_precedence_prefers_papz_over_standard_env() {
        let (target, src) =
            resolve_usbmuxd_target(Some("127.0.0.1:27015"), Some("/var/run/usbmuxd")).unwrap();
        assert_eq!(src, UsbmuxdConfigSource::PapzEnv);
        assert_eq!(
            target,
            UsbmuxdTarget::TcpSocket("127.0.0.1:27015".parse().unwrap())
        );

        let (target, src) = resolve_usbmuxd_target(Some("  "), Some("127.0.0.1:27015")).unwrap();
        assert_eq!(src, UsbmuxdConfigSource::StandardEnv);
        assert_eq!(
            target,
            UsbmuxdTarget::TcpSocket("127.0.0.1:27015".parse().unwrap())
        );

        let (_, src) = resolve_usbmuxd_target(None, None).unwrap();
        assert_eq!(src, UsbmuxdConfigSource::PlatformDefault);
    }

    #[test]
    fn capabilities_reflect_compile_time_feature_flag() {
        let caps = host_stack_capabilities();
        assert_eq!(caps.idevice_host_compiled, cfg!(feature = "idevice-host"));
        assert_eq!(caps.userspace_tunnel, cfg!(feature = "idevice-host"));
        assert_eq!(
            caps.pinned_idevice_version.as_deref(),
            if cfg!(feature = "idevice-host") {
                Some(IDEVICE_CRATE_PIN)
            } else {
                None
            }
        );
    }
}
