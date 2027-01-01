//! Userspace `CoreDeviceProxy` + `jktcp` tunnel adapter and Remote Service Discovery (`RSD`)
//! handshake bridge for iOS 17.4–27+ physical USB devices.
//!
//! Uses `idevice`'s `CoreDeviceProxy` + `jktcp` pure-userspace IPv6/TCP/UDP stack so physical
//! USB automation requires **zero root/Administrator privileges and zero Wintun/TUN drivers**
//! on Windows 11, WSL2, Linux, and macOS.
//!
//! # iOS 27.2+ Single-Shot Host Handshake & Consistent UUID Invariant
//! Starting with iOS 27.2, `remoted` remembers the peer UUID of the last RSD handshake on a
//! tunnel and evicts every advertised service listener if a subsequent connection presents a
//! different UUID or replays a duplicate host handshake. [`HostHandshakeGuard`] enforces
//! single-shot handshake execution per tunnel and always reuses `idevice::xpc::default_handshake_uuid()`.

use crate::error::IosError;
use crate::host::HostProviderConfig;
use crate::rsd::{detect_ddi_train, DdiTrain, RsdHandshake, RsdService};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default dial/handshake timeout for establishing a `CoreDeviceProxy` tunnel and RSD handshake.
pub const DEFAULT_TUNNEL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Measured USB `CoreDeviceProxy` IPv6 packet ceiling; `jktcp` caps MSS at `mtu.min(8192) - 60`.
pub const MAX_USB_TUNNEL_MTU: usize = 8192;

/// IPv6 tunnel endpoint parameters negotiated via the `CDTunnel` handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelEndpointInfo {
    pub client_address: String,
    pub server_address: String,
    pub server_rsd_port: u16,
    pub mtu: u64,
}

/// Intermediate service entry normalized from an `idevice` RSD handshake prior to conversion into
/// [`crate::rsd::RsdService`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRsdServiceEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlement: Option<String>,
    pub port: u16,
    pub uses_remote_xpc: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_version: Option<i64>,
}

/// Raw device properties + advertised service table from an RSD handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawRsdDiscovery {
    pub udid: String,
    pub product_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_chip_id: Option<u64>,
    pub protocol_version: usize,
    pub peer_uuid: String,
    pub services: Vec<RawRsdServiceEntry>,
}

/// Enforces the iOS 27.2+ single-shot host RSD handshake invariant per tunnel.
///
/// Calling `complete` a second time on the same tunnel returns [`IosError::Protocol`] so callers
/// never trigger `remoted` service port rotation / listener teardown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostHandshakeGuard {
    completed_uuid: Option<String>,
}

impl HostHandshakeGuard {
    /// Creates a fresh guard for a newly opened tunnel.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            completed_uuid: None,
        }
    }

    /// Returns `true` if the host handshake has already completed on this tunnel.
    #[must_use]
    pub const fn is_completed(&self) -> bool {
        self.completed_uuid.is_some()
    }

    /// Returns the host UUID presented during the single-shot handshake, if completed.
    #[must_use]
    pub fn host_uuid(&self) -> Option<&str> {
        self.completed_uuid.as_deref()
    }

    /// Marks the host RSD handshake as completed with `host_uuid`.
    ///
    /// # Errors
    /// Returns [`IosError::Protocol`] if a handshake was already performed on this tunnel or if
    /// `host_uuid` is empty.
    pub fn mark_completed(&mut self, host_uuid: impl Into<String>) -> Result<(), IosError> {
        let host_uuid = host_uuid.into();
        if host_uuid.trim().is_empty() {
            return Err(IosError::Protocol(
                "RSD host handshake UUID cannot be empty".to_string(),
            ));
        }
        if let Some(prev) = &self.completed_uuid {
            return Err(IosError::Protocol(format!(
                "refusing duplicate RSD host handshake (already completed with host UUID {prev}); \
                 replaying handshakes on iOS 27.2+ rotates service ports and tears down active listeners"
            )));
        }
        self.completed_uuid = Some(host_uuid);
        Ok(())
    }
}

/// Converts a [`RawRsdDiscovery`] into `papz-mobile-ios`'s canonical [`RsdHandshake`] with
/// deterministically sorted services and classified [`DdiTrain`].
#[must_use]
pub fn convert_discovery_to_rsd_handshake(raw: &RawRsdDiscovery) -> RsdHandshake {
    // Prefer OS/DDI build classification first, falling back to marketing version.
    let mut ddi_train = raw
        .build_version
        .as_deref()
        .map(detect_ddi_train)
        .unwrap_or(DdiTrain::Unknown);
    if ddi_train == DdiTrain::Unknown {
        ddi_train = detect_ddi_train(&raw.product_version);
    }

    let mut sorted_entries = raw.services.clone();
    sorted_entries.sort_by(|a, b| a.name.cmp(&b.name));

    // Deserialize via serde_json so optional metadata fields on RsdService (e.g. entitlement,
    // service_version) stay forward-compatible across schema additions without struct-literal churn.
    let services: Vec<RsdService> = sorted_entries
        .iter()
        .filter_map(|entry| {
            serde_json::from_value(serde_json::json!({
                "name": entry.name,
                "port": entry.port,
                "uses_remote_xpc": entry.uses_remote_xpc,
                "features": entry.features,
                "entitlement": entry.entitlement,
                "service_version": entry.service_version,
            }))
            .ok()
        })
        .collect();

    // Infer iOS 26+ train from live CoreDevice 26+ services if version metadata was absent.
    if ddi_train == DdiTrain::Unknown {
        let has_ios26_svc = services.iter().any(|s| {
            matches!(
                s.name.as_str(),
                "com.apple.coredevice.hid.universalhidservice"
                    | "com.apple.coredevice.hid.indigo"
                    | "com.apple.coredevice.displayservice"
                    | "com.apple.coredevice.screencaptureservice"
                    | "com.apple.coredevice.devicecontrol"
                    | "com.apple.coredevice.configuration"
            )
        });
        if has_ios26_svc {
            ddi_train = DdiTrain::Ios26Plus;
        } else if services
            .iter()
            .any(|s| s.name == "com.apple.coredevice.appservice")
        {
            ddi_train = DdiTrain::Ios17To18;
        }
    }

    RsdHandshake {
        udid: raw.udid.clone(),
        product_version: raw.product_version.clone(),
        ddi_train,
        services,
    }
}

/// Returns the deterministic host UUID (`uuid3(NAMESPACE_DNS, hostname)`) presented in RSD
/// handshakes when `--features idevice-host` is enabled, or `None` when disabled.
#[must_use]
pub fn host_handshake_uuid_string() -> Option<String> {
    #[cfg(feature = "idevice-host")]
    {
        Some(idevice::xpc::default_handshake_uuid().to_string())
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        None
    }
}

/// Converts a live `idevice::rsd::RsdHandshake` into [`RawRsdDiscovery`] and [`RsdHandshake`].
#[cfg(feature = "idevice-host")]
#[must_use]
pub fn convert_idevice_rsd_handshake(
    handshake: &idevice::rsd::RsdHandshake,
) -> (RawRsdDiscovery, RsdHandshake) {
    let prop_str = |key: &str| -> Option<String> {
        handshake
            .properties
            .get(key)
            .and_then(plist::Value::as_string)
            .map(ToString::to_string)
    };
    let unique_chip_id = handshake
        .properties
        .get("UniqueChipID")
        .and_then(plist::Value::as_unsigned_integer);

    let mut services: Vec<RawRsdServiceEntry> = handshake
        .services
        .iter()
        .map(|(name, svc)| RawRsdServiceEntry {
            name: name.clone(),
            entitlement: Some(svc.entitlement.clone()),
            port: svc.port,
            uses_remote_xpc: svc.uses_remote_xpc,
            features: svc.features.clone().unwrap_or_default(),
            service_version: svc.service_version,
        })
        .collect();
    services.sort_by(|a, b| a.name.cmp(&b.name));

    let raw = RawRsdDiscovery {
        udid: prop_str("UniqueDeviceID").unwrap_or_default(),
        product_version: prop_str("OSVersion")
            .or_else(|| prop_str("ProductVersion"))
            .unwrap_or_default(),
        build_version: prop_str("BuildVersion"),
        product_type: prop_str("ProductType"),
        unique_chip_id,
        protocol_version: handshake.protocol_version,
        peer_uuid: handshake.uuid.clone(),
        services,
    };
    let parsed = convert_discovery_to_rsd_handshake(&raw);
    (raw, parsed)
}

/// Active userspace `CoreDeviceProxy` + `jktcp` tunnel with a completed single-shot RSD handshake.
#[cfg(feature = "idevice-host")]
pub struct UserspaceTunnelSession {
    info: TunnelEndpointInfo,
    adapter: idevice::tcp::handle::AdapterHandle,
    idevice_handshake: idevice::rsd::RsdHandshake,
    raw_discovery: RawRsdDiscovery,
    rsd: RsdHandshake,
    handshake_guard: HostHandshakeGuard,
}

#[cfg(feature = "idevice-host")]
impl std::fmt::Debug for UserspaceTunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserspaceTunnelSession")
            .field("info", &self.info)
            .field("udid", &self.rsd.udid)
            .field("product_version", &self.rsd.product_version)
            .field("service_count", &self.rsd.services.len())
            .field("host_uuid", &self.handshake_guard.host_uuid())
            .finish()
    }
}

#[cfg(feature = "idevice-host")]
impl UserspaceTunnelSession {
    /// Opens `com.apple.internal.devicecompute.CoreDeviceProxy` over `provider`, starts a
    /// userspace `jktcp` IPv6/TCP/UDP stack (zero Admin / zero TUN), and performs a single-shot
    /// RSD handshake using [`idevice::xpc::default_handshake_uuid()`].
    ///
    /// # Errors
    /// Returns [`IosError::Timeout`] if tunnel or RSD setup exceeds [`DEFAULT_TUNNEL_HANDSHAKE_TIMEOUT`],
    /// or [`IosError::HostStack`] / [`IosError::UsbmuxdUnavailable`] on transport failures.
    pub async fn establish(
        provider: &dyn idevice::provider::IdeviceProvider,
    ) -> Result<Self, IosError> {
        use idevice::provider::RsdProvider as _;
        use idevice::IdeviceService as _;

        // 1. Connect CoreDeviceProxy over USB lockdown (no root/TUN needed on iOS 17.4+).
        let proxy = tokio::time::timeout(
            DEFAULT_TUNNEL_HANDSHAKE_TIMEOUT,
            idevice::core_device_proxy::CoreDeviceProxy::connect(provider),
        )
        .await
        .map_err(|_| IosError::Timeout("CoreDeviceProxy connect timed out".to_string()))?
        .map_err(|e| IosError::from_idevice("CoreDeviceProxy connect", e))?;

        let raw_info = proxy.tunnel_info();
        let info = TunnelEndpointInfo {
            client_address: raw_info.client_address.clone(),
            server_address: raw_info.server_address.clone(),
            server_rsd_port: raw_info.server_rsd_port,
            mtu: u64::from(raw_info.mtu),
        };

        // 2. Spin up the pure-userspace jktcp IPv6/TCP/UDP stack.
        let adapter = proxy
            .create_software_tunnel()
            .map_err(|e| IosError::from_idevice("create software tunnel", e))?;
        let mut handle = adapter.to_async_handle();

        // 3. Perform single-shot RSD handshake with the deterministic process host UUID.
        let mut handshake_guard = HostHandshakeGuard::new();
        let host_uuid = idevice::xpc::default_handshake_uuid();
        let rsd_stream = tokio::time::timeout(
            DEFAULT_TUNNEL_HANDSHAKE_TIMEOUT,
            handle.connect_to_service_port(info.server_rsd_port),
        )
        .await
        .map_err(|_| IosError::Timeout("RSD port dial timed out".to_string()))?
        .map_err(|e| IosError::from_idevice("RSD port connect", e))?;

        let idevice_handshake = tokio::time::timeout(
            DEFAULT_TUNNEL_HANDSHAKE_TIMEOUT,
            idevice::rsd::RsdHandshake::new_with_uuid(rsd_stream, host_uuid),
        )
        .await
        .map_err(|_| IosError::Timeout("RSD handshake timed out".to_string()))?
        .map_err(|e| IosError::from_idevice("RSD handshake", e))?;
        handshake_guard.mark_completed(host_uuid.to_string())?;

        // 4. Normalize advertised services and device properties into papz-mobile-ios types.
        let (raw_discovery, rsd) = convert_idevice_rsd_handshake(&idevice_handshake);

        Ok(Self {
            info,
            adapter: handle,
            idevice_handshake,
            raw_discovery,
            rsd,
            handshake_guard,
        })
    }

    /// Negotiated `CDTunnel` IPv6 endpoint addresses, MTU, and RSD port.
    #[must_use]
    pub const fn info(&self) -> &TunnelEndpointInfo {
        &self.info
    }

    /// Normalized `papz-mobile-ios` [`RsdHandshake`] table.
    #[must_use]
    pub const fn rsd(&self) -> &RsdHandshake {
        &self.rsd
    }

    /// Full raw discovery metadata (including `UniqueChipID` / `ProductType` / `BuildVersion`).
    #[must_use]
    pub const fn raw_discovery(&self) -> &RawRsdDiscovery {
        &self.raw_discovery
    }

    /// Device ECID (`UniqueChipID`) reported during RSD handshake, when present.
    #[must_use]
    pub const fn unique_chip_id(&self) -> Option<u64> {
        self.raw_discovery.unique_chip_id
    }

    /// Single-shot host handshake guard state.
    #[must_use]
    pub const fn handshake_guard(&self) -> &HostHandshakeGuard {
        &self.handshake_guard
    }

    /// Returns `true` when `service_name` is advertised in this tunnel's RSD table.
    #[must_use]
    pub fn has_service(&self, service_name: &str) -> bool {
        self.rsd.has_service(service_name)
    }

    /// Mutable access to the userspace `jktcp` adapter handle.
    pub fn adapter_mut(&mut self) -> &mut idevice::tcp::handle::AdapterHandle {
        &mut self.adapter
    }

    /// Mutable access to both the `jktcp` adapter and `idevice` RSD handshake for connecting
    /// `idevice::RsdService` clients without re-running the host handshake.
    pub fn adapter_and_handshake_mut(
        &mut self,
    ) -> (
        &mut idevice::tcp::handle::AdapterHandle,
        &mut idevice::rsd::RsdHandshake,
    ) {
        (&mut self.adapter, &mut self.idevice_handshake)
    }
}

/// Opens a one-shot userspace `CoreDeviceProxy` tunnel over `usbmuxd` and returns the discovered
/// [`RsdHandshake`].
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn discover_rsd_over_usb(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<RsdHandshake, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let session = UserspaceTunnelSession::establish(&provider).await?;
        Ok(session.rsd().clone())
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "CoreDeviceProxy userspace tunnel & RSD discovery",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_handshake_guard_enforces_single_shot_invariant() {
        let mut guard = HostHandshakeGuard::new();
        assert!(!guard.is_completed());
        assert!(guard.mark_completed("   ").is_err());

        guard
            .mark_completed("11111111-2222-3333-4444-555555555555")
            .unwrap();
        assert!(guard.is_completed());
        assert_eq!(
            guard.host_uuid(),
            Some("11111111-2222-3333-4444-555555555555")
        );

        let dup = guard.mark_completed("11111111-2222-3333-4444-555555555555");
        assert!(matches!(dup, Err(IosError::Protocol(_))));
    }

    #[test]
    fn convert_discovery_sorts_services_and_classifies_ddi_train() {
        let raw = RawRsdDiscovery {
            udid: "00008020-0011223344556677".to_string(),
            product_version: "17.7.11".to_string(),
            build_version: Some("21H420".to_string()),
            product_type: Some("iPad7,5".to_string()),
            unique_chip_id: Some(0x1234_5678),
            protocol_version: 7,
            peer_uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
            services: vec![
                RawRsdServiceEntry {
                    name: "com.apple.instruments.dtservicehub".to_string(),
                    entitlement: Some("com.apple.private.dtservicehub".to_string()),
                    port: 51002,
                    uses_remote_xpc: false,
                    features: vec![],
                    service_version: None,
                },
                RawRsdServiceEntry {
                    name: "com.apple.coredevice.appservice".to_string(),
                    entitlement: Some("com.apple.coredevice.appservice".to_string()),
                    port: 51001,
                    uses_remote_xpc: true,
                    features: vec!["com.apple.coredevice.feature.listapps".to_string()],
                    service_version: Some(1),
                },
            ],
        };

        let rsd = convert_discovery_to_rsd_handshake(&raw);
        assert_eq!(rsd.udid, "00008020-0011223344556677");
        assert_eq!(rsd.product_version, "17.7.11");
        assert_eq!(rsd.ddi_train, DdiTrain::Ios17To18);
        assert_eq!(rsd.services.len(), 2);
        assert_eq!(rsd.services[0].name, "com.apple.coredevice.appservice");
        assert_eq!(rsd.services[1].name, "com.apple.instruments.dtservicehub");
        assert!(rsd.has_service("com.apple.coredevice.appservice"));
    }

    #[test]
    fn convert_discovery_infers_ios26_train_from_coredevice_services_when_version_missing() {
        let raw = RawRsdDiscovery {
            udid: "00008130-0011223344556677".to_string(),
            product_version: String::new(),
            build_version: None,
            product_type: None,
            unique_chip_id: None,
            protocol_version: 7,
            peer_uuid: "peer".to_string(),
            services: vec![RawRsdServiceEntry {
                name: "com.apple.coredevice.hid.universalhidservice".to_string(),
                entitlement: None,
                port: 52000,
                uses_remote_xpc: true,
                features: vec![],
                service_version: None,
            }],
        };

        let rsd = convert_discovery_to_rsd_handshake(&raw);
        assert_eq!(rsd.ddi_train, DdiTrain::Ios26Plus);
    }
}
