//! `.ipa` staging + installation (`afc` + `installation_proxy`) and iOS app listing helpers.
//!
//! # iOS 26+ `streamapplist` Requirement
//! On iOS 26+ DDIs advertising `com.apple.coredevice.feature.streamapplist` on
//! `com.apple.coredevice.appservice`, calling the non-streaming `listapps` RPC hangs and wedges
//! `dtappserviced`. [`choose_app_list_strategy`] automatically selects
//! [`AppListStrategy::CoreDeviceStreamAppList`] whenever `streamapplist` is advertised or the
//! DDI train is [`DdiTrain::Ios26Plus`].

use crate::error::IosError;
use crate::host::HostProviderConfig;
use crate::rsd::{DdiTrain, RsdHandshake};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// CoreDevice `appservice` RSD service name.
pub const COREDEVICE_APPSERVICE_NAME: &str = "com.apple.coredevice.appservice";
/// Streaming app list feature required on iOS 26+ (calling blocking `listapps` hangs `dtappserviced`).
pub const IOS26_STREAM_APP_LIST_FEATURE: &str = "com.apple.coredevice.feature.streamapplist";
/// Legacy non-streaming CoreDevice app list feature on iOS 17–18.
pub const IOS17_LIST_APPS_FEATURE: &str = "com.apple.coredevice.feature.listapps";

/// Strategy chosen for enumerating installed iOS applications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppListStrategy {
    /// Classic `com.apple.mobile.installation_proxy` (`Lookup` command).
    InstallationProxy,
    /// CoreDevice `appservice` `com.apple.coredevice.feature.listapps` (iOS 17–18).
    CoreDeviceListApps,
    /// CoreDevice `appservice` `com.apple.coredevice.feature.streamapplist` side channel (iOS 26+).
    CoreDeviceStreamAppList,
}

/// Filter passed to `installation_proxy` when listing installed apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppFilter {
    #[default]
    User,
    System,
    All,
}

impl AppFilter {
    /// Wire value expected by `installation_proxy`'s `ApplicationType` client option.
    #[must_use]
    pub const fn as_installation_proxy_str(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::System => "System",
            Self::All => "Any",
        }
    }
}

/// Normalized metadata for an installed iOS application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledAppInfo {
    pub bundle_id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_removable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_developer_app: Option<bool>,
}

/// Selects the safe app-listing protocol based on live RSD service features and [`DdiTrain`].
///
/// Always picks [`AppListStrategy::CoreDeviceStreamAppList`] on iOS 26+ or whenever `appservice`
/// advertises [`IOS26_STREAM_APP_LIST_FEATURE`], avoiding the `listapps` daemon wedge.
#[must_use]
pub fn choose_app_list_strategy(rsd: Option<&RsdHandshake>) -> AppListStrategy {
    let Some(handshake) = rsd else {
        return AppListStrategy::InstallationProxy;
    };
    let Some(appservice) = handshake.find_service(COREDEVICE_APPSERVICE_NAME) else {
        return AppListStrategy::InstallationProxy;
    };

    let advertises_stream = appservice
        .features
        .iter()
        .any(|f| f == IOS26_STREAM_APP_LIST_FEATURE);
    if advertises_stream || handshake.ddi_train == DdiTrain::Ios26Plus {
        AppListStrategy::CoreDeviceStreamAppList
    } else {
        AppListStrategy::CoreDeviceListApps
    }
}

/// Validates a local `.ipa` file or `.app` bundle directory before staging via AFC.
///
/// # Errors
/// Returns [`IosError::Protocol`] if the path is missing or neither a regular file nor directory.
pub fn validate_package_path(path: &Path) -> Result<(), IosError> {
    if !path.exists() {
        return Err(IosError::Protocol(format!(
            "iOS package path does not exist: {}",
            path.display()
        )));
    }
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() && !meta.is_dir() {
        return Err(IosError::Protocol(format!(
            "iOS package path must be an .ipa file or .app directory: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Stages an `.ipa` file (or `.app` bundle directory) to `PublicStaging` via `afc` and installs
/// it via `installation_proxy` over USB Lockdown.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `package_path` is missing, or [`IosError::Unsupported`]
/// when compiled without `--features idevice-host`.
pub async fn install_ipa(
    udid: Option<&str>,
    package_path: &Path,
    config: &HostProviderConfig,
) -> Result<(), IosError> {
    validate_package_path(package_path)?;

    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        idevice::utils::installation::install_package(&provider, package_path, None)
            .await
            .map_err(|e| IosError::from_idevice("install_package (AFC + installation_proxy)", e))
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "IPA staging and installation (AFC + installation_proxy)",
        ))
    }
}

/// Stages and installs an `.ipa` or `.app` bundle over an active RSD userspace tunnel.
#[cfg(feature = "idevice-host")]
pub async fn install_ipa_rsd(
    session: &mut crate::host::tunnel::UserspaceTunnelSession,
    package_path: &Path,
) -> Result<(), IosError> {
    validate_package_path(package_path)?;
    let (adapter, handshake) = session.adapter_and_handshake_mut();
    idevice::utils::installation::install_package_rsd(adapter, handshake, package_path, None)
        .await
        .map_err(|e| IosError::from_idevice("install_package_rsd", e))
}

/// Lists installed applications via `installation_proxy` over USB Lockdown.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn list_installed_apps(
    udid: Option<&str>,
    filter: AppFilter,
    config: &HostProviderConfig,
) -> Result<Vec<InstalledAppInfo>, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        use idevice::IdeviceService as _;
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut client = idevice::installation_proxy::InstallationProxyClient::connect(&provider)
            .await
            .map_err(|e| IosError::from_idevice("installation_proxy connect", e))?;
        let raw = client
            .get_apps(Some(filter.as_installation_proxy_str()), None)
            .await
            .map_err(|e| IosError::from_idevice("installation_proxy get_apps", e))?;
        Ok(parse_installation_proxy_apps(raw))
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, filter, config);
        Err(IosError::idevice_host_disabled(
            "installed app enumeration (installation_proxy)",
        ))
    }
}

/// Lists installed applications over an active RSD tunnel, automatically using `streamapplist`
/// on iOS 26+ DDIs to avoid wedging `dtappserviced`.
#[cfg(feature = "idevice-host")]
pub async fn list_installed_apps_rsd(
    session: &mut crate::host::tunnel::UserspaceTunnelSession,
    include_system: bool,
) -> Result<Vec<InstalledAppInfo>, IosError> {
    use futures_util::StreamExt as _;
    use idevice::RsdService as _;

    let strategy = choose_app_list_strategy(Some(session.rsd()));
    let (adapter, handshake) = session.adapter_and_handshake_mut();

    match strategy {
        AppListStrategy::CoreDeviceStreamAppList => {
            let mut appservice = <idevice::core_device::AppServiceClient<
                Box<dyn idevice::ReadWrite + 'static>,
            > as idevice::RsdService>::connect_rsd(adapter, handshake)
            .await
            .map_err(|e| IosError::from_idevice("AppServiceClient RSD connect", e))?;
            let mut apps = Vec::new();
            let stream = appservice.stream_apps(
                false,
                true,
                false,
                include_system,
                include_system,
            );
            let mut pinned = Box::pin(stream);
            while let Some(item) = pinned.next().await {
                let entry = item
                    .map_err(|e| IosError::from_idevice("AppServiceClient stream_apps", e))?;
                apps.push(InstalledAppInfo::from(entry));
            }
            apps.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
            Ok(apps)
        }
        AppListStrategy::CoreDeviceListApps => {
            let mut appservice = <idevice::core_device::AppServiceClient<
                Box<dyn idevice::ReadWrite + 'static>,
            > as idevice::RsdService>::connect_rsd(adapter, handshake)
            .await
            .map_err(|e| IosError::from_idevice("AppServiceClient RSD connect", e))?;
            let entries = appservice
                .list_apps(false, true, false, include_system, include_system)
                .await
                .map_err(|e| IosError::from_idevice("AppServiceClient list_apps", e))?;
            let mut apps: Vec<InstalledAppInfo> =
                entries.into_iter().map(InstalledAppInfo::from).collect();
            apps.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
            Ok(apps)
        }
        AppListStrategy::InstallationProxy => {
            let mut client =
                idevice::installation_proxy::InstallationProxyClient::connect_rsd(
                    adapter, handshake,
                )
                .await
                .map_err(|e| IosError::from_idevice("installation_proxy RSD connect", e))?;
            let filter = if include_system {
                AppFilter::All
            } else {
                AppFilter::User
            };
            let raw = client
                .get_apps(Some(filter.as_installation_proxy_str()), None)
                .await
                .map_err(|e| IosError::from_idevice("installation_proxy RSD get_apps", e))?;
            Ok(parse_installation_proxy_apps(raw))
        }
    }
}

#[cfg(feature = "idevice-host")]
impl From<idevice::core_device::AppListEntry> for InstalledAppInfo {
    fn from(entry: idevice::core_device::AppListEntry) -> Self {
        Self {
            bundle_id: entry.bundle_identifier,
            name: entry.name,
            version: entry.version,
            bundle_version: entry.bundle_version,
            path: Some(entry.path),
            is_removable: Some(entry.is_removable),
            is_developer_app: Some(entry.is_developer_app),
        }
    }
}

#[cfg(feature = "idevice-host")]
fn parse_installation_proxy_apps(
    raw: std::collections::HashMap<String, plist::Value>,
) -> Vec<InstalledAppInfo> {
    let mut apps: Vec<InstalledAppInfo> = raw
        .into_iter()
        .map(|(bundle_id, value)| {
            let dict = value.as_dictionary();
            let get_str = |key: &str| {
                dict.and_then(|d| d.get(key))
                    .and_then(plist::Value::as_string)
                    .map(ToString::to_string)
            };
            let name = get_str("CFBundleDisplayName")
                .or_else(|| get_str("CFBundleName"))
                .unwrap_or_else(|| bundle_id.clone());
            let is_developer_app = get_str("SignerIdentity")
                .map(|s| s.contains("Developer") || s.contains("Development"));
            InstalledAppInfo {
                bundle_id,
                name,
                version: get_str("CFBundleShortVersionString"),
                bundle_version: get_str("CFBundleVersion"),
                path: get_str("Path"),
                is_removable: None,
                is_developer_app,
            }
        })
        .collect();
    apps.sort_by(|a, b| a.bundle_id.cmp(&b.bundle_id));
    apps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choose_app_list_strategy_uses_streamapplist_on_ios26() {
        let ios26_rsd: RsdHandshake = serde_json::from_value(serde_json::json!({
            "udid": "u1",
            "product_version": "26.0",
            "ddi_train": "ios26_plus",
            "services": [{
                "name": COREDEVICE_APPSERVICE_NAME,
                "port": 50000,
                "uses_remote_xpc": true,
                "features": [IOS26_STREAM_APP_LIST_FEATURE],
            }],
        }))
        .unwrap();
        assert_eq!(
            choose_app_list_strategy(Some(&ios26_rsd)),
            AppListStrategy::CoreDeviceStreamAppList
        );

        let ios17_rsd: RsdHandshake = serde_json::from_value(serde_json::json!({
            "udid": "u2",
            "product_version": "17.7.11",
            "ddi_train": "ios17_to18",
            "services": [{
                "name": COREDEVICE_APPSERVICE_NAME,
                "port": 50001,
                "uses_remote_xpc": true,
                "features": [IOS17_LIST_APPS_FEATURE],
            }],
        }))
        .unwrap();
        assert_eq!(
            choose_app_list_strategy(Some(&ios17_rsd)),
            AppListStrategy::CoreDeviceListApps
        );

        assert_eq!(
            choose_app_list_strategy(None),
            AppListStrategy::InstallationProxy
        );
    }

    #[test]
    fn app_filter_maps_to_expected_wire_strings() {
        assert_eq!(AppFilter::User.as_installation_proxy_str(), "User");
        assert_eq!(AppFilter::System.as_installation_proxy_str(), "System");
        assert_eq!(AppFilter::All.as_installation_proxy_str(), "Any");
    }
}
