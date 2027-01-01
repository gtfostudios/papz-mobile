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
use crate::plist::PlistValue;
use crate::rsd::{DdiTrain, RsdHandshake};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// CoreDevice `appservice` RSD service name.
pub const COREDEVICE_APPSERVICE_NAME: &str = "com.apple.coredevice.appservice";
/// Streaming app list feature required on iOS 26+ (calling blocking `listapps` hangs `dtappserviced`).
pub const IOS26_STREAM_APP_LIST_FEATURE: &str = "com.apple.coredevice.feature.streamapplist";
/// Legacy non-streaming CoreDevice app list feature on iOS 17–18.
pub const IOS17_LIST_APPS_FEATURE: &str = "com.apple.coredevice.feature.listapps";
/// Remaining-day threshold at or below which a provisioning profile is flagged `is_expiring_soon`
/// (tuned for 7-day free Apple ID personal-team signing profiles).
pub const PROVISIONING_EXPIRING_SOON_DAYS: i64 = 2;

/// Parsed identity and expiration metadata extracted from an Apple `.mobileprovision`
/// CMS/PKCS#7 blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisioningProfileInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    pub creation_date_unix: i64,
    pub expiration_date_unix: i64,
    /// Whole 24-hour days remaining (`(expiration_date_unix - now).div_euclid(86_400)`; negative
    /// once expired).
    pub days_remaining: i64,
    /// `true` once `expiration_date_unix <= now`.
    pub is_expired: bool,
    /// `true` when not yet expired and `days_remaining <= PROVISIONING_EXPIRING_SOON_DAYS` (`<= 2`).
    pub is_expiring_soon: bool,
}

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

/// Extracts the embedded XML plist from a CMS/PKCS#7 `.mobileprovision` blob (between `<plist`
/// and `</plist>`) and computes expiration status relative to the current wall clock.
///
/// # Errors
/// Returns [`IosError::Plist`] if `<plist`..`</plist>` markers are missing, the embedded XML
/// plist is malformed, or `ExpirationDate` is missing/unparseable.
pub fn parse_mobileprovision_expiry(bytes: &[u8]) -> Result<ProvisioningProfileInfo, IosError> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    parse_mobileprovision_expiry_at(bytes, now_unix)
}

/// Deterministic variant of [`parse_mobileprovision_expiry`] evaluated against an explicit
/// `now_unix` timestamp (seconds since `1970-01-01T00:00:00Z`).
///
/// # Errors
/// Returns [`IosError::Plist`] if `<plist`..`</plist>` markers are missing, the embedded XML
/// plist is malformed, or `ExpirationDate` / `CreationDate` cannot be parsed.
pub fn parse_mobileprovision_expiry_at(
    bytes: &[u8],
    now_unix: i64,
) -> Result<ProvisioningProfileInfo, IosError> {
    // 1. Locate embedded XML plist slice inside the binary CMS/PKCS#7 wrapper.
    const PLIST_START: &[u8] = b"<plist";
    const PLIST_END: &[u8] = b"</plist>";

    let start = find_subslice(bytes, PLIST_START).ok_or_else(|| {
        IosError::Plist("mobileprovision blob missing embedded <plist start tag".to_string())
    })?;
    let end_rel = find_subslice(&bytes[start..], PLIST_END).ok_or_else(|| {
        IosError::Plist("mobileprovision blob missing embedded </plist> end tag".to_string())
    })?;
    let xml_slice = &bytes[start..start + end_rel + PLIST_END.len()];

    // 2. Parse XML plist dictionary and extract identity + date fields.
    let plist = PlistValue::from_xml_bytes(xml_slice)?;
    if plist.as_dict().is_none() {
        return Err(IosError::Plist(
            "mobileprovision embedded plist root must be a dictionary".to_string(),
        ));
    }

    let app_id_name = plist
        .get_str("AppIDName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let team_identifier = plist
        .get_array("TeamIdentifier")
        .and_then(|arr| {
            arr.iter()
                .filter_map(PlistValue::as_str)
                .map(str::trim)
                .find(|s| !s.is_empty())
        })
        .or_else(|| {
            plist
                .get_str("TeamIdentifier")
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(ToString::to_string);

    let team_name = plist
        .get_str("TeamName")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let creation_date_unix = match plist.get_str("CreationDate") {
        Some(raw) => parse_plist_iso8601_unix(raw)?,
        None => 0,
    };
    let expiration_raw = plist.get_str("ExpirationDate").ok_or_else(|| {
        IosError::Plist("mobileprovision plist missing ExpirationDate".to_string())
    })?;
    let expiration_date_unix = parse_plist_iso8601_unix(expiration_raw)?;

    // 3. Compute remaining whole days and expiry warning flags.
    let remaining_secs = expiration_date_unix.saturating_sub(now_unix);
    let days_remaining = remaining_secs.div_euclid(86_400);
    let is_expired = remaining_secs <= 0;
    let is_expiring_soon = !is_expired && days_remaining <= PROVISIONING_EXPIRING_SOON_DAYS;

    Ok(ProvisioningProfileInfo {
        app_id_name,
        team_identifier,
        team_name,
        creation_date_unix,
        expiration_date_unix,
        days_remaining,
        is_expired,
        is_expiring_soon,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Pure-Rust RFC 3339 / Apple plist `<date>` parser (`YYYY-MM-DDTHH:MM:SS[.<frac>](Z|+HH:MM|-HH:MM)`).
fn parse_plist_iso8601_unix(raw: &str) -> Result<i64, IosError> {
    let s = raw.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 20 || bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't') || bytes[13] != b':' || bytes[16] != b':' {
        return Err(IosError::Plist(format!(
            "invalid ISO-8601 plist date '{s}'"
        )));
    }

    let parse_u32 = |slice: &str| -> Result<u32, IosError> {
        slice
            .parse::<u32>()
            .map_err(|_| IosError::Plist(format!("invalid numeric component in date '{s}'")))
    };
    let year: i64 = s[0..4]
        .parse()
        .map_err(|_| IosError::Plist(format!("invalid year in date '{s}'")))?;
    let month = parse_u32(&s[5..7])?;
    let day = parse_u32(&s[8..10])?;
    let hour = parse_u32(&s[11..13])?;
    let minute = parse_u32(&s[14..16])?;
    let second = parse_u32(&s[17..19])?;

    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return Err(IosError::Plist(format!("out-of-range calendar date '{s}'")));
    }
    if hour > 23 || minute > 59 || second > 60 {
        return Err(IosError::Plist(format!("out-of-range time component '{s}'")));
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if frac_len == 0 {
            return Err(IosError::Plist(format!(
                "missing fractional digits in date '{s}'"
            )));
        }
        rest = &after_dot[frac_len..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6
        && (rest.starts_with('+') || rest.starts_with('-'))
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let tz_h = parse_u32(&rest[1..3])?;
        let tz_m = parse_u32(&rest[4..6])?;
        if tz_h > 23 || tz_m > 59 {
            return Err(IosError::Plist(format!(
                "out-of-range timezone offset in date '{s}'"
            )));
        }
        sign * (i64::from(tz_h) * 3600 + i64::from(tz_m) * 60)
    } else {
        return Err(IosError::Plist(format!(
            "missing or invalid timezone suffix in date '{s}'"
        )));
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59))))
        .and_then(|t| t.checked_sub(tz_offset_secs))
        .ok_or_else(|| IosError::Plist(format!("timestamp overflow in date '{s}'")))?;
    Ok(secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil`: days since `1970-01-01` for a Gregorian date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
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

/// Convenience alias for [`install_ipa`] staging and installing an `.ipa` or `.app` bundle over
/// USB Lockdown (`afc` + `installation_proxy`).
pub async fn install_ipa_usb(
    udid: Option<&str>,
    package_path: &Path,
    config: &HostProviderConfig,
) -> Result<(), IosError> {
    install_ipa(udid, package_path, config).await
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

/// Convenience alias for [`list_installed_apps`] enumerating installed apps over USB Lockdown
/// (`installation_proxy`).
pub async fn list_apps_usb(
    udid: Option<&str>,
    filter: AppFilter,
    config: &HostProviderConfig,
) -> Result<Vec<InstalledAppInfo>, IosError> {
    list_installed_apps(udid, filter, config).await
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

    fn make_cms_mobileprovision(creation_iso: &str, expiration_iso: &str) -> Vec<u8> {
        let mut blob = vec![0x30, 0x82, 0x05, 0xAA, 0x06, 0x09, 0x2A, 0x86, 0xFF, 0xFE];
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
            <plist version=\"1.0\">\n\
            <dict>\n\
              <key>AppIDName</key>\n\
              <string>XC com example runner</string>\n\
              <key>TeamIdentifier</key>\n\
              <array><string>9A8B7C6D5E</string></array>\n\
              <key>TeamName</key>\n\
              <string>Example Personal Team</string>\n\
              <key>CreationDate</key>\n\
              <date>{creation_iso}</date>\n\
              <key>ExpirationDate</key>\n\
              <date>{expiration_iso}</date>\n\
            </dict>\n\
            </plist>"
        );
        blob.extend_from_slice(xml.as_bytes());
        // Trailing binary DER/PKCS#7 signature bytes (invalid UTF-8 on purpose).
        blob.extend_from_slice(&[0xA0, 0x82, 0xFF, 0x00, 0xDE, 0xAD, 0xBE, 0xEF]);
        blob
    }

    #[test]
    fn parse_mobileprovision_extracts_metadata_and_flags_7day_expiry_windows() {
        // 7-day free Apple ID profile: 2026-04-10T12:00:00Z -> 2026-04-17T12:00:00Z.
        let blob = make_cms_mobileprovision("2026-04-10T12:00:00Z", "2026-04-17T12:00:00Z");
        let created_ts = parse_plist_iso8601_unix("2026-04-10T12:00:00Z").unwrap();
        let expires_ts = parse_plist_iso8601_unix("2026-04-17T12:00:00Z").unwrap();
        assert_eq!(expires_ts - created_ts, 7 * 86_400);

        // Day 1 (6 days left): healthy, not expiring soon.
        let fresh = parse_mobileprovision_expiry_at(&blob, created_ts + 86_400).unwrap();
        assert_eq!(fresh.app_id_name.as_deref(), Some("XC com example runner"));
        assert_eq!(fresh.team_identifier.as_deref(), Some("9A8B7C6D5E"));
        assert_eq!(fresh.team_name.as_deref(), Some("Example Personal Team"));
        assert_eq!(fresh.creation_date_unix, created_ts);
        assert_eq!(fresh.expiration_date_unix, expires_ts);
        assert_eq!(fresh.days_remaining, 6);
        assert!(!fresh.is_expired);
        assert!(!fresh.is_expiring_soon);

        // Exactly 2 days left: flagged is_expiring_soon.
        let soon = parse_mobileprovision_expiry_at(&blob, expires_ts - 2 * 86_400).unwrap();
        assert_eq!(soon.days_remaining, 2);
        assert!(!soon.is_expired);
        assert!(soon.is_expiring_soon);

        // 6 hours left: 0 whole days left, still not expired, flagged is_expiring_soon.
        let hours_left = parse_mobileprovision_expiry_at(&blob, expires_ts - 6 * 3600).unwrap();
        assert_eq!(hours_left.days_remaining, 0);
        assert!(!hours_left.is_expired);
        assert!(hours_left.is_expiring_soon);

        // 1 second past expiry: is_expired = true, days_remaining = -1, not "expiring soon".
        let expired = parse_mobileprovision_expiry_at(&blob, expires_ts + 1).unwrap();
        assert_eq!(expired.days_remaining, -1);
        assert!(expired.is_expired);
        assert!(!expired.is_expiring_soon);
    }

    #[test]
    fn parse_mobileprovision_handles_leap_day_and_timezone_offsets_and_rejects_corrupt_blobs() {
        assert_eq!(parse_plist_iso8601_unix("1970-01-01T00:00:00Z").unwrap(), 0);
        let leap = parse_plist_iso8601_unix("2024-02-29T00:00:00Z").unwrap();
        let mar1 = parse_plist_iso8601_unix("2024-03-01T00:00:00Z").unwrap();
        assert_eq!(mar1 - leap, 86_400);

        let utc = parse_plist_iso8601_unix("2026-04-17T12:00:00Z").unwrap();
        let plus_two = parse_plist_iso8601_unix("2026-04-17T14:00:00.500+02:00").unwrap();
        assert_eq!(utc, plus_two);

        // Reject non-leap Feb 29 and missing <plist> markers.
        assert!(parse_plist_iso8601_unix("2025-02-29T00:00:00Z").is_err());
        assert!(parse_mobileprovision_expiry_at(b"not a provisioning profile", 0).is_err());
        assert!(parse_mobileprovision_expiry_at(b"<plist><dict/></plist>", 0).is_err());
    }
}
