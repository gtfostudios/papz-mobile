//! iOS 17+/18+/26+/27+ Remote Service Discovery (`RSD`), CoreDevice Developer Disk Image (`DDI`)
//! train capability matrix, local DDI cache inspection, `displayservice` HEVC trailer stripping,
//! and logical-point (`pt`) <-> physical-pixel (`px`) coordinate conversion.

use crate::error::IosError;
use crate::plist::PlistValue;
use papz_mobile_core::Rect;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Environment variable overriding the local Personalized Developer Disk Image cache directory.
pub const PAPZ_IOS_DDI_DIR_ENV: &str = "PAPZ_IOS_DDI_DIR";

/// Reference Personalized DDI build identifier for the iOS 17–18 CoreDevice train.
pub const DDI_TRAIN_IOS17_18_BUILD: &str = "15A5160n";
/// Reference Personalized DDI build identifier for the iOS 26+/27+ CoreDevice train.
pub const DDI_TRAIN_IOS26_PLUS_BUILD: &str = "27A5194q";
/// Latest verified Personalized/Cryptex DDI build identifier.
pub const DDI_LATEST_KNOWN_BUILD: &str = "27C47";

/// Earliest iOS/iPadOS version where `cryptexd` can mount a DDI at `/System/Developer`.
pub const DDI_CRYPTEX_MIN_VERSION: (u32, u32) = (26, 4);
/// Earliest iOS/iPadOS version where `displayservice` video streaming, `hid.universalhidservice`,
/// and `screencaptureservice` are active on CoreDevice DDIs.
pub const VIDEO_STREAM_MIN_VERSION: (u32, u32) = (27, 0);

/// Recommended `displayservice` PT=100 codec bank profile (omits `VRAE:0` to avoid frame drops).
pub const DISPLAYSERVICE_OFFER_PROFILE: &str = "FLS;SW:1;";

/// Documented 14-byte trailer appended by Apple CoreDevice `displayservice` to HEVC NAL frames.
pub const DISPLAYSERVICE_HEVC_TRAILER: [u8; 14] = [
    0x04, 0xf0, 0x0a, 0xc0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x04, 0xec, 0x0a, 0xb0, 0x03,
];

/// Verified Apple RSD wire service name constants.
pub const RSD_SERVICE_APP_SERVICE: &str = "com.apple.coredevice.appservice";
pub const RSD_SERVICE_DEVICE_INFO: &str = "com.apple.coredevice.deviceinfo";
pub const RSD_SERVICE_DIAGNOSTICS: &str = "com.apple.coredevice.diagnosticsservice";
pub const RSD_SERVICE_FILE_CONTROL: &str = "com.apple.coredevice.fileservice.control";
pub const RSD_SERVICE_FILE_DATA: &str = "com.apple.coredevice.fileservice.data";
pub const RSD_SERVICE_OPEN_STDIO_SOCKET: &str = "com.apple.coredevice.openstdiosocket";
pub const RSD_SERVICE_TESTMANAGERD_REMOTE: &str = "com.apple.dt.testmanagerd.remote";
pub const RSD_SERVICE_TESTMANAGERD_AUTOMATION: &str =
    "com.apple.dt.testmanagerd.remote.automation";
pub const RSD_SERVICE_CRYPTEXD: &str = "com.apple.coredevice.cryptexd";
pub const RSD_SERVICE_CONFIGURATION: &str = "com.apple.coredevice.configuration";
pub const RSD_SERVICE_DEVICE_CONTROL: &str = "com.apple.coredevice.devicecontrol";
pub const RSD_SERVICE_DISPLAY_SERVICE: &str = "com.apple.coredevice.displayservice";
pub const RSD_SERVICE_SCREEN_CAPTURE: &str = "com.apple.coredevice.screencaptureservice";
pub const RSD_SERVICE_PASTEBOARD: &str = "com.apple.coredevice.pasteboardservice";
pub const RSD_SERVICE_LOCATION: &str = "com.apple.coredevice.locationservice";
pub const RSD_SERVICE_HID_INDIGO: &str = "com.apple.coredevice.hid.indigo";
pub const RSD_SERVICE_HID_UNIVERSAL: &str = "com.apple.coredevice.hid.universalhid";
pub const RSD_SERVICE_HID_UNIVERSAL_SERVICE: &str = "com.apple.coredevice.hid.universalhidservice";
/// Standalone lockdown/RSD service for Accessibility Audit (not a DVT `dtservicehub` channel).
pub const LOCKDOWN_SERVICE_ACCESSIBILITY_AUDIT: &str =
    "com.apple.accessibility.axAuditDaemon.remoteserver";
pub const RSD_SERVICE_ACCESSIBILITY_AUDIT: &str =
    "com.apple.accessibility.axAuditDaemon.remoteserver.shim.remote";

/// CoreDevice RemoteXPC services available on the iOS 17–18 (`15A5160n`) DDI train.
pub const COREDEVICE_SERVICES_IOS17_18: &[&str] = &[
    RSD_SERVICE_APP_SERVICE,
    RSD_SERVICE_DEVICE_INFO,
    RSD_SERVICE_DIAGNOSTICS,
    RSD_SERVICE_FILE_CONTROL,
    RSD_SERVICE_FILE_DATA,
    RSD_SERVICE_OPEN_STDIO_SOCKET,
    RSD_SERVICE_TESTMANAGERD_REMOTE,
    RSD_SERVICE_TESTMANAGERD_AUTOMATION,
];

/// Additional CoreDevice RemoteXPC services introduced across the iOS 26.4+ / 27.0+ (`27A5194q`+)
/// DDI train (`cryptexd` starts at 26.4; `displayservice`, `hid.universalhidservice`, and
/// `screencaptureservice` require 27.0+ unless explicitly advertised at runtime).
pub const COREDEVICE_SERVICES_IOS26_ADDED: &[&str] = &[
    RSD_SERVICE_CRYPTEXD,
    RSD_SERVICE_CONFIGURATION,
    RSD_SERVICE_DEVICE_CONTROL,
    RSD_SERVICE_HID_INDIGO,
    RSD_SERVICE_HID_UNIVERSAL,
    RSD_SERVICE_HID_UNIVERSAL_SERVICE,
    RSD_SERVICE_DISPLAY_SERVICE,
    RSD_SERVICE_SCREEN_CAPTURE,
    RSD_SERVICE_PASTEBOARD,
    RSD_SERVICE_LOCATION,
];

/// Complete CoreDevice RemoteXPC service list for the iOS 26+/27+ DDI train.
pub const COREDEVICE_SERVICES_IOS26_PLUS: &[&str] = &[
    RSD_SERVICE_APP_SERVICE,
    RSD_SERVICE_DEVICE_INFO,
    RSD_SERVICE_DIAGNOSTICS,
    RSD_SERVICE_FILE_CONTROL,
    RSD_SERVICE_FILE_DATA,
    RSD_SERVICE_OPEN_STDIO_SOCKET,
    RSD_SERVICE_TESTMANAGERD_REMOTE,
    RSD_SERVICE_TESTMANAGERD_AUTOMATION,
    RSD_SERVICE_CRYPTEXD,
    RSD_SERVICE_CONFIGURATION,
    RSD_SERVICE_DEVICE_CONTROL,
    RSD_SERVICE_HID_INDIGO,
    RSD_SERVICE_HID_UNIVERSAL,
    RSD_SERVICE_HID_UNIVERSAL_SERVICE,
    RSD_SERVICE_DISPLAY_SERVICE,
    RSD_SERVICE_SCREEN_CAPTURE,
    RSD_SERVICE_PASTEBOARD,
    RSD_SERVICE_LOCATION,
];

/// DVT DTX instrumentation channels available over `com.apple.instruments.dtservicehub`.
///
/// Note: `com.apple.accessibility.axAuditDaemon.remoteserver` is a standalone lockdown/RSD
/// service (see [`LOCKDOWN_SERVICE_ACCESSIBILITY_AUDIT`]), not a DVT `dtservicehub` channel.
pub const DVT_DTX_CHANNELS: &[&str] = &[
    "com.apple.instruments.server.services.ConditionInducer",
    "com.apple.instruments.server.services.graphics.opengl",
    "com.apple.instruments.server.services.sysmontap",
    "com.apple.instruments.server.services.screenshot",
    "com.apple.instruments.server.services.LocationSimulation",
];

/// Personalized Developer Disk Image (`DDI`) capability train for modern iOS devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdiTrain {
    /// iOS 17–18 (`15A5160n`–`17E5179g`): `appservice`, `deviceinfo`, `diagnosticsservice`,
    /// `fileservice.{control,data}`, `openstdiosocket`, `testmanagerd.remote[.automation]`,
    /// plus DVT DTX (`ConditionInducer`, `graphics`, `sysmontap`, `screenshot`, `LocationSimulation`).
    Ios17To18,
    /// iOS 26+/27+ (`27A5194q`+): adds `cryptexd` (26.4+), `hid.indigo`, `hid.universalhid`,
    /// `hid.universalhidservice` (27.0+), `displayservice` (27.0+), `screencaptureservice`
    /// (27.0+), `pasteboardservice` (PULL + SET with `promiseSecondary`), `devicecontrol`,
    /// `configuration`, and `locationservice`.
    Ios26Plus,
    /// Unrecognized or pre-iOS 17 build/version.
    #[default]
    Unknown,
}

impl DdiTrain {
    /// Reference Personalized DDI build string associated with this train.
    #[must_use]
    pub const fn reference_build(self) -> Option<&'static str> {
        match self {
            Self::Ios17To18 => Some(DDI_TRAIN_IOS17_18_BUILD),
            Self::Ios26Plus => Some(DDI_TRAIN_IOS26_PLUS_BUILD),
            Self::Unknown => None,
        }
    }

    /// CoreDevice RemoteXPC services expected on this DDI train.
    #[must_use]
    pub const fn coredevice_services(self) -> &'static [&'static str] {
        match self {
            Self::Ios17To18 => COREDEVICE_SERVICES_IOS17_18,
            Self::Ios26Plus => COREDEVICE_SERVICES_IOS26_PLUS,
            Self::Unknown => &[],
        }
    }

    /// DVT DTX channels expected on this DDI train.
    #[must_use]
    pub const fn dvt_dtx_channels(self) -> &'static [&'static str] {
        match self {
            Self::Ios17To18 | Self::Ios26Plus => DVT_DTX_CHANNELS,
            Self::Unknown => &[],
        }
    }

    /// True when the DDI train includes native CoreDevice HID (`hid.indigo` / `hid.universalhidservice`).
    ///
    /// Runtime availability still depends on advertised RSD services or OS version (`>= 27.0` for
    /// `hid.universalhidservice` with active `displayservice`).
    #[must_use]
    pub const fn supports_native_hid(self) -> bool {
        matches!(self, Self::Ios26Plus)
    }

    /// True when the DDI train includes CoreDevice RTP/HEVC `displayservice` / `screencaptureservice`.
    ///
    /// Runtime video streaming requires iOS 27.0+ (`VIDEO_STREAM_MIN_VERSION`) or explicit RSD advertisement.
    #[must_use]
    pub const fn supports_display_service(self) -> bool {
        matches!(self, Self::Ios26Plus)
    }

    /// True when the DDI train includes CoreDevice `pasteboardservice` (PULL + SET via `promiseSecondary`).
    #[must_use]
    pub const fn supports_pasteboard_pull(self) -> bool {
        matches!(self, Self::Ios26Plus)
    }

    /// True when the DDI train supports `cryptexd` DDI mounting (iOS 26.4+ / `DDI_CRYPTEX_MIN_VERSION`).
    #[must_use]
    pub const fn supports_cryptex_ddi(self) -> bool {
        matches!(self, Self::Ios26Plus)
    }
}

/// Single service entry advertised in an Apple Remote Service Discovery (`RSD`) handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsdService {
    pub name: String,
    pub port: u16,
    pub uses_remote_xpc: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_version: Option<i64>,
}

/// Parsed Remote Service Discovery (`RSD`) handshake metadata and advertised service table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsdHandshake {
    pub udid: String,
    pub product_version: String,
    pub ddi_train: DdiTrain,
    pub services: Vec<RsdService>,
}

impl RsdHandshake {
    /// Looks up an advertised RSD service by exact name.
    #[must_use]
    pub fn find_service(&self, name: &str) -> Option<&RsdService> {
        self.services.iter().find(|s| s.name == name)
    }

    /// Returns `true` if `name` is present in the RSD service table.
    #[must_use]
    pub fn has_service(&self, name: &str) -> bool {
        self.find_service(name).is_some()
    }
}

/// Inspection summary of the local Personalized DDI cache directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DdiCacheStatus {
    pub cache_dir: PathBuf,
    pub exists: bool,
    pub has_image_dmg: bool,
    pub has_build_manifest: bool,
    pub has_trustcache: bool,
    pub detected_trains: Vec<DdiTrain>,
    pub files: Vec<String>,
}

/// Parses a marketing iOS/iPadOS version string (e.g. `"17.7.11"`, `"26.4"`, `"27.0 beta 1"`)
/// into `(major, minor, patch)`.
#[must_use]
pub fn parse_ios_version(version: &str) -> Option<(u32, u32, u32)> {
    let trimmed = version.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first_token = trimmed
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or("");
    if first_token.is_empty() {
        return None;
    }
    let mut parts = first_token.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().ok())
        .unwrap_or(Some(0))?;
    let patch = parts
        .next()
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().ok())
        .unwrap_or(Some(0))?;
    Some((major, minor, patch))
}

/// Returns `true` when `version` is `>= 26.4` (earliest OS supporting `cryptexd` DDI).
#[must_use]
pub fn version_supports_cryptex_ddi(version: &str) -> bool {
    parse_ios_version(version).is_some_and(|(maj, min, _)| (maj, min) >= DDI_CRYPTEX_MIN_VERSION)
}

/// Returns `true` when `version` is `>= 27.0` (earliest OS where `displayservice` video streaming,
/// `hid.universalhidservice`, and `screencaptureservice` are active).
#[must_use]
pub fn version_supports_ios27_coredevice_media(version: &str) -> bool {
    parse_ios_version(version).is_some_and(|(maj, min, _)| (maj, min) >= VIDEO_STREAM_MIN_VERSION)
}

/// Classifies a Personalized DDI build string (e.g. `"15A5160n"`, `"17E5179g"`, `"27A5194q"`) or
/// iOS version string (e.g. `"17.7.11"`, `"18.4"`, `"26.4"`, `"27.0"`) into its [`DdiTrain`].
#[must_use]
pub fn detect_ddi_train(build_or_version: &str) -> DdiTrain {
    let trimmed = build_or_version.trim();
    if trimmed.is_empty() {
        return DdiTrain::Unknown;
    }

    // 1. Check explicit Personalized DDI build identifiers (`15A*`/`16*`/`17*` vs `27*`) and OS builds.
    let upper = trimmed.to_ascii_uppercase();
    let has_build_letter = upper.chars().nth(2).is_some_and(|c| c.is_ascii_alphabetic());
    if has_build_letter {
        if upper.starts_with("27") || upper.starts_with("23") || upper.starts_with("24") {
            // `27A5194q`+ is the iOS 26+/27+ DDI train; `23*`/`24*` are iOS 26/27 OS build prefixes.
            return DdiTrain::Ios26Plus;
        }
        if upper.starts_with("15")
            || upper.starts_with("16")
            || upper.starts_with("17")
            || upper.starts_with("21")
            || upper.starts_with("22")
        {
            // `15A*`–`17E*` are Xcode 15–17 Personalized DDI builds; `21*` (iOS 17) and `22*` (iOS 18) are OS builds.
            return DdiTrain::Ios17To18;
        }
    }

    // 2. Parse semantic iOS marketing version (`17.7.11`, `18.4`, `26.4`, `27.0 beta 1`).
    if let Some((major, _, _)) = parse_ios_version(trimmed) {
        if major >= 26 {
            return DdiTrain::Ios26Plus;
        }
        if (17..=25).contains(&major) {
            return DdiTrain::Ios17To18;
        }
    }

    DdiTrain::Unknown
}

/// Parses an Apple Remote Service Discovery (`RSD`) handshake XML plist into [`RsdHandshake`].
///
/// Supports both real Apple wire `Properties`-nested service dictionaries (`UsesRemoteXPC`,
/// `Features`, and `ServiceVersion` inside `Properties`, with top-level `Entitlement` and string
/// `Port`) and legacy flat XML plist dictionaries.
///
/// # Errors
/// Returns [`IosError::Protocol`] if the plist is not a dictionary or lacks a `Services` dict.
pub fn parse_rsd_handshake(plist: &PlistValue) -> Result<RsdHandshake, IosError> {
    if plist.as_dict().is_none() {
        return Err(IosError::Protocol(
            "RSD handshake root must be a plist dictionary".to_string(),
        ));
    }

    // 1. Extract device identity and OS/build metadata from top-level or root `Properties`.
    let props = plist.get("Properties");
    let udid = plist
        .get_str("UDID")
        .or_else(|| props.and_then(|p| p.get_str("UniqueDeviceID")))
        .or_else(|| props.and_then(|p| p.get_str("UDID")))
        .unwrap_or_default()
        .to_string();

    let product_version = plist
        .get_str("OSVersion")
        .or_else(|| plist.get_str("ProductVersion"))
        .or_else(|| props.and_then(|p| p.get_str("OSVersion")))
        .or_else(|| props.and_then(|p| p.get_str("ProductVersion")))
        .unwrap_or_default()
        .to_string();

    let build_version = plist
        .get_str("BuildVersion")
        .or_else(|| props.and_then(|p| p.get_str("BuildVersion")))
        .unwrap_or_default();

    let services_dict = plist
        .get_dict("Services")
        .ok_or_else(|| IosError::Protocol("RSD handshake missing Services dictionary".to_string()))?;

    // 2. Parse each advertised service, preferring real wire `Properties` nesting with flat fallback.
    let mut services = Vec::with_capacity(services_dict.len());
    for (name, desc) in services_dict {
        let svc_props = desc.get("Properties");
        let port = match desc.get("Port") {
            Some(PlistValue::Integer(n)) => u16::try_from(*n).unwrap_or(0),
            Some(PlistValue::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
            _ => 0,
        };
        let uses_remote_xpc = svc_props
            .and_then(|p| p.get_bool("UsesRemoteXPC"))
            .or_else(|| desc.get_bool("UsesRemoteXPC"))
            .unwrap_or(false);
        let features = svc_props
            .and_then(|p| p.get_array("Features"))
            .or_else(|| desc.get_array("Features"))
            .map(|arr| {
                arr.iter()
                    .filter_map(PlistValue::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let entitlement = desc
            .get_str("Entitlement")
            .or_else(|| svc_props.and_then(|p| p.get_str("Entitlement")))
            .map(ToString::to_string);
        let service_version = svc_props
            .and_then(|p| p.get_i64("ServiceVersion"))
            .or_else(|| desc.get_i64("ServiceVersion"));

        services.push(RsdService {
            name: name.clone(),
            port,
            uses_remote_xpc,
            features,
            entitlement,
            service_version,
        });
    }

    // 3. Classify DDI train from build/version first, then refine using advertised CoreDevice services.
    let mut ddi_train = detect_ddi_train(build_version);
    if ddi_train == DdiTrain::Unknown {
        ddi_train = detect_ddi_train(&product_version);
    }
    let has_ios26_svc = services.iter().any(|s| {
        matches!(
            s.name.as_str(),
            RSD_SERVICE_HID_INDIGO
                | RSD_SERVICE_HID_UNIVERSAL
                | RSD_SERVICE_HID_UNIVERSAL_SERVICE
                | RSD_SERVICE_DISPLAY_SERVICE
                | RSD_SERVICE_SCREEN_CAPTURE
                | RSD_SERVICE_PASTEBOARD
                | RSD_SERVICE_DEVICE_CONTROL
                | RSD_SERVICE_CONFIGURATION
                | RSD_SERVICE_CRYPTEXD
        )
    });
    if has_ios26_svc {
        ddi_train = DdiTrain::Ios26Plus;
    } else if ddi_train == DdiTrain::Unknown
        && services.iter().any(|s| {
            s.name.starts_with("com.apple.coredevice.")
                || s.name.starts_with("com.apple.instruments.dtservicehub")
        })
    {
        ddi_train = DdiTrain::Ios17To18;
    }

    Ok(RsdHandshake {
        udid,
        product_version,
        ddi_train,
        services,
    })
}

/// Returns the local Personalized DDI cache directory (`PAPZ_IOS_DDI_DIR` or
/// `~/.local/share/papz-mobile/ddi`).
#[must_use]
pub fn ddi_cache_dir() -> PathBuf {
    if let Ok(raw) = std::env::var(PAPZ_IOS_DDI_DIR_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join(".local")
                .join("share")
                .join("papz-mobile")
                .join("ddi");
        }
    }
    PathBuf::from(".local/share/papz-mobile/ddi")
}

/// Inspects the default local Personalized DDI cache directory (`ddi_cache_dir()`).
#[must_use]
pub fn inspect_local_ddi_cache() -> DdiCacheStatus {
    inspect_ddi_cache_at(&ddi_cache_dir())
}

/// Inspects an explicit Personalized DDI cache directory for image, manifest, and trustcache files.
#[must_use]
pub fn inspect_ddi_cache_at(dir: &Path) -> DdiCacheStatus {
    let mut status = DdiCacheStatus {
        cache_dir: dir.to_path_buf(),
        exists: dir.is_dir(),
        has_image_dmg: false,
        has_build_manifest: false,
        has_trustcache: false,
        detected_trains: Vec::new(),
        files: Vec::new(),
    };
    if !status.exists {
        return status;
    }

    collect_ddi_entries(dir, dir, 0, &mut status);
    status.files.sort();
    status.detected_trains.sort_by_key(|t| match t {
        DdiTrain::Ios17To18 => 0u8,
        DdiTrain::Ios26Plus => 1u8,
        DdiTrain::Unknown => 2u8,
    });
    status.detected_trains.dedup();
    status
}

fn collect_ddi_entries(root: &Path, current: &Path, depth: usize, status: &mut DdiCacheStatus) {
    // Bound recursion depth so pathological symlinks or deep trees cannot stall inspection.
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let train = detect_ddi_train(&name);
        if train != DdiTrain::Unknown {
            status.detected_trains.push(train);
        }
        if path.is_dir() {
            collect_ddi_entries(root, &path, depth + 1, status);
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".dmg") {
            status.has_image_dmg = true;
        } else if lower == "buildmanifest.plist" {
            status.has_build_manifest = true;
        } else if lower.contains("trustcache") {
            status.has_trustcache = true;
        }
        let rel = path
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or(name);
        status.files.push(rel);
    }
}

/// Safely strips the documented 14-byte Apple CoreDevice `displayservice` HEVC NAL trailer
/// (`04f00ac0000003000004ec0ab003`) if present at the end of `frame`.
#[must_use]
pub fn strip_displayservice_hevc_trailer(frame: &[u8]) -> &[u8] {
    frame
        .strip_suffix(&DISPLAYSERVICE_HEVC_TRAILER)
        .unwrap_or(frame)
}

/// Input dispatch backend negotiated for a physical or simulated iOS target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosInputBackend {
    /// XCTest companion runner (`ios/PapzIosRunner`) over `usbmuxd` or loopback HTTP/1.1.
    XctestRunner,
    /// Native Apple CoreDevice HID (`hid.indigo` without DisplayService, or
    /// `hid.universalhidservice` authenticated via an active `displayservice` stream on iOS 27.0+).
    CoreDeviceNativeHid,
}

/// Screen capture / streaming backend negotiated for an iOS target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosDisplayBackend {
    /// XCTest `XCUIScreen.main.screenshot()` PNG capture (universal iOS 15–27+).
    XctestScreenshot,
    /// Native Apple CoreDevice `displayservice` / `screencaptureservice` (iOS/iPadOS 27.0+ or RSD).
    CoreDeviceDisplayService,
}

/// Offline on-device speech-to-text backend available on the iOS target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosVoiceSttBackend {
    /// iOS 13–25 on-device `SFSpeechURLRecognitionRequest(requiresOnDeviceRecognition = true)`.
    SfSpeechRecognizerOnDevice,
    /// iOS/iPadOS 26+ `SpeechAnalyzer` + `SpeechTranscriber`.
    SpeechAnalyzer,
}

/// Negotiated capability profile for an iOS/iPadOS device.
///
/// Allows `papz-mobile` to run reliably on older iPads (e.g., 6th-gen iPad A10 on iPadOS 17.7.11
/// with 2.0x Retina scale and 2 GiB RAM) while automatically unlocking `cryptexd` (26.4+),
/// Indigo HID, and iOS 27.0+ `displayservice` / `hid.universalhidservice` / `screencaptureservice`
/// when advertised in RSD or matched by OS version gates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosCapabilities {
    pub ddi_train: DdiTrain,
    pub input_backend: IosInputBackend,
    pub display_backend: IosDisplayBackend,
    pub voice_stt_backend: IosVoiceSttBackend,
    pub native_hid: bool,
    pub display_service: bool,
    pub pasteboard_pull: bool,
    pub scale_factor: f32,
    pub memory_constrained: bool,
    pub recommended_max_depth: u16,
    pub recommended_max_nodes: usize,
    /// True when `com.apple.coredevice.hid.indigo` is available (requires NO DisplayService stream).
    #[serde(default)]
    pub indigo_hid: bool,
    /// True when `com.apple.coredevice.hid.universalhidservice` (or `hid.universalhid`) is available.
    #[serde(default)]
    pub universal_hid: bool,
    /// True when active native HID requires an open `displayservice` media stream to authenticate
    /// touch/keyboard reports (`hid.universalhidservice` requires it; `hid.indigo` does not).
    #[serde(default)]
    pub hid_requires_display_stream: bool,
    /// True when `com.apple.coredevice.screencaptureservice` is available (iOS 27.0+ or RSD).
    #[serde(default)]
    pub screen_capture_service: bool,
    /// True when `com.apple.coredevice.cryptexd` DDI mounting is supported (iOS 26.4+ or RSD).
    #[serde(default)]
    pub cryptex_ddi: bool,
    /// True when `com.apple.coredevice.devicecontrol` (orientation control) is available.
    #[serde(default)]
    pub device_control: bool,
    /// True when `com.apple.coredevice.configuration` (appearance/a11y settings) is available.
    #[serde(default)]
    pub configuration_service: bool,
}

/// Returns the default Retina scale factor (`pt -> px`) for a known Apple `ProductType`
/// (e.g. `iPad7,5` -> `2.0`, `iPhone16,2` -> `3.0`).
#[must_use]
pub fn product_type_default_scale(product_type: &str) -> f32 {
    let pt = product_type.trim();
    if pt.is_empty() {
        return 2.0;
    }
    // All Retina iPads (6th-gen iPad7,5/7,6 through M4 iPad Pro iPad16,x) use 2.0x logical scale.
    if pt.starts_with("iPad") {
        return 2.0;
    }
    if let Some(rest) = pt.strip_prefix("iPhone") {
        if let Some((major_s, minor_s)) = rest.split_once(',') {
            if let (Ok(major), Ok(minor)) = (major_s.parse::<u32>(), minor_s.parse::<u32>()) {
                // iPhone XR (11,8), iPhone 11 (12,1), SE 2/3 (12,8 / 14,6), and older non-Plus
                // LCD iPhones (<= 10,5 except Plus/X) use 2.0x; OLED/Pro models use 3.0x.
                let is_2x_lcd = (major == 11 && minor == 8)
                    || (major == 12 && (minor == 1 || minor == 8))
                    || (major == 14 && minor == 6)
                    || (major <= 9 && minor % 2 == 1)
                    || (major == 10 && (minor == 1 || minor == 4));
                return if is_2x_lcd { 2.0 } else { 3.0 };
            }
        }
        return 3.0;
    }
    2.0
}

/// Returns `true` for older <= 2–3 GiB RAM Apple devices (e.g. 6th-gen iPad `iPad7,5`/`iPad7,6`
/// on A10 Fusion) where bounding AX snapshot depth/node count prevents XCTest Jetsam stalls.
#[must_use]
pub fn is_memory_constrained_product(product_type: &str) -> bool {
    let pt = product_type.trim();
    if let Some(rest) = pt.strip_prefix("iPad") {
        if let Some((major_s, _)) = rest.split_once(',') {
            if let Ok(major) = major_s.parse::<u32>() {
                // iPad1..7 covers up through 6th/7th-gen A10 iPads (2-3 GiB RAM).
                return major <= 7;
            }
        }
    }
    if let Some(rest) = pt.strip_prefix("iPhone") {
        if let Some((major_s, _)) = rest.split_once(',') {
            if let Ok(major) = major_s.parse::<u32>() {
                // iPhone1..10 covers up through iPhone 8 / X (2-3 GiB RAM).
                return major <= 10;
            }
        }
    }
    false
}

/// Computes the negotiated [`IosCapabilities`] for a target given its DDI train, optional
/// `ProductType`, optional live runner scale factor, optional RSD handshake, and user preference
/// for native CoreDevice services.
///
/// Runtime-advertised RSD services always take precedence over OS version heuristics. When `rsd`
/// is `None`, CoreDevice 27.0+ services (`displayservice`, `hid.universalhidservice`,
/// `screencaptureservice`) are not assumed from `DdiTrain::Ios26Plus` alone; pass an OS version
/// via [`negotiate_ios_capabilities_for_version`] or a live [`RsdHandshake`] to unlock them.
#[must_use]
pub fn negotiate_ios_capabilities(
    train: DdiTrain,
    product_type: Option<&str>,
    runtime_scale: Option<f32>,
    rsd: Option<&RsdHandshake>,
    prefer_coredevice_native: bool,
) -> IosCapabilities {
    let os_version = rsd
        .map(|h| h.product_version.as_str())
        .filter(|s| !s.trim().is_empty());
    negotiate_ios_capabilities_for_version(
        train,
        os_version,
        product_type,
        runtime_scale,
        rsd,
        prefer_coredevice_native,
    )
}

/// Computes [`IosCapabilities`] with explicit OS version gating (`cryptexd` at `26.4+`;
/// `displayservice` video streaming, `hid.universalhidservice`, and `screencaptureservice` at
/// `27.0+`), while allowing runtime-advertised RSD services to take precedence over version
/// heuristics.
#[must_use]
pub fn negotiate_ios_capabilities_for_version(
    train: DdiTrain,
    os_version: Option<&str>,
    product_type: Option<&str>,
    runtime_scale: Option<f32>,
    rsd: Option<&RsdHandshake>,
    prefer_coredevice_native: bool,
) -> IosCapabilities {
    // 1. Resolve effective OS version and DDI train (RSD > explicit OS version > train hint).
    let effective_version = rsd
        .map(|h| h.product_version.as_str())
        .filter(|s| !s.trim().is_empty())
        .or(os_version);

    let effective_train = rsd
        .map(|h| h.ddi_train)
        .filter(|t| *t != DdiTrain::Unknown)
        .or_else(|| {
            effective_version
                .map(detect_ddi_train)
                .filter(|t| *t != DdiTrain::Unknown)
        })
        .unwrap_or(train);

    let parsed_ver = effective_version.and_then(parse_ios_version);
    let version_has_cryptex = parsed_ver
        .is_some_and(|(maj, min, _)| (maj, min) >= DDI_CRYPTEX_MIN_VERSION);
    let version_has_ios27_media = parsed_ver
        .is_some_and(|(maj, min, _)| (maj, min) >= VIDEO_STREAM_MIN_VERSION);

    // 2. Evaluate CoreDevice service capabilities (runtime RSD advertisement takes precedence).
    let (
        indigo_hid,
        universal_hid,
        hid_requires_display_stream,
        native_hid,
        display_service,
        screen_capture_service,
        pasteboard_pull,
        cryptex_ddi,
        device_control,
        configuration_service,
    ) = if let Some(h) = rsd {
        let indigo = h.has_service(RSD_SERVICE_HID_INDIGO);
        let universal = h.has_service(RSD_SERVICE_HID_UNIVERSAL_SERVICE)
            || h.has_service(RSD_SERVICE_HID_UNIVERSAL);
        let has_display_svc = h.has_service(RSD_SERVICE_DISPLAY_SERVICE);
        let screencap = h.has_service(RSD_SERVICE_SCREEN_CAPTURE);
        // `hid.universalhidservice` requires an active `displayservice` session or backboardd
        // drops events; `hid.indigo` requires NO media stream.
        let usable_native_hid = indigo || (universal && has_display_svc);
        let requires_stream = !indigo && universal;
        let display_capable = has_display_svc || screencap;
        let pasteboard = h.has_service(RSD_SERVICE_PASTEBOARD);
        let cryptex = h.has_service(RSD_SERVICE_CRYPTEXD) || version_has_cryptex;
        let dev_ctrl = h.has_service(RSD_SERVICE_DEVICE_CONTROL);
        let config_svc = h.has_service(RSD_SERVICE_CONFIGURATION);
        (
            indigo,
            universal,
            requires_stream,
            usable_native_hid,
            display_capable,
            screencap,
            pasteboard,
            cryptex,
            dev_ctrl,
            config_svc,
        )
    } else {
        // Without a live RSD handshake, gate 27.0+ media/UniversalHID and 26.4+ cryptexd strictly
        // on known OS version so iOS 26.0–26.4 devices do not falsely advertise 27.0+ services.
        (
            false,
            version_has_ios27_media,
            version_has_ios27_media,
            version_has_ios27_media,
            version_has_ios27_media,
            version_has_ios27_media,
            version_has_ios27_media,
            version_has_cryptex,
            version_has_ios27_media,
            version_has_ios27_media,
        )
    };

    // 3. Select backends and device-specific memory/scale budgets.
    let input_backend = if prefer_coredevice_native && native_hid {
        IosInputBackend::CoreDeviceNativeHid
    } else {
        IosInputBackend::XctestRunner
    };
    let display_backend = if prefer_coredevice_native && display_service {
        IosDisplayBackend::CoreDeviceDisplayService
    } else {
        IosDisplayBackend::XctestScreenshot
    };
    let voice_stt_backend = if effective_train == DdiTrain::Ios26Plus {
        IosVoiceSttBackend::SpeechAnalyzer
    } else {
        IosVoiceSttBackend::SfSpeechRecognizerOnDevice
    };

    let scale_factor = runtime_scale
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or_else(|| product_type.map_or(2.0, product_type_default_scale));

    let memory_constrained = product_type.is_some_and(is_memory_constrained_product);
    let (recommended_max_depth, recommended_max_nodes) = if memory_constrained {
        (24, 350)
    } else {
        (64, 1500)
    };

    IosCapabilities {
        ddi_train: effective_train,
        input_backend,
        display_backend,
        voice_stt_backend,
        native_hid,
        display_service,
        pasteboard_pull,
        scale_factor,
        memory_constrained,
        recommended_max_depth,
        recommended_max_nodes,
        indigo_hid,
        universal_hid,
        hid_requires_display_stream,
        screen_capture_service,
        cryptex_ddi,
        device_control,
        configuration_service,
    }
}

/// Converts a logical-point (`pt`) [`Rect`] into physical screenshot pixels (`px`).
#[must_use]
pub fn scale_rect_pt_to_px(rect: Rect, scale_factor: f32) -> Rect {
    let scale = sanitize_scale(scale_factor);
    Rect::new(
        (rect.left as f32 * scale).round() as i32,
        (rect.top as f32 * scale).round() as i32,
        (rect.right as f32 * scale).round() as i32,
        (rect.bottom as f32 * scale).round() as i32,
    )
}

/// Converts iOS logical point (`pt`) coordinates into physical screenshot pixels (`px`).
#[must_use]
pub fn scale_pt_to_px(x_pt: f32, y_pt: f32, scale_factor: f32) -> (i32, i32) {
    let scale = sanitize_scale(scale_factor);
    ((x_pt * scale).round() as i32, (y_pt * scale).round() as i32)
}

/// Converts physical screenshot pixel (`px`) coordinates into iOS logical points (`pt`).
#[must_use]
pub fn scale_px_to_pt(x_px: i32, y_px: i32, scale_factor: f32) -> (f32, f32) {
    let scale = sanitize_scale(scale_factor);
    (x_px as f32 / scale, y_px as f32 / scale)
}

fn sanitize_scale(scale_factor: f32) -> f32 {
    if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ddi_trains_from_builds_and_versions() {
        assert_eq!(detect_ddi_train("15A5160n"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("16E5121h"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("17E5179g"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("17.7.11"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("18.4"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("22C152"), DdiTrain::Ios17To18);

        assert_eq!(detect_ddi_train("27A5194q"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("27C47"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("26.0"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("26.4"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("27.0 beta 1"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("23A340"), DdiTrain::Ios26Plus);

        assert_eq!(detect_ddi_train("16.6"), DdiTrain::Unknown);
        assert_eq!(detect_ddi_train(""), DdiTrain::Unknown);

        assert!(!DdiTrain::Ios17To18.supports_native_hid());
        assert!(!DdiTrain::Ios17To18.supports_cryptex_ddi());
        assert!(DdiTrain::Ios26Plus.supports_native_hid());
        assert!(DdiTrain::Ios26Plus.supports_display_service());
        assert!(DdiTrain::Ios26Plus.supports_pasteboard_pull());
        assert!(DdiTrain::Ios26Plus.supports_cryptex_ddi());

        assert_eq!(parse_ios_version("17.7.11"), Some((17, 7, 11)));
        assert_eq!(parse_ios_version("18.4"), Some((18, 4, 0)));
        assert_eq!(parse_ios_version("26.4"), Some((26, 4, 0)));
        assert_eq!(parse_ios_version("27.0 beta 1"), Some((27, 0, 0)));
        assert!(!version_supports_cryptex_ddi("26.3.9"));
        assert!(version_supports_cryptex_ddi("26.4"));
        assert!(!version_supports_ios27_coredevice_media("26.4"));
        assert!(version_supports_ios27_coredevice_media("27.0"));
    }

    #[test]
    fn verifies_canonical_rsd_service_name_constants() {
        assert!(COREDEVICE_SERVICES_IOS17_18.contains(&RSD_SERVICE_FILE_CONTROL));
        assert!(COREDEVICE_SERVICES_IOS17_18.contains(&RSD_SERVICE_FILE_DATA));
        assert!(COREDEVICE_SERVICES_IOS17_18.contains(&RSD_SERVICE_DIAGNOSTICS));
        assert!(COREDEVICE_SERVICES_IOS17_18.contains(&RSD_SERVICE_OPEN_STDIO_SOCKET));
        assert!(COREDEVICE_SERVICES_IOS17_18.contains(&RSD_SERVICE_TESTMANAGERD_AUTOMATION));
        assert!(!COREDEVICE_SERVICES_IOS17_18.contains(&"com.apple.coredevice.fileservice"));

        assert!(COREDEVICE_SERVICES_IOS26_ADDED.contains(&RSD_SERVICE_HID_INDIGO));
        assert!(COREDEVICE_SERVICES_IOS26_ADDED.contains(&RSD_SERVICE_HID_UNIVERSAL));
        assert!(COREDEVICE_SERVICES_IOS26_ADDED.contains(&RSD_SERVICE_HID_UNIVERSAL_SERVICE));
        assert!(COREDEVICE_SERVICES_IOS26_ADDED.contains(&RSD_SERVICE_DEVICE_CONTROL));
        assert!(COREDEVICE_SERVICES_IOS26_ADDED.contains(&RSD_SERVICE_CONFIGURATION));
        assert!(COREDEVICE_SERVICES_IOS26_ADDED.contains(&RSD_SERVICE_CRYPTEXD));
        assert!(!COREDEVICE_SERVICES_IOS26_ADDED
            .contains(&"com.apple.coredevice.universalhidservice"));

        // Accessibility audit is a standalone lockdown/RSD service, not a DVT dtservicehub channel.
        assert!(!DVT_DTX_CHANNELS.contains(&LOCKDOWN_SERVICE_ACCESSIBILITY_AUDIT));
    }

    #[test]
    fn parses_rsd_handshake_both_properties_nested_and_legacy_flat() {
        // 1. Real Apple wire format: `Properties`-nested UsesRemoteXPC/Features/ServiceVersion
        //    and top-level `Entitlement` + string `Port`.
        let xml_nested = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Properties</key>
  <dict>
    <key>UniqueDeviceID</key>
    <string>00008140-001A2B3C4D5E6F70</string>
    <key>OSVersion</key>
    <string>27.0</string>
    <key>BuildVersion</key>
    <string>27A5194q</string>
  </dict>
  <key>Services</key>
  <dict>
    <key>com.apple.coredevice.appservice</key>
    <dict>
      <key>Port</key>
      <string>51201</string>
      <key>Entitlement</key>
      <string>com.apple.private.coredevice.appservice</string>
      <key>Properties</key>
      <dict>
        <key>UsesRemoteXPC</key>
        <true/>
        <key>ServiceVersion</key>
        <integer>2</integer>
        <key>Features</key>
        <array>
          <string>com.apple.coredevice.feature.streamapplist</string>
        </array>
      </dict>
    </dict>
    <key>com.apple.coredevice.hid.universalhidservice</key>
    <dict>
      <key>Port</key>
      <string>51202</string>
      <key>Properties</key>
      <dict>
        <key>UsesRemoteXPC</key>
        <true/>
        <key>Features</key>
        <array>
          <string>com.apple.coredevice.feature.remote.universalhidservice</string>
        </array>
      </dict>
    </dict>
    <key>com.apple.coredevice.displayservice</key>
    <dict>
      <key>Port</key>
      <string>51203</string>
      <key>Properties</key>
      <dict>
        <key>UsesRemoteXPC</key>
        <true/>
      </dict>
    </dict>
  </dict>
</dict>
</plist>"#;
        let plist = PlistValue::from_xml_str(xml_nested).unwrap();
        let hs = parse_rsd_handshake(&plist).unwrap();
        assert_eq!(hs.udid, "00008140-001A2B3C4D5E6F70");
        assert_eq!(hs.product_version, "27.0");
        assert_eq!(hs.ddi_train, DdiTrain::Ios26Plus);
        assert_eq!(hs.services.len(), 3);

        let app = hs.find_service(RSD_SERVICE_APP_SERVICE).unwrap();
        assert_eq!(app.port, 51201);
        assert!(app.uses_remote_xpc);
        assert_eq!(app.service_version, Some(2));
        assert_eq!(
            app.entitlement.as_deref(),
            Some("com.apple.private.coredevice.appservice")
        );
        assert_eq!(
            app.features,
            vec!["com.apple.coredevice.feature.streamapplist".to_string()]
        );

        let uhid = hs.find_service(RSD_SERVICE_HID_UNIVERSAL_SERVICE).unwrap();
        assert_eq!(uhid.port, 51202);
        assert!(uhid.uses_remote_xpc);
        assert_eq!(
            uhid.features,
            vec!["com.apple.coredevice.feature.remote.universalhidservice".to_string()]
        );

        // 2. Legacy flat XML plist format remains supported.
        let xml_flat = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>UDID</key>
  <string>LEGACY-FLAT-UDID</string>
  <key>OSVersion</key>
  <string>18.4</string>
  <key>BuildVersion</key>
  <string>15A5160n</string>
  <key>Services</key>
  <dict>
    <key>com.apple.coredevice.fileservice.control</key>
    <dict>
      <key>Port</key>
      <integer>51301</integer>
      <key>UsesRemoteXPC</key>
      <true/>
      <key>Features</key>
      <array>
        <string>control</string>
      </array>
    </dict>
  </dict>
</dict>
</plist>"#;
        let flat_plist = PlistValue::from_xml_str(xml_flat).unwrap();
        let flat_hs = parse_rsd_handshake(&flat_plist).unwrap();
        assert_eq!(flat_hs.udid, "LEGACY-FLAT-UDID");
        assert_eq!(flat_hs.product_version, "18.4");
        assert_eq!(flat_hs.ddi_train, DdiTrain::Ios17To18);
        let fctrl = flat_hs.find_service(RSD_SERVICE_FILE_CONTROL).unwrap();
        assert_eq!(fctrl.port, 51301);
        assert!(fctrl.uses_remote_xpc);
        assert_eq!(fctrl.features, vec!["control".to_string()]);
    }

    #[test]
    fn strips_14_byte_displayservice_hevc_trailer_safely() {
        let nal = b"\x00\x00\x00\x01\x26\x01\xaf\x10";
        let mut with_trailer = nal.to_vec();
        with_trailer.extend_from_slice(&DISPLAYSERVICE_HEVC_TRAILER);

        assert_eq!(strip_displayservice_hevc_trailer(&with_trailer), nal);
        assert_eq!(strip_displayservice_hevc_trailer(nal), nal);
        // Short buffer (< 14 bytes) must never panic.
        assert_eq!(strip_displayservice_hevc_trailer(&[0x04, 0xf0]), &[0x04, 0xf0]);
        assert!(strip_displayservice_hevc_trailer(&[]).is_empty());
    }

    #[test]
    fn scales_logical_points_and_physical_pixels() {
        assert_eq!(scale_pt_to_px(393.0, 852.0, 3.0), (1179, 2556));
        assert_eq!(scale_pt_to_px(100.5, 50.25, 2.0), (201, 101));
        assert_eq!(scale_pt_to_px(10.0, 20.0, 0.0), (10, 20));

        let (x_pt, y_pt) = scale_px_to_pt(1179, 2556, 3.0);
        assert!((x_pt - 393.0).abs() < 1e-4);
        assert!((y_pt - 852.0).abs() < 1e-4);

        let scaled = scale_rect_pt_to_px(Rect::new(10, 20, 110, 70), 2.0);
        assert_eq!(scaled, Rect::new(20, 40, 220, 140));
    }

    fn make_rsd_service(name: &str, port: u16) -> RsdService {
        RsdService {
            name: name.to_string(),
            port,
            uses_remote_xpc: true,
            features: Vec::new(),
            entitlement: None,
            service_version: None,
        }
    }

    #[test]
    fn negotiates_capabilities_for_ipad_6th_gen_17_7_11_and_ios_18_4() {
        // 1. 6th-gen iPad (A10 Fusion, iPad7,5) on iPadOS 17.7.11: 2.0x Retina, 2 GiB RAM,
        //    memory-constrained profile (depth 24 / 350 nodes), XCTest runner only.
        let train_17 = detect_ddi_train("17.7.11");
        assert_eq!(train_17, DdiTrain::Ios17To18);
        let ipad_caps = negotiate_ios_capabilities_for_version(
            train_17,
            Some("17.7.11"),
            Some("iPad7,5"),
            None,
            None,
            true,
        );
        assert_eq!(ipad_caps.input_backend, IosInputBackend::XctestRunner);
        assert_eq!(ipad_caps.display_backend, IosDisplayBackend::XctestScreenshot);
        assert_eq!(
            ipad_caps.voice_stt_backend,
            IosVoiceSttBackend::SfSpeechRecognizerOnDevice
        );
        assert!(!ipad_caps.native_hid);
        assert!(!ipad_caps.indigo_hid);
        assert!(!ipad_caps.universal_hid);
        assert!(!ipad_caps.display_service);
        assert!(!ipad_caps.screen_capture_service);
        assert!(!ipad_caps.cryptex_ddi);
        assert_eq!(ipad_caps.scale_factor, 2.0);
        assert!(ipad_caps.memory_constrained);
        assert_eq!(ipad_caps.recommended_max_depth, 24);
        assert_eq!(ipad_caps.recommended_max_nodes, 350);

        // 2. iOS 18.4 on modern hardware (iPhone16,2): 3.0x Retina, unconstrained, XCTest runner.
        let hs_18_4 = RsdHandshake {
            udid: "IOS184-UDID".to_string(),
            product_version: "18.4".to_string(),
            ddi_train: DdiTrain::Ios17To18,
            services: vec![
                make_rsd_service(RSD_SERVICE_APP_SERVICE, 50001),
                make_rsd_service(RSD_SERVICE_FILE_CONTROL, 50002),
                make_rsd_service(RSD_SERVICE_FILE_DATA, 50003),
                make_rsd_service(RSD_SERVICE_TESTMANAGERD_REMOTE, 50004),
                make_rsd_service(RSD_SERVICE_TESTMANAGERD_AUTOMATION, 50005),
            ],
        };
        let caps_18_4 = negotiate_ios_capabilities(
            DdiTrain::Ios17To18,
            Some("iPhone16,2"),
            None,
            Some(&hs_18_4),
            true,
        );
        assert_eq!(caps_18_4.ddi_train, DdiTrain::Ios17To18);
        assert_eq!(caps_18_4.input_backend, IosInputBackend::XctestRunner);
        assert_eq!(caps_18_4.display_backend, IosDisplayBackend::XctestScreenshot);
        assert!(!caps_18_4.native_hid);
        assert!(!caps_18_4.display_service);
        assert!(!caps_18_4.cryptex_ddi);
        assert_eq!(caps_18_4.scale_factor, 3.0);
        assert!(!caps_18_4.memory_constrained);
        assert_eq!(caps_18_4.recommended_max_depth, 64);
        assert_eq!(caps_18_4.recommended_max_nodes, 1500);
    }

    #[test]
    fn negotiates_capabilities_for_ios_26_4_cryptexd_and_indigo_hid() {
        // Without RSD, iOS 26.4 enables cryptexd (>= 26.4) + SpeechAnalyzer, but NOT 27.0+ media/HID.
        let train_26 = detect_ddi_train("26.4");
        assert_eq!(train_26, DdiTrain::Ios26Plus);
        let heuristic_26_4 = negotiate_ios_capabilities_for_version(
            train_26,
            Some("26.4"),
            Some("iPad16,6"),
            None,
            None,
            true,
        );
        assert!(heuristic_26_4.cryptex_ddi);
        assert!(!heuristic_26_4.display_service);
        assert!(!heuristic_26_4.screen_capture_service);
        assert!(!heuristic_26_4.native_hid);
        assert_eq!(heuristic_26_4.input_backend, IosInputBackend::XctestRunner);
        assert_eq!(
            heuristic_26_4.display_backend,
            IosDisplayBackend::XctestScreenshot
        );
        assert_eq!(
            heuristic_26_4.voice_stt_backend,
            IosVoiceSttBackend::SpeechAnalyzer
        );

        // Runtime-advertised RSD takes precedence: iOS 26.4 advertising `cryptexd` + `hid.indigo`
        // unlocks Indigo HID WITHOUT requiring a DisplayService stream.
        let hs_26_4 = RsdHandshake {
            udid: "IOS264-UDID".to_string(),
            product_version: "26.4".to_string(),
            ddi_train: DdiTrain::Ios26Plus,
            services: vec![
                make_rsd_service(RSD_SERVICE_APP_SERVICE, 51001),
                make_rsd_service(RSD_SERVICE_CRYPTEXD, 51002),
                make_rsd_service(RSD_SERVICE_HID_INDIGO, 51003),
            ],
        };
        let caps_26_4 = negotiate_ios_capabilities(
            DdiTrain::Ios26Plus,
            Some("iPad16,6"),
            None,
            Some(&hs_26_4),
            true,
        );
        assert!(caps_26_4.cryptex_ddi);
        assert!(caps_26_4.indigo_hid);
        assert!(!caps_26_4.universal_hid);
        assert!(caps_26_4.native_hid);
        assert!(!caps_26_4.hid_requires_display_stream);
        assert!(!caps_26_4.display_service);
        assert!(!caps_26_4.screen_capture_service);
        assert_eq!(
            caps_26_4.input_backend,
            IosInputBackend::CoreDeviceNativeHid
        );
        assert_eq!(
            caps_26_4.display_backend,
            IosDisplayBackend::XctestScreenshot
        );
        assert_eq!(
            caps_26_4.voice_stt_backend,
            IosVoiceSttBackend::SpeechAnalyzer
        );
    }

    #[test]
    fn negotiates_capabilities_for_ios_27_0_plus_display_universalhid_screencapture() {
        // 1. iOS 27.0+ with full RSD services: displayservice + hid.universalhidservice + screencaptureservice.
        let hs_27 = RsdHandshake {
            udid: "IOS270-UDID".to_string(),
            product_version: "27.0".to_string(),
            ddi_train: DdiTrain::Ios26Plus,
            services: vec![
                make_rsd_service(RSD_SERVICE_APP_SERVICE, 52001),
                make_rsd_service(RSD_SERVICE_CRYPTEXD, 52002),
                make_rsd_service(RSD_SERVICE_DISPLAY_SERVICE, 52003),
                make_rsd_service(RSD_SERVICE_HID_UNIVERSAL_SERVICE, 52004),
                make_rsd_service(RSD_SERVICE_SCREEN_CAPTURE, 52005),
                make_rsd_service(RSD_SERVICE_PASTEBOARD, 52006),
                make_rsd_service(RSD_SERVICE_DEVICE_CONTROL, 52007),
                make_rsd_service(RSD_SERVICE_CONFIGURATION, 52008),
            ],
        };
        let caps_27 = negotiate_ios_capabilities(
            DdiTrain::Ios26Plus,
            Some("iPad16,6"),
            None,
            Some(&hs_27),
            true,
        );
        assert!(caps_27.cryptex_ddi);
        assert!(!caps_27.indigo_hid);
        assert!(caps_27.universal_hid);
        assert!(caps_27.native_hid);
        // UniversalHID requires an active DisplayService stream; Indigo HID does not.
        assert!(caps_27.hid_requires_display_stream);
        assert!(caps_27.display_service);
        assert!(caps_27.screen_capture_service);
        assert!(caps_27.pasteboard_pull);
        assert!(caps_27.device_control);
        assert!(caps_27.configuration_service);
        assert_eq!(caps_27.input_backend, IosInputBackend::CoreDeviceNativeHid);
        assert_eq!(
            caps_27.display_backend,
            IosDisplayBackend::CoreDeviceDisplayService
        );
        assert_eq!(
            caps_27.voice_stt_backend,
            IosVoiceSttBackend::SpeechAnalyzer
        );
        assert_eq!(caps_27.scale_factor, 2.0);
        assert!(!caps_27.memory_constrained);

        // 2. UniversalHID advertised WITHOUT displayservice (and without hid.indigo): cannot
        //    authenticate touches, so native_hid stays disabled and falls back to XCTest.
        let hs_27_no_display = RsdHandshake {
            udid: "IOS270-NODISP".to_string(),
            product_version: "27.0".to_string(),
            ddi_train: DdiTrain::Ios26Plus,
            services: vec![make_rsd_service(RSD_SERVICE_HID_UNIVERSAL_SERVICE, 52004)],
        };
        let caps_no_disp = negotiate_ios_capabilities(
            DdiTrain::Ios26Plus,
            Some("iPad16,6"),
            None,
            Some(&hs_27_no_display),
            true,
        );
        assert!(caps_no_disp.universal_hid);
        assert!(caps_no_disp.hid_requires_display_stream);
        assert!(!caps_no_disp.native_hid);
        assert_eq!(caps_no_disp.input_backend, IosInputBackend::XctestRunner);

        // 3. Explicit prefer_coredevice_native = false always falls back to XCTest cleanly.
        let fallback_caps = negotiate_ios_capabilities(
            DdiTrain::Ios26Plus,
            Some("iPad16,6"),
            None,
            Some(&hs_27),
            false,
        );
        assert_eq!(fallback_caps.input_backend, IosInputBackend::XctestRunner);
        assert_eq!(
            fallback_caps.display_backend,
            IosDisplayBackend::XctestScreenshot
        );
    }

    #[test]
    fn inspects_ddi_cache_directory() {
        let uniq = format!(
            "papz-ddi-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(uniq);
        let train_dir = dir.join("27A5194q");
        std::fs::create_dir_all(&train_dir).unwrap();
        std::fs::write(train_dir.join("Image.dmg"), b"dmg").unwrap();
        std::fs::write(train_dir.join("BuildManifest.plist"), b"plist").unwrap();
        std::fs::write(train_dir.join("Image.dmg.trustcache"), b"tc").unwrap();

        let status = inspect_ddi_cache_at(&dir);
        assert!(status.exists);
        assert!(status.has_image_dmg);
        assert!(status.has_build_manifest);
        assert!(status.has_trustcache);
        assert_eq!(status.detected_trains, vec![DdiTrain::Ios26Plus]);
        assert_eq!(status.files.len(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
