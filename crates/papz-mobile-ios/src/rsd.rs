//! iOS 17+/18+/26+ Remote Service Discovery (`RSD`), CoreDevice Developer Disk Image (`DDI`)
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
/// Reference Personalized DDI build identifier for the iOS 26+ CoreDevice train.
pub const DDI_TRAIN_IOS26_PLUS_BUILD: &str = "27A5194q";

/// Documented 14-byte trailer appended by Apple CoreDevice `displayservice` to HEVC NAL frames.
pub const DISPLAYSERVICE_HEVC_TRAILER: [u8; 14] = [
    0x04, 0xf0, 0x0a, 0xc0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x04, 0xec, 0x0a, 0xb0, 0x03,
];

/// CoreDevice RemoteXPC services available on the iOS 17–18 (`15A5160n`) DDI train.
pub const COREDEVICE_SERVICES_IOS17_18: &[&str] = &[
    "com.apple.coredevice.appservice",
    "com.apple.coredevice.deviceinfo",
    "com.apple.coredevice.fileservice",
    "com.apple.dt.testmanagerd.remote",
];

/// Additional CoreDevice RemoteXPC services introduced on the iOS 26+ (`27A5194q`+) DDI train.
pub const COREDEVICE_SERVICES_IOS26_ADDED: &[&str] = &[
    "com.apple.coredevice.universalhidservice",
    "com.apple.coredevice.displayservice",
    "com.apple.coredevice.screencaptureservice",
    "com.apple.coredevice.pasteboardservice",
    "com.apple.coredevice.locationservice",
];

/// Complete CoreDevice RemoteXPC service list for the iOS 26+ DDI train.
pub const COREDEVICE_SERVICES_IOS26_PLUS: &[&str] = &[
    "com.apple.coredevice.appservice",
    "com.apple.coredevice.deviceinfo",
    "com.apple.coredevice.fileservice",
    "com.apple.dt.testmanagerd.remote",
    "com.apple.coredevice.universalhidservice",
    "com.apple.coredevice.displayservice",
    "com.apple.coredevice.screencaptureservice",
    "com.apple.coredevice.pasteboardservice",
    "com.apple.coredevice.locationservice",
];

/// DVT DTX instrumentation channels available over `com.apple.instruments.dtservicehub`.
pub const DVT_DTX_CHANNELS: &[&str] = &[
    "com.apple.instruments.server.services.ConditionInducer",
    "com.apple.accessibility.axAuditDaemon.remoteserver",
    "com.apple.instruments.server.services.graphics.opengl",
    "com.apple.instruments.server.services.sysmontap",
];

/// Personalized Developer Disk Image (`DDI`) capability train for modern iOS devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DdiTrain {
    /// iOS 17–18 (`15A5160n`): `appservice`, `deviceinfo`, `fileservice`, `testmanagerd.remote`,
    /// plus DVT DTX (`ConditionInducer`, `accessibilityaudit`, `graphics`, `sysmontap`).
    Ios17To18,
    /// iOS 26+ (`27A5194q`+): adds native CoreDevice `universalhidservice`, `displayservice`,
    /// `screencaptureservice`, `pasteboardservice` (PULL), and `locationservice`.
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

    /// True when native CoreDevice touch/keyboard HID (`universalhidservice`) is available.
    #[must_use]
    pub const fn supports_native_hid(self) -> bool {
        matches!(self, Self::Ios26Plus)
    }

    /// True when native CoreDevice RTP/HEVC streaming (`displayservice`) is available.
    #[must_use]
    pub const fn supports_display_service(self) -> bool {
        matches!(self, Self::Ios26Plus)
    }

    /// True when native CoreDevice `pasteboardservice` PULL (`promiseSecondary`) is available.
    #[must_use]
    pub const fn supports_pasteboard_pull(self) -> bool {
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

/// Classifies a Personalized DDI build string (e.g. `"15A5160n"`, `"27A5194q"`) or iOS version
/// string (e.g. `"17.4"`, `"18.2"`, `"26.0"`) into its [`DdiTrain`].
#[must_use]
pub fn detect_ddi_train(build_or_version: &str) -> DdiTrain {
    let trimmed = build_or_version.trim();
    if trimmed.is_empty() {
        return DdiTrain::Unknown;
    }

    // 1. Check explicit Personalized DDI build identifiers (`15A5160n` vs `27A5194q`) and iOS OS builds.
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("27") || upper.starts_with("23") {
        // `27A5194q`+ is the iOS 26+ DDI train; `23A*`+ is the iOS 26 OS build prefix.
        if upper.chars().nth(2).is_some_and(|c| c.is_ascii_alphabetic()) {
            return DdiTrain::Ios26Plus;
        }
    }
    if upper.starts_with("15A") || upper.starts_with("21") || upper.starts_with("22") {
        // `15A5160n` is the iOS 17–18 DDI train; `21*` (iOS 17) and `22*` (iOS 18) are OS builds.
        if upper.chars().nth(2).is_some_and(|c| c.is_ascii_alphabetic()) {
            return DdiTrain::Ios17To18;
        }
    }

    // 2. Parse semantic iOS marketing version (`17.0`, `18.3.1`, `26.0 beta 1`).
    let first_token = trimmed
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or("");
    if let Some(major_str) = first_token.split('.').next() {
        if let Ok(major) = major_str.parse::<u32>() {
            if major >= 26 {
                return DdiTrain::Ios26Plus;
            }
            if (17..=25).contains(&major) {
                return DdiTrain::Ios17To18;
            }
        }
    }

    DdiTrain::Unknown
}

/// Parses an Apple Remote Service Discovery (`RSD`) handshake XML plist into [`RsdHandshake`].
///
/// Supports both top-level `UDID` / `OSVersion` / `ProductVersion` / `BuildVersion` keys and
/// nested `Properties` dictionaries, as well as string or integer `Port` entries inside `Services`.
///
/// # Errors
/// Returns [`IosError::Protocol`] if the plist is not a dictionary or lacks a `Services` dict.
pub fn parse_rsd_handshake(plist: &PlistValue) -> Result<RsdHandshake, IosError> {
    if plist.as_dict().is_none() {
        return Err(IosError::Protocol(
            "RSD handshake root must be a plist dictionary".to_string(),
        ));
    }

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

    let mut services = Vec::with_capacity(services_dict.len());
    for (name, desc) in services_dict {
        let port = match desc.get("Port") {
            Some(PlistValue::Integer(n)) => u16::try_from(*n).unwrap_or(0),
            Some(PlistValue::String(s)) => s.trim().parse::<u16>().unwrap_or(0),
            _ => 0,
        };
        let uses_remote_xpc = desc.get_bool("UsesRemoteXPC").unwrap_or(false);
        let features = desc
            .get_array("Features")
            .map(|arr| {
                arr.iter()
                    .filter_map(PlistValue::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        services.push(RsdService {
            name: name.clone(),
            port,
            uses_remote_xpc,
            features,
        });
    }

    // Determine DDI train from build/version first, then refine using advertised CoreDevice services.
    let mut ddi_train = detect_ddi_train(build_version);
    if ddi_train == DdiTrain::Unknown {
        ddi_train = detect_ddi_train(&product_version);
    }
    let has_ios26_svc = services.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "com.apple.coredevice.universalhidservice"
                | "com.apple.coredevice.displayservice"
                | "com.apple.coredevice.screencaptureservice"
                | "com.apple.coredevice.pasteboardservice"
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
    /// Native Apple CoreDevice `com.apple.coredevice.universalhidservice` (iOS/iPadOS 26+).
    CoreDeviceNativeHid,
}

/// Screen capture / streaming backend negotiated for an iOS target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IosDisplayBackend {
    /// XCTest `XCUIScreen.main.screenshot()` PNG capture (universal iOS 15–26+).
    XctestScreenshot,
    /// Native Apple CoreDevice `displayservice` / `screencaptureservice` (iOS/iPadOS 26+).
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
/// Allows `papz-mobile` to run reliably on older iPads (e.g., 6th-gen iPad A10 on iPadOS 17.7.x
/// with 2.0x Retina scale and 2 GiB RAM) while automatically unlocking native CoreDevice
/// services and higher tree budgets on newer iPadOS/iOS 26+ hardware.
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
/// for native CoreDevice services on iOS/iPadOS 26+.
#[must_use]
pub fn negotiate_ios_capabilities(
    train: DdiTrain,
    product_type: Option<&str>,
    runtime_scale: Option<f32>,
    rsd: Option<&RsdHandshake>,
    prefer_coredevice_native: bool,
) -> IosCapabilities {
    let effective_train = rsd
        .map(|h| h.ddi_train)
        .filter(|t| *t != DdiTrain::Unknown)
        .unwrap_or(train);

    let native_hid = rsd
        .map(|h| h.has_service("com.apple.coredevice.universalhidservice"))
        .unwrap_or_else(|| effective_train.supports_native_hid());
    let display_service = rsd
        .map(|h| {
            h.has_service("com.apple.coredevice.displayservice")
                || h.has_service("com.apple.coredevice.screencaptureservice")
        })
        .unwrap_or_else(|| effective_train.supports_display_service());
    let pasteboard_pull = rsd
        .map(|h| h.has_service("com.apple.coredevice.pasteboardservice"))
        .unwrap_or_else(|| effective_train.supports_pasteboard_pull());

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
        assert_eq!(detect_ddi_train("17.4.1"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("18.2"), DdiTrain::Ios17To18);
        assert_eq!(detect_ddi_train("22C152"), DdiTrain::Ios17To18);

        assert_eq!(detect_ddi_train("27A5194q"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("26.0"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("26.1 beta"), DdiTrain::Ios26Plus);
        assert_eq!(detect_ddi_train("23A340"), DdiTrain::Ios26Plus);

        assert_eq!(detect_ddi_train("16.6"), DdiTrain::Unknown);
        assert_eq!(detect_ddi_train(""), DdiTrain::Unknown);

        assert!(!DdiTrain::Ios17To18.supports_native_hid());
        assert!(DdiTrain::Ios26Plus.supports_native_hid());
        assert!(DdiTrain::Ios26Plus.supports_display_service());
        assert!(DdiTrain::Ios26Plus.supports_pasteboard_pull());
    }

    #[test]
    fn parses_rsd_handshake_plist_for_ios18_and_ios26() {
        let xml_ios26 = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>UDID</key>
  <string>00008140-001A2B3C4D5E6F70</string>
  <key>OSVersion</key>
  <string>26.0</string>
  <key>BuildVersion</key>
  <string>27A5194q</string>
  <key>Services</key>
  <dict>
    <key>com.apple.coredevice.appservice</key>
    <dict>
      <key>Port</key>
      <string>51201</string>
      <key>UsesRemoteXPC</key>
      <true/>
      <key>Features</key>
      <array>
        <string>launch</string>
      </array>
    </dict>
    <key>com.apple.coredevice.universalhidservice</key>
    <dict>
      <key>Port</key>
      <integer>51202</integer>
      <key>UsesRemoteXPC</key>
      <true/>
    </dict>
  </dict>
</dict>
</plist>"#;
        let plist = PlistValue::from_xml_str(xml_ios26).unwrap();
        let hs = parse_rsd_handshake(&plist).unwrap();
        assert_eq!(hs.udid, "00008140-001A2B3C4D5E6F70");
        assert_eq!(hs.product_version, "26.0");
        assert_eq!(hs.ddi_train, DdiTrain::Ios26Plus);
        assert_eq!(hs.services.len(), 2);
        let app = hs.find_service("com.apple.coredevice.appservice").unwrap();
        assert_eq!(app.port, 51201);
        assert!(app.uses_remote_xpc);
        assert_eq!(app.features, vec!["launch".to_string()]);
        assert!(hs.has_service("com.apple.coredevice.universalhidservice"));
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

    #[test]
    fn negotiates_capabilities_for_ipad_6th_gen_17_7_11_and_future_ipad_pro_26() {
        // 6th-gen iPad (A10 Fusion, iPad7,5) on iPadOS 17.7.11: 2.0x Retina, 2 GiB RAM, XCTest runner.
        let train_old = detect_ddi_train("17.7.11");
        assert_eq!(train_old, DdiTrain::Ios17To18);
        let old_caps = negotiate_ios_capabilities(train_old, Some("iPad7,5"), None, None, true);
        assert_eq!(old_caps.input_backend, IosInputBackend::XctestRunner);
        assert_eq!(old_caps.display_backend, IosDisplayBackend::XctestScreenshot);
        assert_eq!(
            old_caps.voice_stt_backend,
            IosVoiceSttBackend::SfSpeechRecognizerOnDevice
        );
        assert!(!old_caps.native_hid);
        assert_eq!(old_caps.scale_factor, 2.0);
        assert!(old_caps.memory_constrained);
        assert_eq!(old_caps.recommended_max_depth, 24);
        assert_eq!(old_caps.recommended_max_nodes, 350);

        // Future M-series iPad Pro (iPad16,6) on iPadOS 26.1: 2.0x Retina, native CoreDevice + SpeechAnalyzer.
        let train_new = detect_ddi_train("26.1");
        assert_eq!(train_new, DdiTrain::Ios26Plus);
        let new_caps = negotiate_ios_capabilities(train_new, Some("iPad16,6"), None, None, true);
        assert_eq!(new_caps.input_backend, IosInputBackend::CoreDeviceNativeHid);
        assert_eq!(
            new_caps.display_backend,
            IosDisplayBackend::CoreDeviceDisplayService
        );
        assert_eq!(new_caps.voice_stt_backend, IosVoiceSttBackend::SpeechAnalyzer);
        assert!(new_caps.native_hid);
        assert!(new_caps.display_service);
        assert!(new_caps.pasteboard_pull);
        assert_eq!(new_caps.scale_factor, 2.0);
        assert!(!new_caps.memory_constrained);
        assert_eq!(new_caps.recommended_max_depth, 64);
        assert_eq!(new_caps.recommended_max_nodes, 1500);

        // When user explicitly disables native CoreDevice preference, iOS 26+ falls back to XCTest cleanly.
        let fallback_caps =
            negotiate_ios_capabilities(train_new, Some("iPad16,6"), None, None, false);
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
