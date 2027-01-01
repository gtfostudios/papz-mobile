//! macOS `xcrun simctl` backend for controlling iOS Simulators.
//!
//! Compiles cleanly on Linux, macOS, and Windows. On non-macOS hosts or when Xcode CLI tools are
//! absent, [`list_simulators`] returns an empty `Vec` gracefully and mutating commands return
//! [`IosError::SimctlUnavailable`].

use crate::error::IosError;
use papz_mobile_core::random_token_b64url;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[cfg(target_os = "macos")]
use papz_mobile_core::run_cmd;

/// Legacy Xcode Simulator GUI bundle identifier (`Simulator.app`).
pub const SIMULATOR_APP_BUNDLE_ID: &str = "com.apple.iphonesimulator";
/// Xcode 27+ renamed Simulator GUI bundle identifier (`DeviceHub.app`).
pub const DEVICE_HUB_APP_BUNDLE_ID: &str = "com.apple.dt.Devices";
/// Supported macOS Simulator GUI bundle identifiers in preference order (`DeviceHub.app` first).
pub const SIMULATOR_GUI_BUNDLE_IDS: &[&str] =
    &[DEVICE_HUB_APP_BUNDLE_ID, SIMULATOR_APP_BUNDLE_ID];
/// Minimum `CoreSimulator.framework` `CFBundleVersion` where legacy Indigo HID is suppressed in
/// favor of `dtuhidd` (DTUHID).
pub const CORESIMULATOR_DTUHID_MIN_BUNDLE_VERSION: &str = "1155.4";

/// macOS GUI host application that displays iOS Simulators.
///
/// Xcode 27 renamed `Simulator.app` (`com.apple.iphonesimulator`) to `DeviceHub.app`
/// (`com.apple.dt.Devices`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulatorGuiApp {
    /// Xcode 27+ `DeviceHub.app` (`com.apple.dt.Devices`).
    DeviceHub,
    /// Classic Xcode `Simulator.app` (`com.apple.iphonesimulator`).
    Simulator,
}

impl SimulatorGuiApp {
    /// Returns the macOS bundle identifier for this GUI app.
    #[must_use]
    pub const fn bundle_id(self) -> &'static str {
        match self {
            Self::DeviceHub => DEVICE_HUB_APP_BUNDLE_ID,
            Self::Simulator => SIMULATOR_APP_BUNDLE_ID,
        }
    }

    /// Returns the macOS `.app` bundle directory name (`DeviceHub.app` or `Simulator.app`).
    #[must_use]
    pub const fn app_bundle_name(self) -> &'static str {
        match self {
            Self::DeviceHub => "DeviceHub.app",
            Self::Simulator => "Simulator.app",
        }
    }

    /// Recognizes either `com.apple.dt.Devices` (`DeviceHub.app`) or
    /// `com.apple.iphonesimulator` (`Simulator.app`).
    #[must_use]
    pub fn from_bundle_id(bundle_id: &str) -> Option<Self> {
        let trimmed = bundle_id.trim();
        if trimmed.eq_ignore_ascii_case(DEVICE_HUB_APP_BUNDLE_ID) {
            Some(Self::DeviceHub)
        } else if trimmed.eq_ignore_ascii_case(SIMULATOR_APP_BUNDLE_ID) {
            Some(Self::Simulator)
        } else {
            None
        }
    }

    /// Builds `open` CLI arguments to launch or focus this simulator GUI app (optionally targeting
    /// `udid` via `-CurrentDeviceUDID`).
    #[must_use]
    pub fn open_args(self, udid: Option<&str>) -> Vec<String> {
        let mut args = vec!["-b".to_string(), self.bundle_id().to_string()];
        if let Some(u) = udid.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--args".to_string());
            args.push("-CurrentDeviceUDID".to_string());
            args.push(u.to_string());
        }
        args
    }
}

/// Returns `true` if `bundle_id` belongs to either `DeviceHub.app` or `Simulator.app`.
#[must_use]
pub fn is_simulator_gui_bundle_id(bundle_id: &str) -> bool {
    SimulatorGuiApp::from_bundle_id(bundle_id).is_some()
}

/// Detects which Simulator GUI app exists under an Xcode developer directory (e.g.
/// `/Applications/Xcode.app/Contents/Developer`), preferring Xcode 27+ `DeviceHub.app` over
/// legacy `Simulator.app`.
#[must_use]
pub fn detect_simulator_gui_app_in_developer_dir(developer_dir: &Path) -> Option<SimulatorGuiApp> {
    let apps_dir = developer_dir.join("Applications");
    if apps_dir.join(SimulatorGuiApp::DeviceHub.app_bundle_name()).exists() {
        return Some(SimulatorGuiApp::DeviceHub);
    }
    if apps_dir.join(SimulatorGuiApp::Simulator.app_bundle_name()).exists() {
        return Some(SimulatorGuiApp::Simulator);
    }
    None
}

/// Returns `true` when the loaded `CoreSimulator.framework` `CFBundleVersion` is `>= 1155.4`,
/// where legacy Indigo HID events are dropped for the entire boot and `dtuhidd` is required.
#[must_use]
pub fn coresimulator_requires_dtuhid(bundle_version: &str) -> bool {
    let mut parts = bundle_version.trim().split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let minor = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor) >= (1155, 4)
}

/// Metadata for a single iOS Simulator reported by `xcrun simctl list devices --json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IosSimulator {
    pub udid: String,
    pub name: String,
    pub state: String,
    pub runtime: String,
    pub is_available: bool,
}

impl IosSimulator {
    /// Returns `true` when the simulator is currently booted.
    #[must_use]
    pub fn is_booted(&self) -> bool {
        self.state.eq_ignore_ascii_case("booted")
    }

    /// Extracts a human-readable iOS version (e.g. `"18.2"`) from a CoreSimulator runtime ID
    /// (e.g. `"com.apple.CoreSimulator.SimRuntime.iOS-18-2"`).
    #[must_use]
    pub fn runtime_version(&self) -> Option<String> {
        let suffix = self
            .runtime
            .rsplit("SimRuntime.")
            .next()
            .unwrap_or(&self.runtime);
        let version_part = suffix
            .strip_prefix("iOS-")
            .or_else(|| suffix.strip_prefix("iOS "))?;
        let dotted = version_part.replace('-', ".");
        if dotted.is_empty() {
            None
        } else {
            Some(dotted)
        }
    }
}

/// TCC privacy permission mutation mode for `xcrun simctl privacy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyAction {
    Grant,
    Revoke,
    Reset,
}

impl PrivacyAction {
    #[must_use]
    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Revoke => "revoke",
            Self::Reset => "reset",
        }
    }
}

/// Dynamic Type content size category for `xcrun simctl ui <udid> content_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimContentSize {
    ExtraSmall,
    Small,
    Medium,
    Large,
    ExtraLarge,
    ExtraExtraLarge,
    ExtraExtraExtraLarge,
    AccessibilityMedium,
    AccessibilityLarge,
    AccessibilityExtraLarge,
    AccessibilityExtraExtraLarge,
    AccessibilityExtraExtraExtraLarge,
    Increment,
    Decrement,
}

impl SimContentSize {
    #[must_use]
    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::ExtraSmall => "extra-small",
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
            Self::ExtraLarge => "extra-large",
            Self::ExtraExtraLarge => "extra-extra-large",
            Self::ExtraExtraExtraLarge => "extra-extra-extra-large",
            Self::AccessibilityMedium => "accessibility-medium",
            Self::AccessibilityLarge => "accessibility-large",
            Self::AccessibilityExtraLarge => "accessibility-extra-large",
            Self::AccessibilityExtraExtraLarge => "accessibility-extra-extra-large",
            Self::AccessibilityExtraExtraExtraLarge => "accessibility-extra-extra-extra-large",
            Self::Increment => "increment",
            Self::Decrement => "decrement",
        }
    }
}

/// Video codec option for `xcrun simctl io <udid> recordVideo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimVideoCodec {
    H264,
    Hevc,
}

impl SimVideoCodec {
    #[must_use]
    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
        }
    }
}

/// Appearance mode for `xcrun simctl ui <udid> appearance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SimAppearance {
    Light,
    Dark,
}

impl SimAppearance {
    #[must_use]
    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Deserialize)]
struct SimctlListPayload {
    #[serde(default)]
    devices: BTreeMap<String, Vec<RawSimDevice>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSimDevice {
    udid: String,
    name: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    is_available: bool,
}

/// Parses the JSON output of `xcrun simctl list devices --json` into [`IosSimulator`] records.
///
/// # Errors
/// Returns [`IosError::Json`] if `json` does not conform to `simctl list devices --json`.
pub fn parse_simctl_devices_json(json: &str) -> Result<Vec<IosSimulator>, IosError> {
    let payload: SimctlListPayload = serde_json::from_str(json)?;
    let mut out = Vec::new();
    for (runtime, devs) in payload.devices {
        for dev in devs {
            if dev.udid.trim().is_empty() {
                continue;
            }
            out.push(IosSimulator {
                udid: dev.udid,
                name: dev.name,
                state: dev.state,
                runtime: runtime.clone(),
                is_available: dev.is_available,
            });
        }
    }
    Ok(out)
}

/// Lists available and unavailable iOS Simulators via `xcrun simctl list devices --json`.
///
/// Returns `Ok(Vec::new())` cleanly on non-macOS hosts or when `xcrun` is unavailable.
pub async fn list_simulators() -> Result<Vec<IosSimulator>, IosError> {
    match run_simctl(&["list", "devices", "--json"], 10).await {
        Ok(stdout) => parse_simctl_devices_json(&stdout),
        Err(IosError::SimctlUnavailable(_)) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

/// Boots the simulator identified by `udid`.
pub async fn boot(udid: &str) -> Result<(), IosError> {
    let _ = run_simctl(&["boot", udid], 30).await?;
    Ok(())
}

/// Builds `simctl` arguments for `xcrun simctl bootstatus <udid> -b`.
///
/// CoreSimulator reports `.booted` while guest services are still starting; `bootstatus -b`
/// blocks until the simulator is genuinely usable (and triggers boot if not yet booted).
#[must_use]
pub fn bootstatus_args(udid: &str) -> Vec<String> {
    vec!["bootstatus".to_string(), udid.to_string(), "-b".to_string()]
}

/// Waits until simulator `udid` has completed boot and core services are ready via
/// `xcrun simctl bootstatus <udid> -b`.
pub async fn wait_until_booted(udid: &str, timeout_secs: u64) -> Result<(), IosError> {
    let args = bootstatus_args(udid);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let _ = run_simctl(&refs, timeout_secs.max(5)).await?;
    Ok(())
}

/// Launches or focuses the installed macOS Simulator GUI (`DeviceHub.app` on Xcode 27+, falling
/// back to `Simulator.app`).
pub async fn open_simulator_gui(udid: Option<&str>) -> Result<SimulatorGuiApp, IosError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = udid;
        Err(IosError::SimctlUnavailable(
            "Simulator/DeviceHub GUI launch is only available on macOS hosts".to_string(),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let udid_owned = udid.map(ToString::to_string);
        tokio::task::spawn_blocking(move || {
            let dev_dir_out = run_cmd("xcode-select", &["-p"], None, 5).ok();
            let detected = dev_dir_out
                .filter(|o| o.success())
                .and_then(|o| {
                    detect_simulator_gui_app_in_developer_dir(Path::new(o.stdout.trim()))
                });
            let candidates: Vec<SimulatorGuiApp> = match detected {
                Some(app) => vec![app],
                None => vec![SimulatorGuiApp::DeviceHub, SimulatorGuiApp::Simulator],
            };
            let mut last_err = String::new();
            for app in candidates {
                let open_args = app.open_args(udid_owned.as_deref());
                let refs: Vec<&str> = open_args.iter().map(String::as_str).collect();
                match run_cmd("open", &refs, None, 10) {
                    Ok(out) if out.success() => return Ok(app),
                    Ok(out) => last_err = out.stderr.trim().to_string(),
                    Err(e) => last_err = e,
                }
            }
            Err(IosError::SimctlUnavailable(format!(
                "failed to launch DeviceHub.app or Simulator.app: {last_err}"
            )))
        })
        .await
        .map_err(|e| IosError::Protocol(format!("open simulator GUI task failed: {e}")))?
    }
}

/// Builds `simctl` arguments for `xcrun simctl listapps <udid>`.
#[must_use]
pub fn listapps_args(udid: &str) -> Vec<String> {
    vec!["listapps".to_string(), udid.to_string()]
}

/// Lists installed applications on simulator `udid` via `xcrun simctl listapps <udid>`.
pub async fn listapps(udid: &str) -> Result<String, IosError> {
    let args = listapps_args(udid);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_simctl(&refs, 15).await
}

/// Builds `simctl` arguments for `xcrun simctl privacy <udid> reset <service> [bundle_id]`.
#[must_use]
pub fn privacy_reset_args(udid: &str, service: &str, bundle_id: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "privacy".to_string(),
        udid.to_string(),
        PrivacyAction::Reset.as_arg().to_string(),
        service.to_string(),
    ];
    if let Some(bid) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(bid.to_string());
    }
    args
}

/// Resets a TCC privacy permission (`all`, `photos`, `camera`, `location`, etc.) on simulator `udid`.
pub async fn privacy_reset(
    udid: &str,
    service: &str,
    bundle_id: Option<&str>,
) -> Result<(), IosError> {
    let args = privacy_reset_args(udid, service, bundle_id);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let _ = run_simctl(&refs, 15).await?;
    Ok(())
}

/// Builds `simctl` arguments for `xcrun simctl ui <udid> content_size <size>`.
#[must_use]
pub fn ui_content_size_args(udid: &str, size: SimContentSize) -> Vec<String> {
    vec![
        "ui".to_string(),
        udid.to_string(),
        "content_size".to_string(),
        size.as_arg().to_string(),
    ]
}

/// Sets the Dynamic Type content size category on simulator `udid`.
pub async fn ui_content_size(udid: &str, size: SimContentSize) -> Result<(), IosError> {
    let args = ui_content_size_args(udid, size);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let _ = run_simctl(&refs, 10).await?;
    Ok(())
}

/// Builds `simctl` arguments for `xcrun simctl io <udid> recordVideo [--codec=...] [--force] <path>`.
#[must_use]
pub fn record_video_args(
    udid: &str,
    output_path: &Path,
    codec: Option<SimVideoCodec>,
    force: bool,
) -> Vec<String> {
    let mut args = vec![
        "io".to_string(),
        udid.to_string(),
        "recordVideo".to_string(),
    ];
    if let Some(c) = codec {
        args.push(format!("--codec={}", c.as_arg()));
    }
    if force {
        args.push("--force".to_string());
    }
    args.push(output_path.to_string_lossy().into_owned());
    args
}

/// Builds `simctl` arguments for `xcrun simctl spawn <udid> log stream --style ndjson ...`.
#[must_use]
pub fn log_stream_ndjson_args(
    udid: &str,
    predicate: Option<&str>,
    level: Option<&str>,
) -> Vec<String> {
    let mut args = vec![
        "spawn".to_string(),
        udid.to_string(),
        "log".to_string(),
        "stream".to_string(),
        "--style".to_string(),
        "ndjson".to_string(),
    ];
    if let Some(lvl) = level.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--level".to_string());
        args.push(lvl.to_string());
    }
    if let Some(pred) = predicate.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--predicate".to_string());
        args.push(pred.to_string());
    }
    args
}

/// Shuts down the simulator identified by `udid`.
pub async fn shutdown(udid: &str) -> Result<(), IosError> {
    let _ = run_simctl(&["shutdown", udid], 30).await?;
    Ok(())
}

/// Captures a lossless PNG screenshot from the simulator identified by `udid`.
pub async fn screenshot_png(udid: &str) -> Result<Vec<u8>, IosError> {
    let tmp_path = std::env::temp_dir().join(format!(
        "papz-simctl-shot-{}.png",
        random_token_b64url(16)
    ));
    let tmp_str = tmp_path.to_string_lossy().into_owned();
    let res = run_simctl(&["io", udid, "screenshot", "--type=png", &tmp_str], 15).await;
    if let Err(err) = res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    let bytes = tokio::fs::read(&tmp_path).await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    let bytes = bytes?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(IosError::Protocol(
            "simctl screenshot did not produce a valid PNG file".to_string(),
        ));
    }
    Ok(bytes)
}

/// Launches `bundle_id` inside simulator `udid` with optional process arguments.
pub async fn launch_app(udid: &str, bundle_id: &str, args: &[&str]) -> Result<String, IosError> {
    let mut cmd_args = Vec::with_capacity(3 + args.len());
    cmd_args.push("launch");
    cmd_args.push(udid);
    cmd_args.push(bundle_id);
    cmd_args.extend_from_slice(args);
    run_simctl(&cmd_args, 20).await
}

/// Terminates running `bundle_id` inside simulator `udid`.
pub async fn terminate_app(udid: &str, bundle_id: &str) -> Result<(), IosError> {
    let _ = run_simctl(&["terminate", udid, bundle_id], 15).await?;
    Ok(())
}

/// Installs an `.app` bundle onto simulator `udid`.
pub async fn install_app(udid: &str, app_bundle_path: &Path) -> Result<(), IosError> {
    let path_str = app_bundle_path.to_string_lossy().into_owned();
    let _ = run_simctl(&["install", udid, &path_str], 60).await?;
    Ok(())
}

/// Uninstalls `bundle_id` from simulator `udid`.
pub async fn uninstall_app(udid: &str, bundle_id: &str) -> Result<(), IosError> {
    let _ = run_simctl(&["uninstall", udid, bundle_id], 20).await?;
    Ok(())
}

/// Opens a URL or deep link inside simulator `udid`.
pub async fn open_url(udid: &str, url: &str) -> Result<(), IosError> {
    let _ = run_simctl(&["openurl", udid, url], 15).await?;
    Ok(())
}

/// Applies Apple's deterministic demo status bar (`09:41`, 100% charged battery, 3 Wi-Fi bars)
/// for flake-free SSIM visual regression baselines.
pub async fn set_demo_status_bar(udid: &str) -> Result<(), IosError> {
    let _ = run_simctl(
        &[
            "status_bar",
            udid,
            "override",
            "--time",
            "09:41",
            "--batteryState",
            "charged",
            "--batteryLevel",
            "100",
            "--wifiBars",
            "3",
            "--cellularMode",
            "active",
            "--cellularBars",
            "4",
            "--operatorName",
            "",
        ],
        10,
    )
    .await?;
    Ok(())
}

/// Clears any status-bar override previously applied via [`set_demo_status_bar`].
pub async fn clear_status_bar(udid: &str) -> Result<(), IosError> {
    let _ = run_simctl(&["status_bar", udid, "clear"], 10).await?;
    Ok(())
}

/// Grants or revokes a TCC privacy permission (`all`, `photos`, `camera`, `location`, etc.).
pub async fn set_privacy(
    udid: &str,
    action: PrivacyAction,
    service: &str,
    bundle_id: Option<&str>,
) -> Result<(), IosError> {
    let mut args = vec!["privacy", udid, action.as_arg(), service];
    if let Some(bid) = bundle_id {
        args.push(bid);
    }
    let _ = run_simctl(&args, 15).await?;
    Ok(())
}

/// Switches the simulator UI between light and dark appearance.
pub async fn set_appearance(udid: &str, appearance: SimAppearance) -> Result<(), IosError> {
    let _ = run_simctl(&["ui", udid, "appearance", appearance.as_arg()], 10).await?;
    Ok(())
}

/// Sets a simulated GPS coordinate (`latitude,longitude`) on simulator `udid`.
pub async fn set_location(udid: &str, latitude: f64, longitude: f64) -> Result<(), IosError> {
    let coord = format!("{latitude:.6},{longitude:.6}");
    let _ = run_simctl(&["location", udid, "set", &coord], 10).await?;
    Ok(())
}

/// Adds a photo, video, or contact file into the simulator's media library.
pub async fn add_media(udid: &str, media_path: &Path) -> Result<(), IosError> {
    let path_str = media_path.to_string_lossy().into_owned();
    let _ = run_simctl(&["addmedia", udid, &path_str], 20).await?;
    Ok(())
}

/// Delivers a simulated APNs push notification payload JSON to `bundle_id` on simulator `udid`.
pub async fn send_push(udid: &str, bundle_id: &str, payload_json: &str) -> Result<(), IosError> {
    // Validate JSON syntax before writing temp payload file.
    let _: serde_json::Value = serde_json::from_str(payload_json)?;
    let tmp_path = std::env::temp_dir().join(format!(
        "papz-simctl-push-{}.json",
        random_token_b64url(16)
    ));
    tokio::fs::write(&tmp_path, payload_json.as_bytes()).await?;
    let tmp_str = tmp_path.to_string_lossy().into_owned();
    let res = run_simctl(&["push", udid, bundle_id, &tmp_str], 15).await;
    let _ = tokio::fs::remove_file(&tmp_path).await;
    res.map(|_| ())
}

/// Reads the simulator's general pasteboard via `xcrun simctl pbpaste`.
pub async fn pbpaste(udid: &str) -> Result<String, IosError> {
    run_simctl(&["pbpaste", udid], 10).await
}

/// Writes `text` to the simulator's general pasteboard via `xcrun simctl pbcopy`.
pub async fn pbcopy(udid: &str, text: &str) -> Result<(), IosError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (udid, text);
        Err(IosError::SimctlUnavailable(
            "xcrun simctl is only available on macOS".to_string(),
        ))
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        let udid = udid.to_string();
        let text = text.to_string();
        tokio::task::spawn_blocking(move || {
            let mut child = Command::new("xcrun")
                .args(["simctl", "pbcopy", &udid])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| IosError::SimctlUnavailable(format!("failed to spawn xcrun: {e}")))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin.write_all(text.as_bytes())?;
            }
            let output = child.wait_with_output()?;
            if output.status.success() {
                Ok(())
            } else {
                Err(IosError::SimctlCommand {
                    command: "pbcopy".to_string(),
                    code: output.status.code().unwrap_or(-1),
                    stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                })
            }
        })
        .await
        .map_err(|e| IosError::Protocol(format!("simctl pbcopy task failed: {e}")))?
    }
}

#[cfg(target_os = "macos")]
async fn run_simctl(args: &[&str], timeout_secs: u64) -> Result<String, IosError> {
    let owned: Vec<String> = std::iter::once("simctl".to_string())
        .chain(args.iter().map(|s| (*s).to_string()))
        .collect();
    let subcmd = args.first().copied().unwrap_or("simctl").to_string();

    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let out = run_cmd("xcrun", &refs, None, timeout_secs)
            .map_err(IosError::SimctlUnavailable)?;
        if out.timed_out {
            return Err(IosError::Timeout(format!(
                "xcrun simctl {subcmd} timed out after {timeout_secs}s"
            )));
        }
        if !out.success() {
            return Err(IosError::SimctlCommand {
                command: subcmd,
                code: out.code,
                stderr: out.stderr.trim().to_string(),
            });
        }
        Ok(out.stdout)
    })
    .await
    .map_err(|e| IosError::Protocol(format!("simctl task join error: {e}")))?
}

#[cfg(not(target_os = "macos"))]
async fn run_simctl(_args: &[&str], _timeout_secs: u64) -> Result<String, IosError> {
    Err(IosError::SimctlUnavailable(
        "xcrun simctl is only available on macOS hosts".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simctl_list_devices_json() {
        let sample = r#"{
  "devices": {
    "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
      {
        "udid": "11111111-2222-3333-4444-555555555555",
        "name": "iPhone 16 Pro",
        "state": "Booted",
        "isAvailable": true
      },
      {
        "udid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "name": "iPad Air (M2)",
        "state": "Shutdown",
        "isAvailable": true
      }
    ],
    "com.apple.CoreSimulator.SimRuntime.iOS-26-0": [
      {
        "udid": "99999999-8888-7777-6666-555555555555",
        "name": "iPhone 17 Pro",
        "state": "Shutdown",
        "isAvailable": false
      }
    ]
  }
}"#;

        let sims = parse_simctl_devices_json(sample).unwrap();
        assert_eq!(sims.len(), 3);
        assert_eq!(sims[0].name, "iPhone 16 Pro");
        assert!(sims[0].is_booted());
        assert!(sims[0].is_available);
        assert_eq!(sims[0].runtime_version().as_deref(), Some("18.2"));

        assert_eq!(sims[2].name, "iPhone 17 Pro");
        assert!(!sims[2].is_available);
        assert_eq!(sims[2].runtime_version().as_deref(), Some("26.0"));
    }

    #[tokio::test]
    async fn list_simulators_is_clean_when_xcrun_absent() {
        let sims = list_simulators().await.unwrap();
        // On Linux CI/dev hosts this must return an empty Vec without panicking or erroring.
        #[cfg(not(target_os = "macos"))]
        assert!(sims.is_empty());
        #[cfg(target_os = "macos")]
        let _ = sims;
    }

    #[test]
    fn builds_bootstatus_listapps_privacy_content_size_video_and_log_args() {
        let udid = "11111111-2222-3333-4444-555555555555";

        assert_eq!(bootstatus_args(udid), vec!["bootstatus", udid, "-b"]);
        assert_eq!(listapps_args(udid), vec!["listapps", udid]);

        assert_eq!(
            privacy_reset_args(udid, "photos", Some("com.example.app")),
            vec!["privacy", udid, "reset", "photos", "com.example.app"]
        );
        assert_eq!(
            privacy_reset_args(udid, "all", None),
            vec!["privacy", udid, "reset", "all"]
        );
        assert_eq!(PrivacyAction::Reset.as_arg(), "reset");

        assert_eq!(
            ui_content_size_args(udid, SimContentSize::AccessibilityExtraLarge),
            vec!["ui", udid, "content_size", "accessibility-extra-large"]
        );
        assert_eq!(
            ui_content_size_args(udid, SimContentSize::Large),
            vec!["ui", udid, "content_size", "large"]
        );

        assert_eq!(
            record_video_args(udid, Path::new("/tmp/demo.mp4"), Some(SimVideoCodec::H264), true),
            vec![
                "io",
                udid,
                "recordVideo",
                "--codec=h264",
                "--force",
                "/tmp/demo.mp4"
            ]
        );
        assert_eq!(
            record_video_args(udid, Path::new("/tmp/demo.mov"), None, false),
            vec!["io", udid, "recordVideo", "/tmp/demo.mov"]
        );

        assert_eq!(
            log_stream_ndjson_args(
                udid,
                Some("subsystem == 'com.example.app'"),
                Some("debug")
            ),
            vec![
                "spawn",
                udid,
                "log",
                "stream",
                "--style",
                "ndjson",
                "--level",
                "debug",
                "--predicate",
                "subsystem == 'com.example.app'"
            ]
        );
        assert_eq!(
            log_stream_ndjson_args(udid, None, None),
            vec!["spawn", udid, "log", "stream", "--style", "ndjson"]
        );
    }

    #[test]
    fn supports_devicehub_and_simulator_gui_detection_and_coresimulator_dtuhid_gate() {
        assert_eq!(
            SimulatorGuiApp::from_bundle_id("com.apple.dt.Devices"),
            Some(SimulatorGuiApp::DeviceHub)
        );
        assert_eq!(
            SimulatorGuiApp::from_bundle_id("com.apple.iphonesimulator"),
            Some(SimulatorGuiApp::Simulator)
        );
        assert!(is_simulator_gui_bundle_id("com.apple.dt.Devices"));
        assert!(is_simulator_gui_bundle_id("com.apple.iphonesimulator"));
        assert!(!is_simulator_gui_bundle_id("com.apple.Safari"));

        assert_eq!(
            SimulatorGuiApp::DeviceHub.open_args(Some("SIM-UDID")),
            vec![
                "-b",
                "com.apple.dt.Devices",
                "--args",
                "-CurrentDeviceUDID",
                "SIM-UDID"
            ]
        );
        assert_eq!(
            SimulatorGuiApp::Simulator.open_args(None),
            vec!["-b", "com.apple.iphonesimulator"]
        );

        // Verify preference order: DeviceHub.app wins over legacy Simulator.app when both exist.
        let uniq = format!(
            "papz-simctl-gui-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dev_dir = std::env::temp_dir().join(uniq);
        let apps_dir = dev_dir.join("Applications");
        std::fs::create_dir_all(apps_dir.join("Simulator.app")).unwrap();
        assert_eq!(
            detect_simulator_gui_app_in_developer_dir(&dev_dir),
            Some(SimulatorGuiApp::Simulator)
        );
        std::fs::create_dir_all(apps_dir.join("DeviceHub.app")).unwrap();
        assert_eq!(
            detect_simulator_gui_app_in_developer_dir(&dev_dir),
            Some(SimulatorGuiApp::DeviceHub)
        );
        let _ = std::fs::remove_dir_all(&dev_dir);

        assert!(!coresimulator_requires_dtuhid("1010.15"));
        assert!(!coresimulator_requires_dtuhid("1155.3"));
        assert!(coresimulator_requires_dtuhid("1155.4"));
        assert!(coresimulator_requires_dtuhid("1200.0"));
    }
}
