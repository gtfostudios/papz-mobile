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
}

impl PrivacyAction {
    #[must_use]
    pub const fn as_arg(self) -> &'static str {
        match self {
            Self::Grant => "grant",
            Self::Revoke => "revoke",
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
}
