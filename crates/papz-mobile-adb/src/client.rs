//! High-level Android device operations built on `AdbWire` (USB + Wireless ADB + Emulators).

use crate::helper::{
    AudioCapturePreset, AudioUsage, HelperEvent, NativeSttInfo, NativeSttResult, NativeTtsAudio,
    NativeTtsCatalog, SmartFrame, VirtualDisplayInfo,
};
use crate::wire::{resolve_adb_binary, AdbError, AdbWire, MAX_BINARY_PAYLOAD_BYTES};
use papz_mobile_core::{
    AdbConfig, CrashEntry, DeviceDetails, DeviceDriver, DeviceInfo, DeviceState,
    DriverCapabilities, GfxStats, MemInfoMetrics, MobileKey, Platform, StartupMetrics,
    SystemHealth, TelemetrySummary, Transport, VideoStreamConfig, VideoStreamExt,
    VirtualDisplayExt, VirtualDisplaySpec,
};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use tokio::net::TcpStream;

/// Android global animation scale triple (`window`, `transition`, `animator`), used for RAII restore.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AnimationScales {
    pub window: f32,
    pub transition: f32,
    pub animator: f32,
}

impl Default for AnimationScales {
    fn default() -> Self {
        Self {
            window: 1.0,
            transition: 1.0,
            animator: 1.0,
        }
    }
}

/// Active Android notification parsed from `dumpsys notification --noredact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceNotification {
    pub package: String,
    pub title: String,
    pub text: String,
    pub post_time: u64,
}

/// Active `adb reverse` TCP tunnel mapping a port on the Android device to a port on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseTunnel {
    pub remote: String,
    pub local: String,
}

/// High-level async ADB client managing device discovery, wireless pairing, and per-device actions.
#[derive(Debug, Clone)]
pub struct AdbClient {
    wire: AdbWire,
}

impl AdbClient {
    #[must_use]
    pub fn from_config(cfg: &AdbConfig) -> Self {
        Self {
            wire: AdbWire::new(
                cfg.host.clone(),
                cfg.port,
                Duration::from_millis(cfg.connect_timeout_ms),
                Duration::from_millis(cfg.command_timeout_ms),
                cfg.auto_start_server,
            ),
        }
    }

    #[must_use]
    pub fn with_wire(wire: AdbWire) -> Self {
        Self { wire }
    }

    #[must_use]
    pub fn addr(&self) -> String {
        self.wire.addr()
    }

    /// Queries the ADB server protocol version (e.g. `41`).
    pub async fn server_version(&self) -> Result<u32, AdbError> {
        let raw = self.wire.host_query("host:version").await?;
        u32::from_str_radix(raw.trim(), 16)
            .map_err(|_| AdbError::MalformedResponse(format!("invalid version hex: {raw:?}")))
    }

    /// Lists all connected USB, Wireless ADB, and Emulator devices (`host:devices-l`).
    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>, AdbError> {
        let raw = self.wire.host_query("host:devices-l").await?;
        Ok(parse_devices_long(&raw))
    }

    /// Connects a Wireless ADB TCP/IP device (`host:connect:<host:port>`).
    /// Caller MUST validate `host_port` via `PolicyGuard::validate_wireless_target` first.
    pub async fn connect_wireless(&self, validated_host_port: &str) -> Result<String, AdbError> {
        let cmd = format!("host:connect:{validated_host_port}");
        let msg = self.wire.host_query(&cmd).await?;
        Ok(msg.trim().to_string())
    }

    /// Disconnects a Wireless ADB device (`host:disconnect:<host:port>`).
    pub async fn disconnect_wireless(&self, host_port: &str) -> Result<String, AdbError> {
        let cmd = format!("host:disconnect:{host_port}");
        let msg = self.wire.host_query(&cmd).await?;
        Ok(msg.trim().to_string())
    }

    /// Pairs an Android 11+ Wireless Debugging device using its 6-digit pairing code.
    /// Uses direct `host:pair` first and falls back to bounded `adb pair` if needed.
    pub async fn pair_wireless(
        &self,
        validated_host_port: &str,
        pairing_code: &str,
    ) -> Result<String, AdbError> {
        let code = pairing_code.trim();
        if code.is_empty() || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(AdbError::ProtocolFail(
                "pairing code must be non-empty alphanumeric digits".to_string(),
            ));
        }
        // 1. Pre-check TCP reachability so closed pairing dialogs yield a clear actionable error
        //    instead of ADB's cryptic `protocol fault (couldn't read status message): Success`.
        match tokio::time::timeout(
            Duration::from_millis(1_500),
            tokio::net::TcpStream::connect(validated_host_port),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return Err(AdbError::ProtocolFail(format!(
                    "pairing port {validated_host_port} refused connection — keep Android's 'Pair device with pairing code' dialog open on screen and double-check the port (it changes every time the dialog reopens)"
                )));
            }
            Ok(Err(e)) => {
                return Err(AdbError::ProtocolFail(format!(
                    "cannot reach pairing endpoint {validated_host_port}: {e}"
                )));
            }
            Err(_) => {
                return Err(AdbError::ProtocolFail(format!(
                    "timed out reaching pairing endpoint {validated_host_port} (check Wi-Fi/LAN reachability)"
                )));
            }
        }

        // 2. Pair via direct `host:pair:<code:host:port>` with SDK `adb pair` fallback.
        let wire_cmd = format!("host:pair:{code}:{validated_host_port}");
        match self.wire.host_query(&wire_cmd).await {
            Ok(reply) if !reply.trim().is_empty() => Ok(reply.trim().to_string()),
            _ => {
                let target = validated_host_port.to_string();
                let code_owned = code.to_string();
                let res = tokio::task::spawn_blocking(move || {
                    let adb_bin = resolve_adb_binary();
                    papz_mobile_core::run_cmd(&adb_bin, &["pair", &target, &code_owned], None, 15)
                })
                .await
                .map_err(|e| AdbError::HelperFailed(e.to_string()))?
                .map_err(AdbError::HelperFailed)?;
                if res.success() {
                    Ok(res.stdout.trim().to_string())
                } else {
                    Err(AdbError::HelperFailed(format!(
                        "adb pair exited {}: {} {}",
                        res.code,
                        res.stdout.trim(),
                        res.stderr.trim()
                    )))
                }
            }
        }
    }

    /// Creates a scoped handle bound to a specific device serial.
    #[must_use]
    pub fn device(&self, serial: impl Into<String>) -> AndroidDevice {
        AndroidDevice {
            wire: self.wire.clone(),
            serial: serial.into(),
        }
    }

    /// Sets up a local TCP port forward (`host-serial:<serial>:forward:tcp:<local>;<remote>`).
    /// ADB replies with two `OKAY` headers (transport + forward) before an ephemeral bound port.
    pub async fn forward_port(
        &self,
        serial: &str,
        local_port: u16,
        remote_spec: &str,
    ) -> Result<u16, AdbError> {
        let cmd = format!("host-serial:{serial}:forward:tcp:{local_port};{remote_spec}");
        if local_port == 0 {
            let reply = self.wire.host_double_okay_query(&cmd).await?;
            reply
                .trim()
                .parse::<u16>()
                .map_err(|_| AdbError::MalformedResponse(format!("invalid bound port: {reply:?}")))
        } else {
            self.wire.host_double_okay_cmd(&cmd).await?;
            Ok(local_port)
        }
    }

    /// Removes a previously forwarded local TCP port.
    pub async fn remove_forward(&self, serial: &str, local_port: u16) -> Result<(), AdbError> {
        let cmd = format!("host-serial:{serial}:killforward:tcp:{local_port}");
        self.wire.host_double_okay_cmd(&cmd).await
    }

    /// Sets up an `adb reverse` TCP tunnel (`device:remote_port -> host:local_port`), allowing
    /// apps on the phone to reach a local dev server at `127.0.0.1:<remote_port>` with zero
    /// firewall or portproxy changes.
    pub async fn reverse_port(
        &self,
        serial: &str,
        remote_port: u16,
        local_port: u16,
    ) -> Result<u16, AdbError> {
        if local_port == 0 {
            return Err(AdbError::ProtocolFail(
                "local host port for reverse tunnel must be in 1..=65535".to_string(),
            ));
        }
        let cmd = format!("reverse:forward:tcp:{remote_port};tcp:{local_port}");
        if remote_port == 0 {
            let reply = self.wire.device_double_okay_query(serial, &cmd).await?;
            reply
                .trim()
                .parse::<u16>()
                .map_err(|_| AdbError::MalformedResponse(format!("invalid bound reverse port: {reply:?}")))
        } else {
            self.wire.device_double_okay_cmd(serial, &cmd).await?;
            Ok(remote_port)
        }
    }

    /// Removes one `adb reverse` TCP tunnel on `serial` (`reverse:killforward:tcp:<remote_port>`).
    pub async fn remove_reverse(&self, serial: &str, remote_port: u16) -> Result<(), AdbError> {
        let cmd = format!("reverse:killforward:tcp:{remote_port}");
        self.wire.device_double_okay_cmd(serial, &cmd).await
    }

    /// Removes all active `adb reverse` tunnels on `serial` (`reverse:killforward-all`).
    pub async fn remove_all_reverses(&self, serial: &str) -> Result<(), AdbError> {
        self.wire
            .device_double_okay_cmd(serial, "reverse:killforward-all")
            .await
    }

    /// Lists all active `adb reverse` tunnels on `serial` (`reverse:list-forward`).
    pub async fn list_reverses(&self, serial: &str) -> Result<Vec<ReverseTunnel>, AdbError> {
        let raw = self
            .wire
            .device_length_prefixed_query(serial, "reverse:list-forward")
            .await?;
        Ok(parse_reverse_list(&raw))
    }
}

/// Device-scoped controller speaking directly over ADB smart-socket transport.
#[derive(Debug, Clone)]
pub struct AndroidDevice {
    wire: AdbWire,
    serial: String,
}

impl AndroidDevice {
    #[must_use]
    pub fn serial(&self) -> &str {
        &self.serial
    }

    pub(crate) fn wire(&self) -> &AdbWire {
        &self.wire
    }

    /// Executes a shell command on the device via `exec:` (raw stdout, no PTY CR/LF mangling).
    pub async fn exec_text(&self, cmd: &str) -> Result<String, AdbError> {
        let service = format!("exec:{cmd}");
        self.wire.device_service_string(&self.serial, &service).await
    }

    /// Captures a lossless PNG screenshot (fast `app_process` UiAutomation path with `screencap -p` fallback).
    pub async fn screencap_png(&self) -> Result<Vec<u8>, AdbError> {
        if self.ensure_helper().await.is_ok() {
            if let Ok(png) = self.helper_screencap_png().await {
                return Ok(png);
            }
        }
        let bytes = self
            .wire
            .device_service_bytes(&self.serial, "exec:screencap -p", MAX_BINARY_PAYLOAD_BYTES)
            .await?;
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            let preview = String::from_utf8_lossy(&bytes[..bytes.len().min(120)]);
            return Err(AdbError::MalformedResponse(format!(
                "screencap did not return a valid PNG (got {} bytes: {:?})",
                bytes.len(),
                preview
            )));
        }
        Ok(bytes)
    }

    /// Dumps the live Android Accessibility XML hierarchy (fast stall-free `app_process` UiAutomation
    /// path with `uiautomator dump` fallback).
    pub async fn dump_ui_xml(&self) -> Result<String, AdbError> {
        self.dump_ui_xml_for_display(None).await
    }

    /// Dumps the live multi-window Android Accessibility XML hierarchy, optionally filtered to `display_id`.
    pub async fn dump_ui_xml_for_display(
        &self,
        display_id: Option<u32>,
    ) -> Result<String, AdbError> {
        // 0. Fast path: stall-free multi-window UiAutomation tree via persistent `papz-helper.dex`.
        if self.ensure_helper().await.is_ok() {
            if let Ok(xml) = self.helper_ui_xml_for_display(display_id).await {
                return Ok(xml);
            }
        }
        if let Some(id) = display_id.filter(|&id| id != 0) {
            return Err(AdbError::HelperFailed(format!(
                "display {id} UI_XML requires papz-helper.dex (uiautomator dump only supports display 0)"
            )));
        }
        // 1. Secondary fast path: stream XML straight to stdout with zero flash writes.
        if let Ok(raw) = self.exec_text("uiautomator dump /dev/tty").await {
            if let Some(xml) = extract_hierarchy_xml(&raw) {
                return Ok(xml);
            }
        }

        // 2. Fallback path: dump to /data/local/tmp (works on OEM builds where /dev/tty fails).
        let remote = "/data/local/tmp/papz-mobile-ui.xml";
        for attempt in 0..2 {
            let _ = self
                .exec_text(&format!("uiautomator dump {remote} >/dev/null 2>&1 && cat {remote}"))
                .await
                .map(|raw| extract_hierarchy_xml(&raw));
            let dumped = self
                .exec_text(&format!(
                    "uiautomator dump {remote} && cat {remote} && rm -f {remote}"
                ))
                .await?;
            if let Some(xml) = extract_hierarchy_xml(&dumped) {
                return Ok(xml);
            }
            if attempt == 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        Err(AdbError::ProtocolFail(
            "uiautomator did not emit a <hierarchy> XML document (screen may be animating or locked)"
                .to_string(),
        ))
    }

    /// Probes Android OS version, API level, display geometry, DPI, and foreground app.
    /// Uses warm helper `DISPLAY_INFO` + `HW_PROBE` in parallel with foreground lookup when available.
    pub async fn probe_details(&self, info: DeviceInfo) -> Result<DeviceDetails, AdbError> {
        if self.ensure_helper().await.is_ok() {
            let (hw_res, disp_res, fg_res) = tokio::join!(
                self.helper_hw_probe(),
                self.helper_display_info(None),
                self.foreground_app(),
            );
            if let (Ok(hw), Ok((w, h, dpi, _))) = (hw_res, disp_res) {
                let (foreground_package, foreground_activity) = fg_res
                    .ok()
                    .flatten()
                    .map(|(p, a)| (Some(p), Some(a)))
                    .unwrap_or((None, None));
                return Ok(DeviceDetails {
                    info,
                    os_version: (!hw.release.is_empty()).then_some(hw.release),
                    api_level: (hw.api > 0).then_some(hw.api),
                    screen_width: Some(w),
                    screen_height: Some(h),
                    density_dpi: Some(dpi),
                    foreground_package,
                    foreground_activity,
                });
            }
        }
        let out = self
            .exec_text(
                "getprop ro.build.version.release; echo '---'; \
                 getprop ro.build.version.sdk; echo '---'; \
                 wm size; echo '---'; \
                 wm density; echo '---'; \
                 dumpsys window displays 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 4; \
                 dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' | head -n 2",
            )
            .await?;

        let parts: Vec<&str> = out.split("---").collect();
        let os_version = parts
            .first()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let api_level = parts
            .get(1)
            .and_then(|s| s.trim().parse::<u32>().ok());
        let (screen_width, screen_height) = parts
            .get(2)
            .and_then(|s| parse_wm_size(s))
            .map(|(w, h)| (Some(w), Some(h)))
            .unwrap_or((None, None));
        let density_dpi = parts.get(3).and_then(|s| parse_wm_density(s));
        let (foreground_package, foreground_activity) = parts
            .get(4)
            .and_then(|s| parse_foreground_component(s))
            .map(|(p, a)| (Some(p), Some(a)))
            .unwrap_or((None, None));

        Ok(DeviceDetails {
            info,
            os_version,
            api_level,
            screen_width,
            screen_height,
            density_dpi,
            foreground_package,
            foreground_activity,
        })
    }

    /// Queries only the current foreground `(package, activity)` for fast policy checks.
    pub async fn foreground_app(&self) -> Result<Option<(String, String)>, AdbError> {
        let out = self
            .exec_text(
                "dumpsys window displays 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -n 4; \
                 dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' | head -n 2",
            )
            .await?;
        Ok(parse_foreground_component(&out))
    }

    /// Queries physical screen `(width, height)` via warm helper `DISPLAY_INFO` (<2 ms) with `wm size` fallback.
    pub async fn screen_size(&self) -> Result<(u32, u32), AdbError> {
        if self.ensure_helper().await.is_ok() {
            if let Ok((w, h, _, _)) = self.helper_display_info(None).await {
                return Ok((w, h));
            }
        }
        let out = self.exec_text("wm size").await?;
        parse_wm_size(&out).ok_or_else(|| {
            AdbError::MalformedResponse(format!("could not parse wm size: {:?}", out.trim()))
        })
    }

    /// Queries display density in DPI via warm helper `DISPLAY_INFO` (<2 ms) with `wm density` fallback.
    pub async fn screen_density(&self) -> Result<u32, AdbError> {
        if self.ensure_helper().await.is_ok() {
            if let Ok((_, _, dpi, _)) = self.helper_display_info(None).await {
                return Ok(dpi);
            }
        }
        let out = self.exec_text("wm density").await?;
        parse_wm_density(&out).ok_or_else(|| {
            AdbError::MalformedResponse(format!("could not parse wm density: {:?}", out.trim()))
        })
    }

    pub async fn tap(&self, x: i32, y: i32) -> Result<(), AdbError> {
        if self.ensure_helper().await.is_ok() && self.helper_tap(x, y, 25).await.is_ok() {
            return Ok(());
        }
        self.exec_text(&format!("input tap {x} {y}")).await?;
        Ok(())
    }

    /// Performs a double tap (~60 ms between taps), falling back to two shell `input tap` calls.
    pub async fn double_tap(&self, x: i32, y: i32) -> Result<(), AdbError> {
        if self.ensure_helper().await.is_ok() && self.helper_double_tap(x, y).await.is_ok() {
            return Ok(());
        }
        self.exec_text(&format!("input tap {x} {y} && sleep 0.06 && input tap {x} {y}"))
            .await?;
        Ok(())
    }

    pub async fn long_press(&self, x: i32, y: i32, duration_ms: u32) -> Result<(), AdbError> {
        let dur = duration_ms.clamp(250, 10_000);
        if self.ensure_helper().await.is_ok() && self.helper_tap(x, y, dur).await.is_ok() {
            return Ok(());
        }
        self.exec_text(&format!("input swipe {x} {y} {x} {y} {dur}"))
            .await?;
        Ok(())
    }

    pub async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let dur = duration_ms.clamp(50, 5_000);
        if self.ensure_helper().await.is_ok()
            && self.helper_swipe(x1, y1, x2, y2, dur).await.is_ok()
        {
            return Ok(());
        }
        self.exec_text(&format!("input swipe {x1} {y1} {x2} {y2} {dur}"))
            .await?;
        Ok(())
    }

    /// Performs a long-press drag from `(x1, y1)` to `(x2, y2)` (300 ms hold + smooth move).
    pub async fn drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let dur = duration_ms.clamp(100, 10_000);
        if self.ensure_helper().await.is_ok()
            && self.helper_drag(x1, y1, x2, y2, dur).await.is_ok()
        {
            return Ok(());
        }
        let out = self
            .exec_text(&format!(
                "input draganddrop {x1} {y1} {x2} {y2} {dur} 2>&1 || input swipe {x1} {y1} {x2} {y2} {dur}"
            ))
            .await?;
        if out.contains("Unknown command") {
            self.exec_text(&format!("input swipe {x1} {y1} {x2} {y2} {dur}"))
                .await?;
        }
        Ok(())
    }

    /// Performs a true 2-finger pinch/zoom centered on `(cx, cy)` via `papz-helper.dex`.
    pub async fn pinch(
        &self,
        cx: i32,
        cy: i32,
        start_dist: u32,
        end_dist: u32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_pinch(cx, cy, start_dist, end_dist, duration_ms)
            .await
    }

    pub async fn key_event(&self, key: MobileKey) -> Result<(), AdbError> {
        let code = key.to_android_keycode();
        if self.ensure_helper().await.is_ok()
            && self.helper_key_on_display(code, None).await.is_ok()
        {
            return Ok(());
        }
        self.exec_text(&format!("input keyevent {code}")).await?;
        Ok(())
    }

    /// Returns `true` if the physical Android display is currently awake and interactive.
    ///
    /// Fast path: warm helper `IS_SCREEN_ON` (`IPowerManager.isDisplayInteractive`, <2 ms).
    /// Fallback: `dumpsys deviceidle get screen` -> `dumpsys power`.
    pub async fn is_screen_awake(&self) -> Result<bool, AdbError> {
        if self.ensure_helper().await.is_ok() {
            if let Ok(on) = self.helper_is_screen_on(None).await {
                return Ok(on);
            }
        }
        if let Ok(raw) = self.exec_text("dumpsys deviceidle get screen").await {
            if let Some(awake) = parse_screen_awake_output(&raw) {
                return Ok(awake);
            }
        }
        let raw = self
            .exec_text("dumpsys power | grep -E 'mWakefulness=|Display Power: state='")
            .await?;
        Ok(parse_screen_awake_output(&raw).unwrap_or(true))
    }

    /// Wakes the physical Android display via `KEYCODE_WAKEUP` if currently asleep or dozing.
    ///
    /// Returns `Ok(true)` if a wake event was issued, or `Ok(false)` if the screen was already awake.
    pub async fn ensure_screen_awake(&self) -> Result<bool, AdbError> {
        if self.is_screen_awake().await.unwrap_or(true) {
            return Ok(false);
        }
        self.key_event(MobileKey::Wakeup).await?;
        // Wait briefly for SurfaceFlinger/WindowManager to transition out of Dozing/Asleep
        // so an immediate screenshot or hierarchy dump does not capture a black frame.
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(140)).await;
            if self.is_screen_awake().await.unwrap_or(true) {
                break;
            }
        }
        Ok(true)
    }

    /// Types UTF-8 text into the focused field (uses fast `papz-helper` Unicode path with `input text` fallback).
    pub async fn input_text(&self, text: &str) -> Result<(), AdbError> {
        self.type_text_ex(text, false).await
    }

    /// Alias for [`AndroidDevice::input_text`].
    pub async fn type_text(&self, text: &str) -> Result<(), AdbError> {
        self.type_text_ex(text, false).await
    }

    /// Types UTF-8/emoji text into the focused field, optionally clearing existing text first.
    pub async fn type_text_ex(&self, text: &str, clear: bool) -> Result<(), AdbError> {
        if text.is_empty() && !clear {
            return Ok(());
        }
        if self.ensure_helper().await.is_ok()
            && self.helper_type_utf8_ex(text, clear).await.is_ok()
        {
            return Ok(());
        }
        if clear {
            // Select-all (Ctrl+A = 113 + 29) and delete (67) fallback when helper is unavailable.
            let _ = self
                .exec_text(
                    "(input keycombination 113 29 2>/dev/null || input keyevent 123) && input keyevent 67",
                )
                .await;
        }
        if !text.is_empty() {
            let escaped = escape_android_input_text(text);
            self.exec_text(&format!("input text {escaped}")).await?;
        }
        Ok(())
    }

    /// Reads the device clipboard as UTF-8 text via `papz-helper.dex` (`ShellContext`).
    pub async fn clipboard_get(&self) -> Result<String, AdbError> {
        if self.ensure_helper().await.is_ok() {
            if let Ok(text) = self.helper_clipboard_get().await {
                return Ok(text);
            }
        }
        let out = self.exec_text("cmd clipboard get-text 2>&1").await?;
        if out.contains("Unknown command")
            || out.contains("Can't find service")
            || out.contains("No shell command")
        {
            return Err(AdbError::HelperFailed(
                "clipboard_get requires papz-helper.dex (ShellContext) on this Android version"
                    .to_string(),
            ));
        }
        Ok(out.trim_end_matches(['\r', '\n']).to_string())
    }

    /// Writes UTF-8 text to the device clipboard via `papz-helper.dex` (`ShellContext`).
    pub async fn clipboard_set(&self, text: &str) -> Result<(), AdbError> {
        if self.ensure_helper().await.is_ok() && self.helper_clipboard_set(text).await.is_ok() {
            return Ok(());
        }
        let quoted = posix_single_quote(text);
        let out = self
            .exec_text(&format!("cmd clipboard set-text {quoted} 2>&1"))
            .await?;
        if out.contains("Unknown command")
            || out.contains("Can't find service")
            || out.contains("No shell command")
        {
            return Err(AdbError::HelperFailed(
                "clipboard_set requires papz-helper.dex (ShellContext) on this Android version"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Cleanly dismisses the soft keyboard only if an IME window is currently visible.
    pub async fn hide_keyboard(&self) -> Result<(), AdbError> {
        if self.ensure_helper().await.is_ok() && self.helper_hide_keyboard().await.is_ok() {
            return Ok(());
        }
        let out = self
            .exec_text("dumpsys input_method 2>/dev/null | grep -E 'mInputShown=true' || true")
            .await?;
        if out.contains("mInputShown=true") {
            self.exec_text("input keyevent 4").await?;
        }
        Ok(())
    }

    /// Fetches ephemeral accessibility events (Toasts, notifications, window changes) with `seq > since_seq`.
    pub async fn recent_events(&self, since_seq: u64) -> Result<(u64, Vec<HelperEvent>), AdbError> {
        self.ensure_helper().await?;
        self.helper_recent_events(since_seq).await
    }

    /// Launches an app by package name (or explicit `package/activity`).
    /// Fast path: in-process `IActivityManager.startActivityAsUser` (`START_APP`, skips `am`/`monkey` fork).
    pub async fn launch_app(
        &self,
        package: &str,
        activity: Option<&str>,
    ) -> Result<String, AdbError> {
        validate_android_ident(package)?;
        if let Some(act) = activity {
            validate_android_component(act)?;
        }
        if self.ensure_helper().await.is_ok() {
            if let Ok(rc) = self.helper_start_app(package, activity, None).await {
                if rc >= 0 {
                    return Ok(format!("Started {package} (rc={rc})"));
                }
            }
        }
        if let Some(act) = activity {
            self.exec_text(&format!("am start -n {package}/{act}"))
                .await
        } else {
            self.exec_text(&format!(
                "monkey -p {package} -c android.intent.category.LAUNCHER 1"
            ))
            .await
        }
    }

    /// Opens a deep link or URL via `am start -a android.intent.action.VIEW -d <uri>`.
    pub async fn open_uri(&self, uri: &str) -> Result<String, AdbError> {
        let quoted = posix_single_quote(uri);
        self.exec_text(&format!(
            "am start -a android.intent.action.VIEW -d {quoted}"
        ))
        .await
    }

    /// Force-stops an Android package via in-process `IActivityManager.forceStopPackage` (`FORCE_STOP`),
    /// falling back to `am force-stop <package>`.
    pub async fn stop_app(&self, package: &str) -> Result<(), AdbError> {
        validate_android_ident(package)?;
        if self.ensure_helper().await.is_ok() && self.helper_force_stop(package).await.is_ok() {
            return Ok(());
        }
        self.exec_text(&format!("am force-stop {package}")).await?;
        Ok(())
    }

    /// Installs a local APK using native streaming ADB `exec:cmd package install -S <size>`
    /// (zero `/data/local/tmp` flash copy), falling back to `sync:SEND` + `pm install` + `rm`.
    pub async fn install_apk(&self, local_apk: &Path, grant_permissions: bool) -> Result<String, AdbError> {
        let filename = local_apk
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| n.ends_with(".apk"))
            .ok_or_else(|| AdbError::LocalFile("expected a .apk file path".to_string()))?;

        // Fast path: native ADB streaming install (skips pushing a temporary APK copy to device flash).
        if let Ok(ok_msg) = self
            .wire
            .exec_stream_install_apk(&self.serial, local_apk, grant_permissions)
            .await
        {
            return Ok(ok_msg);
        }

        let safe_name: String = filename
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let remote = format!("/data/local/tmp/papz-mobile-{safe_name}");

        // Fallback: transfer APK via native ADB sync:SEND (0o644), install, and remove temp APK.
        let _bytes = self
            .wire
            .sync_push_file(&self.serial, local_apk, &remote, 0o100644)
            .await?;

        let flags = if grant_permissions { "-r -t -g" } else { "-r -t" };
        let res = self
            .exec_text(&format!("pm install {flags} {remote}; rc=$?; rm -f {remote}; exit $rc"))
            .await?;
        if res.contains("Failure") {
            return Err(AdbError::ProtocolFail(res.trim().to_string()));
        }
        Ok(res.trim().to_string())
    }

    /// Reads recent `logcat` lines, optionally scoped to a running package's PID and minimum level.
    pub async fn logcat(
        &self,
        lines: usize,
        package: Option<&str>,
        min_level: Option<&str>,
    ) -> Result<String, AdbError> {
        let count = lines.clamp(1, 2000);
        let level_filter = match min_level.map(|s| s.to_ascii_uppercase()).as_deref() {
            Some("V" | "VERBOSE") => "*:V",
            Some("D" | "DEBUG") => "*:D",
            Some("I" | "INFO") => "*:I",
            Some("W" | "WARN" | "WARNING") => "*:W",
            Some("E" | "ERROR") => "*:E",
            Some("F" | "FATAL") => "*:F",
            _ => "*:I",
        };

        if let Some(pkg) = package {
            validate_android_ident(pkg)?;
            let pid_raw = self.exec_text(&format!("pidof -s {pkg}")).await?;
            let pid = pid_raw.trim();
            if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) {
                return self
                    .exec_text(&format!("logcat -d -t {count} --pid={pid} {level_filter}"))
                    .await;
            }
        }
        self.exec_text(&format!("logcat -d -t {count} {level_filter}"))
            .await
    }

    /// Toggles Android system dark/light mode (`cmd uimode night yes|no`).
    pub async fn set_dark_mode(&self, enabled: bool) -> Result<String, AdbError> {
        let arg = if enabled { "yes" } else { "no" };
        self.exec_text(&format!("cmd uimode night {arg}")).await
    }

    /// Sets Android accessibility font scale (e.g. `1.0`, `1.3`, `1.5`).
    pub async fn set_font_scale(&self, scale: f32) -> Result<String, AdbError> {
        let clamped = scale.clamp(0.75, 2.0);
        self.exec_text(&format!(
            "settings put system font_scale {clamped:.2}"
        ))
        .await
    }

    /// Discovers debuggable Android WebView / Chrome DevTools abstract Unix sockets
    /// (`webview_devtools_remote_<pid>`, `chrome_devtools_remote`) for `papz` CDP handoff.
    pub async fn list_webview_sockets(&self) -> Result<Vec<String>, AdbError> {
        let out = self
            .exec_text("cat /proc/net/unix 2>/dev/null | grep -E 'devtools_remote' || true")
            .await?;
        let mut sockets = Vec::new();
        for line in out.lines() {
            if let Some(idx) = line.find('@') {
                let sock = line[idx + 1..].trim();
                if !sock.is_empty() && !sockets.iter().any(|s| s == sock) {
                    sockets.push(sock.to_string());
                }
            }
        }
        Ok(sockets)
    }

    /// Pulls a remote device file over pure-Rust `sync:RECV` up to `max_bytes`.
    pub async fn pull_file_bytes(
        &self,
        remote_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AdbError> {
        self.wire
            .sync_pull_bytes(&self.serial, remote_path, max_bytes)
            .await
    }

    /// Pushes a local file to `remote_path` on the device over pure-Rust `sync:SEND` (0o644).
    pub async fn push_file(
        &self,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<u64, AdbError> {
        self.wire
            .sync_push_file(&self.serial, local_path, remote_path, 0o100644)
            .await
    }

    /// Pulls `remote_path` over pure-Rust `sync:RECV` and writes it to `local_path` (128 MiB cap).
    pub async fn pull_file(
        &self,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<u64, AdbError> {
        let bytes = self
            .wire
            .sync_pull_bytes(&self.serial, remote_path, 128 * 1024 * 1024)
            .await?;
        if let Some(parent) = local_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| AdbError::LocalFile(format!("{}: {e}", parent.display())))?;
        }
        tokio::fs::write(local_path, &bytes)
            .await
            .map_err(|e| AdbError::LocalFile(format!("{}: {e}", local_path.display())))?;
        Ok(bytes.len() as u64)
    }

    /// Triggers Android MediaScanner on a pushed file so gallery/photo pickers index it immediately.
    /// Triggers Android MediaScanner via warm helper `MediaScannerConnection.scanFile` (`SCAN_FILE`),
    /// falling back to `am broadcast` when the helper is unavailable.
    pub async fn media_scan(&self, remote_path: &str) -> Result<String, AdbError> {
        if self.ensure_helper().await.is_ok() && self.helper_scan_file(remote_path).await.is_ok() {
            return Ok(format!("Scanned {remote_path} via MediaScannerConnection"));
        }
        let uri = if remote_path.starts_with("file://") {
            remote_path.to_string()
        } else {
            format!("file://{remote_path}")
        };
        let quoted = posix_single_quote(&uri);
        self.exec_text(&format!(
            "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d {quoted}"
        ))
        .await
    }

    /// Queries remote file metadata via native binary ADB `sync:STAT` (zero shell fork).
    pub async fn sync_stat(
        &self,
        remote_path: &str,
    ) -> Result<Option<crate::wire::SyncStat>, AdbError> {
        self.wire.sync_stat(&self.serial, remote_path).await
    }

    /// Lists a remote directory via native binary ADB `sync:LIST` (zero shell fork).
    pub async fn sync_list(
        &self,
        remote_dir: &str,
    ) -> Result<Vec<crate::wire::SyncDirEntry>, AdbError> {
        self.wire.sync_list(&self.serial, remote_dir).await
    }

    /// Clears all app data & caches for `package` (`pm clear`).
    pub async fn clear_app_data(&self, package: &str) -> Result<String, AdbError> {
        validate_android_ident(package)?;
        let out = self.exec_text(&format!("pm clear {package}")).await?;
        if out.contains("Failed") {
            return Err(AdbError::ProtocolFail(out.trim().to_string()));
        }
        Ok(out.trim().to_string())
    }

    /// Lists installed Android package names (`pm list packages [-3]`).
    pub async fn list_packages(&self, third_party_only: bool) -> Result<Vec<String>, AdbError> {
        let cmd = if third_party_only {
            "pm list packages -3"
        } else {
            "pm list packages"
        };
        let out = self.exec_text(cmd).await?;
        Ok(parse_package_list(&out))
    }

    /// Uninstalls an Android package (`pm uninstall`).
    pub async fn uninstall_package(&self, package: &str) -> Result<String, AdbError> {
        validate_android_ident(package)?;
        let out = self.exec_text(&format!("pm uninstall {package}")).await?;
        if out.contains("Failure") {
            return Err(AdbError::ProtocolFail(out.trim().to_string()));
        }
        Ok(out.trim().to_string())
    }

    /// Grants a runtime Android permission to `package` (`pm grant <package> <perm>`).
    pub async fn grant_permission(&self, package: &str, perm: &str) -> Result<(), AdbError> {
        validate_android_ident(package)?;
        validate_android_ident(perm)?;
        let out = self
            .exec_text(&format!("pm grant {package} {perm} 2>&1"))
            .await?;
        if out.contains("Exception") || out.contains("Unknown permission") || out.contains("Error") {
            return Err(AdbError::ProtocolFail(out.trim().to_string()));
        }
        Ok(())
    }

    /// Revokes a runtime Android permission from `package` (`pm revoke <package> <perm>`).
    pub async fn revoke_permission(&self, package: &str, perm: &str) -> Result<(), AdbError> {
        validate_android_ident(package)?;
        validate_android_ident(perm)?;
        let out = self
            .exec_text(&format!("pm revoke {package} {perm} 2>&1"))
            .await?;
        if out.contains("Exception") || out.contains("Unknown permission") || out.contains("Error") {
            return Err(AdbError::ProtocolFail(out.trim().to_string()));
        }
        Ok(())
    }

    /// Sets device orientation: `"portrait"`, `"landscape"`, `"reverse-portrait"`, `"reverse-landscape"`, or `"auto"`.
    pub async fn set_orientation(&self, mode: &str) -> Result<(), AdbError> {
        let normalized = mode.trim().to_ascii_lowercase().replace('_', "-");
        let cmd = match normalized.as_str() {
            "auto" => "settings put system accelerometer_rotation 1".to_string(),
            "portrait" => {
                "settings put system accelerometer_rotation 0 && settings put system user_rotation 0"
                    .to_string()
            }
            "landscape" => {
                "settings put system accelerometer_rotation 0 && settings put system user_rotation 1"
                    .to_string()
            }
            "reverse-portrait" => {
                "settings put system accelerometer_rotation 0 && settings put system user_rotation 2"
                    .to_string()
            }
            "reverse-landscape" => {
                "settings put system accelerometer_rotation 0 && settings put system user_rotation 3"
                    .to_string()
            }
            _ => {
                return Err(AdbError::ProtocolFail(format!(
                    "invalid orientation mode {mode:?}; expected portrait, landscape, reverse-portrait, reverse-landscape, or auto"
                )));
            }
        };
        self.exec_text(&cmd).await?;
        Ok(())
    }

    /// Enables or exits Android SystemUI Demo Mode for deterministic SSIM status-bar baselines
    /// (clock 12:00, battery 100%, full Wi-Fi, notifications hidden).
    pub async fn set_demo_mode(&self, enabled: bool) -> Result<(), AdbError> {
        if enabled {
            self.exec_text(
                "settings put global sysui_demo_allowed 1 && \
                 am broadcast -a com.android.systemui.demo -e command enter >/dev/null && \
                 am broadcast -a com.android.systemui.demo -e command clock -e hhmm 1200 >/dev/null && \
                 am broadcast -a com.android.systemui.demo -e command battery -e level 100 -e plugged false >/dev/null && \
                 am broadcast -a com.android.systemui.demo -e command network -e wifi show -e level 4 -e mobile hide -e airplane hide >/dev/null && \
                 am broadcast -a com.android.systemui.demo -e command notifications -e visible false >/dev/null",
            )
            .await?;
        } else {
            self.exec_text(
                "am broadcast -a com.android.systemui.demo -e command exit >/dev/null",
            )
            .await?;
        }
        Ok(())
    }

    /// Reads the current global window, transition, and animator scales for RAII restore.
    pub async fn get_animation_scales(&self) -> Result<AnimationScales, AdbError> {
        let out = self
            .exec_text(
                "settings get global window_animation_scale; \
                 settings get global transition_animation_scale; \
                 settings get global animator_duration_scale",
            )
            .await?;
        Ok(parse_animation_scales(&out))
    }

    /// Restores explicit global animation scales.
    pub async fn set_animation_scales(&self, scales: AnimationScales) -> Result<(), AdbError> {
        let w = scales.window.clamp(0.0, 10.0);
        let t = scales.transition.clamp(0.0, 10.0);
        let a = scales.animator.clamp(0.0, 10.0);
        self.exec_text(&format!(
            "settings put global window_animation_scale {w:.2} && \
             settings put global transition_animation_scale {t:.2} && \
             settings put global animator_duration_scale {a:.2}"
        ))
        .await?;
        Ok(())
    }

    /// Enables (`1.0`) or disables (`0.0`) all three Android global animation scales.
    pub async fn set_animations_enabled(&self, enabled: bool) -> Result<(), AdbError> {
        let v = if enabled { 1.0 } else { 0.0 };
        self.set_animation_scales(AnimationScales {
            window: v,
            transition: v,
            animator: v,
        })
        .await
    }

    /// Reads active posted notifications via `dumpsys notification --noredact`.
    pub async fn read_notifications(
        &self,
        limit: usize,
    ) -> Result<Vec<DeviceNotification>, AdbError> {
        let raw = self.exec_text("dumpsys notification --noredact").await?;
        Ok(parse_notifications_dumpsys(&raw, limit))
    }

    /// Injects a mock GPS fix using Android 12+ (API 31+) `cmd location providers` (zero APK).
    pub async fn set_mock_location(&self, lat: f64, lon: f64) -> Result<(), AdbError> {
        if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
            return Err(AdbError::ProtocolFail(format!(
                "latitude {lat} out of valid range [-90, 90]"
            )));
        }
        if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
            return Err(AdbError::ProtocolFail(format!(
                "longitude {lon} out of valid range [-180, 180]"
            )));
        }
        let out = self
            .exec_text(&format!(
                "appops set com.android.shell android:mock_location allow 2>/dev/null || true; \
                 appops set --uid 2000 android:mock_location allow 2>/dev/null || true; \
                 cmd location providers add-test-provider gps 2>/dev/null || true; \
                 cmd location providers set-test-provider-enabled gps true 2>&1 && \
                 cmd location providers set-test-provider-location gps --location {lat:.6},{lon:.6} 2>&1"
            ))
            .await?;
        if out.contains("Unknown command")
            || out.contains("No shell command")
            || out.contains("Can't find service")
            || out.contains("Exception")
            || out.contains("Error")
        {
            return Err(AdbError::ProtocolFail(format!(
                "set_mock_location requires Android 12+ (API 31+) `cmd location providers`: {}",
                out.trim()
            )));
        }
        Ok(())
    }

    /// Sets per-app locales using Android 13+ (API 33+) `cmd locale set-app-locales`.
    pub async fn set_app_locale(&self, package: &str, locale_tag: &str) -> Result<(), AdbError> {
        validate_android_ident(package)?;
        validate_locale_tag(locale_tag)?;
        let out = self
            .exec_text(&format!(
                "cmd locale set-app-locales {package} --locales {locale_tag} 2>&1"
            ))
            .await?;
        if out.contains("Unknown command")
            || out.contains("No shell command")
            || out.contains("Can't find service")
            || out.contains("Exception")
            || out.contains("Error")
        {
            return Err(AdbError::ProtocolFail(format!(
                "set_app_locale requires Android 13+ (API 33+) `cmd locale`: {}",
                out.trim()
            )));
        }
        Ok(())
    }

    /// Queries `Total frames rendered:` from `dumpsys gfxinfo <package>` for hardware frame-idle settle checks.
    pub async fn gfxinfo_frame_count(&self, package: &str) -> Result<u64, AdbError> {
        validate_android_ident(package)?;
        let out = self.exec_text(&format!("dumpsys gfxinfo {package}")).await?;
        parse_gfxinfo_frame_count(&out).ok_or_else(|| {
            AdbError::MalformedResponse(format!(
                "could not find `Total frames rendered:` in dumpsys gfxinfo {package}"
            ))
        })
    }

    /// Collects recent app crashes, ANRs, and native tombstones from dropbox + crash logcat
    /// (all text redacted via `papz_mobile_core::sec::redact_secrets`).
    pub async fn collect_crashes(
        &self,
        package: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CrashEntry>, AdbError> {
        crate::telemetry::collect_crashes(self, package, limit).await
    }

    /// Collects recent app crashes, ANRs, native JNI tombstones, and Rust panics with structured
    /// metadata (`crash_type`, `signal`, `faulting_lib`, `frames`, all secret-redacted).
    pub async fn collect_crashes_detailed(
        &self,
        package: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<crate::telemetry::DetailedCrashEntry>, AdbError> {
        crate::telemetry::collect_crashes_detailed(self, package, limit).await
    }

    /// Resets the rolling frame-timing window for `package` (`dumpsys gfxinfo <pkg> reset`).
    pub async fn reset_gfxinfo(&self, package: &str) -> Result<(), AdbError> {
        crate::telemetry::reset_gfxinfo(self, package).await
    }

    /// Collects windowed frame-jank and percentile metrics (`dumpsys gfxinfo <pkg> framestats`).
    pub async fn collect_gfxinfo(&self, package: &str) -> Result<GfxStats, AdbError> {
        crate::telemetry::collect_gfxinfo(self, package).await
    }

    /// Measures cold/warm/hot startup latency via `am start -W [-S] <component_or_pkg>`.
    pub async fn measure_startup(
        &self,
        component_or_pkg: &str,
        cold_stop: bool,
    ) -> Result<StartupMetrics, AdbError> {
        crate::telemetry::measure_startup(self, component_or_pkg, cold_stop).await
    }

    /// Collects a process memory and object count snapshot (`dumpsys meminfo <pkg>`).
    pub async fn collect_meminfo(&self, package: &str) -> Result<MemInfoMetrics, AdbError> {
        crate::telemetry::collect_meminfo(self, package).await
    }

    /// Collects battery level, temperature, charging state, and thermal throttling status.
    pub async fn collect_system_health(&self) -> Result<SystemHealth, AdbError> {
        crate::telemetry::collect_system_health(self).await
    }

    /// Toggles Wi-Fi, mobile data, and/or airplane mode with a Wireless ADB safety guard
    /// that refuses to drop Wi-Fi or enable airplane mode over TCP/mDNS ADB unless `force=true`.
    pub async fn set_network_state(
        &self,
        wifi: Option<bool>,
        mobile_data: Option<bool>,
        airplane_mode: Option<bool>,
        force: bool,
    ) -> Result<(), AdbError> {
        crate::telemetry::set_network_state(self, wifi, mobile_data, airplane_mode, force).await
    }

    /// Collects a combined `TelemetrySummary` (gfx jank/percentiles, total PSS, recent crash count)
    /// for `package` (or the active foreground app when `None`).
    pub async fn collect_telemetry_summary(
        &self,
        package: Option<&str>,
    ) -> Result<TelemetrySummary, AdbError> {
        crate::telemetry::collect_telemetry_summary(self, package).await
    }

    /// Records a hardware-encoded H.264 `.mp4` screen video on-device via `screenrecord` and pulls
    /// the resulting bytes over pure-Rust `sync:RECV` (cleaning up `/data/local/tmp/` afterward).
    pub async fn record_screen_mp4(
        &self,
        duration_secs: u32,
        bit_rate_bps: u32,
        max_size: Option<&str>,
    ) -> Result<Vec<u8>, AdbError> {
        let secs = duration_secs.clamp(1, 180);
        let bps = bit_rate_bps.clamp(500_000, 16_000_000);
        let tag = &papz_mobile_core::sha256_hex(&papz_mobile_core::random_bytes_32())[..8];
        let remote = format!("/data/local/tmp/papz-rec-{}-{tag}.mp4", std::process::id());
        let size_flag = format_screenrecord_size_flag(max_size);

        // Run screenrecord with extended timeout (duration + 15s grace for mux flush).
        let mut rec_wire = self.wire.clone();
        rec_wire.command_timeout = Duration::from_secs(u64::from(secs) + 15);
        let cmd = format!(
            "exec:screenrecord --time-limit {secs} --bit-rate {bps}{size_flag} {remote}"
        );
        rec_wire
            .device_service_string(&self.serial, &cmd)
            .await?;

        // Pull MP4 up to 64 MiB and always remove the temporary file from device storage.
        let pull_res = self
            .wire
            .sync_pull_bytes(&self.serial, &remote, 64 * 1024 * 1024)
            .await;
        let _ = self.exec_text(&format!("rm -f {remote}")).await;
        let mp4 = pull_res?;
        if mp4.len() < 16 {
            return Err(AdbError::MalformedResponse(
                "screenrecord produced an empty or truncated MP4 file".to_string(),
            ));
        }
        Ok(mp4)
    }

    /// Checks whether a remote Android shell PID is currently alive (`kill -0`).
    pub async fn is_process_alive(&self, pid: u32) -> Result<bool, AdbError> {
        if pid == 0 {
            return Ok(false);
        }
        let out = self
            .exec_text(&format!("kill -0 {pid} 2>/dev/null && echo 1 || echo 0"))
            .await?;
        Ok(out.trim() == "1")
    }

    /// Removes a previously created temporary `papz-rec-*` file on-device.
    pub async fn cleanup_recording_file(&self, remote_path: &str) -> Result<(), AdbError> {
        validate_recording_remote_path(remote_path)?;
        let _ = self.exec_text(&format!("rm -f {remote_path}")).await?;
        Ok(())
    }

    /// Launches a detached on-device `screenrecord` process and returns immediately with its PID.
    ///
    /// Uses `nohup setsid` (with `nohup` fallback) + `exec screenrecord` so `adbd` closing the
    /// `exec:` session cannot SIGHUP the encoder, while capturing the exact `screenrecord` PID.
    pub async fn start_screen_recording(
        &self,
        max_duration_secs: u32,
        bit_rate_bps: u32,
        max_size: Option<&str>,
    ) -> Result<StartedRecording, AdbError> {
        let secs = max_duration_secs.clamp(1, 180);
        let bps = bit_rate_bps.clamp(500_000, 16_000_000);
        let tag = &papz_mobile_core::sha256_hex(&papz_mobile_core::random_bytes_32())[..8];
        let base = format!("/data/local/tmp/papz-rec-{}-{tag}", std::process::id());
        let remote = format!("{base}.mp4");
        let pid_file = format!("{base}.pid");
        let size_flag = format_screenrecord_size_flag(max_size);

        // 1. Spawn detached `screenrecord`, record exact child PID via `$$` before `exec`, and
        //    hold briefly so `screenrecord` reparents cleanly before `exec:` closes.
        let inner = format!(
            "echo $$ > {pid_file}; exec screenrecord --time-limit {secs} --bit-rate {bps}{size_flag} {remote}"
        );
        let launch_cmd = format!(
            "rm -f {pid_file} {remote}; \
             if command -v setsid >/dev/null 2>&1; then \
             nohup setsid sh -c '{inner}' </dev/null >/dev/null 2>&1 & \
             else \
             nohup sh -c '{inner}' </dev/null >/dev/null 2>&1 & \
             fi; \
             i=0; while [ ! -s {pid_file} ] && [ $i -lt 15 ]; do sleep 0.1; i=$((i+1)); done; \
             sleep 0.25; \
             cat {pid_file} 2>/dev/null; \
             rm -f {pid_file}"
        );
        let raw_pid = self.exec_text(&launch_cmd).await?;
        let pid = raw_pid
            .lines()
            .rev()
            .map(str::trim)
            .find_map(|line| line.parse::<u32>().ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                AdbError::MalformedResponse(format!(
                    "failed to capture screenrecord PID (output: {:?})",
                    raw_pid.trim()
                ))
            })?;

        // 2. Verify `screenrecord` did not immediately exit on encoder/argument error.
        if !self.is_process_alive(pid).await? {
            let _ = self.exec_text(&format!("rm -f {remote} {pid_file}")).await;
            return Err(AdbError::HelperFailed(format!(
                "screenrecord (pid={pid}) exited immediately after launch (check --size or encoder availability)"
            )));
        }

        Ok(StartedRecording {
            pid,
            remote_path: remote,
            max_duration_secs: secs,
            bit_rate_bps: bps,
        })
    }

    /// Gracefully stops a detached `screenrecord` (`SIGINT` so Android flushes the MP4 `moov` atom),
    /// polls until exit, streams the finalized `.mp4` atomically to `out_path`, and always removes
    /// the temporary file from `/data/local/tmp/`.
    pub async fn stop_screen_recording(
        &self,
        pid: u32,
        remote_path: &str,
        out_path: &Path,
    ) -> Result<usize, AdbError> {
        validate_recording_remote_path(remote_path)?;

        // 1. Send SIGINT so `screenrecord` finishes muxing and writes the MP4 `moov` atom.
        if pid > 0 {
            let _ = self
                .exec_text(&format!("kill -INT {pid} 2>/dev/null || true"))
                .await;

            // 2. Poll up to ~6s (40 x 150ms) until `screenrecord` finishes flushing and exits.
            let mut exited = false;
            for _ in 0..40 {
                if !self.is_process_alive(pid).await.unwrap_or(false) {
                    exited = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            if !exited {
                // Fallback SIGTERM (also caught by screenrecord's clean-flush signalHandler).
                let _ = self
                    .exec_text(&format!("kill -TERM {pid} 2>/dev/null || true"))
                    .await;
                for _ in 0..14 {
                    if !self.is_process_alive(pid).await.unwrap_or(false) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }

        // 3. Stream MP4 directly to `out_path` via sibling temp file + rename (512 MiB safety cap)
        //    and ALWAYS delete the temporary remote file afterward.
        let pull_res = self
            .wire
            .sync_pull_to_file(&self.serial, remote_path, out_path, 512 * 1024 * 1024, 16)
            .await;
        let _ = self.exec_text(&format!("rm -f {remote_path}")).await;
        pull_res
    }

    // -------------------------------------------------------------------------
    // Sprint B: Focus-Isolated Virtual Displays, Display-Targeted I/O & H.264 Stream
    // -------------------------------------------------------------------------

    /// Creates a focus-isolated headless virtual display managed by `papz-helper.dex` and returns its display ID.
    pub async fn create_virtual_display(
        &self,
        spec: &VirtualDisplaySpec,
    ) -> Result<u32, AdbError> {
        self.ensure_helper().await?;
        self.helper_display_create(spec).await
    }

    /// Resizes a helper-managed virtual display and recreates its push `ImageReader` surface cleanly.
    pub async fn resize_virtual_display(
        &self,
        display_id: u32,
        width: u32,
        height: u32,
        dpi: u32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_display_resize(display_id, width, height, dpi)
            .await
    }

    /// Destroys a helper-managed virtual display and closes its backing `ImageReader`.
    pub async fn destroy_virtual_display(&self, display_id: u32) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_display_destroy(display_id).await
    }

    /// Lists all active virtual displays managed by `papz-helper.dex`.
    pub async fn list_virtual_displays(&self) -> Result<Vec<VirtualDisplayInfo>, AdbError> {
        self.ensure_helper().await?;
        self.helper_display_list().await
    }

    /// Push `ImageReader` smart-diff WebP capture (`UNCHANGED` skip when frame sequence <= `if_newer_than_seq`).
    pub async fn screencap_webp_if_newer(
        &self,
        display_id: Option<u32>,
        quality: u8,
        max_width: u32,
        if_newer_than_seq: u64,
    ) -> Result<SmartFrame, AdbError> {
        self.ensure_helper().await?;
        self.helper_screencap_webp_if_newer(display_id, quality, max_width, if_newer_than_seq)
            .await
    }

    /// Dumps the accessibility XML hierarchy scoped strictly to `display_id`.
    pub async fn dump_ui_xml_on_display(&self, display_id: u32) -> Result<String, AdbError> {
        self.dump_ui_xml_for_display(Some(display_id)).await
    }

    /// Injects a tap at `(x, y)` targeted strictly to `display_id` via `InputEvent.setDisplayId`.
    pub async fn tap_on_display(
        &self,
        x: i32,
        y: i32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        if self.ensure_helper().await.is_ok()
            && self.helper_tap_on_display(x, y, 25, display_id).await.is_ok()
        {
            return Ok(());
        }
        self.exec_text(&format!("input -d {display_id} tap {x} {y}"))
            .await?;
        Ok(())
    }

    /// Injects a double-tap at `(x, y)` targeted strictly to `display_id`.
    pub async fn double_tap_on_display(
        &self,
        x: i32,
        y: i32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        if self.ensure_helper().await.is_ok()
            && self
                .helper_double_tap_on_display(x, y, display_id)
                .await
                .is_ok()
        {
            return Ok(());
        }
        self.exec_text(&format!(
            "input -d {display_id} tap {x} {y} && sleep 0.06 && input -d {display_id} tap {x} {y}"
        ))
        .await?;
        Ok(())
    }

    /// Injects a linear swipe gesture targeted strictly to `display_id`.
    pub async fn swipe_on_display(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        let dur = duration_ms.clamp(50, 5_000);
        if self.ensure_helper().await.is_ok()
            && self
                .helper_swipe_on_display(x1, y1, x2, y2, dur, display_id)
                .await
                .is_ok()
        {
            return Ok(());
        }
        self.exec_text(&format!(
            "input -d {display_id} swipe {x1} {y1} {x2} {y2} {dur}"
        ))
        .await?;
        Ok(())
    }

    /// Dispatches a key event targeted strictly to `display_id`.
    pub async fn key_on_display(
        &self,
        key: MobileKey,
        display_id: u32,
    ) -> Result<(), AdbError> {
        let code = key.to_android_keycode();
        if self.ensure_helper().await.is_ok()
            && self
                .helper_key_on_display(code, Some(display_id))
                .await
                .is_ok()
        {
            return Ok(());
        }
        self.exec_text(&format!("input -d {display_id} keyevent {code}"))
            .await?;
        Ok(())
    }

    /// Launches an app directly onto `display_id` via warm helper `START_APP`
    /// (`IActivityManager.startActivityAsUser` + `setLaunchDisplayId`), falling back to `am start`.
    pub async fn launch_on_display(
        &self,
        package: &str,
        activity: Option<&str>,
        display_id: u32,
    ) -> Result<String, AdbError> {
        validate_android_ident(package)?;
        if let Some(act) = activity {
            validate_android_component(act)?;
        }
        if self.ensure_helper().await.is_ok() {
            if let Ok(rc) = self
                .helper_start_app(package, activity, Some(display_id))
                .await
            {
                if rc >= 0 {
                    return Ok(format!("Started {package} on display {display_id} (rc={rc})"));
                }
            }
        }
        if let Some(act) = activity {
            return self
                .exec_text(&format!("am start -W --display {display_id} -n {package}/{act}"))
                .await;
        }
        let resolved_raw = self
            .exec_text(&format!("cmd package resolve-activity --brief {package}"))
            .await?;
        if let Some(component) = crate::telemetry::parse_resolved_activity(&resolved_raw) {
            return self
                .exec_text(&format!(
                    "am start -W --display {display_id} -n {component}"
                ))
                .await;
        }
        self.exec_text(&format!(
            "am start -W --display {display_id} -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p {package}"
        ))
        .await
    }

    /// Starts the hardware `MediaCodec` H.264 Annex-B video stream on `localabstract:papz_mobile_video`.
    pub async fn start_video_stream(&self, config: &VideoStreamConfig) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_video_start(config).await
    }

    /// Dynamically updates the active hardware encoder bitrate in-flight (`VIDEO_BITRATE`).
    pub async fn set_video_bitrate(&self, bitrate_bps: u32) -> Result<(), AdbError> {
        self.helper_video_set_bitrate(bitrate_bps).await
    }

    /// Lists available on-device hardware & software video encoders (`ENCODERS`).
    pub async fn list_hardware_encoders(
        &self,
    ) -> Result<Vec<crate::helper::HardwareEncoderInfo>, AdbError> {
        self.ensure_helper().await?;
        self.helper_list_encoders().await
    }

    /// Queries full hardware, SoC, reflection-hook, and Android 18 readiness diagnostics (`HW_PROBE`).
    pub async fn hw_probe(&self) -> Result<crate::helper::HwProbeReport, AdbError> {
        self.ensure_helper().await?;
        self.helper_hw_probe().await
    }

    /// Toggles physical display panel power (`on = false` turns off OLED panel with crash-proof restore).
    pub async fn set_display_power(&self, on: bool) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_set_display_power(on).await
    }

    /// Resets Android display sleep timer via `IPowerManager.userActivity` (`KEEP_ACTIVE`).
    pub async fn keep_active(&self, display_id: Option<u32>) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_keep_active(display_id).await
    }

    /// Probes `/dev/uhid` availability and active virtual HID device count.
    pub async fn uhid_probe(&self) -> Result<(bool, usize), AdbError> {
        self.ensure_helper().await?;
        self.helper_uhid_probe().await
    }

    /// Opens a kernel `/dev/uhid` virtual USB HID device (touch, keyboard, mouse, or gamepad).
    pub async fn uhid_open(
        &self,
        id: u32,
        kind: crate::helper::UhidKind,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_uhid_open(id, kind, display_id).await
    }

    /// Emits a normalized (`0..=32767`) multi-touch tap via an open `/dev/uhid` digitizer.
    pub async fn uhid_touch_tap(
        &self,
        id: u32,
        norm_x: u16,
        norm_y: u16,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        self.helper_uhid_touch_tap(id, norm_x, norm_y, duration_ms)
            .await
    }

    /// Sends a USB Boot Keyboard press+release pair via `/dev/uhid`.
    pub async fn uhid_key(
        &self,
        id: u32,
        hid_usage: u8,
        modifiers: u8,
    ) -> Result<(), AdbError> {
        self.helper_uhid_key(id, hid_usage, modifiers).await
    }

    /// Reads the latest keyboard LED bitmask (`UHID_OUTPUT`).
    pub async fn uhid_leds(&self, id: u32) -> Result<u8, AdbError> {
        self.helper_uhid_leds(id).await
    }

    /// Closes an open `/dev/uhid` virtual device.
    pub async fn uhid_close(&self, id: u32) -> Result<(), AdbError> {
        self.helper_uhid_close(id).await
    }

    /// Injects a Chrome API 23+ `ACTION_BUTTON_PRESS`/`RELEASE` mouse click.
    pub async fn mouse_click(
        &self,
        x: i32,
        y: i32,
        button: u32,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_mouse_click(x, y, button, display_id).await
    }

    /// Launches an app directly in-process via `IActivityManager.startActivityAsUser` (`START_APP`).
    pub async fn start_app_fast(
        &self,
        package: &str,
        activity: Option<&str>,
        display_id: Option<u32>,
    ) -> Result<i32, AdbError> {
        self.ensure_helper().await?;
        self.helper_start_app(package, activity, display_id).await
    }

    /// Starts `AudioPolicy` playback capture with optional `render=true` speaker passthrough.
    pub async fn start_audio_capture_with_render(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
        render: bool,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_audio_capture_start_ex(usage, sample_rate, channels, uid, max_secs, render)
            .await
    }

    /// Starts compressed (`Opus`/`AAC` -> `PMA2`) or raw (`PCM` -> `PMA1`) audio capture.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_audio_capture_encoded(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
        render: bool,
        codec: crate::helper::AudioStreamCodec,
        bitrate_bps: u32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_audio_capture_encoded(
            usage,
            sample_rate,
            channels,
            uid,
            max_secs,
            render,
            codec,
            bitrate_bps,
        )
        .await
    }

    /// Triggers `MediaScannerConnection.scanFile` on the device after pushing media files.
    pub async fn scan_file(&self, remote_path: &str) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_scan_file(remote_path).await
    }

    /// Lists Camera2 devices on the Android device (`CAMERA_LIST`).
    pub async fn camera_list(&self) -> Result<Vec<crate::helper::CameraInfo>, AdbError> {
        self.ensure_helper().await?;
        self.helper_camera_list().await
    }

    /// Starts zero-copy Camera2 hardware video streaming over `localabstract:papz_mobile_video`.
    #[allow(clippy::too_many_arguments)]
    pub async fn camera_start(
        &self,
        selector: &str,
        max_width: u32,
        max_fps: u32,
        bitrate_bps: u32,
        codec: papz_mobile_core::VideoCodec,
        torch: bool,
        zoom: f32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_camera_start(selector, max_width, max_fps, bitrate_bps, codec, torch, zoom)
            .await
    }

    /// Toggles camera flash torch on/off (`CAMERA_TORCH`).
    pub async fn camera_torch(&self, on: bool) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_camera_torch(on).await
    }

    /// Adjusts Camera2 zoom ratio while streaming (`CAMERA_ZOOM`).
    pub async fn camera_zoom(&self, zoom: f32) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_camera_zoom(zoom).await
    }

    /// Stops active Camera2 streaming (`CAMERA_STOP`).
    pub async fn camera_stop(&self) -> Result<(), AdbError> {
        self.helper_camera_stop().await
    }

    /// Pure-Rust USB-to-Wi-Fi ADB auto-handoff (`--tcpip`):
    /// 1. Resolves the device's Wi-Fi IPv4 via `ip route` (falling back to `ip -4 addr show wlan0`);
    /// 2. Sends native ADB `tcpip:<port>` over smart-socket (no `adb` subprocess);
    /// 3. Waits for `adbd` TCP listener restart and sends `host:connect:<ip>:<port>`.
    /// Returns the connected `<ip>:<port>` endpoint.
    pub async fn enable_tcpip_handoff(&self, port: u16) -> Result<String, AdbError> {
        let port = if port == 0 { 5555 } else { port };
        let route_out = self.exec_text("ip route").await.unwrap_or_default();
        let ip = parse_wifi_ipv4_from_route(&route_out).or({
            // If already connected via IP:port, reuse its host IP.
            self.serial()
                .rsplit_once(':')
                .map(|(h, _)| h)
                .filter(|h| h.parse::<std::net::Ipv4Addr>().is_ok())
                .map(ToString::to_string)
        });
        let ip = match ip {
            Some(found) => found,
            None => {
                let addr_out = self
                    .exec_text("ip -4 addr show wlan0")
                    .await
                    .unwrap_or_default();
                parse_wifi_ipv4_from_addr(&addr_out).ok_or_else(|| {
                    AdbError::ProtocolFail(
                        "could not resolve device Wi-Fi IPv4 address from `ip route` or `wlan0`"
                            .to_string(),
                    )
                })?
            }
        };

        // Switch device adbd into TCP mode on `port`.
        let _ = self
            .wire()
            .device_service_string(self.serial(), &format!("tcpip:{port}"))
            .await?;

        // Give adbd a short window to rebind to TCP before connecting.
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
        let endpoint = format!("{ip}:{port}");
        let mut last_err = None;
        for attempt in 0..4 {
            match self
                .wire()
                .host_query(&format!("host:connect:{endpoint}"))
                .await
            {
                Ok(reply) => {
                    let lower = reply.to_ascii_lowercase();
                    if lower.contains("connected") || lower.contains("already connected") {
                        return Ok(endpoint);
                    }
                    last_err = Some(AdbError::ProtocolFail(reply));
                }
                Err(e) => last_err = Some(e),
            }
            if attempt < 3 {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
        Err(last_err.unwrap_or_else(|| {
            AdbError::ProtocolFail(format!("failed to connect to {endpoint} after tcpip:{port}"))
        }))
    }

    /// Stops the active hardware `MediaCodec` H.264 video stream and releases its mirror display.
    pub async fn stop_video_stream(&self) -> Result<(), AdbError> {
        self.helper_video_stop().await
    }

    /// Opens a persistent raw ADB smart-socket stream to `localabstract:papz_mobile_video`.
    pub async fn connect_video_stream(&self) -> Result<TcpStream, AdbError> {
        self.helper_connect_video_stream().await
    }

    // -------------------------------------------------------------------------
    // Sprint C: Full-Duplex AudioPolicy Capture/Injection & Package UID Lookup
    // -------------------------------------------------------------------------

    /// Starts `AudioPolicy` playback capture (`MIX_ROLE_PLAYERS`) on `localabstract:papz_mobile_audio`.
    pub async fn start_audio_capture(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_audio_capture_start(usage, sample_rate, channels, uid, max_secs)
            .await
    }

    /// Starts `AudioPolicy` software mic injection (`MIX_ROLE_INJECTOR`) on `localabstract:papz_mobile_audio`.
    pub async fn start_audio_inject(
        &self,
        preset: AudioCapturePreset,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_audio_inject_start(preset, sample_rate, channels, uid, max_secs)
            .await
    }

    /// Starts unified full-duplex `AudioPolicy` (`MIX_ROLE_PLAYERS` + `MIX_ROLE_INJECTOR`) on
    /// `localabstract:papz_mobile_audio`.
    pub async fn start_audio_duplex(
        &self,
        usage: AudioUsage,
        preset: AudioCapturePreset,
        sample_rate: u32,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.ensure_helper().await?;
        self.helper_audio_duplex_start(usage, preset, sample_rate, uid, max_secs)
            .await
    }

    /// Immediately stops any active `AudioPolicy` session and restores mic/speaker routing.
    pub async fn stop_audio(&self) -> Result<(), AdbError> {
        self.helper_audio_stop().await
    }

    /// Queries the active `AudioBridge` status line (`OK active=<mode> sample_rate=<r> channels=<c>`).
    pub async fn audio_status(&self) -> Result<String, AdbError> {
        self.ensure_helper().await?;
        self.helper_audio_status().await
    }

    /// Opens a persistent raw ADB smart-socket stream to `localabstract:papz_mobile_audio`.
    pub async fn connect_audio_stream(&self) -> Result<TcpStream, AdbError> {
        self.helper_connect_audio_stream().await
    }

    /// Resolves the numeric Android UID for `package` via warm helper `PKG_UID` (<2 ms),
    /// falling back to `dumpsys package <pkg>`.
    pub async fn resolve_package_uid(&self, package: &str) -> Result<Option<u32>, AdbError> {
        validate_android_ident(package)?;
        if self.ensure_helper().await.is_ok() {
            if let Ok(uid) = self.helper_pkg_uid(package).await {
                return Ok(Some(uid));
            }
        }
        let out = self.exec_text(&format!("dumpsys package {package}")).await?;
        Ok(parse_package_uid(&out))
    }

    // -------------------------------------------------------------------------
    // Native Voice Wave 1: Built-In Android On-Device TTS & STT (v0.5.0)
    // -------------------------------------------------------------------------

    /// Lists offline Android on-device TTS voices, optionally filtered by locale prefix.
    pub async fn list_native_tts_voices(
        &self,
        lang: Option<&str>,
    ) -> Result<NativeTtsCatalog, AdbError> {
        self.ensure_helper().await?;
        self.helper_tts_voices(lang).await
    }

    /// Synthesizes UTF-8 text to WAV bytes using the device's built-in offline TTS engine.
    pub async fn native_tts_synthesize_wav(
        &self,
        text: &str,
        lang: Option<&str>,
        voice: Option<&str>,
        rate: f32,
        pitch: f32,
    ) -> Result<NativeTtsAudio, AdbError> {
        self.ensure_helper().await?;
        self.helper_tts_synth_wav(text, lang, voice, rate, pitch)
            .await
    }

    /// Queries the device's built-in on-device speech recognition engine and installed languages.
    pub async fn native_stt_info(&self) -> Result<NativeSttInfo, AdbError> {
        self.ensure_helper().await?;
        self.helper_stt_languages().await
    }

    /// Transcribes 16-bit LE mono PCM audio using the device's built-in on-device speech recognizer.
    pub async fn native_stt_transcribe_pcm(
        &self,
        pcm_s16le_mono: &[u8],
        sample_rate: u32,
        lang: Option<&str>,
    ) -> Result<NativeSttResult, AdbError> {
        self.ensure_helper().await?;
        self.helper_stt_transcribe_pcm(pcm_s16le_mono, sample_rate, lang)
            .await
    }
}

impl DeviceDriver for AndroidDevice {
    type Error = AdbError;

    fn platform(&self) -> Platform {
        Platform::Android
    }

    fn serial(&self) -> &str {
        AndroidDevice::serial(self)
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities {
            virtual_displays: true,
            video_stream: true,
            audio_inject: true,
            audio_capture: true,
            clipboard: true,
            file_transfer: true,
            telemetry: true,
            ios_native: false,
        }
    }

    async fn device_details(&self) -> Result<DeviceDetails, Self::Error> {
        let info = DeviceInfo {
            serial: self.serial.clone(),
            platform: Platform::Android,
            transport: classify_adb_transport(&self.serial),
            state: DeviceState::Online,
            model: None,
            product: None,
            device_name: None,
            transport_id: None,
        };
        self.probe_details(info).await
    }

    async fn capture_screenshot_png(
        &self,
        display_id: Option<u32>,
    ) -> Result<Vec<u8>, Self::Error> {
        if let Some(id) = display_id.filter(|&id| id > 0) {
            if self.ensure_helper().await.is_ok() {
                if let Ok(png) = self.helper_screencap_png_for_display(Some(id)).await {
                    return Ok(png);
                }
            }
            let bytes = self
                .wire
                .device_service_bytes(
                    &self.serial,
                    &format!("exec:screencap -d {id} -p"),
                    MAX_BINARY_PAYLOAD_BYTES,
                )
                .await?;
            if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Err(AdbError::MalformedResponse(format!(
                    "screencap -d {id} did not return a valid PNG"
                )));
            }
            return Ok(bytes);
        }
        self.screencap_png().await
    }

    async fn dump_ui_hierarchy(&self, display_id: Option<u32>) -> Result<String, Self::Error> {
        self.dump_ui_xml_for_display(display_id).await
    }

    async fn tap(&self, x: i32, y: i32, display_id: Option<u32>) -> Result<(), Self::Error> {
        match display_id {
            Some(id) => self.tap_on_display(x, y, id).await,
            None => AndroidDevice::tap(self, x, y).await,
        }
    }

    async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> Result<(), Self::Error> {
        match display_id {
            Some(id) => self.swipe_on_display(x1, y1, x2, y2, duration_ms, id).await,
            None => AndroidDevice::swipe(self, x1, y1, x2, y2, duration_ms).await,
        }
    }

    async fn input_text(&self, text: &str, display_id: Option<u32>) -> Result<(), Self::Error> {
        if let Some(id) = display_id {
            if text.is_empty() {
                return Ok(());
            }
            if self.ensure_helper().await.is_ok()
                && self
                    .helper_type_utf8_on_display(text, false, id)
                    .await
                    .is_ok()
            {
                return Ok(());
            }
            let escaped = escape_android_input_text(text);
            self.exec_text(&format!("input -d {id} text {escaped}"))
                .await?;
            return Ok(());
        }
        AndroidDevice::input_text(self, text).await
    }

    async fn press_key(&self, key: MobileKey, display_id: Option<u32>) -> Result<(), Self::Error> {
        match display_id {
            Some(id) => self.key_on_display(key, id).await,
            None => self.key_event(key).await,
        }
    }
}

impl VirtualDisplayExt for AndroidDevice {
    async fn create_virtual_display(
        &self,
        spec: &VirtualDisplaySpec,
    ) -> Result<u32, Self::Error> {
        AndroidDevice::create_virtual_display(self, spec).await
    }

    async fn destroy_virtual_display(&self, display_id: u32) -> Result<(), Self::Error> {
        AndroidDevice::destroy_virtual_display(self, display_id).await
    }
}

impl VideoStreamExt for AndroidDevice {
    async fn start_video_stream(
        &self,
        config: &VideoStreamConfig,
    ) -> Result<(), Self::Error> {
        AndroidDevice::start_video_stream(self, config).await
    }

    async fn stop_video_stream(&self, _display_id: Option<u32>) -> Result<(), Self::Error> {
        AndroidDevice::stop_video_stream(self).await
    }
}

/// Parses `host:devices-l` output lines into platform-agnostic `DeviceInfo` entries.
#[must_use]
pub fn parse_devices_long(raw: &str) -> Vec<DeviceInfo> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of devices") {
            continue;
        }
        let mut tokens = trimmed.split_whitespace();
        let Some(serial) = tokens.next() else {
            continue;
        };
        let state_str = tokens.next().unwrap_or("unknown");
        let state = match state_str {
            "device" => DeviceState::Online,
            "offline" => DeviceState::Offline,
            "unauthorized" => DeviceState::Unauthorized,
            "recovery" => DeviceState::Recovery,
            "sideload" => DeviceState::Sideload,
            _ => DeviceState::Unknown,
        };
        let mut model = None;
        let mut product = None;
        let mut device_name = None;
        let mut transport_id = None;
        for tok in tokens {
            if let Some(v) = tok.strip_prefix("model:") {
                model = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("product:") {
                product = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("device:") {
                device_name = Some(v.to_string());
            } else if let Some(v) = tok.strip_prefix("transport_id:") {
                transport_id = Some(v.to_string());
            }
        }
        let transport = classify_adb_transport(serial);
        out.push(DeviceInfo {
            serial: serial.to_string(),
            platform: Platform::Android,
            transport,
            state,
            model,
            product,
            device_name,
            transport_id,
        });
    }
    out
}

/// Extracts the preferred Wi-Fi IPv4 address from Android `ip route` output
/// (e.g. `192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.42`).
#[must_use]
pub fn parse_wifi_ipv4_from_route(output: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut dev_name = "";
        let mut src_ip = None;
        for pair in tokens.windows(2) {
            if pair[0] == "dev" {
                dev_name = pair[1];
            } else if pair[0] == "src" && pair[1].parse::<std::net::Ipv4Addr>().is_ok() {
                src_ip = Some(pair[1]);
            }
        }
        if let Some(ip) = src_ip {
            if ip.starts_with("127.") {
                continue;
            }
            if dev_name.starts_with("wlan") || dev_name.starts_with("wifi") {
                return Some(ip.to_string());
            }
            if fallback.is_none() {
                fallback = Some(ip.to_string());
            }
        }
    }
    fallback
}

/// Fallback parser extracting `inet <ipv4>/<prefix>` from `ip -4 addr show wlan0`.
#[must_use]
pub fn parse_wifi_ipv4_from_addr(output: &str) -> Option<String> {
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "inet" {
                let ip = pair[1].split('/').next().unwrap_or("");
                if !ip.starts_with("127.") && ip.parse::<std::net::Ipv4Addr>().is_ok() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

#[must_use]
pub fn classify_adb_transport(serial: &str) -> Transport {
    if serial.starts_with("emulator-") {
        Transport::Emulator
    } else if serial.contains(':') || serial.contains("_adb-tls-connect") {
        Transport::WirelessTcp
    } else if !serial.is_empty() {
        Transport::Usb
    } else {
        Transport::Unknown
    }
}

fn extract_hierarchy_xml(raw: &str) -> Option<String> {
    let start = raw
        .find("<?xml")
        .or_else(|| raw.find("<hierarchy"))?;
    let end = raw.rfind("</hierarchy>")? + "</hierarchy>".len();
    if end > start {
        Some(raw[start..end].to_string())
    } else {
        None
    }
}

fn parse_wm_size(raw: &str) -> Option<(u32, u32)> {
    // Prefer "Override size: WxH" if present, otherwise "Physical size: WxH".
    let mut best = None;
    for line in raw.lines() {
        if let Some((_, rhs)) = line.split_once(':') {
            let trimmed = rhs.trim();
            if let Some((w_s, h_s)) = trimmed.split_once('x') {
                if let (Ok(w), Ok(h)) = (w_s.trim().parse::<u32>(), h_s.trim().parse::<u32>()) {
                    best = Some((w, h));
                }
            }
        }
    }
    best
}

fn parse_wm_density(raw: &str) -> Option<u32> {
    let mut best = None;
    for line in raw.lines() {
        if let Some((_, rhs)) = line.split_once(':') {
            if let Ok(d) = rhs.trim().parse::<u32>() {
                best = Some(d);
            }
        }
    }
    best
}

/// Extracts `(package, activity)` from `dumpsys window` / `dumpsys activity` output.
pub fn parse_foreground_component(raw: &str) -> Option<(String, String)> {
    for line in raw.lines() {
        // Examples:
        //   mCurrentFocus=Window{a1b2c3 u0 com.gtfostudios.radio/com.gtfostudios.radio.MainActivity}
        //   topResumedActivity=ActivityRecord{... u0 com.gtfostudios.radio/.MainActivity t12}
        for tok in line.split(|c: char| c.is_whitespace() || c == '{' || c == '}' || c == ',') {
            if let Some((pkg, act)) = tok.split_once('/') {
                if pkg.contains('.')
                    && !pkg.starts_with("http")
                    && !act.is_empty()
                    && pkg
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
                {
                    return Some((pkg.to_string(), act.to_string()));
                }
            }
        }
    }
    None
}

pub(crate) fn validate_android_ident(pkg: &str) -> Result<(), AdbError> {
    if pkg.is_empty()
        || !pkg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
    {
        return Err(AdbError::ProtocolFail(format!(
            "invalid Android package name: {pkg:?}"
        )));
    }
    Ok(())
}

pub(crate) fn validate_android_component(comp: &str) -> Result<(), AdbError> {
    if comp.is_empty()
        || !comp
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '$')
    {
        return Err(AdbError::ProtocolFail(format!(
            "invalid Android activity name: {comp:?}"
        )));
    }
    Ok(())
}

fn validate_locale_tag(tag: &str) -> Result<(), AdbError> {
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ',')
    {
        return Err(AdbError::ProtocolFail(format!(
            "invalid BCP-47 locale tag: {tag:?}"
        )));
    }
    Ok(())
}

/// Parses `userId=<uid>` or `appId=<uid>` from `dumpsys package <pkg>` output.
#[must_use]
pub fn parse_package_uid(raw: &str) -> Option<u32> {
    let mut fallback_user_id = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Unable to find package") {
            return None;
        }
        for tok in trimmed.split_whitespace() {
            if let Some(rest) = tok.strip_prefix("appId=") {
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(uid) = digits.parse::<u32>() {
                    return Some(uid);
                }
            } else if fallback_user_id.is_none() {
                if let Some(rest) = tok.strip_prefix("userId=") {
                    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                    if let Ok(uid) = digits.parse::<u32>() {
                        fallback_user_id = Some(uid);
                    }
                }
            }
        }
    }
    fallback_user_id
}

/// Parses `pm list packages` output lines (`package:com.example.app`) into sorted unique package names.
#[must_use]
pub fn parse_package_list(raw: &str) -> Vec<String> {
    let mut pkgs: Vec<String> = raw
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("package:")?;
            // Handle `pm list packages -f` (`package:/path/base.apk=com.foo`) as well as plain output.
            let pkg = rest.rsplit_once('=').map_or(rest, |(_, p)| p).trim();
            if pkg.is_empty() {
                None
            } else {
                Some(pkg.to_string())
            }
        })
        .collect();
    pkgs.sort();
    pkgs.dedup();
    pkgs
}

/// Parses three `settings get global *_scale` lines into `AnimationScales` (defaulting `null` to `1.0`).
#[must_use]
pub fn parse_animation_scales(raw: &str) -> AnimationScales {
    let mut vals = raw.lines().map(|l| l.trim().parse::<f32>().ok().unwrap_or(1.0));
    AnimationScales {
        window: vals.next().unwrap_or(1.0),
        transition: vals.next().unwrap_or(1.0),
        animator: vals.next().unwrap_or(1.0),
    }
}

/// Parses `Total frames rendered: <N>` from `dumpsys gfxinfo <package>`.
#[must_use]
pub fn parse_gfxinfo_frame_count(raw: &str) -> Option<u64> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Total frames rendered:") {
            let num = rest.split_whitespace().next().unwrap_or("");
            if let Ok(count) = num.parse::<u64>() {
                return Some(count);
            }
        }
    }
    None
}

/// Parses active `NotificationRecord(...)` entries from `dumpsys notification --noredact`.
#[must_use]
pub fn parse_notifications_dumpsys(raw: &str, limit: usize) -> Vec<DeviceNotification> {
    if limit == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur_pkg: Option<String> = None;
    let mut cur_title = String::new();
    let mut cur_text = String::new();
    let mut cur_big_text = String::new();
    let mut cur_post_time: u64 = 0;

    let flush = |out: &mut Vec<DeviceNotification>,
                 cur_pkg: &mut Option<String>,
                 cur_title: &mut String,
                 cur_text: &mut String,
                 cur_big_text: &mut String,
                 cur_post_time: &mut u64| {
        if let Some(pkg) = cur_pkg.take() {
            let body = if !cur_big_text.is_empty() {
                std::mem::take(cur_big_text)
            } else {
                std::mem::take(cur_text)
            };
            let title = std::mem::take(cur_title);
            if !title.is_empty() || !body.is_empty() {
                let item = DeviceNotification {
                    package: pkg,
                    title,
                    text: body,
                    post_time: *cur_post_time,
                };
                if !out.contains(&item) {
                    out.push(item);
                }
            }
        }
        cur_title.clear();
        cur_text.clear();
        cur_big_text.clear();
        *cur_post_time = 0;
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        // Stop before historical/snoozed dumps so only currently active notifications are returned.
        if trimmed.starts_with("Historical Notifications:")
            || trimmed.starts_with("Snoozed notifications:")
            || trimmed.starts_with("Archive (")
        {
            break;
        }
        if trimmed.starts_with("NotificationRecord(") {
            flush(
                &mut out,
                &mut cur_pkg,
                &mut cur_title,
                &mut cur_text,
                &mut cur_big_text,
                &mut cur_post_time,
            );
            if out.len() >= limit {
                break;
            }
            cur_pkg = extract_notification_pkg(trimmed);
            continue;
        }
        if cur_pkg.is_none() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("postTime=") {
            if let Ok(ts) = rest.split_whitespace().next().unwrap_or("").parse::<u64>() {
                cur_post_time = ts;
            }
        } else if cur_post_time == 0 {
            if let Some(rest) = trimmed.strip_prefix("when=") {
                if let Ok(ts) = rest.split_whitespace().next().unwrap_or("").parse::<u64>() {
                    cur_post_time = ts;
                }
            }
        }
        if let Some(val) = extract_notification_extra(trimmed, "android.title=") {
            cur_title = val;
        } else if let Some(val) = extract_notification_extra(trimmed, "android.bigText=") {
            cur_big_text = val;
        } else if let Some(val) = extract_notification_extra(trimmed, "android.text=") {
            cur_text = val;
        }
    }

    if out.len() < limit {
        flush(
            &mut out,
            &mut cur_pkg,
            &mut cur_title,
            &mut cur_text,
            &mut cur_big_text,
            &mut cur_post_time,
        );
    }
    out.truncate(limit);
    out
}

fn extract_notification_pkg(header_line: &str) -> Option<String> {
    let idx = header_line.find("pkg=")?;
    let rest = &header_line[idx + 4..];
    let pkg = rest
        .split(|c: char| c.is_whitespace() || c == ':' || c == ')')
        .next()
        .unwrap_or("")
        .trim();
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.to_string())
    }
}

fn extract_notification_extra(line: &str, key: &str) -> Option<String> {
    let rhs = line.strip_prefix(key)?.trim();
    if rhs.is_empty() || rhs == "null" {
        return None;
    }
    // Android prints typed extras as `String (value)` or `SpannableString (value)` or `CharSequence (value)`.
    if let (Some(open), Some(close)) = (rhs.find('('), rhs.rfind(')')) {
        let prefix = rhs[..open].trim();
        if close > open
            && !prefix.is_empty()
            && prefix.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
        {
            let inner = rhs[open + 1..close].trim();
            if !inner.is_empty() && inner != "null" {
                return Some(inner.to_string());
            }
            return None;
        }
    }
    Some(rhs.to_string())
}

/// Metadata returned when launching a detached on-device `screenrecord` session.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StartedRecording {
    pub pid: u32,
    pub remote_path: String,
    pub max_duration_secs: u32,
    pub bit_rate_bps: u32,
}

fn format_screenrecord_size_flag(max_size: Option<&str>) -> String {
    match max_size {
        Some(sz) if !sz.is_empty() && sz.chars().all(|c| c.is_ascii_digit() || c == 'x') => {
            format!(" --size {sz}")
        }
        _ => String::new(),
    }
}

fn validate_recording_remote_path(remote_path: &str) -> Result<(), AdbError> {
    if !remote_path.starts_with("/data/local/tmp/papz-rec-")
        || !remote_path.ends_with(".mp4")
        || !remote_path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.'))
    {
        return Err(AdbError::MalformedResponse(format!(
            "refusing unsafe recording remote path: {remote_path:?}"
        )));
    }
    Ok(())
}

fn posix_single_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Escapes text for Android's `input text <str>` command (spaces become `%s`, shell metachars escaped).
#[must_use]
pub fn escape_android_input_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 2);
    for ch in text.chars() {
        match ch {
            ' ' => out.push_str("%s"),
            '\\' | '"' | '\'' | '(' | ')' | '&' | ';' | '<' | '>' | '|' | '$' | '`' | '*'
            | '?' | '[' | ']' | '{' | '}' | '!' | '~' | '#' => {
                out.push('\\');
                out.push(ch);
            }
            '\n' | '\r' | '\t' => out.push_str("%s"),
            other => out.push(other),
        }
    }
    out
}

/// Parses output of `reverse:list-forward` (`<serial> <remote> <local>` per line).
fn parse_reverse_list(raw: &str) -> Vec<ReverseTunnel> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            out.push(ReverseTunnel {
                remote: parts[1].to_string(),
                local: parts[2].to_string(),
            });
        }
    }
    out
}

/// Parses screen wake state from `dumpsys deviceidle get screen` (`true`/`false`) or
/// `dumpsys power` (`mWakefulness=...` / `Display Power: state=...`).
fn parse_screen_awake_output(raw: &str) -> Option<bool> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        return Some(true);
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Some(false);
    }
    let mut fallback_display: Option<bool> = None;
    for line in trimmed.lines() {
        let l = line.trim();
        if let Some(val) = l.strip_prefix("mWakefulness=") {
            let v = val.trim();
            if v.eq_ignore_ascii_case("awake") {
                return Some(true);
            }
            if v.eq_ignore_ascii_case("asleep")
                || v.eq_ignore_ascii_case("dozing")
                || v.eq_ignore_ascii_case("dreaming")
            {
                return Some(false);
            }
        }
        if let Some(idx) = l.find("Display Power: state=") {
            let state = l[idx + "Display Power: state=".len()..].trim();
            if state.eq_ignore_ascii_case("on") {
                fallback_display = Some(true);
            } else if state.eq_ignore_ascii_case("off") || state.eq_ignore_ascii_case("doze") {
                fallback_display = Some(false);
            }
        }
    }
    fallback_display
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parse_devices_long_classifies_usb_wireless_and_emulator() {
        let sample = "\
R5CW30ABCDE            device usb:1-2 product:panther model:Pixel_7 device:panther transport_id:1
192.168.1.50:41889    device product:husky model:Pixel_8_Pro device:husky transport_id:2
emulator-5554          offline transport_id:3
";
        let devs = parse_devices_long(sample);
        assert_eq!(devs.len(), 3);
        assert_eq!(devs[0].transport, Transport::Usb);
        assert_eq!(devs[0].state, DeviceState::Online);
        assert_eq!(devs[0].model.as_deref(), Some("Pixel_7"));
        assert_eq!(devs[1].transport, Transport::WirelessTcp);
        assert_eq!(devs[1].model.as_deref(), Some("Pixel_8_Pro"));
        assert_eq!(devs[2].transport, Transport::Emulator);
        assert_eq!(devs[2].state, DeviceState::Offline);
    }

    #[test]
    fn parse_wifi_ipv4_prefers_wlan_interface_and_skips_loopback() {
        let route = "\
default via 10.0.0.1 dev rmnet0 proto static\n\
127.0.0.0/8 dev lo scope link src 127.0.0.1\n\
10.20.30.0/24 dev wlan0 proto kernel scope link src 10.20.30.42\n";
        assert_eq!(
            parse_wifi_ipv4_from_route(route).as_deref(),
            Some("10.20.30.42")
        );
        let addr = "22: wlan0: <BROADCAST,UP>\n    inet 10.20.30.42/24 brd 10.20.30.255 scope global wlan0\n";
        assert_eq!(
            parse_wifi_ipv4_from_addr(addr).as_deref(),
            Some("10.20.30.42")
        );
    }

    #[test]
    fn parse_foreground_component_extracts_package_and_activity() {
        let sample =
            "  mCurrentFocus=Window{1a2b3c u0 com.gtfostudios.radio/com.gtfostudios.radio.MainActivity}\n";
        let (pkg, act) = parse_foreground_component(sample).expect("parsed component");
        assert_eq!(pkg, "com.gtfostudios.radio");
        assert_eq!(act, "com.gtfostudios.radio.MainActivity");
    }

    #[tokio::test]
    async fn wire_client_speaks_adb_version_and_devices_to_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut len_buf = [0u8; 4];
                sock.read_exact(&mut len_buf).await.expect("len");
                let len = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
                let mut cmd = vec![0u8; len];
                sock.read_exact(&mut cmd).await.expect("cmd");
                let cmd_str = std::str::from_utf8(&cmd).unwrap();
                match cmd_str {
                    "host:version" => {
                        sock.write_all(b"OKAY00040029").await.unwrap();
                    }
                    "host:devices-l" => {
                        let body = "192.168.1.50:5555 device model:Pixel_8 transport_id:7\n";
                        let reply = format!("OKAY{:04x}{body}", body.len());
                        sock.write_all(reply.as_bytes()).await.unwrap();
                    }
                    other => panic!("unexpected cmd: {other}"),
                }
            }
        });

        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            port,
            Duration::from_secs(2),
            Duration::from_secs(2),
            false,
        ));
        let ver = client.server_version().await.expect("version");
        assert_eq!(ver, 41);
        let devs = client.list_devices().await.expect("devices");
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].transport, Transport::WirelessTcp);
        assert_eq!(devs[0].model.as_deref(), Some("Pixel_8"));
        server.await.expect("server join");
    }

    #[test]
    fn parse_package_list_handles_plain_and_path_lines() {
        let raw = "\
package:com.gtfostudios.radio
package:com.example.app
package:/data/app/base.apk=com.example.other
package:com.gtfostudios.radio
";
        let pkgs = parse_package_list(raw);
        assert_eq!(
            pkgs,
            vec![
                "com.example.app",
                "com.example.other",
                "com.gtfostudios.radio"
            ]
        );
    }

    #[test]
    fn parse_gfxinfo_frame_count_extracts_total_frames() {
        let raw = "\
Applications Graphics Acceleration Info:
Uptime: 123456 Realtime: 123456

** Graphics info for pid 9412 [com.gtfostudios.app] **

Stats since: 88123456789ns
Total frames rendered: 428
Janky frames: 12 (2.80%)
50th percentile: 6ms
";
        assert_eq!(parse_gfxinfo_frame_count(raw), Some(428));
        assert_eq!(parse_gfxinfo_frame_count("No stats available"), None);
    }

    #[test]
    fn parse_notifications_dumpsys_extracts_active_records_and_stops_at_history() {
        let raw = "\
  Notification List:
    NotificationRecord(0x11aa22: pkg=com.example.auth user=UserHandle{0} id=1 tag=null key=0|com.example.auth|1|null|10200: Notification(channel=otp))
      uid=10200 userId=0
      postTime=1710000123456
      extras={
        android.title=String (Sign-in Code)
        android.text=String (Your code is 482910)
        android.bigText=String (Your one-time code is 482910. Valid for 5 min.)
      }
    NotificationRecord(0x33bb44: pkg=com.android.systemui user=UserHandle{0} id=2 tag=null)
      postTime=1710000123999
      extras={
        android.title=null
        android.text=null
      }
    NotificationRecord(0x55cc66: pkg=com.example.chat user=UserHandle{0} id=7 tag=dm)
      postTime=1710000125000
      extras={
        android.title=SpannableString (Alex)
        android.text=String (Meet at 3pm?)
      }
  Historical Notifications:
    NotificationRecord(0x99ff00: pkg=com.example.old user=UserHandle{0} id=9 tag=null)
      postTime=1700000000000
      extras={
        android.title=String (Old Alert)
        android.text=String (Should be ignored)
      }
";
        let notes = parse_notifications_dumpsys(raw, 10);
        assert_eq!(notes.len(), 2);
        assert_eq!(notes[0].package, "com.example.auth");
        assert_eq!(notes[0].title, "Sign-in Code");
        assert_eq!(
            notes[0].text,
            "Your one-time code is 482910. Valid for 5 min."
        );
        assert_eq!(notes[0].post_time, 1_710_000_123_456);
        assert_eq!(notes[1].package, "com.example.chat");
        assert_eq!(notes[1].title, "Alex");
        assert_eq!(notes[1].text, "Meet at 3pm?");

        let capped = parse_notifications_dumpsys(raw, 1);
        assert_eq!(capped.len(), 1);
    }

    #[test]
    fn parse_animation_scales_defaults_null_to_one() {
        let s = parse_animation_scales("0.0\nnull\n1.5\n");
        assert_eq!(s.window, 0.0);
        assert_eq!(s.transition, 1.0);
        assert_eq!(s.animator, 1.5);
    }

    #[test]
    fn parse_package_uid_handles_appid_userid_and_missing() {
        let android_17 = "\
Packages:
  Package [com.example.voice] (a1b2c3):
    appId=10342
    pkg=Package{12345 com.example.voice}
    userId=10342
    gids=[3003]
";
        assert_eq!(parse_package_uid(android_17), Some(10342));

        let android_11 = "\
Packages:
  Package [com.example.legacy] (d4e5f6):
    userId=10189 gids=[3003]
";
        assert_eq!(parse_package_uid(android_11), Some(10189));

        let shell_pkg = "\
Packages:
  Package [com.android.shell] (00ff):
    appId=2000
";
        assert_eq!(parse_package_uid(shell_pkg), Some(2000));

        assert_eq!(
            parse_package_uid("Unable to find package: com.does.not.exist\n"),
            None
        );
        assert_eq!(parse_package_uid("Packages:\n"), None);
    }

    #[test]
    fn screenrecord_helpers_validate_size_and_remote_path() {
        assert_eq!(
            format_screenrecord_size_flag(Some("720x1600")),
            " --size 720x1600"
        );
        assert_eq!(format_screenrecord_size_flag(Some("720x1600;rm -rf /")), "");
        assert_eq!(format_screenrecord_size_flag(None), "");

        assert!(validate_recording_remote_path("/data/local/tmp/papz-rec-123-abcd1234.mp4").is_ok());
        assert!(validate_recording_remote_path("/data/local/tmp/other.mp4").is_err());
        assert!(validate_recording_remote_path("/data/local/tmp/papz-rec-1;id.mp4").is_err());
    }

    #[test]
    fn parses_screen_awake_states() {
        assert_eq!(parse_screen_awake_output("true\n"), Some(true));
        assert_eq!(parse_screen_awake_output("false\n"), Some(false));
        assert_eq!(
            parse_screen_awake_output("  mWakefulness=Dozing\nmWakefulness=3\n"),
            Some(false)
        );
        assert_eq!(
            parse_screen_awake_output("  mWakefulness=Asleep\n"),
            Some(false)
        );
        assert_eq!(
            parse_screen_awake_output("  mWakefulness=Awake\nDisplay Power: state=ON\n"),
            Some(true)
        );
        assert_eq!(
            parse_screen_awake_output("Display Power: state=OFF\n"),
            Some(false)
        );
        assert_eq!(parse_screen_awake_output(""), None);
    }

    #[test]
    fn parses_reverse_tunnel_list() {
        let raw = "(reverse) tcp:8080 tcp:8080\n(reverse) tcp:5173 tcp:3000\n\n";
        let tunnels = parse_reverse_list(raw);
        assert_eq!(tunnels.len(), 2);
        assert_eq!(tunnels[0].remote, "tcp:8080");
        assert_eq!(tunnels[0].local, "tcp:8080");
        assert_eq!(tunnels[1].remote, "tcp:5173");
        assert_eq!(tunnels[1].local, "tcp:3000");
    }
}
