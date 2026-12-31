//! High-level Android device operations built on `AdbWire` (USB + Wireless ADB + Emulators).

use crate::wire::{resolve_adb_binary, AdbError, AdbWire, MAX_BINARY_PAYLOAD_BYTES};
use papz_mobile_core::{
    AdbConfig, DeviceDetails, DeviceInfo, DeviceState, MobileKey, Platform, Transport,
};
use std::path::Path;
use std::time::Duration;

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
        // 0. Fast path: stall-free UiAutomation tree via persistent `papz-helper.dex`.
        if self.ensure_helper().await.is_ok() {
            if let Ok(xml) = self.helper_ui_xml().await {
                return Ok(xml);
            }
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

    /// Probes Android OS version, API level, display geometry, DPI, and foreground app in one shell call.
    pub async fn probe_details(&self, info: DeviceInfo) -> Result<DeviceDetails, AdbError> {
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

    /// Queries physical screen `(width, height)` via `wm size`.
    pub async fn screen_size(&self) -> Result<(u32, u32), AdbError> {
        let out = self.exec_text("wm size").await?;
        parse_wm_size(&out).ok_or_else(|| {
            AdbError::MalformedResponse(format!("could not parse wm size: {:?}", out.trim()))
        })
    }

    /// Queries display density in DPI via `wm density`.
    pub async fn screen_density(&self) -> Result<u32, AdbError> {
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

    pub async fn key_event(&self, key: MobileKey) -> Result<(), AdbError> {
        let code = key.to_android_keycode();
        self.exec_text(&format!("input keyevent {code}")).await?;
        Ok(())
    }

    /// Types UTF-8 text into the focused field (uses fast `papz-helper` Unicode path with `input text` fallback).
    pub async fn input_text(&self, text: &str) -> Result<(), AdbError> {
        if text.is_empty() {
            return Ok(());
        }
        if self.ensure_helper().await.is_ok() && self.helper_type_utf8(text).await.is_ok() {
            return Ok(());
        }
        let escaped = escape_android_input_text(text);
        self.exec_text(&format!("input text {escaped}")).await?;
        Ok(())
    }

    /// Launches an app by package name (or explicit `package/activity`).
    pub async fn launch_app(
        &self,
        package: &str,
        activity: Option<&str>,
    ) -> Result<String, AdbError> {
        validate_android_ident(package)?;
        if let Some(act) = activity {
            validate_android_component(act)?;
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

    /// Force-stops an Android package (`am force-stop <package>`).
    pub async fn stop_app(&self, package: &str) -> Result<(), AdbError> {
        validate_android_ident(package)?;
        self.exec_text(&format!("am force-stop {package}")).await?;
        Ok(())
    }

    /// Pushes a local APK over pure-Rust `sync:SEND` and installs it via `pm install -r -t`.
    pub async fn install_apk(&self, local_apk: &Path, grant_permissions: bool) -> Result<String, AdbError> {
        let filename = local_apk
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| n.ends_with(".apk"))
            .ok_or_else(|| AdbError::LocalFile("expected a .apk file path".to_string()))?;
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

        // 1. Transfer APK via native ADB sync:SEND (0o644).
        let _bytes = self
            .wire
            .sync_push_file(&self.serial, local_apk, &remote, 0o100644)
            .await?;

        // 2. Install via PackageManager and always remove the temporary APK.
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
        let remote = format!("/data/local/tmp/papz-rec-{}.mp4", std::process::id());
        let size_flag = match max_size {
            Some(sz)
                if sz
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == 'x') =>
            {
                format!(" --size {sz}")
            }
            _ => String::new(),
        };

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

fn validate_android_ident(pkg: &str) -> Result<(), AdbError> {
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

fn validate_android_component(comp: &str) -> Result<(), AdbError> {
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
}
