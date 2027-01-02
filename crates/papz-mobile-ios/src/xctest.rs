//! Thin clean-room HTTP/1.1 client for the Papz Swift XCTest companion runner
//! (`ios/PapzIosRunner/`) and iOS accessibility JSON -> `papz_mobile_core::UiSnapshot` converter.
//!
//! Speaks pure-Rust HTTP/1.1 over either local loopback TCP (`127.0.0.1:<port>`, default `8468`)
//! or a USB-forwarded `usbmuxd` stream, with zero external HTTP client crates.

use crate::error::IosError;
use crate::usbmux;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use papz_mobile_core::{
    redact_secrets, scrub_untrusted_text, CoordUnit, DeviceOrientation, MobileKey, Platform, Rect,
    TelemetrySummary, UiNode, UiSnapshot,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Default HTTP port exposed by `PapzIosRunner`.
pub const DEFAULT_RUNNER_PORT: u16 = 8468;
/// Maximum HTTP response payload accepted from `PapzIosRunner` (16 MiB for PNGs / WAV audio).
const MAX_RUNNER_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Transport used by [`PapzIosRunnerClient`] to reach `ios/PapzIosRunner/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerTransport {
    /// Local TCP connection (Simulator loopback or externally forwarded port).
    Tcp { host: String, port: u16 },
    /// Direct USB port-forwarding over `usbmuxd` to a physical iOS device.
    Usbmux { device_id: u32, port: u16 },
}

/// Response from `GET /health` on `PapzIosRunner`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunnerHealth {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orientation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_factor: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware_hevc_encode: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_tier: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

/// Optimized on-device iOS screenshot reply from `GET /screenshot?max_dim=...&format=...&if_hash=...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IosOptimizedShot {
    /// Device pixel hash matched `if_hash` (`HTTP 304 Not Modified`, zero bytes transferred).
    Unchanged { hash: String },
    /// Fresh image bytes (JPEG/HEIC/PNG) with optional on-device hash and dimensions.
    Image {
        bytes: Vec<u8>,
        content_type: String,
        hash: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
    },
}

/// Optional query parameters for `GET /snapshot` on `PapzIosRunner`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotRequestOptions {
    /// Explicit iOS bundle identifier to inspect (e.g. `com.apple.mobilesafari`).
    pub bundle_id: Option<String>,
    /// Maximum accessibility tree depth to serialize (recommended `24` on 2 GiB A10 iPads).
    pub max_depth: Option<u16>,
    /// Maximum accessibility nodes to serialize (recommended `350` on 2 GiB A10 iPads).
    pub max_nodes: Option<usize>,
}

/// System alert action dispatched via `POST /alert`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertAction {
    Accept,
    Dismiss,
    TapButton,
}

/// Result returned by `POST /alert`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertResponse {
    #[serde(default)]
    pub handled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
}

/// Request payload for `POST /voice/tts` (`AVSpeechSynthesizer.write` offline WAV synthesis).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosVoiceTtsRequest {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate: Option<f32>,
}

/// Decoded response from `POST /voice/tts`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IosVoiceTtsResponse {
    pub wav_bytes: Vec<u8>,
    pub sample_rate: u32,
    pub duration_ms: u64,
    pub engine: String,
}

#[derive(Debug, Deserialize)]
struct RawVoiceTtsResponse {
    wav_base64: String,
    #[serde(default = "default_sample_rate")]
    sample_rate: u32,
    #[serde(default)]
    duration_ms: u64,
    #[serde(default)]
    engine: String,
}

fn default_sample_rate() -> u32 {
    22_050
}

/// Request payload for `POST /voice/stt` (`SpeechAnalyzer` iOS 26+ / on-device `SFSpeechRecognizer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosVoiceSttRequest {
    pub wav_bytes: Vec<u8>,
    pub locale: Option<String>,
}

/// Response from `POST /voice/stt`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct IosVoiceSttResponse {
    pub transcript: String,
    #[serde(default)]
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
}

/// Async client communicating with `ios/PapzIosRunner/`.
#[derive(Debug, Clone)]
pub struct PapzIosRunnerClient {
    transport: RunnerTransport,
    io_timeout: Duration,
}

impl PapzIosRunnerClient {
    /// Connects to a runner listening on `127.0.0.1:<port>`.
    #[must_use]
    pub fn new_local(port: u16) -> Self {
        Self::new_tcp("127.0.0.1", port)
    }

    /// Connects to a runner listening on an explicit TCP `host:port` (e.g., loopback or
    /// Windows Desktop <-> WSL2 forwarded endpoint).
    #[must_use]
    pub fn new_tcp(host: impl Into<String>, port: u16) -> Self {
        Self {
            transport: RunnerTransport::Tcp {
                host: host.into(),
                port,
            },
            io_timeout: Duration::from_secs(10),
        }
    }

    /// Connects to a runner listening on the default local port (`127.0.0.1:8468`).
    #[must_use]
    pub fn default_local() -> Self {
        Self::new_local(DEFAULT_RUNNER_PORT)
    }

    /// Connects to a runner on a USB-attached iOS device via `usbmuxd` port forwarding.
    #[must_use]
    pub fn new_usb(device_id: u32, port: u16) -> Self {
        Self {
            transport: RunnerTransport::Usbmux { device_id, port },
            io_timeout: Duration::from_secs(10),
        }
    }

    /// Overrides the per-request I/O timeout.
    #[must_use]
    pub fn with_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Returns the configured transport.
    #[must_use]
    pub fn transport(&self) -> &RunnerTransport {
        &self.transport
    }

    /// Probes `GET /health`.
    pub async fn health(&self) -> Result<RunnerHealth, IosError> {
        let body = self.request_ok_bytes("GET", "/health", None).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Fetches the raw iOS accessibility tree JSON from `GET /snapshot`.
    pub async fn snapshot_raw(&self) -> Result<String, IosError> {
        self.snapshot_raw_with_options(&SnapshotRequestOptions::default())
            .await
    }

    /// Fetches the raw iOS accessibility tree JSON from `GET /snapshot` with optional target
    /// bundle ID and depth/node bounds (useful for memory-constrained A10 iPads).
    pub async fn snapshot_raw_with_options(
        &self,
        opts: &SnapshotRequestOptions,
    ) -> Result<String, IosError> {
        let mut params = Vec::new();
        if let Some(bundle_id) = opts.bundle_id.as_deref().filter(|s| !s.trim().is_empty()) {
            params.push(format!("bundle_id={}", percent_encode_query(bundle_id.trim())));
        }
        if let Some(max_depth) = opts.max_depth {
            params.push(format!("max_depth={max_depth}"));
        }
        if let Some(max_nodes) = opts.max_nodes {
            params.push(format!("max_nodes={max_nodes}"));
        }
        let path = if params.is_empty() {
            "/snapshot".to_string()
        } else {
            format!("/snapshot?{}", params.join("&"))
        };
        let body = self.request_ok_bytes("GET", &path, None).await?;
        String::from_utf8(body)
            .map_err(|e| IosError::Protocol(format!("runner /snapshot is not valid UTF-8: {e}")))
    }

    /// Fetches `GET /snapshot` and parses it into a normalized [`UiSnapshot`].
    pub async fn snapshot(&self, scale_factor: f32) -> Result<UiSnapshot, IosError> {
        self.snapshot_with_options(scale_factor, &SnapshotRequestOptions::default())
            .await
    }

    /// Fetches `GET /snapshot` with explicit options and parses it into a normalized [`UiSnapshot`].
    pub async fn snapshot_with_options(
        &self,
        scale_factor: f32,
        opts: &SnapshotRequestOptions,
    ) -> Result<UiSnapshot, IosError> {
        let raw = self.snapshot_raw_with_options(opts).await?;
        parse_ios_ax_tree_json(&raw, scale_factor)
    }

    /// Captures a PNG screenshot from `GET /screenshot`.
    ///
    /// Supports both direct `image/png` binary responses and JSON `{ "png_base64": "..." }`.
    pub async fn screenshot_png(&self) -> Result<Vec<u8>, IosError> {
        let body = self.request_ok_bytes("GET", "/screenshot", None).await?;
        if body.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Ok(body);
        }
        #[derive(Deserialize)]
        struct JsonShot {
            png_base64: String,
        }
        let parsed: JsonShot = serde_json::from_slice(&body)?;
        let decoded = BASE64_STANDARD
            .decode(parsed.png_base64.trim().as_bytes())
            .map_err(|e| IosError::Protocol(format!("invalid png_base64 from runner: {e}")))?;
        if !decoded.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(IosError::Protocol(
                "runner /screenshot did not return a valid PNG".to_string(),
            ));
        }
        Ok(decoded)
    }

    /// Captures an on-device downscaled/compressed screenshot (`GET /screenshot?max_dim=...`)
    /// with optional `if_hash` `HTTP 304 Not Modified` zero-byte short-circuiting.
    ///
    /// Gracefully accepts legacy full-resolution `image/png` responses from older `.ipa` runners
    /// that ignore query parameters.
    pub async fn screenshot_optimized(
        &self,
        max_dim: u32,
        format: &str,
        quality: u8,
        if_hash: Option<&str>,
    ) -> Result<IosOptimizedShot, IosError> {
        let mut params = Vec::with_capacity(4);
        if max_dim > 0 {
            params.push(format!("max_dim={max_dim}"));
        }
        let fmt = format.trim().to_ascii_lowercase();
        if !fmt.is_empty() {
            params.push(format!("format={}", percent_encode_query(&fmt)));
        }
        params.push(format!("quality={}", quality.clamp(40, 100)));
        if let Some(h) = if_hash.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("if_hash={}", percent_encode_query(h)));
        }
        let path = format!("/screenshot?{}", params.join("&"));
        let (status, headers, body) = self.request_raw("GET", &path, None).await?;
        if status == 304 {
            let hash = header_value(&headers, "x-papz-frame-hash")
                .map(ToString::to_string)
                .or_else(|| if_hash.map(ToString::to_string))
                .unwrap_or_default();
            return Ok(IosOptimizedShot::Unchanged { hash });
        }
        if !(200..300).contains(&status) {
            return Err(IosError::RunnerHttp {
                status,
                body: String::from_utf8_lossy(&body).trim().to_string(),
            });
        }
        let content_type = header_value(&headers, "content-type")
            .unwrap_or("application/octet-stream")
            .split(';')
            .next()
            .unwrap_or("application/octet-stream")
            .trim()
            .to_ascii_lowercase();
        let hash = header_value(&headers, "x-papz-frame-hash").map(ToString::to_string);
        let width = header_value(&headers, "x-papz-width").and_then(|s| s.parse::<u32>().ok());
        let height = header_value(&headers, "x-papz-height").and_then(|s| s.parse::<u32>().ok());

        // Handle JSON `{ "png_base64": "..." }` fallback if an older runner emits JSON.
        if body.starts_with(b"{") {
            #[derive(Deserialize)]
            struct JsonShot {
                png_base64: String,
            }
            let parsed: JsonShot = serde_json::from_slice(&body)?;
            let decoded = BASE64_STANDARD
                .decode(parsed.png_base64.trim().as_bytes())
                .map_err(|e| IosError::Protocol(format!("invalid png_base64 from runner: {e}")))?;
            return Ok(IosOptimizedShot::Image {
                bytes: decoded,
                content_type: "image/png".to_string(),
                hash,
                width,
                height,
            });
        }

        let resolved_ct = if body.starts_with(b"\x89PNG\r\n\x1a\n") {
            "image/png".to_string()
        } else if body.starts_with(b"\xff\xd8\xff") {
            "image/jpeg".to_string()
        } else {
            content_type
        };

        Ok(IosOptimizedShot::Image {
            bytes: body,
            content_type: resolved_ct,
            hash,
            width,
            height,
        })
    }

    /// Dispatches a tap at logical point `(x, y)` via `POST /tap`.
    pub async fn tap(&self, x: f32, y: f32) -> Result<(), IosError> {
        let payload = serde_json::json!({ "x": x, "y": y });
        let _ = self.request_ok_bytes("POST", "/tap", Some(&payload)).await?;
        Ok(())
    }

    /// Dispatches a double-tap at logical point `(x, y)` via `POST /double_tap`
    /// (falling back to two quick `/tap` calls if an older runner returns HTTP 404).
    pub async fn double_tap(&self, x: f32, y: f32) -> Result<(), IosError> {
        let payload = serde_json::json!({ "x": x, "y": y });
        match self
            .request_ok_bytes("POST", "/double_tap", Some(&payload))
            .await
        {
            Ok(_) => Ok(()),
            Err(IosError::RunnerHttp { status: 404, .. }) => {
                self.tap(x, y).await?;
                tokio::time::sleep(Duration::from_millis(60)).await;
                self.tap(x, y).await
            }
            Err(err) => Err(err),
        }
    }

    /// Dispatches a long-press at logical point `(x, y)` for `duration_ms` via `POST /long_press`
    /// (falling back to an in-place `/swipe` if an older runner returns HTTP 404).
    pub async fn long_press(&self, x: f32, y: f32, duration_ms: u32) -> Result<(), IosError> {
        let hold = duration_ms.clamp(250, 5_000);
        let payload = serde_json::json!({ "x": x, "y": y, "duration_ms": hold });
        match self
            .request_ok_bytes("POST", "/long_press", Some(&payload))
            .await
        {
            Ok(_) => Ok(()),
            Err(IosError::RunnerHttp { status: 404, .. }) => self.swipe(x, y, x, y, hold).await,
            Err(err) => Err(err),
        }
    }

    /// Dispatches a press-and-drag gesture between two logical points via `POST /drag`
    /// (falling back to `/swipe` if an older runner returns HTTP 404).
    pub async fn drag(
        &self,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        duration_ms: u32,
    ) -> Result<(), IosError> {
        let payload = serde_json::json!({
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "duration_ms": duration_ms,
        });
        match self.request_ok_bytes("POST", "/drag", Some(&payload)).await {
            Ok(_) => Ok(()),
            Err(IosError::RunnerHttp { status: 404, .. }) => {
                self.swipe(x1, y1, x2, y2, duration_ms).await
            }
            Err(err) => Err(err),
        }
    }

    /// Dispatches a 2-finger pinch/zoom via `POST /pinch`.
    pub async fn pinch(&self, cx: f32, cy: f32, scale: f32, velocity: f32) -> Result<(), IosError> {
        let payload = serde_json::json!({
            "x": cx,
            "y": cy,
            "scale": scale,
            "velocity": velocity,
        });
        let _ = self
            .request_ok_bytes("POST", "/pinch", Some(&payload))
            .await?;
        Ok(())
    }

    /// Dispatches a swipe between two logical points via `POST /swipe`.
    pub async fn swipe(
        &self,
        x1: f32,
        y1: f32,
        x2: f32,
        y2: f32,
        duration_ms: u32,
    ) -> Result<(), IosError> {
        let payload = serde_json::json!({
            "x1": x1,
            "y1": y1,
            "x2": x2,
            "y2": y2,
            "duration_ms": duration_ms,
        });
        let _ = self
            .request_ok_bytes("POST", "/swipe", Some(&payload))
            .await?;
        Ok(())
    }

    /// Types UTF-8 text into the focused element via `POST /type`.
    pub async fn type_text(&self, text: &str) -> Result<(), IosError> {
        self.type_text_ex(text, false).await
    }

    /// Types UTF-8 text into the focused element via `POST /type`, optionally clearing existing text.
    pub async fn type_text_ex(&self, text: &str, clear: bool) -> Result<(), IosError> {
        let payload = serde_json::json!({ "text": text, "clear": clear });
        let _ = self
            .request_ok_bytes("POST", "/type", Some(&payload))
            .await?;
        Ok(())
    }

    /// Dismisses the on-screen software keyboard via `POST /hide_keyboard`.
    pub async fn hide_keyboard(&self) -> Result<(), IosError> {
        let _ = self.request_ok_bytes("POST", "/hide_keyboard", None).await?;
        Ok(())
    }

    /// Activates or launches an iOS app by `bundle_id` via `POST /app/launch`.
    pub async fn launch_app(&self, bundle_id: &str) -> Result<(), IosError> {
        let payload = serde_json::json!({ "bundle_id": bundle_id });
        let _ = self
            .request_ok_bytes("POST", "/app/launch", Some(&payload))
            .await?;
        Ok(())
    }

    /// Terminates an iOS app by `bundle_id` via `POST /app/terminate`.
    pub async fn terminate_app(&self, bundle_id: &str) -> Result<(), IosError> {
        let payload = serde_json::json!({ "bundle_id": bundle_id });
        let _ = self
            .request_ok_bytes("POST", "/app/terminate", Some(&payload))
            .await?;
        Ok(())
    }

    /// Opens a deep link or URL via `POST /app/open_url`.
    pub async fn open_url(&self, url: &str) -> Result<(), IosError> {
        let payload = serde_json::json!({ "url": url });
        let _ = self
            .request_ok_bytes("POST", "/app/open_url", Some(&payload))
            .await?;
        Ok(())
    }

    /// Dispatches a hardware or navigation key event via `POST /key`.
    pub async fn press_key(&self, key: MobileKey) -> Result<(), IosError> {
        let key_name = match key {
            MobileKey::Home => "home",
            MobileKey::Back => "back",
            MobileKey::Enter => "enter",
            MobileKey::Delete => "delete",
            MobileKey::Tab => "tab",
            MobileKey::Escape => "escape",
            MobileKey::VolumeUp => "volume_up",
            MobileKey::VolumeDown => "volume_down",
            MobileKey::Power | MobileKey::Sleep => "lock",
            MobileKey::Wakeup => "wake",
            MobileKey::Recents => "app_switcher",
            MobileKey::DpadUp => "up",
            MobileKey::DpadDown => "down",
            MobileKey::DpadLeft => "left",
            MobileKey::DpadRight => "right",
            MobileKey::DpadCenter => "enter",
            MobileKey::Raw(_) => "raw",
        };
        let payload = match key {
            MobileKey::Raw(code) => serde_json::json!({ "key": key_name, "raw_code": code }),
            _ => serde_json::json!({ "key": key_name }),
        };
        let _ = self
            .request_ok_bytes("POST", "/key", Some(&payload))
            .await?;
        Ok(())
    }

    /// Accepts, dismisses, or taps a specific button on an active iOS system alert (`POST /alert`).
    pub async fn handle_alert(
        &self,
        action: AlertAction,
        button_label: Option<&str>,
    ) -> Result<AlertResponse, IosError> {
        let payload = serde_json::json!({
            "action": action,
            "button_label": button_label,
        });
        let body = self
            .request_ok_bytes("POST", "/alert", Some(&payload))
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Reads clipboard text via `GET /clipboard`.
    pub async fn get_clipboard(&self) -> Result<String, IosError> {
        #[derive(Deserialize)]
        struct ClipResp {
            #[serde(default)]
            text: String,
        }
        let body = self.request_ok_bytes("GET", "/clipboard", None).await?;
        let parsed: ClipResp = serde_json::from_slice(&body)?;
        Ok(parsed.text)
    }

    /// Writes clipboard text via `POST /clipboard`.
    pub async fn set_clipboard(&self, text: &str) -> Result<(), IosError> {
        let payload = serde_json::json!({ "text": text });
        let _ = self
            .request_ok_bytes("POST", "/clipboard", Some(&payload))
            .await?;
        Ok(())
    }

    /// Sets device orientation via `POST /orientation`.
    pub async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<(), IosError> {
        let payload = serde_json::json!({ "orientation": orientation });
        let _ = self
            .request_ok_bytes("POST", "/orientation", Some(&payload))
            .await?;
        Ok(())
    }

    /// Queries optional runtime telemetry from `GET /telemetry`.
    pub async fn telemetry(&self, package: Option<&str>) -> Result<TelemetrySummary, IosError> {
        let path = match package {
            Some(pkg) if !pkg.is_empty() => {
                format!("/telemetry?bundle_id={}", percent_encode_query(pkg))
            }
            _ => "/telemetry".to_string(),
        };
        let body = self.request_ok_bytes("GET", &path, None).await?;
        Ok(serde_json::from_slice(&body)?)
    }

    /// Synthesizes offline WAV speech via `POST /voice/tts` (`AVSpeechSynthesizer.write`, zero mic permission).
    pub async fn voice_tts(&self, req: &IosVoiceTtsRequest) -> Result<IosVoiceTtsResponse, IosError> {
        let payload = serde_json::to_value(req)?;
        let body = self
            .request_ok_bytes("POST", "/voice/tts", Some(&payload))
            .await?;
        let raw: RawVoiceTtsResponse = serde_json::from_slice(&body)?;
        let wav_bytes = BASE64_STANDARD
            .decode(raw.wav_base64.trim().as_bytes())
            .map_err(|e| IosError::Protocol(format!("invalid wav_base64 from /voice/tts: {e}")))?;
        Ok(IosVoiceTtsResponse {
            wav_bytes,
            sample_rate: raw.sample_rate,
            duration_ms: raw.duration_ms,
            engine: raw.engine,
        })
    }

    /// Transcribes offline WAV audio via `POST /voice/stt` (`SpeechAnalyzer` / on-device `SFSpeechRecognizer`).
    pub async fn voice_stt(&self, req: &IosVoiceSttRequest) -> Result<IosVoiceSttResponse, IosError> {
        let payload = serde_json::json!({
            "wav_base64": BASE64_STANDARD.encode(&req.wav_bytes),
            "locale": req.locale,
        });
        let body = self
            .request_ok_bytes("POST", "/voice/stt", Some(&payload))
            .await?;
        Ok(serde_json::from_slice(&body)?)
    }

    async fn request_raw(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&serde_json::Value>,
    ) -> Result<(u16, Vec<(String, String)>, Vec<u8>), IosError> {
        let body_bytes = match json_body {
            Some(v) => Some(serde_json::to_vec(v)?),
            None => None,
        };
        match &self.transport {
            RunnerTransport::Tcp { host, port } => {
                let addr = format!("{host}:{port}");
                let mut stream = timeout(self.io_timeout, TcpStream::connect(&addr))
                    .await
                    .map_err(|_| {
                        IosError::RunnerUnavailable(format!("timed out connecting to {addr}"))
                    })?
                    .map_err(|e| {
                        IosError::RunnerUnavailable(format!("could not connect to {addr}: {e}"))
                    })?;
                exchange_http11_with_headers(
                    &mut stream,
                    &addr,
                    method,
                    path,
                    body_bytes.as_deref(),
                    self.io_timeout,
                )
                .await
            }
            RunnerTransport::Usbmux { device_id, port } => {
                let mut stream = usbmux::connect_device_port(*device_id, *port)
                    .await
                    .map_err(|e| {
                        IosError::RunnerUnavailable(format!(
                            "usbmuxd forward to device {device_id}:{port} failed: {e}"
                        ))
                    })?;
                let host_hdr = format!("127.0.0.1:{port}");
                exchange_http11_with_headers(
                    &mut stream,
                    &host_hdr,
                    method,
                    path,
                    body_bytes.as_deref(),
                    self.io_timeout,
                )
                .await
            }
        }
    }

    async fn request_ok_bytes(
        &self,
        method: &str,
        path: &str,
        json_body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, IosError> {
        let (status, _headers, resp_body) = self.request_raw(method, path, json_body).await?;
        if !(200..300).contains(&status) {
            return Err(IosError::RunnerHttp {
                status,
                body: String::from_utf8_lossy(&resp_body).trim().to_string(),
            });
        }
        Ok(resp_body)
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[allow(dead_code)]
async fn exchange_http11<S>(
    stream: &mut S,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    io_timeout: Duration,
) -> Result<(u16, Vec<u8>), IosError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (status, _headers, resp_body) =
        exchange_http11_with_headers(stream, host, method, path, body, io_timeout).await?;
    Ok((status, resp_body))
}

async fn exchange_http11_with_headers<S>(
    stream: &mut S,
    host: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    io_timeout: Duration,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), IosError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: papz-mobile-ios/{}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(b) = body {
        head.push_str("Content-Type: application/json\r\n");
        head.push_str(&format!("Content-Length: {}\r\n\r\n", b.len()));
    } else {
        head.push_str("\r\n");
    }

    timeout(io_timeout, stream.write_all(head.as_bytes()))
        .await
        .map_err(|_| IosError::Timeout("runner HTTP request write timed out".to_string()))??;
    if let Some(b) = body {
        timeout(io_timeout, stream.write_all(b))
            .await
            .map_err(|_| IosError::Timeout("runner HTTP body write timed out".to_string()))??;
    }
    timeout(io_timeout, stream.flush())
        .await
        .map_err(|_| IosError::Timeout("runner HTTP flush timed out".to_string()))??;

    let mut raw = Vec::with_capacity(4096);
    // Heap-allocate the read buffer so `exchange_http11` stays tiny inside nested async state machines.
    let mut buf = vec![0u8; 8192];
    loop {
        match timeout(io_timeout, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > MAX_RUNNER_RESPONSE_BYTES {
                    return Err(IosError::Protocol(format!(
                        "runner HTTP response exceeded {MAX_RUNNER_RESPONSE_BYTES} bytes"
                    )));
                }
            }
            Ok(Err(e)) => return Err(IosError::Io(e)),
            Err(_) => {
                return Err(IosError::Timeout(
                    "runner HTTP response read timed out".to_string(),
                ))
            }
        }
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| IosError::Protocol("malformed HTTP response: missing header terminator".to_string()))?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|e| IosError::Protocol(format!("invalid UTF-8 in HTTP headers: {e}")))?;

    let status_line = header_str
        .lines()
        .next()
        .ok_or_else(|| IosError::Protocol("empty HTTP response".to_string()))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| IosError::Protocol(format!("malformed HTTP status line: {status_line}")))?;

    let mut parsed_headers = Vec::new();
    let mut is_chunked = false;
    for line in header_str.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let k = name.trim().to_string();
            let v = val.trim().to_string();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            parsed_headers.push((k, v));
        }
    }

    let body_slice = &raw[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_body(body_slice)?
    } else {
        body_slice.to_vec()
    };

    Ok((status, parsed_headers, body_bytes))
}

fn decode_chunked_body(input: &[u8]) -> Result<Vec<u8>, IosError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(crlf_rel) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(IosError::Protocol("truncated chunked HTTP size line".to_string()));
        };
        let size_line = std::str::from_utf8(&input[pos..pos + crlf_rel])
            .map_err(|e| IosError::Protocol(format!("invalid chunk size encoding: {e}")))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|e| IosError::Protocol(format!("invalid chunk size '{size_hex}': {e}")))?;
        pos += crlf_rel + 2;
        if chunk_len == 0 {
            break;
        }
        if pos + chunk_len > input.len() {
            return Err(IosError::Protocol("truncated chunked HTTP body".to_string()));
        }
        out.extend_from_slice(&input[pos..pos + chunk_len]);
        pos += chunk_len;
        if input[pos..].starts_with(b"\r\n") {
            pos += 2;
        }
    }
    Ok(out)
}

#[derive(Debug, Deserialize)]
struct RawAxFrame {
    #[serde(default)]
    x: f32,
    #[serde(default)]
    y: f32,
    #[serde(default)]
    width: f32,
    #[serde(default)]
    height: f32,
}

#[derive(Debug, Deserialize)]
struct RawAxEnvelope {
    #[serde(default)]
    bundle_id: Option<String>,
    #[serde(default)]
    screen_width: Option<u32>,
    #[serde(default)]
    screen_height: Option<u32>,
    #[serde(default)]
    scale_factor: Option<f32>,
    #[serde(default, alias = "orientation")]
    interface_orientation: Option<String>,
    #[serde(default)]
    keyboard_visible: bool,
    #[serde(default)]
    blocking_dialog: Option<String>,
    #[serde(default)]
    root: Option<RawAxElement>,
}

#[derive(Debug, Deserialize)]
struct RawAxElement {
    #[serde(default, alias = "type")]
    element_type: String,
    #[serde(default)]
    identifier: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    value: Option<serde_json::Value>,
    #[serde(default)]
    placeholder: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    selected: bool,
    #[serde(default)]
    focused: bool,
    #[serde(default)]
    hittable: bool,
    #[serde(default)]
    visible: Option<bool>,
    #[serde(default)]
    frame: Option<RawAxFrame>,
    #[serde(default)]
    children: Vec<RawAxElement>,
}

fn default_true() -> bool {
    true
}

struct AxWalkState {
    bundle_id: String,
    total_raw_nodes: usize,
    max_right: i32,
    max_bottom: i32,
    /// Optional `(screen_width, screen_height)` for rotating unrotated 180-degree SpringBoard
    /// accessibility bounds into upright `PortraitUpsideDown` interface/touch coordinates.
    rotate_180: Option<(i32, i32)>,
    keyboard_visible: bool,
    blocking_dialog: Option<String>,
    nodes: Vec<UiNode>,
}

fn is_portrait_upside_down(orientation: Option<&str>) -> bool {
    orientation.is_some_and(|raw| {
        let norm = raw.trim().to_ascii_lowercase();
        matches!(norm.as_str(), "portrait_upside_down" | "portraitupsidedown")
    })
}

fn has_upright_status_bar(elem: &RawAxElement, screen_h: i32) -> bool {
    let short_type = strip_xcui_prefix(&elem.element_type);
    let is_status_bar = short_type.eq_ignore_ascii_case("StatusBar")
        || elem.identifier.eq_ignore_ascii_case("StatusBarLegibilityShadow");
    if is_status_bar {
        if let Some(f) = &elem.frame {
            if f.width > 0.0 && f.height > 0.0 {
                let top = f.y.round() as i32;
                let bottom = (f.y + f.height).round() as i32;
                if top >= 0 && top < screen_h / 4 && bottom <= screen_h / 3 {
                    return true;
                }
            }
        }
    }
    elem.children
        .iter()
        .any(|c| has_upright_status_bar(c, screen_h))
}

/// Returns `true` when SpringBoard AX frames must be rotated 180 degrees to align with
/// upright `PortraitUpsideDown` screenshots and `XCUICoordinate` touch dispatch.
fn should_rotate_180_springboard_bounds(
    bundle_id: Option<&str>,
    orientation: Option<&str>,
    root: &RawAxElement,
    screen_w: u32,
    screen_h: u32,
) -> bool {
    if screen_w == 0 || screen_h == 0 {
        return false;
    }
    if !bundle_id.is_some_and(|b| b.eq_ignore_ascii_case("com.apple.springboard")) {
        return false;
    }
    if !is_portrait_upside_down(orientation) {
        return false;
    }
    // Guard against future iOS versions where SpringBoard already reports upright frames.
    !has_upright_status_bar(root, screen_h as i32)
}

fn rotate_rect_180(bounds: Rect, screen_w: i32, screen_h: i32) -> Rect {
    if bounds.is_empty() {
        return bounds;
    }
    Rect::new(
        screen_w - bounds.right,
        screen_h - bounds.bottom,
        screen_w - bounds.left,
        screen_h - bounds.top,
    )
}

/// Converts an iOS accessibility JSON tree produced by `PapzIosRunner` into a normalized
/// [`papz_mobile_core::UiSnapshot`].
///
/// - Flattens invisible/non-semantic wrapper containers (`XCUIElementTypeOther`, `Group`,
///   `LayoutArea`, `Window`, `Application`) while preserving their meaningful descendants.
/// - Normalizes Apple `XCUIElementType*` roles to Papz cross-platform roles (`button`,
///   `text_field`, `switch`, `checkbox`, `text`, `image`, `list`, `list_item`, `link`, `tab`,
///   `slider`, `dialog`, `view`).
/// - Preserves logical point (`pt`) bounding boxes with `CoordUnit::LogicalPt` and `scale_factor`.
/// - Normalizes SpringBoard's unrotated portrait-up AX frames when `interface_orientation` is
///   `portrait_upside_down` so snapshot bounds match screenshots and touch coordinates.
///
/// # Errors
/// Returns [`IosError::Json`] or [`IosError::Protocol`] if the JSON cannot be parsed.
pub fn parse_ios_ax_tree_json(json: &str, scale_factor: f32) -> Result<UiSnapshot, IosError> {
    let raw_val: serde_json::Value = serde_json::from_str(json)?;

    // Support both `{ bundle_id, screen_width, ..., root: {...} }` envelopes and bare root elements.
    let (
        bundle_id,
        explicit_w,
        explicit_h,
        env_scale,
        interface_orientation,
        init_kb,
        init_dialog,
        root_elem,
    ) = if raw_val.get("root").is_some() {
        let env: RawAxEnvelope = serde_json::from_value(raw_val)?;
        let root = env.root.ok_or_else(|| {
            IosError::Protocol("iOS AX snapshot envelope has null root".to_string())
        })?;
        (
            env.bundle_id,
            env.screen_width.unwrap_or(0),
            env.screen_height.unwrap_or(0),
            env.scale_factor,
            env.interface_orientation,
            env.keyboard_visible,
            env.blocking_dialog,
            root,
        )
    } else {
        let root: RawAxElement = serde_json::from_value(raw_val)?;
        (None, 0, 0, None, None, false, None, root)
    };

    let effective_scale = env_scale
        .filter(|s| s.is_finite() && *s > 0.0)
        .unwrap_or_else(|| {
            if scale_factor.is_finite() && scale_factor > 0.0 {
                scale_factor
            } else {
                1.0
            }
        });

    let rotate_180 = if should_rotate_180_springboard_bounds(
        bundle_id.as_deref(),
        interface_orientation.as_deref(),
        &root_elem,
        explicit_w,
        explicit_h,
    ) {
        Some((explicit_w as i32, explicit_h as i32))
    } else {
        None
    };

    let mut state = AxWalkState {
        bundle_id: bundle_id.clone().unwrap_or_default(),
        total_raw_nodes: 0,
        max_right: explicit_w as i32,
        max_bottom: explicit_h as i32,
        rotate_180,
        keyboard_visible: init_kb,
        blocking_dialog: init_dialog,
        nodes: Vec::with_capacity(64),
    };

    walk_ax_element(&root_elem, 0, &mut state);

    let screen_width = if explicit_w > 0 {
        explicit_w
    } else {
        state.max_right.max(0) as u32
    };
    let screen_height = if explicit_h > 0 {
        explicit_h
    } else {
        state.max_bottom.max(0) as u32
    };

    Ok(UiSnapshot {
        platform: Platform::Ios,
        package: bundle_id.filter(|b| !b.is_empty()),
        screen_width,
        screen_height,
        total_raw_nodes: state.total_raw_nodes,
        nodes: state.nodes,
        display_id: None,
        scale_factor: Some(effective_scale),
        coord_unit: Some(CoordUnit::LogicalPt),
        blocking_dialog: state.blocking_dialog,
        keyboard_visible: state.keyboard_visible,
    })
}

fn walk_ax_element(elem: &RawAxElement, depth: u16, state: &mut AxWalkState) {
    state.total_raw_nodes += 1;

    let short_type = strip_xcui_prefix(&elem.element_type);

    // 1. Detect on-screen keyboard and skip noisy individual key subtrees.
    if short_type.eq_ignore_ascii_case("Keyboard") {
        state.keyboard_visible = true;
        state.total_raw_nodes += count_descendants(&elem.children);
        return;
    }

    let raw_bounds = elem.frame.as_ref().map_or(Rect::default(), |f| {
        let left = f.x.round() as i32;
        let top = f.y.round() as i32;
        let right = (f.x + f.width).round() as i32;
        let bottom = (f.y + f.height).round() as i32;
        Rect::new(left, top, right, bottom)
    });
    let bounds = match state.rotate_180 {
        Some((sw, sh)) => rotate_rect_180(raw_bounds, sw, sh),
        None => raw_bounds,
    };
    if bounds.right > state.max_right {
        state.max_right = bounds.right;
    }
    if bounds.bottom > state.max_bottom {
        state.max_bottom = bounds.bottom;
    }

    // 2. Skip explicitly hidden elements (and their hidden subtrees).
    if elem.visible == Some(false) {
        state.total_raw_nodes += count_descendants(&elem.children);
        return;
    }

    let (role, clickable, editable, scrollable, checkable, password) =
        map_ios_element_role(short_type, elem.hittable);

    let value_text = ax_value_to_string(elem.value.as_ref());
    let checked = checkable
        && (elem.selected
            || matches!(
                value_text.as_deref(),
                Some("1" | "true" | "on" | "checked" | "selected")
            ));

    let clean_label = clean_ax_text(if !elem.label.trim().is_empty() {
        &elem.label
    } else if !elem.title.trim().is_empty() {
        &elem.title
    } else if let Some(v) = value_text.as_deref().filter(|_| !checkable && !password) {
        v
    } else {
        &elem.placeholder
    });

    let clean_desc = if !elem.title.trim().is_empty()
        && !elem.label.trim().is_empty()
        && elem.title.trim() != elem.label.trim()
    {
        clean_ax_text(&elem.title)
    } else if !elem.placeholder.trim().is_empty() && clean_label != elem.placeholder.trim() {
        clean_ax_text(&elem.placeholder)
    } else {
        String::new()
    };

    let clean_id = scrub_untrusted_text(elem.identifier.trim());

    // Record blocking alert/sheet title when visible.
    if role == "dialog" && state.blocking_dialog.is_none() {
        let dialog_title = if !clean_label.is_empty() {
            clean_label.clone()
        } else {
            "iOS Alert".to_string()
        };
        state.blocking_dialog = Some(dialog_title);
    }

    // 3. Flatten non-semantic / invisible wrapper containers (`Other`, `Group`, `Window`, etc.).
    let is_wrapper_type = matches!(
        short_type,
        "Other" | "Group" | "LayoutArea" | "Window" | "Application" | "NavigationBar" | "Toolbar" | ""
    );
    let has_semantic_text = !clean_label.is_empty() || !clean_id.is_empty();
    let is_interactive = clickable || editable || checkable || scrollable;
    let keep_node = !bounds.is_empty()
        && ((is_interactive && (!is_wrapper_type || has_semantic_text))
            || (!is_wrapper_type && has_semantic_text)
            || role == "dialog");

    let next_depth = if keep_node {
        let ref_id = format!("e{}", state.nodes.len() + 1);
        state.nodes.push(UiNode {
            ref_id,
            role: role.to_string(),
            label: clean_label,
            content_desc: clean_desc,
            resource_id: clean_id,
            class_name: elem.element_type.clone(),
            package: state.bundle_id.clone(),
            bounds,
            depth,
            clickable,
            editable,
            scrollable,
            checkable,
            checked,
            enabled: elem.enabled,
            focused: elem.focused,
            selected: elem.selected,
            password,
        });
        depth.saturating_add(1)
    } else {
        depth
    };

    for child in &elem.children {
        walk_ax_element(child, next_depth, state);
    }
}

fn count_descendants(children: &[RawAxElement]) -> usize {
    let mut total = 0usize;
    for child in children {
        total += 1 + count_descendants(&child.children);
    }
    total
}

fn strip_xcui_prefix(raw: &str) -> &str {
    raw.trim()
        .strip_prefix("XCUIElementType")
        .unwrap_or_else(|| raw.trim())
}

fn map_ios_element_role(short_type: &str, hittable: bool) -> (&'static str, bool, bool, bool, bool, bool) {
    // Returns: (role, clickable, editable, scrollable, checkable, password)
    match short_type {
        "Button" | "PopUpButton" | "MenuButton" => ("button", true, false, false, false, false),
        "TextField" | "SearchField" | "TextView" => ("text_field", true, true, false, false, false),
        "SecureTextField" => ("text_field", true, true, false, false, true),
        "Switch" | "Toggle" => ("switch", true, false, false, true, false),
        "CheckBox" | "RadioButton" => ("checkbox", true, false, false, true, false),
        "StaticText" => ("text", false, false, false, false, false),
        "Image" | "Icon" => ("image", hittable, false, false, false, false),
        "Table" | "CollectionView" | "ScrollView" | "Outline" => {
            ("list", false, false, true, false, false)
        }
        "Cell" | "TableRow" => ("list_item", hittable, false, false, false, false),
        "Link" => ("link", true, false, false, false, false),
        "Tab" => ("tab", true, false, false, false, false),
        "Slider" | "Stepper" => ("slider", true, false, false, false, false),
        "Alert" | "Sheet" | "Dialog" => ("dialog", false, false, false, false, false),
        _ => ("view", hittable, false, false, false, false),
    }
}

fn ax_value_to_string(val: Option<&serde_json::Value>) -> Option<String> {
    match val? {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn clean_ax_text(raw: &str) -> String {
    let scrubbed = scrub_untrusted_text(raw.trim());
    redact_secrets(&scrubbed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_ios_ax_tree_flattening_wrappers_and_mapping_roles() {
        let ax_json = r#"{
  "bundle_id": "com.example.shop",
  "screen_width": 393,
  "screen_height": 852,
  "scale_factor": 3.0,
  "root": {
    "element_type": "XCUIElementTypeApplication",
    "frame": { "x": 0, "y": 0, "width": 393, "height": 852 },
    "children": [
      {
        "element_type": "XCUIElementTypeWindow",
        "frame": { "x": 0, "y": 0, "width": 393, "height": 852 },
        "children": [
          {
            "element_type": "XCUIElementTypeOther",
            "frame": { "x": 0, "y": 0, "width": 393, "height": 852 },
            "children": [
              {
                "element_type": "XCUIElementTypeStaticText",
                "label": "Welcome back",
                "frame": { "x": 20, "y": 80, "width": 200, "height": 32 }
              },
              {
                "element_type": "XCUIElementTypeTextField",
                "identifier": "email_input",
                "placeholder": "Email address",
                "hittable": true,
                "frame": { "x": 20, "y": 140, "width": 353, "height": 48 }
              },
              {
                "element_type": "XCUIElementTypeSecureTextField",
                "identifier": "password_input",
                "label": "Password",
                "hittable": true,
                "frame": { "x": 20, "y": 200, "width": 353, "height": 48 }
              },
              {
                "element_type": "XCUIElementTypeSwitch",
                "label": "Remember me",
                "value": "1",
                "hittable": true,
                "frame": { "x": 20, "y": 260, "width": 51, "height": 31 }
              },
              {
                "element_type": "XCUIElementTypeButton",
                "identifier": "sign_in_btn",
                "label": "Sign In",
                "hittable": true,
                "frame": { "x": 20, "y": 320, "width": 353, "height": 52 }
              },
              {
                "element_type": "XCUIElementTypeOther",
                "visible": false,
                "children": [
                  {
                    "element_type": "XCUIElementTypeButton",
                    "label": "Hidden Action",
                    "frame": { "x": 0, "y": 0, "width": 100, "height": 44 }
                  }
                ]
              }
            ]
          }
        ]
      },
      {
        "element_type": "XCUIElementTypeKeyboard",
        "frame": { "x": 0, "y": 560, "width": 393, "height": 292 },
        "children": [
          {
            "element_type": "XCUIElementTypeKey",
            "label": "q",
            "frame": { "x": 2, "y": 570, "width": 34, "height": 42 }
          }
        ]
      }
    ]
  }
}"#;

        let snap = parse_ios_ax_tree_json(ax_json, 3.0).unwrap();
        assert_eq!(snap.platform, Platform::Ios);
        assert_eq!(snap.package.as_deref(), Some("com.example.shop"));
        assert_eq!(snap.screen_width, 393);
        assert_eq!(snap.screen_height, 852);
        assert_eq!(snap.scale_factor, Some(3.0));
        assert_eq!(snap.coord_unit, Some(CoordUnit::LogicalPt));
        assert!(snap.keyboard_visible);
        // Wrappers (`Application`, `Window`, `Other`), hidden branch, and keyboard keys are pruned.
        assert_eq!(snap.nodes.len(), 5);
        assert_eq!(snap.total_raw_nodes, 12);

        assert_eq!(snap.nodes[0].ref_id, "e1");
        assert_eq!(snap.nodes[0].role, "text");
        assert_eq!(snap.nodes[0].label, "Welcome back");

        assert_eq!(snap.nodes[1].ref_id, "e2");
        assert_eq!(snap.nodes[1].role, "text_field");
        assert!(snap.nodes[1].editable);
        assert!(!snap.nodes[1].password);
        assert_eq!(snap.nodes[1].resource_id, "email_input");

        assert_eq!(snap.nodes[2].ref_id, "e3");
        assert_eq!(snap.nodes[2].role, "text_field");
        assert!(snap.nodes[2].password);

        assert_eq!(snap.nodes[3].ref_id, "e4");
        assert_eq!(snap.nodes[3].role, "switch");
        assert!(snap.nodes[3].checkable);
        assert!(snap.nodes[3].checked);

        assert_eq!(snap.nodes[4].ref_id, "e5");
        assert_eq!(snap.nodes[4].role, "button");
        assert_eq!(snap.nodes[4].label, "Sign In");
        assert_eq!(snap.nodes[4].bounds, Rect::new(20, 320, 373, 372));
    }

    #[test]
    fn parses_ios_alert_blocking_dialog_and_redacts_secrets() {
        let ax_json = r#"{
  "bundle_id": "com.example.auth",
  "screen_width": 393,
  "screen_height": 852,
  "root": {
    "element_type": "XCUIElementTypeAlert",
    "label": "Allow Notifications?",
    "frame": { "x": 40, "y": 300, "width": 313, "height": 180 },
    "children": [
      {
        "element_type": "XCUIElementTypeStaticText",
        "label": "Bearer supersecret_token_99999",
        "frame": { "x": 50, "y": 340, "width": 290, "height": 24 }
      },
      {
        "element_type": "XCUIElementTypeButton",
        "label": "Allow",
        "hittable": true,
        "frame": { "x": 200, "y": 420, "width": 120, "height": 44 }
      }
    ]
  }
}"#;
        let snap = parse_ios_ax_tree_json(ax_json, 3.0).unwrap();
        assert_eq!(snap.blocking_dialog.as_deref(), Some("Allow Notifications?"));
        assert_eq!(snap.nodes[0].role, "dialog");
        assert!(snap.nodes[1].label.contains("[REDACTED]"));
        assert!(!snap.nodes[1].label.contains("supersecret_token_99999"));
        assert_eq!(snap.nodes[2].role, "button");
        assert_eq!(snap.nodes[2].label, "Allow");
    }

    #[test]
    fn decodes_chunked_http_bodies() {
        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(chunked).unwrap();
        assert_eq!(decoded, b"hello world");
    }

    #[tokio::test]
    async fn runner_http_client_talks_to_local_mock_server() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = vec![0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap();
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");

                let resp = if first_line.starts_with("GET /health ") {
                    let body = r#"{"ok":true,"service":"papz-ios-runner","version":"0.1.0","screen_width":393,"screen_height":852,"scale_factor":3.0}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first_line.starts_with("POST /voice/tts ") {
                    let wav_b64 = BASE64_STANDARD.encode(b"RIFF\x24\x00\x00\x00WAVEfmt ");
                    let body = format!(
                        r#"{{"wav_base64":"{wav_b64}","sample_rate":22050,"duration_ms":420,"engine":"AVSpeechSynthesizer"}}"#
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"transcript":"hello papz","engine":"SpeechAnalyzer","confidence":0.98}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = PapzIosRunnerClient::new_local(port);
        let health = client.health().await.unwrap();
        assert!(health.ok);
        assert_eq!(health.service, "papz-ios-runner");
        assert_eq!(health.screen_width, Some(393));

        let tts = client
            .voice_tts(&IosVoiceTtsRequest {
                text: "Hello".to_string(),
                language: Some("en-US".to_string()),
                rate: None,
            })
            .await
            .unwrap();
        assert!(tts.wav_bytes.starts_with(b"RIFF"));
        assert_eq!(tts.engine, "AVSpeechSynthesizer");

        let stt = client
            .voice_stt(&IosVoiceSttRequest {
                wav_bytes: tts.wav_bytes,
                locale: Some("en-US".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(stt.transcript, "hello papz");
        assert_eq!(stt.engine, "SpeechAnalyzer");

        server.await.unwrap();
    }

    #[test]
    fn rotates_springboard_bounds_180_in_portrait_upside_down() {
        let ax_json = r#"{
  "bundle_id": "com.apple.springboard",
  "screen_width": 768,
  "screen_height": 1024,
  "scale_factor": 2.0,
  "interface_orientation": "portrait_upside_down",
  "root": {
    "element_type": "XCUIElementTypeApplication",
    "frame": { "x": 0, "y": 0, "width": 768, "height": 1024 },
    "children": [
      {
        "element_type": "XCUIElementTypeImage",
        "identifier": "StatusBarLegibilityShadow",
        "hittable": true,
        "frame": { "x": 318, "y": 949, "width": 450, "height": 75 }
      },
      {
        "element_type": "XCUIElementTypeIcon",
        "identifier": "Settings",
        "label": "Settings",
        "hittable": true,
        "frame": { "x": 392, "y": 41, "width": 80, "height": 80 }
      },
      {
        "element_type": "XCUIElementTypeStaticText",
        "label": "2:07 PM",
        "frame": { "x": 716, "y": 1007, "width": 46, "height": 15 }
      }
    ]
  }
}"#;
        let snap = parse_ios_ax_tree_json(ax_json, 2.0).unwrap();
        let settings = snap.nodes.iter().find(|n| n.label == "Settings").unwrap();
        assert_eq!(settings.bounds, Rect::new(296, 903, 376, 983));
        assert_eq!(settings.bounds.center(), (336, 943));

        let clock = snap.nodes.iter().find(|n| n.label == "2:07 PM").unwrap();
        assert_eq!(clock.bounds, Rect::new(6, 2, 52, 17));
    }

    #[test]
    fn skips_180_rotation_for_non_springboard_or_already_upright_trees() {
        let safari_json = r#"{
  "bundle_id": "com.apple.mobilesafari",
  "screen_width": 768,
  "screen_height": 1024,
  "scale_factor": 2.0,
  "interface_orientation": "portrait_upside_down",
  "root": {
    "element_type": "XCUIElementTypeApplication",
    "frame": { "x": 0, "y": 0, "width": 768, "height": 1024 },
    "children": [
      {
        "element_type": "XCUIElementTypeButton",
        "identifier": "SidebarButton",
        "label": "Bookmarks",
        "hittable": true,
        "frame": { "x": 20, "y": 24, "width": 39, "height": 43 }
      }
    ]
  }
}"#;
        let safari = parse_ios_ax_tree_json(safari_json, 2.0).unwrap();
        assert_eq!(safari.nodes[0].bounds, Rect::new(20, 24, 59, 67));

        let already_upright_sb = r#"{
  "bundle_id": "com.apple.springboard",
  "screen_width": 768,
  "screen_height": 1024,
  "scale_factor": 2.0,
  "interface_orientation": "portrait_upside_down",
  "root": {
    "element_type": "XCUIElementTypeApplication",
    "frame": { "x": 0, "y": 0, "width": 768, "height": 1024 },
    "children": [
      {
        "element_type": "XCUIElementTypeStatusBar",
        "frame": { "x": 0, "y": 0, "width": 768, "height": 24 }
      },
      {
        "element_type": "XCUIElementTypeIcon",
        "label": "Settings",
        "hittable": true,
        "frame": { "x": 296, "y": 903, "width": 80, "height": 80 }
      }
    ]
  }
}"#;
        let sb = parse_ios_ax_tree_json(already_upright_sb, 2.0).unwrap();
        let settings = sb.nodes.iter().find(|n| n.label == "Settings").unwrap();
        assert_eq!(settings.bounds, Rect::new(296, 903, 376, 983));
    }

    #[tokio::test]
    async fn screenshot_optimized_handles_304_jpeg_and_legacy_png() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            // 1. Fresh JPEG response with X-Papz-Frame-Hash + dimensions
            let (mut s1, _) = listener.accept().await.expect("acc1");
            let mut req1 = [0u8; 512];
            let n1 = s1.read(&mut req1).await.expect("r1");
            let req1_str = std::str::from_utf8(&req1[..n1]).unwrap();
            assert!(req1_str.starts_with("GET /screenshot?max_dim=768&format=jpeg&quality=82 "));
            let fake_jpg = b"\xff\xd8\xff\xe0FAKEJPEG";
            let resp1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nX-Papz-Frame-Hash: deadbeef00001111\r\nX-Papz-Width: 576\r\nX-Papz-Height: 768\r\nConnection: close\r\n\r\n",
                fake_jpg.len()
            );
            s1.write_all(resp1.as_bytes()).await.unwrap();
            s1.write_all(fake_jpg).await.unwrap();
            drop(s1);

            // 2. Unchanged 304 Not Modified response
            let (mut s2, _) = listener.accept().await.expect("acc2");
            let mut req2 = [0u8; 512];
            let n2 = s2.read(&mut req2).await.expect("r2");
            let req2_str = std::str::from_utf8(&req2[..n2]).unwrap();
            assert!(req2_str.contains("if_hash=deadbeef00001111"));
            let resp2 = "HTTP/1.1 304 Not Modified\r\nX-Papz-Frame-Hash: deadbeef00001111\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            s2.write_all(resp2.as_bytes()).await.unwrap();
            drop(s2);

            // 3. Legacy .ipa fallback returning full PNG with no X-Papz headers
            let (mut s3, _) = listener.accept().await.expect("acc3");
            let mut req3 = [0u8; 512];
            let _ = s3.read(&mut req3).await.expect("r3");
            let fake_png = b"\x89PNG\r\n\x1a\nFAKEPNG";
            let resp3 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                fake_png.len()
            );
            s3.write_all(resp3.as_bytes()).await.unwrap();
            s3.write_all(fake_png).await.unwrap();
            drop(s3);
        });

        let client = PapzIosRunnerClient::new_local(port);

        let shot1 = client
            .screenshot_optimized(768, "jpeg", 82, None)
            .await
            .expect("shot1");
        assert_eq!(
            shot1,
            IosOptimizedShot::Image {
                bytes: b"\xff\xd8\xff\xe0FAKEJPEG".to_vec(),
                content_type: "image/jpeg".to_string(),
                hash: Some("deadbeef00001111".to_string()),
                width: Some(576),
                height: Some(768),
            }
        );

        let shot2 = client
            .screenshot_optimized(768, "jpeg", 82, Some("deadbeef00001111"))
            .await
            .expect("shot2");
        assert_eq!(
            shot2,
            IosOptimizedShot::Unchanged {
                hash: "deadbeef00001111".to_string(),
            }
        );

        let shot3 = client
            .screenshot_optimized(768, "jpeg", 82, Some("deadbeef00001111"))
            .await
            .expect("shot3");
        assert_eq!(
            shot3,
            IosOptimizedShot::Image {
                bytes: b"\x89PNG\r\n\x1a\nFAKEPNG".to_vec(),
                content_type: "image/png".to_string(),
                hash: None,
                width: None,
                height: None,
            }
        );

        server.await.expect("server join");
    }
}
