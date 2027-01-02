//! Live browser watch & human takeover server (`papz-mobile watch`) with `LMI1` framing,
//! cross-platform [`DeviceDriver`] support (Android + iOS), 30-60 FPS WebCodecs H.264 (`PMV1`)
//! streaming on Android, automatic EXIF-oriented WebP polling, and live GOP replay.
//!
//! Serves a zero-CDN Dark Zinc mobile viewport over HTTP/1.1 + WebSocket on loopback/LAN,
//! gated by constant-time token auth, with `dHash` idle deduplication, interactive
//! click/swipe/text takeover in logical device coordinates, hardware navigation & volume/power
//! controls, `/api/takeover` banner, and optional `.lmirec` / `.mp4` replay capture.

use crate::mp4_mux::mux_h264_mp4_to_file;
use crate::recorder::{Frame, MobileRecorder, SessionEncoder, TileCodec};
use crate::video::{
    GopRingBuffer, GopSnapshot, Pmv1Packet, DEFAULT_GOP_MAX_BYTES, DEFAULT_GOP_MAX_DURATION_SECS,
};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use papz_mobile_adb::{AndroidDevice, SmartFrame};
use papz_mobile_core::clearinghouse::{ActiveLease, BrokerStatusSnapshot, SlotMode};
use papz_mobile_core::{
    atomic_write_file, ct_eq_str, now_unix_secs, random_token_b64url, DeviceDriver, DeviceInfo,
    MobileKey, Platform,
};
use papz_mobile_ui::{
    compute_dhash, dhash_distance, encode_for_agent, html_escape, wrap_preencoded_webp,
    EncodedImage,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch, Mutex};
use tokio_tungstenite::tungstenite::Message;

/// Shared cross-process state file coordinating `human_takeover` requests between
/// `papz-mobile watch`, CLI `takeover request|resolve`, MCP tools, and TOML suites.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverState {
    pub active: bool,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    pub requested_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at_unix: Option<u64>,
    pub timeout_secs: u64,
}

impl TakeoverState {
    /// Returns true if the takeover request is active and has not exceeded its timeout.
    #[must_use]
    pub fn is_pending_at(&self, now_unix: u64) -> bool {
        if !self.active || self.resolved_at_unix.is_some() {
            return false;
        }
        if self.timeout_secs == 0 {
            return true;
        }
        now_unix <= self.requested_at_unix.saturating_add(self.timeout_secs)
    }
}

/// Returns the default cross-process takeover rendezvous path
/// (`$XDG_CACHE_HOME/papz-mobile/takeover.json`, `~/.cache/papz-mobile/takeover.json`, or temp dir).
#[must_use]
pub fn default_takeover_state_path() -> PathBuf {
    let base = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("papz-mobile").join("takeover.json")
}

/// Reads the current takeover state file if present and valid JSON.
#[must_use]
pub fn read_takeover_state(path: &Path) -> Option<TakeoverState> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Atomically persists takeover state with mode `0600`.
pub fn write_takeover_state(path: &Path, state: &TakeoverState) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| std::io::Error::other(format!("serialize takeover state: {e}")))?;
    atomic_write_file(path, &bytes, 0o600)
        .map_err(|e| std::io::Error::other(format!("write takeover state: {e}")))
}

/// Writes an active human takeover request to `path`.
pub fn request_takeover_file(
    path: &Path,
    reason: &str,
    serial: Option<&str>,
    timeout_secs: u64,
) -> std::io::Result<TakeoverState> {
    let state = TakeoverState {
        active: true,
        reason: reason.trim().to_string(),
        serial: serial.map(ToString::to_string),
        requested_at_unix: now_unix_secs(),
        resolved_at_unix: None,
        timeout_secs,
    };
    write_takeover_state(path, &state)?;
    Ok(state)
}

/// Marks any takeover request in `path` as resolved so waiting agents resume cleanly.
pub fn resolve_takeover_file(path: &Path) -> std::io::Result<Option<TakeoverState>> {
    let now = now_unix_secs();
    let Some(mut state) = read_takeover_state(path) else {
        return Ok(None);
    };
    state.active = false;
    state.resolved_at_unix = Some(now);
    write_takeover_state(path, &state)?;
    Ok(Some(state))
}

#[derive(Debug, Error)]
pub enum WatchError {
    #[error("watch server bind failed on {addr}: {source}")]
    Bind {
        addr: String,
        #[source]
        source: std::io::Error,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("recording error: {0}")]
    Record(String),
    #[error("LMI1 encode error: {0}")]
    Proto(String),
    #[error("replay mux error: {0}")]
    Media(#[from] crate::MediaError),
}

/// Configuration for the live browser watch server.
#[derive(Debug, Clone)]
pub struct WatchOptions {
    pub bind_addr: String,
    pub fps: f32,
    pub max_dimension: u32,
    pub quality: u8,
    pub read_only: bool,
    pub token: Option<String>,
    pub record_lmirec: Option<PathBuf>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8465".to_string(),
            fps: 4.0,
            max_dimension: 720,
            quality: 75,
            read_only: false,
            token: None,
            record_lmirec: None,
        }
    }
}

/// Transport selection policy for the live watch viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WatchVideoMode {
    /// Stream H.264 `PMV1` binary packets to WebCodecs clients and fall back to WebP automatically.
    #[default]
    Auto,
    /// Use WebP polling frames only.
    WebPOnly,
    /// Prefer H.264 `PMV1` WebCodecs streaming (still falls back to WebP if a client lacks WebCodecs).
    H264Preferred,
}

/// Async callback supplying a live Clearing House [`BrokerStatusSnapshot`] for `GET /api/clearinghouse`.
pub type ClearingHouseStatusProvider = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Option<BrokerStatusSnapshot>> + Send>> + Send + Sync,
>;

/// Captured WebP frame returned by a custom [`DisplayFrameProvider`].
#[derive(Debug, Clone)]
pub struct WatchDisplayFrame {
    /// Encoded WebP image width in pixels.
    pub width: u32,
    /// Encoded WebP image height in pixels.
    pub height: u32,
    /// Logical coordinate space width of the target display (for pointer mapping).
    pub device_width: u32,
    /// Logical coordinate space height of the target display (for pointer mapping).
    pub device_height: u32,
    /// Raw WebP bytes.
    pub webp_bytes: Vec<u8>,
}

/// Optional async callback supplying display-targeted WebP frames for `papz-mobile watch`.
///
/// Receives `(display_id, max_dimension, quality)` where `None` targets Display 0 (Main).
pub type DisplayFrameProvider = Arc<
    dyn Fn(
            Option<u32>,
            u32,
            u8,
        ) -> Pin<Box<dyn Future<Output = Option<WatchDisplayFrame>> + Send>>
        + Send
        + Sync,
>;

/// Optional async callback invoked whenever the active watched display changes
/// (via `POST /api/display` or [`WatchHandle::set_active_display`]).
pub type DisplayChangeCallback =
    Arc<dyn Fn(Option<u32>) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Maximum request body size accepted by watch JSON API endpoints (`POST /api/display`).
const MAX_API_BODY_BYTES: usize = 4_096;

/// Normalizes Display 0 (`Some(0)`) to `None` so Main display has a single canonical value.
#[must_use]
const fn normalize_display_id(display_id: Option<u32>) -> Option<u32> {
    match display_id {
        Some(0) | None => None,
        Some(id) => Some(id),
    }
}

/// Extended watch server configuration supporting H.264 WebCodecs streaming, live GOP replay,
/// optional Clearing House status visibility, and multi-tab virtual display switching.
#[derive(Clone)]
pub struct WatchServerConfig {
    pub options: WatchOptions,
    pub prefer_h264: bool,
    pub video_mode: WatchVideoMode,
    pub gop_max_duration_secs: u64,
    pub gop_max_bytes: usize,
    pub clearinghouse_status: Option<ClearingHouseStatusProvider>,
    pub initial_display_id: Option<u32>,
    pub frame_provider: Option<DisplayFrameProvider>,
    pub on_display_change: Option<DisplayChangeCallback>,
    pub takeover_state_path: Option<PathBuf>,
}

impl fmt::Debug for WatchServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchServerConfig")
            .field("options", &self.options)
            .field("prefer_h264", &self.prefer_h264)
            .field("video_mode", &self.video_mode)
            .field("gop_max_duration_secs", &self.gop_max_duration_secs)
            .field("gop_max_bytes", &self.gop_max_bytes)
            .field(
                "clearinghouse_status",
                &self.clearinghouse_status.as_ref().map(|_| "<provider>"),
            )
            .field("initial_display_id", &self.initial_display_id)
            .field(
                "frame_provider",
                &self.frame_provider.as_ref().map(|_| "<provider>"),
            )
            .field(
                "on_display_change",
                &self.on_display_change.as_ref().map(|_| "<callback>"),
            )
            .field("takeover_state_path", &self.takeover_state_path)
            .finish()
    }
}

impl WatchServerConfig {
    /// Attaches an optional live Clearing House status provider for `/api/clearinghouse`.
    #[must_use]
    pub fn with_clearinghouse_status(mut self, provider: ClearingHouseStatusProvider) -> Self {
        self.clearinghouse_status = Some(provider);
        self
    }

    /// Sets the initial display watched by the server (`None` or `Some(0)` targets Main Display 0).
    #[must_use]
    pub const fn with_initial_display(mut self, display_id: Option<u32>) -> Self {
        self.initial_display_id = normalize_display_id(display_id);
        self
    }

    /// Attaches a custom display-aware WebP frame provider invoked on every capture tick.
    #[must_use]
    pub fn with_frame_provider(mut self, provider: DisplayFrameProvider) -> Self {
        self.frame_provider = Some(provider);
        self
    }

    /// Attaches a callback invoked whenever the active watched display changes.
    #[must_use]
    pub fn with_on_display_change(mut self, callback: DisplayChangeCallback) -> Self {
        self.on_display_change = Some(callback);
        self
    }

    /// Overrides the cross-process human takeover JSON state file path (defaults to
    /// [`default_takeover_state_path`]).
    #[must_use]
    pub fn with_takeover_state_path(mut self, path: PathBuf) -> Self {
        self.takeover_state_path = Some(path);
        self
    }
}

impl Default for WatchServerConfig {
    fn default() -> Self {
        Self {
            options: WatchOptions::default(),
            prefer_h264: true,
            video_mode: WatchVideoMode::Auto,
            gop_max_duration_secs: DEFAULT_GOP_MAX_DURATION_SECS,
            gop_max_bytes: DEFAULT_GOP_MAX_BYTES,
            clearinghouse_status: None,
            initial_display_id: None,
            frame_provider: None,
            on_display_change: None,
            takeover_state_path: None,
        }
    }
}

impl From<WatchOptions> for WatchServerConfig {
    fn from(options: WatchOptions) -> Self {
        Self {
            options,
            prefer_h264: false,
            video_mode: WatchVideoMode::WebPOnly,
            gop_max_duration_secs: DEFAULT_GOP_MAX_DURATION_SECS,
            gop_max_bytes: DEFAULT_GOP_MAX_BYTES,
            clearinghouse_status: None,
            initial_display_id: None,
            frame_provider: None,
            on_display_change: None,
            takeover_state_path: None,
        }
    }
}

/// Maps normalized browser viewport coordinates (`0.0..=1.0`) into a target device's logical
/// coordinate space (`logical_width` × `logical_height`), clamping non-finite or out-of-range
/// values to `[0.0, 1.0]`.
///
/// Critical for high-DPI iOS devices (e.g. `2.0x` Retina iPad `768×1024` logical / `1536×2048` px,
/// `3.0x` iPhone `393×852` logical / `1179×2556` px) where screenshots arrive in physical pixels
/// while touch injection expects logical points.
#[must_use]
pub fn map_normalized_to_logical(
    nx: f64,
    ny: f64,
    logical_width: u32,
    logical_height: u32,
) -> (i32, i32) {
    let cx = if nx.is_finite() {
        nx.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let cy = if ny.is_finite() {
        ny.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let w = logical_width.max(1) as f64;
    let h = logical_height.max(1) as f64;
    ((cx * w).round() as i32, (cy * h).round() as i32)
}

/// Aligns cached logical dimensions `(logical_w, logical_h)` to match the orientation
/// (portrait vs landscape) of a newly captured upright frame `(frame_w, frame_h)`.
#[must_use]
const fn orient_logical_dimensions(
    logical_w: u32,
    logical_h: u32,
    frame_w: u32,
    frame_h: u32,
) -> (u32, u32) {
    let logical_landscape = logical_w > logical_h;
    let logical_portrait = logical_h > logical_w;
    let frame_landscape = frame_w > frame_h;
    let frame_portrait = frame_h > frame_w;
    if (logical_portrait && frame_landscape) || (logical_landscape && frame_portrait) {
        (logical_h, logical_w)
    } else {
        (logical_w, logical_h)
    }
}

#[must_use]
const fn pack_dims(w: u32, h: u32) -> u64 {
    let cw = if w == 0 { 1 } else { w };
    let ch = if h == 0 { 1 } else { h };
    ((cw as u64) << 32) | (ch as u64)
}

#[must_use]
const fn unpack_dims(packed: u64) -> (u32, u32) {
    let w = (packed >> 32) as u32;
    let h = (packed & 0xffff_ffff) as u32;
    (if w == 0 { 1 } else { w }, if h == 0 { 1 } else { h })
}

/// Parses browser key strings (snake_case, kebab-case, or PascalCase like `"VolumeUp"`).
#[must_use]
fn parse_viewer_key(input: &str) -> Option<MobileKey> {
    if let Some(k) = MobileKey::parse(input) {
        return Some(k);
    }
    match input.trim().to_ascii_lowercase().as_str() {
        "volumeup" | "volup" => Some(MobileKey::VolumeUp),
        "volumedown" | "voldown" => Some(MobileKey::VolumeDown),
        "appswitch" | "switcher" => Some(MobileKey::Recents),
        _ => None,
    }
}

/// Result of a single polling capture tick from a [`WatchBackend`].
#[derive(Debug, Clone)]
pub enum WatchCaptureOutcome {
    /// Captured a fresh encoded WebP frame paired with the logical coordinate dimensions
    /// used to map browser pointer interactions.
    Frame {
        encoded: EncodedImage,
        logical_width: u32,
        logical_height: u32,
    },
    /// Screen content has not changed since the previous broadcast (e.g. `dHash` or sequence match).
    Unchanged,
    /// Capture temporarily failed; the watch loop will retry on the next tick.
    Unavailable,
}

/// Object-safe backend abstraction powering the live watch & human takeover server across
/// Android (`AndroidWatchBackend`) and cross-platform [`DeviceDriver`] targets (`IosDevice`,
/// `AndroidDevice`, or mock drivers via [`DeviceDriverWatchBackend`]).
pub trait WatchBackend: Send + Sync {
    /// Stable serial or UDID identifying the watched device.
    fn serial(&self) -> &str;

    /// Target mobile operating system (`Platform::Android` or `Platform::Ios`).
    fn platform(&self) -> Platform;

    /// Optional device metadata (model, display name, transport) for headers and logs.
    fn device_info(&self) -> Option<&DeviceInfo> {
        None
    }

    /// Whether this backend supports Android-style virtual displays (`POST /api/display`).
    fn supports_virtual_displays(&self) -> bool {
        false
    }

    /// Whether this backend can emit hardware H.264 `PMV1` video streams.
    fn supports_h264(&self) -> bool {
        false
    }

    /// Resolves the initial logical coordinate space `(width, height)` for touch/swipe mapping.
    fn initial_logical_size(&self) -> Pin<Box<dyn Future<Output = (u32, u32)> + Send + '_>>;

    /// Captures and encodes a WebP frame for `display_id`, optionally skipping unchanged frames
    /// against `last_dhash` / `last_vd_seq` so idle screens consume near-zero CPU and bandwidth.
    #[allow(clippy::too_many_arguments)]
    fn capture_webp_frame<'a>(
        &'a self,
        display_id: Option<u32>,
        max_dimension: u32,
        quality: u8,
        logical_fallback: (u32, u32),
        last_dhash: &'a str,
        last_vd_seq: &'a mut u64,
        cached_vd_dims: &'a mut Option<(u32, u32)>,
    ) -> Pin<Box<dyn Future<Output = WatchCaptureOutcome> + Send + 'a>>;

    /// Checks whether `display_id` is an active virtual display on this device.
    fn has_virtual_display(
        &self,
        _display_id: u32,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async { false })
    }

    /// Injects a tap at logical device coordinates `(x, y)`.
    fn tap(
        &self,
        x: i32,
        y: i32,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Injects a linear swipe between logical device coordinates `(x1, y1)` and `(x2, y2)`.
    fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Enters UTF-8 text into the currently focused editable field.
    fn input_text<'a>(
        &'a self,
        text: &'a str,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    /// Dispatches a normalized hardware or navigation key event.
    fn press_key(
        &self,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// High-speed Android watch backend preserving on-device scaled WebP helper capture,
/// smart virtual-display frame sequencing, and H.264 `PMV1` streaming compatibility.
#[derive(Clone)]
pub struct AndroidWatchBackend {
    device: AndroidDevice,
}

impl AndroidWatchBackend {
    /// Wraps an [`AndroidDevice`] as a [`WatchBackend`].
    #[must_use]
    pub const fn new(device: AndroidDevice) -> Self {
        Self { device }
    }

    /// Returns the underlying [`AndroidDevice`].
    #[must_use]
    pub const fn device(&self) -> &AndroidDevice {
        &self.device
    }
}

impl WatchBackend for AndroidWatchBackend {
    fn serial(&self) -> &str {
        self.device.serial()
    }

    fn platform(&self) -> Platform {
        Platform::Android
    }

    fn supports_virtual_displays(&self) -> bool {
        true
    }

    fn supports_h264(&self) -> bool {
        true
    }

    fn initial_logical_size(&self) -> Pin<Box<dyn Future<Output = (u32, u32)> + Send + '_>> {
        Box::pin(async move { self.device.screen_size().await.unwrap_or((1080, 2400)) })
    }

    fn capture_webp_frame<'a>(
        &'a self,
        display_id: Option<u32>,
        max_dimension: u32,
        quality: u8,
        logical_fallback: (u32, u32),
        _last_dhash: &'a str,
        last_vd_seq: &'a mut u64,
        cached_vd_dims: &'a mut Option<(u32, u32)>,
    ) -> Pin<Box<dyn Future<Output = WatchCaptureOutcome> + Send + 'a>> {
        Box::pin(async move {
            let (device_w, device_h) = logical_fallback;
            if let Some(vd_id) = display_id {
                // VirtualDisplay path: resolve VD dimensions once per switch & capture via smart WebP.
                let (vd_w, vd_h) = match *cached_vd_dims {
                    Some(dims) => dims,
                    None => {
                        let resolved = self
                            .device
                            .list_virtual_displays()
                            .await
                            .ok()
                            .and_then(|list| {
                                list.into_iter()
                                    .find(|d| d.display_id == vd_id)
                                    .map(|d| (d.width.max(1), d.height.max(1)))
                            });
                        if let Some(dims) = resolved {
                            *cached_vd_dims = Some(dims);
                            dims
                        } else {
                            (device_w, device_h)
                        }
                    }
                };

                let encoded = match self
                    .device
                    .screencap_webp_if_newer(Some(vd_id), quality, max_dimension, *last_vd_seq)
                    .await
                {
                    Ok(SmartFrame { unchanged: true, .. }) => {
                        return WatchCaptureOutcome::Unchanged;
                    }
                    Ok(SmartFrame {
                        seq,
                        unchanged: false,
                        webp: Some(webp_bytes),
                    }) => {
                        *last_vd_seq = seq;
                        let (w, h) = parse_webp_dimensions(&webp_bytes).unwrap_or((vd_w, vd_h));
                        wrap_preencoded_webp(w, h, webp_bytes)
                    }
                    _ => {
                        let Ok(raw_png) = self
                            .device
                            .helper_screencap_png_for_display(Some(vd_id))
                            .await
                        else {
                            return WatchCaptureOutcome::Unavailable;
                        };
                        let Ok(enc) = encode_for_agent(&raw_png, "webp", quality, max_dimension)
                        else {
                            return WatchCaptureOutcome::Unavailable;
                        };
                        enc
                    }
                };
                WatchCaptureOutcome::Frame {
                    encoded,
                    logical_width: vd_w,
                    logical_height: vd_h,
                }
            } else {
                // Fast path (Display 0): on-device 64-bit FNV-1a smart-diff WebP (~15 bytes UNCHANGED
                // skip when idle; ~25 KB scaled WebP over Wi-Fi vs ~2 MB raw PNG when changed).
                let encoded = match self
                    .device
                    .screencap_webp_if_newer(None, quality, max_dimension, *last_vd_seq)
                    .await
                {
                    Ok(SmartFrame { unchanged: true, .. }) => {
                        return WatchCaptureOutcome::Unchanged;
                    }
                    Ok(SmartFrame {
                        seq,
                        unchanged: false,
                        webp: Some(webp_bytes),
                    }) => {
                        *last_vd_seq = seq;
                        let (w, h) =
                            parse_webp_dimensions(&webp_bytes).unwrap_or((device_w, device_h));
                        wrap_preencoded_webp(w, h, webp_bytes)
                    }
                    _ => {
                        if let Ok((w, h, webp)) = self
                            .device
                            .helper_screencap_webp(max_dimension, quality)
                            .await
                        {
                            wrap_preencoded_webp(w, h, webp)
                        } else {
                            let Ok(raw_png) = self.device.screencap_png().await else {
                                return WatchCaptureOutcome::Unavailable;
                            };
                            let Ok(enc) = encode_for_agent(&raw_png, "webp", quality, max_dimension)
                            else {
                                return WatchCaptureOutcome::Unavailable;
                            };
                            enc
                        }
                    }
                };
                WatchCaptureOutcome::Frame {
                    encoded,
                    logical_width: device_w,
                    logical_height: device_h,
                }
            }
        })
    }

    fn has_virtual_display(
        &self,
        display_id: u32,
    ) -> Pin<Box<dyn Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            self.device
                .list_virtual_displays()
                .await
                .map(|vds| vds.iter().any(|d| d.display_id == display_id))
                .unwrap_or(false)
        })
    }

    fn tap(
        &self,
        x: i32,
        y: i32,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            match display_id {
                Some(id) => {
                    let _ = self.device.tap_on_display(x, y, id).await;
                }
                None => {
                    let _ = self.device.tap(x, y).await;
                }
            }
        })
    }

    fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            match display_id {
                Some(id) => {
                    let _ = self
                        .device
                        .swipe_on_display(x1, y1, x2, y2, duration_ms, id)
                        .await;
                }
                None => {
                    let _ = self.device.swipe(x1, y1, x2, y2, duration_ms).await;
                }
            }
        })
    }

    fn input_text<'a>(
        &'a self,
        text: &'a str,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = DeviceDriver::input_text(&self.device, text, display_id).await;
        })
    }

    fn press_key(
        &self,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            match display_id {
                Some(id) => {
                    let _ = self.device.key_on_display(key, id).await;
                }
                None => {
                    let _ = self.device.key_event(key).await;
                }
            }
        })
    }
}

/// Cross-platform [`WatchBackend`] wrapping any [`DeviceDriver`] (`IosDevice`, `AndroidDevice`,
/// or mock test drivers).
///
/// Captures PNG frames via [`DeviceDriver::capture_screenshot_png`], deduplicates idle frames
/// via `dHash` before WebP encoding, encodes changed frames with [`encode_for_agent`] (honoring
/// PNG EXIF orientation automatically), and maps interactive browser clicks/swipes into the
/// driver's logical coordinate space.
pub struct DeviceDriverWatchBackend<D: DeviceDriver + 'static> {
    driver: Arc<D>,
    device_info: Option<DeviceInfo>,
    platform_override: Option<Platform>,
    logical_size: Option<(u32, u32)>,
}

impl<D: DeviceDriver + 'static> DeviceDriverWatchBackend<D> {
    /// Creates a new cross-platform watch backend backed by `driver`.
    #[must_use]
    pub fn new(driver: Arc<D>) -> Self {
        Self {
            driver,
            device_info: None,
            platform_override: None,
            logical_size: None,
        }
    }

    /// Attaches discovered [`DeviceInfo`] metadata (serial, platform, model, transport).
    #[must_use]
    pub fn with_device_info(mut self, info: DeviceInfo) -> Self {
        self.device_info = Some(info);
        self
    }

    /// Overrides the reported [`Platform`] metadata shown in the viewer toolbar and frames.
    #[must_use]
    pub const fn with_platform(mut self, platform: Platform) -> Self {
        self.platform_override = Some(platform);
        self
    }

    /// Sets explicit logical viewport dimensions `(width, height)` for coordinate mapping
    /// (e.g. `(768, 1024)` for a `2.0x` Retina iPad or `(393, 852)` for a `3.0x` iPhone).
    #[must_use]
    pub const fn with_logical_size(mut self, width: u32, height: u32) -> Self {
        let w = if width == 0 { 1 } else { width };
        let h = if height == 0 { 1 } else { height };
        self.logical_size = Some((w, h));
        self
    }

    /// Returns the wrapped [`DeviceDriver`].
    #[must_use]
    pub fn driver(&self) -> &Arc<D> {
        &self.driver
    }
}

impl<D: DeviceDriver + 'static> WatchBackend for DeviceDriverWatchBackend<D> {
    fn serial(&self) -> &str {
        self.device_info
            .as_ref()
            .filter(|info| !info.serial.trim().is_empty())
            .map_or_else(|| self.driver.serial(), |info| info.serial.as_str())
    }

    fn platform(&self) -> Platform {
        self.platform_override
            .or_else(|| self.device_info.as_ref().map(|info| info.platform))
            .unwrap_or_else(|| self.driver.platform())
    }

    fn device_info(&self) -> Option<&DeviceInfo> {
        self.device_info.as_ref()
    }

    fn supports_virtual_displays(&self) -> bool {
        self.driver.capabilities().virtual_displays
    }

    fn supports_h264(&self) -> bool {
        self.driver.capabilities().video_stream
    }

    fn initial_logical_size(&self) -> Pin<Box<dyn Future<Output = (u32, u32)> + Send + '_>> {
        Box::pin(async move {
            if let Some((w, h)) = self.logical_size {
                return (w.max(1), h.max(1));
            }
            if let Ok(details) = self.driver.device_details().await {
                if let (Some(w), Some(h)) = (details.screen_width, details.screen_height) {
                    if w > 0 && h > 0 {
                        return (w, h);
                    }
                }
            }
            match self.platform() {
                Platform::Ios => (393, 852),
                Platform::Android => (1080, 2400),
            }
        })
    }

    fn capture_webp_frame<'a>(
        &'a self,
        display_id: Option<u32>,
        max_dimension: u32,
        quality: u8,
        logical_fallback: (u32, u32),
        last_dhash: &'a str,
        _last_vd_seq: &'a mut u64,
        _cached_vd_dims: &'a mut Option<(u32, u32)>,
    ) -> Pin<Box<dyn Future<Output = WatchCaptureOutcome> + Send + 'a>> {
        Box::pin(async move {
            // 1. Capture raw PNG from the cross-platform DeviceDriver.
            let Ok(raw_png) = self.driver.capture_screenshot_png(display_id).await else {
                return WatchCaptureOutcome::Unavailable;
            };

            // 2. Offload CPU-heavy dHash idle check + EXIF-aware WebP encoding to blocking pool
            //    so WebSocket/HTTP takeover stays responsive even on 2x/3x Retina PNGs.
            let prev_dhash = last_dhash.to_string();
            let encode_res = tokio::task::spawn_blocking(move || {
                if !prev_dhash.is_empty() {
                    if let Ok(new_dhash) = compute_dhash(&raw_png) {
                        if dhash_distance(&prev_dhash, &new_dhash) == 0 {
                            return WatchCaptureOutcome::Unchanged;
                        }
                    }
                }
                let Ok(encoded) = encode_for_agent(&raw_png, "webp", quality, max_dimension) else {
                    return WatchCaptureOutcome::Unavailable;
                };
                let (logical_width, logical_height) = orient_logical_dimensions(
                    logical_fallback.0,
                    logical_fallback.1,
                    encoded.width,
                    encoded.height,
                );
                WatchCaptureOutcome::Frame {
                    encoded,
                    logical_width,
                    logical_height,
                }
            })
            .await;

            encode_res.unwrap_or(WatchCaptureOutcome::Unavailable)
        })
    }

    fn tap(
        &self,
        x: i32,
        y: i32,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = self.driver.tap(x, y, display_id).await;
        })
    }

    fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = self
                .driver
                .swipe(x1, y1, x2, y2, duration_ms, display_id)
                .await;
        })
    }

    fn input_text<'a>(
        &'a self,
        text: &'a str,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = self.driver.input_text(text, display_id).await;
        })
    }

    fn press_key(
        &self,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = self.driver.press_key(key, display_id).await;
        })
    }
}

/// Cloneable control handle to a running watch server, allowing Wave 2 callers to pump
/// `PMV1` H.264 packets into live WebCodecs viewers and snapshot the live GOP ring buffer.
#[derive(Clone)]
pub struct WatchHandle {
    local_addr: SocketAddr,
    token: String,
    state: Arc<WatchState>,
    shutdown_tx: watch::Sender<bool>,
}

impl WatchHandle {
    /// Returns the bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the active bearer/query authentication token.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Returns the ready-to-open browser URL including the authentication token.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}/?token={}", self.local_addr, self.token)
    }

    /// Feeds a `PMV1` H.264/H.265 packet into the live GOP ring buffer and broadcasts it as a
    /// binary WebSocket frame to connected WebCodecs viewers. Returns active subscriber count.
    pub async fn push_video_packet(&self, packet: Pmv1Packet) -> usize {
        let encoded = packet.encode_bytes();
        {
            let mut cache = self.state.h264_init.lock().await;
            if packet.is_stream_info() {
                cache.stream_info = Some(encoded.clone());
            } else if packet.is_codec_config() {
                cache.codec_config = Some(encoded.clone());
            } else if packet.is_keyframe() {
                cache.latest_keyframe = Some(encoded.clone());
            }
        }
        {
            let mut ring = self.state.gop_ring.lock().await;
            ring.push(packet);
        }
        self.state
            .last_h264_unix
            .store(now_unix_secs(), Ordering::Relaxed);
        self.state.video_tx.send(encoded).unwrap_or(0)
    }

    /// Captures an IDR-aligned [`GopSnapshot`] of the live ring buffer for replay or `.papztrace`.
    pub async fn snapshot_gop(&self) -> GopSnapshot {
        self.state.gop_ring.lock().await.snapshot()
    }

    /// Snapshots the live GOP ring buffer and muxes it to a playable `.mp4` file at `path`.
    pub async fn save_replay_mp4(&self, path: &Path) -> Result<usize, WatchError> {
        let snapshot = self.snapshot_gop().await;
        Ok(mux_h264_mp4_to_file(&snapshot, path)?)
    }

    /// Queries the configured Clearing House status provider, returning `None` in standalone watch mode.
    pub async fn clearinghouse_status(&self) -> Option<BrokerStatusSnapshot> {
        match &self.state.clearinghouse_status {
            Some(provider) => (provider)().await,
            None => None,
        }
    }

    /// Returns the currently watched display ID (`None` = Main Display 0).
    #[must_use]
    pub fn active_display(&self) -> Option<u32> {
        self.state.current_display()
    }

    /// Subscribes to live display-switch notifications (`None` = Main Display 0, `Some(id)` = VD).
    ///
    /// Host H.264 stream pumps can watch this receiver to restart `start_video_stream` whenever
    /// an operator switches tabs in the Watch UI.
    #[must_use]
    pub fn subscribe_display(&self) -> watch::Receiver<Option<u32>> {
        self.state.active_display_tx.subscribe()
    }

    /// Programmatically switches the watched display (`None` or `Some(0)` targets Main Display 0),
    /// clearing stale frame caches and notifying connected viewers and callbacks.
    pub async fn set_active_display(&self, display_id: Option<u32>) {
        self.state.switch_display(display_id).await;
    }

    /// Clears cached H.264 init headers and the live GOP ring buffer (e.g. when restarting a video stream).
    pub async fn reset_video_stream_state(&self) {
        self.state.reset_video_caches().await;
    }

    /// Returns the target mobile platform (`Platform::Android` or `Platform::Ios`).
    #[must_use]
    pub fn platform(&self) -> Platform {
        self.state.backend.platform()
    }

    /// Returns the current logical coordinate space `(width, height)` used for input mapping.
    #[must_use]
    pub fn logical_size(&self) -> (u32, u32) {
        self.state.current_logical_size()
    }

    /// Signals the watch server to shut down gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Encodes a WebP mobile frame into a wire-ready `LMI1` binary `DisplayTile` payload
/// suitable for streaming directly to a `lemmein` gateway.
pub fn encode_lmi1_webp_frame(
    encoder: &mut SessionEncoder,
    width: u32,
    height: u32,
    webp_bytes: Vec<u8>,
) -> Result<Vec<u8>, WatchError> {
    let frame = Frame::DisplayTile {
        x: 0,
        y: 0,
        width: width.min(u32::from(u16::MAX)) as u16,
        height: height.min(u32::from(u16::MAX)) as u16,
        codec: TileCodec::WebP,
        data: Bytes::from(webp_bytes),
    };
    encoder
        .encode(&frame)
        .map(|b| b.to_vec())
        .map_err(|e| WatchError::Proto(e.to_string()))
}

#[derive(Debug, Clone, Serialize)]
struct BroadcastFrame {
    width: u32,
    height: u32,
    device_width: u32,
    device_height: u32,
    display_id: Option<u32>,
    platform: Platform,
    mime: &'static str,
    b64: String,
    paused: bool,
    read_only: bool,
}

#[derive(Debug, Clone, Serialize)]
struct DisplayChangedEvent {
    #[serde(rename = "type")]
    kind: &'static str,
    display_id: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DisplayTabEntry {
    display_id: Option<u32>,
    label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tab_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DisplayApiResponse {
    display_id: Option<u32>,
    label: String,
    available_displays: Vec<DisplayTabEntry>,
}

#[derive(Debug, Clone, Serialize)]
struct SetDisplayApiResponse {
    ok: bool,
    display_id: Option<u32>,
    label: String,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ViewerCommand {
    Tap {
        #[serde(default)]
        x: Option<i32>,
        #[serde(default)]
        y: Option<i32>,
        #[serde(default)]
        nx: Option<f64>,
        #[serde(default)]
        ny: Option<f64>,
    },
    Swipe {
        #[serde(default)]
        x1: Option<i32>,
        #[serde(default)]
        y1: Option<i32>,
        #[serde(default)]
        x2: Option<i32>,
        #[serde(default)]
        y2: Option<i32>,
        #[serde(default)]
        nx1: Option<f64>,
        #[serde(default)]
        ny1: Option<f64>,
        #[serde(default)]
        nx2: Option<f64>,
        #[serde(default)]
        ny2: Option<f64>,
        duration_ms: Option<u32>,
    },
    Text {
        text: String,
    },
    Key {
        key: String,
    },
    SetPaused {
        paused: bool,
    },
    ClientCaps {
        webcodecs: bool,
    },
}

#[derive(Default)]
struct H264InitCache {
    stream_info: Option<Bytes>,
    codec_config: Option<Bytes>,
    latest_keyframe: Option<Bytes>,
}

#[derive(Debug, Clone, Serialize)]
struct ClearingHouseApiResponse {
    available: bool,
    snapshot: Option<BrokerStatusSnapshot>,
}

struct WatchState {
    expected_token: String,
    backend: Arc<dyn WatchBackend>,
    logical_dims: AtomicU64,
    webp_tx: broadcast::Sender<Arc<String>>,
    latest_webp: Mutex<Option<Arc<String>>>,
    video_tx: broadcast::Sender<Bytes>,
    h264_init: Mutex<H264InitCache>,
    gop_ring: Mutex<GopRingBuffer>,
    last_h264_unix: AtomicU64,
    webp_fallback_clients: AtomicUsize,
    paused: AtomicBool,
    recorder: Option<Mutex<MobileRecorder>>,
    read_only: bool,
    h264_enabled: bool,
    clearinghouse_status: Option<ClearingHouseStatusProvider>,
    initial_display_id: Option<u32>,
    active_display_tx: watch::Sender<Option<u32>>,
    frame_provider: Option<DisplayFrameProvider>,
    on_display_change: Option<DisplayChangeCallback>,
    takeover_state_path: Option<PathBuf>,
}

impl WatchState {
    #[must_use]
    fn current_display(&self) -> Option<u32> {
        *self.active_display_tx.borrow()
    }

    #[must_use]
    fn current_logical_size(&self) -> (u32, u32) {
        unpack_dims(self.logical_dims.load(Ordering::Relaxed))
    }

    fn set_logical_size(&self, w: u32, h: u32) {
        self.logical_dims
            .store(pack_dims(w, h), Ordering::Relaxed);
    }

    #[must_use]
    fn resolved_takeover_path(&self) -> PathBuf {
        self.takeover_state_path
            .clone()
            .unwrap_or_else(default_takeover_state_path)
    }

    async fn reset_video_caches(&self) {
        *self.h264_init.lock().await = H264InitCache::default();
        self.gop_ring.lock().await.clear();
        self.last_h264_unix.store(0, Ordering::Relaxed);
    }

    async fn switch_display(&self, display_id: Option<u32>) {
        let target = normalize_display_id(display_id);
        let prev = self.current_display();
        if prev == target {
            return;
        }
        // 1. Publish new display target so capture loop & host H.264 pump switch immediately.
        let _ = self.active_display_tx.send(target);

        // 2. Purge cached frames/GOP from previous display so tabs never flash stale pixels.
        *self.latest_webp.lock().await = None;
        self.reset_video_caches().await;

        // 3. Notify all connected WebSocket clients so they reset WebCodecs & active highlight.
        let evt = DisplayChangedEvent {
            kind: "display_changed",
            display_id: target,
        };
        if let Ok(json) = serde_json::to_string(&evt) {
            let _ = self.webp_tx.send(Arc::new(json));
        }

        // 4. Trigger optional host callback (e.g. `main.rs` display-switch hook).
        if let Some(cb) = &self.on_display_change {
            (cb)(target).await;
        }
    }
}

/// Extracts an optional non-empty `tab_name` from an [`ActiveLease`].
fn lease_tab_name(lease: &ActiveLease) -> Option<String> {
    lease
        .tab_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Extracts the short trailing package segment (`com.example.shop` -> `shop`).
fn short_package_name(pkg: &str) -> &str {
    pkg.trim()
        .rsplit('.')
        .find(|seg| !seg.is_empty())
        .unwrap_or_else(|| pkg.trim())
}

/// Builds a human-readable display label (`Main (Display 0)`, `tab_name`, or `<pkg> · vd:<id>`).
fn format_display_label(
    display_id: Option<u32>,
    tab_name: Option<&str>,
    package: Option<&str>,
) -> String {
    let Some(id) = normalize_display_id(display_id) else {
        return "Main (Display 0)".to_string();
    };
    if let Some(tab) = tab_name.map(str::trim).filter(|s| !s.is_empty()) {
        return tab.to_string();
    }
    if let Some(pkg) = package.map(short_package_name).filter(|s| !s.is_empty()) {
        return format!("{pkg} · vd:{id}");
    }
    format!("vd:{id}")
}

/// Lists available display tabs for this watched device (`Main (Display 0)` + active VD leases).
async fn collect_available_displays(state: &WatchState) -> Vec<DisplayTabEntry> {
    let mut entries = vec![DisplayTabEntry {
        display_id: None,
        label: "Main (Display 0)".to_string(),
        tab_name: None,
        package: None,
        agent_id: None,
        lease_id: None,
    }];

    if !state.backend.supports_virtual_displays() {
        return entries;
    }

    let mut vd_map: BTreeMap<u32, DisplayTabEntry> = BTreeMap::new();
    let watched_serial = state.backend.serial();

    if let Some(provider) = &state.clearinghouse_status {
        if let Some(snap) = (provider)().await {
            for dev in &snap.devices {
                for lease in &dev.active_leases {
                    let lease_serial = if lease.device_serial.is_empty() {
                        dev.device_serial.as_str()
                    } else {
                        lease.device_serial.as_str()
                    };
                    if lease_serial != watched_serial {
                        continue;
                    }
                    let SlotMode::VirtualDisplay { package } = &lease.mode else {
                        continue;
                    };
                    let Some(id) = lease.display_id.filter(|&id| id > 0) else {
                        continue;
                    };
                    let tab_name = lease_tab_name(lease);
                    let label =
                        format_display_label(Some(id), tab_name.as_deref(), Some(package.as_str()));
                    vd_map.entry(id).or_insert_with(|| DisplayTabEntry {
                        display_id: Some(id),
                        label,
                        tab_name,
                        package: Some(package.clone()),
                        agent_id: (!lease.agent_id.is_empty()).then(|| lease.agent_id.clone()),
                        lease_id: Some(lease.lease_id.clone()),
                    });
                }
            }
        }
    }

    if let Some(init_id) = state.initial_display_id {
        vd_map.entry(init_id).or_insert_with(|| DisplayTabEntry {
            display_id: Some(init_id),
            label: format_display_label(Some(init_id), None, None),
            tab_name: None,
            package: None,
            agent_id: None,
            lease_id: None,
        });
    }

    entries.extend(vd_map.into_values());
    entries
}

/// Fail-closed validation of a requested display target before switching the active watch stream.
async fn validate_display_target(
    state: &WatchState,
    display_id: Option<u32>,
) -> Result<(), String> {
    let Some(id) = normalize_display_id(display_id) else {
        return Ok(());
    };
    let watched_serial = state.backend.serial();
    if !state.backend.supports_virtual_displays() {
        return Err(format!(
            "virtual displays are not supported on {} device '{watched_serial}'",
            state.backend.platform()
        ));
    }

    if let Some(provider) = &state.clearinghouse_status {
        if let Some(snap) = (provider)().await {
            let active_on_device = snap.devices.iter().any(|dev| {
                dev.active_leases.iter().any(|lease| {
                    let lease_serial = if lease.device_serial.is_empty() {
                        dev.device_serial.as_str()
                    } else {
                        lease.device_serial.as_str()
                    };
                    lease_serial == watched_serial
                        && matches!(lease.mode, SlotMode::VirtualDisplay { .. })
                        && lease.display_id == Some(id)
                })
            });
            if active_on_device {
                return Ok(());
            }
            return Err(format!(
                "display_id {id} is not an active virtual display on device '{watched_serial}'"
            ));
        }
    }

    if state.initial_display_id == Some(id) {
        return Ok(());
    }

    if state.backend.has_virtual_display(id).await {
        return Ok(());
    }

    Err(format!(
        "display_id {id} is not an active virtual display on device '{watched_serial}'"
    ))
}

/// Strictly parses `POST /api/display` JSON (`{"display_id": null | <u32>}`), rejecting missing
/// keys, negative numbers, floats, strings, or out-of-range integers.
fn parse_set_display_request(body: &[u8]) -> Result<Option<u32>, &'static str> {
    let val: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "invalid JSON body for /api/display")?;
    let obj = val
        .as_object()
        .ok_or("expected JSON object {\"display_id\": null | <u32>}")?;
    let field = obj
        .get("display_id")
        .ok_or("missing required 'display_id' field")?;
    match field {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::Number(n) => {
            let raw = n
                .as_u64()
                .ok_or("invalid display_id: expected null or non-negative integer")?;
            let id = u32::try_from(raw)
                .map_err(|_| "invalid display_id: exceeds 32-bit unsigned range")?;
            Ok(normalize_display_id(Some(id)))
        }
        _ => Err("invalid display_id: expected null or non-negative 32-bit integer"),
    }
}

/// Parses `(width, height)` from a RIFF/WEBP header (`VP8X`, `VP8 `, or `VP8L`).
fn parse_webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 16 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    match &bytes[12..16] {
        b"VP8X" if bytes.len() >= 30 => {
            let w = 1 + (u32::from(bytes[24])
                | (u32::from(bytes[25]) << 8)
                | (u32::from(bytes[26]) << 16));
            let h = 1 + (u32::from(bytes[27])
                | (u32::from(bytes[28]) << 8)
                | (u32::from(bytes[29]) << 16));
            Some((w, h))
        }
        b"VP8 " if bytes.len() >= 30 && bytes[23..26] == [0x9d, 0x01, 0x2a] => {
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff);
            (w > 0 && h > 0).then_some((w, h))
        }
        b"VP8L" if bytes.len() >= 25 && bytes[20] == 0x2f => {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            Some((w, h))
        }
        _ => None,
    }
}

/// Reads an HTTP/1.1 request body bounded by `max_bytes`, parsing `Content-Length` fail-closed.
async fn read_http_body(
    stream: &mut TcpStream,
    initial: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    let mut buf = initial.to_vec();
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= 8192 {
            return Err(("400 Bad Request", "HTTP header exceeds maximum length"));
        }
        let mut chunk = [0u8; 1024];
        let read_res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut chunk)).await;
        match read_res {
            Ok(Ok(0)) => return Err(("400 Bad Request", "incomplete HTTP request")),
            Ok(Ok(r)) => buf.extend_from_slice(&chunk[..r]),
            _ => return Err(("400 Bad Request", "timed out reading HTTP request")),
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut content_length: Option<usize> = None;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding") {
                return Err(("400 Bad Request", "Transfer-Encoding is not supported"));
            }
            if k.eq_ignore_ascii_case("content-length") {
                let parsed = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| ("400 Bad Request", "invalid Content-Length header"))?;
                if let Some(prev) = content_length {
                    if prev != parsed {
                        return Err(("400 Bad Request", "conflicting Content-Length headers"));
                    }
                }
                content_length = Some(parsed);
            }
        }
    }

    let expected_len = content_length.unwrap_or(0);
    if expected_len > max_bytes {
        return Err(("413 Payload Too Large", "request body exceeds 4096 bytes"));
    }

    let mut body = buf[header_end..].to_vec();
    if body.len() > expected_len {
        body.truncate(expected_len);
    }
    while body.len() < expected_len {
        let remaining = expected_len - body.len();
        let mut extra = vec![0u8; remaining];
        let read_res =
            tokio::time::timeout(Duration::from_secs(2), stream.read(&mut extra)).await;
        match read_res {
            Ok(Ok(0)) => return Err(("400 Bad Request", "truncated HTTP request body")),
            Ok(Ok(r)) => body.extend_from_slice(&extra[..r]),
            _ => return Err(("400 Bad Request", "timed out reading HTTP request body")),
        }
    }

    Ok(body)
}

/// Starts the live watch HTTP + WebSocket server backed by any [`WatchBackend`] and returns
/// a [`WatchHandle`] plus the server task handle (runs until [`WatchHandle::shutdown`] or `Ctrl+C`).
pub async fn start_watch_backend(
    backend: Arc<dyn WatchBackend>,
    config: WatchServerConfig,
) -> Result<(WatchHandle, tokio::task::JoinHandle<Result<(), WatchError>>), WatchError> {
    let opts = &config.options;
    let token = opts
        .token
        .clone()
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| random_token_b64url(24));

    let listener = TcpListener::bind(&opts.bind_addr)
        .await
        .map_err(|source| WatchError::Bind {
            addr: opts.bind_addr.clone(),
            source,
        })?;
    let local_addr = listener.local_addr()?;

    let recorder = if let Some(path) = &opts.record_lmirec {
        Some(Mutex::new(
            MobileRecorder::create(path).map_err(|e| WatchError::Record(e.to_string()))?,
        ))
    } else {
        None
    };

    let (device_w, device_h) = backend.initial_logical_size().await;
    let (webp_tx, _) = broadcast::channel::<Arc<String>>(8);
    let (video_tx, _) = broadcast::channel::<Bytes>(64);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let initial_display_id = if backend.supports_virtual_displays() {
        normalize_display_id(config.initial_display_id)
    } else {
        None
    };
    let (active_display_tx, _) = watch::channel(initial_display_id);

    let h264_enabled = backend.supports_h264()
        && config.prefer_h264
        && config.video_mode != WatchVideoMode::WebPOnly;

    let state = Arc::new(WatchState {
        expected_token: token.clone(),
        backend: Arc::clone(&backend),
        logical_dims: AtomicU64::new(pack_dims(device_w, device_h)),
        webp_tx,
        latest_webp: Mutex::new(None),
        video_tx,
        h264_init: Mutex::new(H264InitCache::default()),
        gop_ring: Mutex::new(GopRingBuffer::new(
            config.gop_max_duration_secs,
            config.gop_max_bytes,
        )),
        last_h264_unix: AtomicU64::new(0),
        webp_fallback_clients: AtomicUsize::new(0),
        paused: AtomicBool::new(false),
        recorder,
        read_only: opts.read_only,
        h264_enabled,
        clearinghouse_status: config.clearinghouse_status.clone(),
        initial_display_id,
        active_display_tx,
        frame_provider: config.frame_provider.clone(),
        on_display_change: config.on_display_change.clone(),
        takeover_state_path: config.takeover_state_path.clone(),
    });

    eprintln!(
        "papz-mobile live watch listening on http://{local_addr}/?token={token} (platform={}, device={}, logical={}x{}, display={}, read_only={}, h264={})",
        backend.platform(),
        backend.serial(),
        device_w,
        device_h,
        initial_display_id.map_or_else(|| "0".to_string(), |id| id.to_string()),
        opts.read_only,
        h264_enabled
    );

    // 1. Background WebP capture loop: active always in WebP-only / iOS polling mode, or as
    //    automatic fallback when no live H.264 stream is flowing or when any browser client falls
    //    back from WebCodecs. Dynamically follows `active_display_tx` on VD-capable backends.
    let cap_state = Arc::clone(&state);
    let interval_ms = (1000.0 / opts.fps.clamp(0.5, 15.0)) as u64;
    let max_dim = opts.max_dimension;
    let quality = opts.quality;

    let capture_task = tokio::spawn(async move {
        let mut last_dhash = String::new();
        let mut last_vd_seq: u64 = 0;
        let mut cached_vd_dims: Option<(u32, u32)> = None;
        let mut display_rx = cap_state.active_display_tx.subscribe();
        let mut current_display = *display_rx.borrow();
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        // Delay missed ticks so slow captures never burst-spin and starve WebSocket/HTTP tasks.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                changed = display_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    current_display = *display_rx.borrow();
                    last_dhash.clear();
                    last_vd_seq = 0;
                    cached_vd_dims = None;
                }
            }
            if cap_state.paused.load(Ordering::Relaxed) {
                continue;
            }
            if cap_state.h264_enabled {
                let last_h264 = cap_state.last_h264_unix.load(Ordering::Relaxed);
                let h264_fresh = last_h264 > 0 && now_unix_secs().saturating_sub(last_h264) <= 3;
                let need_fallback = cap_state.webp_fallback_clients.load(Ordering::Relaxed) > 0;
                if h264_fresh && !need_fallback && cap_state.recorder.is_none() {
                    continue;
                }
            }

            let (encoded, frame_dev_w, frame_dev_h) = if let Some(provider) =
                &cap_state.frame_provider
            {
                let Some(frame) = (provider)(current_display, max_dim, quality).await else {
                    continue;
                };
                let enc = wrap_preencoded_webp(frame.width, frame.height, frame.webp_bytes);
                (enc, frame.device_width, frame.device_height)
            } else {
                match cap_state
                    .backend
                    .capture_webp_frame(
                        current_display,
                        max_dim,
                        quality,
                        (device_w, device_h),
                        &last_dhash,
                        &mut last_vd_seq,
                        &mut cached_vd_dims,
                    )
                    .await
                {
                    WatchCaptureOutcome::Frame {
                        encoded,
                        logical_width,
                        logical_height,
                    } => (encoded, logical_width, logical_height),
                    WatchCaptureOutcome::Unchanged | WatchCaptureOutcome::Unavailable => continue,
                }
            };

            // Drop stale frame if operator switched displays while capture was in flight.
            if cap_state.current_display() != current_display {
                continue;
            }

            if !last_dhash.is_empty() && dhash_distance(&last_dhash, &encoded.dhash) == 0 {
                continue;
            }
            last_dhash = encoded.dhash.clone();
            cap_state.set_logical_size(frame_dev_w, frame_dev_h);

            if let Some(rec) = &cap_state.recorder {
                let mut guard = rec.lock().await;
                let _ =
                    guard.record_webp_frame(encoded.width, encoded.height, encoded.bytes.clone());
            }

            let payload = BroadcastFrame {
                width: encoded.width,
                height: encoded.height,
                device_width: frame_dev_w,
                device_height: frame_dev_h,
                display_id: current_display,
                platform: cap_state.backend.platform(),
                mime: encoded.mime_type,
                b64: base64::engine::general_purpose::STANDARD.encode(&encoded.bytes),
                paused: false,
                read_only: cap_state.read_only,
            };
            if let Ok(json_str) = serde_json::to_string(&payload) {
                let arc = Arc::new(json_str);
                *cap_state.latest_webp.lock().await = Some(Arc::clone(&arc));
                let _ = cap_state.webp_tx.send(arc);
            }
        }
    });

    let handle = WatchHandle {
        local_addr,
        token,
        state: Arc::clone(&state),
        shutdown_tx,
    };

    // Register SIGTERM before spawning `server_task` so Unix `kill <pid>` is caught even during
    // startup (e.g., while `start_video_stream` is initializing `papz-video-mirror`).
    #[cfg(unix)]
    let sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    // 2. Accept loop handling HTTP viewer page, `/api/takeover`, and WebSocket upgrade on `/ws`.
    let server_task = tokio::spawn(async move {
        #[cfg(unix)]
        let shutdown_signal = wait_shutdown_signal(sigterm);
        #[cfg(not(unix))]
        let shutdown_signal = wait_shutdown_signal();
        tokio::pin!(shutdown_signal);

        loop {
            let accepted = tokio::select! {
                biased;
                _ = &mut shutdown_signal => break,
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res?,
            };
            let (stream, _) = accepted;
            let conn_state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_connection(stream, conn_state).await;
            });
        }

        capture_task.abort();
        if let Some(rec) = &state.recorder {
            let mut guard = rec.lock().await;
            let _ = guard.flush();
        }
        Ok(())
    });

    Ok((handle, server_task))
}

/// Runs the live watch HTTP + WebSocket server backed by any [`WatchBackend`] until `SIGINT`/`SIGTERM`.
pub async fn serve_watch_backend(
    backend: Arc<dyn WatchBackend>,
    config: WatchServerConfig,
) -> Result<(), WatchError> {
    let (_handle, task) = start_watch_backend(backend, config).await?;
    task.await
        .map_err(|e| WatchError::Io(std::io::Error::other(format!("watch task join: {e}"))))?
}

/// Starts the live watch HTTP + WebSocket server for any cross-platform [`DeviceDriver`]
/// (e.g. `IosDevice`, `AndroidDevice`, or mock drivers) and returns a [`WatchHandle`] plus
/// the background server task.
///
/// Captures PNG frames via [`DeviceDriver::capture_screenshot_png`], deduplicates idle frames
/// via `dHash`, encodes EXIF-oriented WebP frames via [`encode_for_agent`], and maps normalized
/// browser viewport events into the driver's logical coordinate space.
pub async fn start_watch_driver<D: DeviceDriver + 'static>(
    driver: Arc<D>,
    device_info: Option<DeviceInfo>,
    config: WatchServerConfig,
) -> Result<(WatchHandle, tokio::task::JoinHandle<Result<(), WatchError>>), WatchError> {
    let mut backend = DeviceDriverWatchBackend::new(driver);
    if let Some(info) = device_info {
        backend = backend.with_device_info(info);
    }
    start_watch_backend(Arc::new(backend), config).await
}

/// Runs the live watch HTTP + WebSocket server for any cross-platform [`DeviceDriver`]
/// until `SIGINT`/`SIGTERM`.
pub async fn serve_watch_driver<D: DeviceDriver + 'static>(
    driver: Arc<D>,
    device_info: Option<DeviceInfo>,
    config: WatchServerConfig,
) -> Result<(), WatchError> {
    let (_handle, task) = start_watch_driver(driver, device_info, config).await?;
    task.await
        .map_err(|e| WatchError::Io(std::io::Error::other(format!("watch task join: {e}"))))?
}

/// Starts the live watch HTTP + WebSocket server in the background for an [`AndroidDevice`] and
/// returns a [`WatchHandle`] plus the server task handle (runs until `WatchHandle::shutdown()`
/// or `Ctrl+C`). Preserves the fast Android helper WebP and `PMV1` H.264 streaming path.
pub async fn start_watch_server(
    device: AndroidDevice,
    config: WatchServerConfig,
) -> Result<(WatchHandle, tokio::task::JoinHandle<Result<(), WatchError>>), WatchError> {
    start_watch_backend(Arc::new(AndroidWatchBackend::new(device)), config).await
}

/// Waits for `SIGINT` (Ctrl+C) or, on Unix, `SIGTERM` so `papz-mobile watch` tears down
/// hardware H.264 streams and virtual displays cleanly on `kill <pid>`.
#[cfg(unix)]
async fn wait_shutdown_signal(mut sigterm: Option<tokio::signal::unix::Signal>) {
    match sigterm.as_mut() {
        Some(term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        None => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

/// Waits for `SIGINT` (Ctrl+C) on non-Unix platforms.
#[cfg(not(unix))]
async fn wait_shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Starts the live watch HTTP + WebSocket server with [`WatchServerConfig`] until `SIGINT`/`SIGTERM`.
pub async fn run_watch_server_with_config(
    device: AndroidDevice,
    config: WatchServerConfig,
) -> Result<(), WatchError> {
    serve_watch_backend(Arc::new(AndroidWatchBackend::new(device)), config).await
}

/// Starts the live watch HTTP + WebSocket server until `Ctrl+C` (returns bound URL + token).
pub async fn run_watch_server(device: AndroidDevice, opts: WatchOptions) -> Result<(), WatchError> {
    run_watch_server_with_config(device, WatchServerConfig::from(opts)).await
}

async fn handle_connection(mut stream: TcpStream, state: Arc<WatchState>) -> Result<(), WatchError> {
    // Peek HTTP request head (capped at 8 KiB) to distinguish `GET /` from WebSocket `/ws`.
    let mut peek_buf = [0u8; 8192];
    let n = stream.peek(&mut peek_buf).await?;
    if n == 0 {
        return Ok(());
    }
    let head = String::from_utf8_lossy(&peek_buf[..n]);
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path_and_query = parts.next().unwrap_or("/");
    let route_path = path_and_query.split('?').next().unwrap_or("/");

    if !is_authorized(&head, path_and_query, &state.expected_token) {
        let mut discard = vec![0u8; n];
        let _ = stream.read(&mut discard).await;
        let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nUnauthorized (missing or invalid token)\n";
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let is_ws = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("upgrade:")
            && l.to_ascii_lowercase().contains("websocket")
    });

    if is_ws && route_path == "/ws" {
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .map_err(|e| WatchError::Io(std::io::Error::other(e.to_string())))?;
        let (mut ws_sink, mut ws_stream) = ws.split();

        // Prime newly joined viewers with current active display, latest WebP frame, and H.264 init headers.
        let init_display_evt = DisplayChangedEvent {
            kind: "display_changed",
            display_id: state.current_display(),
        };
        if let Ok(json) = serde_json::to_string(&init_display_evt) {
            let _ = ws_sink.send(Message::Text(json)).await;
        }
        if let Some(frame) = state.latest_webp.lock().await.clone() {
            let _ = ws_sink.send(Message::Text((*frame).clone())).await;
        }
        if state.h264_enabled {
            let (si, cfg, kf) = {
                let cache = state.h264_init.lock().await;
                (
                    cache.stream_info.clone(),
                    cache.codec_config.clone(),
                    cache.latest_keyframe.clone(),
                )
            };
            for pkt in [si, cfg, kf].into_iter().flatten() {
                if ws_sink.send(Message::Binary(pkt.to_vec())).await.is_err() {
                    return Ok(());
                }
            }
        }

        let mut webp_rx = state.webp_tx.subscribe();
        let mut video_rx = state.video_tx.subscribe();
        let mut client_prefers_webcodecs = state.h264_enabled;
        let mut counted_fallback = false;

        loop {
            tokio::select! {
                msg = webp_rx.recv() => {
                    match msg {
                        Ok(frame) => {
                            if ws_sink.send(Message::Text((*frame).clone())).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                vmsg = video_rx.recv(), if state.h264_enabled && client_prefers_webcodecs => {
                    match vmsg {
                        Ok(pkt_bytes) => {
                            if ws_sink.send(Message::Binary(pkt_bytes.to_vec())).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => break,
                    }
                }
                incoming = ws_stream.next() => {
                    match incoming {
                        Some(Ok(Message::Text(txt))) => {
                            if let Ok(cmd) = serde_json::from_str::<ViewerCommand>(&txt) {
                                if let ViewerCommand::ClientCaps { webcodecs } = cmd {
                                    client_prefers_webcodecs = webcodecs && state.h264_enabled;
                                    if !webcodecs && !counted_fallback {
                                        state.webp_fallback_clients.fetch_add(1, Ordering::Relaxed);
                                        counted_fallback = true;
                                    } else if webcodecs && counted_fallback {
                                        state.webp_fallback_clients.fetch_sub(1, Ordering::Relaxed);
                                        counted_fallback = false;
                                    }
                                } else {
                                    handle_viewer_cmd(cmd, &state).await;
                                }
                            }
                        }
                        Some(Ok(Message::Ping(p))) => {
                            let _ = ws_sink.send(Message::Pong(p)).await;
                        }
                        Some(Ok(Message::Close(_))) | None => break,
                        _ => {}
                    }
                }
            }
        }

        if counted_fallback {
            state.webp_fallback_clients.fetch_sub(1, Ordering::Relaxed);
        }
        return Ok(());
    }

    // Consume peeked HTTP request bytes for non-WebSocket routes.
    let mut initial_req = vec![0u8; n];
    stream.read_exact(&mut initial_req).await?;

    // Cross-process human takeover status and resolution API.
    if route_path == "/api/takeover" && method.eq_ignore_ascii_case("GET") {
        let state_path = state.resolved_takeover_path();
        let now = now_unix_secs();
        let mut tstate = read_takeover_state(&state_path).unwrap_or_default();
        if !tstate.is_pending_at(now) {
            tstate.active = false;
        }
        let body =
            serde_json::to_string(&tstate).unwrap_or_else(|_| r#"{"active":false}"#.to_string());
        write_json_response(&mut stream, "200 OK", &body).await?;
        return Ok(());
    }

    if route_path == "/api/takeover/resolve" && method.eq_ignore_ascii_case("POST") {
        let state_path = state.resolved_takeover_path();
        let resolved = resolve_takeover_file(&state_path)?;
        let body = serde_json::to_string(&serde_json::json!({
            "ok": true,
            "resolved": resolved.is_some(),
            "state": resolved.unwrap_or_default()
        }))
        .unwrap_or_else(|_| r#"{"ok":true,"resolved":false}"#.to_string());
        write_json_response(&mut stream, "200 OK", &body).await?;
        return Ok(());
    }

    // Live Clearing House active slots and FIFO queue snapshot API.
    if route_path == "/api/clearinghouse" && method.eq_ignore_ascii_case("GET") {
        let snapshot = match &state.clearinghouse_status {
            Some(provider) => (provider)().await,
            None => None,
        };
        let payload = ClearingHouseApiResponse {
            available: snapshot.is_some(),
            snapshot,
        };
        let body = serde_json::to_string(&payload)
            .unwrap_or_else(|_| r#"{"available":false,"snapshot":null}"#.to_string());
        write_json_response(&mut stream, "200 OK", &body).await?;
        return Ok(());
    }

    // Live display switcher API (`GET` current display + tabs, `POST` switch active display).
    if route_path == "/api/display" {
        if method.eq_ignore_ascii_case("GET") {
            let current = state.current_display();
            let available = collect_available_displays(&state).await;
            let label = available
                .iter()
                .find(|d| d.display_id == current)
                .map(|d| d.label.clone())
                .unwrap_or_else(|| format_display_label(current, None, None));
            let payload = DisplayApiResponse {
                display_id: current,
                label,
                available_displays: available,
            };
            let body = serde_json::to_string(&payload).unwrap_or_else(|_| {
                r#"{"display_id":null,"label":"Main (Display 0)","available_displays":[]}"#
                    .to_string()
            });
            write_json_response(&mut stream, "200 OK", &body).await?;
            return Ok(());
        }
        if method.eq_ignore_ascii_case("POST") {
            let req_body = match read_http_body(&mut stream, &initial_req, MAX_API_BODY_BYTES).await
            {
                Ok(bytes) => bytes,
                Err((status, msg)) => {
                    let body = serde_json::to_string(&serde_json::json!({
                        "ok": false,
                        "error": msg
                    }))
                    .unwrap_or_else(|_| r#"{"ok":false,"error":"invalid request"}"#.to_string());
                    write_json_response(&mut stream, status, &body).await?;
                    return Ok(());
                }
            };
            let requested = match parse_set_display_request(&req_body) {
                Ok(id) => id,
                Err(msg) => {
                    let body = serde_json::to_string(&serde_json::json!({
                        "ok": false,
                        "error": msg
                    }))
                    .unwrap_or_else(|_| r#"{"ok":false,"error":"invalid display_id"}"#.to_string());
                    write_json_response(&mut stream, "400 Bad Request", &body).await?;
                    return Ok(());
                }
            };
            if let Err(msg) = validate_display_target(&state, requested).await {
                let body = serde_json::to_string(&serde_json::json!({
                    "ok": false,
                    "error": msg
                }))
                .unwrap_or_else(|_| {
                    r#"{"ok":false,"error":"invalid virtual display"}"#.to_string()
                });
                write_json_response(&mut stream, "400 Bad Request", &body).await?;
                return Ok(());
            }

            state.switch_display(requested).await;
            let current = state.current_display();
            let available = collect_available_displays(&state).await;
            let label = available
                .iter()
                .find(|d| d.display_id == current)
                .map(|d| d.label.clone())
                .unwrap_or_else(|| format_display_label(current, None, None));
            let payload = SetDisplayApiResponse {
                ok: true,
                display_id: current,
                label,
            };
            let body = serde_json::to_string(&payload)
                .unwrap_or_else(|_| r#"{"ok":true,"display_id":null,"label":"Main (Display 0)"}"#.to_string());
            write_json_response(&mut stream, "200 OK", &body).await?;
            return Ok(());
        }

        let body = r#"{"ok":false,"error":"method not allowed"}"#;
        write_json_response(&mut stream, "405 Method Not Allowed", body).await?;
        return Ok(());
    }

    // Plain HTTP GET / -> serve embedded live watch HTML page adapted for Android or iOS.
    let body = render_watch_html(&state);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

/// Renders the embedded zero-CDN Dark Zinc HTML viewer adapted for the backend's platform
/// (`Platform::Ios` vs `Platform::Android`) and virtual-display capability.
#[must_use]
fn render_watch_html(state: &WatchState) -> String {
    let platform = state.backend.platform();
    let safe_serial = html_escape(state.backend.serial());
    let (platform_slug, platform_label, back_label, back_title, recents_label, recents_title) =
        match platform {
            Platform::Ios => (
                "ios",
                "iOS",
                "Back",
                "Send Back / Escape key",
                "Switcher",
                "App Switcher",
            ),
            Platform::Android => (
                "android",
                "Android",
                "Back",
                "Android Back",
                "Recents",
                "Android Recents",
            ),
        };
    let vd_attr = if state.backend.supports_virtual_displays() {
        "true"
    } else {
        "false"
    };

    WATCH_HTML
        .replace("__SERIAL__", &safe_serial)
        .replace("__PLATFORM__", platform_slug)
        .replace("__PLATFORM_LABEL__", platform_label)
        .replace("__VIRTUAL_DISPLAYS__", vd_attr)
        .replace("__BACK_LABEL__", back_label)
        .replace("__BACK_TITLE__", back_title)
        .replace("__RECENTS_LABEL__", recents_label)
        .replace("__RECENTS_TITLE__", recents_title)
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: &str,
    json_body: &str,
) -> Result<(), WatchError> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        json_body.len(),
        json_body
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
}

/// Resolves a browser pointer event into logical device coordinates, preferring server-authoritative
/// normalized coordinates (`nx`, `ny` in `[0.0, 1.0]`) and falling back to explicit `(x, y)`.
#[must_use]
fn resolve_viewer_point(
    nx: Option<f64>,
    ny: Option<f64>,
    x: Option<i32>,
    y: Option<i32>,
    logical_w: u32,
    logical_h: u32,
) -> Option<(i32, i32)> {
    if let (Some(norm_x), Some(norm_y)) = (nx, ny) {
        return Some(map_normalized_to_logical(
            norm_x, norm_y, logical_w, logical_h,
        ));
    }
    match (x, y) {
        (Some(px), Some(py)) => Some((px, py)),
        _ => None,
    }
}

async fn handle_viewer_cmd(cmd: ViewerCommand, state: &WatchState) {
    let target_display = state.current_display();
    let (logical_w, logical_h) = state.current_logical_size();
    match cmd {
        ViewerCommand::SetPaused { paused: p } => {
            state.paused.store(p, Ordering::Relaxed);
        }
        ViewerCommand::Tap { x, y, nx, ny } if !state.read_only => {
            let Some((tx, ty)) = resolve_viewer_point(nx, ny, x, y, logical_w, logical_h) else {
                return;
            };
            state.backend.tap(tx, ty, target_display).await;
            if let Some(rec) = &state.recorder {
                let _ = rec.lock().await.record_tap(tx, ty);
            }
        }
        ViewerCommand::Swipe {
            x1,
            y1,
            x2,
            y2,
            nx1,
            ny1,
            nx2,
            ny2,
            duration_ms,
        } if !state.read_only => {
            let Some((sx1, sy1)) = resolve_viewer_point(nx1, ny1, x1, y1, logical_w, logical_h)
            else {
                return;
            };
            let Some((sx2, sy2)) = resolve_viewer_point(nx2, ny2, x2, y2, logical_w, logical_h)
            else {
                return;
            };
            let dur = duration_ms.unwrap_or(280);
            state
                .backend
                .swipe(sx1, sy1, sx2, sy2, dur, target_display)
                .await;
        }
        ViewerCommand::Text { text } if !state.read_only => {
            if !text.is_empty() {
                state.backend.input_text(&text, target_display).await;
            }
        }
        ViewerCommand::Key { key } if !state.read_only => {
            if let Some(k) = parse_viewer_key(&key) {
                state.backend.press_key(k, target_display).await;
                if let Some(rec) = &state.recorder {
                    let _ = rec.lock().await.record_key(k.to_android_keycode());
                }
            }
        }
        _ => {}
    }
}

fn is_authorized(http_head: &str, path_and_query: &str, expected: &str) -> bool {
    // 1. Check Authorization: Bearer <token>
    for line in http_head.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("authorization") {
                if let Some(tok) = v.trim().strip_prefix("Bearer ") {
                    if ct_eq_str(tok.trim(), expected) {
                        return true;
                    }
                }
            }
        }
    }
    // 2. Check ?token=<token> query parameter
    if let Some((_, qs)) = path_and_query.split_once('?') {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "token" && ct_eq_str(v.trim(), expected) {
                    return true;
                }
            }
        }
    }
    false
}

const WATCH_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>papz-mobile live watch — __SERIAL__</title>
<style>
  body { margin:0; background:#09090b; color:#e4e4e7; font:14px/1.4 system-ui,sans-serif; display:flex; flex-direction:column; align-items:center; min-height:100vh; }
  header { width:100%; max-width:900px; padding:12px 16px; display:flex; gap:10px; align-items:center; justify-content:space-between; border-bottom:1px solid #27272a; box-sizing:border-box; }
  .pill { background:#18181b; border:1px solid #3f3f46; border-radius:999px; padding:4px 10px; font-size:12px; color:#d4d4d8; }
  .controls { display:flex; gap:8px; flex-wrap:wrap; }
  button { background:#18181b; color:#fafafa; border:1px solid #3f3f46; border-radius:8px; padding:6px 12px; cursor:pointer; }
  button:hover { background:#27272a; }
  body[data-platform="ios"] #homeBtn { background:#2563eb; border-color:#3b82f6; color:#eff6ff; font-weight:600; }
  body[data-platform="ios"] #homeBtn:hover { background:#3b82f6; }
  body[data-virtual-displays="false"] #displayTabs { display:none; }
  .text-bar { width:100%; max-width:900px; padding:8px 16px; display:flex; gap:8px; align-items:center; border-bottom:1px solid #27272a; box-sizing:border-box; }
  .text-bar input { flex:1; min-width:160px; background:#18181b; color:#fafafa; border:1px solid #3f3f46; border-radius:8px; padding:6px 10px; font:inherit; }
  .text-bar input:focus { outline:none; border-color:#6366f1; }
  .display-tabs { width:100%; max-width:900px; padding:8px 16px; display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap; border-bottom:1px solid #27272a; box-sizing:border-box; }
  .display-tab-list { display:flex; align-items:center; gap:6px; flex-wrap:wrap; }
  .display-tab { display:inline-flex; align-items:center; gap:6px; background:#18181b; color:#d4d4d8; border:1px solid #3f3f46; border-radius:999px; padding:4px 11px; font-size:12px; line-height:1.3; cursor:pointer; }
  .display-tab:hover { background:#27272a; color:#fafafa; }
  .display-tab.active { background:rgba(99,102,241,0.22); border-color:#6366f1; color:#eef2ff; font-weight:600; }
  .display-tab-vd { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:10px; color:#a1a1aa; background:#09090b; border:1px solid #27272a; border-radius:999px; padding:1px 6px; }
  .display-tab.active .display-tab-vd { color:#c7d2fe; border-color:rgba(99,102,241,0.55); background:rgba(99,102,241,0.18); }
  .display-tab-error { font-size:11px; color:#fda4af; }
  #takeoverBanner { display:none; width:100%; max-width:900px; margin:12px 16px 0; padding:12px 16px; background:#18181b; border:1px solid #f59e0b; border-left:4px solid #f59e0b; border-radius:10px; box-sizing:border-box; align-items:center; justify-content:space-between; gap:12px; }
  #takeoverBanner.visible { display:flex; }
  .takeover-copy { display:flex; flex-direction:column; gap:2px; }
  .takeover-title { font-size:12px; font-weight:700; letter-spacing:0.06em; text-transform:uppercase; color:#fbbf24; }
  #takeoverReason { font-size:14px; color:#fafafa; }
  #resumeAgentBtn { background:#059669; border-color:#10b981; color:#ecfdf5; font-weight:600; white-space:nowrap; }
  #resumeAgentBtn:hover { background:#10b981; }
  .ch-card { width:100%; max-width:900px; margin:10px 16px 0; background:#18181b; border:1px solid #27272a; border-radius:10px; box-sizing:border-box; overflow:hidden; }
  .ch-header { width:100%; background:transparent; border:none; border-radius:0; padding:8px 12px; display:flex; align-items:center; justify-content:space-between; gap:10px; color:#e4e4e7; font:inherit; text-align:left; }
  .ch-header:hover { background:#27272a; }
  .ch-header-left, .ch-header-right { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
  .ch-dot { width:8px; height:8px; border-radius:999px; background:#71717a; flex-shrink:0; }
  .ch-dot.online { background:#10b981; box-shadow:0 0 0 3px rgba(16,185,129,0.2); }
  .ch-title { font-size:12px; font-weight:700; letter-spacing:0.04em; text-transform:uppercase; color:#d4d4d8; }
  .ch-pill { background:#09090b; border:1px solid #3f3f46; border-radius:999px; padding:2px 8px; font-size:11px; color:#d4d4d8; font-variant-numeric:tabular-nums; }
  .ch-pill-muted { color:#a1a1aa; border-color:#27272a; }
  .ch-chevron { font-size:11px; color:#a1a1aa; transition:transform 120ms ease; }
  .ch-card:not(.collapsed) .ch-chevron { transform:rotate(180deg); }
  .ch-body { border-top:1px solid #27272a; padding:10px 12px; display:flex; flex-direction:column; gap:10px; }
  .ch-card.collapsed .ch-body { display:none; }
  .ch-inactive { font-size:12px; color:#a1a1aa; padding:4px 2px; }
  .ch-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(280px, 1fr)); gap:12px; }
  .ch-col { display:flex; flex-direction:column; gap:6px; min-width:0; }
  .ch-col-title { margin:0; font-size:11px; font-weight:700; letter-spacing:0.06em; text-transform:uppercase; color:#a1a1aa; }
  .ch-list { display:flex; flex-direction:column; gap:6px; }
  .ch-empty { font-size:12px; color:#71717a; background:#09090b; border:1px dashed #27272a; border-radius:8px; padding:8px 10px; }
  .ch-row { background:#09090b; border:1px solid #27272a; border-radius:8px; padding:7px 9px; display:flex; flex-direction:column; gap:4px; }
  .ch-row-top, .ch-row-meta { display:flex; align-items:center; justify-content:space-between; gap:6px; flex-wrap:wrap; font-size:12px; }
  .ch-row-group { display:flex; align-items:center; gap:6px; flex-wrap:wrap; min-width:0; }
  .ch-mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px; color:#e4e4e7; }
  .ch-agent { color:#fafafa; font-weight:600; word-break:break-word; }
  .ch-label { color:#a1a1aa; font-size:11px; word-break:break-word; }
  .ch-meta-text { color:#a1a1aa; font-size:11px; font-variant-numeric:tabular-nums; }
  .ch-badge { border-radius:6px; padding:1px 6px; font-size:10px; font-weight:700; letter-spacing:0.03em; border:1px solid transparent; max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .ch-badge-vd { background:rgba(99,102,241,0.16); border-color:#6366f1; color:#a5b4fc; }
  .ch-badge-excl { background:rgba(245,158,11,0.16); border-color:#f59e0b; color:#fcd34d; }
  .ch-badge-ro { background:rgba(16,185,129,0.16); border-color:#10b981; color:#6ee7b7; }
  .ch-badge-disp { background:#18181b; border-color:#3f3f46; color:#d4d4d8; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
  .ch-badge-tab { background:rgba(168,85,247,0.16); border-color:#a855f7; color:#d8b4fe; }
  .ch-prio-high { background:rgba(244,63,94,0.16); border-color:#f43f5e; color:#fda4af; }
  .ch-prio-normal { background:#18181b; border-color:#3f3f46; color:#d4d4d8; }
  .ch-prio-low { background:#18181b; border-color:#27272a; color:#a1a1aa; }
  main { flex:1; display:flex; flex-direction:column; align-items:center; justify-content:center; padding:16px; gap:12px; }
  #screen, #videoCanvas { max-height:78vh; max-width:92vw; border-radius:16px; border:2px solid #27272a; background:#000; cursor:crosshair; user-select:none; }
  #videoCanvas { display:none; }
  .nav { display:flex; gap:12px; }
</style>
</head>
<body data-platform="__PLATFORM__" data-virtual-displays="__VIRTUAL_DISPLAYS__">
<header>
  <div><strong>papz-mobile</strong> <span id="platformBadge" class="pill">__PLATFORM_LABEL__</span> <span id="deviceSerial" class="pill">__SERIAL__</span> <span id="status" class="pill">connecting...</span></div>
  <div class="controls">
    <button id="pauseBtn" type="button">Pause</button>
    <button id="homeBtn" type="button" onclick="sendKey('home')" title="Home">Home</button>
    <button id="backBtn" type="button" onclick="sendKey('back')" title="__BACK_TITLE__">__BACK_LABEL__</button>
    <button id="recentsBtn" type="button" onclick="sendKey('recents')" title="__RECENTS_TITLE__">__RECENTS_LABEL__</button>
    <button id="volUpBtn" type="button" onclick="sendKey('volume_up')" title="Volume Up">Vol+</button>
    <button id="volDownBtn" type="button" onclick="sendKey('volume_down')" title="Volume Down">Vol-</button>
    <button id="powerBtn" type="button" onclick="sendKey('power')" title="Power / Lock">Power</button>
  </div>
</header>
<form id="textForm" class="text-bar" autocomplete="off">
  <input id="textInput" type="text" placeholder="Type text to send to focused field..." aria-label="Text input for device" />
  <button id="sendTextBtn" type="submit">Send Text</button>
</form>
<nav id="displayTabs" class="display-tabs" aria-label="Watched display tabs">
  <div id="displayTabList" class="display-tab-list"></div>
  <span id="displayTabError" class="display-tab-error" role="status" aria-live="polite"></span>
</nav>
<section id="takeoverBanner" role="alert" aria-live="assertive">
  <div class="takeover-copy">
    <span class="takeover-title">Human Takeover Requested</span>
    <span id="takeoverReason"></span>
  </div>
  <button id="resumeAgentBtn" type="button">Resume Agent</button>
</section>
<section id="chCard" class="ch-card collapsed" aria-label="Clearing House status">
  <button id="chToggle" type="button" class="ch-header" aria-expanded="false" aria-controls="chBody">
    <span class="ch-header-left">
      <span id="chDot" class="ch-dot" aria-hidden="true"></span>
      <span class="ch-title">Clearing House</span>
      <span id="chStatusText" class="ch-pill ch-pill-muted">Offline</span>
      <span id="chModeBadge" class="ch-pill ch-pill-muted">standalone</span>
    </span>
    <span class="ch-header-right">
      <span id="chActiveCount" class="ch-pill">0 active</span>
      <span id="chQueueCount" class="ch-pill">0 queued</span>
      <span class="ch-chevron" aria-hidden="true">&#9662;</span>
    </span>
  </button>
  <div id="chBody" class="ch-body">
    <div id="chInactiveMsg" class="ch-inactive">Clearing House inactive (standalone watch)</div>
    <div id="chGrid" class="ch-grid" style="display:none">
      <div class="ch-col">
        <h4 class="ch-col-title">Active Slots</h4>
        <div id="chActiveList" class="ch-list"></div>
      </div>
      <div class="ch-col">
        <h4 class="ch-col-title">FIFO Queue</h4>
        <div id="chQueueList" class="ch-list"></div>
      </div>
    </div>
  </div>
</section>
<main>
  <img id="screen" alt="Live device screen" draggable="false" />
  <canvas id="videoCanvas" aria-label="Live H.264 device screen"></canvas>
</main>
<script>
const params = new URLSearchParams(location.search);
const token = params.get('token') || '';
const proto = location.protocol === 'https:' ? 'wss' : 'ws';
const ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
ws.binaryType = 'arraybuffer';

const img = document.getElementById('screen');
const canvas = document.getElementById('videoCanvas');
const ctx = canvas.getContext('2d');
const statusEl = document.getElementById('status');
const pauseBtn = document.getElementById('pauseBtn');
const deviceSerialEl = document.getElementById('deviceSerial');
const watchedSerial = deviceSerialEl ? deviceSerialEl.textContent.trim() : '';
const displayTabList = document.getElementById('displayTabList');
const displayTabError = document.getElementById('displayTabError');
const takeoverBanner = document.getElementById('takeoverBanner');
const takeoverReason = document.getElementById('takeoverReason');
const resumeAgentBtn = document.getElementById('resumeAgentBtn');
const chCard = document.getElementById('chCard');
const chToggle = document.getElementById('chToggle');
const chDot = document.getElementById('chDot');
const chStatusText = document.getElementById('chStatusText');
const chModeBadge = document.getElementById('chModeBadge');
const chActiveCount = document.getElementById('chActiveCount');
const chQueueCount = document.getElementById('chQueueCount');
const chInactiveMsg = document.getElementById('chInactiveMsg');
const chGrid = document.getElementById('chGrid');
const chActiveList = document.getElementById('chActiveList');
const chQueueList = document.getElementById('chQueueList');

let lastChSnapshot = null;
let lastChReceivedAtMs = 0;
let activeDisplayId = null;
let knownVirtualDisplays = [];
let switchingDisplay = false;

let devW = 1080, devH = 2400, paused = false, downPt = null, frames = 0;
const supportsWebCodecs = ('VideoDecoder' in window) && (typeof EncodedVideoChunk !== 'undefined');
let webcodecsFailed = !supportsWebCodecs;
let usingH264 = false;
let decoder = null;
let decoderCodec = null;
let latestCodecConfig = null;
let awaitingKeyframe = true;
let pendingVideoFrame = null;
let videoRenderRaf = false;
let decodeMs = null;
let droppedFrames = 0;
let consecDrops = 0;
let decodeErrors = 0;
let decodeTimes = new Map();
let fpsWinStart = performance.now();
let fpsFrames = 0;
let liveFps = 0;
let activeCodecLabel = 'H.264';
let tabHiddenPaused = false;

function closePendingVideoFrame() {
  if (pendingVideoFrame) {
    try { pendingVideoFrame.close(); } catch (_) {}
    pendingVideoFrame = null;
  }
}

function scheduleLatestVideoRender() {
  if (videoRenderRaf) return;
  videoRenderRaf = true;
  requestAnimationFrame(() => {
    videoRenderRaf = false;
    const frame = pendingVideoFrame;
    pendingVideoFrame = null;
    if (!frame) return;
    try {
      if (canvas.width !== frame.displayWidth || canvas.height !== frame.displayHeight) {
        canvas.width = frame.displayWidth;
        canvas.height = frame.displayHeight;
      }
      ctx.drawImage(frame, 0, 0);
      if (!usingH264) {
        usingH264 = true;
        img.style.display = 'none';
        canvas.style.display = 'block';
      }
      frames++;
      fpsFrames++;
      const now = performance.now();
      if (now - fpsWinStart >= 1000) {
        liveFps = Math.round((fpsFrames * 1000) / (now - fpsWinStart));
        fpsFrames = 0;
        fpsWinStart = now;
      }
      const dispPrefix = activeDisplayId === null ? '' : `vd:${activeDisplayId} · `;
      const fpsStr = liveFps ? `${liveFps} FPS` : `#${frames}`;
      const dStr = decodeMs !== null ? ` · D:${decodeMs.toFixed(1)}ms` : '';
      const nStr = droppedFrames > 0 ? ` · drop:${droppedFrames}` : '';
      statusEl.textContent = `live (${activeCodecLabel} · ${dispPrefix}${fpsStr}${dStr}${nStr})`;
      statusEl.style.color = ((decodeMs !== null && decodeMs > 25) || droppedFrames > 0) ? '#f59e0b' : '';
    } finally {
      frame.close();
    }
  });
}

function hex2(b) { return b.toString(16).padStart(2, '0'); }

function extractSpsFromAnnexB(buf) {
  let i = 0;
  let nalStart = -1;
  while (i < buf.length) {
    let sc = 0;
    if (i + 4 <= buf.length && buf[i] === 0 && buf[i + 1] === 0 && buf[i + 2] === 0 && buf[i + 3] === 1) sc = 4;
    else if (i + 3 <= buf.length && buf[i] === 0 && buf[i + 1] === 0 && buf[i + 2] === 1) sc = 3;
    if (sc > 0) {
      if (nalStart >= 0 && nalStart < i) {
        const nal = buf.subarray(nalStart, i);
        if (nal.length >= 4 && (nal[0] & 0x1f) === 7) return nal;
      }
      i += sc;
      nalStart = i;
    } else {
      i++;
    }
  }
  if (nalStart >= 0 && nalStart < buf.length) {
    const nal = buf.subarray(nalStart);
    if (nal.length >= 4 && (nal[0] & 0x1f) === 7) return nal;
  }
  return null;
}

function fallbackToWebp() {
  webcodecsFailed = true;
  usingH264 = false;
  closePendingVideoFrame();
  if (decoder) {
    try { decoder.close(); } catch (_) {}
    decoder = null;
  }
  canvas.style.display = 'none';
  img.style.display = 'block';
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({ type: 'client_caps', webcodecs: false }));
  }
}

function codecLabel(codecId) {
  if (codecId === 2) return 'HEVC';
  if (codecId === 3) return 'AV1';
  return 'H.264';
}

function configureDecoder(codecStr, codecId) {
  if (decoder && decoder.state === 'configured' && decoderCodec === codecStr) return true;
  try {
    closePendingVideoFrame();
    if (decoder) {
      try { decoder.close(); } catch (_) {}
    }
    activeCodecLabel = codecLabel(codecId);
    decoder = new VideoDecoder({
      output: (frame) => {
        const t0 = decodeTimes.get(frame.timestamp);
        if (t0 !== undefined) {
          decodeTimes.delete(frame.timestamp);
          const sample = performance.now() - t0;
          decodeMs = decodeMs === null ? sample : (decodeMs * 0.8 + sample * 0.2);
        }
        closePendingVideoFrame();
        pendingVideoFrame = frame;
        scheduleLatestVideoRender();
      },
      error: () => {
        closePendingVideoFrame();
        try { decoder?.close(); } catch (_) {}
        decoder = null;
        decoderCodec = null;
        awaitingKeyframe = true;
        decodeErrors++;
        droppedFrames++;
        if (decodeErrors >= 3) {
          fallbackToWebp();
        }
      }
    });
    decoder.configure({ codec: codecStr, hardwareAcceleration: 'prefer-hardware', optimizeForLatency: true });
    decoderCodec = codecStr;
    awaitingKeyframe = true;
    return true;
  } catch (_) {
    fallbackToWebp();
    return false;
  }
}

function configureDecoderFromSps(sps) {
  const codecStr = `avc1.${hex2(sps[1])}${hex2(sps[2])}${hex2(sps[3])}`;
  return configureDecoder(codecStr, 1);
}

function handlePmv1Packet(arrayBuf) {
  if (arrayBuf.byteLength < 20) return;
  const dv = new DataView(arrayBuf);
  if (dv.getUint32(0, false) !== 0x504d5631) return; // "PMV1"
  const flags = dv.getUint8(4);
  const codec = dv.getUint8(5);
  const ptsUs = Number(dv.getBigUint64(8, false));
  const payloadLen = dv.getUint32(16, false);
  if (20 + payloadLen > arrayBuf.byteLength) return;
  const payload = new Uint8Array(arrayBuf, 20, payloadLen);

  if ((flags & 0x04) !== 0) {
    if (payload.byteLength >= 4) {
      const w = dv.getUint16(20, false);
      const h = dv.getUint16(22, false);
      if (w > 0 && h > 0) { devW = w; devH = h; }
    }
    return;
  }

  if (webcodecsFailed || paused || tabHiddenPaused) return;
  if (codec !== 1 && codec !== 2 && codec !== 3) { fallbackToWebp(); return; }

  if ((flags & 0x01) !== 0) {
    latestCodecConfig = new Uint8Array(payload);
    if (codec === 1) {
      const sps = extractSpsFromAnnexB(latestCodecConfig);
      if (sps) configureDecoderFromSps(sps);
    } else if (codec === 2) {
      configureDecoder('hvc1.1.6.L120.90', 2);
    } else if (codec === 3) {
      configureDecoder('av01.0.08M.08', 3);
    }
    if ((flags & 0x02) === 0) return;
  }

  const isKey = (flags & 0x02) !== 0;
  if (!decoder || decoder.state !== 'configured') {
    if (codec === 1) {
      const inlineSps = extractSpsFromAnnexB(payload);
      if (!inlineSps || !configureDecoderFromSps(inlineSps)) return;
    } else if (codec === 2) {
      if (!configureDecoder('hvc1.1.6.L120.90', 2)) return;
    } else if (codec === 3) {
      if (!configureDecoder('av01.0.08M.08', 3)) return;
    }
  }
  if (awaitingKeyframe && !isKey) return;

  // Moonlight-style queue cap: shed stale delta frames when WebCodecs lags behind live.
  if (decoder && decoder.decodeQueueSize > 2) {
    if (!isKey) {
      droppedFrames++;
      consecDrops++;
      return;
    }
    try { decoder.close(); } catch (_) {}
    decoder = null;
    decoderCodec = null;
    awaitingKeyframe = true;
    return handlePmv1Packet(arrayBuf);
  }
  consecDrops = 0;

  let chunkBytes = payload;
  if (isKey && latestCodecConfig && (codec === 1 ? !extractSpsFromAnnexB(payload) : codec === 2)) {
    const merged = new Uint8Array(latestCodecConfig.length + payload.length);
    merged.set(latestCodecConfig, 0);
    merged.set(payload, latestCodecConfig.length);
    chunkBytes = merged;
  }
  if (decodeTimes.size > 32) decodeTimes.clear();
  decodeTimes.set(ptsUs, performance.now());
  try {
    decoder.decode(new EncodedVideoChunk({
      type: isKey ? 'key' : 'delta',
      timestamp: ptsUs,
      data: chunkBytes,
    }));
    if (isKey) {
      awaitingKeyframe = false;
      decodeErrors = 0;
    }
  } catch (_) {
    closePendingVideoFrame();
    try { decoder?.close(); } catch (_2) {}
    decoder = null;
    decoderCodec = null;
    awaitingKeyframe = true;
    decodeErrors++;
    if (decodeErrors >= 3) fallbackToWebp();
  }
}

async function pollTakeover() {
  try {
    const res = await fetch(`/api/takeover?token=${encodeURIComponent(token)}`, { cache: 'no-store' });
    if (!res.ok) return;
    const st = await res.json();
    if (st && st.active) {
      takeoverReason.textContent = st.reason || 'Complete the manual action on device, then resume the agent.';
      takeoverBanner.classList.add('visible');
    } else {
      takeoverBanner.classList.remove('visible');
    }
  } catch (_) {}
}

resumeAgentBtn.onclick = async () => {
  resumeAgentBtn.disabled = true;
  try {
    await fetch(`/api/takeover/resolve?token=${encodeURIComponent(token)}`, { method: 'POST' });
    takeoverBanner.classList.remove('visible');
  } finally {
    resumeAgentBtn.disabled = false;
  }
};

pollTakeover();
setInterval(pollTakeover, 1500);

function makeEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function formatDurationMs(ms) {
  const totalSecs = Math.max(0, Math.floor(ms / 1000));
  if (totalSecs < 60) return `${totalSecs}s`;
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  if (mins < 60) return `${mins}m ${secs}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function describeSlotMode(mode) {
  if (mode && mode.kind === 'virtual_display') {
    const pkg = typeof mode.package === 'string' && mode.package ? mode.package : 'unknown';
    return { text: `VD:${pkg}`, cls: 'ch-badge ch-badge-vd' };
  }
  if (mode && mode.kind === 'exclusive_device') {
    return { text: 'EXCLUSIVE', cls: 'ch-badge ch-badge-excl' };
  }
  if (mode && mode.kind === 'read_only_shared') {
    return { text: 'RO', cls: 'ch-badge ch-badge-ro' };
  }
  return { text: 'UNKNOWN', cls: 'ch-badge ch-badge-ro' };
}

function describePriority(priority) {
  const p = String(priority || 'normal').toLowerCase();
  if (p === 'high') return { text: 'HIGH', cls: 'ch-badge ch-prio-high' };
  if (p === 'low') return { text: 'LOW', cls: 'ch-badge ch-prio-low' };
  return { text: 'NORMAL', cls: 'ch-badge ch-prio-normal' };
}

function estimatedSnapshotNowMs() {
  if (!lastChSnapshot) return Date.now();
  const base = Number(lastChSnapshot.timestamp_ms) || Date.now();
  const elapsed = Math.max(0, Date.now() - lastChReceivedAtMs);
  return base + elapsed;
}

function shortPackageName(pkg) {
  if (!pkg || typeof pkg !== 'string') return '';
  const parts = pkg.trim().split('.').filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : pkg.trim();
}

function normalizeDisplayId(val) {
  return (typeof val === 'number' && Number.isInteger(val) && val > 0) ? val : null;
}

function resetDecoderForDisplaySwitch() {
  usingH264 = false;
  awaitingKeyframe = true;
  latestCodecConfig = null;
  if (decoder) {
    try { decoder.close(); } catch (_) {}
    decoder = null;
    decoderCodec = null;
  }
  canvas.style.display = 'none';
  img.style.display = 'block';
}

function renderDisplayTabs() {
  const nodes = [];

  const mainBtn = makeEl('button', activeDisplayId === null ? 'display-tab active' : 'display-tab');
  mainBtn.type = 'button';
  mainBtn.setAttribute('aria-pressed', activeDisplayId === null ? 'true' : 'false');
  mainBtn.appendChild(makeEl('span', '', 'Main (Display 0)'));
  mainBtn.addEventListener('click', () => selectDisplay(null));
  nodes.push(mainBtn);

  for (const vd of knownVirtualDisplays) {
    const isActive = activeDisplayId === vd.display_id;
    const btn = makeEl('button', isActive ? 'display-tab active' : 'display-tab');
    btn.type = 'button';
    btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');

    const tabName = (typeof vd.tab_name === 'string' && vd.tab_name.trim()) ? vd.tab_name.trim() : '';
    const shortPkg = shortPackageName(vd.package);
    if (tabName) {
      btn.appendChild(makeEl('span', '', tabName));
      btn.appendChild(makeEl('span', 'display-tab-vd', `vd:${vd.display_id}`));
    } else {
      const label = shortPkg ? `${shortPkg} · vd:${vd.display_id}` : `vd:${vd.display_id}`;
      btn.appendChild(makeEl('span', '', label));
    }

    const tipParts = [];
    if (tabName) tipParts.push(`tab:${tabName}`);
    if (vd.package) tipParts.push(vd.package);
    tipParts.push(`vd:${vd.display_id}`);
    if (vd.agent_id) tipParts.push(vd.agent_id);
    btn.title = tipParts.join(' · ');

    btn.addEventListener('click', () => selectDisplay(vd.display_id));
    nodes.push(btn);
  }

  displayTabList.replaceChildren(...nodes);
}

async function selectDisplay(targetDisplayId) {
  const normalized = normalizeDisplayId(targetDisplayId);
  if (switchingDisplay) return;
  switchingDisplay = true;
  displayTabError.textContent = '';
  try {
    const res = await fetch(`/api/display?token=${encodeURIComponent(token)}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      cache: 'no-store',
      body: JSON.stringify({ display_id: normalized }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.ok) {
      displayTabError.textContent = (data && data.error) ? String(data.error) : 'Display switch rejected';
      return;
    }
    const nextId = normalizeDisplayId(data.display_id);
    if (nextId !== activeDisplayId) {
      activeDisplayId = nextId;
      resetDecoderForDisplaySwitch();
      statusEl.textContent = nextId === null ? 'switching to Display 0...' : `switching to vd:${nextId}...`;
    }
    renderDisplayTabs();
  } catch (_) {
    displayTabError.textContent = 'Failed to reach /api/display';
  } finally {
    switchingDisplay = false;
  }
}

async function fetchActiveDisplay() {
  try {
    const res = await fetch(`/api/display?token=${encodeURIComponent(token)}`, { cache: 'no-store' });
    if (!res.ok) return;
    const data = await res.json();
    activeDisplayId = normalizeDisplayId(data && data.display_id);
    if (Array.isArray(data && data.available_displays)) {
      knownVirtualDisplays = data.available_displays
        .filter((d) => d && normalizeDisplayId(d.display_id) !== null)
        .map((d) => ({
          display_id: d.display_id,
          tab_name: d.tab_name || null,
          package: d.package || null,
          agent_id: d.agent_id || null,
        }))
        .sort((a, b) => a.display_id - b.display_id);
    }
    renderDisplayTabs();
  } catch (_) {
    renderDisplayTabs();
  }
}

function updateVirtualDisplaysFromSnapshot(snap) {
  const byId = new Map();
  const devices = Array.isArray(snap && snap.devices) ? snap.devices : [];
  for (const dev of devices) {
    const devSerial = dev && dev.device_serial ? String(dev.device_serial) : '';
    const leases = Array.isArray(dev && dev.active_leases) ? dev.active_leases : [];
    for (const lease of leases) {
      const serial = lease.device_serial || devSerial;
      if (watchedSerial && serial && serial !== watchedSerial) continue;
      if (!lease.mode || lease.mode.kind !== 'virtual_display') continue;
      const id = normalizeDisplayId(lease.display_id);
      if (id === null || byId.has(id)) continue;
      byId.set(id, {
        display_id: id,
        tab_name: (typeof lease.tab_name === 'string' && lease.tab_name.trim()) ? lease.tab_name.trim() : null,
        package: (typeof lease.mode.package === 'string' && lease.mode.package) ? lease.mode.package : null,
        agent_id: lease.agent_id || null,
      });
    }
  }
  knownVirtualDisplays = Array.from(byId.values()).sort((a, b) => a.display_id - b.display_id);
  if (activeDisplayId !== null && !byId.has(activeDisplayId) && !switchingDisplay) {
    selectDisplay(null);
  }
  renderDisplayTabs();
}

function renderClearingHouseInactive() {
  lastChSnapshot = null;
  knownVirtualDisplays = [];
  renderDisplayTabs();
  chDot.classList.remove('online');
  chStatusText.textContent = 'Offline';
  chModeBadge.textContent = 'standalone';
  chActiveCount.textContent = '0 active';
  chQueueCount.textContent = '0 queued';
  chInactiveMsg.textContent = 'Clearing House inactive (standalone watch)';
  chInactiveMsg.style.display = 'block';
  chGrid.style.display = 'none';
  chActiveList.replaceChildren();
  chQueueList.replaceChildren();
}

function renderClearingHouseSnapshot(snap) {
  updateVirtualDisplaysFromSnapshot(snap);
  const nowMs = estimatedSnapshotNowMs();
  chDot.classList.add('online');
  chStatusText.textContent = 'Online';
  const modeStr = (snap.broker && snap.broker.mode) ? String(snap.broker.mode) : 'local';
  chModeBadge.textContent = modeStr;
  chActiveCount.textContent = `${Number(snap.total_active_leases) || 0} active`;
  chQueueCount.textContent = `${Number(snap.total_queued_tickets) || 0} queued`;
  chInactiveMsg.style.display = 'none';
  chGrid.style.display = 'grid';

  const devices = Array.isArray(snap.devices) ? snap.devices : [];
  const activeNodes = [];
  const queueNodes = [];

  for (const dev of devices) {
    const devSerial = dev && dev.device_serial ? String(dev.device_serial) : '';
    const leases = Array.isArray(dev && dev.active_leases) ? dev.active_leases : [];
    for (const lease of leases) {
      const row = makeEl('div', 'ch-row');
      const top = makeEl('div', 'ch-row-top');
      const left = makeEl('div', 'ch-row-group');
      const serial = lease.device_serial || devSerial || 'unknown';
      left.appendChild(makeEl('span', 'ch-mono', serial));
      const modeDesc = describeSlotMode(lease.mode);
      left.appendChild(makeEl('span', modeDesc.cls, modeDesc.text));
      if (typeof lease.tab_name === 'string' && lease.tab_name.trim()) {
        left.appendChild(makeEl('span', 'ch-badge ch-badge-tab', `tab:${lease.tab_name.trim()}`));
      }
      if (typeof lease.display_id === 'number') {
        left.appendChild(makeEl('span', 'ch-badge ch-badge-disp', `display #${lease.display_id}`));
      }
      top.appendChild(left);
      const remMs = Math.max(0, (Number(lease.expires_at_ms) || 0) - nowMs);
      const ttlEl = makeEl('span', 'ch-meta-text', `TTL ${formatDurationMs(remMs)}`);
      ttlEl.dataset.expiresAtMs = String(Number(lease.expires_at_ms) || 0);
      top.appendChild(ttlEl);

      const meta = makeEl('div', 'ch-row-meta');
      const who = makeEl('div', 'ch-row-group');
      who.appendChild(makeEl('span', 'ch-agent', lease.agent_id || 'anonymous'));
      if (lease.label) {
        who.appendChild(makeEl('span', 'ch-label', lease.label));
      }
      meta.appendChild(who);
      if (lease.host) {
        meta.appendChild(makeEl('span', 'ch-meta-text', lease.host));
      }

      row.appendChild(top);
      row.appendChild(meta);
      activeNodes.push(row);
    }

    const tickets = Array.isArray(dev && dev.queued_tickets) ? dev.queued_tickets : [];
    tickets.forEach((ticket, idx) => {
      const row = makeEl('div', 'ch-row');
      const top = makeEl('div', 'ch-row-top');
      const left = makeEl('div', 'ch-row-group');
      left.appendChild(makeEl('span', 'ch-mono', `#${idx + 1}`));
      const prioDesc = describePriority(ticket.priority);
      left.appendChild(makeEl('span', prioDesc.cls, prioDesc.text));
      const modeDesc = describeSlotMode(ticket.mode);
      left.appendChild(makeEl('span', modeDesc.cls, modeDesc.text));
      top.appendChild(left);
      const waitMs = Math.max(0, nowMs - (Number(ticket.enqueued_at_ms) || nowMs));
      const waitEl = makeEl('span', 'ch-meta-text', `wait ${formatDurationMs(waitMs)}`);
      waitEl.dataset.enqueuedAtMs = String(Number(ticket.enqueued_at_ms) || nowMs);
      top.appendChild(waitEl);

      const meta = makeEl('div', 'ch-row-meta');
      const who = makeEl('div', 'ch-row-group');
      who.appendChild(makeEl('span', 'ch-agent', ticket.agent_id || 'anonymous'));
      if (ticket.label) {
        who.appendChild(makeEl('span', 'ch-label', ticket.label));
      }
      meta.appendChild(who);
      const serial = ticket.device_serial || devSerial;
      if (serial) {
        meta.appendChild(makeEl('span', 'ch-mono', serial));
      }

      row.appendChild(top);
      row.appendChild(meta);
      queueNodes.push(row);
    });
  }

  if (activeNodes.length === 0) {
    chActiveList.replaceChildren(makeEl('div', 'ch-empty', 'No active leases'));
  } else {
    chActiveList.replaceChildren(...activeNodes);
  }

  if (queueNodes.length === 0) {
    chQueueList.replaceChildren(makeEl('div', 'ch-empty', 'Queue empty'));
  } else {
    chQueueList.replaceChildren(...queueNodes);
  }
}

function refreshClearingHouseTimers() {
  if (!lastChSnapshot || document.hidden) return;
  const nowMs = estimatedSnapshotNowMs();
  for (const el of chActiveList.querySelectorAll('[data-expires-at-ms]')) {
    const exp = Number(el.dataset.expiresAtMs) || 0;
    el.textContent = `TTL ${formatDurationMs(Math.max(0, exp - nowMs))}`;
  }
  for (const el of chQueueList.querySelectorAll('[data-enqueued-at-ms]')) {
    const enq = Number(el.dataset.enqueuedAtMs) || nowMs;
    el.textContent = `wait ${formatDurationMs(Math.max(0, nowMs - enq))}`;
  }
}

async function pollClearingHouse() {
  if (document.hidden) return;
  try {
    const res = await fetch(`/api/clearinghouse?token=${encodeURIComponent(token)}`, { cache: 'no-store' });
    if (!res.ok) {
      renderClearingHouseInactive();
      return;
    }
    const data = await res.json();
    if (data && data.available && data.snapshot) {
      lastChSnapshot = data.snapshot;
      lastChReceivedAtMs = Date.now();
      renderClearingHouseSnapshot(data.snapshot);
    } else {
      renderClearingHouseInactive();
    }
  } catch (_) {
    renderClearingHouseInactive();
  }
}

chToggle.onclick = () => {
  const isCollapsed = chCard.classList.toggle('collapsed');
  chToggle.setAttribute('aria-expanded', isCollapsed ? 'false' : 'true');
};

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    tabHiddenPaused = true;
    closePendingVideoFrame();
    if (decoder) {
      try { decoder.close(); } catch (_) {}
      decoder = null;
      decoderCodec = null;
      awaitingKeyframe = true;
    }
  } else {
    tabHiddenPaused = false;
    awaitingKeyframe = true;
    pollClearingHouse();
  }
});

renderDisplayTabs();
fetchActiveDisplay();
pollClearingHouse();
setInterval(pollClearingHouse, 2500);
setInterval(refreshClearingHouseTimers, 1000);

ws.onopen = () => {
  statusEl.textContent = 'live';
  ws.send(JSON.stringify({ type: 'client_caps', webcodecs: supportsWebCodecs }));
};
ws.onclose = () => { statusEl.textContent = 'disconnected'; };
ws.onmessage = (ev) => {
  if (ev.data instanceof ArrayBuffer) {
    handlePmv1Packet(ev.data);
    return;
  }
  const f = JSON.parse(ev.data);
  if (f && f.type === 'display_changed') {
    const nextId = normalizeDisplayId(f.display_id);
    if (nextId !== activeDisplayId) {
      activeDisplayId = nextId;
      resetDecoderForDisplaySwitch();
      statusEl.textContent = nextId === null ? 'switching to Display 0...' : `switching to vd:${nextId}...`;
    }
    renderDisplayTabs();
    return;
  }
  const frameDisplayId = normalizeDisplayId(f.display_id);
  if (frameDisplayId !== activeDisplayId) return;
  devW = f.device_width; devH = f.device_height;
  if (!usingH264) {
    img.src = `data:${f.mime};base64,${f.b64}`;
    frames++;
    const dispPrefix = activeDisplayId === null ? '' : `vd:${activeDisplayId} · `;
    statusEl.textContent = f.read_only
      ? `live (${dispPrefix}read-only · #${frames})`
      : `live (${dispPrefix}interactive · #${frames})`;
  }
};

pauseBtn.onclick = () => {
  paused = !paused;
  pauseBtn.textContent = paused ? 'Resume' : 'Pause';
  ws.send(JSON.stringify({ type: 'set_paused', paused }));
};

const textForm = document.getElementById('textForm');
const textInput = document.getElementById('textInput');
const sendTextBtn = document.getElementById('sendTextBtn');
if (textForm && textInput) {
  textForm.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const text = textInput.value;
    if (!text) return;
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: 'text', text }));
      textInput.value = '';
    }
  });
}

function toDeviceCoords(ev, el) {
  const r = el.getBoundingClientRect();
  const w = r.width > 0 ? r.width : 1;
  const h = r.height > 0 ? r.height : 1;
  const nx = Math.min(1, Math.max(0, (ev.clientX - r.left) / w));
  const ny = Math.min(1, Math.max(0, (ev.clientY - r.top) / h));
  return {
    nx,
    ny,
    x: Math.round(nx * devW),
    y: Math.round(ny * devH),
    clientX: ev.clientX,
    clientY: ev.clientY,
  };
}
function bindPointerTarget(el) {
  el.onpointerdown = (ev) => { downPt = toDeviceCoords(ev, el); };
  el.onpointerup = (ev) => {
    if (!downPt) return;
    const up = toDeviceCoords(ev, el);
    const cssDist = Math.hypot(up.clientX - downPt.clientX, up.clientY - downPt.clientY);
    if (cssDist > 14) {
      ws.send(JSON.stringify({
        type: 'swipe',
        x1: downPt.x,
        y1: downPt.y,
        x2: up.x,
        y2: up.y,
        nx1: downPt.nx,
        ny1: downPt.ny,
        nx2: up.nx,
        ny2: up.ny,
        duration_ms: 260,
      }));
    } else {
      ws.send(JSON.stringify({ type: 'tap', x: up.x, y: up.y, nx: up.nx, ny: up.ny }));
    }
    downPt = null;
  };
}
bindPointerTarget(img);
bindPointerTarget(canvas);
function sendKey(key) { ws.send(JSON.stringify({ type: 'key', key })); }
</script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_watch_auth_accepts_bearer_and_query_token() {
        assert!(is_authorized(
            "GET / HTTP/1.1\r\nAuthorization: Bearer secret123\r\n",
            "/",
            "secret123"
        ));
        assert!(is_authorized(
            "GET /ws?token=secret123 HTTP/1.1\r\n",
            "/ws?token=secret123",
            "secret123"
        ));
        assert!(!is_authorized(
            "GET /ws?token=wrong HTTP/1.1\r\n",
            "/ws?token=wrong",
            "secret123"
        ));
    }

    #[test]
    fn lmi1_webp_frame_encodes_with_lemmein_proto() {
        let mut enc = SessionEncoder::new(false).expect("encoder");
        let bytes = encode_lmi1_webp_frame(&mut enc, 360, 720, vec![1, 2, 3, 4]).expect("encode");
        assert!(bytes.len() > 6);
    }

    #[test]
    fn takeover_state_file_roundtrip_and_resolve() {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-takeover-test-{}",
            std::process::id()
        ));
        let path = dir.join("takeover.json");
        let _ = std::fs::remove_file(&path);

        let req = request_takeover_file(&path, "Approve 2FA prompt", Some("emulator-5554"), 120)
            .expect("request takeover");
        assert!(req.active);
        assert!(req.is_pending_at(req.requested_at_unix));
        assert!(!req.is_pending_at(req.requested_at_unix + 121));

        let loaded = read_takeover_state(&path).expect("read state");
        assert_eq!(loaded.reason, "Approve 2FA prompt");
        assert_eq!(loaded.serial.as_deref(), Some("emulator-5554"));

        let resolved = resolve_takeover_file(&path)
            .expect("resolve")
            .expect("existing state");
        assert!(!resolved.active);
        assert!(resolved.resolved_at_unix.is_some());
        assert!(!resolved.is_pending_at(now_unix_secs()));

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn watch_html_includes_webcodecs_decoder_and_webp_fallback_and_takeover() {
        assert!(WATCH_HTML.contains("'VideoDecoder' in window"));
        assert!(WATCH_HTML.contains("new VideoDecoder"));
        assert!(WATCH_HTML.contains("frame.close()"));
        assert!(WATCH_HTML.contains("fallbackToWebp"));
        assert!(WATCH_HTML.contains("avc1."));
        assert!(WATCH_HTML.contains("/api/takeover"));
        assert!(WATCH_HTML.contains("/api/takeover/resolve"));
        assert!(WATCH_HTML.contains("takeoverBanner"));
    }

    #[test]
    fn watch_server_config_defaults_and_conversion() {
        let cfg = WatchServerConfig::default();
        assert!(cfg.prefer_h264);
        assert_eq!(cfg.video_mode, WatchVideoMode::Auto);
        assert_eq!(cfg.gop_max_duration_secs, DEFAULT_GOP_MAX_DURATION_SECS);
        assert_eq!(cfg.gop_max_bytes, DEFAULT_GOP_MAX_BYTES);
        assert!(cfg.clearinghouse_status.is_none());

        let webp_cfg = WatchServerConfig::from(WatchOptions::default());
        assert!(!webp_cfg.prefer_h264);
        assert_eq!(webp_cfg.video_mode, WatchVideoMode::WebPOnly);
        assert!(webp_cfg.clearinghouse_status.is_none());
    }

    #[test]
    fn watch_html_includes_clearinghouse_panel_and_safe_dom_escaping() {
        assert!(WATCH_HTML.contains("/api/clearinghouse"));
        assert!(WATCH_HTML.contains("chCard"));
        assert!(WATCH_HTML.contains("chActiveList"));
        assert!(WATCH_HTML.contains("chQueueList"));
        assert!(WATCH_HTML.contains("Active Slots"));
        assert!(WATCH_HTML.contains("FIFO Queue"));
        assert!(WATCH_HTML.contains("Clearing House inactive (standalone watch)"));
        assert!(WATCH_HTML.contains("2500"));
        assert!(WATCH_HTML.contains("VD:"));
        assert!(WATCH_HTML.contains("EXCLUSIVE"));
        assert!(WATCH_HTML.contains("'RO'"));
        assert!(WATCH_HTML.contains("document.createElement"));
        assert!(WATCH_HTML.contains(".textContent"));
        assert!(!WATCH_HTML.contains("innerHTML"));
        assert!(!WATCH_HTML.contains("outerHTML"));
        assert!(!WATCH_HTML.contains("insertAdjacentHTML"));
    }

    fn mock_broker_snapshot() -> BrokerStatusSnapshot {
        use papz_mobile_core::clearinghouse::{
            ActiveLease, BrokerEndpointInfo, DeviceSlotStatus, QueuePriority, QueuedTicket,
            SchedulerConfig, SlotMode,
        };

        BrokerStatusSnapshot {
            timestamp_ms: 1_700_000_000_000,
            broker: BrokerEndpointInfo {
                version: "0.1.0".to_string(),
                pid: 4242,
                uptime_ms: 60_000,
                mode: "local+lan-tls".to_string(),
                socket_path: Some("/tmp/papz-ch.sock".to_string()),
                lan_listen_addr: Some("127.0.0.1:9443".to_string()),
                local_host: "localhost".to_string(),
            },
            config: SchedulerConfig::default(),
            total_active_leases: 2,
            total_queued_tickets: 1,
            devices: vec![DeviceSlotStatus {
                device_serial: "emulator-5554".to_string(),
                max_virtual_displays: 3,
                active_virtual_displays: 1,
                has_exclusive: false,
                active_leases: vec![
                    ActiveLease {
                        lease_id: "lease-vd-1".to_string(),
                        device_serial: "emulator-5554".to_string(),
                        mode: SlotMode::VirtualDisplay {
                            package: "com.example.shop".to_string(),
                        },
                        agent_id: "agent-alpha".to_string(),
                        label: "<script>alert(1)</script>".to_string(),
                        pid: Some(1234),
                        host: "localhost".to_string(),
                        display_id: Some(2),
                        tab_name: Some("shop-tab".to_string()),
                        keep_alive: true,
                        acquired_at_ms: 1_699_999_990_000,
                        expires_at_ms: 1_700_000_110_000,
                        last_heartbeat_ms: 1_700_000_000_000,
                        ttl_secs: 120,
                    },
                    ActiveLease {
                        lease_id: "lease-ro-1".to_string(),
                        device_serial: "emulator-5554".to_string(),
                        mode: SlotMode::ReadOnlyShared,
                        agent_id: "agent-telemetry".to_string(),
                        label: "logcat".to_string(),
                        pid: Some(1235),
                        host: "localhost".to_string(),
                        display_id: None,
                        tab_name: None,
                        keep_alive: false,
                        acquired_at_ms: 1_699_999_995_000,
                        expires_at_ms: 1_700_000_055_000,
                        last_heartbeat_ms: 1_700_000_000_000,
                        ttl_secs: 60,
                    },
                ],
                queued_tickets: vec![QueuedTicket {
                    ticket_id: "ticket-1".to_string(),
                    device_serial: "emulator-5554".to_string(),
                    mode: SlotMode::ExclusiveDevice,
                    priority: QueuePriority::High,
                    agent_id: "agent-beta".to_string(),
                    label: "qa-matrix".to_string(),
                    pid: Some(2345),
                    host: "localhost".to_string(),
                    ttl_secs: 180,
                    tab_name: None,
                    keep_alive: false,
                    enqueued_at_ms: 1_699_999_985_000,
                }],
            }],
        }
    }

    fn make_test_watch_state(
        token: &str,
        provider: Option<ClearingHouseStatusProvider>,
    ) -> Arc<WatchState> {
        make_test_watch_state_with_hooks(token, provider, None, None, None)
    }

    fn make_test_watch_state_with_hooks(
        token: &str,
        provider: Option<ClearingHouseStatusProvider>,
        initial_display_id: Option<u32>,
        frame_provider: Option<DisplayFrameProvider>,
        on_display_change: Option<DisplayChangeCallback>,
    ) -> Arc<WatchState> {
        use papz_mobile_adb::{AdbClient, AdbWire};

        let wire = AdbWire::new(
            "127.0.0.1".to_string(),
            1,
            Duration::from_millis(50),
            Duration::from_millis(50),
            false,
        );
        let device = AdbClient::with_wire(wire).device("emulator-5554");
        let (webp_tx, _) = broadcast::channel::<Arc<String>>(8);
        let (video_tx, _) = broadcast::channel::<Bytes>(8);
        let normalized_init = normalize_display_id(initial_display_id);
        let (active_display_tx, _) = watch::channel(normalized_init);
        Arc::new(WatchState {
            expected_token: token.to_string(),
            backend: Arc::new(AndroidWatchBackend::new(device)),
            logical_dims: AtomicU64::new(pack_dims(1080, 2400)),
            webp_tx,
            latest_webp: Mutex::new(None),
            video_tx,
            h264_init: Mutex::new(H264InitCache::default()),
            gop_ring: Mutex::new(GopRingBuffer::new(
                DEFAULT_GOP_MAX_DURATION_SECS,
                DEFAULT_GOP_MAX_BYTES,
            )),
            last_h264_unix: AtomicU64::new(0),
            webp_fallback_clients: AtomicUsize::new(0),
            paused: AtomicBool::new(false),
            recorder: None,
            read_only: false,
            h264_enabled: false,
            clearinghouse_status: provider,
            initial_display_id: normalized_init,
            active_display_tx,
            frame_provider,
            on_display_change,
            takeover_state_path: None,
        })
    }

    async fn send_http_request(state: Arc<WatchState>, raw_req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            handle_connection(stream, state).await.expect("handle_connection");
        });

        let mut client = TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(raw_req.as_bytes())
            .await
            .expect("write request");
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.expect("read response");
        server.await.expect("server join");
        String::from_utf8(resp).expect("utf8 response")
    }

    #[tokio::test]
    async fn watch_server_config_with_clearinghouse_provider_and_debug() {
        let expected = mock_broker_snapshot();
        let snap_clone = expected.clone();
        let provider: ClearingHouseStatusProvider = Arc::new(move || {
            let s = snap_clone.clone();
            Box::pin(async move { Some(s) })
        });
        let cfg = WatchServerConfig::default().with_clearinghouse_status(provider);
        let debug_str = format!("{cfg:?}");
        assert!(debug_str.contains("WatchServerConfig"));
        assert!(debug_str.contains("<provider>"));

        let got = (cfg.clearinghouse_status.expect("provider"))().await;
        assert_eq!(got, Some(expected));
    }

    #[tokio::test]
    async fn clearinghouse_endpoint_rejects_unauthenticated_requests() {
        let state = make_test_watch_state("tok-secret-42", None);
        let resp = send_http_request(
            Arc::clone(&state),
            "GET /api/clearinghouse HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let bad_resp = send_http_request(
            state,
            "GET /api/clearinghouse?token=wrong HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(bad_resp.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    }

    #[tokio::test]
    async fn clearinghouse_endpoint_returns_unavailable_when_unconfigured() {
        let state = make_test_watch_state("tok-secret-42", None);
        let resp = send_http_request(
            state,
            "GET /api/clearinghouse?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(resp.contains("Cache-Control: no-store\r\n"));

        let (_, body) = resp.split_once("\r\n\r\n").expect("http body");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("json body");
        assert_eq!(parsed["available"], serde_json::json!(false));
        assert!(parsed["snapshot"].is_null());
    }

    #[tokio::test]
    async fn clearinghouse_endpoint_returns_live_snapshot_with_bearer_auth() {
        let expected = mock_broker_snapshot();
        let snap_clone = expected.clone();
        let provider: ClearingHouseStatusProvider = Arc::new(move || {
            let s = snap_clone.clone();
            Box::pin(async move { Some(s) })
        });
        let state = make_test_watch_state("tok-secret-42", Some(provider));
        let resp = send_http_request(
            state,
            "GET /api/clearinghouse HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-secret-42\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(resp.contains("Cache-Control: no-store\r\n"));

        let (_, body) = resp.split_once("\r\n\r\n").expect("http body");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("json body");
        assert_eq!(parsed["available"], serde_json::json!(true));
        let roundtrip: BrokerStatusSnapshot =
            serde_json::from_value(parsed["snapshot"].clone()).expect("snapshot roundtrip");
        assert_eq!(roundtrip, expected);
    }

    #[test]
    fn watch_html_includes_display_switcher_and_zero_unsafe_dom() {
        assert!(WATCH_HTML.contains("/api/display"));
        assert!(WATCH_HTML.contains("displayTabs"));
        assert!(WATCH_HTML.contains("displayTabList"));
        assert!(WATCH_HTML.contains("Main (Display 0)"));
        assert!(WATCH_HTML.contains("tab_name"));
        assert!(WATCH_HTML.contains("shortPackageName"));
        assert!(WATCH_HTML.contains("display_changed"));
        assert!(WATCH_HTML.contains("vd:"));
        assert!(WATCH_HTML.contains("document.createElement"));
        assert!(WATCH_HTML.contains(".textContent"));
        assert!(!WATCH_HTML.contains("innerHTML"));
        assert!(!WATCH_HTML.contains("outerHTML"));
        assert!(!WATCH_HTML.contains("insertAdjacentHTML"));
        assert!(!WATCH_HTML.contains("document.write"));
        assert!(!WATCH_HTML.contains("eval("));
    }

    #[test]
    fn parse_webp_dimensions_handles_vp8_vp8l_and_vp8x() {
        // VP8X (720 x 1600)
        let mut vp8x = vec![0u8; 30];
        vp8x[0..4].copy_from_slice(b"RIFF");
        vp8x[8..12].copy_from_slice(b"WEBP");
        vp8x[12..16].copy_from_slice(b"VP8X");
        let w_m1: u32 = 720 - 1;
        let h_m1: u32 = 1600 - 1;
        vp8x[24..27].copy_from_slice(&w_m1.to_le_bytes()[0..3]);
        vp8x[27..30].copy_from_slice(&h_m1.to_le_bytes()[0..3]);
        assert_eq!(parse_webp_dimensions(&vp8x), Some((720, 1600)));

        // VP8 lossy (360 x 800)
        let mut vp8 = vec![0u8; 30];
        vp8[0..4].copy_from_slice(b"RIFF");
        vp8[8..12].copy_from_slice(b"WEBP");
        vp8[12..16].copy_from_slice(b"VP8 ");
        vp8[23..26].copy_from_slice(&[0x9d, 0x01, 0x2a]);
        vp8[26..28].copy_from_slice(&360u16.to_le_bytes());
        vp8[28..30].copy_from_slice(&800u16.to_le_bytes());
        assert_eq!(parse_webp_dimensions(&vp8), Some((360, 800)));

        // VP8L lossless (540 x 960)
        let mut vp8l = vec![0u8; 25];
        vp8l[0..4].copy_from_slice(b"RIFF");
        vp8l[8..12].copy_from_slice(b"WEBP");
        vp8l[12..16].copy_from_slice(b"VP8L");
        vp8l[20] = 0x2f;
        let packed: u32 = (540 - 1) | ((960 - 1) << 14);
        vp8l[21..25].copy_from_slice(&packed.to_le_bytes());
        assert_eq!(parse_webp_dimensions(&vp8l), Some((540, 960)));

        assert_eq!(parse_webp_dimensions(b"not-a-webp"), None);
    }

    #[tokio::test]
    async fn display_endpoint_rejects_unauthenticated_get_and_post() {
        let state = make_test_watch_state("tok-secret-42", None);
        let get_no_auth = send_http_request(
            Arc::clone(&state),
            "GET /api/display HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(get_no_auth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));

        let post_bad_auth = send_http_request(
            state,
            "POST /api/display?token=wrong HTTP/1.1\r\nHost: localhost\r\nContent-Length: 19\r\n\r\n{\"display_id\":null}",
        )
        .await;
        assert!(post_bad_auth.starts_with("HTTP/1.1 401 Unauthorized\r\n"));
    }

    #[tokio::test]
    async fn display_endpoint_switches_between_main_and_active_virtual_display() {
        let snap = mock_broker_snapshot();
        let provider: ClearingHouseStatusProvider = Arc::new(move || {
            let s = snap.clone();
            Box::pin(async move { Some(s) })
        });
        let switched_log: Arc<Mutex<Vec<Option<u32>>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = Arc::clone(&switched_log);
        let cb: DisplayChangeCallback = Arc::new(move |disp| {
            let l = Arc::clone(&log_clone);
            Box::pin(async move {
                l.lock().await.push(disp);
            })
        });
        let state = make_test_watch_state_with_hooks(
            "tok-secret-42",
            Some(provider),
            None,
            None,
            Some(cb),
        );
        let mut ws_rx = state.webp_tx.subscribe();
        let mut disp_rx = state.active_display_tx.subscribe();

        // 1. GET /api/display reports Main (Display 0) + active VirtualDisplay #2.
        let get_resp = send_http_request(
            Arc::clone(&state),
            "GET /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(get_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(get_resp.contains("Cache-Control: no-store\r\n"));
        let (_, get_body) = get_resp.split_once("\r\n\r\n").expect("get body");
        let get_json: serde_json::Value = serde_json::from_str(get_body).expect("get json");
        assert!(get_json["display_id"].is_null());
        assert_eq!(get_json["label"], serde_json::json!("Main (Display 0)"));
        let avail = get_json["available_displays"].as_array().expect("available array");
        assert_eq!(avail.len(), 2);
        assert!(avail[0]["display_id"].is_null());
        assert_eq!(avail[1]["display_id"], serde_json::json!(2));
        assert_eq!(avail[1]["label"], serde_json::json!("shop-tab"));
        assert_eq!(avail[1]["tab_name"], serde_json::json!("shop-tab"));
        assert_eq!(avail[1]["package"], serde_json::json!("com.example.shop"));
        assert_eq!(
            format_display_label(Some(3), None, Some("com.example.chat")),
            "chat · vd:3"
        );

        // 2. POST /api/display -> switch to VirtualDisplay #2 via Bearer auth.
        let post_body = r#"{"display_id":2}"#;
        let post_req = format!(
            "POST /api/display HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer tok-secret-42\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            post_body.len(),
            post_body
        );
        let post_resp = send_http_request(Arc::clone(&state), &post_req).await;
        assert!(post_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(post_resp.contains("Cache-Control: no-store\r\n"));
        let (_, body) = post_resp.split_once("\r\n\r\n").expect("post body");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("post json");
        assert_eq!(parsed["ok"], serde_json::json!(true));
        assert_eq!(parsed["display_id"], serde_json::json!(2));
        assert_eq!(state.current_display(), Some(2));
        assert!(disp_rx.has_changed().expect("watch changed"));
        assert_eq!(*disp_rx.borrow_and_update(), Some(2));

        let ws_evt = ws_rx.try_recv().expect("display_changed ws broadcast");
        let evt_json: serde_json::Value = serde_json::from_str(&ws_evt).expect("ws evt json");
        assert_eq!(evt_json["type"], serde_json::json!("display_changed"));
        assert_eq!(evt_json["display_id"], serde_json::json!(2));

        // 3. POST /api/display with `null` switches back to Display 0 (`None`).
        let back_body = r#"{"display_id":null}"#;
        let back_req = format!(
            "POST /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            back_body.len(),
            back_body
        );
        let back_resp = send_http_request(Arc::clone(&state), &back_req).await;
        assert!(back_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body) = back_resp.split_once("\r\n\r\n").expect("back body");
        let parsed: serde_json::Value = serde_json::from_str(body).expect("back json");
        assert_eq!(parsed["ok"], serde_json::json!(true));
        assert!(parsed["display_id"].is_null());
        assert_eq!(state.current_display(), None);

        // 4. Explicit `0` normalizes cleanly to `None` (Main Display 0).
        let zero_body = r#"{"display_id":0}"#;
        let zero_req = format!(
            "POST /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            zero_body.len(),
            zero_body
        );
        let zero_resp = send_http_request(Arc::clone(&state), &zero_req).await;
        assert!(zero_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(state.current_display(), None);

        // Callback observed `None -> Some(2) -> None` (idempotent `0` did not re-fire).
        assert_eq!(*switched_log.lock().await, vec![Some(2), None]);
    }

    #[tokio::test]
    async fn display_endpoint_rejects_invalid_and_inactive_display_ids() {
        let snap = mock_broker_snapshot();
        let provider: ClearingHouseStatusProvider = Arc::new(move || {
            let s = snap.clone();
            Box::pin(async move { Some(s) })
        });
        let state = make_test_watch_state("tok-secret-42", Some(provider));

        for invalid_body in [
            r#"{"display_id":99}"#,
            r#"{"display_id":-1}"#,
            r#"{"display_id":"2"}"#,
            r#"{"display_id":2.5}"#,
            r#"{"display_id":4294967296}"#,
            r#"{}"#,
            r#"not-json"#,
        ] {
            let req = format!(
                "POST /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                invalid_body.len(),
                invalid_body
            );
            let resp = send_http_request(Arc::clone(&state), &req).await;
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "expected 400 for body {invalid_body}, got: {resp}"
            );
            assert!(resp.contains("Cache-Control: no-store\r\n"));
            assert_eq!(state.current_display(), None);
        }

        // Unsupported HTTP method -> 405 Method Not Allowed.
        let del_resp = send_http_request(
            Arc::clone(&state),
            "DELETE /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(del_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        // Oversized body -> 413 Payload Too Large.
        let huge_req = format!(
            "POST /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            MAX_API_BODY_BYTES + 1
        );
        let huge_resp = send_http_request(Arc::clone(&state), &huge_req).await;
        assert!(huge_resp.starts_with("HTTP/1.1 413 Payload Too Large\r\n"));

        // Standalone watch (no Clearing House, unreachable ADB) fails closed on unknown VD.
        let standalone = make_test_watch_state("tok-secret-42", None);
        let vd_body = r#"{"display_id":2}"#;
        let vd_req = format!(
            "POST /api/display?token=tok-secret-42 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
            vd_body.len(),
            vd_body
        );
        let standalone_resp = send_http_request(standalone, &vd_req).await;
        assert!(standalone_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    }

    #[tokio::test]
    async fn display_frame_provider_receives_switched_display_target() {
        use papz_mobile_adb::{AdbClient, AdbWire};

        let wire = AdbWire::new(
            "127.0.0.1".to_string(),
            1,
            Duration::from_millis(50),
            Duration::from_millis(50),
            false,
        );
        let device = AdbClient::with_wire(wire).device("emulator-5554");

        let seen_displays: Arc<Mutex<Vec<Option<u32>>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen_displays);
        let frame_provider: DisplayFrameProvider = Arc::new(move |display_id, _max_dim, _q| {
            let seen = Arc::clone(&seen_clone);
            Box::pin(async move {
                seen.lock().await.push(display_id);
                let (dw, dh) = if display_id.is_some() {
                    (720, 1600)
                } else {
                    (1080, 2400)
                };
                Some(WatchDisplayFrame {
                    width: dw,
                    height: dh,
                    device_width: dw,
                    device_height: dh,
                    webp_bytes: vec![0x52, 0x49, 0x46, 0x46],
                })
            })
        });

        let opts = WatchOptions {
            bind_addr: "127.0.0.1:0".to_string(),
            fps: 15.0,
            token: Some("tok-frame-test".to_string()),
            ..WatchOptions::default()
        };
        let cfg = WatchServerConfig::from(opts).with_frame_provider(frame_provider);
        let debug_str = format!("{cfg:?}");
        assert!(debug_str.contains("frame_provider: Some(\"<provider>\")"));

        let (handle, server_task) = start_watch_server(device, cfg).await.expect("start server");
        let mut frame_rx = handle.state.webp_tx.subscribe();

        // Wait for initial Display 0 capture.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if seen_displays.lock().await.contains(&None) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(seen_displays.lock().await.contains(&None));

        // Switch active display to VD #2 and confirm frame_provider receives Some(2) & broadcasts it.
        handle.set_active_display(Some(2)).await;
        assert_eq!(handle.active_display(), Some(2));

        let mut saw_vd2_frame = false;
        let vd_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < vd_deadline {
            if let Ok(Ok(msg)) =
                tokio::time::timeout(Duration::from_millis(200), frame_rx.recv()).await
            {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&msg) {
                    if val.get("b64").is_some() && val["display_id"] == serde_json::json!(2) {
                        assert_eq!(val["device_width"], serde_json::json!(720));
                        assert_eq!(val["device_height"], serde_json::json!(1600));
                        saw_vd2_frame = true;
                        break;
                    }
                }
            }
        }
        assert!(seen_displays.lock().await.contains(&Some(2)));
        assert!(saw_vd2_frame, "expected WebP frame broadcast for display_id=2");

        handle.shutdown();
        let _ = server_task.await;
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum MockInputEvent {
        Tap(i32, i32, Option<u32>),
        Swipe(i32, i32, i32, i32, u32, Option<u32>),
        InputText(String, Option<u32>),
        PressKey(MobileKey, Option<u32>),
    }

    #[derive(Debug, Error)]
    #[error("mock driver error: {0}")]
    struct MockDriverError(String);

    struct MockIosDriver {
        serial: String,
        logical_w: Option<u32>,
        logical_h: Option<u32>,
        png_frame: std::sync::Mutex<Vec<u8>>,
        screenshot_calls: AtomicUsize,
        events: Mutex<Vec<MockInputEvent>>,
    }

    impl MockIosDriver {
        fn new(serial: &str, logical_w: Option<u32>, logical_h: Option<u32>, initial_png: Vec<u8>) -> Self {
            Self {
                serial: serial.to_string(),
                logical_w,
                logical_h,
                png_frame: std::sync::Mutex::new(initial_png),
                screenshot_calls: AtomicUsize::new(0),
                events: Mutex::new(Vec::new()),
            }
        }

        fn set_png(&self, png: Vec<u8>) {
            *self.png_frame.lock().expect("png lock") = png;
        }

        fn screenshot_count(&self) -> usize {
            self.screenshot_calls.load(Ordering::Relaxed)
        }
    }

    impl DeviceDriver for MockIosDriver {
        type Error = MockDriverError;

        fn platform(&self) -> Platform {
            Platform::Ios
        }

        fn serial(&self) -> &str {
            &self.serial
        }

        fn capabilities(&self) -> papz_mobile_core::DriverCapabilities {
            papz_mobile_core::DriverCapabilities {
                ios_native: true,
                clipboard: true,
                telemetry: true,
                ..papz_mobile_core::DriverCapabilities::default()
            }
        }

        async fn device_details(&self) -> Result<papz_mobile_core::DeviceDetails, Self::Error> {
            Ok(papz_mobile_core::DeviceDetails {
                info: DeviceInfo {
                    serial: self.serial.clone(),
                    platform: Platform::Ios,
                    transport: papz_mobile_core::Transport::Usb,
                    state: papz_mobile_core::DeviceState::Online,
                    model: Some("iPad14,3".to_string()),
                    product: Some("iPad".to_string()),
                    device_name: Some("Test Retina iPad".to_string()),
                    transport_id: None,
                },
                os_version: Some("18.4".to_string()),
                api_level: None,
                screen_width: self.logical_w,
                screen_height: self.logical_h,
                density_dpi: Some(320),
                foreground_package: Some("com.example.demo".to_string()),
                foreground_activity: None,
            })
        }

        async fn capture_screenshot_png(
            &self,
            _display_id: Option<u32>,
        ) -> Result<Vec<u8>, Self::Error> {
            self.screenshot_calls.fetch_add(1, Ordering::Relaxed);
            Ok(self.png_frame.lock().expect("png lock").clone())
        }

        async fn dump_ui_hierarchy(&self, _display_id: Option<u32>) -> Result<String, Self::Error> {
            Ok("{}".to_string())
        }

        async fn tap(&self, x: i32, y: i32, display_id: Option<u32>) -> Result<(), Self::Error> {
            self.events
                .lock()
                .await
                .push(MockInputEvent::Tap(x, y, display_id));
            Ok(())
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
            self.events
                .lock()
                .await
                .push(MockInputEvent::Swipe(x1, y1, x2, y2, duration_ms, display_id));
            Ok(())
        }

        async fn input_text(
            &self,
            text: &str,
            display_id: Option<u32>,
        ) -> Result<(), Self::Error> {
            self.events
                .lock()
                .await
                .push(MockInputEvent::InputText(text.to_string(), display_id));
            Ok(())
        }

        async fn press_key(
            &self,
            key: MobileKey,
            display_id: Option<u32>,
        ) -> Result<(), Self::Error> {
            self.events
                .lock()
                .await
                .push(MockInputEvent::PressKey(key, display_id));
            Ok(())
        }
    }

    /// Generates a real PNG with distinct directional gradients so `dHash` reliably separates
    /// `variant = 0` from `variant = 1` while matching identical variants with distance `0`.
    fn make_distinct_pattern_png(width: u32, height: u32, variant: u8) -> Vec<u8> {
        use image::{ImageFormat, Rgba, RgbaImage};
        use std::io::Cursor;

        let mut img = RgbaImage::new(width, height);
        let w = width.max(1);
        let h = height.max(1);
        for (x, y, px) in img.enumerate_pixels_mut() {
            let luma = match variant {
                0 => {
                    // Horizontal bright-left-to-dark-right bands + top highlight.
                    let gx = ((w - 1 - x) * 255 / w) as u8;
                    if y < h / 2 {
                        gx
                    } else {
                        gx / 3
                    }
                }
                _ => {
                    // Inverted horizontal dark-left-to-bright-right bands + bottom highlight.
                    let gx = (x * 255 / w) as u8;
                    if y >= h / 2 {
                        gx
                    } else {
                        gx / 3
                    }
                }
            };
            *px = Rgba([luma, luma.saturating_add(10), 255 - luma / 2, 255]);
        }
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Png)
            .expect("encode test png");
        buf.into_inner()
    }

    async fn http_raw_exchange(addr: SocketAddr, raw_req: &str) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect watch server");
        stream
            .write_all(raw_req.as_bytes())
            .await
            .expect("write http request");
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .await
            .expect("read http response");
        String::from_utf8(resp).expect("utf8 http response")
    }

    #[test]
    fn map_normalized_to_logical_retina_ipad_and_iphone_and_clamping() {
        // 2.0x Retina iPad: 768x1024 logical (1536x2048 px) -> (0.5, 0.25) MUST be (384, 256), NOT (768, 512).
        let ipad_pt = map_normalized_to_logical(0.5, 0.25, 768, 1024);
        assert_eq!(ipad_pt, (384, 256));
        assert_ne!(ipad_pt, (768, 512));

        // 3.0x iPhone: 393x852 logical (1179x2556 px).
        assert_eq!(map_normalized_to_logical(0.5, 0.5, 393, 852), (197, 426));
        assert_eq!(map_normalized_to_logical(0.25, 0.75, 393, 852), (98, 639));

        // Clamping out-of-range and non-finite coordinates.
        assert_eq!(map_normalized_to_logical(-0.5, 1.5, 768, 1024), (0, 1024));
        assert_eq!(
            map_normalized_to_logical(f64::NAN, f64::INFINITY, 768, 1024),
            (0, 0)
        );
    }

    #[test]
    fn orient_logical_dimensions_handles_portrait_and_landscape() {
        assert_eq!(orient_logical_dimensions(768, 1024, 540, 720), (768, 1024));
        assert_eq!(orient_logical_dimensions(768, 1024, 720, 540), (1024, 768));
        assert_eq!(orient_logical_dimensions(1024, 768, 540, 720), (768, 1024));
        assert_eq!(orient_logical_dimensions(768, 1024, 500, 500), (768, 1024));
    }

    #[test]
    fn parse_viewer_key_handles_ios_and_android_variants() {
        assert_eq!(parse_viewer_key("Home"), Some(MobileKey::Home));
        assert_eq!(parse_viewer_key("Back"), Some(MobileKey::Back));
        assert_eq!(parse_viewer_key("VolumeUp"), Some(MobileKey::VolumeUp));
        assert_eq!(parse_viewer_key("volume_up"), Some(MobileKey::VolumeUp));
        assert_eq!(parse_viewer_key("VolumeDown"), Some(MobileKey::VolumeDown));
        assert_eq!(parse_viewer_key("volume_down"), Some(MobileKey::VolumeDown));
        assert_eq!(parse_viewer_key("Power"), Some(MobileKey::Power));
        assert_eq!(parse_viewer_key("Recents"), Some(MobileKey::Recents));
        assert_eq!(parse_viewer_key("switcher"), Some(MobileKey::Recents));
        assert_eq!(parse_viewer_key("unknown_key"), None);
    }

    #[test]
    fn render_watch_html_adapts_toolbar_for_ios_and_android() {
        let android_state = make_test_watch_state("tok-android", None);
        let android_html = render_watch_html(&android_state);
        assert!(android_html.contains(r#"data-platform="android""#));
        assert!(android_html.contains(r#"data-virtual-displays="true""#));
        assert!(android_html.contains(">Android<"));
        assert!(android_html.contains(">Recents<"));
        assert!(android_html.contains("textInput"));

        let ios_driver = Arc::new(MockIosDriver::new(
            "00008110-RETINA-IPAD",
            Some(768),
            Some(1024),
            Vec::new(),
        ));
        let ios_backend = Arc::new(DeviceDriverWatchBackend::new(ios_driver));
        let (webp_tx, _) = broadcast::channel::<Arc<String>>(4);
        let (video_tx, _) = broadcast::channel::<Bytes>(4);
        let (active_display_tx, _) = watch::channel(None);
        let ios_state = WatchState {
            expected_token: "tok-ios".to_string(),
            backend: ios_backend,
            logical_dims: AtomicU64::new(pack_dims(768, 1024)),
            webp_tx,
            latest_webp: Mutex::new(None),
            video_tx,
            h264_init: Mutex::new(H264InitCache::default()),
            gop_ring: Mutex::new(GopRingBuffer::new(
                DEFAULT_GOP_MAX_DURATION_SECS,
                DEFAULT_GOP_MAX_BYTES,
            )),
            last_h264_unix: AtomicU64::new(0),
            webp_fallback_clients: AtomicUsize::new(0),
            paused: AtomicBool::new(false),
            recorder: None,
            read_only: false,
            h264_enabled: false,
            clearinghouse_status: None,
            initial_display_id: None,
            active_display_tx,
            frame_provider: None,
            on_display_change: None,
            takeover_state_path: None,
        };
        let ios_html = render_watch_html(&ios_state);
        assert!(ios_html.contains(r#"data-platform="ios""#));
        assert!(ios_html.contains(r#"data-virtual-displays="false""#));
        assert!(ios_html.contains(">iOS<"));
        assert!(ios_html.contains("id=\"homeBtn\""));
        assert!(ios_html.contains(">Switcher<"));
        assert!(ios_html.contains("Vol+"));
        assert!(ios_html.contains("Vol-"));
        assert!(ios_html.contains("Power"));
        assert!(ios_html.contains("00008110-RETINA-IPAD"));
        assert!(!ios_html.contains("innerHTML"));
    }

    #[tokio::test]
    async fn ios_driver_watch_ws_frames_dhash_dedup_logical_coords_and_takeover() {
        // 1. Create mock 2.0x Retina iPad driver: 768x1024 logical points, 1536x2048 physical PNGs.
        let png_a = make_distinct_pattern_png(1536, 2048, 0);
        let png_b = make_distinct_pattern_png(1536, 2048, 1);
        assert!(
            dhash_distance(
                &compute_dhash(&png_a).expect("dhash a"),
                &compute_dhash(&png_b).expect("dhash b")
            ) > 0,
            "test fixture PNGs must have distinct dHash values"
        );

        let driver = Arc::new(MockIosDriver::new(
            "00008110-IPAD-TEST",
            Some(768),
            Some(1024),
            png_a,
        ));
        let info = DeviceInfo {
            serial: "00008110-IPAD-TEST".to_string(),
            platform: Platform::Ios,
            transport: papz_mobile_core::Transport::Usb,
            state: papz_mobile_core::DeviceState::Online,
            model: Some("iPad14,3".to_string()),
            product: Some("iPad".to_string()),
            device_name: Some("Test Retina iPad".to_string()),
            transport_id: None,
        };

        let tmp_dir = std::env::temp_dir().join(format!(
            "papz-mobile-ios-watch-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let lmirec_path = tmp_dir.join("ios-session.lmirec");
        let takeover_path = tmp_dir.join("takeover.json");
        let _ = std::fs::remove_file(&lmirec_path);
        let _ = std::fs::remove_file(&takeover_path);

        let token = "tok-ios-retina-42";
        let opts = WatchOptions {
            bind_addr: "127.0.0.1:0".to_string(),
            fps: 15.0,
            max_dimension: 720,
            quality: 75,
            read_only: false,
            token: Some(token.to_string()),
            record_lmirec: Some(lmirec_path.clone()),
        };
        let cfg = WatchServerConfig::default()
            .with_takeover_state_path(takeover_path.clone());
        let cfg = WatchServerConfig { options: opts, ..cfg };

        let (handle, server_task) = start_watch_driver(Arc::clone(&driver), Some(info), cfg)
            .await
            .expect("start_watch_driver");
        assert_eq!(handle.platform(), Platform::Ios);
        assert_eq!(handle.logical_size(), (768, 1024));

        // 2. Connect real WebSocket client and verify first BroadcastFrame + LMI1 WebP payload.
        let ws_url = format!("ws://{}/ws?token={token}", handle.local_addr());
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect ws");
        let (mut ws_sink, mut ws_rx) = ws_stream.split();

        let mut first_frame: Option<serde_json::Value> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(Ok(Message::Text(txt)))) =
                tokio::time::timeout(Duration::from_millis(500), ws_rx.next()).await
            {
                let val: serde_json::Value = serde_json::from_str(&txt).expect("ws json");
                if val.get("b64").is_some() {
                    first_frame = Some(val);
                    break;
                }
            }
        }
        let frame1 = first_frame.expect("expected initial WebP frame over WebSocket");
        assert_eq!(frame1["platform"], serde_json::json!("ios"));
        assert_eq!(frame1["device_width"], serde_json::json!(768));
        assert_eq!(frame1["device_height"], serde_json::json!(1024));
        assert_eq!(frame1["mime"], serde_json::json!("image/webp"));
        let w1 = frame1["width"].as_u64().expect("width") as u32;
        let h1 = frame1["height"].as_u64().expect("height") as u32;
        assert!(w1 <= 720 && h1 <= 720 && h1 > w1);
        let webp_bytes1 = base64::engine::general_purpose::STANDARD
            .decode(frame1["b64"].as_str().expect("b64"))
            .expect("decode webp b64");
        assert!(webp_bytes1.starts_with(b"RIFF") && &webp_bytes1[8..12] == b"WEBP");

        // Verify LMI1 framing encodes the captured WebP cleanly.
        let mut lmi_enc = SessionEncoder::new(false).expect("lmi1 encoder");
        let lmi_bytes = encode_lmi1_webp_frame(&mut lmi_enc, w1, h1, webp_bytes1)
            .expect("encode LMI1 WebP frame");
        assert!(lmi_bytes.len() > 16);

        // 3. Verify dHash idle deduplication: wait for >= 3 more capture polls while idle;
        //    ZERO duplicate frames must be broadcast over WebSocket.
        let before_polls = driver.screenshot_count();
        let poll_wait = tokio::time::Instant::now() + Duration::from_secs(10);
        while driver.screenshot_count() < before_polls + 3
            && tokio::time::Instant::now() < poll_wait
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            driver.screenshot_count() >= before_polls + 3,
            "expected capture loop to keep polling while idle"
        );
        let dup = tokio::time::timeout(Duration::from_millis(120), ws_rx.next()).await;
        assert!(
            dup.is_err(),
            "idle screen with identical dHash must NOT broadcast duplicate WebSocket frames"
        );

        // 4. Switch mock PNG to visually distinct variant B -> verify new frame IS broadcast.
        driver.set_png(png_b);
        let mut saw_frame2 = false;
        let frame2_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < frame2_deadline {
            if let Ok(Some(Ok(Message::Text(txt)))) =
                tokio::time::timeout(Duration::from_millis(500), ws_rx.next()).await
            {
                let val: serde_json::Value = serde_json::from_str(&txt).expect("ws json");
                if val.get("b64").is_some() {
                    assert_eq!(val["device_width"], serde_json::json!(768));
                    assert_eq!(val["device_height"], serde_json::json!(1024));
                    assert_ne!(val["b64"], frame1["b64"]);
                    saw_frame2 = true;
                    break;
                }
            }
        }
        assert!(saw_frame2, "expected WebSocket broadcast after frame content changed");

        // 5. Send normalized tap (0.5, 0.25) -> MUST map to logical (384, 256), NOT (768, 512)!
        ws_sink
            .send(Message::Text(
                serde_json::json!({ "type": "tap", "nx": 0.5, "ny": 0.25 }).to_string(),
            ))
            .await
            .expect("send tap");

        // 6. Send normalized drag/swipe (0.25, 0.75) -> (0.75, 0.25) -> logical (192, 768) -> (576, 256).
        ws_sink
            .send(Message::Text(
                serde_json::json!({
                    "type": "swipe",
                    "nx1": 0.25,
                    "ny1": 0.75,
                    "nx2": 0.75,
                    "ny2": 0.25,
                    "duration_ms": 320
                })
                .to_string(),
            ))
            .await
            .expect("send swipe");

        // 7. Send text input + hardware keys (Home, Back, VolumeUp, VolumeDown, Power).
        ws_sink
            .send(Message::Text(
                serde_json::json!({ "type": "text", "text": "Hello Retina iPad" }).to_string(),
            ))
            .await
            .expect("send text");
        for key in ["Home", "Back", "VolumeUp", "VolumeDown", "Power"] {
            ws_sink
                .send(Message::Text(
                    serde_json::json!({ "type": "key", "key": key }).to_string(),
                ))
                .await
                .expect("send key");
        }

        // Wait for all 8 input events to arrive on the mock driver.
        let ev_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while driver.events.lock().await.len() < 8 && tokio::time::Instant::now() < ev_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let recorded_events = driver.events.lock().await.clone();
        assert_eq!(
            recorded_events,
            vec![
                MockInputEvent::Tap(384, 256, None),
                MockInputEvent::Swipe(192, 768, 576, 256, 320, None),
                MockInputEvent::InputText("Hello Retina iPad".to_string(), None),
                MockInputEvent::PressKey(MobileKey::Home, None),
                MockInputEvent::PressKey(MobileKey::Back, None),
                MockInputEvent::PressKey(MobileKey::VolumeUp, None),
                MockInputEvent::PressKey(MobileKey::VolumeDown, None),
                MockInputEvent::PressKey(MobileKey::Power, None),
            ]
        );

        // 8. Verify /api/takeover status + resolve flow on the iOS watch server.
        request_takeover_file(
            &takeover_path,
            "Approve Face ID prompt on iPad",
            Some("00008110-IPAD-TEST"),
            120,
        )
        .expect("write takeover");
        let get_to = http_raw_exchange(
            handle.local_addr(),
            &format!("GET /api/takeover?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert!(get_to.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, body) = get_to.split_once("\r\n\r\n").expect("takeover body");
        let to_json: serde_json::Value = serde_json::from_str(body).expect("takeover json");
        assert_eq!(to_json["active"], serde_json::json!(true));
        assert_eq!(
            to_json["reason"],
            serde_json::json!("Approve Face ID prompt on iPad")
        );

        let resolve_to = http_raw_exchange(
            handle.local_addr(),
            &format!(
                "POST /api/takeover/resolve?token={token} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
            ),
        )
        .await;
        assert!(resolve_to.starts_with("HTTP/1.1 200 OK\r\n"));
        let (_, res_body) = resolve_to.split_once("\r\n\r\n").expect("resolve body");
        let res_json: serde_json::Value = serde_json::from_str(res_body).expect("resolve json");
        assert_eq!(res_json["ok"], serde_json::json!(true));
        assert_eq!(res_json["resolved"], serde_json::json!(true));

        let get_after = http_raw_exchange(
            handle.local_addr(),
            &format!("GET /api/takeover?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        let (_, after_body) = get_after.split_once("\r\n\r\n").expect("after body");
        let after_json: serde_json::Value = serde_json::from_str(after_body).expect("after json");
        assert_eq!(after_json["active"], serde_json::json!(false));

        // 9. Verify iOS HTML viewer page and fail-closed virtual display rejection.
        let html_resp = http_raw_exchange(
            handle.local_addr(),
            &format!("GET /?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert!(html_resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(html_resp.contains(r#"data-platform="ios""#));
        assert!(html_resp.contains("id=\"homeBtn\""));

        let vd_body = r#"{"display_id":2}"#;
        let vd_resp = http_raw_exchange(
            handle.local_addr(),
            &format!(
                "POST /api/display?token={token} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
                vd_body.len(),
                vd_body
            ),
        )
        .await;
        assert!(vd_resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        // 10. Shutdown cleanly and verify `.lmirec` recorded deduplicated LMI1 frames + input events.
        let _ = ws_sink.close().await;
        handle.shutdown();
        server_task
            .await
            .expect("join server")
            .expect("server ok");

        let summary = crate::recorder::inspect_lmirec(&lmirec_path).expect("inspect lmirec");
        assert_eq!(
            summary.display_frames, 2,
            "expected exactly 2 deduplicated LMI1 WebP frames in .lmirec"
        );
        assert_eq!(summary.pointer_events, 1);
        assert_eq!(summary.key_events, 5);

        let _ = std::fs::remove_file(&lmirec_path);
        let _ = std::fs::remove_file(&takeover_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[tokio::test]
    async fn ios_driver_watch_read_only_blocks_interactive_input() {
        let png = make_distinct_pattern_png(393, 852, 0);
        let driver = Arc::new(MockIosDriver::new(
            "00008110-RO-TEST",
            Some(393),
            Some(852),
            png,
        ));
        let token = "tok-ro-ios";
        let opts = WatchOptions {
            bind_addr: "127.0.0.1:0".to_string(),
            fps: 10.0,
            read_only: true,
            token: Some(token.to_string()),
            ..WatchOptions::default()
        };
        let (handle, server_task) = start_watch_driver(
            Arc::clone(&driver),
            None,
            WatchServerConfig::from(opts),
        )
        .await
        .expect("start read-only driver watch");

        let ws_url = format!("ws://{}/ws?token={token}", handle.local_addr());
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect ws");

        for cmd in [
            serde_json::json!({ "type": "tap", "nx": 0.5, "ny": 0.5 }),
            serde_json::json!({ "type": "swipe", "nx1": 0.2, "ny1": 0.8, "nx2": 0.8, "ny2": 0.2 }),
            serde_json::json!({ "type": "text", "text": "blocked" }),
            serde_json::json!({ "type": "key", "key": "Home" }),
        ] {
            ws.send(Message::Text(cmd.to_string()))
                .await
                .expect("send ws cmd");
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            driver.events.lock().await.is_empty(),
            "read-only watch must block all interactive input commands"
        );

        let _ = ws.close(None).await;
        handle.shutdown();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn ios_driver_watch_explicit_logical_size_iphone_3x() {
        // Simulate 3.0x iPhone where driver.device_details omits screen dims, so caller supplies
        // explicit logical size 393x852 on DeviceDriverWatchBackend while PNGs are 1179x2556.
        let png = make_distinct_pattern_png(1179, 2556, 0);
        let driver = Arc::new(MockIosDriver::new(
            "00008110-IPHONE-3X",
            None,
            None,
            png,
        ));
        let backend = DeviceDriverWatchBackend::new(Arc::clone(&driver))
            .with_platform(Platform::Ios)
            .with_logical_size(393, 852);
        let token = "tok-iphone-3x";
        let opts = WatchOptions {
            bind_addr: "127.0.0.1:0".to_string(),
            fps: 10.0,
            token: Some(token.to_string()),
            ..WatchOptions::default()
        };
        let (handle, server_task) =
            start_watch_backend(Arc::new(backend), WatchServerConfig::from(opts))
                .await
                .expect("start_watch_backend");
        assert_eq!(handle.logical_size(), (393, 852));

        let ws_url = format!("ws://{}/ws?token={token}", handle.local_addr());
        let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect ws");
        ws.send(Message::Text(
            serde_json::json!({ "type": "tap", "nx": 0.5, "ny": 0.25 }).to_string(),
        ))
        .await
        .expect("send tap");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while driver.events.lock().await.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            *driver.events.lock().await,
            vec![MockInputEvent::Tap(197, 213, None)]
        );

        let _ = ws.close(None).await;
        handle.shutdown();
        let _ = server_task.await;
    }

    fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        for &b in chunk_type.iter().chain(data.iter()) {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn inject_png_exif_orientation(png: &[u8], orientation: u16) -> Vec<u8> {
        let mut data = Vec::with_capacity(26);
        data.extend_from_slice(b"MM\x00\x2A\x00\x00\x00\x08");
        data.extend_from_slice(&1u16.to_be_bytes());
        data.extend_from_slice(&0x0112u16.to_be_bytes());
        data.extend_from_slice(&3u16.to_be_bytes());
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&orientation.to_be_bytes());
        data.extend_from_slice(&0u16.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());

        let mut chunk = Vec::with_capacity(12 + data.len());
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(b"eXIf");
        chunk.extend_from_slice(&data);
        chunk.extend_from_slice(&png_crc32(b"eXIf", &data).to_be_bytes());

        // Insert right before IEND (post-IDAT), matching Apple ImageIO PNG screenshots.
        let insert_at = png.len() - 12;
        let mut out = Vec::with_capacity(png.len() + chunk.len());
        out.extend_from_slice(&png[..insert_at]);
        out.extend_from_slice(&chunk);
        out.extend_from_slice(&png[insert_at..]);
        out
    }

    #[tokio::test]
    async fn ios_driver_watch_honors_png_exif_orientation_and_flips_logical_dims() {
        // Raw portrait buffer (384x512) with EXIF Orientation=6 (Rotate 90° CW -> landscape 512x384).
        let base_png = make_distinct_pattern_png(384, 512, 0);
        let exif_landscape_png = inject_png_exif_orientation(&base_png, 6);

        let driver = Arc::new(MockIosDriver::new(
            "00008110-EXIF-IPAD",
            Some(768),
            Some(1024),
            exif_landscape_png,
        ));
        let token = "tok-exif-rot";
        let opts = WatchOptions {
            bind_addr: "127.0.0.1:0".to_string(),
            fps: 10.0,
            max_dimension: 720,
            token: Some(token.to_string()),
            ..WatchOptions::default()
        };
        let (handle, server_task) =
            start_watch_driver(Arc::clone(&driver), None, WatchServerConfig::from(opts))
                .await
                .expect("start exif watch");

        let ws_url = format!("ws://{}/ws?token={token}", handle.local_addr());
        let (ws_stream, _) = tokio_tungstenite::connect_async(&ws_url)
            .await
            .expect("connect ws");
        let (mut ws_sink, mut ws_rx) = ws_stream.split();

        let mut frame: Option<serde_json::Value> = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(Ok(Message::Text(txt)))) =
                tokio::time::timeout(Duration::from_millis(500), ws_rx.next()).await
            {
                let val: serde_json::Value = serde_json::from_str(&txt).expect("ws json");
                if val.get("b64").is_some() {
                    frame = Some(val);
                    break;
                }
            }
        }
        let f = frame.expect("expected EXIF-oriented landscape frame");
        let fw = f["width"].as_u64().expect("width") as u32;
        let fh = f["height"].as_u64().expect("height") as u32;
        assert!(fw > fh, "EXIF orientation=6 must rotate frame to landscape ({fw}x{fh})");
        assert_eq!(f["device_width"], serde_json::json!(1024));
        assert_eq!(f["device_height"], serde_json::json!(768));
        assert_eq!(handle.logical_size(), (1024, 768));

        // Tap at normalized (0.5, 0.25) -> landscape logical (512, 192).
        ws_sink
            .send(Message::Text(
                serde_json::json!({ "type": "tap", "nx": 0.5, "ny": 0.25 }).to_string(),
            ))
            .await
            .expect("send tap");
        let ev_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while driver.events.lock().await.is_empty() && tokio::time::Instant::now() < ev_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            *driver.events.lock().await,
            vec![MockInputEvent::Tap(512, 192, None)]
        );

        let _ = ws_sink.close().await;
        handle.shutdown();
        let _ = server_task.await;
    }
}
