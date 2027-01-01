//! Live browser watch & human takeover server (`papz-mobile watch`) with `LMI1` framing,
//! 30-60 FPS WebCodecs H.264 (`PMV1`) streaming, automatic WebP fallback, and live GOP replay.
//!
//! Serves a zero-CDN Dark Zinc mobile viewport over HTTP/1.1 + WebSocket on loopback/LAN,
//! gated by constant-time token auth, with `dHash` idle deduplication, interactive
//! click/swipe takeover, hardware Back, Home, and Recents controls, `/api/takeover` banner,
//! and optional `.lmirec` / `.mp4` replay capture.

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
use papz_mobile_core::{atomic_write_file, ct_eq_str, now_unix_secs, random_token_b64url, MobileKey};
use papz_mobile_ui::{dhash_distance, encode_for_agent, html_escape, wrap_preencoded_webp};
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
        }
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
        x: i32,
        y: i32,
    },
    Swipe {
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: Option<u32>,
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
    device: AndroidDevice,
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
}

impl WatchState {
    #[must_use]
    fn current_display(&self) -> Option<u32> {
        *self.active_display_tx.borrow()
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

    let mut vd_map: BTreeMap<u32, DisplayTabEntry> = BTreeMap::new();
    let watched_serial = state.device.serial();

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
    let watched_serial = state.device.serial();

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

    if let Ok(vds) = state.device.list_virtual_displays().await {
        if vds.iter().any(|d| d.display_id == id) {
            return Ok(());
        }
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

/// Starts the live watch HTTP + WebSocket server in the background and returns a [`WatchHandle`]
/// plus the server task handle (runs until `WatchHandle::shutdown()` or `Ctrl+C`).
pub async fn start_watch_server(
    device: AndroidDevice,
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

    let (device_w, device_h) = device.screen_size().await.unwrap_or((1080, 2400));
    let (webp_tx, _) = broadcast::channel::<Arc<String>>(8);
    let (video_tx, _) = broadcast::channel::<Bytes>(64);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let initial_display_id = normalize_display_id(config.initial_display_id);
    let (active_display_tx, _) = watch::channel(initial_display_id);

    let h264_enabled = config.prefer_h264 && config.video_mode != WatchVideoMode::WebPOnly;

    let state = Arc::new(WatchState {
        expected_token: token.clone(),
        device: device.clone(),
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
    });

    eprintln!(
        "papz-mobile live watch listening on http://{local_addr}/?token={token} (device={}, display={}, read_only={}, h264={})",
        device.serial(),
        initial_display_id.map_or_else(|| "0".to_string(), |id| id.to_string()),
        opts.read_only,
        h264_enabled
    );

    // 1. Background WebP capture loop: active always in WebP-only mode, or as automatic fallback
    //    when no live H.264 stream is flowing or when any browser client falls back from WebCodecs.
    //    Dynamically follows `active_display_tx` so switching tabs streams the selected display.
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
            } else if let Some(vd_id) = current_display {
                // VirtualDisplay path: resolve VD dimensions once per switch & capture via smart WebP.
                let (vd_w, vd_h) = match cached_vd_dims {
                    Some(dims) => dims,
                    None => {
                        let resolved = cap_state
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
                            cached_vd_dims = Some(dims);
                            dims
                        } else {
                            (device_w, device_h)
                        }
                    }
                };

                let enc = match cap_state
                    .device
                    .screencap_webp_if_newer(Some(vd_id), quality, max_dim, last_vd_seq)
                    .await
                {
                    Ok(SmartFrame { unchanged: true, .. }) => continue,
                    Ok(SmartFrame {
                        seq,
                        unchanged: false,
                        webp: Some(webp_bytes),
                    }) => {
                        last_vd_seq = seq;
                        let (w, h) = parse_webp_dimensions(&webp_bytes).unwrap_or((vd_w, vd_h));
                        wrap_preencoded_webp(w, h, webp_bytes)
                    }
                    _ => {
                        let Ok(raw_png) = cap_state
                            .device
                            .helper_screencap_png_for_display(Some(vd_id))
                            .await
                        else {
                            continue;
                        };
                        let Ok(enc) = encode_for_agent(&raw_png, "webp", quality, max_dim) else {
                            continue;
                        };
                        enc
                    }
                };
                (enc, vd_w, vd_h)
            } else {
                // Fast path (Display 0): on-device scaled WebP (~25 KB over Wi-Fi vs ~2 MB raw PNG).
                let enc = if let Ok((w, h, webp)) =
                    cap_state.device.helper_screencap_webp(max_dim, quality).await
                {
                    wrap_preencoded_webp(w, h, webp)
                } else {
                    let Ok(raw_png) = cap_state.device.screencap_png().await else {
                        continue;
                    };
                    let Ok(enc) = encode_for_agent(&raw_png, "webp", quality, max_dim) else {
                        continue;
                    };
                    enc
                };
                (enc, device_w, device_h)
            };

            // Drop stale frame if operator switched displays while capture was in flight.
            if cap_state.current_display() != current_display {
                continue;
            }

            if !last_dhash.is_empty() && dhash_distance(&last_dhash, &encoded.dhash) == 0 {
                continue;
            }
            last_dhash = encoded.dhash.clone();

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
    let (_handle, task) = start_watch_server(device, config).await?;
    task.await
        .map_err(|e| WatchError::Io(std::io::Error::other(format!("watch task join: {e}"))))?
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
        let state_path = default_takeover_state_path();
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
        let state_path = default_takeover_state_path();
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

    // Plain HTTP GET / -> serve embedded live watch HTML page.
    let safe_serial = html_escape(state.device.serial());
    let body = WATCH_HTML.replace("__SERIAL__", &safe_serial);
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    Ok(())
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

async fn handle_viewer_cmd(cmd: ViewerCommand, state: &WatchState) {
    let target_display = state.current_display();
    match cmd {
        ViewerCommand::SetPaused { paused: p } => {
            state.paused.store(p, Ordering::Relaxed);
        }
        ViewerCommand::Tap { x, y } if !state.read_only => {
            match target_display {
                Some(id) => {
                    let _ = state.device.tap_on_display(x, y, id).await;
                }
                None => {
                    let _ = state.device.tap(x, y).await;
                }
            }
            if let Some(rec) = &state.recorder {
                let _ = rec.lock().await.record_tap(x, y);
            }
        }
        ViewerCommand::Swipe {
            x1,
            y1,
            x2,
            y2,
            duration_ms,
        } if !state.read_only => {
            let dur = duration_ms.unwrap_or(280);
            match target_display {
                Some(id) => {
                    let _ = state.device.swipe_on_display(x1, y1, x2, y2, dur, id).await;
                }
                None => {
                    let _ = state.device.swipe(x1, y1, x2, y2, dur).await;
                }
            }
        }
        ViewerCommand::Key { key } if !state.read_only => {
            if let Some(k) = MobileKey::parse(&key) {
                match target_display {
                    Some(id) => {
                        let _ = state.device.key_on_display(k, id).await;
                    }
                    None => {
                        let _ = state.device.key_event(k).await;
                    }
                }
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
<body>
<header>
  <div><strong>papz-mobile</strong> <span id="deviceSerial" class="pill">__SERIAL__</span> <span id="status" class="pill">connecting...</span></div>
  <div class="controls">
    <button id="pauseBtn">Pause</button>
    <button onclick="sendKey('back')">Back</button>
    <button onclick="sendKey('home')">Home</button>
    <button onclick="sendKey('recents')">Recents</button>
  </div>
</header>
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

function configureDecoderFromSps(sps) {
  const codecStr = `avc1.${hex2(sps[1])}${hex2(sps[2])}${hex2(sps[3])}`;
  if (decoder && decoder.state === 'configured' && decoderCodec === codecStr) return true;
  try {
    if (decoder) {
      try { decoder.close(); } catch (_) {}
    }
    decoder = new VideoDecoder({
      output: (frame) => {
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
          const dispPrefix = activeDisplayId === null ? '' : `vd:${activeDisplayId} · `;
          statusEl.textContent = `live (H.264 · ${dispPrefix}#${frames})`;
        } finally {
          frame.close();
        }
      },
      error: () => { fallbackToWebp(); }
    });
    decoder.configure({ codec: codecStr, optimizeForLatency: true });
    decoderCodec = codecStr;
    awaitingKeyframe = true;
    return true;
  } catch (_) {
    fallbackToWebp();
    return false;
  }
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

  if (webcodecsFailed || paused) return;
  if (codec !== 1) { fallbackToWebp(); return; }

  if ((flags & 0x01) !== 0) {
    latestCodecConfig = new Uint8Array(payload);
    const sps = extractSpsFromAnnexB(latestCodecConfig);
    if (sps) configureDecoderFromSps(sps);
    if ((flags & 0x02) === 0) return;
  }

  const isKey = (flags & 0x02) !== 0;
  if (!decoder || decoder.state !== 'configured') {
    const inlineSps = extractSpsFromAnnexB(payload);
    if (!inlineSps || !configureDecoderFromSps(inlineSps)) return;
  }
  if (awaitingKeyframe && !isKey) return;

  let chunkBytes = payload;
  if (isKey && latestCodecConfig && !extractSpsFromAnnexB(payload)) {
    const merged = new Uint8Array(latestCodecConfig.length + payload.length);
    merged.set(latestCodecConfig, 0);
    merged.set(payload, latestCodecConfig.length);
    chunkBytes = merged;
  }
  try {
    decoder.decode(new EncodedVideoChunk({
      type: isKey ? 'key' : 'delta',
      timestamp: ptsUs,
      data: chunkBytes,
    }));
    if (isKey) awaitingKeyframe = false;
  } catch (_) {
    fallbackToWebp();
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
  if (!document.hidden) pollClearingHouse();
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

function toDeviceCoords(ev, el) {
  const r = el.getBoundingClientRect();
  return {
    x: Math.round(((ev.clientX - r.left) / r.width) * devW),
    y: Math.round(((ev.clientY - r.top) / r.height) * devH),
  };
}
function bindPointerTarget(el) {
  el.onpointerdown = (ev) => { downPt = toDeviceCoords(ev, el); };
  el.onpointerup = (ev) => {
    if (!downPt) return;
    const up = toDeviceCoords(ev, el);
    const dx = up.x - downPt.x, dy = up.y - downPt.y;
    if (Math.hypot(dx, dy) > 36) {
      ws.send(JSON.stringify({ type: 'swipe', x1: downPt.x, y1: downPt.y, x2: up.x, y2: up.y, duration_ms: 260 }));
    } else {
      ws.send(JSON.stringify({ type: 'tap', x: up.x, y: up.y }));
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
            device,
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
}
