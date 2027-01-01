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
use papz_mobile_adb::AndroidDevice;
use papz_mobile_core::clearinghouse::BrokerStatusSnapshot;
use papz_mobile_core::{atomic_write_file, ct_eq_str, now_unix_secs, random_token_b64url, MobileKey};
use papz_mobile_ui::{dhash_distance, encode_for_agent, wrap_preencoded_webp};
use serde::{Deserialize, Serialize};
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

/// Extended watch server configuration supporting H.264 WebCodecs streaming, live GOP replay,
/// and optional Clearing House status visibility.
#[derive(Clone)]
pub struct WatchServerConfig {
    pub options: WatchOptions,
    pub prefer_h264: bool,
    pub video_mode: WatchVideoMode,
    pub gop_max_duration_secs: u64,
    pub gop_max_bytes: usize,
    pub clearinghouse_status: Option<ClearingHouseStatusProvider>,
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
    mime: &'static str,
    b64: String,
    paused: bool,
    read_only: bool,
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
    });

    eprintln!(
        "papz-mobile live watch listening on http://{local_addr}/?token={token} (device={}, read_only={}, h264={})",
        device.serial(),
        opts.read_only,
        h264_enabled
    );

    // 1. Background WebP capture loop: active always in WebP-only mode, or as automatic fallback
    //    when no live H.264 stream is flowing or when any browser client falls back from WebCodecs.
    let cap_state = Arc::clone(&state);
    let interval_ms = (1000.0 / opts.fps.clamp(0.5, 15.0)) as u64;
    let max_dim = opts.max_dimension;
    let quality = opts.quality;

    let capture_task = tokio::spawn(async move {
        let mut last_dhash = String::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        loop {
            ticker.tick().await;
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
            // Fast path: on-device scaled WebP (~25 KB over Wi-Fi vs ~2 MB raw PNG).
            let encoded = if let Ok((w, h, webp)) =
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
                device_width: device_w,
                device_height: device_h,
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

        // Prime newly joined viewers with latest WebP frame and any cached H.264 init headers.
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
    let mut discard = vec![0u8; n];
    let _ = stream.read(&mut discard).await;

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

    // Plain HTTP GET / -> serve embedded live watch HTML page.
    let body = WATCH_HTML.replace("__SERIAL__", state.device.serial());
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
    match cmd {
        ViewerCommand::SetPaused { paused: p } => {
            state.paused.store(p, Ordering::Relaxed);
        }
        ViewerCommand::Tap { x, y } if !state.read_only => {
            let _ = state.device.tap(x, y).await;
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
            let _ = state
                .device
                .swipe(x1, y1, x2, y2, duration_ms.unwrap_or(280))
                .await;
        }
        ViewerCommand::Key { key } if !state.read_only => {
            if let Some(k) = MobileKey::parse(&key) {
                let _ = state.device.key_event(k).await;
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
  <div><strong>papz-mobile</strong> <span class="pill">__SERIAL__</span> <span id="status" class="pill">connecting...</span></div>
  <div class="controls">
    <button id="pauseBtn">Pause</button>
    <button onclick="sendKey('back')">Back</button>
    <button onclick="sendKey('home')">Home</button>
    <button onclick="sendKey('recents')">Recents</button>
  </div>
</header>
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
          statusEl.textContent = `live (H.264 · #${frames})`;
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

function renderClearingHouseInactive() {
  lastChSnapshot = null;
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
  devW = f.device_width; devH = f.device_height;
  if (!usingH264) {
    img.src = `data:${f.mime};base64,${f.b64}`;
    frames++;
    statusEl.textContent = f.read_only ? `live (read-only · #${frames})` : `live (interactive · #${frames})`;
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
                    enqueued_at_ms: 1_699_999_985_000,
                }],
            }],
        }
    }

    fn make_test_watch_state(
        token: &str,
        provider: Option<ClearingHouseStatusProvider>,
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
        let (webp_tx, _) = broadcast::channel::<Arc<String>>(4);
        let (video_tx, _) = broadcast::channel::<Bytes>(4);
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
}
