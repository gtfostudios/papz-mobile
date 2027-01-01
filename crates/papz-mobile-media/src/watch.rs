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
use papz_mobile_core::{atomic_write_file, ct_eq_str, now_unix_secs, random_token_b64url, MobileKey};
use papz_mobile_ui::{dhash_distance, encode_for_agent, wrap_preencoded_webp};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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

/// Extended watch server configuration supporting H.264 WebCodecs streaming and live GOP replay.
#[derive(Debug, Clone)]
pub struct WatchServerConfig {
    pub options: WatchOptions,
    pub prefer_h264: bool,
    pub video_mode: WatchVideoMode,
    pub gop_max_duration_secs: u64,
    pub gop_max_bytes: usize,
}

impl Default for WatchServerConfig {
    fn default() -> Self {
        Self {
            options: WatchOptions::default(),
            prefer_h264: true,
            video_mode: WatchVideoMode::Auto,
            gop_max_duration_secs: DEFAULT_GOP_MAX_DURATION_SECS,
            gop_max_bytes: DEFAULT_GOP_MAX_BYTES,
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

    // 2. Accept loop handling HTTP viewer page, `/api/takeover`, and WebSocket upgrade on `/ws`.
    let server_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => break,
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

/// Starts the live watch HTTP + WebSocket server with [`WatchServerConfig`] until `Ctrl+C`.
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

        let webp_cfg = WatchServerConfig::from(WatchOptions::default());
        assert!(!webp_cfg.prefer_h264);
        assert_eq!(webp_cfg.video_mode, WatchVideoMode::WebPOnly);
    }
}
