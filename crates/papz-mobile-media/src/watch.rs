//! Live browser watch & human takeover server (`papz-mobile watch`) with `LMI1` framing support.
//!
//! Serves a zero-CDN dark-mode mobile viewport over HTTP/1.1 + WebSocket on loopback/LAN,
//! gated by constant-time token auth, with `dHash` idle deduplication, interactive
//! click/swipe takeover, hardware Back, Home, and Recents controls, and optional `.lmirec` recording.

use crate::recorder::{Frame, MobileRecorder, SessionEncoder, TileCodec};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use papz_mobile_adb::AndroidDevice;
use papz_mobile_core::{atomic_write_file, ct_eq_str, now_unix_secs, random_token_b64url, MobileKey};
use papz_mobile_ui::{dhash_distance, encode_for_agent, wrap_preencoded_webp};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, Mutex};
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
    Tap { x: i32, y: i32 },
    Swipe { x1: i32, y1: i32, x2: i32, y2: i32, duration_ms: Option<u32> },
    Key { key: String },
    SetPaused { paused: bool },
}

/// Starts the live watch HTTP + WebSocket server until `Ctrl+C` (returns bound URL + token).
pub async fn run_watch_server(device: AndroidDevice, opts: WatchOptions) -> Result<(), WatchError> {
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
        Some(Arc::new(Mutex::new(
            MobileRecorder::create(path).map_err(|e| WatchError::Record(e.to_string()))?,
        )))
    } else {
        None
    };

    let (device_w, device_h) = device.screen_size().await.unwrap_or((1080, 2400));
    let paused = Arc::new(AtomicBool::new(false));
    let (tx, _rx) = broadcast::channel::<Arc<String>>(8);
    let latest_frame: Arc<Mutex<Option<Arc<String>>>> = Arc::new(Mutex::new(None));

    eprintln!(
        "papz-mobile live watch listening on http://{local_addr}/?token={token} (device={}, read_only={})",
        device.serial(),
        opts.read_only
    );

    // 1. Background capture loop: screencap -> piccy WebP -> dHash dedup -> broadcast + optional .lmirec.
    let cap_device = device.clone();
    let cap_tx = tx.clone();
    let cap_latest = Arc::clone(&latest_frame);
    let cap_paused = Arc::clone(&paused);
    let cap_rec = recorder.clone();
    let interval_ms = (1000.0 / opts.fps.clamp(0.5, 15.0)) as u64;
    let max_dim = opts.max_dimension;
    let quality = opts.quality;
    let read_only = opts.read_only;

    let capture_task = tokio::spawn(async move {
        let mut last_dhash = String::new();
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        loop {
            ticker.tick().await;
            if cap_paused.load(Ordering::Relaxed) {
                continue;
            }
            // Fast path: on-device scaled WebP (~25 KB over Wi-Fi vs ~2 MB raw PNG).
            let encoded = if let Ok((w, h, webp)) = cap_device.helper_screencap_webp(max_dim, quality).await {
                wrap_preencoded_webp(w, h, webp)
            } else {
                let Ok(raw_png) = cap_device.screencap_png().await else {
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

            if let Some(rec) = &cap_rec {
                let mut guard = rec.lock().await;
                let _ = guard.record_webp_frame(encoded.width, encoded.height, encoded.bytes.clone());
            }

            let payload = BroadcastFrame {
                width: encoded.width,
                height: encoded.height,
                device_width: device_w,
                device_height: device_h,
                mime: encoded.mime_type,
                b64: base64::engine::general_purpose::STANDARD.encode(&encoded.bytes),
                paused: false,
                read_only,
            };
            if let Ok(json_str) = serde_json::to_string(&payload) {
                let arc = Arc::new(json_str);
                *cap_latest.lock().await = Some(Arc::clone(&arc));
                let _ = cap_tx.send(arc);
            }
        }
    });

    // 2. Accept loop handling HTTP viewer page and WebSocket upgrade on `/ws`.
    loop {
        let accepted = tokio::select! {
            biased;
            _ = tokio::signal::ctrl_c() => break,
            res = listener.accept() => res?,
        };
        let (stream, _) = accepted;
        let tok = token.clone();
        let dev = device.clone();
        let btx = tx.clone();
        let latest = Arc::clone(&latest_frame);
        let pflag = Arc::clone(&paused);
        let rec = recorder.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, &tok, dev, btx, latest, pflag, rec, read_only).await;
        });
    }

    capture_task.abort();
    if let Some(rec) = recorder {
        let mut guard = rec.lock().await;
        let _ = guard.flush();
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: TcpStream,
    expected_token: &str,
    device: AndroidDevice,
    tx: broadcast::Sender<Arc<String>>,
    latest: Arc<Mutex<Option<Arc<String>>>>,
    paused: Arc<AtomicBool>,
    recorder: Option<Arc<Mutex<MobileRecorder>>>,
    read_only: bool,
) -> Result<(), WatchError> {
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

    if !is_authorized(&head, path_and_query, expected_token) {
        let mut discard = vec![0u8; n];
        let _ = stream.read(&mut discard).await;
        let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nUnauthorized (missing or invalid token)\n";
        stream.write_all(resp.as_bytes()).await?;
        return Ok(());
    }

    let is_ws = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("upgrade:") && l.to_ascii_lowercase().contains("websocket"));

    if is_ws && route_path == "/ws" {
        let ws = tokio_tungstenite::accept_async(stream)
            .await
            .map_err(|e| WatchError::Io(std::io::Error::other(e.to_string())))?;
        let (mut ws_sink, mut ws_stream) = ws.split();

        if let Some(frame) = latest.lock().await.clone() {
            let _ = ws_sink.send(Message::Text((*frame).clone())).await;
        }
        let mut rx = tx.subscribe();

        loop {
            tokio::select! {
                msg = rx.recv() => {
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
                incoming = ws_stream.next() => {
                    match incoming {
                        Some(Ok(Message::Text(txt))) => {
                            if let Ok(cmd) = serde_json::from_str::<ViewerCommand>(&txt) {
                                handle_viewer_cmd(cmd, &device, &paused, &recorder, read_only).await;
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
        return Ok(());
    }

    // Consume peeked HTTP request bytes for non-WebSocket routes.
    let mut discard = vec![0u8; n];
    let _ = stream.read(&mut discard).await;

    // Cross-process human takeover status and resolution API.
    if route_path == "/api/takeover" && method.eq_ignore_ascii_case("GET") {
        let state_path = default_takeover_state_path();
        let now = now_unix_secs();
        let mut state = read_takeover_state(&state_path).unwrap_or_default();
        if !state.is_pending_at(now) {
            state.active = false;
        }
        let body = serde_json::to_string(&state).unwrap_or_else(|_| r#"{"active":false}"#.to_string());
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
    let body = WATCH_HTML.replace("__SERIAL__", device.serial());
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

async fn handle_viewer_cmd(
    cmd: ViewerCommand,
    device: &AndroidDevice,
    paused: &Arc<AtomicBool>,
    recorder: &Option<Arc<Mutex<MobileRecorder>>>,
    read_only: bool,
) {
    match cmd {
        ViewerCommand::SetPaused { paused: p } => {
            paused.store(p, Ordering::Relaxed);
        }
        ViewerCommand::Tap { x, y } if !read_only => {
            let _ = device.tap(x, y).await;
            if let Some(rec) = recorder {
                let _ = rec.lock().await.record_tap(x, y);
            }
        }
        ViewerCommand::Swipe {
            x1,
            y1,
            x2,
            y2,
            duration_ms,
        } if !read_only => {
            let _ = device.swipe(x1, y1, x2, y2, duration_ms.unwrap_or(280)).await;
        }
        ViewerCommand::Key { key } if !read_only => {
            if let Some(k) = MobileKey::parse(&key) {
                let _ = device.key_event(k).await;
                if let Some(rec) = recorder {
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
  #screen { max-height:78vh; max-width:92vw; border-radius:16px; border:2px solid #27272a; background:#000; cursor:crosshair; user-select:none; }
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
</main>
<script>
const params = new URLSearchParams(location.search);
const token = params.get('token') || '';
const proto = location.protocol === 'https:' ? 'wss' : 'ws';
const ws = new WebSocket(`${proto}://${location.host}/ws?token=${encodeURIComponent(token)}`);
const img = document.getElementById('screen');
const statusEl = document.getElementById('status');
const pauseBtn = document.getElementById('pauseBtn');
const takeoverBanner = document.getElementById('takeoverBanner');
const takeoverReason = document.getElementById('takeoverReason');
const resumeAgentBtn = document.getElementById('resumeAgentBtn');
let devW = 1080, devH = 2400, paused = false, downPt = null, frames = 0;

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

ws.onopen = () => { statusEl.textContent = 'live'; };
ws.onclose = () => { statusEl.textContent = 'disconnected'; };
ws.onmessage = (ev) => {
  const f = JSON.parse(ev.data);
  devW = f.device_width; devH = f.device_height;
  img.src = `data:${f.mime};base64,${f.b64}`;
  frames++;
  statusEl.textContent = f.read_only ? `live (read-only · #${frames})` : `live (interactive · #${frames})`;
};

pauseBtn.onclick = () => {
  paused = !paused;
  pauseBtn.textContent = paused ? 'Resume' : 'Pause';
  ws.send(JSON.stringify({ type: 'set_paused', paused }));
};

function toDeviceCoords(ev) {
  const r = img.getBoundingClientRect();
  return {
    x: Math.round(((ev.clientX - r.left) / r.width) * devW),
    y: Math.round(((ev.clientY - r.top) / r.height) * devH),
  };
}
img.onpointerdown = (ev) => { downPt = toDeviceCoords(ev); };
img.onpointerup = (ev) => {
  if (!downPt) return;
  const up = toDeviceCoords(ev);
  const dx = up.x - downPt.x, dy = up.y - downPt.y;
  if (Math.hypot(dx, dy) > 36) {
    ws.send(JSON.stringify({ type: 'swipe', x1: downPt.x, y1: downPt.y, x2: up.x, y2: up.y, duration_ms: 260 }));
  } else {
    ws.send(JSON.stringify({ type: 'tap', x: up.x, y: up.y }));
  }
  downPt = null;
};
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
}
