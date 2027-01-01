//! `papz-mobile-flutter` — Direct Dart VM Service WebSocket JSON-RPC 2.0 client.
//!
//! Provides a "Tier-0 Fast-Path" for Flutter/Dart apps running on Android (ADB) and iOS
//! (Simulators and `usbmuxd`-forwarded physical devices): discovers VM Service URIs from
//! platform logs (`logcat`, iOS `os_trace_relay`/`syslog`, Xcode Simulator logs), connects
//! over ADB port forwarding or direct TCP/WebSocket, and exposes Flutter widget trees,
//! `hot_reload`, `hot_restart`, `flutter_errors` (`Flutter.Error` / RenderFlex diagnostics),
//! and first-party `ext.papz.*` media bridge extensions without requiring `flutter_tools`.

#![forbid(unsafe_code)]

use futures_util::{SinkExt, StreamExt};
use papz_mobile_adb::{AdbClient, AdbError};
use papz_mobile_core::PolicyGuard;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

/// Default per-RPC timeout in milliseconds for direct Dart VM Service connections.
pub const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;
/// Default per-RPC timeout for Dart VM Service connections.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_millis(DEFAULT_RPC_TIMEOUT_MS);
const MAX_BUFFERED_FLUTTER_ERRORS: usize = 64;

#[derive(Debug, Error)]
pub enum FlutterError {
    #[error("ADB error while locating/forwarding Dart VM Service: {0}")]
    Adb(#[from] AdbError),
    #[error("no Flutter Dart VM Service URL found in device logs (is a debug/profile Flutter app running?)")]
    NotFound,
    #[error("invalid Dart VM Service URI: {0}")]
    InvalidUri(String),
    #[error("transport error while locating/forwarding Dart VM Service: {0}")]
    Transport(String),
    #[error("I/O error communicating with Dart VM Service: {0}")]
    Io(String),
    #[error("WebSocket connection to Dart VM Service failed: {0}")]
    WebSocket(String),
    #[error("Dart VM Service RPC timed out after {0} ms")]
    Timeout(u64),
    #[error("Dart VM Service returned RPC error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("malformed Dart VM Service response: {0}")]
    Malformed(String),
}

impl From<std::io::Error> for FlutterError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

/// Discovered Dart VM Service endpoint extracted from device logs or a direct URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredVmService {
    pub device_port: u16,
    pub path_token: String,
    pub raw_uri: String,
}

impl DiscoveredVmService {
    /// Builds the local loopback WebSocket URI after forwarding `device_port` to `local_port`.
    #[must_use]
    pub fn local_ws_uri(&self, local_port: u16) -> String {
        let trimmed = normalize_path_token(&self.path_token);
        if trimmed.is_empty() {
            format!("ws://127.0.0.1:{local_port}/ws")
        } else {
            format!("ws://127.0.0.1:{local_port}/{trimmed}/ws")
        }
    }

    /// Returns the host parsed from `raw_uri` (without IPv6 brackets), defaulting to `127.0.0.1`.
    #[must_use]
    pub fn host(&self) -> &str {
        parse_vm_uri_parts(&self.raw_uri)
            .map(|p| p.host)
            .unwrap_or("127.0.0.1")
    }

    /// Returns `true` when `raw_uri` specifies TLS (`https://` or `wss://`).
    #[must_use]
    pub fn is_tls(&self) -> bool {
        parse_vm_uri_parts(&self.raw_uri)
            .map(|p| p.is_tls)
            .unwrap_or(false)
    }

    /// Builds a direct WebSocket URI targeting this endpoint's own host and `device_port`
    /// (preserving IPv6 brackets and `ws://` vs `wss://` scheme).
    #[must_use]
    pub fn direct_ws_uri(&self) -> String {
        self.ws_uri_for_host(self.host(), self.device_port)
    }

    /// Builds a WebSocket URI for an explicit host and port (e.g., an iOS `usbmuxd` or ADB
    /// local forward) using this endpoint's `path_token` and TLS preference.
    #[must_use]
    pub fn ws_uri_for_host(&self, host: &str, port: u16) -> String {
        let scheme = if self.is_tls() { "wss" } else { "ws" };
        let host_clean = host.trim();
        let host_part = if host_clean.is_empty() {
            "127.0.0.1".to_string()
        } else if host_clean.starts_with('[') && host_clean.ends_with(']') {
            host_clean.to_string()
        } else if host_clean.contains(':') {
            format!("[{host_clean}]")
        } else {
            host_clean.to_string()
        };
        let trimmed = normalize_path_token(&self.path_token);
        if trimmed.is_empty() {
            format!("{scheme}://{host_part}:{port}/ws")
        } else {
            format!("{scheme}://{host_part}:{port}/{trimmed}/ws")
        }
    }
}

/// First-party `papz` Dart VM Service extension method names for debug/test media bridges.
pub const EXT_PAPZ_AUDIO_INJECT: &str = "ext.papz.audio.inject";
pub const EXT_PAPZ_AUDIO_CAPTURE: &str = "ext.papz.audio.capture";
pub const EXT_PAPZ_CAMERA_INJECT: &str = "ext.papz.camera.inject";

/// Detected first-party `ext.papz.*` media bridge extensions on the active Flutter isolate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct PapzFlutterExtensions {
    pub audio_inject: bool,
    pub audio_capture: bool,
    pub camera_inject: bool,
}

impl PapzFlutterExtensions {
    /// Extracts first-party `ext.papz.*` media capabilities from an isolate's `extensionRPCs`.
    #[must_use]
    pub fn from_extension_rpcs<S: AsRef<str>>(extensions: &[S]) -> Self {
        let mut out = Self::default();
        for ext in extensions {
            match ext.as_ref() {
                EXT_PAPZ_AUDIO_INJECT => out.audio_inject = true,
                EXT_PAPZ_AUDIO_CAPTURE => out.audio_capture = true,
                EXT_PAPZ_CAMERA_INJECT => out.camera_inject = true,
                _ => {}
            }
        }
        out
    }

    /// Returns `true` if at least one first-party `ext.papz.*` media extension is registered.
    #[must_use]
    pub const fn any(&self) -> bool {
        self.audio_inject || self.audio_capture || self.camera_inject
    }
}

/// Summary of the connected Dart VM and its primary Flutter isolate.
#[derive(Debug, Clone, Serialize)]
pub struct FlutterVmSummary {
    pub vm_version: String,
    pub pid: i64,
    pub isolate_id: String,
    pub isolate_name: String,
    pub extensions: Vec<String>,
}

/// Result of a Dart VM `reloadSources` or `ext.flutter.reassemble` call.
#[derive(Debug, Clone, Serialize)]
pub struct HotReloadReport {
    pub mode: &'static str,
    pub success: bool,
    pub reloaded_libraries: u64,
    pub total_libraries: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Flattened, token-lean representation of a Flutter Widget tree node.
#[derive(Debug, Clone, Serialize)]
pub struct FlutterWidgetNode {
    pub depth: u16,
    pub widget: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub location: String,
}

/// Captured `Flutter.Error` / framework diagnostic event from the Dart VM `Extension` stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlutterErrorEvent {
    pub kind: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_ms: Option<i64>,
}

struct ParsedVmUri<'a> {
    host: &'a str,
    port: u16,
    is_tls: bool,
    is_ws_scheme: bool,
    ends_with_ws_path: bool,
    path_token: String,
    cleaned_raw: &'a str,
}

fn strip_uri_wrappers(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches(['"', '\'', '(', '[', '<', '{'])
        .trim_end_matches([
            '"', '\'', ',', '.', ';', ':', ')', ']', '>', '}', '!', '?',
        ])
}

fn normalize_path_token(raw_path: &str) -> String {
    let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
    let trimmed = path_only.trim_matches('/');
    let without_ws = if trimmed == "ws" {
        ""
    } else {
        trimmed.strip_suffix("/ws").unwrap_or(trimmed)
    };
    without_ws.trim_matches('/').to_string()
}

fn parse_vm_uri_parts(raw: &str) -> Result<ParsedVmUri<'_>, FlutterError> {
    let cleaned = strip_uri_wrappers(raw);
    if cleaned.is_empty() || cleaned.chars().any(char::is_whitespace) {
        return Err(FlutterError::InvalidUri(format!(
            "empty or whitespace-containing URI: '{raw}'"
        )));
    }
    let Some((scheme, after_scheme)) = cleaned.split_once("://") else {
        return Err(FlutterError::InvalidUri(format!(
            "missing scheme in URI: '{cleaned}'"
        )));
    };
    let (is_tls, is_ws_scheme) = if scheme.eq_ignore_ascii_case("http") {
        (false, false)
    } else if scheme.eq_ignore_ascii_case("https") {
        (true, false)
    } else if scheme.eq_ignore_ascii_case("ws") {
        (false, true)
    } else if scheme.eq_ignore_ascii_case("wss") {
        (true, true)
    } else {
        return Err(FlutterError::InvalidUri(format!(
            "unsupported scheme '{scheme}' in URI: '{cleaned}'"
        )));
    };

    let (authority, rest) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(FlutterError::InvalidUri(format!(
            "invalid authority in URI: '{cleaned}'"
        )));
    }

    let (host, port_str) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(FlutterError::InvalidUri(format!(
                "unclosed IPv6 host in URI: '{cleaned}'"
            )));
        };
        let host = &after_open[..close_idx];
        if host.is_empty() || !host.contains(':') {
            return Err(FlutterError::InvalidUri(format!(
                "invalid IPv6 host in URI: '{cleaned}'"
            )));
        }
        let after_close = &after_open[close_idx + 1..];
        let Some(port_str) = after_close.strip_prefix(':') else {
            return Err(FlutterError::InvalidUri(format!(
                "missing port in URI: '{cleaned}'"
            )));
        };
        (host, port_str)
    } else {
        let Some((host, port_str)) = authority.rsplit_once(':') else {
            return Err(FlutterError::InvalidUri(format!(
                "missing port in URI: '{cleaned}'"
            )));
        };
        if host.is_empty() || host.contains(':') || host.contains('[') || host.contains(']') {
            return Err(FlutterError::InvalidUri(format!(
                "invalid host in URI: '{cleaned}'"
            )));
        }
        (host, port_str)
    };

    let port: u16 = port_str.parse().map_err(|_| {
        FlutterError::InvalidUri(format!("invalid port '{port_str}' in URI: '{cleaned}'"))
    })?;
    if port == 0 {
        return Err(FlutterError::InvalidUri(format!(
            "port must be > 0 in URI: '{cleaned}'"
        )));
    }

    let path_only = rest.split(['?', '#']).next().unwrap_or("");
    let trimmed_path = path_only.trim_matches('/');
    let ends_with_ws_path = trimmed_path == "ws" || trimmed_path.ends_with("/ws");
    let path_token = normalize_path_token(rest);

    Ok(ParsedVmUri {
        host,
        port,
        is_tls,
        is_ws_scheme,
        ends_with_ws_path,
        path_token,
        cleaned_raw: cleaned,
    })
}

/// Parses an explicit Dart VM Service URI (`http://`, `https://`, `ws://`, or `wss://`),
/// supporting IPv4, IPv6 (`[::1]`), and hostnames with explicit ports and optional auth tokens.
pub fn parse_vm_service_uri(raw: &str) -> Result<DiscoveredVmService, FlutterError> {
    let parsed = parse_vm_uri_parts(raw)?;
    Ok(DiscoveredVmService {
        device_port: parsed.port,
        path_token: parsed.path_token,
        raw_uri: parsed.cleaned_raw.to_string(),
    })
}

fn is_devtools_line(lower: &str) -> bool {
    lower.contains("devtools")
}

fn is_strong_vm_service_line(lower: &str) -> bool {
    lower.contains("dart vm service")
        || lower.contains("vm service is listening")
        || lower.contains("vm service listening")
        || lower.contains("observatory")
}

fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

/// Extracts a URI substring from a log token (even when prefixed like `url=http://...`).
fn extract_uri_candidate(token: &str) -> Option<&str> {
    let sep = token.find("://")?;
    let prefix = &token[..sep];
    let scheme_start = prefix
        .rfind(|c: char| !c.is_ascii_alphabetic())
        .map(|i| i + 1)
        .unwrap_or(0);
    Some(&token[scheme_start..])
}

/// Discovers the most recent Dart VM Service URI from platform-agnostic log lines.
///
/// Supports Android `logcat`, iOS `os_trace_relay` / `syslog`, and Xcode Simulator console
/// output (`flutter: The Dart VM service is listening on ...`, `Observatory listening on ...`,
/// `ws://127.0.0.1:PORT/TOKEN/ws`, IPv6 `[::1]:PORT`, and trailing punctuation/quotes).
/// Always prefers the *latest* matching Dart VM Service entry so hot-restarted apps win
/// over stale earlier logs and unrelated local HTTP traffic is ignored.
#[must_use]
pub fn discover_vm_service_from_logs<'a, I>(lines: I) -> Option<DiscoveredVmService>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut latest_strong: Option<DiscoveredVmService> = None;
    let mut latest_fallback: Option<DiscoveredVmService> = None;

    for line in lines {
        if !line.contains("://") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        // Never mistake Flutter DevTools (`http://127.0.0.1:9100?uri=...`) for the VM Service.
        if is_devtools_line(&lower) {
            continue;
        }
        let strong_line = is_strong_vm_service_line(&lower);
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let is_standalone = tokens.len() == 1;

        for tok in tokens {
            let Some(candidate) = extract_uri_candidate(tok) else {
                continue;
            };
            let Ok(parsed) = parse_vm_uri_parts(candidate) else {
                continue;
            };
            let loopback = is_loopback_host(parsed.host);
            let ws_endpoint = parsed.is_ws_scheme && parsed.ends_with_ws_path;
            let discovered = DiscoveredVmService {
                device_port: parsed.port,
                path_token: parsed.path_token,
                raw_uri: parsed.cleaned_raw.to_string(),
            };

            if strong_line
                || (loopback && ws_endpoint && (lower.contains("flutter") || is_standalone))
            {
                latest_strong = Some(discovered);
            } else if loopback
                && (lower.contains("flutter")
                    || lower.contains("dart")
                    || lower.contains("listening")
                    || is_standalone
                    || ws_endpoint)
            {
                latest_fallback = Some(discovered);
            }
        }
    }

    latest_strong.or(latest_fallback)
}

/// Extracts the most recent Dart VM Service URL from Android `logcat` text.
///
/// Matches lines such as:
/// `I/flutter (12345): The Dart VM service is listening on http://127.0.0.1:43211/AbCdEf123=/`
#[must_use]
pub fn parse_vm_service_from_logcat(logcat: &str) -> Option<DiscoveredVmService> {
    discover_vm_service_from_logs(logcat.lines())
}

/// Discovers the running Flutter Dart VM Service on an Android device via `logcat`, sets up an
/// ephemeral ADB TCP port forward, and connects a live `FlutterVmClient`.
pub async fn connect_via_adb(
    adb: &AdbClient,
    serial: &str,
    explicit_ws_uri: Option<&str>,
) -> Result<(FlutterVmClient, Option<u16>), FlutterError> {
    if let Some(uri) = explicit_ws_uri {
        let normalized = parse_vm_service_uri(uri)
            .map(|d| d.direct_ws_uri())
            .unwrap_or_else(|_| uri.to_string());
        let client = FlutterVmClient::connect(&normalized, DEFAULT_RPC_TIMEOUT).await?;
        return Ok((client, None));
    }

    // Filter `logcat -d -s flutter:I` first so unrelated Android system log volume never
    // evicts the Dart VM Service URI from our discovery window.
    let dev = adb.device(serial);
    let flutter_logs = dev.exec_text("logcat -d -s flutter:I").await.unwrap_or_default();
    let discovered = if let Some(d) = parse_vm_service_from_logcat(&flutter_logs) {
        d
    } else {
        let logs = dev.logcat(1500, None, Some("I")).await?;
        parse_vm_service_from_logcat(&logs).ok_or(FlutterError::NotFound)?
    };
    let remote = format!("tcp:{}", discovered.device_port);
    let local_port = adb.forward_port(serial, 0, &remote).await?;
    let ws_uri = discovered.local_ws_uri(local_port);
    match FlutterVmClient::connect(&ws_uri, DEFAULT_RPC_TIMEOUT).await {
        Ok(client) => Ok((client, Some(local_port))),
        Err(err) => {
            let _ = adb.remove_forward(serial, local_port).await;
            Err(err)
        }
    }
}

fn format_direct_ws_uri(host: &str, port: u16, path_token: &str) -> Result<String, FlutterError> {
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() || trimmed_host.chars().any(char::is_whitespace) {
        return Err(FlutterError::InvalidUri(format!("invalid host: '{host}'")));
    }
    if port == 0 {
        return Err(FlutterError::InvalidUri("port must be > 0".to_string()));
    }
    let host_part = if let Some(inner) = trimmed_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
    {
        if inner.is_empty() || !inner.contains(':') {
            return Err(FlutterError::InvalidUri(format!(
                "invalid IPv6 host: '{host}'"
            )));
        }
        trimmed_host.to_string()
    } else if trimmed_host.contains('[') || trimmed_host.contains(']') {
        return Err(FlutterError::InvalidUri(format!(
            "malformed IPv6 host: '{host}'"
        )));
    } else if trimmed_host.contains(':') {
        format!("[{trimmed_host}]")
    } else {
        trimmed_host.to_string()
    };
    let clean_token = normalize_path_token(path_token);
    if clean_token.is_empty() {
        Ok(format!("ws://{host_part}:{port}/ws"))
    } else {
        Ok(format!("ws://{host_part}:{port}/{clean_token}/ws"))
    }
}

fn parse_flutter_error_event(val: &Value) -> Option<FlutterErrorEvent> {
    if val.get("method").and_then(Value::as_str) != Some("streamNotify") {
        return None;
    }
    let params = val.get("params")?;
    let event = params.get("event")?;
    let ext_kind = event
        .get("extensionKind")
        .or_else(|| event.get("kind"))
        .and_then(Value::as_str)?;
    if ext_kind != "Flutter.Error" {
        return None;
    }
    let timestamp_ms = event.get("timestamp").and_then(Value::as_i64);
    let summary = event
        .get("extensionData")
        .and_then(|data| {
            data.get("description")
                .or_else(|| data.get("renderedErrorText"))
                .or_else(|| data.get("message"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| Some(data.to_string()))
        })
        .unwrap_or_else(|| "Flutter.Error".to_string());
    Some(FlutterErrorEvent {
        kind: ext_kind.to_string(),
        summary,
        timestamp_ms,
    })
}

/// Direct async WebSocket JSON-RPC 2.0 client for the Dart VM Service protocol.
pub struct FlutterVmClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    rpc_timeout: Duration,
    buffered_errors: VecDeque<FlutterErrorEvent>,
}

impl FlutterVmClient {
    pub async fn connect(ws_uri: &str, rpc_timeout: Duration) -> Result<Self, FlutterError> {
        let (ws, _) = timeout(rpc_timeout, connect_async(ws_uri))
            .await
            .map_err(|_| FlutterError::Timeout(rpc_timeout.as_millis() as u64))?
            .map_err(|e| FlutterError::WebSocket(e.to_string()))?;
        Ok(Self {
            ws,
            next_id: 1,
            rpc_timeout,
            buffered_errors: VecDeque::new(),
        })
    }

    /// Connects directly to a Dart VM Service URI (`ws://`, `wss://`, `http://`, or `https://`)
    /// without touching ADB — ideal for iOS Simulators on `127.0.0.1` / `[::1]` or ports already
    /// forwarded over iOS `usbmuxd`. Passing `timeout_ms == 0` uses [`DEFAULT_RPC_TIMEOUT_MS`].
    pub async fn connect_ws_uri(ws_uri: &str, timeout_ms: u64) -> Result<Self, FlutterError> {
        let discovered = parse_vm_service_uri(ws_uri)?;
        let normalized = discovered.direct_ws_uri();
        let rpc_timeout = if timeout_ms == 0 {
            DEFAULT_RPC_TIMEOUT
        } else {
            Duration::from_millis(timeout_ms)
        };
        Self::connect(&normalized, rpc_timeout).await
    }

    /// Connects directly to a Dart VM Service over TCP/WebSocket using explicit `host`, `port`,
    /// and optional auth `path_token`, with [`DEFAULT_RPC_TIMEOUT`].
    pub async fn connect_direct(
        host: &str,
        port: u16,
        path_token: &str,
    ) -> Result<Self, FlutterError> {
        Self::connect_direct_with_timeout(host, port, path_token, DEFAULT_RPC_TIMEOUT).await
    }

    /// Connects directly to a Dart VM Service over TCP/WebSocket with an explicit RPC timeout.
    pub async fn connect_direct_with_timeout(
        host: &str,
        port: u16,
        path_token: &str,
        rpc_timeout: Duration,
    ) -> Result<Self, FlutterError> {
        let ws_uri = format_direct_ws_uri(host, port, path_token)?;
        Self::connect(&ws_uri, rpc_timeout).await
    }

    /// Connects to a [`DiscoveredVmService`], targeting `127.0.0.1:<local_port>` when a tunnel
    /// or `usbmuxd`/ADB forward port is supplied, or the discovered endpoint directly when `None`.
    pub async fn connect_discovered(
        discovered: &DiscoveredVmService,
        local_port: Option<u16>,
        rpc_timeout: Duration,
    ) -> Result<Self, FlutterError> {
        let ws_uri = match local_port {
            Some(port) => discovered.local_ws_uri(port),
            None => discovered.direct_ws_uri(),
        };
        Self::connect(&ws_uri, rpc_timeout).await
    }

    fn push_buffered_error(&mut self, event: FlutterErrorEvent) {
        if self.buffered_errors.len() >= MAX_BUFFERED_FLUTTER_ERRORS {
            self.buffered_errors.pop_front();
        }
        self.buffered_errors.push_back(event);
    }

    /// Sends a single JSON-RPC 2.0 request and waits for its matching response ID,
    /// discarding interleaved stream notifications.
    pub async fn call(&mut self, method: &str, params: Value) -> Result<Value, FlutterError> {
        let id = self.next_id;
        self.next_id += 1;

        let req = json!({
            "jsonrpc": "2.0",
            "id": id.to_string(),
            "method": method,
            "params": params
        });
        let payload = serde_json::to_string(&req)
            .map_err(|e| FlutterError::Malformed(e.to_string()))?;

        timeout(self.rpc_timeout, async {
            self.ws
                .send(Message::Text(payload))
                .await
                .map_err(|e| FlutterError::WebSocket(e.to_string()))?;

            while let Some(msg) = self.ws.next().await {
                let msg = msg.map_err(|e| FlutterError::WebSocket(e.to_string()))?;
                let text = match msg {
                    Message::Text(t) => t,
                    Message::Binary(b) => String::from_utf8_lossy(&b).into_owned(),
                    Message::Ping(p) => {
                        let _ = self.ws.send(Message::Pong(p)).await;
                        continue;
                    }
                    Message::Close(_) => {
                        return Err(FlutterError::WebSocket(
                            "Dart VM Service closed connection".to_string(),
                        ));
                    }
                    _ => continue,
                };

                let val: Value = serde_json::from_str(&text)
                    .map_err(|e| FlutterError::Malformed(e.to_string()))?;
                let resp_id = val.get("id").and_then(|v| {
                    v.as_str()
                        .map(ToString::to_string)
                        .or_else(|| v.as_u64().map(|n| n.to_string()))
                });
                if resp_id.as_deref() != Some(&id.to_string()) {
                    // Retain interleaved `Flutter.Error` stream notifications while awaiting RPC reply.
                    if let Some(ev) = parse_flutter_error_event(&val) {
                        self.push_buffered_error(ev);
                    }
                    continue;
                }
                if let Some(err) = val.get("error") {
                    let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
                    let base_msg = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown Dart VM error");
                    let details = err
                        .get("data")
                        .and_then(|d| d.get("details"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let message = if details.is_empty() {
                        base_msg.to_string()
                    } else {
                        format!("{base_msg}: {}", details.lines().next().unwrap_or(details))
                    };
                    return Err(FlutterError::Rpc { code, message });
                }
                return val
                    .get("result")
                    .cloned()
                    .ok_or_else(|| FlutterError::Malformed("missing result field".to_string()));
            }
            Err(FlutterError::WebSocket(
                "unexpected EOF from Dart VM Service".to_string(),
            ))
        })
        .await
        .map_err(|_| FlutterError::Timeout(self.rpc_timeout.as_millis() as u64))?
    }

    /// Queries `getVM` and `getIsolate` to discover the primary Flutter isolate and its extensions.
    pub async fn vm_summary(&mut self) -> Result<FlutterVmSummary, FlutterError> {
        let vm = self.call("getVM", json!({})).await?;
        let vm_version = vm
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .lines()
            .next()
            .unwrap_or("unknown")
            .to_string();
        let pid = vm.get("pid").and_then(Value::as_i64).unwrap_or(0);
        let isolates = vm
            .get("isolates")
            .and_then(Value::as_array)
            .ok_or_else(|| FlutterError::Malformed("getVM missing isolates array".to_string()))?;
        let chosen = isolates
            .iter()
            .find(|iso| {
                iso.get("name")
                    .and_then(Value::as_str)
                    .map(|n| n.contains("main"))
                    .unwrap_or(false)
            })
            .or_else(|| isolates.first())
            .ok_or_else(|| FlutterError::Malformed("Dart VM has zero active isolates".to_string()))?;

        let isolate_id = chosen
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| FlutterError::Malformed("isolate missing id".to_string()))?
            .to_string();
        let isolate_name = chosen
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("main")
            .to_string();

        let iso_detail = self
            .call("getIsolate", json!({ "isolateId": isolate_id }))
            .await
            .unwrap_or_else(|_| json!({}));
        let extensions = iso_detail
            .get("extensionRPCs")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();

        Ok(FlutterVmSummary {
            vm_version,
            pid,
            isolate_id,
            isolate_name,
            extensions,
        })
    }

    /// Triggers a Dart VM `reloadSources` hot reload or Flutter `ext.flutter.reassemble` rebuild.
    pub async fn reload(&mut self, restart: bool, force: bool) -> Result<HotReloadReport, FlutterError> {
        let summary = self.vm_summary().await?;
        if restart {
            let res = self
                .call(
                    "ext.flutter.reassemble",
                    json!({ "isolateId": summary.isolate_id }),
                )
                .await?;
            return Ok(HotReloadReport {
                mode: "reassemble",
                success: true,
                reloaded_libraries: 0,
                total_libraries: 0,
                message: res
                    .get("type")
                    .and_then(Value::as_str)
                    .map(|t| format!("reassemble complete ({t})")),
            });
        }

        let res = self
            .call(
                "reloadSources",
                json!({
                    "isolateId": summary.isolate_id,
                    "force": force
                }),
            )
            .await?;
        let success = res.get("success").and_then(Value::as_bool).unwrap_or(false);
        let details = res.get("details");
        let reloaded = details
            .and_then(|d| d.get("loadedLibraryCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = details
            .and_then(|d| d.get("finalLibraryCount"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let message = details
            .and_then(|d| d.get("notices"))
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|n| n.get("message"))
            .and_then(Value::as_str)
            .map(ToString::to_string);

        // Trigger Flutter framework reassemble after successful Dart source reload so UI repaints.
        if success {
            let _ = self
                .call(
                    "ext.flutter.reassemble",
                    json!({ "isolateId": summary.isolate_id }),
                )
                .await;
        }

        Ok(HotReloadReport {
            mode: "hot_reload",
            success,
            reloaded_libraries: reloaded,
            total_libraries: total,
            message,
        })
    }

    /// Convenience wrapper for Dart VM `reloadSources` hot reload (`reload(false, force)`).
    pub async fn hot_reload(&mut self, force: bool) -> Result<HotReloadReport, FlutterError> {
        self.reload(false, force).await
    }

    /// Convenience wrapper for Flutter `ext.flutter.reassemble` hot restart (`reload(true, false)`).
    pub async fn hot_restart(&mut self) -> Result<HotReloadReport, FlutterError> {
        self.reload(true, false).await
    }

    /// Collects `Flutter.Error` framework diagnostic events (such as RenderFlex overflows) from
    /// the Dart VM `Extension` stream over `listen_duration`, including any buffered events.
    pub async fn flutter_errors(
        &mut self,
        listen_duration: Duration,
        max_events: usize,
    ) -> Result<Vec<FlutterErrorEvent>, FlutterError> {
        let cap = max_events.clamp(1, 256);
        let mut events = Vec::new();
        while events.len() < cap {
            let Some(ev) = self.buffered_errors.pop_front() else {
                break;
            };
            events.push(ev);
        }
        if listen_duration.is_zero() || events.len() >= cap {
            return Ok(events);
        }

        // 1. Subscribe to the Dart VM `Extension` stream (code 103 = already subscribed).
        let newly_subscribed = match self
            .call("streamListen", json!({ "streamId": "Extension" }))
            .await
        {
            Ok(_) => true,
            Err(FlutterError::Rpc { code: 103, .. }) => false,
            Err(err) => return Err(err),
        };

        // 2. Drain any `Flutter.Error` notifications captured during `streamListen`.
        while events.len() < cap {
            let Some(ev) = self.buffered_errors.pop_front() else {
                break;
            };
            events.push(ev);
        }

        // 3. Read live `streamNotify` frames until `listen_duration` expires or `cap` is reached.
        let deadline = tokio::time::Instant::now() + listen_duration;
        let mut collect_err = None;
        while events.len() < cap {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match timeout(remaining, self.ws.next()).await {
                Err(_) => break,
                Ok(Some(Ok(msg))) => match msg {
                    Message::Text(t) => {
                        if let Ok(val) = serde_json::from_str::<Value>(&t) {
                            if let Some(ev) = parse_flutter_error_event(&val) {
                                events.push(ev);
                            }
                        }
                    }
                    Message::Binary(b) => {
                        let t = String::from_utf8_lossy(&b);
                        if let Ok(val) = serde_json::from_str::<Value>(&t) {
                            if let Some(ev) = parse_flutter_error_event(&val) {
                                events.push(ev);
                            }
                        }
                    }
                    Message::Ping(p) => {
                        let _ = self.ws.send(Message::Pong(p)).await;
                    }
                    Message::Close(_) => {
                        if events.is_empty() {
                            collect_err = Some(FlutterError::WebSocket(
                                "Dart VM Service closed connection".to_string(),
                            ));
                        }
                        break;
                    }
                    _ => {}
                },
                Ok(Some(Err(e))) => {
                    if events.is_empty() {
                        collect_err = Some(FlutterError::WebSocket(e.to_string()));
                    }
                    break;
                }
                Ok(None) => {
                    if events.is_empty() {
                        collect_err = Some(FlutterError::WebSocket(
                            "unexpected EOF from Dart VM Service".to_string(),
                        ));
                    }
                    break;
                }
            }
        }

        // 4. Unsubscribe when we opened the stream so idle notifications do not accumulate.
        if newly_subscribed && collect_err.is_none() {
            let _ = self
                .call("streamCancel", json!({ "streamId": "Extension" }))
                .await;
        }

        if let Some(err) = collect_err {
            return Err(err);
        }
        Ok(events)
    }

    /// Fetches the live Flutter Widget summary tree and flattens it for LLM consumption.
    pub async fn widget_tree(
        &mut self,
        policy: &PolicyGuard,
        max_depth: u16,
        max_nodes: usize,
    ) -> Result<(FlutterVmSummary, Vec<FlutterWidgetNode>), FlutterError> {
        let summary = self.vm_summary().await?;
        let group_name = "papz-mobile-tree";
        // Dart `registerExtension` handlers receive `Map<String, String>` — booleans MUST be
        // string-encoded ("true"/"false") and Flutter uses `groupName` (older) or `objectGroup`.
        let raw = match self
            .call(
                "ext.flutter.inspector.getRootWidgetTree",
                json!({
                    "isolateId": summary.isolate_id,
                    "groupName": group_name,
                    "objectGroup": group_name,
                    "isSummaryTree": "true",
                    "withPreviews": "true",
                    "fullDetails": "false"
                }),
            )
            .await
        {
            Ok(v) => v,
            Err(_) => {
                match self
                    .call(
                        "ext.flutter.inspector.getRootWidgetSummaryTreeWithPreviews",
                        json!({
                            "isolateId": summary.isolate_id,
                            "groupName": group_name,
                            "objectGroup": group_name,
                            "includeProperties": "false"
                        }),
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(_) => {
                        self.call(
                            "ext.flutter.inspector.getRootWidget",
                            json!({
                                "isolateId": summary.isolate_id,
                                "groupName": group_name,
                                "objectGroup": group_name
                            }),
                        )
                        .await?
                    }
                }
            }
        };

        let root = raw.get("result").unwrap_or(&raw);
        let mut nodes = Vec::with_capacity(64);
        flatten_widget_node(root, 0, max_depth, max_nodes.clamp(1, 500), policy, &mut nodes);

        // Dispose inspector object group so we never leak widget handles in the Flutter VM.
        let _ = self
            .call(
                "ext.flutter.inspector.disposeGroup",
                json!({
                    "isolateId": summary.isolate_id,
                    "groupName": group_name,
                    "objectGroup": group_name
                }),
            )
            .await;

        Ok((summary, nodes))
    }

    /// Toggles Flutter's `debugPaintSizeEnabled` layout overlay on the live running app.
    pub async fn set_debug_paint(&mut self, enabled: bool) -> Result<(), FlutterError> {
        let summary = self.vm_summary().await?;
        self.call(
            "ext.flutter.debugPaint",
            json!({
                "isolateId": summary.isolate_id,
                "enabled": enabled.to_string()
            }),
        )
        .await?;
        Ok(())
    }

    /// Inspects the primary Flutter isolate's `extensionRPCs` for first-party `ext.papz.*`
    /// audio and camera media bridge extensions.
    pub async fn detect_papz_extensions(&mut self) -> Result<PapzFlutterExtensions, FlutterError> {
        let summary = self.vm_summary().await?;
        Ok(PapzFlutterExtensions::from_extension_rpcs(
            &summary.extensions,
        ))
    }

    /// Alias for [`Self::detect_papz_extensions`].
    pub async fn papz_extensions(&mut self) -> Result<PapzFlutterExtensions, FlutterError> {
        self.detect_papz_extensions().await
    }

    /// Injects base64-encoded PCM audio into a first-party Flutter app exposing
    /// `ext.papz.audio.inject`.
    pub async fn inject_audio_pcm_base64(
        &mut self,
        pcm_base64: &str,
        sample_rate: u32,
        channels: u16,
    ) -> Result<Value, FlutterError> {
        if pcm_base64.trim().is_empty() {
            return Err(FlutterError::Malformed(
                "pcm_base64 must not be empty".to_string(),
            ));
        }
        if sample_rate == 0 || channels == 0 {
            return Err(FlutterError::Malformed(format!(
                "sample_rate ({sample_rate}) and channels ({channels}) must be > 0"
            )));
        }
        let summary = self.vm_summary().await?;
        let params = build_audio_inject_params(&summary.isolate_id, pcm_base64, sample_rate, channels);
        self.call(EXT_PAPZ_AUDIO_INJECT, params).await
    }

    /// Captures base64-encoded PCM audio from a first-party Flutter app exposing
    /// `ext.papz.audio.capture`.
    pub async fn capture_audio_base64(
        &mut self,
        duration_ms: u32,
        sample_rate: u32,
    ) -> Result<Value, FlutterError> {
        if duration_ms == 0 || sample_rate == 0 {
            return Err(FlutterError::Malformed(format!(
                "duration_ms ({duration_ms}) and sample_rate ({sample_rate}) must be > 0"
            )));
        }
        let summary = self.vm_summary().await?;
        let params = build_audio_capture_params(&summary.isolate_id, duration_ms, sample_rate);
        self.call(EXT_PAPZ_AUDIO_CAPTURE, params).await
    }

    /// Injects a base64-encoded camera frame (`image/jpeg`, `image/png`, `image/webp`, etc.)
    /// into a first-party Flutter app exposing `ext.papz.camera.inject`.
    pub async fn inject_camera_frame_base64(
        &mut self,
        image_base64: &str,
        mime_type: &str,
    ) -> Result<Value, FlutterError> {
        if image_base64.trim().is_empty() {
            return Err(FlutterError::Malformed(
                "image_base64 must not be empty".to_string(),
            ));
        }
        if mime_type.trim().is_empty() {
            return Err(FlutterError::Malformed(
                "mime_type must not be empty".to_string(),
            ));
        }
        let summary = self.vm_summary().await?;
        let params = build_camera_inject_params(&summary.isolate_id, image_base64, mime_type);
        self.call(EXT_PAPZ_CAMERA_INJECT, params).await
    }
}

// Dart `registerExtension` delivers `Map<String, String>` params, so integers are stringified.
fn build_audio_inject_params(
    isolate_id: &str,
    pcm_base64: &str,
    sample_rate: u32,
    channels: u16,
) -> Value {
    json!({
        "isolateId": isolate_id,
        "pcmBase64": pcm_base64,
        "sampleRate": sample_rate.to_string(),
        "channels": channels.to_string()
    })
}

fn build_audio_capture_params(isolate_id: &str, duration_ms: u32, sample_rate: u32) -> Value {
    json!({
        "isolateId": isolate_id,
        "durationMs": duration_ms.to_string(),
        "sampleRate": sample_rate.to_string()
    })
}

fn build_camera_inject_params(isolate_id: &str, image_base64: &str, mime_type: &str) -> Value {
    json!({
        "isolateId": isolate_id,
        "imageBase64": image_base64,
        "mimeType": mime_type
    })
}

fn flatten_widget_node(
    val: &Value,
    depth: u16,
    max_depth: u16,
    max_nodes: usize,
    policy: &PolicyGuard,
    out: &mut Vec<FlutterWidgetNode>,
) {
    if depth > max_depth || out.len() >= max_nodes {
        return;
    }
    let widget = val
        .get("widgetRuntimeType")
        .or_else(|| val.get("description"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();

    if !widget.is_empty() {
        let desc_raw = val
            .get("textPreview")
            .or_else(|| val.get("description"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let description = if desc_raw == widget {
            String::new()
        } else {
            policy.sanitize_untrusted(desc_raw)
        };

        let location = val
            .get("creationLocation")
            .map(|loc| {
                let file = loc
                    .get("file")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                let line = loc.get("line").and_then(Value::as_u64).unwrap_or(0);
                if !file.is_empty() && line > 0 {
                    format!("{file}:{line}")
                } else {
                    String::new()
                }
            })
            .unwrap_or_default();

        out.push(FlutterWidgetNode {
            depth,
            widget: policy.sanitize_untrusted(widget),
            description,
            location,
        });
    }

    if let Some(children) = val.get("children").and_then(Value::as_array) {
        for child in children {
            if out.len() >= max_nodes {
                break;
            }
            flatten_widget_node(child, depth.saturating_add(1), max_depth, max_nodes, policy, out);
        }
    }
}

/// Formats a flattened Flutter widget tree into compact indented lines for LLM context.
#[must_use]
pub fn format_widget_tree(summary: &FlutterVmSummary, nodes: &[FlutterWidgetNode]) -> String {
    let mut out = format!(
        "@flutter-tree isolate={} vm={} widgets={}\n",
        summary.isolate_name, summary.vm_version, nodes.len()
    );
    for n in nodes {
        let indent = "  ".repeat(n.depth.min(16) as usize);
        out.push_str(&format!("{indent}{}", n.widget));
        if !n.description.is_empty() {
            out.push_str(&format!(" {:?}", n.description));
        }
        if !n.location.is_empty() {
            out.push_str(&format!(" ({})", n.location));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{NetworkConfig, PolicyConfig};
    use tokio::net::TcpListener;

    #[test]
    fn parses_dart_vm_service_url_from_flutter_logcat() {
        let log = "\
03-01 10:00:01.100 I/flutter ( 4321): The Dart VM service is listening on http://127.0.0.1:41234/XyZ987-aBc=/
03-01 10:05:02.200 I/flutter ( 4888): The Dart VM service is listening on http://127.0.0.1:45678/NewTok==/
";
        let found = parse_vm_service_from_logcat(log).expect("parsed vm service");
        assert_eq!(found.device_port, 45678);
        assert_eq!(found.path_token, "NewTok==");
        assert_eq!(found.local_ws_uri(9999), "ws://127.0.0.1:9999/NewTok==/ws");
    }

    #[tokio::test]
    async fn flutter_vm_client_reloads_and_flattens_widget_tree_against_mock_ws() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].clone();
                let method = req["method"].as_str().unwrap();
                let result = match method {
                    "getVM" => json!({
                        "version": "3.7.0 (stable)",
                        "pid": 4242,
                        "isolates": [{ "id": "isolates/101", "name": "main" }]
                    }),
                    "getIsolate" => json!({
                        "extensionRPCs": ["ext.flutter.reassemble", "ext.flutter.inspector.getRootWidgetSummaryTreeWithPreviews"]
                    }),
                    "reloadSources" => json!({
                        "success": true,
                        "details": { "loadedLibraryCount": 2, "finalLibraryCount": 48 }
                    }),
                    "ext.flutter.reassemble" | "ext.flutter.inspector.disposeGroup" => {
                        json!({ "type": "Success" })
                    }
                    "ext.flutter.inspector.getRootWidgetTree"
                    | "ext.flutter.inspector.getRootWidgetSummaryTreeWithPreviews" => json!({
                        "result": {
                            "widgetRuntimeType": "Scaffold",
                            "creationLocation": { "file": "lib/home.dart", "line": 42 },
                            "children": [
                                {
                                    "widgetRuntimeType": "ElevatedButton",
                                    "textPreview": "Refresh Feed",
                                    "creationLocation": { "file": "lib/home.dart", "line": 58 }
                                }
                            ]
                        }
                    }),
                    other => panic!("unexpected Dart VM method: {other}"),
                };
                let resp = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                ws.send(Message::Text(resp.to_string())).await.unwrap();
            }
        });

        let mut client =
            FlutterVmClient::connect(&format!("ws://127.0.0.1:{port}/ws"), Duration::from_secs(2))
                .await
                .expect("connect");

        let reload = client.reload(false, false).await.expect("hot reload");
        assert!(reload.success);
        assert_eq!(reload.reloaded_libraries, 2);

        let policy = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default()).unwrap();
        let (summary, nodes) = client.widget_tree(&policy, 12, 100).await.expect("tree");
        assert_eq!(summary.isolate_name, "main");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].widget, "Scaffold");
        assert_eq!(nodes[1].widget, "ElevatedButton");
        assert_eq!(nodes[1].description, "Refresh Feed");
        assert_eq!(nodes[1].location, "home.dart:58");

        drop(client);
        let _ = server.await;
    }

    #[test]
    fn detects_papz_extensions_and_formats_dart_string_params() {
        let exts = PapzFlutterExtensions::from_extension_rpcs(&[
            "ext.flutter.reassemble",
            EXT_PAPZ_AUDIO_INJECT,
            EXT_PAPZ_CAMERA_INJECT,
        ]);
        assert_eq!(
            exts,
            PapzFlutterExtensions {
                audio_inject: true,
                audio_capture: false,
                camera_inject: true,
            }
        );
        assert!(exts.any());
        assert!(!PapzFlutterExtensions::default().any());

        let audio_inject = build_audio_inject_params("isolates/1", "AQID", 16_000, 1);
        assert_eq!(audio_inject["isolateId"], "isolates/1");
        assert_eq!(audio_inject["pcmBase64"], "AQID");
        assert_eq!(audio_inject["sampleRate"], "16000");
        assert_eq!(audio_inject["channels"], "1");

        let audio_capture = build_audio_capture_params("isolates/1", 1500, 16_000);
        assert_eq!(audio_capture["durationMs"], "1500");
        assert_eq!(audio_capture["sampleRate"], "16000");

        let camera_inject = build_camera_inject_params("isolates/1", "/9j/4AAQ", "image/jpeg");
        assert_eq!(camera_inject["imageBase64"], "/9j/4AAQ");
        assert_eq!(camera_inject["mimeType"], "image/jpeg");
    }

    #[tokio::test]
    async fn flutter_vm_client_calls_papz_media_extensions_against_mock_ws() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
            while let Some(Ok(Message::Text(txt))) = ws.next().await {
                let req: Value = serde_json::from_str(&txt).unwrap();
                let id = req["id"].clone();
                let method = req["method"].as_str().unwrap();
                let params = &req["params"];
                let result = match method {
                    "getVM" => json!({
                        "version": "3.24.0 (stable)",
                        "pid": 5150,
                        "isolates": [{ "id": "isolates/7", "name": "main" }]
                    }),
                    "getIsolate" => json!({
                        "extensionRPCs": [
                            "ext.flutter.reassemble",
                            "ext.papz.audio.inject",
                            "ext.papz.audio.capture",
                            "ext.papz.camera.inject"
                        ]
                    }),
                    "ext.papz.audio.inject" => {
                        assert_eq!(params["isolateId"], "isolates/7");
                        assert_eq!(params["pcmBase64"], "AAAA");
                        assert_eq!(params["sampleRate"], "16000");
                        assert_eq!(params["channels"], "1");
                        json!({ "ok": true, "injectedBytes": 3 })
                    }
                    "ext.papz.audio.capture" => {
                        assert_eq!(params["isolateId"], "isolates/7");
                        assert_eq!(params["durationMs"], "500");
                        assert_eq!(params["sampleRate"], "16000");
                        json!({ "pcmBase64": "AQID", "sampleRate": 16000 })
                    }
                    "ext.papz.camera.inject" => {
                        assert_eq!(params["isolateId"], "isolates/7");
                        assert_eq!(params["imageBase64"], "iVBORw0=");
                        assert_eq!(params["mimeType"], "image/png");
                        json!({ "ok": true, "width": 640, "height": 480 })
                    }
                    other => panic!("unexpected Dart VM method: {other}"),
                };
                let resp = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                ws.send(Message::Text(resp.to_string())).await.unwrap();
            }
        });

        let mut client =
            FlutterVmClient::connect(&format!("ws://127.0.0.1:{port}/ws"), Duration::from_secs(2))
                .await
                .expect("connect");

        let exts = client.detect_papz_extensions().await.expect("detect");
        assert_eq!(
            exts,
            PapzFlutterExtensions {
                audio_inject: true,
                audio_capture: true,
                camera_inject: true,
            }
        );

        let inj = client
            .inject_audio_pcm_base64("AAAA", 16_000, 1)
            .await
            .expect("audio inject");
        assert_eq!(inj["ok"], true);

        let cap = client
            .capture_audio_base64(500, 16_000)
            .await
            .expect("audio capture");
        assert_eq!(cap["pcmBase64"], "AQID");

        let cam = client
            .inject_camera_frame_base64("iVBORw0=", "image/png")
            .await
            .expect("camera inject");
        assert_eq!(cam["ok"], true);
        assert_eq!(cam["width"], 640);

        drop(client);
        let _ = server.await;
    }

    #[test]
    fn discovers_vm_service_from_ios_os_trace_relay_and_simulator_logs() {
        // Multi-entry iOS os_trace_relay / syslog trace: older Observatory + hot-restarted
        // Dart VM Service + DevTools noise + unrelated local HTTP runner traffic.
        let lines = [
            "Jan 01 12:00:00 iPhone SpringBoard[55] <Notice>: health probe http://127.0.0.1:8100/status",
            "Jan 01 12:00:05 iPhone Runner(Flutter)[4812] <Notice>: flutter: Observatory listening on http://127.0.0.1:50111/StaleTok=/",
            "Jan 01 12:00:06 iPhone Runner[4812] <Notice>: flutter: GET http://127.0.0.1:3000/api/items",
            "Jan 01 12:01:10 iPhone Runner(Flutter)[4900] <Notice>: flutter: The Dart VM service is listening on \"http://127.0.0.1:50222/FreshTok==/\".",
            "Jan 01 12:01:11 iPhone Runner(Flutter)[4900] <Notice>: The Flutter DevTools debugger and profiler on iPhone is available at: http://127.0.0.1:9101?uri=http://127.0.0.1:50222/FreshTok==/",
        ];
        let found = discover_vm_service_from_logs(lines).expect("discovered latest ios vm service");
        assert_eq!(found.device_port, 50222);
        assert_eq!(found.path_token, "FreshTok==");
        assert_eq!(found.host(), "127.0.0.1");
        assert!(!found.is_tls());
        assert_eq!(found.direct_ws_uri(), "ws://127.0.0.1:50222/FreshTok==/ws");
        assert_eq!(found.local_ws_uri(61000), "ws://127.0.0.1:61000/FreshTok==/ws");
    }

    #[test]
    fn discovers_vm_service_ipv6_observatory_ws_and_strips_punctuation() {
        let obs_lines = [
            "2026-04-15 10:22:31.441-0700 Runner[1234:912] flutter: Observatory listening on (http://[::1]:53100/ObsToken_1=/),",
        ];
        let obs = discover_vm_service_from_logs(obs_lines).expect("observatory ipv6");
        assert_eq!(obs.device_port, 53100);
        assert_eq!(obs.path_token, "ObsToken_1=");
        assert_eq!(obs.host(), "::1");
        assert_eq!(obs.direct_ws_uri(), "ws://[::1]:53100/ObsToken_1=/ws");
        assert_eq!(obs.ws_uri_for_host("::1", 59999), "ws://[::1]:59999/ObsToken_1=/ws");

        let ws_lines = [
            "2026-04-15 10:22:31 Runner[1234] flutter: The Dart VM service is listening on http://127.0.0.1:53100/OldTok=/",
            "2026-04-15 10:23:00 Runner[1234] flutter: ws://[::1]:54200/WsToken==/ws;",
        ];
        let ws = discover_vm_service_from_logs(ws_lines).expect("ws ipv6 latest");
        assert_eq!(ws.device_port, 54200);
        assert_eq!(ws.path_token, "WsToken==");
        assert_eq!(ws.direct_ws_uri(), "ws://[::1]:54200/WsToken==/ws");

        // Unrelated syslog without Flutter/Dart VM Service returns None.
        let noise = [
            "Jan 01 12:00:00 iPhone SpringBoard[55]: GET http://127.0.0.1:8100/health",
            "Jan 01 12:00:01 iPhone kernel[0]: connected to https://example.com:443/v1",
        ];
        assert!(discover_vm_service_from_logs(noise).is_none());
    }

    #[test]
    fn parses_all_vm_service_uri_schemes_and_rejects_invalid_inputs() {
        let http = parse_vm_service_uri("http://127.0.0.1:43211/AbCdEf123=/").expect("http");
        assert_eq!(http.device_port, 43211);
        assert_eq!(http.path_token, "AbCdEf123=");
        assert!(!http.is_tls());
        assert_eq!(http.direct_ws_uri(), "ws://127.0.0.1:43211/AbCdEf123=/ws");

        let https = parse_vm_service_uri("https://localhost:43212/SecTok==/?foo=1").expect("https");
        assert_eq!(https.device_port, 43212);
        assert_eq!(https.path_token, "SecTok==");
        assert!(https.is_tls());
        assert_eq!(https.host(), "localhost");
        assert_eq!(https.direct_ws_uri(), "wss://localhost:43212/SecTok==/ws");

        let ws_no_tok = parse_vm_service_uri("ws://127.0.0.1:8181/ws").expect("ws no token");
        assert_eq!(ws_no_tok.device_port, 8181);
        assert_eq!(ws_no_tok.path_token, "");
        assert_eq!(ws_no_tok.direct_ws_uri(), "ws://127.0.0.1:8181/ws");

        let wss_v6 = parse_vm_service_uri("'wss://[::1]:55555/V6Tok=/ws',").expect("wss v6");
        assert_eq!(wss_v6.device_port, 55555);
        assert_eq!(wss_v6.path_token, "V6Tok=");
        assert!(wss_v6.is_tls());
        assert_eq!(wss_v6.host(), "::1");
        assert_eq!(wss_v6.direct_ws_uri(), "wss://[::1]:55555/V6Tok=/ws");

        // Reject unsupported schemes, missing/zero ports, and malformed hosts.
        for bad in [
            "",
            "ftp://127.0.0.1:8181/tok/",
            "http://127.0.0.1/tok/",
            "http://127.0.0.1:0/tok/",
            "http://127.0.0.1:99999/tok/",
            "http://[::1:8181/tok/",
            "http://:8181/tok/",
            "not-a-uri",
        ] {
            assert!(
                matches!(parse_vm_service_uri(bad), Err(FlutterError::InvalidUri(_))),
                "expected InvalidUri for {bad:?}"
            );
        }

        // Verify non-ADB error variants format cleanly.
        let transport_err = FlutterError::Transport("usbmuxd forward failed".to_string());
        assert!(transport_err.to_string().contains("usbmuxd forward failed"));
        let io_err: FlutterError = std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        )
        .into();
        assert!(matches!(io_err, FlutterError::Io(_)));
        assert!(io_err.to_string().contains("connection refused"));
    }

    #[tokio::test]
    async fn direct_ws_connection_supports_full_ios_flutter_workflow_without_adb() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let expected_path = "/iOSTok==/ws";

        let server = tokio::spawn(async move {
            // Accept 3 sequential connections: (1) connect_ws_uri with http:// URI,
            // (2) connect_direct with explicit host/port/token, (3) connect_discovered.
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let mut seen_path = String::new();
                let mut ws = tokio_tungstenite::accept_hdr_async(
                    stream,
                    |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                     resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                        seen_path = req.uri().path().to_string();
                        Ok(resp)
                    },
                )
                .await
                .unwrap();
                assert_eq!(seen_path, expected_path);

                while let Some(Ok(Message::Text(txt))) = ws.next().await {
                    let req: Value = serde_json::from_str(&txt).unwrap();
                    let id = req["id"].clone();
                    let method = req["method"].as_str().unwrap();
                    let result = match method {
                        "getVM" => json!({
                            "version": "3.27.1 (stable)",
                            "pid": 8842,
                            "isolates": [{ "id": "isolates/ios-main", "name": "main" }]
                        }),
                        "getIsolate" => json!({
                            "extensionRPCs": [
                                "ext.flutter.reassemble",
                                "ext.flutter.inspector.getRootWidgetTree",
                                "ext.papz.audio.inject",
                                "ext.papz.camera.inject"
                            ]
                        }),
                        "reloadSources" => json!({
                            "success": true,
                            "details": { "loadedLibraryCount": 3, "finalLibraryCount": 64 }
                        }),
                        "ext.flutter.reassemble" | "ext.flutter.inspector.disposeGroup" => {
                            json!({ "type": "Success" })
                        }
                        "ext.flutter.inspector.getRootWidgetTree" => json!({
                            "result": {
                                "widgetRuntimeType": "CupertinoPageScaffold",
                                "creationLocation": { "file": "lib/ios_home.dart", "line": 21 },
                                "children": [
                                    {
                                        "widgetRuntimeType": "CupertinoButton",
                                        "textPreview": "Continue",
                                        "creationLocation": { "file": "lib/ios_home.dart", "line": 35 }
                                    }
                                ]
                            }
                        }),
                        "streamListen" => {
                            assert_eq!(req["params"]["streamId"], "Extension");
                            // Respond first, then push a live RenderFlex Flutter.Error event.
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "type": "Success" }
                            });
                            ws.send(Message::Text(resp.to_string())).await.unwrap();
                            let notif = json!({
                                "jsonrpc": "2.0",
                                "method": "streamNotify",
                                "params": {
                                    "streamId": "Extension",
                                    "event": {
                                        "type": "Event",
                                        "kind": "Extension",
                                        "extensionKind": "Flutter.Error",
                                        "timestamp": 1735732800000_i64,
                                        "extensionData": {
                                            "description": "A RenderFlex overflowed by 24 pixels on the right."
                                        }
                                    }
                                }
                            });
                            ws.send(Message::Text(notif.to_string())).await.unwrap();
                            continue;
                        }
                        "streamCancel" => {
                            assert_eq!(req["params"]["streamId"], "Extension");
                            json!({ "type": "Success" })
                        }
                        other => panic!("unexpected Dart VM method: {other}"),
                    };
                    let resp = json!({ "jsonrpc": "2.0", "id": id, "result": result });
                    ws.send(Message::Text(resp.to_string())).await.unwrap();
                }
            }
        });

        // 1. Connect via `connect_ws_uri` using an `http://` URI discovered from iOS Simulator logs.
        let http_uri = format!("http://127.0.0.1:{port}/iOSTok==/");
        let mut client = FlutterVmClient::connect_ws_uri(&http_uri, 2_000)
            .await
            .expect("connect_ws_uri");

        let summary = client.vm_summary().await.expect("vm_summary");
        assert_eq!(summary.isolate_id, "isolates/ios-main");
        assert_eq!(summary.vm_version, "3.27.1 (stable)");

        let policy = PolicyGuard::new(&PolicyConfig::default(), &NetworkConfig::default()).unwrap();
        let (_, nodes) = client.widget_tree(&policy, 8, 50).await.expect("widget_tree");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].widget, "CupertinoPageScaffold");
        assert_eq!(nodes[1].widget, "CupertinoButton");
        assert_eq!(nodes[1].description, "Continue");
        assert_eq!(nodes[1].location, "ios_home.dart:35");

        let reload = client.hot_reload(false).await.expect("hot_reload");
        assert_eq!(reload.mode, "hot_reload");
        assert!(reload.success);
        assert_eq!(reload.reloaded_libraries, 3);

        let restart = client.hot_restart().await.expect("hot_restart");
        assert_eq!(restart.mode, "reassemble");
        assert!(restart.success);

        let exts = client.papz_extensions().await.expect("papz_extensions");
        assert_eq!(
            exts,
            PapzFlutterExtensions {
                audio_inject: true,
                audio_capture: false,
                camera_inject: true,
            }
        );

        let errs = client
            .flutter_errors(Duration::from_millis(500), 1)
            .await
            .expect("flutter_errors");
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].kind, "Flutter.Error");
        assert!(errs[0].summary.contains("RenderFlex overflowed by 24 pixels"));
        assert_eq!(errs[0].timestamp_ms, Some(1735732800000));
        drop(client);

        // 2. Connect via `connect_direct` (e.g., after iOS `usbmuxd` TCP port forwarding).
        let mut direct = FlutterVmClient::connect_direct("127.0.0.1", port, "iOSTok==")
            .await
            .expect("connect_direct");
        let direct_summary = direct.vm_summary().await.expect("direct vm_summary");
        assert_eq!(direct_summary.pid, 8842);
        assert!(direct.detect_papz_extensions().await.expect("direct exts").any());
        drop(direct);

        // 3. Connect via `connect_discovered` using a forwarded local port (simulating usbmuxd).
        let discovered = parse_vm_service_uri("http://127.0.0.1:59999/iOSTok==/").expect("parse");
        let mut fwd =
            FlutterVmClient::connect_discovered(&discovered, Some(port), Duration::from_secs(2))
                .await
                .expect("connect_discovered");
        assert_eq!(fwd.vm_summary().await.expect("fwd summary").isolate_name, "main");
        drop(fwd);

        let _ = server.await;
    }
}
