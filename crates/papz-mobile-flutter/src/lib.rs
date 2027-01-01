//! `papz-mobile-flutter` — Direct Dart VM Service WebSocket JSON-RPC 2.0 client.
//!
//! Provides a "Tier-0 Fast-Path" for Flutter/Dart apps running on Android (or future iOS) dev
//! devices: discovers VM Service URIs via `logcat`, forwards the port over ADB, and exposes
//! Flutter widget trees, `hot_reload`, `hot_restart`, and live `Flutter.Error` / RenderFlex
//! diagnostics without requiring `flutter_tools` CLI wrappers.

#![forbid(unsafe_code)]

use futures_util::{SinkExt, StreamExt};
use papz_mobile_adb::{AdbClient, AdbError};
use papz_mobile_core::PolicyGuard;
use serde::Serialize;
use serde_json::{json, Value};
use std::time::Duration;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{connect_async, MaybeTlsStream, WebSocketStream};

#[derive(Debug, Error)]
pub enum FlutterError {
    #[error("ADB error while locating/forwarding Dart VM Service: {0}")]
    Adb(#[from] AdbError),
    #[error("no Flutter Dart VM Service URL found in device logcat (is a debug/profile Flutter app running?)")]
    NotFound,
    #[error("WebSocket connection to Dart VM Service failed: {0}")]
    WebSocket(String),
    #[error("Dart VM Service RPC timed out after {0} ms")]
    Timeout(u64),
    #[error("Dart VM Service returned RPC error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("malformed Dart VM Service response: {0}")]
    Malformed(String),
}

/// Discovered Dart VM Service endpoint extracted from device `logcat`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiscoveredVmService {
    pub device_port: u16,
    pub path_token: String,
    pub raw_uri: String,
}

impl DiscoveredVmService {
    /// Builds the local WebSocket URI after forwarding `device_port` to `local_port`.
    #[must_use]
    pub fn local_ws_uri(&self, local_port: u16) -> String {
        let trimmed = self.path_token.trim_matches('/');
        if trimmed.is_empty() {
            format!("ws://127.0.0.1:{local_port}/ws")
        } else {
            format!("ws://127.0.0.1:{local_port}/{trimmed}/ws")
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

/// Extracts the most recent Dart VM Service URL from Android `logcat` text.
///
/// Matches lines such as:
/// `I/flutter (12345): The Dart VM service is listening on http://127.0.0.1:43211/AbCdEf123=/`
#[must_use]
pub fn parse_vm_service_from_logcat(logcat: &str) -> Option<DiscoveredVmService> {
    let mut latest = None;
    for line in logcat.lines() {
        if !line.contains("127.0.0.1:") {
            continue;
        }
        for tok in line.split_whitespace() {
            let cleaned = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ')' | ']'));
            let rest = cleaned
                .strip_prefix("http://127.0.0.1:")
                .or_else(|| cleaned.strip_prefix("ws://127.0.0.1:"));
            let Some(after_host) = rest else {
                continue;
            };
            let (port_str, path) = match after_host.split_once('/') {
                Some((p, tail)) => (p, tail),
                None => (after_host, ""),
            };
            let Ok(port) = port_str.parse::<u16>() else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let path_clean = path
                .trim_end_matches("/ws")
                .trim_matches('/')
                .to_string();
            latest = Some(DiscoveredVmService {
                device_port: port,
                path_token: path_clean,
                raw_uri: cleaned.to_string(),
            });
        }
    }
    latest
}

/// Discovers the running Flutter Dart VM Service on an Android device via `logcat`, sets up an
/// ephemeral ADB TCP port forward, and connects a live `FlutterVmClient`.
pub async fn connect_via_adb(
    adb: &AdbClient,
    serial: &str,
    explicit_ws_uri: Option<&str>,
) -> Result<(FlutterVmClient, Option<u16>), FlutterError> {
    if let Some(uri) = explicit_ws_uri {
        let client = FlutterVmClient::connect(uri, Duration::from_secs(5)).await?;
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
    match FlutterVmClient::connect(&ws_uri, Duration::from_secs(5)).await {
        Ok(client) => Ok((client, Some(local_port))),
        Err(err) => {
            let _ = adb.remove_forward(serial, local_port).await;
            Err(err)
        }
    }
}

/// Direct async WebSocket JSON-RPC 2.0 client for the Dart VM Service protocol.
pub struct FlutterVmClient {
    ws: WebSocketStream<MaybeTlsStream<TcpStream>>,
    next_id: u64,
    rpc_timeout: Duration,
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
        })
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
                    // Interleaved stream event — skip while awaiting RPC reply.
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
}
