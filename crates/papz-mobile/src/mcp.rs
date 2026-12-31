//! Line-delimited JSON-RPC 2.0 MCP server over stdio.
//!
//! Invariant: `stdout` is strictly reserved for MCP JSON-RPC frames; all diagnostics go to `stderr`.
//! Supports both `"standard"` (18 `mobile_*` tools) and `"code"` (token-lean 2-tool batch profile).

use crate::session::MobileSession;
use anyhow::{anyhow, Result};
use base64::Engine as _;
use papz_mobile_core::CidrSet;
use papz_mobile_core::SwipeDirection;
use papz_mobile_proto::{
    default_paired_store_path, discover_devices, DiscoverOptions, PairedDeviceStore,
    COMPANION_DEFAULT_PORT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

pub const SERVER_NAME: &str = "papz-mobile";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_RPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpMode {
    Standard,
    Code,
}

impl McpMode {
    #[must_use]
    pub fn from_str_lossy(s: &str) -> Self {
        if s.eq_ignore_ascii_case("code") {
            Self::Code
        } else {
            Self::Standard
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Runs the stdio JSON-RPC 2.0 MCP server loop until EOF or SIGINT/SIGTERM.
pub async fn run_stdio_server(session: Arc<Mutex<MobileSession>>, mode: McpMode) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        buf.clear();
        let n = tokio::select! {
            biased;
            _ = shutdown_signal() => break,
            res = reader.read_until(b'\n', &mut buf) => res?,
        };
        if n == 0 {
            break;
        }
        if buf.len() > MAX_RPC_FRAME_BYTES {
            let err =
                JsonRpcResponse::err(Value::Null, -32600, "Request frame exceeds 16 MiB limit");
            write_response(&mut stdout, &err).await?;
            continue;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_raw_frame(trimmed, &session, mode).await {
            write_response(&mut stdout, &reply).await?;
        }
    }
    Ok(())
}

async fn write_response(
    stdout: &mut tokio::io::Stdout,
    resp: &JsonRpcResponse,
) -> Result<()> {
    let mut serialized = serde_json::to_string(resp)?;
    serialized.push('\n');
    stdout.write_all(serialized.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn handle_raw_frame(
    raw: &str,
    session: &Arc<Mutex<MobileSession>>,
    mode: McpMode,
) -> Option<JsonRpcResponse> {
    let req: JsonRpcRequest = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(e) => {
            return Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {e}"),
            ));
        }
    };

    // Notifications (missing id) receive no response per JSON-RPC 2.0.
    let id = req.id?;

    match req.method.as_str() {
        "initialize" => {
            let protocol_version = req
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            Some(JsonRpcResponse::ok(
                id,
                json!({
                    "protocolVersion": protocol_version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }),
            ))
        }
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(
            id,
            json!({ "tools": list_tools(mode) }),
        )),
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match dispatch_tool(name, &args, session).await {
                Ok(content) => Some(JsonRpcResponse::ok(
                    id,
                    json!({ "content": content, "isError": false }),
                )),
                Err(e) => Some(JsonRpcResponse::ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": format!("Error: {e}") }],
                        "isError": true
                    }),
                )),
            }
        }
        other => Some(JsonRpcResponse::err(
            id,
            -32601,
            format!("Method not found: {other}"),
        )),
    }
}

fn list_tools(mode: McpMode) -> Vec<Value> {
    if mode == McpMode::Code {
        return vec![
            json!({
                "name": "mobile_api_search",
                "description": "Search available papz-mobile actions and parameter schemas (Code Mode).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "description": "Optional keyword filter (e.g. tap, screenshot, logcat, flutter)" }
                    }
                }
            }),
            json!({
                "name": "mobile_run_batch",
                "description": "Execute a sequence of papz-mobile tool steps in one round-trip (e.g. launch -> tap -> screenshot).",
                "inputSchema": {
                    "type": "object",
                    "required": ["steps"],
                    "properties": {
                        "steps": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["tool"],
                                "properties": {
                                    "tool": { "type": "string" },
                                    "args": { "type": "object" }
                                }
                            }
                        }
                    }
                }
            }),
        ];
    }
    standard_tool_defs()
}

fn standard_tool_defs() -> Vec<Value> {
    vec![
        tool_def("mobile_devices", "List connected USB, Wireless ADB, and Emulator mobile devices.", json!({ "type": "object", "properties": {} })),
        tool_def("mobile_discover", "Auto-discover LAN mobile devices & ports via mDNS, fixed-port 8466/5555 sweep, stickybeak, or single-host --probe-adb.", json!({
            "type": "object",
            "properties": {
                "subnet": { "type": "string", "description": "Optional IPv4 /24 CIDR to sweep (e.g. 192.168.1.0/24)" },
                "probe_adb": { "type": "string", "description": "Optional single private LAN IP/hostname to probe for randomized Wireless ADB ports" },
                "connect": { "type": "boolean", "description": "Automatically adb-connect any discovered Wireless ADB endpoints" }
            }
        })),
        tool_def("mobile_paired_devices", "List paired companion devices from the local paired_devices.toml ledger.", json!({ "type": "object", "properties": {} })),
        tool_def("mobile_connect", "Connect or pair a Wireless ADB dev phone (restricted to private LAN CIDRs).", json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": { "type": "string", "description": "LAN host:port (e.g. 192.168.1.50:41889)" },
                "pairing_code": { "type": "string", "description": "Optional 6-digit Android Wireless Debugging pairing code" },
                "disconnect": { "type": "boolean", "description": "Disconnect instead of connecting" }
            }
        })),
        tool_def("mobile_select", "Select active device serial and acquire an exclusive lease lock.", json!({
            "type": "object",
            "properties": { "serial": { "type": "string" } }
        })),
        tool_def("mobile_info", "Inspect model, OS version, API level, screen size, DPI, and foreground app.", json!({
            "type": "object",
            "properties": { "serial": { "type": "string" } }
        })),
        tool_def("mobile_snapshot", "Capture a token-lean ref-addressed accessibility snapshot (supports diff: true).", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "diff": { "type": "boolean", "description": "Return only semantic changes since the previous snapshot" },
                "include_all": { "type": "boolean", "description": "Include non-interactive layout containers" },
                "max_chars": { "type": "integer", "description": "Maximum output characters" }
            }
        })),
        tool_def("mobile_screenshot", "Capture a downscaled WebP/PNG screenshot of the mobile screen.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "format": { "type": "string", "enum": ["webp", "png"] },
                "quality": { "type": "integer", "minimum": 40, "maximum": 100 },
                "max_dimension": { "type": "integer", "description": "Max longest edge in pixels (0 = native resolution)" },
                "settle": { "type": "boolean", "description": "Wait for screen dHash animations to settle before returning" },
                "path": { "type": "string", "description": "Optional file path to save the screenshot" }
            }
        })),
        tool_def("mobile_annotate", "Capture a Set-of-Mark screenshot with numbered [1]..[N] overlays on interactive controls.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "format": { "type": "string", "enum": ["webp", "png"] },
                "max_dimension": { "type": "integer" },
                "max_marks": { "type": "integer", "default": 40 },
                "path": { "type": "string" }
            }
        })),
        tool_def("mobile_tap", "Tap (or long-press) a UI element by snapshot ref ('e3' or '3') or raw pixel (x, y).", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "ref": { "type": "string", "description": "Snapshot ref ID (e.g. e1) or Set-of-Mark index (e.g. 1)" },
                "x": { "type": "integer" },
                "y": { "type": "integer" },
                "long_press_ms": { "type": "integer", "description": "Optional long-press hold duration in ms" }
            }
        })),
        tool_def("mobile_type", "Type text into the focused field (optionally tapping a snapshot ref first).", json!({
            "type": "object",
            "required": ["text"],
            "properties": {
                "serial": { "type": "string" },
                "ref": { "type": "string" },
                "text": { "type": "string" },
                "submit": { "type": "boolean", "description": "Press Enter after typing" }
            }
        })),
        tool_def("mobile_swipe", "Perform a touch swipe by direction (up|down|left|right) or explicit (x1,y1)->(x2,y2).", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                "x1": { "type": "integer" },
                "y1": { "type": "integer" },
                "x2": { "type": "integer" },
                "y2": { "type": "integer" },
                "duration_ms": { "type": "integer", "default": 300 }
            }
        })),
        tool_def("mobile_key", "Send a hardware or navigation key (back, home, recents, enter, del, power, volume_up, etc.).", json!({
            "type": "object",
            "required": ["key"],
            "properties": {
                "serial": { "type": "string" },
                "key": { "type": "string" }
            }
        })),
        tool_def("mobile_launch", "Launch an Android app by package (optional activity) or open a deep-link URI.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "package": { "type": "string" },
                "activity": { "type": "string" },
                "uri": { "type": "string" }
            }
        })),
        tool_def("mobile_stop", "Force-stop a running app package.", json!({
            "type": "object",
            "required": ["package"],
            "properties": {
                "serial": { "type": "string" },
                "package": { "type": "string" }
            }
        })),
        tool_def("mobile_install", "Push and install a local .apk onto the device over pure-Rust ADB sync.", json!({
            "type": "object",
            "required": ["apk_path"],
            "properties": {
                "serial": { "type": "string" },
                "apk_path": { "type": "string" },
                "grant_permissions": { "type": "boolean", "default": false }
            }
        })),
        tool_def("mobile_logcat", "Read recent secret-redacted logcat output, optionally filtered by package PID and level.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "lines": { "type": "integer", "default": 80 },
                "package": { "type": "string" },
                "level": { "type": "string", "enum": ["V", "D", "I", "W", "E", "F"] }
            }
        })),
        tool_def("mobile_audit", "Audit the current screen for <48dp touch targets, unlabeled controls, clipped bounds, and overlaps.", json!({
            "type": "object",
            "properties": { "serial": { "type": "string" } }
        })),
        tool_def("mobile_visual_diff", "Compare current screen against a baseline PNG via 8x8 SSIM and emit a thermal heatmap PNG.", json!({
            "type": "object",
            "required": ["baseline_path"],
            "properties": {
                "serial": { "type": "string" },
                "baseline_path": { "type": "string" },
                "update_baseline": { "type": "boolean", "default": false },
                "heatmap_path": { "type": "string" }
            }
        })),
        tool_def("mobile_display", "Toggle dark/light mode, adjust font scale, or list debuggable WebView CDP sockets.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "dark_mode": { "type": "boolean" },
                "font_scale": { "type": "number" },
                "list_webviews": { "type": "boolean" }
            }
        })),
        tool_def("mobile_flutter_tree", "Inspect a running Flutter app's live Widget summary tree via Dart VM Service over ADB.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "ws_uri": { "type": "string", "description": "Optional explicit Dart VM WebSocket URI (auto-discovered from logcat if omitted)" },
                "max_depth": { "type": "integer", "default": 16 },
                "max_nodes": { "type": "integer", "default": 150 }
            }
        })),
        tool_def("mobile_flutter_reload", "Trigger Flutter Hot Reload (reloadSources) or Hot Reassemble via Dart VM Service.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "ws_uri": { "type": "string" },
                "restart": { "type": "boolean", "default": false, "description": "Use ext.flutter.reassemble instead of reloadSources" },
                "force": { "type": "boolean", "default": false }
            }
        })),
        tool_def("mobile_record_video", "Record hardware-encoded H.264 .mp4 screen video on Android and save locally via pure-Rust ADB sync.", json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "serial": { "type": "string" },
                "path": { "type": "string" },
                "duration_secs": { "type": "integer", "default": 8, "minimum": 1, "maximum": 180 },
                "bitrate_bps": { "type": "integer", "default": 4000000 },
                "size": { "type": "string", "description": "Optional WxH cap (e.g. 720x1600)" }
            }
        })),
        tool_def("mobile_webview_forward", "Forward an Android WebView/Chrome DevTools socket to a local TCP port for papz CDP inspection.", json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "socket": { "type": "string", "description": "Optional abstract socket name (auto-selects first active WebView if omitted)" },
                "local_port": { "type": "integer", "default": 0, "description": "Local TCP port (0 = auto-assign)" }
            }
        })),
    ]
}

fn tool_def(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema
    })
}

async fn dispatch_tool(
    name: &str,
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    if name == "mobile_api_search" {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let matched: Vec<Value> = standard_tool_defs()
            .into_iter()
            .filter(|t| {
                query.is_empty()
                    || t.to_string().to_ascii_lowercase().contains(&query)
            })
            .collect();
        return Ok(vec![text_block(serde_json::to_string_pretty(&matched)?)]);
    }

    if name == "mobile_run_batch" {
        let steps = args
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("steps must be an array"))?;
        let mut combined = Vec::new();
        for (idx, step) in steps.iter().enumerate() {
            let tool = step
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("step[{idx}] missing tool name"))?;
            if tool == "mobile_run_batch" {
                return Err(anyhow!("nested mobile_run_batch is not allowed"));
            }
            let step_args = step.get("args").cloned().unwrap_or_else(|| json!({}));
            let res = Box::pin(dispatch_tool(tool, &step_args, session)).await?;
            combined.push(text_block(format!("--- step {} ({tool}) ---", idx + 1)));
            combined.extend(res);
        }
        return Ok(combined);
    }

    let serial = args.get("serial").and_then(Value::as_str);
    let mut sess = session.lock().await;

    match name {
        "mobile_devices" => {
            let devs = sess.list_devices().await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&devs)?)])
        }
        "mobile_connect" => {
            let addr = args
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'address'"))?;
            let msg = if args.get("disconnect").and_then(Value::as_bool).unwrap_or(false) {
                sess.disconnect_wireless(addr).await?
            } else if let Some(code) = args.get("pairing_code").and_then(Value::as_str) {
                sess.pair_wireless(addr, code).await?
            } else {
                sess.connect_wireless(addr).await?
            };
            Ok(vec![text_block(msg)])
        }
        "mobile_select" => {
            let info = sess.select_device(serial).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&info)?)])
        }
        "mobile_info" => {
            let details = sess.probe_details(serial).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&details)?)])
        }
        "mobile_snapshot" => {
            let diff = args.get("diff").and_then(Value::as_bool).unwrap_or(false);
            let include_all = args
                .get("include_all")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_chars = args
                .get("max_chars")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let (_, text) = sess.snapshot(serial, diff, include_all, max_chars).await?;
            Ok(vec![text_block(text)])
        }
        "mobile_screenshot" => {
            let fmt = args.get("format").and_then(Value::as_str);
            let quality = args.get("quality").and_then(Value::as_u64).map(|v| v as u8);
            let max_dim = args
                .get("max_dimension")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let settle = args.get("settle").and_then(Value::as_bool).unwrap_or(false);
            let path = args.get("path").and_then(Value::as_str).map(Path::new);
            let img = sess
                .screenshot(serial, fmt, quality, max_dim, settle, path)
                .await?;
            let meta = format!(
                "Screenshot captured: {}x{} ({}, {} bytes, dhash={})",
                img.width,
                img.height,
                img.mime_type,
                img.bytes.len(),
                img.dhash
            );
            Ok(vec![text_block(meta), image_block(&img.bytes, img.mime_type)])
        }
        "mobile_annotate" => {
            let fmt = args.get("format").and_then(Value::as_str);
            let max_dim = args
                .get("max_dimension")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let max_marks = args
                .get("max_marks")
                .and_then(Value::as_u64)
                .unwrap_or(40) as usize;
            let path = args.get("path").and_then(Value::as_str).map(Path::new);
            let (_, annotated) = sess
                .annotate(serial, fmt, None, max_dim, max_marks, path)
                .await?;
            let mut legend = format!(
                "Set-of-Mark screenshot ({}x{}, {} marks):\n",
                annotated.image.width,
                annotated.image.height,
                annotated.marks.len()
            );
            for m in &annotated.marks {
                legend.push_str(&format!(
                    "[{}] ({}) {} {:?} @({},{})\n",
                    m.mark, m.ref_id, m.role, m.label, m.center_x, m.center_y
                ));
            }
            Ok(vec![
                text_block(legend),
                image_block(&annotated.image.bytes, annotated.image.mime_type),
            ])
        }
        "mobile_tap" => {
            let ref_id = args.get("ref").and_then(Value::as_str);
            let coords = match (
                args.get("x").and_then(Value::as_i64),
                args.get("y").and_then(Value::as_i64),
            ) {
                (Some(x), Some(y)) => Some((x as i32, y as i32)),
                _ => None,
            };
            let long_press = args
                .get("long_press_ms")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let (x, y) = sess.tap(serial, ref_id, coords, long_press).await?;
            Ok(vec![text_block(format!("Tapped ({x}, {y})"))])
        }
        "mobile_type" => {
            let ref_id = args.get("ref").and_then(Value::as_str);
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'text'"))?;
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
            sess.type_text(serial, ref_id, text, submit).await?;
            Ok(vec![text_block(format!(
                "Typed {} chars (submit={submit})",
                text.chars().count()
            ))])
        }
        "mobile_swipe" => {
            let dir = args
                .get("direction")
                .and_then(Value::as_str)
                .and_then(SwipeDirection::parse);
            let coords = match (
                args.get("x1").and_then(Value::as_i64),
                args.get("y1").and_then(Value::as_i64),
                args.get("x2").and_then(Value::as_i64),
                args.get("y2").and_then(Value::as_i64),
            ) {
                (Some(x1), Some(y1), Some(x2), Some(y2)) => {
                    Some((x1 as i32, y1 as i32, x2 as i32, y2 as i32))
                }
                _ => None,
            };
            let dur = args
                .get("duration_ms")
                .and_then(Value::as_u64)
                .unwrap_or(300) as u32;
            let (x1, y1, x2, y2) = sess.swipe(serial, dir, coords, dur).await?;
            Ok(vec![text_block(format!(
                "Swiped ({x1},{y1}) -> ({x2},{y2}) over {dur}ms"
            ))])
        }
        "mobile_key" => {
            let key = args
                .get("key")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'key'"))?;
            let parsed = sess.press_key(serial, key).await?;
            Ok(vec![text_block(format!("Pressed key {parsed:?}"))])
        }
        "mobile_launch" => {
            let pkg = args.get("package").and_then(Value::as_str);
            let act = args.get("activity").and_then(Value::as_str);
            let uri = args.get("uri").and_then(Value::as_str);
            let out = sess.launch(serial, pkg, act, uri).await?;
            Ok(vec![text_block(out)])
        }
        "mobile_stop" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'package'"))?;
            sess.stop_app(serial, pkg).await?;
            Ok(vec![text_block(format!("Stopped {pkg}"))])
        }
        "mobile_install" => {
            let path = args
                .get("apk_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'apk_path'"))?;
            let grant = args
                .get("grant_permissions")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let res = sess.install_apk(serial, Path::new(path), grant).await?;
            Ok(vec![text_block(res)])
        }
        "mobile_logcat" => {
            let lines = args.get("lines").and_then(Value::as_u64).unwrap_or(80) as usize;
            let pkg = args.get("package").and_then(Value::as_str);
            let level = args.get("level").and_then(Value::as_str);
            let text = sess.logcat(serial, lines, pkg, level).await?;
            Ok(vec![text_block(text)])
        }
        "mobile_audit" => {
            let report = sess.audit(serial).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "mobile_visual_diff" => {
            let baseline = args
                .get("baseline_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'baseline_path'"))?;
            let update = args
                .get("update_baseline")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let heatmap = args
                .get("heatmap_path")
                .and_then(Value::as_str)
                .map(Path::new);
            let outcome = sess
                .visual_regression(serial, Path::new(baseline), update, heatmap)
                .await?;
            let summary = format!(
                "Visual diff: baseline_updated={} mean_ssim={:.5} min_block_ssim={:.5} changed_blocks={}/{}",
                outcome.baseline_updated,
                outcome.mean_ssim,
                outcome.min_block_ssim,
                outcome.changed_blocks,
                outcome.total_blocks
            );
            let mut out = vec![text_block(summary)];
            if let Some(png) = outcome.heatmap_png {
                out.push(image_block(&png, "image/png"));
            }
            Ok(out)
        }
        "mobile_display" => {
            let dark = args.get("dark_mode").and_then(Value::as_bool);
            let scale = args
                .get("font_scale")
                .and_then(Value::as_f64)
                .map(|v| v as f32);
            let list_wv = args
                .get("list_webviews")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut lines = Vec::new();
            if dark.is_some() || scale.is_some() {
                let applied = sess.set_display(serial, dark, scale).await?;
                lines.push(format!("Applied: {}", applied.join(", ")));
            }
            if list_wv {
                let sockets = sess.list_webview_sockets(serial).await?;
                lines.push(format!("WebView DevTools sockets: {}", serde_json::to_string(&sockets)?));
            }
            if lines.is_empty() {
                lines.push("No display options specified (use dark_mode, font_scale, or list_webviews)".to_string());
            }
            Ok(vec![text_block(lines.join("\n"))])
        }
        "mobile_flutter_tree" => {
            let ws_uri = args.get("ws_uri").and_then(Value::as_str);
            let max_depth = args
                .get("max_depth")
                .and_then(Value::as_u64)
                .unwrap_or(16) as u16;
            let max_nodes = args
                .get("max_nodes")
                .and_then(Value::as_u64)
                .unwrap_or(150) as usize;
            let (_, _, formatted) = sess
                .flutter_tree(serial, ws_uri, max_depth, max_nodes)
                .await?;
            Ok(vec![text_block(formatted)])
        }
        "mobile_flutter_reload" => {
            let ws_uri = args.get("ws_uri").and_then(Value::as_str);
            let restart = args
                .get("restart")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let report = sess.flutter_reload(serial, ws_uri, restart, force).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "mobile_record_video" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'path'"))?;
            let duration = args
                .get("duration_secs")
                .and_then(Value::as_u64)
                .unwrap_or(8) as u32;
            let bitrate = args
                .get("bitrate_bps")
                .and_then(Value::as_u64)
                .unwrap_or(4_000_000) as u32;
            let size = args.get("size").and_then(Value::as_str);
            let outcome = sess
                .record_video(serial, duration, bitrate, size, Path::new(path))
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&outcome)?)])
        }
        "mobile_webview_forward" => {
            let socket = args.get("socket").and_then(Value::as_str);
            let local_port = args
                .get("local_port")
                .and_then(Value::as_u64)
                .unwrap_or(0) as u16;
            let info = sess
                .forward_webview_cdp(serial, socket, local_port)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&info)?)])
        }
        "mobile_discover" => {
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let opts = DiscoverOptions {
                subnet: args.get("subnet").and_then(Value::as_str).map(String::from),
                probe_adb_host: args
                    .get("probe_adb")
                    .and_then(Value::as_str)
                    .map(String::from),
                companion_port: COMPANION_DEFAULT_PORT,
                ..DiscoverOptions::default()
            };
            let report = discover_devices(&opts, &sess.policy, &allowed)
                .await
                .map_err(|e| anyhow!(e))?;
            let auto_connect = args
                .get("connect")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut connected = Vec::new();
            if auto_connect {
                for ep in &report.endpoints {
                    if let Some(adb_port) = ep.adb_connect_port {
                        let target = format!("{}:{}", ep.ip, adb_port);
                        if let Ok(msg) = sess.connect_wireless(&target).await {
                            connected.push(json!({ "target": target, "message": msg }));
                        }
                    }
                }
            }
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "report": report,
                "auto_connected": connected
            }))?)])
        }
        "mobile_paired_devices" => {
            let store = PairedDeviceStore::open(default_paired_store_path());
            // Redact client_token before returning paired records to the LLM context.
            let devices: Vec<_> = store.list()?.into_iter().map(|d| d.redacted()).collect();
            Ok(vec![text_block(serde_json::to_string_pretty(&devices)?)])
        }
        other => Err(anyhow!("unknown MCP tool: {other}")),
    }
}

fn text_block(text: impl Into<String>) -> Value {
    json!({ "type": "text", "text": text.into() })
}

fn image_block(bytes: &[u8], mime_type: &str) -> Value {
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    json!({
        "type": "image",
        "data": b64,
        "mimeType": mime_type
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::MobileConfig;

    #[tokio::test]
    async fn mcp_initialize_and_tools_list_work_in_standard_and_code_modes() {
        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).unwrap(),
        ));
        let init = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            &sess,
            McpMode::Standard,
        )
        .await
        .expect("init reply");
        assert_eq!(init.result.unwrap()["serverInfo"]["name"], "papz-mobile");

        let std_list = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &sess,
            McpMode::Standard,
        )
        .await
        .expect("std tools");
        assert_eq!(std_list.result.unwrap()["tools"].as_array().unwrap().len(), 24);

        let code_list = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            &sess,
            McpMode::Code,
        )
        .await
        .expect("code tools");
        assert_eq!(code_list.result.unwrap()["tools"].as_array().unwrap().len(), 2);
    }
}
