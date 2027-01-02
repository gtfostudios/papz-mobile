//! Line-delimited JSON-RPC 2.0 MCP server over stdio.
//!
//! Invariant: `stdout` is strictly reserved for MCP JSON-RPC frames; all diagnostics go to `stderr`.
//! Supports modular `--caps` profiles (`core` = 20 tools by default, plus opt-in `device`,
//! `flutter`, `webview`, `media`, `perf`, or `all` = 47 tools) and `--mode code` (2-tool batch profile).

use crate::broker::build_tab_virtual_display_spec;
use crate::session::{
    empty_devices_hint, empty_devices_hints, inspect_ios_ddi_status, inspect_ios_device_info,
    inspect_ios_webviews, inspect_managed_ios_runners, run_fleet_suites, run_ios_sign_check,
    stop_managed_ios_runners, summarize_ios_runner_health, AudioCaptureRequest, AudioRouteKind,
    DeviceSimulateAction, FleetRunMode, FleetRunOptions, MobileSession, TabState,
    VoiceSpeakRequest, WebviewsReport, DEFAULT_TAB_NAME,
};
use anyhow::{anyhow, bail, Result};
use base64::Engine as _;
use papz_mobile_adb::{AdbClient, AudioUsage};
use papz_mobile_core::clearinghouse::validate_tab_name;
use papz_mobile_core::{
    classify_operation, default_broker_socket_path, default_fleet_lock_dir,
    default_lease_store_path, default_local_approver_key_path, format_broker_status_ai,
    format_lease_ai, list_active_locks, now_unix_secs, parse_duration_secs, reap_stale_locks,
    AdminCommandClaims, CidrSet, ClaimOutcome, ClaimRequest, ClearingHouseConfig, CropRegion,
    DeviceState, LeaseScope, LocalApproverKey, QueuePriority, SessionLeaseStore, SlotMode,
    SwipeDirection, VirtualDisplaySpec, DEFAULT_LOCAL_HOST, DEFAULT_LOCK_TTL_SECS,
};
use papz_mobile_emu::EmulatorSensor;
use papz_mobile_ios::{
    discover_ios_devices,
    host::{
        host_stack_enabled,
        installer::{list_installed_apps, AppFilter},
    },
    simctl as ios_simctl, IosError,
};
use papz_mobile_proto::{
    default_paired_store_path, discover_devices, ensure_local_broker_running,
    fetch_companion_status, parse_broker_endpoint, request_and_wait_lease, request_companion_lease,
    send_signed_admin_command, BrokerEndpoint, ClearingHouseClient, ClearingHouseLeaseGuard,
    DiscoverOptions, LeaseRequestParams, PairedDeviceRecord, PairedDeviceStore,
    COMPANION_DEFAULT_PORT,
};
use papz_mobile_ui::{format_snapshot, CompactDelta, UiSelector};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

pub const SERVER_NAME: &str = "papz-mobile";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";
const MAX_RPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_BATCH_DELAY_MS: u64 = 30_000;

/// Concise high-signal instructions returned in the MCP `initialize` response.
const SERVER_INSTRUCTIONS: &str = "\
papz-mobile automates Android (USB, Wireless ADB, Emulator) and iOS (Simulator, USB usbmuxd, PapzIosRunner) devices.\n\
1. Discover targets first via `mobile_devices` (or `mobile_ios_control` with `action: \"devices\"`).\n\
2. Inspect UI with `mobile_snapshot` (use `diff: true` on follow-ups) before acting; target `eN` refs or stable `selector` locators instead of guessing raw coordinates, and reserve `mobile_screenshot`/`mobile_annotate` for visual checks.\n\
3. Batch multi-step interactions in a single call with `mobile_run_batch`: use `delay_ms` (top-level, per-step, or `{\"tool\":\"delay\",\"delay_ms\":...}`) for UI transitions and `return_snapshot_at_end: true` to inspect the resulting UI without an extra round-trip.\n\
4. For iOS targets, attach directly with `--ios-runner <host:port|usb:id[:port]>` (or `[ios].runner_addr` / `[ios].runner_url`) and set `PAPZ_USBMUXD_ADDR` (e.g. `127.0.0.1:27015` for Windows/WSL2 iTunes) when `usbmuxd` is not on `/var/run/usbmuxd`.";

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

/// Modular capability groups exposed in `--mode standard` (`--caps core,device,perf,...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpCapabilities {
    pub core: bool,
    pub device: bool,
    pub flutter: bool,
    pub webview: bool,
    pub media: bool,
    pub perf: bool,
}

impl Default for McpCapabilities {
    fn default() -> Self {
        Self {
            core: true,
            device: false,
            flutter: false,
            webview: false,
            media: false,
            perf: false,
        }
    }
}

impl McpCapabilities {
    #[must_use]
    pub const fn all() -> Self {
        Self {
            core: true,
            device: true,
            flutter: true,
            webview: true,
            media: true,
            perf: true,
        }
    }

    /// Parses comma-separated capability names (`core`, `device`, `flutter`, `webview`, `media`, `perf`, `all`).
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let mut caps = Self {
            core: false,
            device: false,
            flutter: false,
            webview: false,
            media: false,
            perf: false,
        };
        let mut any = false;
        for part in trimmed.split(',') {
            let tok = part.trim().to_ascii_lowercase();
            if tok.is_empty() {
                continue;
            }
            any = true;
            match tok.as_str() {
                "core" => caps.core = true,
                "device" => caps.device = true,
                "flutter" => caps.flutter = true,
                "webview" => caps.webview = true,
                "media" => caps.media = true,
                "perf" => caps.perf = true,
                "all" => caps = Self::all(),
                other => {
                    bail!(
                        "unknown MCP capability '{other}' (expected comma-separated core, device, flutter, webview, media, perf, or all)"
                    );
                }
            }
        }
        if !any {
            return Ok(Self::default());
        }
        Ok(caps)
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

/// Bound named VirtualDisplay workspace owned by this MCP server session.
#[derive(Debug)]
struct McpTabBinding {
    lease: ClearingHouseLeaseGuard,
    display_id: Option<u32>,
    package: Option<String>,
    device_serial: String,
}

/// Per-server Clearing House broker state held alongside `MobileSession`.
///
/// Protected by its own `Mutex` so we NEVER hold the `MobileSession` mutex while waiting
/// in the Clearing House broker queue.
#[derive(Debug, Default)]
struct McpBrokerState {
    /// Optional sticky session lease acquired via `mobile_clearinghouse(action="claim")`.
    sticky_lease: Option<ClearingHouseLeaseGuard>,
    /// Named VirtualDisplay tab workspaces bound via `mobile_clearinghouse(action="tab_open")`.
    tabs: HashMap<String, McpTabBinding>,
    /// Last explicitly selected or targeted device serial in this MCP session.
    last_serial: Option<String>,
    /// Optional broker endpoint override (used by unit tests to target a temporary broker).
    endpoint_override: Option<BrokerEndpoint>,
}

impl McpBrokerState {
    fn has_active_lease(&self) -> bool {
        self.sticky_lease.is_some() || !self.tabs.is_empty()
    }
}

async fn release_sticky_lease(broker_state: &Arc<Mutex<McpBrokerState>>) {
    let guard = {
        let mut st = broker_state.lock().await;
        st.sticky_lease.take()
    };
    if let Some(g) = guard {
        let _ = g.release().await;
    }
}

/// Destroys all open MCP tab virtual displays BEFORE releasing their leases, then releases any
/// sticky session lease. Called on MCP server shutdown (EOF, SIGINT/SIGTERM, or error).
async fn cleanup_broker_state(
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) {
    let adb_cfg = { session.lock().await.config.adb.clone() };
    let (tabs, sticky) = {
        let mut st = broker_state.lock().await;
        let drained: Vec<(String, McpTabBinding)> = st.tabs.drain().collect();
        (drained, st.sticky_lease.take())
    };

    let adb = AdbClient::from_config(&adb_cfg);
    for (tab_name, binding) in tabs {
        if let Some(did) = binding.display_id {
            let dev = adb.device(&binding.device_serial);
            let _ = Box::pin(tokio::time::timeout(
                Duration::from_secs(5),
                dev.destroy_virtual_display(did),
            ))
            .await;
        }
        let _ = Box::pin(binding.lease.release()).await;
        session.lock().await.remove_tab(&tab_name);
    }

    if let Some(g) = sticky {
        let _ = Box::pin(g.release()).await;
    }
    session.lock().await.set_broker_managed(false);
}

/// Runs the stdio JSON-RPC 2.0 MCP server loop until EOF or SIGINT/SIGTERM.
pub async fn run_stdio_server(
    session: Arc<Mutex<MobileSession>>,
    mode: McpMode,
    caps: McpCapabilities,
) -> Result<()> {
    let broker_state = Arc::new(Mutex::new(McpBrokerState::default()));
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    let loop_res: Result<()> = async {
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
                let err = JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    "Request frame exceeds 16 MiB limit",
                );
                write_response(&mut stdout, &err).await?;
                continue;
            }
            let line = String::from_utf8_lossy(&buf);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(reply) =
                handle_raw_frame_with_broker(trimmed, &session, &broker_state, mode, caps).await
            {
                write_response(&mut stdout, &reply).await?;
            }
        }
        Ok(())
    }
    .await;

    // Always destroy open tab virtual displays BEFORE releasing leases on EOF/SIGINT/SIGTERM.
    cleanup_broker_state(&session, &broker_state).await;
    loop_res
}

async fn write_response(stdout: &mut tokio::io::Stdout, resp: &JsonRpcResponse) -> Result<()> {
    let mut serialized = serde_json::to_string(resp)?;
    serialized.push('\n');
    stdout.write_all(serialized.as_bytes()).await?;
    stdout.flush().await?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
async fn handle_raw_frame(
    raw: &str,
    session: &Arc<Mutex<MobileSession>>,
    mode: McpMode,
    caps: McpCapabilities,
) -> Option<JsonRpcResponse> {
    let broker_state = Arc::new(Mutex::new(McpBrokerState::default()));
    let res =
        Box::pin(handle_raw_frame_with_broker(raw, session, &broker_state, mode, caps)).await;
    Box::pin(cleanup_broker_state(session, &broker_state)).await;
    res
}

fn handle_raw_frame_with_broker<'a>(
    raw: &'a str,
    session: &'a Arc<Mutex<MobileSession>>,
    broker_state: &'a Arc<Mutex<McpBrokerState>>,
    mode: McpMode,
    caps: McpCapabilities,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<JsonRpcResponse>> + Send + 'a>> {
    Box::pin(handle_raw_frame_with_broker_inner(
        raw,
        session,
        broker_state,
        mode,
        caps,
    ))
}

async fn handle_raw_frame_with_broker_inner(
    raw: &str,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
    mode: McpMode,
    caps: McpCapabilities,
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
                    },
                    "instructions": SERVER_INSTRUCTIONS
                }),
            ))
        }
        "ping" => Some(JsonRpcResponse::ok(id, json!({}))),
        "tools/list" => Some(JsonRpcResponse::ok(
            id,
            json!({ "tools": list_tools(mode, caps) }),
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

            match Box::pin(dispatch_tool(name, &args, session, broker_state)).await {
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

fn code_mode_tool_defs() -> Vec<Value> {
    vec![
        tool_def(
            "mobile_api_search",
            "Search available papz-mobile actions and parameter schemas across all capability groups and batch options (`delay_ms`, `return_snapshot_at_end`, iOS controls) in Code Mode.",
            json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Optional keyword filter (e.g. batch, delay_ms, return_snapshot_at_end, tap, screenshot, clipboard, ios, flutter)"
                    }
                }
            }),
        ),
        tool_def(
            "mobile_run_batch",
            "Execute a sequence of papz-mobile tool steps in one round-trip with optional inter-step `delay_ms`, `delay` pseudo-steps, `return_snapshot_at_end`, and parallel execution across distinct named tabs.",
            json!({
                "type": "object",
                "required": ["steps"],
                "properties": {
                    "parallel": {
                        "type": "boolean",
                        "default": false,
                        "description": "Run steps targeting distinct named tabs (or read-only steps) concurrently via isolated per-tab sessions while serializing steps on the same tab or Display 0"
                    },
                    "delay_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 30000,
                        "default": 0,
                        "description": "Optional default wait in milliseconds between sequential steps (max 30000)"
                    },
                    "return_snapshot_at_end": {
                        "type": "boolean",
                        "default": false,
                        "description": "Capture and append a compact UI snapshot after all batch steps complete (preserves step results even if the trailing snapshot fails)"
                    },
                    "snapshot_serial": {
                        "type": "string",
                        "description": "Optional target device serial for return_snapshot_at_end (defaults to last step's serial or active device)"
                    },
                    "snapshot_tab": {
                        "type": "string",
                        "description": "Optional named VirtualDisplay tab for return_snapshot_at_end"
                    },
                    "snapshot_diff": {
                        "type": "boolean",
                        "default": false,
                        "description": "When return_snapshot_at_end is true, emit only semantic diff since previous snapshot"
                    },
                    "snapshot_max_chars": {
                        "type": "integer",
                        "description": "Optional max character limit for the trailing snapshot"
                    },
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["tool"],
                            "properties": {
                                "tool": {
                                    "type": "string",
                                    "description": "Tool name to invoke, or \"delay\" / \"sleep\" / \"wait\" pseudo-step"
                                },
                                "tab": {
                                    "type": "string",
                                    "description": "Optional named VirtualDisplay tab (overrides or sets args.tab)"
                                },
                                "delay_ms": {
                                    "type": "integer",
                                    "minimum": 0,
                                    "maximum": 30000,
                                    "description": "Optional sleep duration in ms after this step (or wait duration for a delay pseudo-step)"
                                },
                                "args": { "type": "object" }
                            }
                        }
                    }
                }
            }),
        ),
    ]
}

fn list_tools(mode: McpMode, caps: McpCapabilities) -> Vec<Value> {
    if mode == McpMode::Code {
        return code_mode_tool_defs();
    }
    tool_defs_for_caps(caps)
}

fn selector_schema() -> Value {
    json!({
        "type": "object",
        "description": "Stable semantic/relational locator alternative to ephemeral ref IDs",
        "properties": {
            "text": { "type": "string" },
            "resource_id": { "type": "string" },
            "test_tag": { "type": "string", "description": "Jetpack Compose Modifier.testTag(...) exposed via testTagsAsResourceId = true" },
            "role": { "type": "string" },
            "regex": { "type": "string", "description": "Optional regex pattern matched against label/content_desc/resource_id" },
            "checked": { "type": "boolean" },
            "enabled": { "type": "boolean" },
            "index": { "type": "integer", "minimum": 0, "default": 0 },
            "below": { "type": "object", "description": "Anchor UiSelector that this node must appear below" },
            "above": { "type": "object", "description": "Anchor UiSelector that this node must appear above" },
            "left_of": { "type": "object", "description": "Anchor UiSelector that this node must appear to the left of" },
            "right_of": { "type": "object", "description": "Anchor UiSelector that this node must appear to the right of" }
        }
    })
}

fn tool_defs_for_caps(caps: McpCapabilities) -> Vec<Value> {
    let mut tools = Vec::new();
    if caps.core {
        tools.extend(core_tool_defs());
    }
    if caps.device {
        tools.extend(device_tool_defs());
    }
    if caps.flutter {
        tools.extend(flutter_tool_defs());
    }
    if caps.webview {
        tools.extend(webview_tool_defs());
    }
    if caps.media {
        tools.extend(media_tool_defs());
    }
    if caps.perf {
        tools.extend(perf_tool_defs());
    }
    tools
}

fn core_tool_defs() -> Vec<Value> {
    vec![
        tool_def(
            "mobile_devices",
            "List connected Android (USB, Wireless ADB, Emulator) and iOS (Simulator, USB usbmuxd) mobile devices.",
            json!({ "type": "object", "properties": {} }),
        ),
        tool_def(
            "mobile_discover",
            "Auto-discover LAN mobile devices & ports via mDNS, fixed-port 8466/5555 sweep, stickybeak, or single-host probe_adb.",
            json!({
                "type": "object",
                "properties": {
                    "subnet": { "type": "string", "description": "Optional IPv4 /24 CIDR to sweep (e.g. 192.168.1.0/24)" },
                    "probe_adb": { "type": "string", "description": "Optional single private LAN IP/hostname to probe for randomized Wireless ADB ports" },
                    "connect": { "type": "boolean", "description": "Automatically adb-connect any discovered Wireless ADB endpoints" }
                }
            }),
        ),
        tool_def(
            "mobile_connect",
            "Connect or pair a Wireless ADB dev phone (restricted to private LAN CIDRs).",
            json!({
                "type": "object",
                "required": ["address"],
                "properties": {
                    "address": { "type": "string", "description": "LAN host:port (e.g. 192.168.1.50:41889)" },
                    "pairing_code": { "type": "string", "description": "Optional 6-digit Android Wireless Debugging pairing code" },
                    "disconnect": { "type": "boolean", "description": "Disconnect instead of connecting" }
                }
            }),
        ),
        tool_def(
            "mobile_select",
            "Select active device serial and acquire an exclusive lease lock.",
            json!({
                "type": "object",
                "properties": { "serial": { "type": "string" } }
            }),
        ),
        tool_def(
            "mobile_info",
            "Inspect model, OS version, API level, screen size, DPI, and foreground app.",
            json!({
                "type": "object",
                "properties": { "serial": { "type": "string" } }
            }),
        ),
        tool_def(
            "mobile_snapshot",
            "Capture a token-lean ref-addressed accessibility snapshot (supports diff: true, blocking_dialog, and keyboard_visible).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "diff": { "type": "boolean", "description": "Return only semantic changes since the previous snapshot" },
                    "include_all": { "type": "boolean", "description": "Include non-interactive layout containers" },
                    "max_chars": { "type": "integer", "description": "Maximum output characters" }
                }
            }),
        ),
        tool_def(
            "mobile_screenshot",
            "Capture a downscaled WebP/PNG screenshot (optionally cropped by ref or clip) with a 1-line CoordScaleHint.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "ref": { "type": "string", "description": "Optional snapshot ref (e.g. e5) to crop screenshot to its bounds" },
                    "clip": {
                        "type": "object",
                        "description": "Optional pixel crop region {x, y, width, height}",
                        "required": ["x", "y", "width", "height"],
                        "properties": {
                            "x": { "type": "integer", "minimum": 0 },
                            "y": { "type": "integer", "minimum": 0 },
                            "width": { "type": "integer", "minimum": 1 },
                            "height": { "type": "integer", "minimum": 1 }
                        }
                    },
                    "format": { "type": "string", "enum": ["webp", "png"] },
                    "quality": { "type": "integer", "minimum": 40, "maximum": 100 },
                    "max_dimension": { "type": "integer", "description": "Max longest edge in pixels (0 = native resolution)" },
                    "settle": { "type": "boolean", "description": "Wait for screen dHash animations to settle before returning" },
                    "preset": {
                        "type": "string",
                        "enum": ["overview", "agent", "dirty_crop", "dual", "native"],
                        "description": "Optional token-budgeted lossless WebP vision preset: overview (768px/258 tok), agent (1280px/516 tok), dirty_crop (1:1 smart-diff ROI), dual (GUI-Geass 768px overview + 1:1 dirty crop = 516 tok), or native (with automatic UNCHANGED 0-token short-circuit)."
                    },
                    "path": { "type": "string", "description": "Optional file path to save the screenshot" }
                }
            }),
        ),
        tool_def(
            "mobile_annotate",
            "Capture a Set-of-Mark screenshot with numbered [1]..[N] overlays on interactive controls.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "format": { "type": "string", "enum": ["webp", "png"] },
                    "max_dimension": { "type": "integer" },
                    "max_marks": { "type": "integer", "default": 40 },
                    "path": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "mobile_tap",
            "Tap, double-tap, or long-press a UI element by ref, semantic selector, or raw (x, y) pixels.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "ref": { "type": "string", "description": "Snapshot ref ID (e.g. e1) or Set-of-Mark index (e.g. 1)" },
                    "selector": selector_schema(),
                    "x": { "type": "integer" },
                    "y": { "type": "integer" },
                    "double_tap": { "type": "boolean", "default": false },
                    "long_press_ms": { "type": "integer", "description": "Optional long-press hold duration in ms" },
                    "return_snapshot": { "type": "boolean", "default": false, "description": "Return a post-action compact semantic delta + toast status" },
                    "max_chars": { "type": "integer" }
                }
            }),
        ),
        tool_def(
            "mobile_type",
            "Type Unicode/emoji text into the focused field or ref/selector target (with optional clear, submit, and action delta).",
            json!({
                "type": "object",
                "required": ["text"],
                "properties": {
                    "serial": { "type": "string" },
                    "ref": { "type": "string" },
                    "selector": selector_schema(),
                    "text": { "type": "string" },
                    "clear": { "type": "boolean", "default": false, "description": "Clear existing text before typing" },
                    "submit": { "type": "boolean", "default": false, "description": "Press Enter after typing" },
                    "return_snapshot": { "type": "boolean", "default": false },
                    "max_chars": { "type": "integer" }
                }
            }),
        ),
        tool_def(
            "mobile_swipe",
            "Perform a swipe, long-press drag, 2-finger pinch, or scroll_to selector with momentum re-stabilization.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "mode": { "type": "string", "enum": ["swipe", "drag", "pinch", "scroll_to"], "default": "swipe" },
                    "direction": { "type": "string", "enum": ["up", "down", "left", "right"] },
                    "x1": { "type": "integer" },
                    "y1": { "type": "integer" },
                    "x2": { "type": "integer" },
                    "y2": { "type": "integer" },
                    "from_ref": { "type": "string", "description": "Start ref for mode=drag" },
                    "to_ref": { "type": "string", "description": "End ref for mode=drag" },
                    "ref": { "type": "string", "description": "Center ref for mode=pinch" },
                    "cx": { "type": "integer", "description": "Center X for mode=pinch" },
                    "cy": { "type": "integer", "description": "Center Y for mode=pinch" },
                    "start_dist": { "type": "integer", "default": 120, "description": "Initial finger distance in px for mode=pinch" },
                    "end_dist": { "type": "integer", "default": 360, "description": "Final finger distance in px for mode=pinch" },
                    "selector": selector_schema(),
                    "max_scrolls": { "type": "integer", "default": 6, "description": "Max swipes for mode=scroll_to" },
                    "duration_ms": { "type": "integer", "default": 300 },
                    "return_snapshot": { "type": "boolean", "default": false },
                    "max_chars": { "type": "integer" }
                }
            }),
        ),
        tool_def(
            "mobile_key",
            "Send a hardware/navigation key (back, home, recents, enter, del, power, etc.) or dismiss IME via hide_keyboard.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "key": { "type": "string" },
                    "hide_keyboard": { "type": "boolean", "default": false, "description": "Cleanly dismiss visible IME keyboard" },
                    "return_snapshot": { "type": "boolean", "default": false },
                    "max_chars": { "type": "integer" }
                }
            }),
        ),
        tool_def(
            "mobile_launch",
            "Launch an Android app (package/activity) or iOS app (bundle ID), or open a deep-link URI.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "package": { "type": "string" },
                    "activity": { "type": "string" },
                    "uri": { "type": "string" },
                    "return_snapshot": { "type": "boolean", "default": false },
                    "max_chars": { "type": "integer" }
                }
            }),
        ),
        tool_def(
            "mobile_stop",
            "Force-stop/terminate a running Android package or iOS bundle ID.",
            json!({
                "type": "object",
                "required": ["package"],
                "properties": {
                    "serial": { "type": "string" },
                    "package": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "mobile_wait_for",
            "Poll semantic UI snapshots until a node matching query or relational selector appears (or timeout expires).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "query": { "type": "string", "description": "Case-insensitive label/resource_id substring or ref" },
                    "selector": selector_schema(),
                    "timeout_ms": { "type": "integer", "default": 10000 },
                    "poll_ms": { "type": "integer", "default": 350 }
                }
            }),
        ),
        tool_def(
            "mobile_assert",
            "Assert that text or a relational selector is present (or absent) on screen, or assert UI accessibility audit thresholds.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "text": { "type": "string", "description": "Text/resource-id substring to assert present (or absent)" },
                    "selector": selector_schema(),
                    "absent": { "type": "boolean", "default": false },
                    "max_errors": { "type": "integer", "description": "Assert UI audit error count <= max_errors" },
                    "max_warnings": { "type": "integer", "description": "Assert UI audit warning count <= max_warnings" },
                    "include_wcag": { "type": "boolean", "default": false, "description": "Include WCAG 2.1 contrast audit checks" },
                    "strict_density": { "type": "boolean", "default": false, "description": "Promote density and blank-media placeholder audit warnings to errors" }
                }
            }),
        ),
        tool_def(
            "mobile_audit",
            "Audit the current screen for <48dp touch targets, unlabeled controls, clipped bounds, overlaps, density/blank-media issues, and optional WCAG 2.1 contrast.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "include_wcag": { "type": "boolean", "default": false, "description": "Capture screenshot and run WCAG 2.1 pixel-level text contrast checks" },
                    "strict_density": { "type": "boolean", "default": false, "description": "Promote density and blank-media placeholder audit warnings to errors" }
                }
            }),
        ),
        tool_def(
            "mobile_companion",
            "Interact with paired Companion App devices and cryptographic Session Leases: status, paired_devices, request_lease, leases, revoke_lease, clear_leases, or remote_admin.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "status",
                            "paired_devices",
                            "request_lease",
                            "leases",
                            "revoke_lease",
                            "clear_leases",
                            "remote_admin"
                        ]
                    },
                    "device": { "type": "string", "description": "Optional device_id, name, or IP filter" },
                    "connect": { "type": "boolean", "default": false, "description": "Auto-connect discovered Wireless ADB port (action=status)" },
                    "scope": { "type": "string", "enum": ["read_only", "control", "install", "admin"], "default": "control" },
                    "ttl": { "type": "string", "default": "30m", "description": "Lease duration (e.g. 15m, 30m, 2h)" },
                    "packages": { "type": "array", "items": { "type": "string" }, "description": "Optional allowed package patterns for lease" },
                    "reason": { "type": "string", "default": "AI development & QA session" },
                    "wait": { "type": "boolean", "default": false },
                    "timeout_s": { "type": "integer", "default": 120 },
                    "lease_id": { "type": "string", "description": "Session lease ID to revoke (action=revoke_lease)" },
                    "include_expired": { "type": "boolean", "default": false, "description": "Include expired leases when listing (action=leases)" },
                    "admin_action": { "type": "string", "description": "Signed remote admin action (e.g. pause, resume, require_lease, add_cidr, remove_cidr, revoke_host) for action=remote_admin" },
                    "arg": { "type": "string", "description": "Optional argument for action=remote_admin" }
                }
            }),
        ),
        tool_def(
            "mobile_logcat",
            "Read recent secret-redacted logcat output, optionally filtered by package PID and level.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "lines": { "type": "integer", "default": 80 },
                    "package": { "type": "string" },
                    "level": { "type": "string", "enum": ["V", "D", "I", "W", "E", "F"] }
                }
            }),
        ),
        tool_def(
            "mobile_request_human_takeover",
            "Pause automation and request human intervention (CAPTCHA, 2FA, biometric) via papz-mobile watch banner or `takeover resolve`.",
            json!({
                "type": "object",
                "required": ["reason"],
                "properties": {
                    "serial": { "type": "string" },
                    "reason": { "type": "string", "description": "Human-readable prompt explaining what needs manual completion" },
                    "timeout_secs": { "type": "integer", "default": 300, "minimum": 1, "maximum": 3600 }
                }
            }),
        ),
    ]
}

fn device_tool_defs() -> Vec<Value> {
    vec![
        tool_def(
            "mobile_install",
            "Push and install a local .apk onto the device over pure-Rust ADB sync.",
            json!({
                "type": "object",
                "required": ["apk_path"],
                "properties": {
                    "serial": { "type": "string" },
                    "apk_path": { "type": "string" },
                    "grant_permissions": { "type": "boolean", "default": false }
                }
            }),
        ),
        tool_def(
            "mobile_device_ctl",
            "Everyday policy-guarded device controls (Android & iOS where supported): packages/apps, permissions, orientation, demo mode, animations, clipboard, notifications, mock GPS, and per-app locale.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "serial": { "type": "string" },
                    "action": {
                        "type": "string",
                        "enum": [
                            "app_clear",
                            "app_list",
                            "uninstall",
                            "grant_permission",
                            "revoke_permission",
                            "orientation",
                            "demo_mode",
                            "animations",
                            "clipboard_get",
                            "clipboard_set",
                            "notifications",
                            "location",
                            "locale"
                        ]
                    },
                    "package": { "type": "string" },
                    "permission": { "type": "string" },
                    "third_party_only": { "type": "boolean", "default": false },
                    "orientation": { "type": "string", "enum": ["portrait", "landscape", "reverse-portrait", "reverse-landscape", "auto"] },
                    "enabled": { "type": "boolean" },
                    "text": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 },
                    "lat": { "type": "number" },
                    "lon": { "type": "number" },
                    "locale": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "mobile_files",
            "Push or pull files over pure-Rust ADB sync, or trigger Android MediaScanner on a remote file.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "serial": { "type": "string" },
                    "action": { "type": "string", "enum": ["push", "pull", "media_scan"] },
                    "local_path": { "type": "string" },
                    "remote_path": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "mobile_virtual_display",
            "Create, resize, destroy, list, bind (use), or clear focus-isolated Android virtual displays.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "serial": { "type": "string" },
                    "action": { "type": "string", "enum": ["create", "resize", "destroy", "list", "use", "clear"] },
                    "width": { "type": "integer", "minimum": 128, "maximum": 4096 },
                    "height": { "type": "integer", "minimum": 128, "maximum": 4096 },
                    "density_dpi": { "type": "integer", "minimum": 72, "maximum": 640, "default": 420 },
                    "name": { "type": "string" },
                    "display_id": { "type": "integer", "minimum": 0 },
                    "bind": { "type": "boolean", "default": true, "description": "Bind newly created virtual display as active session display (action=create)" }
                }
            }),
        ),
        tool_def(
            "mobile_device_simulate",
            "Simulate emulator/device hardware events: fingerprint touch/remove, 3-axis sensors, shake gesture, foldable hinge posture, battery level/charging, or GPX/KML route playback.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "serial": { "type": "string" },
                    "action": {
                        "type": "string",
                        "enum": ["fingerprint", "sensor", "shake", "posture", "battery", "gpx_play"]
                    },
                    "finger_id": { "type": "integer", "default": 1, "description": "Biometric finger ID (action=fingerprint)" },
                    "remove": { "type": "boolean", "default": false, "description": "Lift finger instead of touching (action=fingerprint)" },
                    "sensor": { "type": "string", "description": "Sensor name: acceleration, gyroscope, magnetic-field, light, proximity, pressure, humidity, temperature, hinge-angle0" },
                    "values": {
                        "type": "array",
                        "items": { "type": "number" },
                        "minItems": 3,
                        "maxItems": 3,
                        "description": "3-axis [x, y, z] sensor values (action=sensor)"
                    },
                    "x": { "type": "number" },
                    "y": { "type": "number" },
                    "z": { "type": "number" },
                    "hinge_angle_deg": { "type": "number", "minimum": 0, "maximum": 360, "description": "Foldable hinge angle in degrees (action=posture)" },
                    "level_pct": { "type": "integer", "minimum": 0, "maximum": 100, "description": "Battery percentage (action=battery)" },
                    "charging": { "type": "boolean", "default": false, "description": "AC charging state (action=battery)" },
                    "path": { "type": "string", "description": "GPX 1.1 or KML route file path (action=gpx_play)" },
                    "speed_mps": { "type": "number", "default": 10.0, "description": "Interpolation speed in m/s (action=gpx_play)" },
                    "step_ms": { "type": "integer", "default": 500, "description": "Fix interval in ms (action=gpx_play)" },
                    "max_points": { "type": "integer", "default": 50, "minimum": 1, "maximum": 5000, "description": "Maximum GPS fixes to play (action=gpx_play)" }
                }
            }),
        ),
        tool_def(
            "mobile_ios_control",
            "Inspect and control iOS Simulators, USB usbmuxd/lockdownd devices, local Personalized DDI caches, managed background runner daemons, installed apps, WebKit Web Inspector webviews, .ipa/.mobileprovision signing checks, and PapzIosRunner XCTest/telemetry endpoints.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "devices",
                            "ddi_status",
                            "info",
                            "apps",
                            "webviews",
                            "sign_check",
                            "sim_boot",
                            "sim_shutdown",
                            "sim_demo_bar",
                            "runner_health",
                            "runner_snap",
                            "runner_telemetry",
                            "runner_status",
                            "runner_stop"
                        ]
                    },
                    "udid": { "type": "string", "description": "iOS Simulator or physical USB device UDID (required for info/sim_boot/sim_shutdown/sim_demo_bar; optional filter for apps/webviews/runner_status/runner_stop)" },
                    "runner_addr": { "type": "string", "default": "127.0.0.1:8468", "description": "PapzIosRunner endpoint (127.0.0.1:<port> or usb:<device_id>[:<port>])" },
                    "scale_factor": { "type": "number", "default": 3.0, "description": "Logical-point scale factor for action=runner_snap" },
                    "package": { "type": "string", "description": "Optional iOS bundle ID hint for action=runner_telemetry" },
                    "app_type": { "type": "string", "enum": ["user", "system", "all"], "default": "user", "description": "Application filter for action=apps" },
                    "ipa_path": { "type": "string", "description": "Optional signed .ipa archive path to inspect embedded.mobileprovision expiry (action=sign_check)" },
                    "profile_path": { "type": "string", "description": "Optional raw .mobileprovision profile path to inspect expiry (action=sign_check)" },
                    "all": { "type": "boolean", "default": false, "description": "Stop all managed iOS runner daemons (action=runner_stop)" }
                }
            }),
        ),
        tool_def(
            "mobile_fleet",
            "Inspect or reap cross-process RAII device fleet locks, or run TOML test suites concurrently across multiple devices in shard or broadcast mode.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["locks", "reap", "run"]
                    },
                    "suites": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "TOML suite file paths to execute (required for action=run)"
                    },
                    "devices": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional explicit target device serials (auto-discovers online Android devices if omitted)"
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["shard", "broadcast"],
                        "default": "shard",
                        "description": "Suite distribution strategy across devices (action=run)"
                    },
                    "lock_ttl_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "default": 600,
                        "description": "Per-device RAII fleet lock TTL in seconds (action=run)"
                    },
                    "continue_on_error": {
                        "type": "boolean",
                        "default": false,
                        "description": "Continue remaining steps/suites/devices after a failure (action=run)"
                    }
                }
            }),
        ),
        tool_def(
            "mobile_clearinghouse",
            "Coordinate multi-agent device leases and named VirtualDisplay workspace tabs via the Papz Clearing House broker: status, claim, heartbeat, release, force_release, tab_open, tab_list, or tab_close.",
            json!({
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["status", "claim", "heartbeat", "release", "force_release", "tab_open", "tab_list", "tab_close"]
                    },
                    "device_serial": { "type": "string", "description": "Target device serial (optional filter for status/tab_list; auto-resolved if omitted on claim/tab_open)" },
                    "tab_name": { "type": "string", "description": "Named VirtualDisplay workspace tab identifier (required for tab_open/tab_close; optional on claim)" },
                    "package": { "type": "string", "description": "App package for isolated VirtualDisplay slot (action=claim or tab_open)" },
                    "width": { "type": "integer", "minimum": 128, "maximum": 4096, "description": "Virtual display width in pixels (action=tab_open; defaults to clearinghouse.default_vd_width)" },
                    "height": { "type": "integer", "minimum": 128, "maximum": 4096, "description": "Virtual display height in pixels (action=tab_open; defaults to clearinghouse.default_vd_height)" },
                    "dpi": { "type": "integer", "minimum": 72, "maximum": 640, "description": "Virtual display density DPI (action=tab_open; defaults to clearinghouse.default_vd_dpi)" },
                    "launch": { "type": "boolean", "default": true, "description": "Launch 'package' on the newly created virtual display (action=tab_open)" },
                    "display_id": { "type": "integer", "minimum": 1, "description": "Optional pre-existing virtual display ID to bind on tab_open instead of creating a new one" },
                    "exclusive": { "type": "boolean", "description": "Force ExclusiveDevice slot (action=claim)" },
                    "read_only": { "type": "boolean", "description": "Acquire ReadOnlyShared telemetry slot (action=claim)" },
                    "ttl_secs": { "type": "integer", "minimum": 1, "description": "Lease TTL in seconds (action=claim, tab_open, or heartbeat)" },
                    "wait_secs": { "type": "integer", "minimum": 0, "description": "Max queue wait timeout in seconds (action=claim or tab_open)" },
                    "priority": {
                        "type": "string",
                        "enum": ["high", "normal", "low"],
                        "default": "normal",
                        "description": "Queue priority tier (action=claim or tab_open)"
                    },
                    "lease_id": { "type": "string", "description": "Explicit lease ID (optional for heartbeat/release when sticky lease is held; required for force_release)" },
                    "label": { "type": "string", "description": "Human-readable session/task label recorded on the lease (action=claim or tab_open)" }
                }
            }),
        ),
    ]
}

fn flutter_tool_defs() -> Vec<Value> {
    vec![
        tool_def(
            "mobile_flutter_tree",
            "Inspect a running Flutter app's live Widget summary tree via Dart VM Service (Android ADB or iOS Simulator/USB).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "ws_uri": { "type": "string", "description": "Optional explicit Dart VM WebSocket URI (auto-discovered from Android logcat or iOS USB syslog if omitted)" },
                    "max_depth": { "type": "integer", "default": 16 },
                    "max_nodes": { "type": "integer", "default": 150 }
                }
            }),
        ),
        tool_def(
            "mobile_flutter_reload",
            "Trigger Flutter Hot Reload (reloadSources) or Hot Reassemble via Dart VM Service (Android ADB or iOS Simulator/USB).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "ws_uri": { "type": "string", "description": "Optional explicit Dart VM WebSocket URI (auto-discovered from Android logcat or iOS USB syslog if omitted)" },
                    "restart": { "type": "boolean", "default": false, "description": "Use ext.flutter.reassemble instead of reloadSources" },
                    "force": { "type": "boolean", "default": false }
                }
            }),
        ),
    ]
}

fn webview_tool_defs() -> Vec<Value> {
    vec![tool_def(
        "mobile_webview_forward",
        "Forward an Android WebView/Chrome DevTools socket to a local TCP port for papz CDP inspection.",
        json!({
            "type": "object",
            "properties": {
                "serial": { "type": "string" },
                "socket": { "type": "string", "description": "Optional abstract socket name (auto-selects first active WebView if omitted)" },
                "local_port": { "type": "integer", "default": 0, "description": "Local TCP port (0 = auto-assign)" }
            }
        }),
    )]
}

fn media_tool_defs() -> Vec<Value> {
    vec![
        tool_def(
            "mobile_visual_diff",
            "Compare current screen against a baseline PNG via 8x8 SSIM, emitting a thermal heatmap, optional 3-up diff strip, and optional HTML report.",
            json!({
                "type": "object",
                "required": ["baseline_path"],
                "properties": {
                    "serial": { "type": "string" },
                    "baseline_path": { "type": "string" },
                    "update_baseline": { "type": "boolean", "default": false },
                    "region": {
                        "type": "object",
                        "description": "Optional pixel crop region {x, y, width, height}",
                        "required": ["x", "y", "width", "height"],
                        "properties": {
                            "x": { "type": "integer", "minimum": 0 },
                            "y": { "type": "integer", "minimum": 0 },
                            "width": { "type": "integer", "minimum": 1 },
                            "height": { "type": "integer", "minimum": 1 }
                        }
                    },
                    "heatmap_path": { "type": "string" },
                    "diff_strip_path": { "type": "string", "description": "Optional output path for 3-up Baseline | Current | Heatmap PNG strip" },
                    "html_path": { "type": "string", "description": "Optional output path for standalone zero-CDN HTML visual diff report" }
                }
            }),
        ),
        tool_def(
            "mobile_record_video",
            "Record hardware-encoded H.264 .mp4 screen video on Android and save locally via pure-Rust ADB sync (uses scoped rec lock so UI automation stays unblocked).",
            json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "serial": { "type": "string" },
                    "path": { "type": "string" },
                    "duration_secs": { "type": "integer", "default": 8, "minimum": 1, "maximum": 180 },
                    "bitrate_bps": { "type": "integer", "default": 4000000 },
                    "size": { "type": "string", "description": "Optional WxH cap (e.g. 720x1600)" }
                }
            }),
        ),
        tool_def(
            "mobile_record_start",
            "Start a non-blocking detached hardware H.264 screen recording on Android (uses scoped rec lock so UI automation runs concurrently).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "max_duration_secs": { "type": "integer", "default": 180, "minimum": 1, "maximum": 180 },
                    "bitrate_bps": { "type": "integer", "default": 4000000 },
                    "size": { "type": "string", "description": "Optional WxH cap (e.g. 720x1600)" }
                }
            }),
        ),
        tool_def(
            "mobile_record_stop",
            "Gracefully stop the active detached screen recording (SIGINT + MP4 flush wait) and pull the .mp4 locally via pure-Rust ADB sync.",
            json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "serial": { "type": "string" },
                    "path": { "type": "string", "description": "Local .mp4 output path" }
                }
            }),
        ),
        tool_def(
            "mobile_display",
            "Toggle dark/light mode, adjust font scale, or list debuggable WebView CDP sockets.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "dark_mode": { "type": "boolean" },
                    "font_scale": { "type": "number" },
                    "list_webviews": { "type": "boolean" }
                }
            }),
        ),
        tool_def(
            "mobile_replay_save",
            "Capture a hardware MediaCodec H.264 instant replay (.mp4) or redacted .papztrace bundle (video + screenshot + UI tree + crashes).",
            json!({
                "type": "object",
                "required": ["out_path"],
                "properties": {
                    "serial": { "type": "string" },
                    "out_path": { "type": "string" },
                    "duration_secs": { "type": "integer", "default": 3, "minimum": 1, "maximum": 60 },
                    "max_width": { "type": "integer", "default": 720, "minimum": 240, "maximum": 1920 },
                    "fps": { "type": "integer", "default": 30, "minimum": 5, "maximum": 60 },
                    "format": { "type": "string", "enum": ["mp4", "papztrace"], "default": "mp4" }
                }
            }),
        ),
        tool_def(
            "mobile_voice_speak",
            "Inject synthesized speech (Tier-1 built-in Android on-device TTS by default, automatic host CLI fallback), a local WAV file, or a calibration sine tone via the 4-tier audio route resolver (AppBridge -> AndroidPolicy -> EmuGrpc -> HostAudio) with optional full-duplex reply capture, Goertzel tone check, and Tier-1 Android on-device STT transcription.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "text": { "type": "string", "description": "Text to synthesize via Tier-1 Android on-device TTS (or host fallback)" },
                    "wav_path": { "type": "string", "description": "Local RIFF/WAV file path to inject" },
                    "tone_hz": { "type": "number", "description": "Deterministic sine wave frequency in Hz" },
                    "duration_ms": { "type": "integer", "default": 1000, "description": "Sine tone duration in ms" },
                    "provider": { "type": "string", "description": "Optional TTS provider (auto, android-native, espeak-ng, piper, papz-voice-sidecar, tone; default auto)" },
                    "voice": { "type": "string", "description": "Optional TTS voice name/model" },
                    "lang": { "type": "string", "description": "Optional BCP-47 language tag for TTS and STT (default en-US)" },
                    "rate": { "type": "number", "description": "Optional Android TTS speech rate multiplier (default 1.0)" },
                    "pitch": { "type": "number", "description": "Optional Android TTS speech pitch multiplier (default 1.0)" },
                    "package": { "type": "string", "description": "Optional Android package name for UID-scoped AudioPolicy routing" },
                    "pad_ms": { "type": "integer", "description": "Optional leading & trailing digital silence padding in ms" },
                    "snr_db": { "type": "number", "description": "Optional white-noise SNR mixing in dB" },
                    "route": {
                        "type": "string",
                        "enum": ["auto", "emu-grpc", "app-bridge", "android-policy", "host-audio"],
                        "default": "auto"
                    },
                    "listen_reply": { "type": "boolean", "default": false, "description": "Use full-duplex AudioPolicy to capture device reply audio concurrently" },
                    "reply_ms": { "type": "integer", "default": 3000, "description": "Duration in ms to keep capturing reply audio after injection" },
                    "verify_tone_hz": { "type": "number", "description": "Optional target Hz for Goertzel spectral tone check on captured reply" },
                    "transcribe": { "type": "boolean", "default": false, "description": "Run Tier-1 Android on-device STT (with host fallback) on captured reply" },
                    "stt_provider": { "type": "string", "description": "Optional explicit STT provider (auto, android-native, whisper-cli, tinyasr, papz-voice-sidecar)" },
                    "save_wav": { "type": "string", "description": "Optional output path to save captured reply as RIFF/WAV" }
                }
            }),
        ),
        tool_def(
            "mobile_audio_capture",
            "Capture Android playback audio (media, a11y/TalkBack, voice, or all) via papz-helper.dex AudioPolicy and return acoustic RMS/peak/VAD/tone verification + optional WAV export and Tier-1 Android on-device STT transcript.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "usage": { "type": "string", "enum": ["media", "a11y", "voice", "all"], "default": "all" },
                    "duration_ms": { "type": "integer", "default": 3000, "minimum": 100, "maximum": 60000 },
                    "package": { "type": "string", "description": "Optional Android package name for UID-scoped capture" },
                    "verify_tone_hz": { "type": "number", "description": "Optional target Hz for Goertzel tone verification" },
                    "transcribe": { "type": "boolean", "default": false, "description": "Run Tier-1 Android on-device STT (with host fallback) transcription" },
                    "lang": { "type": "string", "description": "Optional BCP-47 language tag for STT transcription (default en-US)" },
                    "stt_provider": { "type": "string", "description": "Optional explicit STT provider (auto, android-native, whisper-cli, tinyasr, papz-voice-sidecar)" },
                    "save_wav": { "type": "string", "description": "Optional output path to save captured audio as RIFF/WAV" }
                }
            }),
        ),
        tool_def(
            "mobile_camera_inject",
            "Inject a local image frame into a running first-party Flutter app exposing ext.papz.camera.inject, or return an Android Emulator v4l2loopback setup hint.",
            json!({
                "type": "object",
                "required": ["image_path"],
                "properties": {
                    "serial": { "type": "string" },
                    "image_path": { "type": "string", "description": "Path to PNG, JPEG, or WebP frame to inject" }
                }
            }),
        ),
    ]
}

fn perf_tool_defs() -> Vec<Value> {
    vec![
        tool_def(
            "mobile_perf_jank",
            "Reset or measure Android frame jank and p50/p90/p95/p99 frame timing percentiles via `dumpsys gfxinfo`.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "action": { "type": "string", "enum": ["measure", "reset"], "default": "measure" },
                    "package": { "type": "string", "description": "Target app package (defaults to foreground app)" }
                }
            }),
        ),
        tool_def(
            "mobile_perf_startup",
            "Measure cold or warm app launch latency (`am start -W [-S]`) for a package or pkg/activity component.",
            json!({
                "type": "object",
                "required": ["package"],
                "properties": {
                    "serial": { "type": "string" },
                    "package": { "type": "string", "description": "App package name or pkg/activity component" },
                    "cold": { "type": "boolean", "default": true, "description": "Force-stop before launching for cold start measurement" }
                }
            }),
        ),
        tool_def(
            "mobile_perf_meminfo",
            "Collect process PSS/RSS, Java/native heap, view, and activity counts via `dumpsys meminfo`.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "package": { "type": "string", "description": "Target app package (defaults to foreground app)" }
                }
            }),
        ),
        tool_def(
            "mobile_crashes",
            "Collect recent secret-redacted application crashes, ANRs, native JNI tombstones, and Rust panics from dropbox + crash logcat (with crash_type, signal, faulting_lib, abort_message, and redacted frames).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "package": { "type": "string", "description": "Optional package filter" },
                    "limit": { "type": "integer", "default": 10, "minimum": 1, "maximum": 100 }
                }
            }),
        ),
        tool_def(
            "mobile_system_health",
            "Inspect device battery percentage, temperature, charging source, and thermal throttling status.",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "mobile_network",
            "Toggle Wi-Fi, mobile data, or airplane mode (Wireless ADB safety guard blocks self-disconnect unless force=true).",
            json!({
                "type": "object",
                "properties": {
                    "serial": { "type": "string" },
                    "wifi": { "type": "boolean" },
                    "mobile_data": { "type": "boolean" },
                    "airplane_mode": { "type": "boolean" },
                    "force": { "type": "boolean", "default": false, "description": "Override Wireless ADB self-disconnect safety guard" }
                }
            }),
        ),
        tool_def(
            "mobile_apk_audit",
            "Audit a local Android .apk, .aab, or standalone .so file offline for Android 15/16/17 16 KB page-size ELF PT_LOAD and uncompressed ZIP alignment compliance (no connected device required).",
            json!({
                "type": "object",
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Local path to an .apk, .aab, or .so artifact" }
                }
            }),
        ),
    ]
}

/// MCP 2025-03-26 tool behavior annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
#[derive(Debug, Clone, Copy)]
struct ToolAnnotations {
    read_only: bool,
    destructive: bool,
    idempotent: bool,
    open_world: bool,
}

impl ToolAnnotations {
    const fn new(read_only: bool, destructive: bool, idempotent: bool, open_world: bool) -> Self {
        Self {
            read_only,
            destructive,
            idempotent,
            open_world,
        }
    }

    fn to_json(self) -> Value {
        json!({
            "readOnlyHint": self.read_only,
            "destructiveHint": self.destructive,
            "idempotentHint": self.idempotent,
            "openWorldHint": self.open_world
        })
    }
}

/// Classifies each exposed MCP tool with accurate MCP 2025-03-26 behavioral annotations.
fn tool_annotations(name: &str) -> ToolAnnotations {
    match name {
        // Pure read-only local/device inspection tools.
        "mobile_api_search"
        | "mobile_devices"
        | "mobile_info"
        | "mobile_snapshot"
        | "mobile_screenshot"
        | "mobile_annotate"
        | "mobile_wait_for"
        | "mobile_assert"
        | "mobile_audit"
        | "mobile_logcat"
        | "mobile_flutter_tree"
        | "mobile_audio_capture"
        | "mobile_perf_meminfo"
        | "mobile_crashes"
        | "mobile_system_health"
        | "mobile_apk_audit" => ToolAnnotations::new(true, false, true, false),

        // Network/LAN discovery or connection tools.
        "mobile_discover" | "mobile_connect" => ToolAnnotations::new(false, false, true, true),
        "mobile_companion" | "mobile_request_human_takeover" => {
            ToolAnnotations::new(false, false, false, true)
        }
        "mobile_network" => ToolAnnotations::new(false, true, true, true),
        "mobile_clearinghouse" | "mobile_run_batch" => {
            ToolAnnotations::new(false, true, false, true)
        }

        // Idempotent non-destructive state changes.
        "mobile_select"
        | "mobile_launch"
        | "mobile_flutter_reload"
        | "mobile_webview_forward"
        | "mobile_visual_diff"
        | "mobile_display"
        | "mobile_camera_inject"
        | "mobile_perf_jank"
        | "mobile_perf_startup" => ToolAnnotations::new(false, false, true, false),

        // Destructive or potentially data-clearing/terminating device actions.
        "mobile_stop" | "mobile_install" => ToolAnnotations::new(false, true, true, false),
        "mobile_device_ctl"
        | "mobile_files"
        | "mobile_virtual_display"
        | "mobile_fleet" => ToolAnnotations::new(false, true, false, false),

        // Non-idempotent interactive/media/control actions (tap, type, swipe, key, etc.).
        "mobile_tap"
        | "mobile_type"
        | "mobile_swipe"
        | "mobile_key"
        | "mobile_device_simulate"
        | "mobile_ios_control"
        | "mobile_record_video"
        | "mobile_record_start"
        | "mobile_record_stop"
        | "mobile_replay_save"
        | "mobile_voice_speak" => ToolAnnotations::new(false, false, false, false),

        // Conservative default for any future tool.
        _ => ToolAnnotations::new(false, true, false, true),
    }
}

fn tool_def(name: &str, description: &str, schema: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": schema,
        "annotations": tool_annotations(name).to_json()
    })
}

fn parse_selector_arg(val: Option<&Value>) -> Result<Option<UiSelector>> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let sel: UiSelector =
        serde_json::from_value(v.clone()).map_err(|e| anyhow!("invalid selector object: {e}"))?;
    Ok(Some(sel))
}

fn parse_clip_arg(val: Option<&Value>) -> Result<Option<CropRegion>> {
    let Some(v) = val else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let reg: CropRegion = serde_json::from_value(v.clone())
        .map_err(|e| anyhow!("invalid clip region (expected {{x, y, width, height}}): {e}"))?;
    Ok(Some(reg))
}

fn format_delta_text(delta: &CompactDelta) -> String {
    if delta.status_text.is_empty() {
        return delta.text.clone();
    }
    let mut out = delta.text.clone();
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&format!("status_text: {}", delta.status_text.join(" | ")));
    out
}

fn list_redacted_paired_devices(store: &PairedDeviceStore) -> Result<Vec<PairedDeviceRecord>> {
    Ok(store.list()?.into_iter().map(|d| d.redacted()).collect())
}

fn select_paired_companion(
    store: &PairedDeviceStore,
    filter: Option<&str>,
) -> Result<PairedDeviceRecord> {
    let devices: Vec<_> = store
        .list()?
        .into_iter()
        .filter(|d| d.client_token.is_some())
        .collect();
    if devices.is_empty() {
        bail!("no Host->Phone paired companion devices found (run `papz-mobile pair-app <code> --host <ip>` first)");
    }
    if let Some(q) = filter {
        let ql = q.trim().to_ascii_lowercase();
        devices
            .into_iter()
            .find(|d| {
                d.device_id.eq_ignore_ascii_case(&ql)
                    || d.last_ip.eq_ignore_ascii_case(&ql)
                    || d.device_name.to_ascii_lowercase().contains(&ql)
            })
            .ok_or_else(|| anyhow!("no paired companion device matching '{q}'"))
    } else {
        Ok(devices.into_iter().next().expect("checked non-empty"))
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_flag_truthy(key: &str) -> bool {
    env_non_empty(key).is_some_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn is_broker_bypassed(cfg: &ClearingHouseConfig) -> bool {
    !cfg.enabled || env_flag_truthy("PAPZ_MOBILE_NO_BROKER")
}

fn resolve_agent_id() -> String {
    env_non_empty("PAPZ_MOBILE_AGENT")
        .unwrap_or_else(|| format!("papz-mcp-{}", std::process::id()))
}

fn resolve_host_for_endpoint(endpoint: &BrokerEndpoint) -> String {
    match endpoint {
        BrokerEndpoint::Unix(_) => DEFAULT_LOCAL_HOST.to_string(),
        BrokerEndpoint::LanTls { .. } => {
            env_non_empty("HOSTNAME").unwrap_or_else(|| DEFAULT_LOCAL_HOST.to_string())
        }
    }
}

async fn resolve_broker_endpoint(
    cfg: &ClearingHouseConfig,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<BrokerEndpoint> {
    if let Some(ep) = broker_state.lock().await.endpoint_override.clone() {
        return Ok(ep);
    }

    let token = env_non_empty("PAPZ_MOBILE_BROKER_TOKEN").or_else(|| {
        cfg.lan_token_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    });

    let pin = env_non_empty("PAPZ_MOBILE_BROKER_PIN").or_else(|| {
        cfg.lan_tls_pin_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    });

    if let Some(spec) = env_non_empty("PAPZ_MOBILE_BROKER") {
        return parse_broker_endpoint(&spec, token.as_deref(), pin.as_deref())
            .map_err(|e| anyhow!("invalid PAPZ_MOBILE_BROKER endpoint: {e}"));
    }

    if let Some(url) = cfg
        .broker_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return parse_broker_endpoint(url, token.as_deref(), pin.as_deref())
            .map_err(|e| anyhow!("invalid clearinghouse.broker_url endpoint: {e}"));
    }

    if let Some(sock) = cfg
        .socket_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(BrokerEndpoint::Unix(PathBuf::from(sock)));
    }

    Ok(BrokerEndpoint::Unix(default_broker_socket_path()))
}

async fn connect_broker_client(
    cfg: &ClearingHouseConfig,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<ClearingHouseClient> {
    let endpoint = resolve_broker_endpoint(cfg, broker_state).await?;
    if let BrokerEndpoint::Unix(ref sock) = endpoint {
        let exe = std::env::current_exe().map_err(|e| {
            anyhow!("failed to resolve current executable for broker auto-start: {e}")
        })?;
        ensure_local_broker_running(sock, &exe).await.map_err(|e| {
            anyhow!(
                "unable to reach or start local Clearing House broker at {}: {e} (set PAPZ_MOBILE_NO_BROKER=1 to bypass)",
                sock.display()
            )
        })?;
    }
    Ok(ClearingHouseClient::new(endpoint))
}

/// Classifies an MCP tool call into its Clearing House [`SlotMode`], or `None` when the
/// tool is offline/meta and should bypass the broker.
#[must_use]
fn classify_mcp_tool_slot(tool_name: &str, args: &Value) -> Option<SlotMode> {
    let trimmed = tool_name.trim();
    match trimmed {
        "mobile_clearinghouse"
        | "mobile_apk_audit"
        | "mobile_devices"
        | "mobile_fleet"
        | "mobile_api_search"
        | "mobile_run_batch"
        | "mobile_doctor"
        | "mobile_help"
        | "mobile_paired_devices"
        | "mobile_discover" => return None,
        "mobile_ios_control" => {
            if matches!(
                args.get("action").and_then(Value::as_str),
                Some("devices" | "ddi_status" | "runner_status" | "sign_check")
            ) {
                return None;
            }
        }
        "mobile_companion" => {
            if matches!(
                args.get("action").and_then(Value::as_str),
                Some("paired_devices" | "leases" | "revoke_lease" | "clear_leases")
            ) {
                return None;
            }
        }
        _ => {}
    }

    let package = args
        .get("package")
        .or_else(|| args.get("app_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let explicit_display = args
        .get("display_id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());

    let force_exclusive = args
        .get("exclusive")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let stripped = trimmed
        .strip_prefix("mobile_")
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
        .replace('_', "-");

    let canonical_op = match stripped.as_str() {
        "qa-matrix" => "qa-matrix",
        "voice" | "voice-speak" | "audio-capture" => "voice",
        "location" => "location",
        "install" => "install",
        "uninstall" => "uninstall",
        "permissions" => "permissions",
        "device-state" | "device-simulate" | "network" | "display" | "files"
        | "camera-inject" | "select" | "connect" | "companion" => "settings",
        "ios-control" => {
            if matches!(
                args.get("action").and_then(Value::as_str),
                Some(
                    "info"
                        | "apps"
                        | "webviews"
                        | "runner_health"
                        | "runner_snap"
                        | "runner_telemetry"
                )
            ) {
                "info"
            } else {
                "settings"
            }
        }
        "device-ctl" => {
            if args.get("action").and_then(Value::as_str) == Some("notifications") {
                "notifications"
            } else {
                "settings"
            }
        }
        "takeover" | "request-human-takeover" => "takeover",
        "orientation" => "orientation",
        "settings" => "settings",
        "logs" | "logcat" => "logs",
        "crashes" => "crashes",
        "perf" | "perf-jank" | "perf-meminfo" => "perf",
        "perf-startup" => "launch",
        "status" | "system-health" => "status",
        "info" => "info",
        "notifications" => "notifications",
        "snapshot" | "virtual-display" | "webview-forward" => "snapshot",
        "screenshot" | "annotate" | "visual-diff" => "screenshot",
        "wait" | "wait-for" => "wait",
        "flutter" | "flutter-tree" | "flutter-reload" => "flutter",
        "record" | "record-video" | "record-start" | "record-stop" | "replay-save" => "record",
        other => other,
    };

    Some(classify_operation(
        canonical_op,
        package,
        explicit_display,
        force_exclusive,
    ))
}

/// Resolves the target device serial for Clearing House check-in without holding `session`
/// across network/queue waits.
async fn resolve_target_serial_for_broker(
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Option<String> {
    if let Some(explicit) = args
        .get("device_serial")
        .or_else(|| args.get("serial"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_string());
    }

    {
        let st = broker_state.lock().await;
        if let Some(ref last) = st.last_serial {
            return Some(last.clone());
        }
        if let Some(ref sticky) = st.sticky_lease {
            return Some(sticky.lease().device_serial.clone());
        }
    }

    // Briefly lock session ONLY to check iOS override / active serial and clone AdbConfig.
    let (ios_override, active_serial, adb_cfg) = {
        let sess = session.lock().await;
        (
            sess.ios_runner_override().map(ToString::to_string),
            sess.active_serial().map(ToString::to_string),
            sess.config.adb.clone(),
        )
    };
    if let Some(runner) = ios_override {
        return Some(format!("ios-runner:{runner}"));
    }
    if let Some(serial) = active_serial {
        return Some(serial);
    }
    let adb = AdbClient::from_config(&adb_cfg);
    if let Ok(devices) = adb.list_devices().await {
        if let Some(online) = devices.into_iter().find(|d| d.state == DeviceState::Online) {
            return Some(online.serial);
        }
    }
    let ios_devs = discover_ios_devices().await;
    if let Some(online) = ios_devs
        .into_iter()
        .find(|d| d.info.state == DeviceState::Online)
    {
        return Some(online.info.serial);
    }
    None
}

fn extract_created_display_id(tool_name: &str, blocks: &[Value]) -> Option<u32> {
    if tool_name != "mobile_virtual_display" {
        return None;
    }
    let text = blocks.first()?.get("text")?.as_str()?;
    let parsed: Value = serde_json::from_str(text).ok()?;
    if parsed.get("action").and_then(Value::as_str) != Some("create") {
        return None;
    }
    parsed
        .get("display_id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn extract_selected_serial(tool_name: &str, blocks: &[Value]) -> Option<String> {
    if tool_name != "mobile_select" {
        return None;
    }
    let text = blocks.first()?.get("text")?.as_str()?;
    let parsed: Value = serde_json::from_str(text).ok()?;
    parsed
        .get("serial")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn dispatch_clearinghouse<'a>(
    args: &'a Value,
    session: &'a Arc<Mutex<MobileSession>>,
    broker_state: &'a Arc<Mutex<McpBrokerState>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Value>>> + Send + 'a>> {
    Box::pin(dispatch_clearinghouse_inner(args, session, broker_state))
}

async fn dispatch_clearinghouse_inner(
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<Vec<Value>> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?
        .trim()
        .to_ascii_lowercase();

    // Briefly lock session ONLY to clone ClearingHouseConfig & active_display_id.
    let (ch_cfg, active_display_id) = {
        let sess = session.lock().await;
        (sess.config.clearinghouse.clone(), sess.active_display_id())
    };

    let client = connect_broker_client(&ch_cfg, broker_state).await?;

    match action.as_str() {
        "status" => {
            let device_serial = args
                .get("device_serial")
                .or_else(|| args.get("serial"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let snap = client.status(device_serial).await?;
            let ai_text = format_broker_status_ai(&snap).trim_end().to_string();
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&snap)?),
            ])
        }
        "claim" => {
            let device_serial = resolve_target_serial_for_broker(args, session, broker_state)
                .await
                .ok_or_else(|| {
                    anyhow!(
                        "mobile_clearinghouse claim requires 'device_serial' (no online device auto-discovered)"
                    )
                })?;

            let exclusive = args
                .get("exclusive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let read_only = args
                .get("read_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if exclusive && read_only {
                bail!("'exclusive' and 'read_only' cannot both be true");
            }
            let package = args
                .get("package")
                .or_else(|| args.get("app_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let mode = if exclusive {
                SlotMode::ExclusiveDevice
            } else if read_only {
                SlotMode::ReadOnlyShared
            } else if let Some(pkg) = package {
                SlotMode::VirtualDisplay {
                    package: pkg.to_string(),
                }
            } else {
                SlotMode::ExclusiveDevice
            };

            let priority = match args
                .get("priority")
                .and_then(Value::as_str)
                .unwrap_or("normal")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "high" => QueuePriority::High,
                "normal" => QueuePriority::Normal,
                "low" => QueuePriority::Low,
                other => {
                    bail!("invalid priority '{other}' (expected high, normal, or low)");
                }
            };

            let ttl_secs = args
                .get("ttl_secs")
                .and_then(Value::as_u64)
                .or(Some(ch_cfg.default_ttl_secs));
            let wait_secs = args
                .get("wait_secs")
                .and_then(Value::as_u64)
                .unwrap_or(ch_cfg.wait_timeout_secs);
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mcp-session")
                .to_string();

            // Release any existing sticky lease first to avoid self-deadlock on the same device.
            release_sticky_lease(broker_state).await;
            {
                let has_lease = broker_state.lock().await.has_active_lease();
                session.lock().await.set_broker_managed(has_lease);
            }

            let tab_name = match args
                .get("tab_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(validate_tab_name(raw).map_err(|e| anyhow!("{e}"))?),
                None => None,
            };
            let keep_alive = args
                .get("keep_alive")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let req = ClaimRequest {
                device_serial: device_serial.clone(),
                mode,
                priority,
                agent_id: resolve_agent_id(),
                label,
                pid: Some(std::process::id()),
                host: resolve_host_for_endpoint(client.endpoint()),
                ttl_secs,
                display_id: active_display_id,
                tab_name,
                keep_alive,
            };

            let guard = if wait_secs == 0 {
                match client.claim(req).await? {
                    ClaimOutcome::Granted(lease) => ClearingHouseLeaseGuard::new(client, lease),
                    ClaimOutcome::Queued {
                        ticket_id,
                        position,
                        blocking_leases,
                    } => {
                        let _ = client.cancel_ticket(&ticket_id).await;
                        let blockers: Vec<String> = blocking_leases
                            .iter()
                            .map(|l| format!("{}({})", l.lease_id, l.mode.short_label()))
                            .collect();
                        bail!(
                            "device '{device_serial}' slot busy (queue pos={position}, blockers=[{}], wait_secs=0)",
                            blockers.join(", ")
                        );
                    }
                }
            } else {
                ClearingHouseLeaseGuard::acquire(
                    client,
                    req,
                    Duration::from_secs(wait_secs),
                    |_, _| {},
                )
                .await?
            };

            let lease = guard.lease().clone();
            {
                let mut st = broker_state.lock().await;
                st.sticky_lease = Some(guard);
                st.last_serial = Some(device_serial);
            }
            session.lock().await.set_broker_managed(true);

            let ai_text = format_lease_ai(&lease);
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "claim",
                    "sticky": true,
                    "lease": lease
                }))?),
            ])
        }
        "heartbeat" => {
            let extend_ttl = args.get("ttl_secs").and_then(Value::as_u64);
            let explicit_id = args
                .get("lease_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let lease = {
                let mut st = broker_state.lock().await;
                let matches_sticky = st.sticky_lease.as_ref().is_some_and(|g| {
                    explicit_id.is_none() || explicit_id == Some(g.lease_id())
                });
                if matches_sticky {
                    let guard = st.sticky_lease.as_mut().expect("checked is_some");
                    guard.heartbeat_now(extend_ttl).await?
                } else {
                    drop(st);
                    let id = explicit_id
                        .map(ToString::to_string)
                        .or_else(|| env_non_empty("PAPZ_MOBILE_LEASE"))
                        .ok_or_else(|| {
                            anyhow!(
                                "mobile_clearinghouse heartbeat requires 'lease_id' or an active sticky session lease"
                            )
                        })?;
                    client.heartbeat(&id, extend_ttl).await?
                }
            };

            let ai_text = format_lease_ai(&lease);
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "heartbeat",
                    "lease": lease
                }))?),
            ])
        }
        "release" => {
            let explicit_id = args
                .get("lease_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let sticky_guard = {
                let mut st = broker_state.lock().await;
                let matches_sticky = st.sticky_lease.as_ref().is_some_and(|g| {
                    explicit_id.is_none() || explicit_id == Some(g.lease_id())
                });
                if matches_sticky {
                    st.sticky_lease.take()
                } else {
                    None
                }
            };

            let (released, promoted_count) = if let Some(guard) = sticky_guard {
                guard.release().await?
            } else {
                let id = explicit_id
                    .map(ToString::to_string)
                    .or_else(|| env_non_empty("PAPZ_MOBILE_LEASE"))
                    .ok_or_else(|| {
                        anyhow!(
                            "mobile_clearinghouse release requires 'lease_id' or an active sticky session lease"
                        )
                    })?;
                client.release(&id).await?
            };
            {
                let has_lease = broker_state.lock().await.has_active_lease();
                session.lock().await.set_broker_managed(has_lease);
            }

            let ai_text = format!(
                "released lease={} dev={} mode={} held_ms={} promoted={}",
                released.lease_id,
                released.device_serial,
                released.mode.short_label(),
                released.held_ms,
                promoted_count
            );
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "release",
                    "lease": released,
                    "promoted_count": promoted_count
                }))?),
            ])
        }
        "force_release" => {
            let id = args
                .get("lease_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow!("mobile_clearinghouse force_release requires 'lease_id'")
                })?;

            // If forcing release of our own sticky lease, clear local guard state first.
            let matching_sticky = {
                let mut st = broker_state.lock().await;
                if st.sticky_lease.as_ref().is_some_and(|g| g.lease_id() == id) {
                    st.sticky_lease.take()
                } else {
                    None
                }
            };

            let (released, promoted_count) = client.force_release(id).await?;
            drop(matching_sticky);
            {
                let has_lease = broker_state.lock().await.has_active_lease();
                session.lock().await.set_broker_managed(has_lease);
            }

            let ai_text = format!(
                "force_released lease={} dev={} mode={} held_ms={} promoted={}",
                released.lease_id,
                released.device_serial,
                released.mode.short_label(),
                released.held_ms,
                promoted_count
            );
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "force_release",
                    "lease": released,
                    "promoted_count": promoted_count
                }))?),
            ])
        }
        "tab_open" => {
            // 1. Validate tab_name and package.
            let raw_tab = args
                .get("tab_name")
                .or_else(|| args.get("tab"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("mobile_clearinghouse tab_open requires 'tab_name'"))?;
            let tab_name = validate_tab_name(raw_tab).map_err(|e| anyhow!("{e}"))?;
            if tab_name == DEFAULT_TAB_NAME {
                bail!("tab_name '{DEFAULT_TAB_NAME}' is reserved for physical Display 0");
            }
            let package = args
                .get("package")
                .or_else(|| args.get("app_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("mobile_clearinghouse tab_open requires 'package'"))?
                .to_string();

            if broker_state.lock().await.tabs.contains_key(&tab_name) {
                bail!(
                    "tab '{tab_name}' is already open in this MCP session (close it first with action=tab_close)"
                );
            }

            let device_serial = resolve_target_serial_for_broker(args, session, broker_state)
                .await
                .ok_or_else(|| {
                    anyhow!(
                        "mobile_clearinghouse tab_open requires 'device_serial' (no online device auto-discovered)"
                    )
                })?;

            let width_arg = args
                .get("width")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let height_arg = args
                .get("height")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let size_override = match (width_arg, height_arg) {
                (Some(w), Some(h)) => Some((w, h)),
                (Some(w), None) => Some((w, ch_cfg.default_vd_height)),
                (None, Some(h)) => Some((ch_cfg.default_vd_width, h)),
                (None, None) => None,
            };
            let dpi_override = args
                .get("dpi")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            let spec = build_tab_virtual_display_spec(&ch_cfg, &tab_name, size_override, dpi_override)?;

            let priority = match args
                .get("priority")
                .and_then(Value::as_str)
                .unwrap_or("normal")
                .trim()
                .to_ascii_lowercase()
                .as_str()
            {
                "high" => QueuePriority::High,
                "normal" => QueuePriority::Normal,
                "low" => QueuePriority::Low,
                other => bail!("invalid priority '{other}' (expected high, normal, or low)"),
            };
            let ttl_secs = args
                .get("ttl_secs")
                .and_then(Value::as_u64)
                .or(Some(ch_cfg.default_ttl_secs));
            let wait_secs = args
                .get("wait_secs")
                .and_then(Value::as_u64)
                .unwrap_or(ch_cfg.wait_timeout_secs);
            let label = args
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("mcp-tab:{tab_name}"));
            let should_launch = args.get("launch").and_then(Value::as_bool).unwrap_or(true);
            let precreated_display_id = args
                .get("display_id")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&id| id > 0);

            // 2. Claim named VirtualDisplay lease without holding MobileSession mutex.
            let req = ClaimRequest {
                device_serial: device_serial.clone(),
                mode: SlotMode::VirtualDisplay {
                    package: package.clone(),
                },
                priority,
                agent_id: resolve_agent_id(),
                label,
                pid: Some(std::process::id()),
                host: resolve_host_for_endpoint(client.endpoint()),
                ttl_secs,
                display_id: precreated_display_id,
                tab_name: Some(tab_name.clone()),
                keep_alive: false,
            };

            let mut guard = if wait_secs == 0 {
                match client.claim(req).await? {
                    ClaimOutcome::Granted(lease) => ClearingHouseLeaseGuard::new(client, lease),
                    ClaimOutcome::Queued {
                        ticket_id,
                        position,
                        blocking_leases,
                    } => {
                        let _ = client.cancel_ticket(&ticket_id).await;
                        let blockers: Vec<String> = blocking_leases
                            .iter()
                            .map(|l| format!("{}({})", l.lease_id, l.mode.short_label()))
                            .collect();
                        bail!(
                            "device '{device_serial}' slot busy for tab '{tab_name}' (queue pos={position}, blockers=[{}], wait_secs=0)",
                            blockers.join(", ")
                        );
                    }
                }
            } else {
                ClearingHouseLeaseGuard::acquire(
                    client,
                    req,
                    Duration::from_secs(wait_secs),
                    |_, _| {},
                )
                .await?
            };

            // 3. Provision virtual display via forked session (zero shared session lock held across ADB I/O).
            let mut forked = { session.lock().await.fork_for_tab(None)? };
            let (display_id, created_vd) = if let Some(existing_did) = precreated_display_id {
                forked.set_active_display(Some(existing_did));
                (existing_did, false)
            } else {
                match forked
                    .create_virtual_display(Some(&device_serial), &spec, true)
                    .await
                {
                    Ok(did) => (did, true),
                    Err(err) => {
                        let _ = guard.release().await;
                        return Err(err);
                    }
                }
            };

            if let Err(err) = guard.attach_display(display_id).await {
                if created_vd {
                    let _ = forked
                        .destroy_virtual_display(Some(&device_serial), display_id)
                        .await;
                }
                let _ = guard.release().await;
                return Err(anyhow!(
                    "failed to attach virtual display {display_id} to tab '{tab_name}': {err}"
                ));
            }

            // 4. Optionally launch package on the newly attached virtual display.
            let mut launch_output: Option<String> = None;
            let mut launch_error: Option<String> = None;
            if should_launch && created_vd {
                match forked
                    .launch(Some(&device_serial), Some(&package), None, None)
                    .await
                {
                    Ok(out) => launch_output = Some(out),
                    Err(err) => launch_error = Some(err.to_string()),
                }
            }

            let lease = guard.lease().clone();
            {
                let mut st = broker_state.lock().await;
                st.tabs.insert(
                    tab_name.clone(),
                    McpTabBinding {
                        lease: guard,
                        display_id: Some(display_id),
                        package: Some(package.clone()),
                        device_serial: device_serial.clone(),
                    },
                );
                st.last_serial = Some(device_serial.clone());
            }
            {
                let mut sess = session.lock().await;
                sess.merge_tab_state(
                    &tab_name,
                    TabState {
                        active_display_id: Some(display_id),
                        ..TabState::default()
                    },
                );
                sess.set_broker_managed(true);
            }

            let ai_text = format!(
                "tab_open tab={tab_name} dev={device_serial} vd={display_id} pkg={package} lease={} {}x{}@{}",
                lease.lease_id, spec.width, spec.height, spec.density_dpi
            );
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "tab_open",
                    "tab_name": tab_name,
                    "device_serial": device_serial,
                    "package": package,
                    "display_id": display_id,
                    "width": spec.width,
                    "height": spec.height,
                    "dpi": spec.density_dpi,
                    "launch_output": launch_output,
                    "launch_error": launch_error,
                    "lease": lease
                }))?),
            ])
        }
        "tab_list" => {
            let device_serial = args
                .get("device_serial")
                .or_else(|| args.get("serial"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let tabs = client.list_tabs(device_serial).await?;
            let local_tabs: HashMap<String, Option<String>> = {
                let st = broker_state.lock().await;
                st.tabs
                    .iter()
                    .map(|(k, b)| (k.clone(), b.package.clone()))
                    .collect()
            };

            let mut ai_lines = vec![format!("@papz-mobile tabs count={}", tabs.len())];
            let mut entries = Vec::with_capacity(tabs.len());
            for lease in &tabs {
                let tname = lease.tab_name.as_deref().unwrap_or("");
                let local_pkg = local_tabs.get(tname);
                let bound = local_pkg.is_some();
                let pkg_display = local_pkg.and_then(|p| p.as_deref());
                ai_lines.push(format!(
                    "{}\tdev={}\tvd={}\tmode={}\tlease={}\tkeep_alive={}\tmcp_bound={}",
                    tname,
                    lease.device_serial,
                    lease
                        .display_id
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    lease.mode.short_label(),
                    lease.lease_id,
                    lease.keep_alive,
                    bound
                ));
                entries.push(json!({
                    "tab_name": lease.tab_name,
                    "device_serial": lease.device_serial,
                    "display_id": lease.display_id,
                    "package": pkg_display,
                    "mode": lease.mode,
                    "lease_id": lease.lease_id,
                    "keep_alive": lease.keep_alive,
                    "ttl_secs": lease.ttl_secs,
                    "bound_in_mcp": bound,
                }));
            }

            Ok(vec![
                text_block(ai_lines.join("\n")),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "tab_list",
                    "count": tabs.len(),
                    "tabs": entries
                }))?),
            ])
        }
        "tab_close" => {
            let raw_tab = args
                .get("tab_name")
                .or_else(|| args.get("tab"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("mobile_clearinghouse tab_close requires 'tab_name'"))?;
            let tab_name = validate_tab_name(raw_tab).map_err(|e| anyhow!("{e}"))?;
            let device_serial_filter = args
                .get("device_serial")
                .or_else(|| args.get("serial"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let adb_cfg = { session.lock().await.config.adb.clone() };
            let local_binding = { broker_state.lock().await.tabs.remove(&tab_name) };

            let (display_id, display_destroyed, destroy_error, released, promoted_count) =
                if let Some(binding) = local_binding {
                    // Always destroy the virtual display BEFORE releasing the Clearing House lease.
                    let mut destroyed = false;
                    let mut destroy_err: Option<String> = None;
                    if let Some(did) = binding.display_id {
                        let dev = AdbClient::from_config(&adb_cfg).device(&binding.device_serial);
                        match tokio::time::timeout(
                            Duration::from_secs(5),
                            dev.destroy_virtual_display(did),
                        )
                        .await
                        {
                            Ok(Ok(())) => destroyed = true,
                            Ok(Err(e)) => destroy_err = Some(e.to_string()),
                            Err(_) => destroy_err = Some("timed out destroying virtual display".to_string()),
                        }
                    }
                    let (rel, promoted) = binding.lease.release().await?;
                    (binding.display_id, destroyed, destroy_err, rel, promoted)
                } else {
                    let remote_lease = client.lookup_tab(&tab_name, device_serial_filter).await?;
                    let mut destroyed = false;
                    let mut destroy_err: Option<String> = None;
                    if let Some(did) = remote_lease.display_id {
                        let dev = AdbClient::from_config(&adb_cfg).device(&remote_lease.device_serial);
                        match tokio::time::timeout(
                            Duration::from_secs(5),
                            dev.destroy_virtual_display(did),
                        )
                        .await
                        {
                            Ok(Ok(())) => destroyed = true,
                            Ok(Err(e)) => destroy_err = Some(e.to_string()),
                            Err(_) => destroy_err = Some("timed out destroying virtual display".to_string()),
                        }
                    }
                    let (rel, promoted) = client.release(&remote_lease.lease_id).await?;
                    (remote_lease.display_id, destroyed, destroy_err, rel, promoted)
                };

            {
                let has_lease = broker_state.lock().await.has_active_lease();
                let mut sess = session.lock().await;
                sess.remove_tab(&tab_name);
                sess.set_broker_managed(has_lease);
            }

            let ai_text = format!(
                "tab_close tab={tab_name} dev={} vd={} destroyed={} lease={} promoted={}",
                released.device_serial,
                display_id
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                display_destroyed,
                released.lease_id,
                promoted_count
            );
            Ok(vec![
                text_block(ai_text),
                text_block(serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "action": "tab_close",
                    "tab_name": tab_name,
                    "display_id": display_id,
                    "display_destroyed": display_destroyed,
                    "destroy_error": destroy_error,
                    "lease": released,
                    "promoted_count": promoted_count
                }))?),
            ])
        }
        other => Err(anyhow!(
            "unknown mobile_clearinghouse action '{other}' (expected status, claim, heartbeat, release, force_release, tab_open, tab_list, or tab_close)"
        )),
    }
}

fn extract_tab_arg(args: &Value) -> Option<String> {
    args.get("tab")
        .or_else(|| args.get("tab_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum BatchLane {
    Tab(String),
    ReadOnly(usize),
}

/// Returns the parallel execution lane for a `mobile_run_batch` step, or `None` when the step
/// must execute as a sequential barrier (Display 0 mutation, exclusive global op, or broker op).
fn classify_parallel_batch_lane(idx: usize, tool: &str, args: &Value) -> Option<BatchLane> {
    if matches!(
        tool,
        "mobile_clearinghouse" | "mobile_virtual_display" | "mobile_api_search" | "mobile_run_batch"
    ) {
        return None;
    }

    if let Some(tab) = extract_tab_arg(args) {
        if tab != DEFAULT_TAB_NAME {
            // Ensure global ExclusiveDevice ops (e.g. install, orientation, network) still act as barriers.
            let mut probe_args = args.clone();
            if let Some(obj) = probe_args.as_object_mut() {
                obj.entry("package".to_string())
                    .or_insert_with(|| json!("__tab__"));
            }
            if matches!(
                classify_mcp_tool_slot(tool, &probe_args),
                Some(SlotMode::ExclusiveDevice)
            ) {
                return None;
            }
            return Some(BatchLane::Tab(tab));
        }
    }

    // Unbound (no named tab) steps may run concurrently only when offline or ReadOnlyShared.
    match classify_mcp_tool_slot(tool, args) {
        None | Some(SlotMode::ReadOnlyShared) => Some(BatchLane::ReadOnly(idx)),
        Some(SlotMode::VirtualDisplay { .. } | SlotMode::ExclusiveDevice) => None,
    }
}

fn is_delay_pseudo_step(tool: &str) -> bool {
    matches!(tool, "delay" | "sleep" | "wait")
}

fn parse_optional_batch_delay_ms(raw: Option<&Value>, label: &str) -> Result<Option<u64>> {
    let Some(v) = raw else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let ms = v
        .as_u64()
        .ok_or_else(|| anyhow!("{label} must be a non-negative integer in 0..={MAX_BATCH_DELAY_MS}"))?;
    if ms > MAX_BATCH_DELAY_MS {
        bail!("{label}={ms} exceeds maximum allowed batch delay ({MAX_BATCH_DELAY_MS}ms)");
    }
    Ok(Some(ms))
}

fn search_api_catalog(args: &Value) -> Result<Vec<Value>> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    let matched: Vec<Value> = code_mode_tool_defs()
        .into_iter()
        .chain(tool_defs_for_caps(McpCapabilities::all()))
        .filter(|t| query.is_empty() || t.to_string().to_ascii_lowercase().contains(&query))
        .collect();
    Ok(vec![text_block(serde_json::to_string_pretty(&matched)?)])
}

type BatchStepInput = (usize, String, Value, Option<u64>);
type BatchStepOutput = (usize, String, Vec<Value>);

async fn run_parallel_batch_wave(
    lanes: BTreeMap<BatchLane, Vec<BatchStepInput>>,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<Vec<BatchStepOutput>> {
    if lanes.is_empty() {
        return Ok(Vec::new());
    }
    if lanes.len() == 1 {
        let mut results = Vec::new();
        for (_, lane_steps) in lanes {
            for (idx, tool, step_args, step_delay_ms) in lane_steps {
                let res =
                    Box::pin(dispatch_single_tool(&tool, &step_args, session, broker_state))
                        .await?;
                if let Some(ms) = step_delay_ms.filter(|&m| m > 0) {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                results.push((idx, tool, res));
            }
        }
        return Ok(results);
    }

    let mut join_set: JoinSet<Result<Vec<BatchStepOutput>>> = JoinSet::new();
    for (lane, lane_steps) in lanes {
        let sess_arc = Arc::clone(session);
        let broker_arc = Arc::clone(broker_state);
        join_set.spawn(async move {
            // ReadOnly lanes use a forked session so they never contend on the parent session mutex.
            let lane_session = match lane {
                BatchLane::ReadOnly(_) => {
                    let forked = {
                        let s = sess_arc.lock().await;
                        s.fork_for_tab(s.active_display_id())?
                    };
                    Arc::new(Mutex::new(forked))
                }
                BatchLane::Tab(_) => sess_arc,
            };
            let mut out = Vec::with_capacity(lane_steps.len());
            for (idx, tool, step_args, step_delay_ms) in lane_steps {
                let res = Box::pin(dispatch_single_tool(
                    &tool,
                    &step_args,
                    &lane_session,
                    &broker_arc,
                ))
                .await?;
                if let Some(ms) = step_delay_ms.filter(|&m| m > 0) {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                out.push((idx, tool, res));
            }
            Ok(out)
        });
    }

    let mut collected = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok(mut items)) => collected.append(&mut items),
            Ok(Err(e)) => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(join_err) => {
                if first_err.is_none() {
                    first_err = Some(anyhow!("parallel batch task failed: {join_err}"));
                }
            }
        }
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    collected.sort_by_key(|(idx, _, _)| *idx);
    Ok(collected)
}

fn dispatch_tool<'a>(
    name: &'a str,
    args: &'a Value,
    session: &'a Arc<Mutex<MobileSession>>,
    broker_state: &'a Arc<Mutex<McpBrokerState>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Value>>> + Send + 'a>> {
    Box::pin(dispatch_tool_inner(name, args, session, broker_state))
}

async fn dispatch_tool_inner(
    name: &str,
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<Vec<Value>> {
    if name == "mobile_api_search" {
        return search_api_catalog(args);
    }

    if name == "mobile_run_batch" {
        let steps = args
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("steps must be an array"))?;
        let parallel = args
            .get("parallel")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let default_delay_ms =
            parse_optional_batch_delay_ms(args.get("delay_ms"), "delay_ms")?.unwrap_or(0);
        let return_snapshot_at_end = args
            .get("return_snapshot_at_end")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let snapshot_serial = args
            .get("snapshot_serial")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let snapshot_tab = args
            .get("snapshot_tab")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let snapshot_diff = args
            .get("snapshot_diff")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let snapshot_max_chars = args.get("snapshot_max_chars").and_then(Value::as_u64);

        // 1. Normalize steps, validate delays, and reject nested mobile_run_batch upfront.
        let mut normalized: Vec<BatchStepInput> = Vec::with_capacity(steps.len());
        let mut inferred_serial: Option<String> = None;
        for (idx, step) in steps.iter().enumerate() {
            let tool = step
                .get("tool")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("step[{idx}] missing tool name"))?;
            if tool == "mobile_run_batch" {
                return Err(anyhow!("nested mobile_run_batch is not allowed"));
            }
            let mut step_args = step.get("args").cloned().unwrap_or_else(|| json!({}));
            if let Some(step_tab) = extract_tab_arg(step) {
                if let Some(obj) = step_args.as_object_mut() {
                    if obj.get("tab").is_none() && obj.get("tab_id").is_none() {
                        obj.insert("tab".to_string(), Value::String(step_tab));
                    }
                }
            }
            if let Some(s) = step_args
                .get("serial")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                inferred_serial = Some(s.to_string());
            }
            let step_delay_ms = if is_delay_pseudo_step(tool) {
                let raw_ms = step
                    .get("delay_ms")
                    .or_else(|| step_args.get("delay_ms"))
                    .or_else(|| step_args.get("ms"));
                Some(
                    parse_optional_batch_delay_ms(raw_ms, &format!("step[{idx}].delay_ms"))?
                        .unwrap_or(default_delay_ms),
                )
            } else {
                parse_optional_batch_delay_ms(
                    step.get("delay_ms"),
                    &format!("step[{idx}].delay_ms"),
                )?
            };
            normalized.push((idx, tool.to_string(), step_args, step_delay_ms));
        }

        let mut combined = Vec::new();
        let total_steps = normalized.len();
        if !parallel {
            // 2a. Sequential execution with optional per-step or inter-step `delay_ms`.
            for (pos, (idx, tool, step_args, step_delay_ms)) in normalized.into_iter().enumerate() {
                if is_delay_pseudo_step(&tool) {
                    let ms = step_delay_ms.unwrap_or(0);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    combined.push(text_block(format!("--- step {} ({tool}) ---", idx + 1)));
                    combined.push(text_block(format!("slept {ms}ms")));
                    continue;
                }
                let res =
                    Box::pin(dispatch_single_tool(&tool, &step_args, session, broker_state))
                        .await?;
                combined.push(text_block(format!("--- step {} ({tool}) ---", idx + 1)));
                combined.extend(res);

                let post_wait_ms = match step_delay_ms {
                    Some(ms) => ms,
                    None if pos + 1 < total_steps => default_delay_ms,
                    None => 0,
                };
                if post_wait_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(post_wait_ms)).await;
                }
            }
        } else {
            // 2b. Parallel wave scheduling: fan out distinct named-tab and read-only lanes via JoinSet,
            // flushing cleanly around sequential barriers (Display 0 mutations / exclusive / broker / delay ops).
            let mut wave: BTreeMap<BatchLane, Vec<BatchStepInput>> = BTreeMap::new();
            for (idx, tool, step_args, step_delay_ms) in normalized {
                if is_delay_pseudo_step(&tool) {
                    if !wave.is_empty() {
                        let pending = std::mem::take(&mut wave);
                        for (done_idx, done_tool, blocks) in
                            Box::pin(run_parallel_batch_wave(pending, session, broker_state))
                                .await?
                        {
                            combined.push(text_block(format!(
                                "--- step {} ({done_tool}) ---",
                                done_idx + 1
                            )));
                            combined.extend(blocks);
                        }
                    }
                    let ms = step_delay_ms.unwrap_or(0);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    combined.push(text_block(format!("--- step {} ({tool}) ---", idx + 1)));
                    combined.push(text_block(format!("slept {ms}ms")));
                    continue;
                }

                if let Some(lane) = classify_parallel_batch_lane(idx, &tool, &step_args) {
                    wave.entry(lane)
                        .or_default()
                        .push((idx, tool, step_args, step_delay_ms));
                } else {
                    if !wave.is_empty() {
                        let pending = std::mem::take(&mut wave);
                        for (done_idx, done_tool, blocks) in
                            Box::pin(run_parallel_batch_wave(pending, session, broker_state))
                                .await?
                        {
                            combined.push(text_block(format!(
                                "--- step {} ({done_tool}) ---",
                                done_idx + 1
                            )));
                            combined.extend(blocks);
                        }
                    }
                    let res = Box::pin(dispatch_single_tool(
                        &tool,
                        &step_args,
                        session,
                        broker_state,
                    ))
                    .await?;
                    combined.push(text_block(format!("--- step {} ({tool}) ---", idx + 1)));
                    combined.extend(res);
                    if let Some(ms) = step_delay_ms.filter(|&m| m > 0) {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                }
            }
            if !wave.is_empty() {
                for (done_idx, done_tool, blocks) in
                    Box::pin(run_parallel_batch_wave(wave, session, broker_state)).await?
                {
                    combined.push(text_block(format!(
                        "--- step {} ({done_tool}) ---",
                        done_idx + 1
                    )));
                    combined.extend(blocks);
                }
            }
        }

        // 3. Optional trailing snapshot (preserves all completed step results even if snapshot fails).
        if return_snapshot_at_end {
            let mut snap_args = serde_json::Map::new();
            if let Some(serial) = snapshot_serial.or(inferred_serial) {
                snap_args.insert("serial".to_string(), Value::String(serial));
            }
            if let Some(tab) = snapshot_tab {
                snap_args.insert("tab".to_string(), Value::String(tab));
            }
            if snapshot_diff {
                snap_args.insert("diff".to_string(), Value::Bool(true));
            }
            if let Some(max_chars) = snapshot_max_chars {
                snap_args.insert("max_chars".to_string(), json!(max_chars));
            }
            let snap_args_val = Value::Object(snap_args);
            combined.push(text_block("--- end snapshot (mobile_snapshot) ---"));
            match Box::pin(dispatch_single_tool(
                "mobile_snapshot",
                &snap_args_val,
                session,
                broker_state,
            ))
            .await
            {
                Ok(snap_blocks) => combined.extend(snap_blocks),
                Err(err) => combined.push(text_block(format!(
                    "Warning: return_snapshot_at_end failed: {err}"
                ))),
            }
        }

        return Ok(combined);
    }

    Box::pin(dispatch_single_tool(name, args, session, broker_state)).await
}

async fn dispatch_named_tab_tool(
    name: &str,
    args: &Value,
    tab_name: &str,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<Vec<Value>> {
    let local_tab = {
        let st = broker_state.lock().await;
        st.tabs
            .get(tab_name)
            .map(|b| (b.device_serial.clone(), b.display_id))
    };

    let (tab_serial, tab_display_id) = if let Some(found) = local_tab {
        found
    } else {
        // Fallback: look up a warm named tab on the broker (e.g. opened via `papz-mobile ch tab open`).
        let ch_cfg = { session.lock().await.config.clearinghouse.clone() };
        if is_broker_bypassed(&ch_cfg) {
            bail!(
                "unknown tab '{tab_name}' (open one via mobile_clearinghouse action=tab_open)"
            );
        }
        let client = connect_broker_client(&ch_cfg, broker_state).await?;
        let serial_hint = args
            .get("serial")
            .or_else(|| args.get("device_serial"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let found = client.lookup_tab(tab_name, serial_hint).await.map_err(|e| {
            anyhow!(
                "unknown tab '{tab_name}' ({e}); open it with mobile_clearinghouse(action=\"tab_open\") or `papz-mobile ch tab open`"
            )
        })?;
        let refreshed = client.heartbeat(&found.lease_id, None).await.map_err(|e| {
            anyhow!("Clearing House heartbeat failed for warm tab '{tab_name}': {e}")
        })?;
        (refreshed.device_serial, refreshed.display_id)
    };

    // Fork a lightweight per-tab session (holding parent session mutex ONLY for the clone).
    let forked_sess = {
        let sess = session.lock().await;
        sess.fork_named_tab(tab_name, tab_display_id)?
    };
    let tab_session = Arc::new(Mutex::new(forked_sess));

    let mut effective_args = args.clone();
    if let Some(obj) = effective_args.as_object_mut() {
        let has_serial = obj
            .get("serial")
            .and_then(Value::as_str)
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_serial {
            obj.insert("serial".to_string(), Value::String(tab_serial));
        }
    }

    let res = Box::pin(dispatch_device_tool(name, &effective_args, &tab_session)).await;
    let updated_state = { tab_session.lock().await.active_tab_state().clone() };
    session
        .lock()
        .await
        .merge_tab_state(tab_name, updated_state);
    res
}

fn dispatch_single_tool<'a>(
    name: &'a str,
    args: &'a Value,
    session: &'a Arc<Mutex<MobileSession>>,
    broker_state: &'a Arc<Mutex<McpBrokerState>>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<Value>>> + Send + 'a>> {
    Box::pin(dispatch_single_tool_inner(name, args, session, broker_state))
}

async fn dispatch_single_tool_inner(
    name: &str,
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
    broker_state: &Arc<Mutex<McpBrokerState>>,
) -> Result<Vec<Value>> {
    if name == "mobile_api_search" {
        return search_api_catalog(args);
    }

    if name == "mobile_clearinghouse" {
        return Box::pin(dispatch_clearinghouse(args, session, broker_state)).await;
    }

    // Named tab routing (`tab` / `tab_id` != "main"): run on an isolated forked MobileSession
    // bound to the tab's VirtualDisplay without blocking other tabs or holding the shared session mutex.
    if let Some(tab_name) = extract_tab_arg(args) {
        if tab_name != DEFAULT_TAB_NAME {
            return Box::pin(dispatch_named_tab_tool(
                name,
                args,
                &tab_name,
                session,
                broker_state,
            ))
            .await;
        }
    }

    // Transparent Clearing House auto-check-in for device MCP tools.
    let slot_mode = classify_mcp_tool_slot(name, args);
    let mut per_call_guard: Option<ClearingHouseLeaseGuard> = None;
    let mut external_lease: Option<(ClearingHouseClient, String)> = None;
    let mut sticky_serial: Option<String> = None;

    if let Some(mode) = slot_mode {
        // 1. Briefly snapshot ClearingHouseConfig, active_display_id, and remote-farm mode without holding session across I/O.
        let (ch_cfg, initial_display_id, is_remote_farm) = {
            let sess = session.lock().await;
            (
                sess.config.clearinghouse.clone(),
                sess.active_display_id(),
                sess.is_remote_farm(),
            )
        };

        if !is_remote_farm && !is_broker_bypassed(&ch_cfg) {
            let caller_lease_id = args
                .get("lease_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| env_non_empty("PAPZ_MOBILE_LEASE"));

            if let Some(ext_id) = caller_lease_id {
                // 2a. Caller supplied an external lease_id -> heartbeat and proceed.
                let client = connect_broker_client(&ch_cfg, broker_state).await?;
                client.heartbeat(&ext_id, None).await.map_err(|e| {
                    anyhow!("Clearing House heartbeat failed for lease '{ext_id}': {e}")
                })?;
                external_lease = Some((client, ext_id));
            } else if let Some(target_serial) =
                resolve_target_serial_for_broker(args, session, broker_state).await
            {
                // 2b. Reuse sticky session lease if already held for the same device.
                let has_matching_sticky = {
                    let st = broker_state.lock().await;
                    st.sticky_lease
                        .as_ref()
                        .is_some_and(|g| g.lease().device_serial == target_serial)
                };

                if has_matching_sticky {
                    sticky_serial = Some(target_serial);
                } else {
                    // 2c. Acquire a per-call lease guard (session mutex is NOT held while queued).
                    let client = connect_broker_client(&ch_cfg, broker_state).await?;
                    let req = ClaimRequest {
                        device_serial: target_serial,
                        mode,
                        priority: QueuePriority::Normal,
                        agent_id: resolve_agent_id(),
                        label: format!("mcp:{name}"),
                        pid: Some(std::process::id()),
                        host: resolve_host_for_endpoint(client.endpoint()),
                        ttl_secs: Some(ch_cfg.default_ttl_secs),
                        display_id: initial_display_id,
                        tab_name: None,
                        keep_alive: false,
                    };
                    let guard = ClearingHouseLeaseGuard::acquire(
                        client,
                        req,
                        Duration::from_secs(ch_cfg.wait_timeout_secs),
                        |_, _| {},
                    )
                    .await?;
                    per_call_guard = Some(guard);
                }
            }
        }
    }

    // Mark session broker-managed whenever an active Clearing House lease covers this call
    // (sticky, external lease_id, or per-call guard) so `select_device` skips legacy dev flock.
    let broker_managed =
        per_call_guard.is_some() || sticky_serial.is_some() || external_lease.is_some();
    {
        let mut sess = session.lock().await;
        if sess.is_broker_managed() != broker_managed {
            sess.set_broker_managed(broker_managed);
        }
    }

    // 3. Execute the underlying device tool.
    let tool_res = Box::pin(dispatch_device_tool(name, args, session)).await;

    // 4. Sync newly created virtual display ID and selected serial, then release any per-call lease.
    if let Ok(ref blocks) = tool_res {
        if let Some(selected) = extract_selected_serial(name, blocks) {
            broker_state.lock().await.last_serial = Some(selected);
        }

        let post_display_id = extract_created_display_id(name, blocks);
        let attached_did = if per_call_guard.is_some()
            || sticky_serial.is_some()
            || external_lease.is_some()
        {
            let sess_did = { session.lock().await.active_display_id() };
            post_display_id.or(sess_did)
        } else {
            None
        };

        if let Some(did) = attached_did {
            if let Some(ref mut guard) = per_call_guard {
                if guard.lease().display_id != Some(did) {
                    let _ = guard.attach_display(did).await;
                }
            } else if let Some(ref serial_str) = sticky_serial {
                let mut st = broker_state.lock().await;
                if let Some(ref mut guard) = st.sticky_lease {
                    if guard.lease().device_serial == *serial_str
                        && guard.lease().display_id != Some(did)
                    {
                        let _ = guard.attach_display(did).await;
                    }
                }
            } else if let Some((ref client, ref ext_id)) = external_lease {
                let _ = client.attach_display(ext_id, did).await;
            }
        }
    }

    if let Some(guard) = per_call_guard {
        let _ = guard.release().await;
    }
    {
        let has_lease = broker_state.lock().await.has_active_lease();
        session.lock().await.set_broker_managed(has_lease);
    }

    tool_res
}

async fn dispatch_device_tool(
    name: &str,
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let serial = args.get("serial").and_then(Value::as_str);

    match name {
        "mobile_device_ctl" => return Box::pin(dispatch_device_ctl(args, serial, session)).await,
        "mobile_files" => return Box::pin(dispatch_files(args, serial, session)).await,
        "mobile_virtual_display" => {
            return Box::pin(dispatch_virtual_display(args, serial, session)).await;
        }
        "mobile_device_simulate" => {
            return Box::pin(dispatch_device_simulate(args, serial, session)).await;
        }
        "mobile_ios_control" => {
            return Box::pin(dispatch_ios_control(args, session)).await;
        }
        "mobile_fleet" => {
            return Box::pin(dispatch_fleet(args, session)).await;
        }
        "mobile_voice_speak" | "mobile_audio_capture" | "mobile_camera_inject" => {
            return Box::pin(dispatch_voice_media(name, args, serial, session)).await;
        }
        "mobile_companion" | "mobile_paired_devices" => {
            return Box::pin(dispatch_companion(name, args, session)).await;
        }
        "mobile_swipe" => return Box::pin(dispatch_swipe(args, serial, session)).await,
        "mobile_visual_diff"
        | "mobile_display"
        | "mobile_flutter_tree"
        | "mobile_flutter_reload"
        | "mobile_record_video"
        | "mobile_record_start"
        | "mobile_record_stop"
        | "mobile_replay_save"
        | "mobile_webview_forward"
        | "mobile_discover" => {
            return Box::pin(dispatch_ext_tool(name, args, serial, session)).await;
        }
        "mobile_apk_audit" => {
            return Box::pin(dispatch_apk_audit(args)).await;
        }
        "mobile_perf_jank"
        | "mobile_perf_startup"
        | "mobile_perf_meminfo"
        | "mobile_crashes"
        | "mobile_system_health"
        | "mobile_network" => {
            return Box::pin(dispatch_perf_tool(name, args, serial, session)).await;
        }
        _ => {}
    }

    let mut sess = session.lock().await;

    match name {
        "mobile_devices" => {
            let devs = sess.list_all_devices().await?;
            if devs.is_empty() {
                Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                    "devices": devs,
                    "hint": empty_devices_hint(),
                    "next_steps": empty_devices_hints(),
                }))?)])
            } else {
                Ok(vec![text_block(serde_json::to_string_pretty(&devs)?)])
            }
        }
        "mobile_connect" => {
            let addr = args
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'address'"))?;
            let msg = if args
                .get("disconnect")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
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
            let (snap, mut text) =
                Box::pin(sess.snapshot(serial, diff, include_all, max_chars)).await?;
            let meta = json!({
                "keyboard_visible": snap.keyboard_visible,
                "blocking_dialog": snap.blocking_dialog,
            });
            if !text.ends_with('\n') {
                text.push('\n');
            }
            text.push_str(&format!("#state {meta}"));
            Ok(vec![text_block(text)])
        }
        "mobile_screenshot" => {
            let ref_id = args.get("ref").and_then(Value::as_str);
            let clip = parse_clip_arg(args.get("clip"))?;
            let fmt = args.get("format").and_then(Value::as_str);
            let quality = args.get("quality").and_then(Value::as_u64).map(|v| v as u8);
            let max_dim = args
                .get("max_dimension")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let settle = args.get("settle").and_then(Value::as_bool).unwrap_or(false);
            let path = args.get("path").and_then(Value::as_str).map(Path::new);
            if let Some(raw_preset) = args.get("preset").and_then(Value::as_str) {
                let preset = papz_mobile_ui::ObservationPreset::parse(raw_preset).ok_or_else(
                    || {
                        anyhow!(
                            "unsupported preset '{raw_preset}' (expected overview, agent, dirty_crop, dual, or native)"
                        )
                    },
                )?;
                let bundle =
                    Box::pin(sess.screenshot_preset(serial, preset, settle, path)).await?;
                if bundle.unchanged {
                    return Ok(vec![text_block(format!(
                        "UNCHANGED: screen {}x{} identical to previous observation (preset={}, 0 vision tokens)",
                        bundle.surface_width,
                        bundle.surface_height,
                        bundle.preset.as_str()
                    ))]);
                }
                let mut summary = format!(
                    "Vision observation preset={} surface={}x{} images={} est_gemini_tokens={}",
                    bundle.preset.as_str(),
                    bundle.surface_width,
                    bundle.surface_height,
                    bundle.images.len(),
                    bundle.total_est_gemini_tokens
                );
                let mut blocks = Vec::with_capacity(1 + bundle.images.len());
                for item in &bundle.images {
                    summary.push_str(&format!(
                        "\n[{}] {}x{} ({}, {} B, {} tok, dhash={}) {}",
                        item.role,
                        item.image.width,
                        item.image.height,
                        item.image.mime_type,
                        item.image.bytes.len(),
                        item.est_gemini_tokens,
                        item.image.dhash,
                        item.coord_hint.format_one_line()
                    ));
                }
                blocks.push(text_block(summary));
                for item in &bundle.images {
                    blocks.push(image_block(&item.image.bytes, item.image.mime_type));
                }
                return Ok(blocks);
            }
            let (img, hint) = Box::pin(sess.screenshot_cropped(
                serial, ref_id, clip, fmt, quality, max_dim, settle, path,
            ))
            .await?;
            let meta = format!(
                "Screenshot captured: {}x{} ({}, {} bytes, dhash={})\n{}",
                img.width,
                img.height,
                img.mime_type,
                img.bytes.len(),
                img.dhash,
                hint.format_one_line()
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
            let (_, annotated) =
                Box::pin(sess.annotate(serial, fmt, None, max_dim, max_marks, path)).await?;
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
            let selector = parse_selector_arg(args.get("selector"))?;
            let coords = match (
                args.get("x").and_then(Value::as_i64),
                args.get("y").and_then(Value::as_i64),
            ) {
                (Some(x), Some(y)) => Some((x as i32, y as i32)),
                _ => None,
            };
            let double_tap = args
                .get("double_tap")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let long_press = args
                .get("long_press_ms")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let return_snapshot = args
                .get("return_snapshot")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_chars = args
                .get("max_chars")
                .and_then(Value::as_u64)
                .map(|v| v as usize);

            let prev = if return_snapshot {
                sess.last_snapshot().cloned()
            } else {
                None
            };
            let (x, y) = Box::pin(sess.tap_ex(
                serial,
                ref_id,
                selector.as_ref(),
                coords,
                double_tap,
                long_press,
            ))
            .await?;
            let verb = if double_tap {
                "Double-tapped"
            } else if long_press.is_some() {
                "Long-pressed"
            } else {
                "Tapped"
            };
            let mut out = vec![text_block(format!("{verb} ({x}, {y})"))];
            if return_snapshot {
                let delta = Box::pin(sess.capture_action_delta(serial, prev.as_ref(), max_chars))
                    .await?;
                out.push(text_block(format_delta_text(&delta)));
            }
            Ok(out)
        }
        "mobile_type" => {
            let ref_id = args.get("ref").and_then(Value::as_str);
            let selector = parse_selector_arg(args.get("selector"))?;
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'text'"))?;
            let clear = args.get("clear").and_then(Value::as_bool).unwrap_or(false);
            let submit = args.get("submit").and_then(Value::as_bool).unwrap_or(false);
            let return_snapshot = args
                .get("return_snapshot")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_chars = args
                .get("max_chars")
                .and_then(Value::as_u64)
                .map(|v| v as usize);

            let prev = if return_snapshot {
                sess.last_snapshot().cloned()
            } else {
                None
            };
            Box::pin(sess.type_text_ex(serial, ref_id, selector.as_ref(), text, clear, submit))
                .await?;
            let mut out = vec![text_block(format!(
                "Typed {} chars (clear={clear}, submit={submit})",
                text.chars().count()
            ))];
            if return_snapshot {
                let delta = Box::pin(sess.capture_action_delta(serial, prev.as_ref(), max_chars))
                    .await?;
                out.push(text_block(format_delta_text(&delta)));
            }
            Ok(out)
        }
        "mobile_key" => {
            let hide_kb = args
                .get("hide_keyboard")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let return_snapshot = args
                .get("return_snapshot")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_chars = args
                .get("max_chars")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let prev = if return_snapshot {
                sess.last_snapshot().cloned()
            } else {
                None
            };

            let msg = if hide_kb {
                Box::pin(sess.hide_keyboard(serial)).await?;
                "Keyboard dismissed (if visible)".to_string()
            } else {
                let key = args
                    .get("key")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("mobile_key requires 'key' or 'hide_keyboard: true'"))?;
                let parsed = Box::pin(sess.press_key(serial, key)).await?;
                format!("Pressed key {parsed:?}")
            };

            let mut out = vec![text_block(msg)];
            if return_snapshot {
                let delta = Box::pin(sess.capture_action_delta(serial, prev.as_ref(), max_chars))
                    .await?;
                out.push(text_block(format_delta_text(&delta)));
            }
            Ok(out)
        }
        "mobile_launch" => {
            let pkg = args.get("package").and_then(Value::as_str);
            let act = args.get("activity").and_then(Value::as_str);
            let uri = args.get("uri").and_then(Value::as_str);
            let return_snapshot = args
                .get("return_snapshot")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let max_chars = args
                .get("max_chars")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let prev = if return_snapshot {
                sess.last_snapshot().cloned()
            } else {
                None
            };
            let out_msg = Box::pin(sess.launch(serial, pkg, act, uri)).await?;
            let mut out = vec![text_block(out_msg)];
            if return_snapshot {
                let delta = Box::pin(sess.capture_action_delta(serial, prev.as_ref(), max_chars))
                    .await?;
                out.push(text_block(format_delta_text(&delta)));
            }
            Ok(out)
        }
        "mobile_stop" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'package'"))?;
            sess.stop_app(serial, pkg).await?;
            Ok(vec![text_block(format!("Stopped {pkg}"))])
        }
        "mobile_wait_for" => {
            let selector = parse_selector_arg(args.get("selector"))?;
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .unwrap_or(10_000);
            let poll_ms = args.get("poll_ms").and_then(Value::as_u64).unwrap_or(350);
            let matched = if let Some(sel) = selector {
                sess.wait_for_selector(serial, &sel, timeout_ms, poll_ms)
                    .await?
            } else {
                let query = args
                    .get("query")
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("mobile_wait_for requires 'query' or 'selector'"))?;
                sess.wait_for(serial, query, timeout_ms, poll_ms).await?
            };
            Ok(vec![text_block(serde_json::to_string_pretty(&matched)?)])
        }
        "mobile_assert" => {
            let absent = args.get("absent").and_then(Value::as_bool).unwrap_or(false);
            if let Some(sel) = parse_selector_arg(args.get("selector"))? {
                let detail = sess.assert_selector(serial, &sel, absent).await?;
                return Ok(vec![text_block(detail)]);
            }
            if let Some(text) = args.get("text").and_then(Value::as_str) {
                let detail = sess.assert_text(serial, text, absent).await?;
                return Ok(vec![text_block(detail)]);
            }
            let max_errors = args
                .get("max_errors")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let max_warnings = args
                .get("max_warnings")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            if max_errors.is_none() && max_warnings.is_none() {
                bail!("mobile_assert requires 'selector', 'text', or 'max_errors'/'max_warnings'");
            }
            let include_wcag = args
                .get("include_wcag")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let strict_density = args
                .get("strict_density")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let report = sess
                .audit_with_options(
                    serial,
                    papz_mobile_ui::AuditOptions {
                        include_wcag,
                        strict_density,
                    },
                )
                .await?;
            if let Some(me) = max_errors {
                if report.errors > me {
                    bail!(
                        "UI audit assertion failed: errors={} > max_errors={me}",
                        report.errors
                    );
                }
            }
            if let Some(mw) = max_warnings {
                if report.warnings > mw {
                    bail!(
                        "UI audit assertion failed: warnings={} > max_warnings={mw}",
                        report.warnings
                    );
                }
            }
            Ok(vec![text_block(format!(
                "Audit assertion passed (errors={}, warnings={}, wcag={})",
                report.errors,
                report.warnings,
                report.wcag_checks.len()
            ))])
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
            let include_wcag = args
                .get("include_wcag")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let strict_density = args
                .get("strict_density")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let report = sess
                .audit_with_options(
                    serial,
                    papz_mobile_ui::AuditOptions {
                        include_wcag,
                        strict_density,
                    },
                )
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "mobile_request_human_takeover" => {
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'reason'"))?;
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(Value::as_u64)
                .unwrap_or(300);
            let outcome = sess
                .request_human_takeover(serial, reason, timeout_secs)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&outcome)?)])
        }
        other => Err(anyhow!("unknown MCP tool: {other}")),
    }
}

async fn dispatch_swipe(
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    let mode_str = args
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("swipe")
        .to_ascii_lowercase();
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
    let return_snapshot = args
        .get("return_snapshot")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let max_chars = args
        .get("max_chars")
        .and_then(Value::as_u64)
        .map(|v| v as usize);
    let prev = if return_snapshot {
        sess.last_snapshot().cloned()
    } else {
        None
    };

    let summary = match mode_str.as_str() {
        "swipe" => {
            let (x1, y1, x2, y2) = sess.swipe(serial, dir, coords, dur).await?;
            format!("Swiped ({x1},{y1}) -> ({x2},{y2}) over {dur}ms")
        }
        "drag" => {
            let from_ref = args.get("from_ref").and_then(Value::as_str);
            let to_ref = args.get("to_ref").and_then(Value::as_str);
            let (x1, y1, x2, y2) = sess.drag(serial, from_ref, to_ref, coords, dur).await?;
            format!("Dragged ({x1},{y1}) -> ({x2},{y2}) over {dur}ms")
        }
        "pinch" => {
            let ref_id = args.get("ref").and_then(Value::as_str);
            let center = match (
                args.get("cx").and_then(Value::as_i64),
                args.get("cy").and_then(Value::as_i64),
            ) {
                (Some(cx), Some(cy)) => Some((cx as i32, cy as i32)),
                _ => None,
            };
            let start_dist = args
                .get("start_dist")
                .and_then(Value::as_u64)
                .unwrap_or(120) as u32;
            let end_dist = args
                .get("end_dist")
                .and_then(Value::as_u64)
                .unwrap_or(360) as u32;
            let (cx, cy) = sess
                .pinch(serial, ref_id, center, start_dist, end_dist, dur)
                .await?;
            format!("Pinched at ({cx},{cy}) {start_dist}px -> {end_dist}px over {dur}ms")
        }
        "scroll_to" => {
            let selector = parse_selector_arg(args.get("selector"))?
                .ok_or_else(|| anyhow!("mode=scroll_to requires 'selector'"))?;
            let max_scrolls = args
                .get("max_scrolls")
                .and_then(Value::as_u64)
                .unwrap_or(6) as usize;
            let m = sess
                .scroll_to(
                    serial,
                    &selector,
                    dir.unwrap_or(SwipeDirection::Up),
                    max_scrolls,
                    dur,
                )
                .await?;
            serde_json::to_string_pretty(&m)?
        }
        other => {
            return Err(anyhow!(
                "invalid mobile_swipe mode '{other}' (expected swipe, drag, pinch, or scroll_to)"
            ));
        }
    };

    let mut out = vec![text_block(summary)];
    if return_snapshot {
        let delta = sess
            .capture_action_delta(serial, prev.as_ref(), max_chars)
            .await?;
        out.push(text_block(format_delta_text(&delta)));
    }
    Ok(out)
}

async fn dispatch_device_ctl(
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?;
    match action {
        "app_clear" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("app_clear requires 'package'"))?;
            let res = sess.clear_app_data(serial, pkg).await?;
            Ok(vec![text_block(format!("Cleared {pkg}: {res}"))])
        }
        "app_list" => {
            let third_party = args
                .get("third_party_only")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pkgs = sess.list_packages(serial, third_party).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&pkgs)?)])
        }
        "uninstall" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("uninstall requires 'package'"))?;
            let res = sess.uninstall_package(serial, pkg).await?;
            Ok(vec![text_block(format!("Uninstalled {pkg}: {res}"))])
        }
        "grant_permission" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("grant_permission requires 'package'"))?;
            let perm = args
                .get("permission")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("grant_permission requires 'permission'"))?;
            sess.grant_permission(serial, pkg, perm).await?;
            Ok(vec![text_block(format!("Granted {perm} to {pkg}"))])
        }
        "revoke_permission" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("revoke_permission requires 'package'"))?;
            let perm = args
                .get("permission")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("revoke_permission requires 'permission'"))?;
            sess.revoke_permission(serial, pkg, perm).await?;
            Ok(vec![text_block(format!("Revoked {perm} from {pkg}"))])
        }
        "orientation" => {
            let mode_val = args
                .get("orientation")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("orientation requires 'orientation'"))?;
            sess.set_orientation(serial, mode_val).await?;
            Ok(vec![text_block(format!("Set orientation to {mode_val}"))])
        }
        "demo_mode" => {
            let enabled = args
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| anyhow!("demo_mode requires boolean 'enabled'"))?;
            sess.set_demo_mode(serial, enabled).await?;
            Ok(vec![text_block(format!("Demo mode enabled={enabled}"))])
        }
        "animations" => {
            let enabled = args
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or_else(|| anyhow!("animations requires boolean 'enabled'"))?;
            sess.set_animations_enabled(serial, enabled).await?;
            Ok(vec![text_block(format!("Animations enabled={enabled}"))])
        }
        "clipboard_get" => {
            let text = sess.clipboard_get(serial).await?;
            Ok(vec![text_block(text)])
        }
        "clipboard_set" => {
            let text = args
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("clipboard_set requires 'text'"))?;
            sess.clipboard_set(serial, text).await?;
            Ok(vec![text_block(format!(
                "Clipboard set ({} chars)",
                text.chars().count()
            ))])
        }
        "notifications" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
            let notifs = sess.read_notifications(serial, limit).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&notifs)?)])
        }
        "location" => {
            let lat = args
                .get("lat")
                .and_then(Value::as_f64)
                .ok_or_else(|| anyhow!("location requires numeric 'lat'"))?;
            let lon = args
                .get("lon")
                .and_then(Value::as_f64)
                .ok_or_else(|| anyhow!("location requires numeric 'lon'"))?;
            sess.set_mock_location(serial, lat, lon).await?;
            Ok(vec![text_block(format!(
                "Mock GPS set to {lat:.6},{lon:.6}"
            ))])
        }
        "locale" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("locale requires 'package'"))?;
            let tag = args
                .get("locale")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("locale requires 'locale'"))?;
            sess.set_app_locale(serial, pkg, tag).await?;
            Ok(vec![text_block(format!("Set locale for {pkg} to {tag}"))])
        }
        other => Err(anyhow!("unknown mobile_device_ctl action '{other}'")),
    }
}

async fn dispatch_files(
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?;
    match action {
        "push" => {
            let local = args
                .get("local_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("push requires 'local_path'"))?;
            let remote = args
                .get("remote_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("push requires 'remote_path'"))?;
            let bytes = sess.push_file(serial, Path::new(local), remote).await?;
            Ok(vec![text_block(format!(
                "Pushed {local} -> {remote} ({bytes} bytes)"
            ))])
        }
        "pull" => {
            let remote = args
                .get("remote_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("pull requires 'remote_path'"))?;
            let local = args
                .get("local_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("pull requires 'local_path'"))?;
            let bytes = sess.pull_file(serial, remote, Path::new(local)).await?;
            Ok(vec![text_block(format!(
                "Pulled {remote} -> {local} ({bytes} bytes)"
            ))])
        }
        "media_scan" => {
            let remote = args
                .get("remote_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("media_scan requires 'remote_path'"))?;
            let out = sess.media_scan(serial, remote).await?;
            Ok(vec![text_block(format!("Media scan {remote}: {out}"))])
        }
        other => Err(anyhow!("unknown mobile_files action '{other}'")),
    }
}

async fn dispatch_virtual_display(
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?;
    match action {
        "create" => {
            let width = args
                .get("width")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("create requires numeric 'width'"))? as u32;
            let height = args
                .get("height")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("create requires numeric 'height'"))? as u32;
            let density_dpi = args
                .get("density_dpi")
                .and_then(Value::as_u64)
                .unwrap_or(420) as u32;
            let name = args
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("papz-vd-{width}x{height}"));
            let bind = args.get("bind").and_then(Value::as_bool).unwrap_or(true);
            let desktop_mode = args
                .get("desktop_mode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let spec = VirtualDisplaySpec {
                width,
                height,
                density_dpi,
                name: name.clone(),
                desktop_mode,
            };
            let display_id = sess.create_virtual_display(serial, &spec, bind).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "create",
                "display_id": display_id,
                "width": width,
                "height": height,
                "density_dpi": density_dpi,
                "name": name,
                "active_display_id": sess.active_display_id()
            }))?)])
        }
        "resize" => {
            let display_id = args
                .get("display_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("resize requires numeric 'display_id'"))?
                as u32;
            let width = args
                .get("width")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("resize requires numeric 'width'"))? as u32;
            let height = args
                .get("height")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("resize requires numeric 'height'"))? as u32;
            let density_dpi = args
                .get("density_dpi")
                .and_then(Value::as_u64)
                .unwrap_or(420) as u32;
            sess.resize_virtual_display(serial, display_id, width, height, density_dpi)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "resize",
                "display_id": display_id,
                "width": width,
                "height": height,
                "density_dpi": density_dpi
            }))?)])
        }
        "destroy" => {
            let display_id = args
                .get("display_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("destroy requires numeric 'display_id'"))?
                as u32;
            sess.destroy_virtual_display(serial, display_id).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "destroy",
                "display_id": display_id,
                "active_display_id": sess.active_display_id()
            }))?)])
        }
        "list" => {
            let displays = sess.list_virtual_displays(serial).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "active_display_id": sess.active_display_id(),
                "displays": displays
            }))?)])
        }
        "use" => {
            let display_id = args
                .get("display_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("use requires numeric 'display_id'"))? as u32;
            sess.set_active_display(Some(display_id));
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "use",
                "active_display_id": sess.active_display_id()
            }))?)])
        }
        "clear" => {
            sess.set_active_display(None);
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "clear",
                "active_display_id": sess.active_display_id()
            }))?)])
        }
        other => Err(anyhow!(
            "unknown mobile_virtual_display action '{other}' (expected create, resize, destroy, list, use, or clear)"
        )),
    }
}

async fn dispatch_companion(
    name: &str,
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let store = PairedDeviceStore::open(default_paired_store_path());
    if name == "mobile_paired_devices" {
        let devices = list_redacted_paired_devices(&store)?;
        return Ok(vec![text_block(serde_json::to_string_pretty(&devices)?)]);
    }
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?;
    match action {
        "paired_devices" => {
            // Always redact client_token before returning records to LLM context.
            let devices = list_redacted_paired_devices(&store)?;
            Ok(vec![text_block(serde_json::to_string_pretty(&devices)?)])
        }
        "status" => {
            let sess = session.lock().await;
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let device_filter = args.get("device").and_then(Value::as_str);
            let connect = args
                .get("connect")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut records: Vec<_> = store
                .list()?
                .into_iter()
                .filter(|r| r.client_token.is_some())
                .collect();
            if let Some(filter) = device_filter {
                records.retain(|r| {
                    r.device_id == filter
                        || r.last_ip == filter
                        || r.device_name.eq_ignore_ascii_case(filter)
                });
            }
            if records.is_empty() {
                bail!("no paired Companion App devices found");
            }
            let mut statuses = Vec::new();
            let mut auto_connected = Vec::new();
            for rec in &records {
                match fetch_companion_status(rec, &allowed, &store).await {
                    Ok(st) => {
                        if connect {
                            if let Some(adb_port) = st.adb_connect_port {
                                let target = format!("{}:{}", rec.last_ip, adb_port);
                                if let Ok(msg) = sess.connect_wireless(&target).await {
                                    auto_connected.push(json!({
                                        "target": target,
                                        "message": msg
                                    }));
                                }
                            }
                        }
                        statuses.push(json!({ "ok": true, "status": st }));
                    }
                    Err(e) => {
                        statuses.push(json!({
                            "ok": false,
                            "device_id": rec.device_id,
                            "device_name": rec.device_name,
                            "ip": rec.last_ip,
                            "error": e.to_string()
                        }));
                    }
                }
            }
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "devices": statuses,
                "auto_connected": auto_connected
            }))?)])
        }
        "request_lease" => {
            let allowed = {
                let sess = session.lock().await;
                CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                    .map_err(|e| anyhow!("invalid allowed_wireless_cidrs: {e}"))?
            };
            let device_filter = args.get("device").and_then(Value::as_str);
            let record = select_paired_companion(&store, device_filter)?;
            let scope_str = args
                .get("scope")
                .and_then(Value::as_str)
                .unwrap_or("control");
            let parsed_scope = LeaseScope::parse_str(scope_str).ok_or_else(|| {
                anyhow!(
                    "invalid scope '{scope_str}' (expected read_only, control, install, or admin)"
                )
            })?;
            let ttl_str = args.get("ttl").and_then(Value::as_str).unwrap_or("30m");
            let ttl_secs = parse_duration_secs(ttl_str).ok_or_else(|| {
                anyhow!("invalid ttl '{ttl_str}' (expected e.g. 15m, 30m, 2h, 900s)")
            })?;
            let allowed_packages: Vec<String> = args
                .get("packages")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let reason = args
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("AI development & QA session")
                .to_string();
            let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(false);
            let timeout_s = args.get("timeout_s").and_then(Value::as_u64).unwrap_or(120);
            let params = LeaseRequestParams {
                scope: parsed_scope,
                ttl_secs,
                allowed_packages,
                reason,
            };
            let res = if wait {
                let lease_store = SessionLeaseStore::open(default_lease_store_path());
                request_and_wait_lease(
                    &record,
                    &params,
                    Duration::from_secs(timeout_s.max(5)),
                    &allowed,
                    &store,
                    &lease_store,
                )
                .await?
            } else {
                request_companion_lease(&record, &params, &allowed).await?
            };
            Ok(vec![text_block(serde_json::to_string_pretty(&res)?)])
        }
        "leases" => {
            let include_expired = args
                .get("include_expired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let lease_store = SessionLeaseStore::open(default_lease_store_path());
            let now = now_unix_secs();
            let leases: Vec<_> = lease_store
                .list()?
                .into_iter()
                .filter(|l| include_expired || l.claims.expires_at > now)
                .map(|l| {
                    json!({
                        "lease_id": l.claims.lease_id,
                        "device_id": l.claims.target_device_id,
                        "scope": l.claims.scope.as_wire(),
                        "auth_level": l.claims.auth_level.as_wire(),
                        "remaining_secs": l.claims.remaining_secs(now),
                        "expires_at": l.claims.expires_at,
                        "approver_id": l.claims.approver_id,
                        "allowed_packages": l.claims.allowed_packages,
                    })
                })
                .collect();
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "store": lease_store.path(),
                "count": leases.len(),
                "leases": leases,
            }))?)])
        }
        "revoke_lease" => {
            let lease_id = args
                .get("lease_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("action=revoke_lease requires non-empty 'lease_id'"))?;
            let lease_store = SessionLeaseStore::open(default_lease_store_path());
            let revoked = lease_store.revoke(lease_id)?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "revoked": revoked,
                "lease_id": lease_id,
            }))?)])
        }
        "clear_leases" => {
            let lease_store = SessionLeaseStore::open(default_lease_store_path());
            lease_store.clear_all()?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "cleared": true,
                "store": lease_store.path(),
            }))?)])
        }
        "remote_admin" => {
            let admin_action = args
                .get("admin_action")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow!("action=remote_admin requires non-empty 'admin_action'"))?;
            let key_path = default_local_approver_key_path();
            if !key_path.exists() {
                bail!("no workstation approver key found; run `papz-mobile pair-approver <code> --host <ip>` first");
            }
            let key = LocalApproverKey::load_or_create(&key_path, "workstation-approver")?;
            let device_filter = args.get("device").and_then(Value::as_str);
            let record = select_paired_companion(&store, device_filter)?;
            let allowed = {
                let sess = session.lock().await;
                CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                    .map_err(|e| anyhow!("invalid allowed_wireless_cidrs: {e}"))?
            };
            let now = now_unix_secs();
            let signed = key.sign_admin(AdminCommandClaims {
                approver_id: key.approver_id.clone(),
                target_device_id: record.device_id.clone(),
                action: admin_action.to_string(),
                arg: args
                    .get("arg")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
                issued_at: now,
                expires_at: now + 60,
                nonce: String::new(),
            })?;
            let res = send_signed_admin_command(&record, &signed, &allowed).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&res)?)])
        }
        other => Err(anyhow!(
            "unknown mobile_companion action '{other}' (expected status, paired_devices, request_lease, leases, revoke_lease, clear_leases, or remote_admin)"
        )),
    }
}

async fn dispatch_ext_tool(
    name: &str,
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    match name {
        "mobile_visual_diff" => {
            let baseline = args
                .get("baseline_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'baseline_path'"))?;
            let update = args
                .get("update_baseline")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let region = parse_clip_arg(args.get("region"))?;
            let heatmap = args
                .get("heatmap_path")
                .and_then(Value::as_str)
                .map(Path::new);
            let diff_strip = args
                .get("diff_strip_path")
                .and_then(Value::as_str)
                .map(Path::new);
            let html_out = args
                .get("html_path")
                .and_then(Value::as_str)
                .map(Path::new);
            let outcome = sess
                .visual_regression_ex(
                    serial,
                    Path::new(baseline),
                    update,
                    region,
                    heatmap,
                    diff_strip,
                    html_out,
                )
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
            if let Some(png) = outcome.diff_strip_png.or(outcome.heatmap_png) {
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
                match sess.list_webviews(serial).await? {
                    WebviewsReport::Android { sockets, .. } => {
                        lines.push(format!(
                            "WebView DevTools sockets: {}",
                            serde_json::to_string(&sockets)?
                        ));
                    }
                    WebviewsReport::Ios {
                        udid,
                        targets,
                        hint,
                    } => {
                        lines.push(format!(
                            "iOS Web Inspector targets ({udid}): {}",
                            serde_json::to_string(&json!({
                                "count": targets.len(),
                                "targets": targets,
                                "hint": hint,
                            }))?
                        ));
                    }
                }
            }
            if lines.is_empty() {
                lines.push(
                    "No display options specified (use dark_mode, font_scale, or list_webviews)"
                        .to_string(),
                );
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
        "mobile_record_start" => {
            let max_duration = args
                .get("max_duration_secs")
                .and_then(Value::as_u64)
                .unwrap_or(180) as u32;
            let bitrate = args
                .get("bitrate_bps")
                .and_then(Value::as_u64)
                .unwrap_or(4_000_000) as u32;
            let size = args.get("size").and_then(Value::as_str);
            let state = sess
                .start_video_recording(serial, max_duration, bitrate, size)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&state)?)])
        }
        "mobile_record_stop" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'path'"))?;
            let outcome = sess.stop_video_recording(serial, Path::new(path)).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&outcome)?)])
        }
        "mobile_replay_save" => {
            let out_path = args
                .get("out_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'out_path'"))?;
            let duration_secs = args
                .get("duration_secs")
                .and_then(Value::as_u64)
                .unwrap_or(3);
            let max_width = args
                .get("max_width")
                .and_then(Value::as_u64)
                .unwrap_or(720) as u32;
            let fps = args.get("fps").and_then(Value::as_u64).unwrap_or(30) as u32;
            let fmt = args
                .get("format")
                .and_then(Value::as_str)
                .unwrap_or("mp4");
            let as_trace = match fmt.to_ascii_lowercase().as_str() {
                "mp4" => false,
                "papztrace" => true,
                other => {
                    bail!(
                        "invalid mobile_replay_save format '{other}' (expected 'mp4' or 'papztrace')"
                    );
                }
            };
            let outcome = sess
                .save_replay(
                    serial,
                    Path::new(out_path),
                    duration_secs,
                    max_width,
                    fps,
                    as_trace,
                )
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
                known_ips: sess.seed_known_ips(),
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
        other => Err(anyhow!("unknown MCP tool: {other}")),
    }
}

async fn dispatch_apk_audit(args: &Value) -> Result<Vec<Value>> {
    let raw_path = args
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'path'"))?;
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        bail!("mobile_apk_audit argument 'path' cannot be empty");
    }
    let path = PathBuf::from(trimmed);
    let report = tokio::task::spawn_blocking(move || papz_mobile_adb::audit_artifact(&path))
        .await
        .map_err(|e| anyhow!("apk-audit task failed: {e}"))??;
    Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
}

async fn dispatch_perf_tool(
    name: &str,
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    match name {
        "mobile_perf_jank" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("measure")
                .to_ascii_lowercase();
            let pkg = args.get("package").and_then(Value::as_str);
            match action.as_str() {
                "reset" => {
                    let resolved = sess.reset_gfxinfo(serial, pkg).await?;
                    Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                        "action": "reset",
                        "package": resolved,
                        "ok": true
                    }))?)])
                }
                "measure" => {
                    let stats = sess.collect_gfxinfo(serial, pkg).await?;
                    Ok(vec![text_block(serde_json::to_string_pretty(&stats)?)])
                }
                other => Err(anyhow!(
                    "invalid mobile_perf_jank action '{other}' (expected 'measure' or 'reset')"
                )),
            }
        }
        "mobile_perf_startup" => {
            let pkg = args
                .get("package")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'package'"))?;
            let cold = args.get("cold").and_then(Value::as_bool).unwrap_or(true);
            let metrics = sess.measure_startup(serial, pkg, cold).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&metrics)?)])
        }
        "mobile_perf_meminfo" => {
            let pkg = args.get("package").and_then(Value::as_str);
            let mem = sess.collect_meminfo(serial, pkg).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&mem)?)])
        }
        "mobile_crashes" => {
            let pkg = args.get("package").and_then(Value::as_str);
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map(|v| v as usize);
            let crashes = sess.collect_crashes_detailed(serial, pkg, limit).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&crashes)?)])
        }
        "mobile_system_health" => {
            let health = sess.collect_system_health(serial).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&health)?)])
        }
        "mobile_network" => {
            let wifi = args.get("wifi").and_then(Value::as_bool);
            let mobile_data = args.get("mobile_data").and_then(Value::as_bool);
            let airplane_mode = args.get("airplane_mode").and_then(Value::as_bool);
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            if wifi.is_none() && mobile_data.is_none() && airplane_mode.is_none() {
                bail!("mobile_network requires at least one of wifi, mobile_data, or airplane_mode");
            }
            sess.set_network_state(serial, wifi, mobile_data, airplane_mode, force)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "wifi": wifi,
                "mobile_data": mobile_data,
                "airplane_mode": airplane_mode,
                "force": force
            }))?)])
        }
        other => Err(anyhow!("unknown perf MCP tool: {other}")),
    }
}

async fn dispatch_device_simulate(
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?
        .trim()
        .to_ascii_lowercase();

    match action.as_str() {
        "fingerprint" => {
            let finger_id = args.get("finger_id").and_then(Value::as_i64).unwrap_or(1) as i32;
            let remove = args.get("remove").and_then(Value::as_bool).unwrap_or(false);
            let rep = sess
                .device_simulate(serial, DeviceSimulateAction::Fingerprint { finger_id, remove })
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "sensor" => {
            let sensor_name = args
                .get("sensor")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("action=sensor requires 'sensor' name"))?;
            let sensor = EmulatorSensor::from_str(sensor_name).map_err(|e| anyhow!("{e}"))?;
            let values = if let Some(arr) = args.get("values").and_then(Value::as_array) {
                if arr.len() != 3 {
                    bail!("action=sensor 'values' must have exactly 3 numbers [x, y, z]");
                }
                [
                    arr[0].as_f64().ok_or_else(|| anyhow!("values[0] must be numeric"))? as f32,
                    arr[1].as_f64().ok_or_else(|| anyhow!("values[1] must be numeric"))? as f32,
                    arr[2].as_f64().ok_or_else(|| anyhow!("values[2] must be numeric"))? as f32,
                ]
            } else {
                let x = args
                    .get("x")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| anyhow!("action=sensor requires 'values' or 'x','y','z'"))?
                    as f32;
                let y = args
                    .get("y")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| anyhow!("action=sensor requires 'values' or 'x','y','z'"))?
                    as f32;
                let z = args
                    .get("z")
                    .and_then(Value::as_f64)
                    .ok_or_else(|| anyhow!("action=sensor requires 'values' or 'x','y','z'"))?
                    as f32;
                [x, y, z]
            };
            let rep = sess
                .device_simulate(serial, DeviceSimulateAction::Sensor { sensor, values })
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "shake" => {
            let rep = sess
                .device_simulate(serial, DeviceSimulateAction::Shake)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "posture" => {
            let deg = args
                .get("hinge_angle_deg")
                .and_then(Value::as_f64)
                .ok_or_else(|| anyhow!("action=posture requires numeric 'hinge_angle_deg'"))?
                as f32;
            let rep = sess
                .device_simulate(serial, DeviceSimulateAction::Posture { hinge_angle_deg: deg })
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "battery" => {
            let pct = args
                .get("level_pct")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("action=battery requires integer 'level_pct' (0..=100)"))?;
            let level_pct = u8::try_from(pct)
                .map_err(|_| anyhow!("level_pct must be in 0..=100 (got {pct})"))?;
            let charging = args
                .get("charging")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rep = sess
                .device_simulate(
                    serial,
                    DeviceSimulateAction::Battery {
                        level_pct,
                        charging,
                    },
                )
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "gpx_play" => {
            let path = args
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("action=gpx_play requires 'path'"))?;
            let speed_mps = args
                .get("speed_mps")
                .and_then(Value::as_f64)
                .unwrap_or(10.0);
            let step_ms = args.get("step_ms").and_then(Value::as_u64).unwrap_or(500);
            let max_points = args
                .get("max_points")
                .and_then(Value::as_u64)
                .unwrap_or(50) as usize;
            let rep = sess
                .location_play_gpx(serial, Path::new(path), speed_mps, step_ms, max_points)
                .await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        other => Err(anyhow!(
            "unknown mobile_device_simulate action '{other}' (expected fingerprint, sensor, shake, posture, battery, or gpx_play)"
        )),
    }
}

async fn dispatch_ios_control(
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?;
    let udid = args.get("udid").and_then(Value::as_str);
    let explicit_runner_addr = args
        .get("runner_addr")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let (read_only, max_snapshot_chars, prefer_coredevice_native, effective_runner_addr) = {
        let sess = session.lock().await;
        let addr = explicit_runner_addr
            .or_else(|| sess.ios_runner_override())
            .unwrap_or("127.0.0.1:8468")
            .to_string();
        (
            sess.policy.read_only,
            sess.config.capture.max_snapshot_chars,
            sess.config.ios.prefer_coredevice_native,
            addr,
        )
    };

    match action {
        "devices" => {
            let devs = discover_ios_devices().await;
            if devs.is_empty() {
                Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                    "devices": devs,
                    "hint": empty_devices_hint(),
                    "next_steps": empty_devices_hints(),
                }))?)])
            } else {
                Ok(vec![text_block(serde_json::to_string_pretty(&devs)?)])
            }
        }
        "ddi_status" => {
            let report = inspect_ios_ddi_status();
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "info" => {
            let target_udid = udid.ok_or_else(|| anyhow!("action=info requires 'udid'"))?;
            let report = inspect_ios_device_info(target_udid).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "sim_boot" => {
            if read_only {
                bail!("read-only mode blocks mutating iOS action 'sim_boot'");
            }
            let target_udid = udid.ok_or_else(|| anyhow!("action=sim_boot requires 'udid'"))?;
            ios_simctl::boot(target_udid).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "sim_boot",
                "udid": target_udid
            }))?)])
        }
        "sim_shutdown" => {
            if read_only {
                bail!("read-only mode blocks mutating iOS action 'sim_shutdown'");
            }
            let target_udid =
                udid.ok_or_else(|| anyhow!("action=sim_shutdown requires 'udid'"))?;
            ios_simctl::shutdown(target_udid).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "sim_shutdown",
                "udid": target_udid
            }))?)])
        }
        "sim_demo_bar" => {
            if read_only {
                bail!("read-only mode blocks mutating iOS action 'sim_demo_bar'");
            }
            let target_udid =
                udid.ok_or_else(|| anyhow!("action=sim_demo_bar requires 'udid'"))?;
            ios_simctl::set_demo_status_bar(target_udid).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "action": "sim_demo_bar",
                "udid": target_udid
            }))?)])
        }
        "runner_health" => {
            let client = {
                let sess = session.lock().await;
                sess.build_ios_runner_client_for_addr(&effective_runner_addr)?
            };
            let health = client.health().await?;
            let (memory_constrained, memory_warning, negotiated, capability_summary) =
                summarize_ios_runner_health(&health, prefer_coredevice_native);
            let mut val = serde_json::to_value(&health)?;
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "memory_constrained".to_string(),
                    Value::Bool(memory_constrained),
                );
                if let Some(warn) = memory_warning {
                    obj.insert("memory_warning".to_string(), Value::String(warn));
                }
                obj.insert(
                    "capability_summary".to_string(),
                    Value::String(capability_summary),
                );
                obj.insert(
                    "negotiated_capabilities".to_string(),
                    serde_json::to_value(&negotiated)?,
                );
            }
            Ok(vec![text_block(serde_json::to_string_pretty(&val)?)])
        }
        "runner_snap" => {
            let client = {
                let sess = session.lock().await;
                sess.build_ios_runner_client_for_addr(&effective_runner_addr)?
            };
            let scale = args
                .get("scale_factor")
                .and_then(Value::as_f64)
                .unwrap_or(3.0) as f32;
            let snap = client.snapshot(scale).await?;
            let tree = format_snapshot(&snap, max_snapshot_chars);
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "platform": "ios",
                "scale_factor": scale,
                "node_count": snap.nodes.len(),
                "tree": tree
            }))?)])
        }
        "apps" => {
            if !host_stack_enabled() {
                bail!(
                    "mobile_ios_control action=apps requires the `idevice-host` Cargo feature (`cargo build -p papz-mobile --features idevice-host`)"
                );
            }
            let filter_str = args
                .get("app_type")
                .and_then(Value::as_str)
                .unwrap_or("user");
            let filter = match filter_str.trim().to_ascii_lowercase().as_str() {
                "user" => AppFilter::User,
                "system" => AppFilter::System,
                "all" | "any" => AppFilter::All,
                other => bail!("invalid app_type '{other}' (expected 'user', 'system', or 'all')"),
            };
            let host_cfg = {
                let sess = session.lock().await;
                sess.ios_host_provider_config()?
            };
            let apps = list_installed_apps(udid, filter, &host_cfg).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "type": filter_str,
                "count": apps.len(),
                "apps": apps
            }))?)])
        }
        "webviews" => {
            if !host_stack_enabled() {
                bail!(
                    "mobile_ios_control action=webviews requires the `idevice-host` Cargo feature (`cargo build -p papz-mobile --features idevice-host`)"
                );
            }
            let host_cfg = {
                let sess = session.lock().await;
                sess.ios_host_provider_config()?
            };
            let report = inspect_ios_webviews(udid, &host_cfg).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "sign_check" => {
            let ipa_path = args
                .get("ipa_path")
                .or_else(|| args.get("ipa"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Path::new);
            let profile_path = args
                .get("profile_path")
                .or_else(|| args.get("profile"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Path::new);
            let report = run_ios_sign_check(ipa_path, profile_path)?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        "runner_telemetry" => {
            let client = {
                let sess = session.lock().await;
                sess.build_ios_runner_client_for_addr(&effective_runner_addr)?
            };
            let pkg = args.get("package").and_then(Value::as_str);
            let summary = match client.telemetry(pkg).await {
                Ok(s) => s,
                Err(IosError::RunnerHttp { status: 404, .. }) => {
                    let health = client.health().await?;
                    papz_mobile_core::TelemetrySummary {
                        package: pkg.map(ToString::to_string).or(health.bundle_id),
                        ..papz_mobile_core::TelemetrySummary::default()
                    }
                }
                Err(err) => return Err(err.into()),
            };
            Ok(vec![text_block(serde_json::to_string_pretty(&summary)?)])
        }
        "runner_status" => {
            let runners = inspect_managed_ios_runners(udid).await;
            let alive = runners.iter().filter(|r| r.alive).count();
            let healthy = runners.iter().filter(|r| r.health_ok).count();
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "total": runners.len(),
                "alive": alive,
                "healthy": healthy,
                "runners": runners
            }))?)])
        }
        "runner_stop" => {
            if read_only {
                bail!("read-only mode blocks mutating iOS action 'runner_stop'");
            }
            let stop_all = args.get("all").and_then(Value::as_bool).unwrap_or(false);
            let outcomes = stop_managed_ios_runners(udid, stop_all)?;
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "ok": true,
                "stopped": outcomes.iter().filter(|o| o.terminated).count(),
                "cleaned": outcomes.iter().filter(|o| o.state_removed).count(),
                "outcomes": outcomes
            }))?)])
        }
        other => Err(anyhow!(
            "unknown mobile_ios_control action '{other}' (expected devices, ddi_status, info, apps, webviews, sign_check, sim_boot, sim_shutdown, sim_demo_bar, runner_health, runner_snap, runner_telemetry, runner_status, or runner_stop)"
        )),
    }
}

async fn dispatch_fleet(
    args: &Value,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing required argument 'action'"))?;

    match action {
        "locks" => {
            let lock_dir = default_fleet_lock_dir();
            let locks = list_active_locks(&lock_dir);
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "lock_dir": lock_dir,
                "active_count": locks.len(),
                "locks": locks
            }))?)])
        }
        "reap" => {
            let lock_dir = default_fleet_lock_dir();
            let reaped = reap_stale_locks(&lock_dir);
            let locks = list_active_locks(&lock_dir);
            Ok(vec![text_block(serde_json::to_string_pretty(&json!({
                "lock_dir": lock_dir,
                "reaped": reaped,
                "active_count": locks.len(),
                "locks": locks
            }))?)])
        }
        "run" => {
            let suites: Vec<PathBuf> = match args.get("suites") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect(),
                Some(Value::String(s)) => s
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(PathBuf::from)
                    .collect(),
                _ => Vec::new(),
            };
            if suites.is_empty() {
                bail!("action=run requires non-empty 'suites' array of TOML paths");
            }

            let devices: Vec<String> = match args.get("devices") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect(),
                Some(Value::String(s)) => s
                    .split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(ToString::to_string)
                    .collect(),
                _ => Vec::new(),
            };

            let mode_str = args.get("mode").and_then(Value::as_str).unwrap_or("shard");
            let mode = FleetRunMode::from_str(mode_str)?;
            let lock_ttl_secs = args
                .get("lock_ttl_secs")
                .and_then(Value::as_u64)
                .unwrap_or(DEFAULT_LOCK_TTL_SECS);
            let continue_on_error = args
                .get("continue_on_error")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            // Snapshot config and drop session mutex before spawning concurrent device workers.
            let base_config = {
                let sess = session.lock().await;
                sess.config.clone()
            };

            let opts = FleetRunOptions {
                suites,
                devices,
                mode,
                lock_ttl_secs,
                continue_on_error,
                owner: format!("papz-mobile-mcp:{}", std::process::id()),
            };
            let report = run_fleet_suites(&base_config, &opts).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&report)?)])
        }
        other => Err(anyhow!(
            "unknown mobile_fleet action '{other}' (expected locks, reap, or run)"
        )),
    }
}

async fn dispatch_voice_media(
    name: &str,
    args: &Value,
    serial: Option<&str>,
    session: &Arc<Mutex<MobileSession>>,
) -> Result<Vec<Value>> {
    let mut sess = session.lock().await;
    match name {
        "mobile_voice_speak" => {
            let route = match args.get("route").and_then(Value::as_str) {
                Some(r) => AudioRouteKind::from_str(r)?,
                None => AudioRouteKind::Auto,
            };
            let req = VoiceSpeakRequest {
                text: args.get("text").and_then(Value::as_str).map(String::from),
                wav_path: args
                    .get("wav_path")
                    .and_then(Value::as_str)
                    .map(PathBuf::from),
                tone_hz: args.get("tone_hz").and_then(Value::as_f64),
                duration_ms: args
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                provider: args
                    .get("provider")
                    .and_then(Value::as_str)
                    .map(String::from),
                voice: args.get("voice").and_then(Value::as_str).map(String::from),
                lang: args.get("lang").and_then(Value::as_str).map(String::from),
                rate: args.get("rate").and_then(Value::as_f64).map(|v| v as f32),
                pitch: args.get("pitch").and_then(Value::as_f64).map(|v| v as f32),
                package: args
                    .get("package")
                    .and_then(Value::as_str)
                    .map(String::from),
                pad_ms: args.get("pad_ms").and_then(Value::as_u64).map(|v| v as u32),
                snr_db: args
                    .get("snr_db")
                    .and_then(Value::as_f64)
                    .map(|v| v as f32),
                route,
                listen_reply: args
                    .get("listen_reply")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                reply_ms: args
                    .get("reply_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(3_000) as u32,
                verify_tone_hz: args.get("verify_tone_hz").and_then(Value::as_f64),
                transcribe: args
                    .get("transcribe")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                stt_provider: args
                    .get("stt_provider")
                    .and_then(Value::as_str)
                    .map(String::from),
                save_wav: args
                    .get("save_wav")
                    .and_then(Value::as_str)
                    .map(PathBuf::from),
            };
            let rep = sess.voice_speak(serial, req).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "mobile_audio_capture" => {
            let usage = match args.get("usage").and_then(Value::as_str) {
                Some(u) => AudioUsage::from_str(u).map_err(|e| anyhow!("{e}"))?,
                None => AudioUsage::All,
            };
            let req = AudioCaptureRequest {
                usage,
                duration_ms: args
                    .get("duration_ms")
                    .and_then(Value::as_u64)
                    .unwrap_or(3_000) as u32,
                sample_rate: 16_000,
                package: args
                    .get("package")
                    .and_then(Value::as_str)
                    .map(String::from),
                verify_tone_hz: args.get("verify_tone_hz").and_then(Value::as_f64),
                transcribe: args
                    .get("transcribe")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                stt_provider: args
                    .get("stt_provider")
                    .and_then(Value::as_str)
                    .map(String::from),
                lang: args.get("lang").and_then(Value::as_str).map(String::from),
                save_wav: args
                    .get("save_wav")
                    .and_then(Value::as_str)
                    .map(PathBuf::from),
            };
            let rep = sess.audio_capture(serial, req).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        "mobile_camera_inject" => {
            let image_path = args
                .get("image_path")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("missing required argument 'image_path'"))?;
            let rep = sess.camera_inject(serial, Path::new(image_path)).await?;
            Ok(vec![text_block(serde_json::to_string_pretty(&rep)?)])
        }
        other => Err(anyhow!("unknown voice/media MCP tool: {other}")),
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
    async fn mcp_caps_core_all_and_code_modes_expose_expected_tools() {
        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).unwrap(),
        ));

        let init = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::default(),
        )
        .await
        .expect("init reply");
        assert_eq!(init.result.unwrap()["serverInfo"]["name"], "papz-mobile");

        // Default `core` profile MUST stay <= 20 tools (20 tools incl. mobile_request_human_takeover).
        let core_list = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::default(),
        )
        .await
        .expect("core tools");
        let core_tools = core_list.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert!(
            core_tools.len() <= 20,
            "core profile must have <= 20 tools, got {}",
            core_tools.len()
        );
        assert_eq!(core_tools.len(), 20);
        assert!(
            !core_tools
                .iter()
                .any(|t| t["name"] == "mobile_clearinghouse"),
            "mobile_clearinghouse must NOT be in core profile"
        );

        // `all` profile includes every group (20 core + 8 device + 2 flutter + 1 webview + 9 media + 7 perf = 47).
        let all_list = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::all(),
        )
        .await
        .expect("all tools");
        let all_tools = all_list.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(all_tools.len(), 47);
        let all_names: Vec<&str> = all_tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "mobile_companion",
            "mobile_wait_for",
            "mobile_assert",
            "mobile_request_human_takeover",
            "mobile_device_ctl",
            "mobile_files",
            "mobile_install",
            "mobile_virtual_display",
            "mobile_device_simulate",
            "mobile_ios_control",
            "mobile_fleet",
            "mobile_clearinghouse",
            "mobile_flutter_tree",
            "mobile_flutter_reload",
            "mobile_webview_forward",
            "mobile_visual_diff",
            "mobile_record_video",
            "mobile_record_start",
            "mobile_record_stop",
            "mobile_display",
            "mobile_replay_save",
            "mobile_voice_speak",
            "mobile_audio_capture",
            "mobile_camera_inject",
            "mobile_perf_jank",
            "mobile_perf_startup",
            "mobile_perf_meminfo",
            "mobile_crashes",
            "mobile_system_health",
            "mobile_network",
            "mobile_apk_audit",
        ] {
            assert!(
                all_names.contains(&expected),
                "missing {expected} from all profile"
            );
        }

        // `--mode code` stays strictly at 2 tools (`mobile_api_search` + `mobile_run_batch`).
        let code_list = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#,
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("code tools");
        assert_eq!(
            code_list.result.unwrap()["tools"].as_array().unwrap().len(),
            2
        );

        // `mobile_api_search` in code mode searches the entire `all` catalog.
        let search_reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mobile_api_search","arguments":{"query":"clipboard"}}}"#,
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("api search reply");
        let body = search_reply.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(body.contains("mobile_device_ctl"));

        // Direct smoke checks for `mobile_ios_control` (ddi_status) and `mobile_fleet` (locks).
        let ddi_reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mobile_ios_control","arguments":{"action":"ddi_status"}}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::all(),
        )
        .await
        .expect("ios ddi_status reply");
        let ddi_body = ddi_reply.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(ddi_body.contains("PAPZ_IOS_DDI_DIR"));
        assert!(ddi_body.contains("15A5160n"));
        assert!(ddi_body.contains("27A5194q"));

        let fleet_reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"mobile_fleet","arguments":{"action":"locks"}}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::all(),
        )
        .await
        .expect("fleet locks reply");
        let fleet_body = fleet_reply.result.unwrap()["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(fleet_body.contains("lock_dir"));
    }

    #[test]
    fn capabilities_parser_handles_subsets_and_rejects_unknown() {
        let def = McpCapabilities::parse("core").unwrap();
        assert!(
            def.core && !def.device && !def.flutter && !def.webview && !def.media && !def.perf
        );

        let combo = McpCapabilities::parse("core,device,flutter").unwrap();
        assert!(
            combo.core && combo.device && combo.flutter && !combo.webview && !combo.media && !combo.perf
        );
        assert_eq!(tool_defs_for_caps(combo).len(), 30);

        let core_device = McpCapabilities::parse("core,device").unwrap();
        let core_device_tools = tool_defs_for_caps(core_device);
        assert_eq!(core_device_tools.len(), 28);
        assert!(core_device_tools
            .iter()
            .any(|t| t["name"] == "mobile_clearinghouse"));

        let device_only = McpCapabilities::parse("device").unwrap();
        let device_tools = tool_defs_for_caps(device_only);
        assert_eq!(device_tools.len(), 8);
        assert!(device_tools
            .iter()
            .any(|t| t["name"] == "mobile_virtual_display"));
        assert!(device_tools
            .iter()
            .any(|t| t["name"] == "mobile_device_simulate"));
        assert!(device_tools
            .iter()
            .any(|t| t["name"] == "mobile_ios_control"));
        assert!(device_tools.iter().any(|t| t["name"] == "mobile_fleet"));
        assert!(device_tools
            .iter()
            .any(|t| t["name"] == "mobile_clearinghouse"));

        let media_only = McpCapabilities::parse("media").unwrap();
        let media_tools = tool_defs_for_caps(media_only);
        assert_eq!(media_tools.len(), 9);
        assert!(media_tools
            .iter()
            .any(|t| t["name"] == "mobile_record_start"));
        assert!(media_tools
            .iter()
            .any(|t| t["name"] == "mobile_record_stop"));
        assert!(media_tools
            .iter()
            .any(|t| t["name"] == "mobile_replay_save"));
        assert!(media_tools
            .iter()
            .any(|t| t["name"] == "mobile_voice_speak"));
        assert!(media_tools
            .iter()
            .any(|t| t["name"] == "mobile_audio_capture"));
        assert!(media_tools
            .iter()
            .any(|t| t["name"] == "mobile_camera_inject"));

        let perf_combo = McpCapabilities::parse("core,perf").unwrap();
        assert!(perf_combo.core && perf_combo.perf && !perf_combo.device);
        assert_eq!(tool_defs_for_caps(perf_combo).len(), 27);

        let perf_only = McpCapabilities::parse("perf").unwrap();
        assert!(!perf_only.core && perf_only.perf);
        let perf_tools = tool_defs_for_caps(perf_only);
        assert_eq!(perf_tools.len(), 7);
        assert!(perf_tools.iter().any(|t| t["name"] == "mobile_apk_audit"));

        let all = McpCapabilities::parse("all").unwrap();
        assert_eq!(all, McpCapabilities::all());
        assert_eq!(tool_defs_for_caps(all).len(), 47);

        assert!(McpCapabilities::parse("core,bogus").is_err());
    }

    #[test]
    fn selector_schema_and_parser_support_compose_test_tag() {
        let schema = selector_schema();
        let prop = &schema["properties"]["test_tag"];
        assert_eq!(prop["type"], "string");
        assert!(prop["description"]
            .as_str()
            .unwrap()
            .contains("Modifier.testTag"));

        let parsed = parse_selector_arg(Some(&json!({
            "test_tag": "login_submit",
            "enabled": true
        })))
        .expect("parse selector with test_tag")
        .expect("some selector");
        assert_eq!(parsed.test_tag.as_deref(), Some("login_submit"));
        assert_eq!(parsed.enabled, Some(true));
    }

    fn synth_elf64_aarch64(p_align: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 56];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        buf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        // Single PT_LOAD program header at offset 64
        buf[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        buf[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X
        buf[112..120].copy_from_slice(&p_align.to_le_bytes()); // p_align
        buf
    }

    #[tokio::test]
    async fn mcp_mobile_apk_audit_runs_offline_on_elf_artifacts() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "papz-mobile-mcp-apk-audit-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let ok_so = tmp_dir.join("libok_16k.so");
        let bad_so = tmp_dir.join("libbad_4k.so");
        std::fs::write(&ok_so, synth_elf64_aarch64(16_384)).unwrap();
        std::fs::write(&bad_so, synth_elf64_aarch64(4_096)).unwrap();

        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).expect("session"),
        ));

        let ok_req = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "mobile_apk_audit",
                "arguments": { "path": ok_so.display().to_string() }
            }
        });
        let ok_reply = handle_raw_frame(
            &ok_req.to_string(),
            &sess,
            McpMode::Standard,
            McpCapabilities::parse("perf").unwrap(),
        )
        .await
        .expect("ok audit reply");
        let ok_json: Value = serde_json::from_str(
            ok_reply.result.unwrap()["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_json["compliant_16kb"], true);
        assert_eq!(ok_json["checked_64bit_libs"], 1);
        assert_eq!(ok_json["failed_libs"], 0);

        let bad_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "mobile_apk_audit",
                "arguments": { "path": bad_so.display().to_string() }
            }
        });
        let bad_reply = handle_raw_frame(
            &bad_req.to_string(),
            &sess,
            McpMode::Standard,
            McpCapabilities::parse("perf").unwrap(),
        )
        .await
        .expect("bad audit reply");
        let bad_json: Value = serde_json::from_str(
            bad_reply.result.unwrap()["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bad_json["compliant_16kb"], false);
        assert_eq!(bad_json["checked_64bit_libs"], 1);
        assert_eq!(bad_json["failed_libs"], 1);
        assert!(!bad_json["findings"].as_array().unwrap().is_empty());

        let _ = std::fs::remove_file(&ok_so);
        let _ = std::fs::remove_file(&bad_so);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn mobile_companion_paired_devices_never_leaks_client_token() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "papz-mobile-mcp-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let store_path = tmp_dir.join("paired_devices.toml");
        let _ = std::fs::remove_file(&store_path);

        let store = PairedDeviceStore::open(&store_path);
        let secret = "papz_secret_bearer_token_do_not_leak_999";
        store
            .upsert(PairedDeviceRecord {
                device_id: "pixel-8a-test".to_string(),
                device_name: "Pixel 8a".to_string(),
                platform: "android".to_string(),
                token_sha256: "abc123".to_string(),
                client_token: Some(secret.to_string()),
                companion_port: COMPANION_DEFAULT_PORT,
                pinned_cert_sha256: "deadbeef".to_string(),
                last_ip: "192.168.1.50".to_string(),
                allowed_cidrs: vec!["192.168.1.0/24".to_string()],
                adb_connect_port: Some(41889),
                adb_pair_port: None,
                require_lease: false,
                trusted_approvers: Vec::new(),
                paired_at_unix: 1_700_000_000,
                last_seen_unix: 1_700_000_100,
            })
            .unwrap();

        let redacted = list_redacted_paired_devices(&store).unwrap();
        assert_eq!(redacted.len(), 1);
        assert!(redacted[0].client_token.is_none());

        let json_out = serde_json::to_string_pretty(&redacted).unwrap();
        assert!(!json_out.contains(secret));
        assert!(!json_out.contains("client_token"));

        let _ = std::fs::remove_file(&store_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn mcp_audit_and_assert_tools_expose_strict_density_boolean() {
        let tools = list_tools(McpMode::Standard, McpCapabilities::all());
        for tool_name in ["mobile_audit", "mobile_assert"] {
            let tool = tools
                .iter()
                .find(|t| t["name"] == tool_name)
                .unwrap_or_else(|| panic!("missing MCP tool {tool_name}"));
            let prop = &tool["inputSchema"]["properties"]["strict_density"];
            assert_eq!(prop["type"], "boolean", "{tool_name} strict_density type");
            assert_eq!(prop["default"], false, "{tool_name} strict_density default");
        }
    }

    #[tokio::test]
    async fn mcp_clearinghouse_tool_budget_and_api_search_catalog() {
        let core_tools = tool_defs_for_caps(McpCapabilities::parse("core").unwrap());
        assert_eq!(core_tools.len(), 20);
        assert!(core_tools.len() <= 20);
        assert!(
            !core_tools
                .iter()
                .any(|t| t["name"] == "mobile_clearinghouse"),
            "mobile_clearinghouse must NOT appear in --caps core"
        );

        let core_device_tools = tool_defs_for_caps(McpCapabilities::parse("core,device").unwrap());
        assert_eq!(core_device_tools.len(), 28);
        let ch_tool = core_device_tools
            .iter()
            .find(|t| t["name"] == "mobile_clearinghouse")
            .expect("mobile_clearinghouse must appear in --caps core,device");

        let schema = &ch_tool["inputSchema"];
        assert_eq!(schema["required"], json!(["action"]));
        assert_eq!(
            schema["properties"]["action"]["enum"],
            json!([
                "status",
                "claim",
                "heartbeat",
                "release",
                "force_release",
                "tab_open",
                "tab_list",
                "tab_close"
            ])
        );
        for field in [
            "device_serial",
            "tab_name",
            "package",
            "width",
            "height",
            "dpi",
            "launch",
            "display_id",
            "exclusive",
            "read_only",
            "ttl_secs",
            "wait_secs",
            "priority",
            "lease_id",
            "label",
        ] {
            assert!(
                schema["properties"].get(field).is_some(),
                "mobile_clearinghouse missing optional property '{field}'"
            );
        }
        assert_eq!(
            schema["properties"]["priority"]["enum"],
            json!(["high", "normal", "low"])
        );

        let all_tools = tool_defs_for_caps(McpCapabilities::all());
        assert_eq!(all_tools.len(), 47);
        assert!(all_tools
            .iter()
            .any(|t| t["name"] == "mobile_clearinghouse"));

        // Verify mobile_api_search (--mode code) indexes mobile_clearinghouse.
        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).expect("session"),
        ));
        let search_reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"mobile_api_search","arguments":{"query":"clearinghouse"}}}"#,
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("api search reply");
        let res = search_reply.result.expect("result");
        assert_eq!(res["isError"], false);
        let text = res["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("mobile_clearinghouse"));
        assert!(text.contains("force_release"));
    }

    #[test]
    fn classify_mcp_tool_slot_maps_exclusive_vd_readonly_and_bypassed() {
        // 1. Offline/meta tools bypass the broker.
        for bypassed in [
            "mobile_clearinghouse",
            "mobile_apk_audit",
            "mobile_devices",
            "mobile_fleet",
            "mobile_api_search",
            "mobile_doctor",
            "mobile_help",
        ] {
            assert_eq!(
                classify_mcp_tool_slot(bypassed, &json!({ "package": "com.example.app" })),
                None,
                "{bypassed} must bypass broker"
            );
        }

        // 2. Exclusive device-wide tools stay ExclusiveDevice even when package is supplied.
        for excl in [
            "mobile_qa_matrix",
            "mobile_voice",
            "mobile_voice_speak",
            "mobile_location",
            "mobile_install",
            "mobile_uninstall",
            "mobile_permissions",
            "mobile_device_state",
            "mobile_device_ctl",
            "mobile_takeover",
            "mobile_request_human_takeover",
            "mobile_orientation",
            "mobile_settings",
        ] {
            assert_eq!(
                classify_mcp_tool_slot(excl, &json!({ "package": "com.example.app" })),
                Some(SlotMode::ExclusiveDevice),
                "{excl} must classify as ExclusiveDevice"
            );
        }

        // 3. Read-only telemetry/inspection tools classify as ReadOnlyShared unless forced exclusive.
        for ro in [
            "mobile_logs",
            "mobile_logcat",
            "mobile_crashes",
            "mobile_perf",
            "mobile_perf_jank",
            "mobile_perf_meminfo",
            "mobile_status",
            "mobile_system_health",
            "mobile_info",
            "mobile_notifications",
        ] {
            assert_eq!(
                classify_mcp_tool_slot(ro, &json!({ "package": "com.example.app" })),
                Some(SlotMode::ReadOnlyShared),
                "{ro} must classify as ReadOnlyShared"
            );
            assert_eq!(
                classify_mcp_tool_slot(ro, &json!({ "exclusive": true })),
                Some(SlotMode::ExclusiveDevice),
                "{ro} with exclusive=true must escalate to ExclusiveDevice"
            );
        }

        // 4. Interactive/UI tools isolate onto VirtualDisplay when package/app_id is present,
        //    and fail closed to ExclusiveDevice without package or with display_id=0 / exclusive=true.
        for vd in [
            "mobile_snapshot",
            "mobile_tap",
            "mobile_type",
            "mobile_swipe",
            "mobile_key",
            "mobile_screenshot",
            "mobile_audit",
            "mobile_batch",
            "mobile_launch",
            "mobile_wait",
            "mobile_wait_for",
            "mobile_assert",
            "mobile_virtual_display",
            "mobile_flutter",
            "mobile_flutter_tree",
            "mobile_talkback",
            "mobile_record",
            "mobile_record_video",
        ] {
            assert_eq!(
                classify_mcp_tool_slot(vd, &json!({ "package": "com.example.alpha" })),
                Some(SlotMode::VirtualDisplay {
                    package: "com.example.alpha".to_string()
                }),
                "{vd} with package must classify as VirtualDisplay"
            );
            assert_eq!(
                classify_mcp_tool_slot(vd, &json!({ "app_id": "com.example.beta" })),
                Some(SlotMode::VirtualDisplay {
                    package: "com.example.beta".to_string()
                }),
                "{vd} with app_id must classify as VirtualDisplay"
            );
            assert_eq!(
                classify_mcp_tool_slot(vd, &json!({})),
                Some(SlotMode::ExclusiveDevice),
                "{vd} without package must fail closed to ExclusiveDevice"
            );
            assert_eq!(
                classify_mcp_tool_slot(
                    vd,
                    &json!({ "package": "com.example.alpha", "display_id": 0 })
                ),
                Some(SlotMode::ExclusiveDevice),
                "{vd} with display_id=0 must classify as ExclusiveDevice"
            );
            assert_eq!(
                classify_mcp_tool_slot(
                    vd,
                    &json!({ "package": "com.example.alpha", "exclusive": true })
                ),
                Some(SlotMode::ExclusiveDevice),
                "{vd} with exclusive=true must classify as ExclusiveDevice"
            );
        }
    }

    #[tokio::test]
    async fn mcp_mobile_clearinghouse_end_to_end_with_unix_broker() {
        use papz_mobile_core::{random_bytes_32, sha256_hex};
        use papz_mobile_proto::{start_broker_server, BrokerServerOptions};

        let dir = std::env::temp_dir().join(format!(
            "papz-mcp-ch-e2e-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start temp unix broker");

        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).expect("session"),
        ));
        let broker_state = Arc::new(Mutex::new(McpBrokerState {
            sticky_lease: None,
            tabs: HashMap::new(),
            last_serial: None,
            endpoint_override: Some(BrokerEndpoint::Unix(sock.clone())),
        }));
        let caps = McpCapabilities::parse("core,device").unwrap();

        // 1. status (empty broker)
        let status0_req = json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "status" }
            }
        });
        let status0_res = handle_raw_frame_with_broker(
            &status0_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("status0 reply")
        .result
        .expect("status0 result");
        assert_eq!(status0_res["isError"], false);
        let status0_ai = status0_res["content"][0]["text"].as_str().unwrap();
        assert!(status0_ai.contains("clearinghouse"));
        assert!(status0_ai.contains("active=0"));
        let status0_json: Value =
            serde_json::from_str(status0_res["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(status0_json["total_active_leases"], 0);

        // 2. claim sticky VirtualDisplay lease
        let claim_req = json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": {
                    "action": "claim",
                    "device_serial": "emu-test-1",
                    "package": "com.example.demo",
                    "ttl_secs": 60,
                    "wait_secs": 5,
                    "priority": "high",
                    "label": "mcp-e2e"
                }
            }
        });
        let claim_res = handle_raw_frame_with_broker(
            &claim_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("claim reply")
        .result
        .expect("claim result");
        assert_eq!(claim_res["isError"], false);
        let claim_ai = claim_res["content"][0]["text"].as_str().unwrap();
        assert!(claim_ai.contains("dev=emu-test-1"));
        assert!(claim_ai.contains("mode=vd:com.example.demo"));
        let claim_json: Value =
            serde_json::from_str(claim_res["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(claim_json["ok"], true);
        assert_eq!(claim_json["sticky"], true);
        let lease_id = claim_json["lease"]["lease_id"].as_str().unwrap().to_string();
        assert!(broker_state.lock().await.sticky_lease.is_some());

        // 3. status filtered by device_serial shows the active lease
        let status1_req = json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "status", "device_serial": "emu-test-1" }
            }
        });
        let status1_res = handle_raw_frame_with_broker(
            &status1_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("status1 reply")
        .result
        .expect("status1 result");
        assert_eq!(status1_res["isError"], false);
        assert!(status1_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains(&lease_id));
        let status1_json: Value =
            serde_json::from_str(status1_res["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(status1_json["total_active_leases"], 1);

        // 4. heartbeat sticky lease (without passing lease_id) and extend TTL to 90s
        let hb_req = json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "heartbeat", "ttl_secs": 90 }
            }
        });
        let hb_res = handle_raw_frame_with_broker(
            &hb_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("heartbeat reply")
        .result
        .expect("heartbeat result");
        assert_eq!(hb_res["isError"], false);
        assert!(hb_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ttl=90s"));
        let hb_json: Value =
            serde_json::from_str(hb_res["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(hb_json["lease"]["lease_id"], lease_id);
        assert_eq!(hb_json["lease"]["ttl_secs"], 90);

        // 5. release sticky lease cleanly
        let rel_req = json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "release" }
            }
        });
        let rel_res = handle_raw_frame_with_broker(
            &rel_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("release reply")
        .result
        .expect("release result");
        assert_eq!(rel_res["isError"], false);
        let rel_json: Value =
            serde_json::from_str(rel_res["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(rel_json["ok"], true);
        assert_eq!(rel_json["lease"]["lease_id"], lease_id);
        assert!(broker_state.lock().await.sticky_lease.is_none());

        // 6. claim + force_release by explicit lease_id, then claim + shutdown cleanup
        let claim2_req = json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": {
                    "action": "claim",
                    "device_serial": "emu-test-1",
                    "exclusive": true
                }
            }
        });
        let claim2_res = handle_raw_frame_with_broker(
            &claim2_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("claim2 reply")
        .result
        .expect("claim2 result");
        let claim2_json: Value =
            serde_json::from_str(claim2_res["content"][1]["text"].as_str().unwrap()).unwrap();
        let lease2_id = claim2_json["lease"]["lease_id"].as_str().unwrap().to_string();

        let force_req = json!({
            "jsonrpc": "2.0",
            "id": 106,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "force_release", "lease_id": lease2_id }
            }
        });
        let force_res = handle_raw_frame_with_broker(
            &force_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("force_release reply")
        .result
        .expect("force_release result");
        assert_eq!(force_res["isError"], false);

        // Claim a 3rd sticky lease and verify release_sticky_lease (server EOF/SIGINT cleanup) drops it.
        let claim3_req = json!({
            "jsonrpc": "2.0",
            "id": 107,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": {
                    "action": "claim",
                    "device_serial": "emu-test-1",
                    "read_only": true
                }
            }
        });
        let claim3_res = handle_raw_frame_with_broker(
            &claim3_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("claim3 reply")
        .result
        .expect("claim3 result");
        assert_eq!(claim3_res["isError"], false);
        assert!(broker_state.lock().await.sticky_lease.is_some());

        release_sticky_lease(&broker_state).await;
        assert!(broker_state.lock().await.sticky_lease.is_none());

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        let final_snap = client.status(None).await.expect("final status");
        assert_eq!(final_snap.total_active_leases, 0);

        handle.shutdown().await.expect("shutdown temp broker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_transparent_auto_checkin_external_sticky_and_release_on_error() {
        use papz_mobile_core::{random_bytes_32, sha256_hex};
        use papz_mobile_proto::{start_broker_server, BrokerServerOptions};

        let dir = std::env::temp_dir().join(format!(
            "papz-mcp-ch-auto-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start temp unix broker");

        // Point ADB at an unreachable port so device tool fails quickly without touching real devices.
        let mut cfg = MobileConfig::default();
        cfg.adb.port = 1;
        cfg.adb.connect_timeout_ms = 100;
        cfg.clearinghouse.wait_timeout_secs = 2;

        let sess = Arc::new(Mutex::new(MobileSession::new(cfg, None).expect("session")));
        let broker_state = Arc::new(Mutex::new(McpBrokerState {
            sticky_lease: None,
            tabs: HashMap::new(),
            last_serial: None,
            endpoint_override: Some(BrokerEndpoint::Unix(sock.clone())),
        }));
        let caps = McpCapabilities::parse("core,device").unwrap();
        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));

        // 1. Invalid explicit lease_id fails fast at Clearing House heartbeat before tool runs.
        let bad_lease_req = json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "mobile_info",
                "arguments": { "serial": "emu-auto-1", "lease_id": "lease_nonexistent" }
            }
        });
        let bad_lease_res = handle_raw_frame_with_broker(
            &bad_lease_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("bad lease reply")
        .result
        .expect("bad lease result");
        assert_eq!(bad_lease_res["isError"], true);
        assert!(bad_lease_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Clearing House heartbeat failed"));

        // 2. Per-call auto-check-in acquires a lease and releases it cleanly even when the tool errors.
        let auto_req = json!({
            "jsonrpc": "2.0",
            "id": 202,
            "method": "tools/call",
            "params": {
                "name": "mobile_info",
                "arguments": { "serial": "emu-auto-1" }
            }
        });
        let auto_res = handle_raw_frame_with_broker(
            &auto_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("auto reply")
        .result
        .expect("auto result");
        assert_eq!(auto_res["isError"], true);
        let snap_after_err = client.status(Some("emu-auto-1")).await.expect("status");
        assert_eq!(
            snap_after_err.total_active_leases, 0,
            "per-call lease must be released even when device tool errors"
        );

        // 3. Sticky lease reuse: claim sticky lease, run device tool on same serial, sticky stays alive.
        let claim_req = json!({
            "jsonrpc": "2.0",
            "id": 203,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": {
                    "action": "claim",
                    "device_serial": "emu-auto-1",
                    "exclusive": true
                }
            }
        });
        let claim_res = handle_raw_frame_with_broker(
            &claim_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("claim reply")
        .result
        .expect("claim result");
        assert_eq!(claim_res["isError"], false);

        // Calling mobile_info on the same serial reuses the sticky Exclusive lease instead of
        // deadlocking behind it, and leaves the sticky lease active afterward.
        let reuse_res = handle_raw_frame_with_broker(
            &auto_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("reuse reply")
        .result
        .expect("reuse result");
        assert_eq!(reuse_res["isError"], true);
        assert!(
            !reuse_res["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("timed out"),
            "sticky lease must be reused instead of queueing behind itself"
        );
        let snap_sticky = client.status(Some("emu-auto-1")).await.expect("status");
        assert_eq!(snap_sticky.total_active_leases, 1);

        release_sticky_lease(&broker_state).await;
        handle.shutdown().await.expect("shutdown temp broker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_batch_lane_classifier_preserves_safety_invariants() {
        // Distinct named tabs get distinct Tab lanes.
        assert_eq!(
            classify_parallel_batch_lane(0, "mobile_snapshot", &json!({ "tab": "alpha" })),
            Some(BatchLane::Tab("alpha".to_string()))
        );
        assert_eq!(
            classify_parallel_batch_lane(1, "mobile_tap", &json!({ "tab_id": "beta", "x": 10, "y": 20 })),
            Some(BatchLane::Tab("beta".to_string()))
        );
        // Same tab shares the exact same Tab lane (serialized in order).
        assert_eq!(
            classify_parallel_batch_lane(2, "mobile_type", &json!({ "tab": "alpha", "text": "hi" })),
            Some(BatchLane::Tab("alpha".to_string()))
        );
        // Exclusive global device mutations remain barriers even if `tab` is specified.
        assert_eq!(
            classify_parallel_batch_lane(3, "mobile_install", &json!({ "tab": "alpha", "apk_path": "a.apk" })),
            None
        );
        assert_eq!(
            classify_parallel_batch_lane(4, "mobile_clearinghouse", &json!({ "action": "status" })),
            None
        );
        // Unbound Display 0 mutations are barriers; unbound ReadOnlyShared/offline ops are parallelizable.
        assert_eq!(
            classify_parallel_batch_lane(5, "mobile_tap", &json!({ "x": 10, "y": 20 })),
            None
        );
        assert_eq!(
            classify_parallel_batch_lane(6, "mobile_tap", &json!({ "tab": "main", "x": 10, "y": 20 })),
            None
        );
        assert_eq!(
            classify_parallel_batch_lane(7, "mobile_logs", &json!({})),
            Some(BatchLane::ReadOnly(7))
        );
        assert_eq!(
            classify_parallel_batch_lane(8, "mobile_devices", &json!({})),
            Some(BatchLane::ReadOnly(8))
        );
    }

    #[tokio::test]
    async fn mcp_multi_tab_lifecycle_and_parallel_batch_execution() {
        use papz_mobile_core::{random_bytes_32, sha256_hex};
        use papz_mobile_proto::{start_broker_server, BrokerServerOptions};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = std::env::temp_dir().join(format!(
            "papz-mcp-tabs-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start temp unix broker");

        // Minimal loopback mock ADB server that handles `host:devices-l` with a short delay
        // so concurrent JoinSet execution across tabs can be observed cleanly.
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock adb");
        let adb_addr = listener.local_addr().expect("adb local addr");
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let in_flight_srv = Arc::clone(&in_flight);
        let max_in_flight_srv = Arc::clone(&max_in_flight);
        let mock_adb = tokio::spawn(async move {
            let body = "emu-tabs-1         device usb:1-1 model:Pixel_9\n";
            let resp = format!("OKAY{:04x}{body}", body.len());
            while let Ok((mut sock, _)) = listener.accept().await {
                let in_f = Arc::clone(&in_flight_srv);
                let max_f = Arc::clone(&max_in_flight_srv);
                let resp_owned = resp.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let req_len = usize::from_str_radix(
                        std::str::from_utf8(&len_buf).unwrap_or("0"),
                        16,
                    )
                    .unwrap_or(0);
                    let mut payload = vec![0u8; req_len];
                    if sock.read_exact(&mut payload).await.is_err() {
                        return;
                    }
                    let cur = in_f.fetch_add(1, Ordering::SeqCst) + 1;
                    max_f.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    let _ = sock.write_all(resp_owned.as_bytes()).await;
                    in_f.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        let mut cfg = MobileConfig::default();
        cfg.adb.host = adb_addr.ip().to_string();
        cfg.adb.port = adb_addr.port();
        cfg.adb.connect_timeout_ms = 500;
        cfg.clearinghouse.wait_timeout_secs = 5;

        let sess = Arc::new(Mutex::new(MobileSession::new(cfg, None).expect("session")));
        let broker_state = Arc::new(Mutex::new(McpBrokerState {
            sticky_lease: None,
            tabs: HashMap::new(),
            last_serial: None,
            endpoint_override: Some(BrokerEndpoint::Unix(sock.clone())),
        }));
        let caps = McpCapabilities::parse("core,device").unwrap();

        // 1. Open two concurrent named VirtualDisplay tabs on the SAME device ("alpha" & "beta").
        for (req_id, tab, pkg, did) in [
            (301, "alpha", "com.example.alpha", 11u32),
            (302, "beta", "com.example.beta", 12u32),
        ] {
            let open_req = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": "mobile_clearinghouse",
                    "arguments": {
                        "action": "tab_open",
                        "tab_name": tab,
                        "device_serial": "emu-tabs-1",
                        "package": pkg,
                        "display_id": did,
                        "launch": false
                    }
                }
            });
            let open_res = handle_raw_frame_with_broker(
                &open_req.to_string(),
                &sess,
                &broker_state,
                McpMode::Standard,
                caps,
            )
            .await
            .expect("tab_open reply")
            .result
            .expect("tab_open result");
            assert_eq!(open_res["isError"], false, "tab_open {tab} failed: {open_res}");
            let body: Value =
                serde_json::from_str(open_res["content"][1]["text"].as_str().unwrap()).unwrap();
            assert_eq!(body["tab_name"], tab);
            assert_eq!(body["display_id"], did);
            assert_eq!(body["width"], 720);
            assert_eq!(body["height"], 1600);
            assert_eq!(body["dpi"], 320);
        }
        assert_eq!(broker_state.lock().await.tabs.len(), 2);

        // 2. tab_list reports both tabs with bound_in_mcp = true.
        let list_req = json!({
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "tab_list", "device_serial": "emu-tabs-1" }
            }
        });
        let list_res = handle_raw_frame_with_broker(
            &list_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("tab_list reply")
        .result
        .expect("tab_list result");
        assert_eq!(list_res["isError"], false);
        let list_json: Value =
            serde_json::from_str(list_res["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(list_json["count"], 2);
        let tabs_arr = list_json["tabs"].as_array().unwrap();
        assert!(tabs_arr.iter().all(|t| t["bound_in_mcp"] == true));

        // 3. mobile_run_batch(parallel: true) fans out steps across distinct tabs concurrently
        //    and returns outputs in exact original step order.
        let batch_req = json!({
            "jsonrpc": "2.0",
            "id": 304,
            "method": "tools/call",
            "params": {
                "name": "mobile_run_batch",
                "arguments": {
                    "parallel": true,
                    "steps": [
                        { "tool": "mobile_devices", "tab": "alpha", "args": {} },
                        { "tool": "mobile_devices", "tab": "beta", "args": {} }
                    ]
                }
            }
        });
        let batch_res = handle_raw_frame_with_broker(
            &batch_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Code,
            caps,
        )
        .await
        .expect("parallel batch reply")
        .result
        .expect("parallel batch result");
        assert_eq!(batch_res["isError"], false, "parallel batch failed: {batch_res}");
        let content = batch_res["content"].as_array().unwrap();
        let headers: Vec<&str> = content
            .iter()
            .filter_map(|c| c["text"].as_str())
            .filter(|t| t.starts_with("--- step "))
            .collect();
        assert_eq!(
            headers,
            vec![
                "--- step 1 (mobile_devices) ---",
                "--- step 2 (mobile_devices) ---"
            ]
        );
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "parallel batch across distinct tabs must execute concurrently via JoinSet (observed max_in_flight={})",
            max_in_flight.load(Ordering::SeqCst)
        );

        // 4. Close tab "alpha" explicitly; verify "beta" remains active on broker.
        let close_req = json!({
            "jsonrpc": "2.0",
            "id": 305,
            "method": "tools/call",
            "params": {
                "name": "mobile_clearinghouse",
                "arguments": { "action": "tab_close", "tab_name": "alpha" }
            }
        });
        let close_res = handle_raw_frame_with_broker(
            &close_req.to_string(),
            &sess,
            &broker_state,
            McpMode::Standard,
            caps,
        )
        .await
        .expect("tab_close reply")
        .result
        .expect("tab_close result");
        assert_eq!(close_res["isError"], false);
        assert_eq!(broker_state.lock().await.tabs.len(), 1);
        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        assert_eq!(client.list_tabs(None).await.expect("list_tabs").len(), 1);

        // 5. Server shutdown cleanup destroys/releases remaining open tab "beta".
        cleanup_broker_state(&sess, &broker_state).await;
        assert!(broker_state.lock().await.tabs.is_empty());
        assert_eq!(client.list_tabs(None).await.expect("list_tabs after cleanup").len(), 0);
        assert_eq!(client.status(None).await.expect("status").total_active_leases, 0);

        mock_adb.abort();
        handle.shutdown().await.expect("shutdown temp broker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mcp_initialize_instructions_and_tool_annotations_cover_all_tools() {
        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).unwrap(),
        ));

        // 1. Verify MCP `initialize` emits concise server `instructions`.
        let init = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":401,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::default(),
        )
        .await
        .expect("init reply")
        .result
        .expect("init result");
        let instructions = init["instructions"]
            .as_str()
            .expect("initialize must include server instructions");
        assert!(instructions.contains("mobile_devices"));
        assert!(instructions.contains("mobile_snapshot"));
        assert!(instructions.contains("mobile_run_batch"));
        assert!(instructions.contains("delay_ms"));
        assert!(instructions.contains("return_snapshot_at_end"));
        assert!(instructions.contains("--ios-runner"));
        assert!(instructions.contains("PAPZ_USBMUXD_ADDR"));

        // 2. Verify EVERY tool in both `all` standard mode and `code` mode emits MCP 2025-03-26 annotations.
        for (mode, caps, expected_count) in [
            (McpMode::Standard, McpCapabilities::all(), 47usize),
            (McpMode::Code, McpCapabilities::default(), 2usize),
        ] {
            let list = handle_raw_frame(
                r#"{"jsonrpc":"2.0","id":402,"method":"tools/list"}"#,
                &sess,
                mode,
                caps,
            )
            .await
            .expect("tools/list reply")
            .result
            .expect("tools/list result");
            let tools = list["tools"].as_array().expect("tools array");
            assert_eq!(tools.len(), expected_count);
            for tool in tools {
                let name = tool["name"].as_str().expect("tool name");
                let ann = tool
                    .get("annotations")
                    .and_then(Value::as_object)
                    .unwrap_or_else(|| panic!("tool {name} missing annotations"));
                for key in [
                    "readOnlyHint",
                    "destructiveHint",
                    "idempotentHint",
                    "openWorldHint",
                ] {
                    assert!(
                        ann.get(key).and_then(Value::as_bool).is_some(),
                        "tool {name} missing boolean annotation {key}"
                    );
                }
            }
        }

        // Spot-check specific annotations for read-only vs mutating/destructive tools.
        let code_list = list_tools(McpMode::Code, McpCapabilities::default());
        let search_tool = code_list
            .iter()
            .find(|t| t["name"] == "mobile_api_search")
            .unwrap();
        assert_eq!(search_tool["annotations"]["readOnlyHint"], true);
        assert_eq!(search_tool["annotations"]["destructiveHint"], false);
        assert_eq!(search_tool["annotations"]["idempotentHint"], true);

        let batch_tool = code_list
            .iter()
            .find(|t| t["name"] == "mobile_run_batch")
            .unwrap();
        assert_eq!(batch_tool["annotations"]["readOnlyHint"], false);
        assert_eq!(batch_tool["annotations"]["destructiveHint"], true);

        let core_list = list_tools(McpMode::Standard, McpCapabilities::default());
        let snap_tool = core_list
            .iter()
            .find(|t| t["name"] == "mobile_snapshot")
            .unwrap();
        assert_eq!(snap_tool["annotations"]["readOnlyHint"], true);
        assert_eq!(snap_tool["annotations"]["destructiveHint"], false);

        let stop_tool = core_list
            .iter()
            .find(|t| t["name"] == "mobile_stop")
            .unwrap();
        assert_eq!(stop_tool["annotations"]["readOnlyHint"], false);
        assert_eq!(stop_tool["annotations"]["destructiveHint"], true);
    }

    #[tokio::test]
    async fn mcp_api_search_exposes_mobile_run_batch_delay_and_snapshot_options() {
        let sess = Arc::new(Mutex::new(
            MobileSession::new(MobileConfig::default(), None).unwrap(),
        ));
        let reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":403,"method":"tools/call","params":{"name":"mobile_api_search","arguments":{"query":"return_snapshot_at_end"}}}"#,
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("api search reply")
        .result
        .expect("api search result");
        assert_eq!(reply["isError"], false);
        let text = reply["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("mobile_run_batch"));
        assert!(text.contains("delay_ms"));
        assert!(text.contains("return_snapshot_at_end"));
    }

    #[tokio::test]
    async fn mcp_empty_devices_returns_actionable_hints() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Start a mock ADB server returning 0 devices so list_all_devices succeeds with an empty list.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock empty adb");
        let adb_addr = listener.local_addr().unwrap();
        let mock_adb = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 4];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = usize::from_str_radix(
                        std::str::from_utf8(&len_buf).unwrap_or("0"),
                        16,
                    )
                    .unwrap_or(0);
                    let mut cmd = vec![0u8; len];
                    if sock.read_exact(&mut cmd).await.is_err() {
                        return;
                    }
                    let _ = sock.write_all(b"OKAY0000").await;
                    let _ = sock.flush().await;
                });
            }
        });

        let mut cfg = MobileConfig::default();
        cfg.adb.host = adb_addr.ip().to_string();
        cfg.adb.port = adb_addr.port();
        cfg.clearinghouse.enabled = false;
        let sess = Arc::new(Mutex::new(MobileSession::new(cfg, None).unwrap()));

        let reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":404,"method":"tools/call","params":{"name":"mobile_devices","arguments":{}}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::default(),
        )
        .await
        .expect("mobile_devices reply")
        .result
        .expect("mobile_devices result");
        assert_eq!(reply["isError"], false);
        let parsed: Value =
            serde_json::from_str(reply["content"][0]["text"].as_str().unwrap()).unwrap();
        // If no physical iOS device or macOS simulator is attached on this test host, hints MUST be emitted.
        if parsed.is_object() {
            assert_eq!(parsed["devices"].as_array().unwrap().len(), 0);
            let hint = parsed["hint"].as_str().expect("empty devices hint");
            assert!(hint.contains("USB Debugging"));
            assert!(hint.contains("PAPZ_USBMUXD_ADDR=127.0.0.1:27015"));
            assert!(hint.contains("--ios-runner"));
            assert!(hint.contains("xcrun simctl boot"));
            assert_eq!(parsed["next_steps"].as_array().unwrap().len(), 4);
        }

        mock_adb.abort();
    }

    #[tokio::test]
    async fn mcp_run_batch_delay_ms_and_return_snapshot_at_end_on_mock_ios_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ios runner for batch test");
        let addr = listener.local_addr().unwrap();
        let tap_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tap_count_srv = Arc::clone(&tap_count);
        let typed_text = Arc::new(std::sync::Mutex::new(String::new()));
        let typed_text_srv = Arc::clone(&typed_text);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let tap_c = Arc::clone(&tap_count_srv);
                let typed = Arc::clone(&typed_text_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let header_str = String::from_utf8_lossy(&buf[..header_end]);
                    let first_line = header_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let content_len: usize = header_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + 4 + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body_bytes =
                        &buf[header_end + 4..buf.len().min(header_end + 4 + content_len)];
                    let body_str = String::from_utf8_lossy(body_bytes);
                    let path = target.split('?').next().unwrap_or(&target);

                    let resp_body = match (method.as_str(), path) {
                        ("GET", "/health") => json!({
                            "ok": true,
                            "service": "papz-ios-runner",
                            "version": "0.2.0",
                            "bundle_id": "com.apple.mobilesafari",
                            "os_version": "17.7.11",
                            "device_model": "iPad7,5",
                            "screen_width": 768,
                            "screen_height": 1024,
                            "scale_factor": 2.0
                        })
                        .to_string(),
                        ("GET", "/snapshot") => {
                            let taps = tap_c.load(std::sync::atomic::Ordering::SeqCst);
                            let cur_text = typed.lock().unwrap().clone();
                            json!({
                                "bundle_id": "com.apple.mobilesafari",
                                "screen_width": 768,
                                "screen_height": 1024,
                                "scale_factor": 2.0,
                                "root": {
                                    "element_type": "XCUIElementTypeApplication",
                                    "frame": { "x": 0, "y": 0, "width": 768, "height": 1024 },
                                    "children": [
                                        {
                                            "element_type": "XCUIElementTypeButton",
                                            "identifier": "go_btn",
                                            "label": format!("Go (taps={taps})"),
                                            "enabled": true,
                                            "hittable": true,
                                            "frame": { "x": 20, "y": 40, "width": 100, "height": 44 },
                                            "children": []
                                        },
                                        {
                                            "element_type": "XCUIElementTypeTextField",
                                            "identifier": "search_box",
                                            "label": if cur_text.is_empty() { "Search".to_string() } else { cur_text },
                                            "enabled": true,
                                            "hittable": true,
                                            "frame": { "x": 20, "y": 100, "width": 300, "height": 44 },
                                            "children": []
                                        }
                                    ]
                                }
                            })
                            .to_string()
                        }
                        ("POST", "/tap") => {
                            tap_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            r#"{"ok":true}"#.to_string()
                        }
                        ("POST", "/type") => {
                            if let Ok(v) = serde_json::from_str::<Value>(&body_str) {
                                if let Some(t) = v.get("text").and_then(Value::as_str) {
                                    *typed.lock().unwrap() = t.to_string();
                                }
                            }
                            r#"{"ok":true}"#.to_string()
                        }
                        _ => r#"{"ok":true}"#.to_string(),
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let mut cfg = MobileConfig::default();
        cfg.ios.runner_addr = Some(addr.to_string());
        cfg.clearinghouse.enabled = false;
        let mut raw_sess = MobileSession::new(cfg, None).expect("session");
        raw_sess.set_broker_managed(true);
        let sess = Arc::new(Mutex::new(raw_sess));

        let batch_req = json!({
            "jsonrpc": "2.0",
            "id": 405,
            "method": "tools/call",
            "params": {
                "name": "mobile_run_batch",
                "arguments": {
                    "delay_ms": 15,
                    "return_snapshot_at_end": true,
                    "steps": [
                        { "tool": "mobile_snapshot", "args": {} },
                        { "tool": "mobile_tap", "args": { "ref": "e1" }, "delay_ms": 20 },
                        { "tool": "delay", "delay_ms": 15 },
                        { "tool": "mobile_type", "args": { "ref": "e2", "text": "hello ios batch" } }
                    ]
                }
            }
        });

        let t0 = std::time::Instant::now();
        let reply = handle_raw_frame(
            &batch_req.to_string(),
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("batch reply")
        .result
        .expect("batch result");
        let elapsed = t0.elapsed();

        assert_eq!(reply["isError"], false, "batch failed: {reply}");
        assert!(
            elapsed >= Duration::from_millis(30),
            "expected batch delays to elapse >= 30ms, got {elapsed:?}"
        );

        let all_text: String = reply["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all_text.contains("--- step 1 (mobile_snapshot) ---"));
        assert!(all_text.contains("--- step 2 (mobile_tap) ---"));
        assert!(all_text.contains("--- step 3 (delay) ---"));
        assert!(all_text.contains("slept 15ms"));
        assert!(all_text.contains("--- step 4 (mobile_type) ---"));
        assert!(all_text.contains("--- end snapshot (mobile_snapshot) ---"));
        // Step 2 taps e1 (1) and step 4 taps e2 to focus before typing (2).
        assert!(
            all_text.contains("Go (taps=2)"),
            "expected end snapshot to reflect 2 taps, got:\n{all_text}"
        );
        assert!(all_text.contains("hello ios batch"));

        // Excessive delay_ms (> 30000ms) must be rejected upfront.
        let bad_delay = json!({
            "jsonrpc": "2.0",
            "id": 406,
            "method": "tools/call",
            "params": {
                "name": "mobile_run_batch",
                "arguments": {
                    "delay_ms": 60000,
                    "steps": [{ "tool": "delay", "delay_ms": 10 }]
                }
            }
        });
        let bad_reply = handle_raw_frame(
            &bad_delay.to_string(),
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("bad delay reply")
        .result
        .expect("bad delay result");
        assert_eq!(bad_reply["isError"], true);

        server.abort();

        // When return_snapshot_at_end fails (runner stopped), completed step outputs must be preserved.
        let partial_req = json!({
            "jsonrpc": "2.0",
            "id": 407,
            "method": "tools/call",
            "params": {
                "name": "mobile_run_batch",
                "arguments": {
                    "return_snapshot_at_end": true,
                    "steps": [{ "tool": "delay", "delay_ms": 5 }]
                }
            }
        });
        let partial_reply = handle_raw_frame(
            &partial_req.to_string(),
            &sess,
            McpMode::Code,
            McpCapabilities::default(),
        )
        .await
        .expect("partial reply")
        .result
        .expect("partial result");
        assert_eq!(partial_reply["isError"], false);
        let partial_text: String = partial_reply["content"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|c| c["text"].as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(partial_text.contains("slept 5ms"));
        assert!(partial_text.contains("Warning: return_snapshot_at_end failed:"));
    }

    #[tokio::test]
    async fn mcp_ios_direct_runner_tool_dispatch_parity_and_android_only_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Build a valid 384x512 PNG for mock /screenshot (2.0x Retina for 192x256 pt screen).
        let mut png_bytes = Vec::new();
        {
            let img = image::RgbaImage::from_pixel(384, 512, image::Rgba([28, 32, 40, 255]));
            let dyn_img = image::DynamicImage::ImageRgba8(img);
            dyn_img
                .write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png)
                .expect("encode mock iOS png");
        }
        let png_arc = Arc::new(png_bytes);
        let clip_state = Arc::new(std::sync::Mutex::new(String::new()));
        let launched_apps = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ios parity server");
        let addr = listener.local_addr().unwrap();

        let png_srv = Arc::clone(&png_arc);
        let clip_srv = Arc::clone(&clip_state);
        let apps_srv = Arc::clone(&launched_apps);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let png = Arc::clone(&png_srv);
                let clip = Arc::clone(&clip_srv);
                let apps = Arc::clone(&apps_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                    };
                    let header_str = String::from_utf8_lossy(&buf[..header_end]);
                    let first_line = header_str.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let content_len: usize = header_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + 4 + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body_str = String::from_utf8_lossy(
                        &buf[header_end + 4..buf.len().min(header_end + 4 + content_len)],
                    );
                    let path = target.split('?').next().unwrap_or(&target);

                    let (ctype, body): (&str, Vec<u8>) = match (method.as_str(), path) {
                        ("GET", "/health") => (
                            "application/json",
                            json!({
                                "ok": true,
                                "service": "papz-ios-runner",
                                "version": "0.2.1",
                                "bundle_id": "com.example.demo",
                                "os_version": "18.2",
                                "device_model": "iPhone15,2",
                                "screen_width": 192,
                                "screen_height": 256,
                                "scale_factor": 2.0
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        ("GET", "/snapshot") => (
                            "application/json",
                            json!({
                                "bundle_id": "com.example.demo",
                                "screen_width": 192,
                                "screen_height": 256,
                                "scale_factor": 2.0,
                                "root": {
                                    "element_type": "XCUIElementTypeApplication",
                                    "frame": { "x": 0, "y": 0, "width": 192, "height": 256 },
                                    "children": [
                                        {
                                            "element_type": "XCUIElementTypeButton",
                                            "identifier": "login_btn",
                                            "label": "Sign In",
                                            "enabled": true,
                                            "hittable": true,
                                            "frame": { "x": 16, "y": 32, "width": 120, "height": 50 },
                                            "children": []
                                        },
                                        {
                                            "element_type": "XCUIElementTypeTextField",
                                            "identifier": "email_field",
                                            "label": "Email",
                                            "enabled": true,
                                            "hittable": true,
                                            "frame": { "x": 16, "y": 96, "width": 160, "height": 48 },
                                            "children": []
                                        }
                                    ]
                                }
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        ("GET", "/screenshot") => ("image/png", (*png).clone()),
                        ("GET", "/clipboard") => {
                            let val = clip.lock().unwrap().clone();
                            ("application/json", json!({ "text": val }).to_string().into_bytes())
                        }
                        ("POST", "/clipboard") => {
                            if let Ok(v) = serde_json::from_str::<Value>(&body_str) {
                                if let Some(t) = v.get("text").and_then(Value::as_str) {
                                    *clip.lock().unwrap() = t.to_string();
                                }
                            }
                            ("application/json", b"{\"ok\":true}".to_vec())
                        }
                        ("POST", "/app/launch") => {
                            if let Ok(v) = serde_json::from_str::<Value>(&body_str) {
                                if let Some(b) = v.get("bundle_id").and_then(Value::as_str) {
                                    apps.lock().unwrap().push(b.to_string());
                                }
                            }
                            ("application/json", b"{\"ok\":true}".to_vec())
                        }
                        ("GET", "/telemetry") => (
                            "application/json",
                            json!({
                                "package": "com.example.demo",
                                "janky_frame_pct": 1.5,
                                "p50_ms": 8.1,
                                "p95_ms": 14.2,
                                "total_pss_kb": 65536,
                                "recent_crashes": 0
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        _ => ("application/json", b"{\"ok\":true}".to_vec()),
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let mut cfg = MobileConfig::default();
        cfg.ios.runner_addr = Some(addr.to_string());
        cfg.clearinghouse.enabled = false;
        let mut raw_sess = MobileSession::new(cfg, None).expect("session");
        raw_sess.set_broker_managed(true);
        let sess = Arc::new(Mutex::new(raw_sess));

        async fn call_tool(
            sess: &Arc<Mutex<MobileSession>>,
            id: i64,
            name: &str,
            arguments: Value,
        ) -> Value {
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            });
            handle_raw_frame(
                &req.to_string(),
                sess,
                McpMode::Standard,
                McpCapabilities::all(),
            )
            .await
            .expect("rpc reply")
            .result
            .expect("rpc result")
        }

        // Snapshot, Screenshot, Annotate, Tap, Swipe, Type, Key, Launch, Stop.
        let snap = call_tool(&sess, 501, "mobile_snapshot", json!({})).await;
        assert_eq!(snap["isError"], false, "snapshot: {snap}");
        assert!(snap["content"][0]["text"].as_str().unwrap().contains("Sign In"));

        let shot = call_tool(&sess, 502, "mobile_screenshot", json!({ "format": "png" })).await;
        assert_eq!(shot["isError"], false, "screenshot: {shot}");
        assert_eq!(shot["content"].as_array().unwrap().len(), 2);

        let ann = call_tool(&sess, 503, "mobile_annotate", json!({ "format": "png" })).await;
        assert_eq!(ann["isError"], false, "annotate: {ann}");
        assert!(ann["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("2 marks"));

        let tap = call_tool(
            &sess,
            504,
            "mobile_tap",
            json!({ "ref": "e1", "return_snapshot": true }),
        )
        .await;
        assert_eq!(tap["isError"], false, "tap: {tap}");

        let swipe = call_tool(&sess, 505, "mobile_swipe", json!({ "direction": "up" })).await;
        assert_eq!(swipe["isError"], false, "swipe: {swipe}");

        let typed = call_tool(
            &sess,
            506,
            "mobile_type",
            json!({ "ref": "e2", "text": "qa@example.com", "clear": true, "submit": true }),
        )
        .await;
        assert_eq!(typed["isError"], false, "type: {typed}");

        let key = call_tool(&sess, 507, "mobile_key", json!({ "key": "home" })).await;
        assert_eq!(key["isError"], false, "key: {key}");

        // Clipboard + Orientation via mobile_device_ctl.
        let clip_set = call_tool(
            &sess,
            508,
            "mobile_device_ctl",
            json!({ "action": "clipboard_set", "text": "ios-clip-ok" }),
        )
        .await;
        assert_eq!(clip_set["isError"], false, "clipboard_set: {clip_set}");
        let clip_get = call_tool(
            &sess,
            509,
            "mobile_device_ctl",
            json!({ "action": "clipboard_get" }),
        )
        .await;
        assert_eq!(clip_get["isError"], false, "clipboard_get: {clip_get}");
        assert_eq!(clip_get["content"][0]["text"], "ios-clip-ok");

        let orient = call_tool(
            &sess,
            510,
            "mobile_device_ctl",
            json!({ "action": "orientation", "orientation": "landscape" }),
        )
        .await;
        assert_eq!(orient["isError"], false, "orientation: {orient}");

        // Launch, Stop, Audit, and Performance/Telemetry parity on iOS.
        let launch = call_tool(
            &sess,
            511,
            "mobile_launch",
            json!({ "package": "com.example.demo" }),
        )
        .await;
        assert_eq!(launch["isError"], false, "launch: {launch}");
        assert!(launched_apps
            .lock()
            .unwrap()
            .iter()
            .any(|b| b == "com.example.demo"));

        let audit = call_tool(&sess, 512, "mobile_audit", json!({})).await;
        assert_eq!(audit["isError"], false, "audit: {audit}");

        let jank = call_tool(&sess, 513, "mobile_perf_jank", json!({})).await;
        assert_eq!(jank["isError"], false, "perf_jank: {jank}");
        let jank_val: Value =
            serde_json::from_str(jank["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(jank_val["package"], "com.example.demo");
        assert_eq!(jank_val["janky_pct"], 1.5);

        let mem = call_tool(&sess, 514, "mobile_perf_meminfo", json!({})).await;
        assert_eq!(mem["isError"], false, "perf_meminfo: {mem}");
        let mem_val: Value =
            serde_json::from_str(mem["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(mem_val["total_pss_kb"], 65536);

        let startup = call_tool(
            &sess,
            515,
            "mobile_perf_startup",
            json!({ "package": "com.example.demo", "cold": true }),
        )
        .await;
        assert_eq!(startup["isError"], false, "perf_startup: {startup}");
        let startup_val: Value =
            serde_json::from_str(startup["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(startup_val["launch_state"], "cold");

        let ios_tel = call_tool(
            &sess,
            516,
            "mobile_ios_control",
            json!({ "action": "runner_telemetry" }),
        )
        .await;
        assert_eq!(ios_tel["isError"], false, "runner_telemetry: {ios_tel}");
        let tel_val: Value =
            serde_json::from_str(ios_tel["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(tel_val["total_pss_kb"], 65536);

        let ios_status = call_tool(
            &sess,
            517,
            "mobile_ios_control",
            json!({ "action": "runner_status" }),
        )
        .await;
        assert_eq!(ios_status["isError"], false, "runner_status: {ios_status}");

        // Android-only actions on iOS must surface clear iOS-aware error messages.
        let logcat_err = call_tool(&sess, 518, "mobile_logcat", json!({})).await;
        assert_eq!(logcat_err["isError"], true);
        let logcat_msg = logcat_err["content"][0]["text"].as_str().unwrap();
        assert!(logcat_msg.contains("Android-only") && logcat_msg.contains("iOS"));

        let app_list_direct_err = call_tool(
            &sess,
            519,
            "mobile_device_ctl",
            json!({ "action": "app_list" }),
        )
        .await;
        assert_eq!(app_list_direct_err["isError"], true);
        assert!(app_list_direct_err["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ios apps"));

        server.abort();
    }

    #[tokio::test]
    async fn ios_control_sign_check_and_webviews_preserve_tool_count_invariants() {
        // 1. Exact MCP tool count invariants remain unchanged (20 core, 8 device, 47 all, 2 code).
        assert_eq!(tool_defs_for_caps(McpCapabilities::default()).len(), 20);
        let device_tools = tool_defs_for_caps(McpCapabilities::parse("device").unwrap());
        assert_eq!(device_tools.len(), 8);
        assert_eq!(tool_defs_for_caps(McpCapabilities::all()).len(), 47);

        let ios_ctl = device_tools
            .iter()
            .find(|t| t["name"] == "mobile_ios_control")
            .expect("mobile_ios_control schema");
        let actions: Vec<&str> = ios_ctl["inputSchema"]["properties"]["action"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(actions.contains(&"webviews"));
        assert!(actions.contains(&"sign_check"));
        assert!(ios_ctl["inputSchema"]["properties"]["ipa_path"].is_object());
        assert!(ios_ctl["inputSchema"]["properties"]["profile_path"].is_object());

        // 2. sign_check is a local offline inspection and bypasses Clearing House leases,
        //    while webviews is read-only (ReadOnlyShared).
        assert_eq!(
            classify_mcp_tool_slot("mobile_ios_control", &json!({ "action": "sign_check" })),
            None
        );
        assert_eq!(
            classify_mcp_tool_slot("mobile_ios_control", &json!({ "action": "webviews" })),
            Some(SlotMode::ReadOnlyShared)
        );

        let mut cfg = MobileConfig::default();
        cfg.clearinghouse.enabled = false;
        let sess = Arc::new(Mutex::new(
            MobileSession::new(cfg, None).expect("session"),
        ));

        // 3. Host-only mobile_ios_control(action="sign_check") succeeds cleanly.
        let host_reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":701,"method":"tools/call","params":{"name":"mobile_ios_control","arguments":{"action":"sign_check"}}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::all(),
        )
        .await
        .expect("sign_check host reply");
        let host_res = host_reply.result.expect("sign_check result");
        assert_eq!(host_res["isError"], false);
        let host_json: Value =
            serde_json::from_str(host_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(host_json["ok"], true);
        assert_eq!(host_json["guidance"]["profile_health"], "unknown");
        assert!(host_json["tools"]["host_os"].is_string());

        // 4. Synthetic .mobileprovision check via mobile_ios_control(action="sign_check").
        let profile_path = std::env::temp_dir().join(format!(
            "papz-mcp-sign-check-{}.mobileprovision",
            std::process::id()
        ));
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>AppIDName</key><string>MCP Test Runner</string>
  <key>TeamIdentifier</key><array><string>MCPTEAM123</string></array>
  <key>CreationDate</key><date>2036-06-01T00:00:00Z</date>
  <key>ExpirationDate</key><date>2036-06-08T00:00:00Z</date>
</dict>
</plist>"#;
        std::fs::write(&profile_path, xml.as_bytes()).expect("write synthetic profile");

        let prof_req = json!({
            "jsonrpc": "2.0",
            "id": 702,
            "method": "tools/call",
            "params": {
                "name": "mobile_ios_control",
                "arguments": {
                    "action": "sign_check",
                    "profile_path": profile_path.to_string_lossy()
                }
            }
        });
        let prof_reply = handle_raw_frame(
            &prof_req.to_string(),
            &sess,
            McpMode::Standard,
            McpCapabilities::all(),
        )
        .await
        .expect("sign_check profile reply");
        let prof_res = prof_reply.result.expect("sign_check profile result");
        assert_eq!(prof_res["isError"], false);
        let prof_json: Value =
            serde_json::from_str(prof_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(prof_json["ok"], true);
        assert_eq!(prof_json["profile"]["team_identifier"], "MCPTEAM123");
        assert_eq!(prof_json["guidance"]["profile_health"], "valid");
        let _ = std::fs::remove_file(&profile_path);

        // 5. Without idevice-host, action=webviews surfaces a clean feature-required error.
        #[cfg(not(feature = "idevice-host"))]
        {
            let wv_reply = handle_raw_frame(
                r#"{"jsonrpc":"2.0","id":703,"method":"tools/call","params":{"name":"mobile_ios_control","arguments":{"action":"webviews"}}}"#,
                &sess,
                McpMode::Standard,
                McpCapabilities::all(),
            )
            .await
            .expect("webviews reply");
            let wv_res = wv_reply.result.expect("webviews result");
            assert_eq!(wv_res["isError"], true);
            assert!(wv_res["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("idevice-host"));
        }
    }

    #[tokio::test]
    async fn companion_mcp_lease_actions_bypass_broker_and_list_cleanly() {
        assert_eq!(
            classify_mcp_tool_slot("mobile_companion", &json!({ "action": "leases" })),
            None
        );
        assert_eq!(
            classify_mcp_tool_slot(
                "mobile_companion",
                &json!({ "action": "revoke_lease", "lease_id": "missing" })
            ),
            None
        );

        let sess = Arc::new(Mutex::new(
            MobileSession::new(papz_mobile_core::MobileConfig::default(), None).unwrap(),
        ));
        let list_reply = handle_raw_frame(
            r#"{"jsonrpc":"2.0","id":801,"method":"tools/call","params":{"name":"mobile_companion","arguments":{"action":"leases"}}}"#,
            &sess,
            McpMode::Standard,
            McpCapabilities::default(),
        )
        .await
        .expect("leases reply");
        let list_res = list_reply.result.expect("leases result");
        assert_eq!(list_res["isError"], false);
        let parsed: Value =
            serde_json::from_str(list_res["content"][0]["text"].as_str().unwrap()).unwrap();
        assert!(parsed["leases"].is_array());
    }
}
