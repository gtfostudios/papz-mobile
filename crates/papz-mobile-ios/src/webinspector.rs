//! Pure-Rust Apple WebKit Web Inspector (`com.apple.webinspector`) client and local CDP bridge.
//!
//! # Architecture
//! 1. **WIR Wire Codec (always compiled)**: 4-byte big-endian length-prefixed plist frames with
//!    `WIRPartialMessageKey` / `WIRFinalMessageKey` chunk splitting (> 8 KiB) and reassembly, plus
//!    binary (`bplist00`) <-> XML plist interop when `--features idevice-host` is enabled.
//! 2. **Typed RPC & DTO Layer (always compiled)**: Builders and parsers for all Apple Web Inspector
//!    Relay (`_rpc_*`) selectors, application/page registries, and Chrome DevTools Protocol
//!    `/json/list` & `/json/version` formatters.
//! 3. **iOS 13+ Target Multiplexing & CDP Translation (always compiled)**: Wraps/unwraps WebKit's
//!    `Target.sendMessageToTarget` / `Target.dispatchMessageFromTarget` envelopes and translates
//!    core CDP commands (`Runtime.evaluate`, `Page.navigate`, `Page.reload`, `DOM.getDocument`)
//!    while passing through raw WebKit Inspector JSON-RPC untouched.
//! 4. **Live USB Transport & Local CDP Bridge**: Connects to `com.apple.webinspector` over
//!    `usbmuxd` + Lockdown (`--features idevice-host`) and serves a local loopback HTTP + WebSocket
//!    bridge (`/json/version`, `/json/list`, `/devtools/page/<app_id>/<page_id>`).

use crate::error::IosError;
use crate::host::HostProviderConfig;
use crate::plist::PlistValue;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Mutex, Notify, RwLock};
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tokio_tungstenite::tungstenite::Message as WsMessage;

/// Apple Lockdown service name for WebKit Remote Web Inspector.
pub const WEBINSPECTOR_SERVICE_NAME: &str = "com.apple.webinspector";
/// Standard WIR chunk boundary (8 KiB) for `WIRPartialMessageKey` / `WIRFinalMessageKey`.
pub const WIR_DEFAULT_CHUNK_SIZE: usize = 8192;
/// Safety upper bound for a single WIR length-prefixed frame (16 MiB).
pub const MAX_WIR_FRAME_LEN: usize = 16 * 1024 * 1024;
/// Safety upper bound for reassembled WIR payload bytes across chunks (32 MiB).
pub const MAX_WIR_REASSEMBLED_LEN: usize = 32 * 1024 * 1024;
/// Safety cap on incoming HTTP upgrade/JSON request headers on the local CDP bridge (16 KiB).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Plist dictionary key wrapping non-final chunks of a multi-part WIR message.
pub const WIR_PARTIAL_MESSAGE_KEY: &str = "WIRPartialMessageKey";
/// Plist dictionary key wrapping the final (or sole) chunk of a WIR message.
pub const WIR_FINAL_MESSAGE_KEY: &str = "WIRFinalMessageKey";

/// WIR RPC selector: announce host connection UUID to `webinspectord`.
pub const WIR_RPC_REPORT_IDENTIFIER: &str = "_rpc_reportIdentifier:";
/// WIR RPC selector: device reports all currently inspectable applications.
pub const WIR_RPC_REPORT_CONNECTED_APP_LIST: &str = "_rpc_reportConnectedApplicationList:";
/// WIR RPC selector: host requests the inspectable page listing for one application.
pub const WIR_RPC_FORWARD_GET_LISTING: &str = "_rpc_forwardGetListing:";
/// WIR RPC selector: device sends the page listing for one application.
pub const WIR_RPC_APPLICATION_SENT_LISTING: &str = "_rpc_applicationSentListing:";
/// WIR RPC selector: host attaches a Web Inspector socket to a specific app + page.
pub const WIR_RPC_FORWARD_SOCKET_SETUP: &str = "_rpc_forwardSocketSetup:";
/// WIR RPC selector: host forwards an Inspector JSON-RPC payload to an attached page.
pub const WIR_RPC_FORWARD_SOCKET_DATA: &str = "_rpc_forwardSocketData:";
/// WIR RPC selector: device forwards an Inspector JSON-RPC response/event to a host sender.
pub const WIR_RPC_APPLICATION_SENT_DATA: &str = "_rpc_applicationSentData:";
/// WIR RPC selector: device notifies that an inspectable application connected.
pub const WIR_RPC_APPLICATION_CONNECTED: &str = "_rpc_applicationConnected:";
/// WIR RPC selector: device notifies that an inspectable application's state changed.
pub const WIR_RPC_APPLICATION_UPDATED: &str = "_rpc_applicationUpdated:";
/// WIR RPC selector: device notifies that an inspectable application disconnected.
pub const WIR_RPC_APPLICATION_DISCONNECTED: &str = "_rpc_applicationDisconnected:";

/// Actionable operator hint included when no inspectable WebKit targets respond before timeout.
pub const WEBINSPECTOR_ENABLE_HINT: &str = "No inspectable WebKit apps or pages responded before timeout. \
Ensure the iOS device is unlocked, enable Settings -> Safari -> Advanced -> Web Inspector, \
and keep Mobile Safari or a debuggable WKWebView app open in the foreground.";

// ---------------------------------------------------------------------------
// 1. Typed DTOs & CDP Formatters
// ---------------------------------------------------------------------------

/// Metadata for an inspectable iOS application reported by `com.apple.webinspector`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebInspectorApp {
    pub app_id: String,
    pub bundle_id: String,
    pub name: String,
    pub is_active: bool,
    pub is_ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_app_id: Option<String>,
}

/// WebKit Remote Inspector page/context classification (`WIRTypeKey`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebInspectorPageType {
    /// Legacy WebView / UIWebView / pre-iOS 13 Web context (`WIRTypeWeb`).
    Web,
    /// Modern iOS 13+ Safari / WKWebView multiplexed page (`WIRTypeWebPage`).
    WebPage,
    /// Standalone `JSContext` (`WIRTypeJavaScript`).
    JavaScript,
    /// Service Worker context (`WIRTypeServiceWorker`).
    ServiceWorker,
    /// Apple TVML / ITML context (`WIRTypeITML`).
    Itml,
    /// Unrecognized or future Apple `WIRType*` value.
    Other(String),
}

impl WebInspectorPageType {
    /// Parses an Apple `WIRTypeKey` wire string into a [`WebInspectorPageType`].
    #[must_use]
    pub fn from_wir_type(raw: &str) -> Self {
        match raw.trim() {
            "WIRTypeWeb" => Self::Web,
            "WIRTypeWebPage" => Self::WebPage,
            "WIRTypeJavaScript" => Self::JavaScript,
            "WIRTypeServiceWorker" => Self::ServiceWorker,
            "WIRTypeITML" => Self::Itml,
            other => Self::Other(other.to_string()),
        }
    }

    /// Returns the Apple `WIRTypeKey` wire string for this page type.
    #[must_use]
    pub fn as_wir_type(&self) -> &str {
        match self {
            Self::Web => "WIRTypeWeb",
            Self::WebPage => "WIRTypeWebPage",
            Self::JavaScript => "WIRTypeJavaScript",
            Self::ServiceWorker => "WIRTypeServiceWorker",
            Self::Itml => "WIRTypeITML",
            Self::Other(raw) => raw.as_str(),
        }
    }

    /// Returns the closest Chrome DevTools Protocol `/json/list` `"type"` string.
    #[must_use]
    pub const fn as_cdp_type(&self) -> &'static str {
        match self {
            Self::Web | Self::WebPage => "page",
            Self::ServiceWorker => "service_worker",
            Self::JavaScript | Self::Itml | Self::Other(_) => "other",
        }
    }

    /// Returns `true` for page types that use iOS 13+ `Target.sendMessageToTarget` /
    /// `Target.dispatchMessageFromTarget` multiplexing (`WIRTypeWebPage`).
    #[must_use]
    pub const fn uses_target_multiplexing(&self) -> bool {
        matches!(self, Self::WebPage)
    }
}

/// Inspectable page or JavaScript context inside an iOS application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebInspectorPage {
    pub app_id: String,
    pub page_id: u64,
    pub title: String,
    pub url: String,
    pub page_type: WebInspectorPageType,
}

/// Combined application + page target descriptor ready for Chrome DevTools Protocol bridging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebInspectorTarget {
    pub app: WebInspectorApp,
    pub page: WebInspectorPage,
}

impl WebInspectorTarget {
    /// Stable composite target identifier (`<app_id>/<page_id>`).
    #[must_use]
    pub fn target_id(&self) -> String {
        format!("{}/{}", self.page.app_id, self.page.page_id)
    }

    /// Local CDP bridge WebSocket path (`/devtools/page/<app_id>/<page_id>`).
    #[must_use]
    pub fn devtools_ws_path(&self) -> String {
        format!(
            "/devtools/page/{}/{}",
            percent_encode_path_segment(&self.page.app_id),
            self.page.page_id
        )
    }

    /// Formats this target as a Chrome DevTools Protocol `/json/list` entry object pointing at
    /// `ws://<bridge_host>/devtools/page/<app_id>/<page_id>`.
    #[must_use]
    pub fn to_cdp_json_list_entry(&self, bridge_host: &str) -> Value {
        let ws_path = self.devtools_ws_path();
        let ws_url = format!("ws://{bridge_host}{ws_path}");
        let description = if self.app.bundle_id.is_empty() {
            self.app.name.clone()
        } else if self.app.name.is_empty() {
            self.app.bundle_id.clone()
        } else {
            format!("{} ({})", self.app.name, self.app.bundle_id)
        };

        json!({
            "id": self.target_id(),
            "title": self.page.title,
            "type": self.page.page_type.as_cdp_type(),
            "url": self.page.url,
            "description": description,
            "webSocketDebuggerUrl": ws_url,
            "devtoolsFrontendUrl": "",
            "appId": self.page.app_id,
            "pageId": self.page.page_id,
            "bundleId": self.app.bundle_id,
            "appName": self.app.name,
            "wirType": self.page.page_type.as_wir_type(),
        })
    }
}

/// Formats a slice of [`WebInspectorTarget`] items as a Chrome DevTools Protocol `/json/list` JSON
/// array.
#[must_use]
pub fn format_cdp_json_list(targets: &[WebInspectorTarget], bridge_host: &str) -> Value {
    Value::Array(
        targets
            .iter()
            .map(|t| t.to_cdp_json_list_entry(bridge_host))
            .collect(),
    )
}

/// Formats a Chrome DevTools Protocol `/json/version` response payload for the local bridge.
#[must_use]
pub fn format_cdp_json_version(bridge_host: &str, udid: Option<&str>) -> Value {
    let mut obj = JsonMap::new();
    obj.insert(
        "Browser".to_string(),
        Value::String(format!("iOS-WebKit-Bridge/{}", env!("CARGO_PKG_VERSION"))),
    );
    obj.insert("Protocol-Version".to_string(), Value::String("1.3".to_string()));
    obj.insert(
        "User-Agent".to_string(),
        Value::String("papz-mobile-ios WebInspector CDP Bridge".to_string()),
    );
    obj.insert(
        "WebKit-Version".to_string(),
        Value::String("Apple-WebInspector-Relay".to_string()),
    );
    obj.insert(
        "Bridge-Host".to_string(),
        Value::String(bridge_host.to_string()),
    );
    if let Some(device_udid) = udid {
        obj.insert(
            "iOS-UDID".to_string(),
            Value::String(device_udid.to_string()),
        );
    }
    Value::Object(obj)
}

// ---------------------------------------------------------------------------
// 2. Pure-Rust WIR Frame Codec & Chunk Reassembly
// ---------------------------------------------------------------------------

/// Encodes raw plist payload bytes into a 4-byte big-endian length-prefixed WIR frame.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `payload` is empty or exceeds [`MAX_WIR_FRAME_LEN`].
pub fn encode_wir_frame_bytes(payload: &[u8]) -> Result<Vec<u8>, IosError> {
    if payload.is_empty() || payload.len() > MAX_WIR_FRAME_LEN {
        return Err(IosError::Protocol(format!(
            "invalid WIR frame payload length {} (allowed 1..={MAX_WIR_FRAME_LEN})",
            payload.len()
        )));
    }
    let len = payload.len() as u32;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes one 4-byte big-endian length-prefixed WIR frame from `bytes`, returning
/// `(payload_slice, remaining_bytes)`.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `bytes` is truncated or declares an invalid frame length.
pub fn decode_wir_frame_bytes(bytes: &[u8]) -> Result<(&[u8], &[u8]), IosError> {
    if bytes.len() < 4 {
        return Err(IosError::Protocol(format!(
            "truncated WIR frame header: expected 4 bytes, got {}",
            bytes.len()
        )));
    }
    let frame_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if frame_len == 0 || frame_len > MAX_WIR_FRAME_LEN {
        return Err(IosError::Protocol(format!(
            "invalid WIR frame length {frame_len} (allowed 1..={MAX_WIR_FRAME_LEN})"
        )));
    }
    let total = 4usize
        .checked_add(frame_len)
        .ok_or_else(|| IosError::Protocol("WIR frame length overflow".to_string()))?;
    if bytes.len() < total {
        return Err(IosError::Protocol(format!(
            "truncated WIR frame payload: expected {frame_len} bytes, got {}",
            bytes.len() - 4
        )));
    }
    Ok((&bytes[4..total], &bytes[total..]))
}

/// Splits serialized inner plist payload bytes into WIR chunk dictionaries
/// (`WIRPartialMessageKey` for intermediate chunks, `WIRFinalMessageKey` for the final chunk).
///
/// Payloads `<= max_chunk_size` produce a single `WIRFinalMessageKey` dictionary (matching iOS
/// 11+ `webinspectord` framing). Passing `max_chunk_size == 0` defaults to
/// [`WIR_DEFAULT_CHUNK_SIZE`] (8 KiB).
#[must_use]
pub fn split_wir_payload_chunks(payload: &[u8], max_chunk_size: usize) -> Vec<PlistValue> {
    let chunk_size = if max_chunk_size == 0 {
        WIR_DEFAULT_CHUNK_SIZE
    } else {
        max_chunk_size
    };

    if payload.len() <= chunk_size {
        let mut dict = BTreeMap::new();
        dict.insert(
            WIR_FINAL_MESSAGE_KEY.to_string(),
            PlistValue::Data(payload.to_vec()),
        );
        return vec![PlistValue::Dict(dict)];
    }

    let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
    let last_idx = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(idx, slice)| {
            let key = if idx == last_idx {
                WIR_FINAL_MESSAGE_KEY
            } else {
                WIR_PARTIAL_MESSAGE_KEY
            };
            let mut dict = BTreeMap::new();
            dict.insert(key.to_string(), PlistValue::Data(slice.to_vec()));
            PlistValue::Dict(dict)
        })
        .collect()
}

/// Outcome of feeding one decoded WIR outer plist frame into [`WirChunkReassembler`].
#[derive(Debug, Clone, PartialEq)]
pub enum WirReassembledPayload {
    /// Intermediate `WIRPartialMessageKey` chunk buffered; awaiting more chunks.
    Pending,
    /// `WIRFinalMessageKey` completed reassembly of the serialized inner plist bytes.
    CompleteBytes(Vec<u8>),
    /// Frame was an unchunked WIR RPC dictionary (`__selector` / `__argument` directly).
    DirectPlist(PlistValue),
}

/// Stateful reassembler for `WIRPartialMessageKey` / `WIRFinalMessageKey` chunked WIR frames.
#[derive(Debug, Clone)]
pub struct WirChunkReassembler {
    buffer: Vec<u8>,
    max_len: usize,
}

impl Default for WirChunkReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl WirChunkReassembler {
    /// Creates a new reassembler capped at [`MAX_WIR_REASSEMBLED_LEN`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            max_len: MAX_WIR_REASSEMBLED_LEN,
        }
    }

    /// Creates a reassembler with an explicit maximum reassembled payload byte cap.
    #[must_use]
    pub fn with_max_len(max_len: usize) -> Self {
        Self {
            buffer: Vec::new(),
            max_len,
        }
    }

    /// Returns the number of buffered partial bytes currently awaiting `WIRFinalMessageKey`.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buffer.len()
    }

    /// Clears any buffered partial chunks.
    pub fn reset(&mut self) {
        self.buffer.clear();
    }

    /// Feeds one decoded outer WIR plist frame into the reassembler.
    ///
    /// # Errors
    /// Returns [`IosError::Protocol`] if the reassembled payload exceeds `max_len`, if a chunk key
    /// carries non-`Data` bytes, or if an unchunked frame interrupts an active partial sequence.
    pub fn push_frame(&mut self, frame: PlistValue) -> Result<WirReassembledPayload, IosError> {
        if let Some(partial_val) = frame.get(WIR_PARTIAL_MESSAGE_KEY) {
            let chunk = partial_val.as_data().ok_or_else(|| {
                IosError::Protocol("WIRPartialMessageKey must contain <data> bytes".to_string())
            })?;
            self.append_checked(chunk)?;
            return Ok(WirReassembledPayload::Pending);
        }

        if let Some(final_val) = frame.get(WIR_FINAL_MESSAGE_KEY) {
            let chunk = final_val.as_data().ok_or_else(|| {
                IosError::Protocol("WIRFinalMessageKey must contain <data> bytes".to_string())
            })?;
            self.append_checked(chunk)?;
            let complete = std::mem::take(&mut self.buffer);
            return Ok(WirReassembledPayload::CompleteBytes(complete));
        }

        if !self.buffer.is_empty() {
            self.buffer.clear();
            return Err(IosError::Protocol(
                "received unchunked WIR frame while partial WIR chunk sequence was incomplete"
                    .to_string(),
            ));
        }

        Ok(WirReassembledPayload::DirectPlist(frame))
    }

    /// Convenience helper that pushes a frame and decodes the completed inner plist automatically.
    ///
    /// # Errors
    /// Returns [`IosError::Protocol`] or [`IosError::Plist`] on invalid framing or plist bytes.
    pub fn push_and_decode(&mut self, frame: PlistValue) -> Result<Option<PlistValue>, IosError> {
        match self.push_frame(frame)? {
            WirReassembledPayload::Pending => Ok(None),
            WirReassembledPayload::CompleteBytes(bytes) => {
                decode_wir_plist_bytes(&bytes).map(Some)
            }
            WirReassembledPayload::DirectPlist(plist) => Ok(Some(plist)),
        }
    }

    fn append_checked(&mut self, chunk: &[u8]) -> Result<(), IosError> {
        let next_len = self.buffer.len().checked_add(chunk.len()).ok_or_else(|| {
            IosError::Protocol("WIR reassembled message length overflow".to_string())
        })?;
        if next_len > self.max_len {
            self.buffer.clear();
            return Err(IosError::Protocol(format!(
                "WIR reassembled message size {next_len} exceeds limit {}",
                self.max_len
            )));
        }
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }
}

/// Decodes raw WIR plist payload bytes (auto-detecting XML plist and, with `--features idevice-host`,
/// Apple `bplist00` binary plists).
///
/// # Errors
/// Returns [`IosError::Plist`] if the payload is malformed or requires `idevice-host` for binary
/// plist decoding.
pub fn decode_wir_plist_bytes(bytes: &[u8]) -> Result<PlistValue, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let value = ::plist::Value::from_reader(std::io::Cursor::new(bytes))
            .map_err(|e| IosError::Plist(format!("failed to decode WIR plist: {e}")))?;
        apple_plist_to_crate_plist(value)
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        if bytes.starts_with(b"bplist") {
            return Err(IosError::Plist(
                "binary plist (bplist00) decoding requires `--features idevice-host`".to_string(),
            ));
        }
        PlistValue::from_xml_bytes(bytes)
    }
}

/// Encodes a [`PlistValue`] to either XML plist bytes (`binary == false`) or Apple `bplist00`
/// binary plist bytes (`binary == true`, requires `--features idevice-host`).
///
/// # Errors
/// Returns [`IosError::Unsupported`] if `binary == true` without `--features idevice-host`, or
/// [`IosError::Plist`] on binary encoding failure.
pub fn encode_wir_plist_bytes(plist: &PlistValue, binary: bool) -> Result<Vec<u8>, IosError> {
    if !binary {
        return Ok(plist.to_xml_bytes());
    }
    #[cfg(feature = "idevice-host")]
    {
        let apple_val = crate_plist_to_apple_plist(plist);
        let mut out = Vec::new();
        apple_val
            .to_writer_binary(&mut out)
            .map_err(|e| IosError::Plist(format!("failed to encode WIR binary plist: {e}")))?;
        Ok(out)
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        Err(IosError::idevice_host_disabled(
            "WIR binary plist serialization",
        ))
    }
}

/// Serializes an inner WIR RPC plist into one or more 4-byte BE length-prefixed wire frames
/// wrapped with `WIRPartialMessageKey` / `WIRFinalMessageKey` chunks.
///
/// # Errors
/// Returns [`IosError::Plist`], [`IosError::Protocol`], or [`IosError::Unsupported`].
pub fn encode_wir_chunked_frames(
    inner_plist: &PlistValue,
    max_chunk_size: usize,
    binary: bool,
) -> Result<Vec<Vec<u8>>, IosError> {
    let inner_bytes = encode_wir_plist_bytes(inner_plist, binary)?;
    let chunk_plists = split_wir_payload_chunks(&inner_bytes, max_chunk_size);
    let mut frames = Vec::with_capacity(chunk_plists.len());
    for chunk_plist in &chunk_plists {
        let chunk_bytes = encode_wir_plist_bytes(chunk_plist, binary)?;
        frames.push(encode_wir_frame_bytes(&chunk_bytes)?);
    }
    Ok(frames)
}

/// Writes one raw 4-byte big-endian length-prefixed WIR frame to an async stream.
pub async fn write_wir_raw_frame<S>(
    stream: &mut S,
    payload: &[u8],
    io_timeout: Duration,
) -> Result<(), IosError>
where
    S: AsyncWrite + Unpin,
{
    let frame = encode_wir_frame_bytes(payload)?;
    timeout(io_timeout, stream.write_all(&frame))
        .await
        .map_err(|_| IosError::Timeout("webinspector frame write timed out".to_string()))??;
    timeout(io_timeout, stream.flush())
        .await
        .map_err(|_| IosError::Timeout("webinspector frame flush timed out".to_string()))??;
    Ok(())
}

/// Reads one raw 4-byte big-endian length-prefixed WIR frame payload from an async stream.
pub async fn read_wir_raw_frame<S>(
    stream: &mut S,
    io_timeout: Duration,
) -> Result<Vec<u8>, IosError>
where
    S: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 4];
    timeout(io_timeout, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| IosError::Timeout("webinspector frame header read timed out".to_string()))??;
    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_WIR_FRAME_LEN {
        return Err(IosError::Protocol(format!(
            "invalid webinspector frame length: {frame_len}"
        )));
    }
    let mut payload = vec![0u8; frame_len];
    timeout(io_timeout, stream.read_exact(&mut payload))
        .await
        .map_err(|_| IosError::Timeout("webinspector frame body read timed out".to_string()))??;
    Ok(payload)
}

/// Writes one chunked WIR RPC message to `stream` (automatically splitting payloads > 8 KiB).
pub async fn write_wir_rpc<S>(
    stream: &mut S,
    msg: &WirRpcMessage,
    binary: bool,
    io_timeout: Duration,
) -> Result<(), IosError>
where
    S: AsyncWrite + Unpin,
{
    let plist = msg.to_plist();
    let frames = encode_wir_chunked_frames(&plist, WIR_DEFAULT_CHUNK_SIZE, binary)?;
    for frame in frames {
        timeout(io_timeout, stream.write_all(&frame))
            .await
            .map_err(|_| IosError::Timeout("webinspector RPC write timed out".to_string()))??;
    }
    timeout(io_timeout, stream.flush())
        .await
        .map_err(|_| IosError::Timeout("webinspector RPC flush timed out".to_string()))??;
    Ok(())
}

/// Reads and reassembles frames from `stream` until a complete [`WirRpcMessage`] arrives.
pub async fn read_wir_rpc<S>(
    stream: &mut S,
    reassembler: &mut WirChunkReassembler,
    io_timeout: Duration,
) -> Result<WirRpcMessage, IosError>
where
    S: AsyncRead + Unpin,
{
    let deadline = Instant::now() + io_timeout;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| IosError::Timeout("webinspector RPC read timed out".to_string()))?;
        let raw_payload = read_wir_raw_frame(stream, remaining).await?;
        let outer_plist = decode_wir_plist_bytes(&raw_payload)?;
        if let Some(inner_plist) = reassembler.push_and_decode(outer_plist)? {
            return parse_wir_rpc_message(&inner_plist);
        }
    }
}

#[cfg(feature = "idevice-host")]
fn crate_plist_to_apple_plist(val: &PlistValue) -> ::plist::Value {
    match val {
        PlistValue::Dict(map) => {
            let mut d = ::plist::Dictionary::new();
            for (k, v) in map {
                d.insert(k.clone(), crate_plist_to_apple_plist(v));
            }
            ::plist::Value::Dictionary(d)
        }
        PlistValue::Array(items) => {
            ::plist::Value::Array(items.iter().map(crate_plist_to_apple_plist).collect())
        }
        PlistValue::String(s) => ::plist::Value::String(s.clone()),
        PlistValue::Integer(n) => ::plist::Value::Integer((*n).into()),
        PlistValue::Real(r) => ::plist::Value::Real(*r),
        PlistValue::Bool(b) => ::plist::Value::Boolean(*b),
        PlistValue::Data(bytes) => ::plist::Value::Data(bytes.clone()),
    }
}

#[cfg(feature = "idevice-host")]
fn apple_plist_to_crate_plist(val: ::plist::Value) -> Result<PlistValue, IosError> {
    match val {
        ::plist::Value::Dictionary(dict) => {
            let mut out = BTreeMap::new();
            for (k, v) in dict {
                out.insert(k, apple_plist_to_crate_plist(v)?);
            }
            Ok(PlistValue::Dict(out))
        }
        ::plist::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(apple_plist_to_crate_plist(item)?);
            }
            Ok(PlistValue::Array(out))
        }
        ::plist::Value::String(s) => Ok(PlistValue::String(s)),
        ::plist::Value::Integer(i) => {
            if let Some(s) = i.as_signed() {
                Ok(PlistValue::Integer(s))
            } else if let Some(u) = i.as_unsigned() {
                Ok(PlistValue::Integer(i64::try_from(u).unwrap_or(i64::MAX)))
            } else {
                Err(IosError::Plist("invalid plist integer value".to_string()))
            }
        }
        ::plist::Value::Real(r) => Ok(PlistValue::Real(r)),
        ::plist::Value::Boolean(b) => Ok(PlistValue::Bool(b)),
        ::plist::Value::Data(d) => Ok(PlistValue::Data(d)),
        ::plist::Value::Date(dt) => Ok(PlistValue::String(dt.to_xml_format())),
        ::plist::Value::Uid(uid) => Ok(PlistValue::Integer(
            i64::try_from(uid.get()).unwrap_or(i64::MAX),
        )),
        _ => Err(IosError::Plist("unsupported apple plist variant".to_string())),
    }
}

// ---------------------------------------------------------------------------
// 3. WIR RPC Builders & Parsers
// ---------------------------------------------------------------------------

/// Typed Apple Web Inspector Relay (`com.apple.webinspector`) RPC message.
#[derive(Debug, Clone, PartialEq)]
pub enum WirRpcMessage {
    ReportIdentifier {
        connection_id: String,
    },
    ReportConnectedApplicationList {
        apps: Vec<WebInspectorApp>,
    },
    ForwardGetListing {
        connection_id: String,
        app_id: String,
    },
    ApplicationSentListing {
        app_id: String,
        pages: Vec<WebInspectorPage>,
    },
    ForwardSocketSetup {
        connection_id: String,
        app_id: String,
        page_id: u64,
        sender_id: String,
        automatically_pause: bool,
    },
    ForwardSocketData {
        connection_id: String,
        app_id: String,
        page_id: u64,
        sender_id: String,
        data: Vec<u8>,
    },
    ApplicationSentData {
        app_id: String,
        destination_id: String,
        data: Vec<u8>,
    },
    ApplicationConnected(WebInspectorApp),
    ApplicationUpdated(WebInspectorApp),
    ApplicationDisconnected {
        app_id: String,
        app: Option<WebInspectorApp>,
    },
    Unknown {
        selector: String,
        argument: BTreeMap<String, PlistValue>,
    },
}

impl WirRpcMessage {
    /// Serializes this RPC message into the Apple `__selector` / `__argument` plist dictionary.
    #[must_use]
    pub fn to_plist(&self) -> PlistValue {
        match self {
            Self::ReportIdentifier { connection_id } => build_rpc_report_identifier(connection_id),
            Self::ReportConnectedApplicationList { apps } => {
                let mut app_dict = BTreeMap::new();
                for app in apps {
                    app_dict.insert(app.app_id.clone(), encode_app_plist(app));
                }
                let mut arg = BTreeMap::new();
                arg.insert(
                    "WIRApplicationDictionaryKey".to_string(),
                    PlistValue::Dict(app_dict),
                );
                wrap_rpc_plist(WIR_RPC_REPORT_CONNECTED_APP_LIST, arg)
            }
            Self::ForwardGetListing {
                connection_id,
                app_id,
            } => build_rpc_forward_get_listing(connection_id, app_id),
            Self::ApplicationSentListing { app_id, pages } => {
                let mut listing = BTreeMap::new();
                for page in pages {
                    let mut entry = BTreeMap::new();
                    entry.insert(
                        "WIRPageIdentifierKey".to_string(),
                        PlistValue::Integer(page.page_id as i64),
                    );
                    entry.insert(
                        "WIRTitleKey".to_string(),
                        PlistValue::String(page.title.clone()),
                    );
                    entry.insert(
                        "WIRURLKey".to_string(),
                        PlistValue::String(page.url.clone()),
                    );
                    entry.insert(
                        "WIRTypeKey".to_string(),
                        PlistValue::String(page.page_type.as_wir_type().to_string()),
                    );
                    listing.insert(page.page_id.to_string(), PlistValue::Dict(entry));
                }
                let mut arg = BTreeMap::new();
                arg.insert(
                    "WIRApplicationIdentifierKey".to_string(),
                    PlistValue::String(app_id.clone()),
                );
                arg.insert("WIRListingKey".to_string(), PlistValue::Dict(listing));
                wrap_rpc_plist(WIR_RPC_APPLICATION_SENT_LISTING, arg)
            }
            Self::ForwardSocketSetup {
                connection_id,
                app_id,
                page_id,
                sender_id,
                automatically_pause,
            } => build_rpc_forward_socket_setup(
                connection_id,
                app_id,
                *page_id,
                sender_id,
                *automatically_pause,
            ),
            Self::ForwardSocketData {
                connection_id,
                app_id,
                page_id,
                sender_id,
                data,
            } => build_rpc_forward_socket_data(connection_id, app_id, *page_id, sender_id, data),
            Self::ApplicationSentData {
                app_id,
                destination_id,
                data,
            } => {
                let mut arg = BTreeMap::new();
                arg.insert(
                    "WIRApplicationIdentifierKey".to_string(),
                    PlistValue::String(app_id.clone()),
                );
                arg.insert(
                    "WIRDestinationKey".to_string(),
                    PlistValue::String(destination_id.clone()),
                );
                arg.insert("WIRMessageDataKey".to_string(), PlistValue::Data(data.clone()));
                wrap_rpc_plist(WIR_RPC_APPLICATION_SENT_DATA, arg)
            }
            Self::ApplicationConnected(app) => {
                wrap_rpc_plist(WIR_RPC_APPLICATION_CONNECTED, encode_app_map(app))
            }
            Self::ApplicationUpdated(app) => {
                wrap_rpc_plist(WIR_RPC_APPLICATION_UPDATED, encode_app_map(app))
            }
            Self::ApplicationDisconnected { app_id, app } => {
                let mut arg = app.as_ref().map(encode_app_map).unwrap_or_default();
                arg.entry("WIRApplicationIdentifierKey".to_string())
                    .or_insert_with(|| PlistValue::String(app_id.clone()));
                wrap_rpc_plist(WIR_RPC_APPLICATION_DISCONNECTED, arg)
            }
            Self::Unknown { selector, argument } => wrap_rpc_plist(selector, argument.clone()),
        }
    }
}

/// Builds a `_rpc_reportIdentifier:` WIR request plist.
#[must_use]
pub fn build_rpc_report_identifier(connection_id: &str) -> PlistValue {
    let mut arg = BTreeMap::new();
    arg.insert(
        "WIRConnectionIdentifierKey".to_string(),
        PlistValue::String(connection_id.to_string()),
    );
    wrap_rpc_plist(WIR_RPC_REPORT_IDENTIFIER, arg)
}

/// Builds a `_rpc_forwardGetListing:` WIR request plist.
#[must_use]
pub fn build_rpc_forward_get_listing(connection_id: &str, app_id: &str) -> PlistValue {
    let mut arg = BTreeMap::new();
    arg.insert(
        "WIRConnectionIdentifierKey".to_string(),
        PlistValue::String(connection_id.to_string()),
    );
    arg.insert(
        "WIRApplicationIdentifierKey".to_string(),
        PlistValue::String(app_id.to_string()),
    );
    wrap_rpc_plist(WIR_RPC_FORWARD_GET_LISTING, arg)
}

/// Builds a `_rpc_forwardSocketSetup:` WIR request plist to attach to a page target.
#[must_use]
pub fn build_rpc_forward_socket_setup(
    connection_id: &str,
    app_id: &str,
    page_id: u64,
    sender_id: &str,
    automatically_pause: bool,
) -> PlistValue {
    let mut arg = BTreeMap::new();
    arg.insert(
        "WIRConnectionIdentifierKey".to_string(),
        PlistValue::String(connection_id.to_string()),
    );
    arg.insert(
        "WIRApplicationIdentifierKey".to_string(),
        PlistValue::String(app_id.to_string()),
    );
    arg.insert(
        "WIRPageIdentifierKey".to_string(),
        PlistValue::Integer(page_id as i64),
    );
    arg.insert(
        "WIRSenderKey".to_string(),
        PlistValue::String(sender_id.to_string()),
    );
    arg.insert(
        "WIRAutomaticallyPause".to_string(),
        PlistValue::Bool(automatically_pause),
    );
    wrap_rpc_plist(WIR_RPC_FORWARD_SOCKET_SETUP, arg)
}

/// Builds a `_rpc_forwardSocketData:` WIR request plist forwarding a JSON-RPC payload to a page.
#[must_use]
pub fn build_rpc_forward_socket_data(
    connection_id: &str,
    app_id: &str,
    page_id: u64,
    sender_id: &str,
    data: &[u8],
) -> PlistValue {
    let mut arg = BTreeMap::new();
    arg.insert(
        "WIRConnectionIdentifierKey".to_string(),
        PlistValue::String(connection_id.to_string()),
    );
    arg.insert(
        "WIRApplicationIdentifierKey".to_string(),
        PlistValue::String(app_id.to_string()),
    );
    arg.insert(
        "WIRPageIdentifierKey".to_string(),
        PlistValue::Integer(page_id as i64),
    );
    arg.insert(
        "WIRSenderKey".to_string(),
        PlistValue::String(sender_id.to_string()),
    );
    arg.insert(
        "WIRSocketDataKey".to_string(),
        PlistValue::Data(data.to_vec()),
    );
    wrap_rpc_plist(WIR_RPC_FORWARD_SOCKET_DATA, arg)
}

/// Parses an inner WIR RPC plist dictionary (`__selector` + `__argument`) into a typed
/// [`WirRpcMessage`].
///
/// # Errors
/// Returns [`IosError::Protocol`] if `__selector` is missing or required fields for a known RPC
/// selector are absent or malformed.
pub fn parse_wir_rpc_message(plist: &PlistValue) -> Result<WirRpcMessage, IosError> {
    let selector = plist
        .get_str("__selector")
        .ok_or_else(|| IosError::Protocol("WIR RPC plist missing __selector string".to_string()))?;
    let empty_arg = BTreeMap::new();
    let arg_map = plist.get_dict("__argument").unwrap_or(&empty_arg);
    let arg = PlistValue::Dict(arg_map.clone());

    match selector {
        WIR_RPC_REPORT_IDENTIFIER => {
            let connection_id = arg
                .get_str("WIRConnectionIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_reportIdentifier: missing WIRConnectionIdentifierKey".to_string(),
                    )
                })?
                .to_string();
            Ok(WirRpcMessage::ReportIdentifier { connection_id })
        }
        WIR_RPC_REPORT_CONNECTED_APP_LIST => {
            let mut apps = Vec::new();
            if let Some(app_dict) = arg.get_dict("WIRApplicationDictionaryKey") {
                for (key, entry) in app_dict {
                    apps.push(parse_app_plist(entry, Some(key))?);
                }
            }
            Ok(WirRpcMessage::ReportConnectedApplicationList { apps })
        }
        WIR_RPC_FORWARD_GET_LISTING => {
            let connection_id = arg
                .get_str("WIRConnectionIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_forwardGetListing: missing WIRConnectionIdentifierKey".to_string(),
                    )
                })?
                .to_string();
            let app_id = arg
                .get_str("WIRApplicationIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_forwardGetListing: missing WIRApplicationIdentifierKey".to_string(),
                    )
                })?
                .to_string();
            Ok(WirRpcMessage::ForwardGetListing {
                connection_id,
                app_id,
            })
        }
        WIR_RPC_APPLICATION_SENT_LISTING => {
            let app_id = arg
                .get_str("WIRApplicationIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_applicationSentListing: missing WIRApplicationIdentifierKey"
                            .to_string(),
                    )
                })?
                .to_string();
            let mut pages = Vec::new();
            if let Some(listing) = arg.get_dict("WIRListingKey") {
                for (key, entry) in listing {
                    pages.push(parse_page_plist(&app_id, key, entry)?);
                }
            }
            pages.sort_by_key(|p| p.page_id);
            Ok(WirRpcMessage::ApplicationSentListing { app_id, pages })
        }
        WIR_RPC_FORWARD_SOCKET_SETUP => {
            let connection_id = arg
                .get_str("WIRConnectionIdentifierKey")
                .unwrap_or_default()
                .to_string();
            let app_id = arg
                .get_str("WIRApplicationIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_forwardSocketSetup: missing WIRApplicationIdentifierKey".to_string(),
                    )
                })?
                .to_string();
            let page_id = arg
                .get_i64("WIRPageIdentifierKey")
                .and_then(|v| u64::try_from(v).ok())
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_forwardSocketSetup: missing valid WIRPageIdentifierKey".to_string(),
                    )
                })?;
            let sender_id = arg
                .get_str("WIRSenderKey")
                .ok_or_else(|| {
                    IosError::Protocol("_rpc_forwardSocketSetup: missing WIRSenderKey".to_string())
                })?
                .to_string();
            let automatically_pause = plist_truthy(arg.get("WIRAutomaticallyPause"));
            Ok(WirRpcMessage::ForwardSocketSetup {
                connection_id,
                app_id,
                page_id,
                sender_id,
                automatically_pause,
            })
        }
        WIR_RPC_FORWARD_SOCKET_DATA => {
            let connection_id = arg
                .get_str("WIRConnectionIdentifierKey")
                .unwrap_or_default()
                .to_string();
            let app_id = arg
                .get_str("WIRApplicationIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_forwardSocketData: missing WIRApplicationIdentifierKey".to_string(),
                    )
                })?
                .to_string();
            let page_id = arg
                .get_i64("WIRPageIdentifierKey")
                .and_then(|v| u64::try_from(v).ok())
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_forwardSocketData: missing valid WIRPageIdentifierKey".to_string(),
                    )
                })?;
            let sender_id = arg
                .get_str("WIRSenderKey")
                .ok_or_else(|| {
                    IosError::Protocol("_rpc_forwardSocketData: missing WIRSenderKey".to_string())
                })?
                .to_string();
            let data = extract_socket_bytes(arg.get("WIRSocketDataKey")).ok_or_else(|| {
                IosError::Protocol("_rpc_forwardSocketData: missing WIRSocketDataKey".to_string())
            })?;
            Ok(WirRpcMessage::ForwardSocketData {
                connection_id,
                app_id,
                page_id,
                sender_id,
                data,
            })
        }
        WIR_RPC_APPLICATION_SENT_DATA => {
            let app_id = arg
                .get_str("WIRApplicationIdentifierKey")
                .unwrap_or_default()
                .to_string();
            let destination_id = arg
                .get_str("WIRDestinationKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_applicationSentData: missing WIRDestinationKey".to_string(),
                    )
                })?
                .to_string();
            let data = extract_socket_bytes(arg.get("WIRMessageDataKey")).ok_or_else(|| {
                IosError::Protocol(
                    "_rpc_applicationSentData: missing WIRMessageDataKey".to_string(),
                )
            })?;
            Ok(WirRpcMessage::ApplicationSentData {
                app_id,
                destination_id,
                data,
            })
        }
        WIR_RPC_APPLICATION_CONNECTED => {
            Ok(WirRpcMessage::ApplicationConnected(parse_app_plist(&arg, None)?))
        }
        WIR_RPC_APPLICATION_UPDATED => {
            Ok(WirRpcMessage::ApplicationUpdated(parse_app_plist(&arg, None)?))
        }
        WIR_RPC_APPLICATION_DISCONNECTED => {
            let app_id = arg
                .get_str("WIRApplicationIdentifierKey")
                .ok_or_else(|| {
                    IosError::Protocol(
                        "_rpc_applicationDisconnected: missing WIRApplicationIdentifierKey"
                            .to_string(),
                    )
                })?
                .to_string();
            let app = parse_app_plist(&arg, Some(&app_id)).ok();
            Ok(WirRpcMessage::ApplicationDisconnected { app_id, app })
        }
        other => Ok(WirRpcMessage::Unknown {
            selector: other.to_string(),
            argument: arg_map.clone(),
        }),
    }
}

fn wrap_rpc_plist(selector: &str, argument: BTreeMap<String, PlistValue>) -> PlistValue {
    let mut root = BTreeMap::new();
    root.insert(
        "__selector".to_string(),
        PlistValue::String(selector.to_string()),
    );
    root.insert("__argument".to_string(), PlistValue::Dict(argument));
    PlistValue::Dict(root)
}

fn encode_app_map(app: &WebInspectorApp) -> BTreeMap<String, PlistValue> {
    let mut map = BTreeMap::new();
    map.insert(
        "WIRApplicationIdentifierKey".to_string(),
        PlistValue::String(app.app_id.clone()),
    );
    map.insert(
        "WIRApplicationBundleIdentifierKey".to_string(),
        PlistValue::String(app.bundle_id.clone()),
    );
    map.insert(
        "WIRApplicationNameKey".to_string(),
        PlistValue::String(app.name.clone()),
    );
    map.insert(
        "WIRIsApplicationActiveKey".to_string(),
        PlistValue::Integer(i64::from(app.is_active)),
    );
    map.insert(
        "WIRIsApplicationReadyKey".to_string(),
        PlistValue::Bool(app.is_ready),
    );
    if let Some(host_app_id) = &app.host_app_id {
        map.insert(
            "WIRHostApplicationIdentifierKey".to_string(),
            PlistValue::String(host_app_id.clone()),
        );
    }
    map
}

fn encode_app_plist(app: &WebInspectorApp) -> PlistValue {
    PlistValue::Dict(encode_app_map(app))
}

fn parse_app_plist(
    entry: &PlistValue,
    fallback_app_id: Option<&str>,
) -> Result<WebInspectorApp, IosError> {
    let app_id = entry
        .get_str("WIRApplicationIdentifierKey")
        .or(fallback_app_id)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IosError::Protocol("WIR app entry missing WIRApplicationIdentifierKey".to_string())
        })?
        .to_string();
    let bundle_id = entry
        .get_str("WIRApplicationBundleIdentifierKey")
        .unwrap_or_default()
        .to_string();
    let name = entry
        .get_str("WIRApplicationNameKey")
        .unwrap_or_default()
        .to_string();
    let is_active = plist_truthy(entry.get("WIRIsApplicationActiveKey"));
    let is_ready = plist_truthy(entry.get("WIRIsApplicationReadyKey"));
    let host_app_id = entry
        .get_str("WIRHostApplicationIdentifierKey")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    Ok(WebInspectorApp {
        app_id,
        bundle_id,
        name,
        is_active,
        is_ready,
        host_app_id,
    })
}

fn parse_page_plist(
    app_id: &str,
    dict_key: &str,
    entry: &PlistValue,
) -> Result<WebInspectorPage, IosError> {
    let page_id = entry
        .get_i64("WIRPageIdentifierKey")
        .and_then(|v| u64::try_from(v).ok())
        .or_else(|| dict_key.parse::<u64>().ok())
        .ok_or_else(|| {
            IosError::Protocol(format!(
                "WIR page listing entry '{dict_key}' missing valid WIRPageIdentifierKey"
            ))
        })?;
    let title = entry
        .get_str("WIRTitleKey")
        .unwrap_or_default()
        .to_string();
    let url = entry.get_str("WIRURLKey").unwrap_or_default().to_string();
    let page_type = entry
        .get_str("WIRTypeKey")
        .map(WebInspectorPageType::from_wir_type)
        .unwrap_or(WebInspectorPageType::WebPage);

    Ok(WebInspectorPage {
        app_id: app_id.to_string(),
        page_id,
        title,
        url,
        page_type,
    })
}

fn plist_truthy(val: Option<&PlistValue>) -> bool {
    match val {
        Some(PlistValue::Bool(b)) => *b,
        Some(PlistValue::Integer(n)) => *n != 0,
        _ => false,
    }
}

fn extract_socket_bytes(val: Option<&PlistValue>) -> Option<Vec<u8>> {
    match val {
        Some(PlistValue::Data(bytes)) => Some(bytes.clone()),
        Some(PlistValue::String(text)) => Some(text.as_bytes().to_vec()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 4. iOS 13+ Target Multiplexing & CDP <-> WebKit Inspector Translation
// ---------------------------------------------------------------------------

/// Unwraps an iOS 13+ WebKit `Target.dispatchMessageFromTarget` envelope into
/// `(target_id, inner_json_value)`.
///
/// Returns `Ok(None)` when `msg` is not a `Target.dispatchMessageFromTarget` notification.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `Target.dispatchMessageFromTarget` lacks `params.targetId` or
/// `params.message`, or [`IosError::Json`] if `params.message` is not valid JSON.
pub fn unwrap_webkit_target_message(msg: &Value) -> Result<Option<(String, Value)>, IosError> {
    if msg.get("method").and_then(Value::as_str) != Some("Target.dispatchMessageFromTarget") {
        return Ok(None);
    }
    let params = msg.get("params").and_then(Value::as_object).ok_or_else(|| {
        IosError::Protocol("Target.dispatchMessageFromTarget missing params object".to_string())
    })?;
    let target_id = params
        .get("targetId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            IosError::Protocol(
                "Target.dispatchMessageFromTarget missing params.targetId".to_string(),
            )
        })?
        .to_string();
    let message_str = params
        .get("message")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IosError::Protocol(
                "Target.dispatchMessageFromTarget missing params.message string".to_string(),
            )
        })?;
    let inner: Value = serde_json::from_str(message_str)?;
    Ok(Some((target_id, inner)))
}

/// Wraps an inner WebKit Inspector JSON-RPC message into an iOS 13+
/// `Target.sendMessageToTarget` envelope.
#[must_use]
pub fn wrap_webkit_target_message(
    target_id: &str,
    inner_message: &Value,
    wrapper_id: u64,
) -> Value {
    json!({
        "id": wrapper_id,
        "method": "Target.sendMessageToTarget",
        "params": {
            "targetId": target_id,
            "message": inner_message.to_string(),
        }
    })
}

/// Extracts `params.targetInfo.targetId` from a WebKit `Target.targetCreated` event, if present.
#[must_use]
pub fn extract_webkit_target_created_id(msg: &Value) -> Option<String> {
    if msg.get("method").and_then(Value::as_str) != Some("Target.targetCreated") {
        return None;
    }
    msg.get("params")?
        .get("targetInfo")?
        .get("targetId")?
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

/// Translates an outgoing Chrome DevTools Protocol JSON-RPC command into Apple WebKit Inspector
/// JSON-RPC format.
///
/// Explicitly adapts `Runtime.evaluate`, `Page.navigate`, `Page.reload`, and `DOM.getDocument`,
/// while passing through all other raw WebKit Inspector JSON-RPC requests unchanged.
#[must_use]
pub fn translate_cdp_to_webkit(cdp_msg: &Value) -> Value {
    let Some(obj) = cdp_msg.as_object() else {
        return cdp_msg.clone();
    };
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return cdp_msg.clone();
    };

    let mut out = JsonMap::new();
    if let Some(id) = obj.get("id") {
        out.insert("id".to_string(), id.clone());
    }
    out.insert("method".to_string(), Value::String(method.to_string()));

    let params = obj.get("params").and_then(Value::as_object);

    match method {
        "Runtime.evaluate" => {
            let mut wk_params = JsonMap::new();
            if let Some(p) = params {
                for key in [
                    "expression",
                    "returnByValue",
                    "objectGroup",
                    "includeCommandLineAPI",
                    "contextId",
                    "generatePreview",
                    "saveResult",
                    "doNotPauseOnExceptionsAndMuteConsole",
                    "emulateUserGesture",
                ] {
                    if let Some(v) = p.get(key) {
                        wk_params.insert(key.to_string(), v.clone());
                    }
                }
                if !wk_params.contains_key("doNotPauseOnExceptionsAndMuteConsole") {
                    if let Some(silent) = p.get("silent") {
                        wk_params.insert(
                            "doNotPauseOnExceptionsAndMuteConsole".to_string(),
                            silent.clone(),
                        );
                    }
                }
                if !wk_params.contains_key("emulateUserGesture") {
                    if let Some(user_gesture) = p.get("userGesture") {
                        wk_params.insert("emulateUserGesture".to_string(), user_gesture.clone());
                    }
                }
            }
            out.insert("params".to_string(), Value::Object(wk_params));
            Value::Object(out)
        }
        "Page.navigate" => {
            let mut wk_params = JsonMap::new();
            if let Some(url) = params.and_then(|p| p.get("url")) {
                wk_params.insert("url".to_string(), url.clone());
            }
            out.insert("params".to_string(), Value::Object(wk_params));
            Value::Object(out)
        }
        "Page.reload" => {
            let mut wk_params = JsonMap::new();
            if let Some(p) = params {
                if let Some(ignore_cache) = p.get("ignoreCache") {
                    wk_params.insert("ignoreCache".to_string(), ignore_cache.clone());
                    if !p.contains_key("revalidateAllResources") {
                        wk_params
                            .insert("revalidateAllResources".to_string(), ignore_cache.clone());
                    }
                }
                if let Some(revalidate) = p.get("revalidateAllResources") {
                    wk_params.insert("revalidateAllResources".to_string(), revalidate.clone());
                }
            }
            out.insert("params".to_string(), Value::Object(wk_params));
            Value::Object(out)
        }
        "DOM.getDocument" => {
            let mut wk_params = JsonMap::new();
            if let Some(depth) = params.and_then(|p| p.get("depth")) {
                wk_params.insert("depth".to_string(), depth.clone());
            }
            if !wk_params.is_empty() {
                out.insert("params".to_string(), Value::Object(wk_params));
            }
            Value::Object(out)
        }
        // Pass through all other WebKit Inspector / CDP commands untouched.
        _ => cdp_msg.clone(),
    }
}

/// Translates an incoming Apple WebKit Inspector JSON-RPC response or event into CDP-compatible
/// JSON-RPC while preserving pass-through compatibility for raw WebKit Inspector payloads.
#[must_use]
pub fn translate_webkit_to_cdp(webkit_msg: &Value) -> Value {
    let Some(obj) = webkit_msg.as_object() else {
        return webkit_msg.clone();
    };

    // Normalize WebKit `Runtime.evaluate` thrown exceptions (`wasThrown: true`) into CDP
    // `exceptionDetails` while preserving the original `result` object.
    if let Some(result_obj) = obj.get("result").and_then(Value::as_object) {
        if result_obj.get("wasThrown").and_then(Value::as_bool) == Some(true)
            && !result_obj.contains_key("exceptionDetails")
        {
            let mut new_result = result_obj.clone();
            let exception_val = result_obj.get("result").cloned().unwrap_or(Value::Null);
            let description = exception_val
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Uncaught exception")
                .to_string();
            new_result.insert(
                "exceptionDetails".to_string(),
                json!({
                    "exceptionId": 1,
                    "text": description,
                    "lineNumber": 0,
                    "columnNumber": 0,
                    "exception": exception_val,
                }),
            );
            let mut new_root = obj.clone();
            new_root.insert("result".to_string(), Value::Object(new_result));
            return Value::Object(new_root);
        }
    }

    webkit_msg.clone()
}

// ---------------------------------------------------------------------------
// 5. Target Discovery (Hardware-Independent + Live USB Lockdown)
// ---------------------------------------------------------------------------

/// Runs a WIR target discovery exchange over any async transport stream (mock duplex stream or
/// live USB `com.apple.webinspector` socket).
///
/// Sends `_rpc_reportIdentifier:`, requests `_rpc_forwardGetListing:` for every connected app, and
/// returns all discovered [`WebInspectorTarget`] entries. If no inspectable apps or pages respond
/// before `discovery_timeout`, returns [`IosError::Timeout`] containing
/// [`WEBINSPECTOR_ENABLE_HINT`].
pub async fn list_webinspector_targets_from_stream<S>(
    mut stream: S,
    use_binary_plist: bool,
    discovery_timeout: Duration,
) -> Result<Vec<WebInspectorTarget>, IosError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connection_id = generate_wir_uuid();
    let io_timeout = discovery_timeout.max(Duration::from_millis(200));

    // 1. Announce our host connection identifier.
    write_wir_rpc(
        &mut stream,
        &WirRpcMessage::ReportIdentifier {
            connection_id: connection_id.clone(),
        },
        use_binary_plist,
        io_timeout,
    )
    .await?;

    // 2. Collect connected applications and request each application's page listing.
    let mut reassembler = WirChunkReassembler::new();
    let mut apps: BTreeMap<String, WebInspectorApp> = BTreeMap::new();
    let mut pages_by_app: BTreeMap<String, Vec<WebInspectorPage>> = BTreeMap::new();
    let mut requested_apps: HashSet<String> = HashSet::new();
    let mut received_listings: HashSet<String> = HashSet::new();
    let deadline = Instant::now() + discovery_timeout;

    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            break;
        }

        match read_wir_rpc(&mut stream, &mut reassembler, remaining).await {
            Ok(WirRpcMessage::ReportConnectedApplicationList { apps: reported }) => {
                for app in reported {
                    let app_id = app.app_id.clone();
                    apps.insert(app_id.clone(), app);
                    if requested_apps.insert(app_id.clone()) {
                        write_wir_rpc(
                            &mut stream,
                            &WirRpcMessage::ForwardGetListing {
                                connection_id: connection_id.clone(),
                                app_id,
                            },
                            use_binary_plist,
                            remaining,
                        )
                        .await?;
                    }
                }
                // If connected apps were reported as empty, wait briefly for late
                // `_rpc_applicationConnected:` notifications until deadline.
            }
            Ok(WirRpcMessage::ApplicationConnected(app))
            | Ok(WirRpcMessage::ApplicationUpdated(app)) => {
                let app_id = app.app_id.clone();
                apps.insert(app_id.clone(), app);
                if requested_apps.insert(app_id.clone()) {
                    write_wir_rpc(
                        &mut stream,
                        &WirRpcMessage::ForwardGetListing {
                            connection_id: connection_id.clone(),
                            app_id,
                        },
                        use_binary_plist,
                        remaining,
                    )
                    .await?;
                }
            }
            Ok(WirRpcMessage::ApplicationDisconnected { app_id, .. }) => {
                apps.remove(&app_id);
                pages_by_app.remove(&app_id);
                received_listings.insert(app_id);
            }
            Ok(WirRpcMessage::ApplicationSentListing { app_id, pages }) => {
                pages_by_app.insert(app_id.clone(), pages);
                received_listings.insert(app_id);
                if !requested_apps.is_empty()
                    && requested_apps.iter().all(|id| received_listings.contains(id))
                {
                    break;
                }
            }
            Ok(_) => {}
            Err(IosError::Timeout(_)) => break,
            Err(IosError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(other) => return Err(other),
        }
    }

    let targets = build_target_list(&apps, &pages_by_app);
    if targets.is_empty() {
        return Err(IosError::Timeout(WEBINSPECTOR_ENABLE_HINT.to_string()));
    }
    Ok(targets)
}

/// Lists inspectable Mobile Safari and `WKWebView` pages on a USB-attached iOS device via
/// `com.apple.webinspector` (Lockdown + `usbmuxd`).
///
/// Returns an actionable [`IosError::Timeout`] mentioning
/// `Settings -> Safari -> Advanced -> Web Inspector` when no inspectable apps or pages respond
/// before timeout.
///
/// # Errors
/// Returns [`IosError::Unsupported`] without `--features idevice-host`,
/// [`IosError::UsbmuxdUnavailable`] / [`IosError::HostStack`] on transport errors, or
/// [`IosError::Timeout`] when no inspectable targets are available.
pub async fn list_webinspector_targets_usb(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<Vec<WebInspectorTarget>, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (socket, _resolved_udid) = connect_webinspector_usb_socket(udid, config).await?;
        list_webinspector_targets_from_stream(socket, true, Duration::from_secs(3)).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "iOS Web Inspector USB target discovery",
        ))
    }
}

#[cfg(feature = "idevice-host")]
async fn connect_webinspector_usb_socket(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<(Box<dyn idevice::ReadWrite>, String), IosError> {
    use idevice::provider::IdeviceProvider as _;
    use idevice::IdeviceService as _;

    // 1. Resolve USB device via usbmuxd and open paired Lockdown session.
    let (provider, device_ref) = crate::host::build_usbmuxd_provider(udid, config).await?;
    let mut lockdown = idevice::lockdown::LockdownClient::connect(&provider)
        .await
        .map_err(|e| IosError::from_idevice("Lockdown connect (webinspector)", e))?;
    let pairing_file = provider
        .get_pairing_file()
        .await
        .map_err(|e| IosError::from_idevice("usbmuxd get_pairing_file (webinspector)", e))?;
    let legacy = lockdown
        .start_session(&pairing_file)
        .await
        .map_err(|e| IosError::from_idevice("Lockdown start_session (webinspector)", e))?;

    // 2. Start `com.apple.webinspector` and upgrade to TLS when Lockdown requests service SSL.
    let (port, enable_ssl) = lockdown
        .start_service(WEBINSPECTOR_SERVICE_NAME)
        .await
        .map_err(|e| IosError::from_idevice("Lockdown start_service(com.apple.webinspector)", e))?;
    let _ = lockdown.shutdown().await;

    let mut device = provider
        .connect(port)
        .await
        .map_err(|e| IosError::from_idevice("connect com.apple.webinspector port", e))?;
    if enable_ssl {
        device
            .start_session(&pairing_file, legacy)
            .await
            .map_err(|e| IosError::from_idevice("TLS start_session(com.apple.webinspector)", e))?;
    }

    let socket = device.get_socket().ok_or_else(|| {
        IosError::Protocol("idevice com.apple.webinspector connection missing socket".to_string())
    })?;
    Ok((socket, device_ref.udid))
}

// ---------------------------------------------------------------------------
// 6. Local Loopback HTTP + WebSocket CDP Bridge
// ---------------------------------------------------------------------------

/// Running local loopback HTTP + WebSocket CDP bridge backed by Apple Web Inspector.
///
/// Exposes:
/// - `GET /json/version`
/// - `GET /json/list` (and `GET /json`)
/// - `WS  /devtools/page/<app_id>/<page_id>`
///
/// Dropping this handle cleanly signals shutdown and aborts background bridge tasks.
#[derive(Debug)]
pub struct WebInspectorCdpBridge {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl WebInspectorCdpBridge {
    /// Bound local loopback address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// HTTP base URL (e.g. `http://127.0.0.1:9222`).
    #[must_use]
    pub fn http_base_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Full `/json/version` endpoint URL.
    #[must_use]
    pub fn json_version_url(&self) -> String {
        format!("http://{}/json/version", self.local_addr)
    }

    /// Full `/json/list` endpoint URL.
    #[must_use]
    pub fn json_list_url(&self) -> String {
        format!("http://{}/json/list", self.local_addr)
    }

    /// Gracefully stops the local CDP bridge server and background WIR transport task.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for WebInspectorCdpBridge {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

#[derive(Debug, Default)]
struct BridgeRegistry {
    apps: BTreeMap<String, WebInspectorApp>,
    pages_by_app: BTreeMap<String, Vec<WebInspectorPage>>,
}

impl BridgeRegistry {
    fn targets(&self) -> Vec<WebInspectorTarget> {
        build_target_list(&self.apps, &self.pages_by_app)
    }

    fn find_page(&self, app_id: &str, page_id: u64) -> Option<WebInspectorPage> {
        self.pages_by_app
            .get(app_id)?
            .iter()
            .find(|p| p.page_id == page_id)
            .cloned()
    }
}

struct BridgeState {
    udid: Option<String>,
    connection_id: String,
    registry: RwLock<BridgeRegistry>,
    listing_notify: Notify,
    wir_tx: mpsc::UnboundedSender<WirRpcMessage>,
    senders: Mutex<HashMap<String, mpsc::UnboundedSender<Vec<u8>>>>,
}

/// Starts a hardware-independent local HTTP + WebSocket CDP bridge backed by any async WIR stream
/// (ideal for unit tests and custom transports).
///
/// Bind to `127.0.0.1:0` to allocate an ephemeral free port automatically.
///
/// # Errors
/// Returns [`IosError::Io`] if binding `bind_addr` fails.
pub async fn start_webinspector_cdp_bridge_with_transport<S>(
    stream: S,
    bind_addr: SocketAddr,
    use_binary_plist: bool,
    udid: Option<String>,
) -> Result<WebInspectorCdpBridge, IosError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;

    let connection_id = generate_wir_uuid();
    let (wir_tx, mut wir_rx) = mpsc::unbounded_channel::<WirRpcMessage>();
    let state = Arc::new(BridgeState {
        udid,
        connection_id: connection_id.clone(),
        registry: RwLock::new(BridgeRegistry::default()),
        listing_notify: Notify::new(),
        wir_tx: wir_tx.clone(),
        senders: Mutex::new(HashMap::new()),
    });

    // Queue initial WIR handshake before spawning background tasks.
    let _ = wir_tx.send(WirRpcMessage::ReportIdentifier { connection_id });

    let (mut reader, mut writer) = tokio::io::split(stream);
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    // 1. Spawn WIR outbound writer task.
    let writer_task = tokio::spawn(async move {
        let io_timeout = Duration::from_secs(10);
        while let Some(msg) = wir_rx.recv().await {
            if write_wir_rpc(&mut writer, &msg, use_binary_plist, io_timeout)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    // 2. Spawn WIR inbound reader/dispatcher task.
    let reader_state = Arc::clone(&state);
    let reader_task = tokio::spawn(async move {
        let mut reassembler = WirChunkReassembler::new();
        let read_window = Duration::from_secs(3600);
        loop {
            match read_wir_rpc(&mut reader, &mut reassembler, read_window).await {
                Ok(WirRpcMessage::ReportConnectedApplicationList { apps }) => {
                    let mut reg = reader_state.registry.write().await;
                    for app in apps {
                        let app_id = app.app_id.clone();
                        reg.apps.insert(app_id.clone(), app);
                        let _ = reader_state.wir_tx.send(WirRpcMessage::ForwardGetListing {
                            connection_id: reader_state.connection_id.clone(),
                            app_id,
                        });
                    }
                }
                Ok(WirRpcMessage::ApplicationConnected(app))
                | Ok(WirRpcMessage::ApplicationUpdated(app)) => {
                    let app_id = app.app_id.clone();
                    {
                        let mut reg = reader_state.registry.write().await;
                        reg.apps.insert(app_id.clone(), app);
                    }
                    let _ = reader_state.wir_tx.send(WirRpcMessage::ForwardGetListing {
                        connection_id: reader_state.connection_id.clone(),
                        app_id,
                    });
                }
                Ok(WirRpcMessage::ApplicationDisconnected { app_id, .. }) => {
                    let mut reg = reader_state.registry.write().await;
                    reg.apps.remove(&app_id);
                    reg.pages_by_app.remove(&app_id);
                }
                Ok(WirRpcMessage::ApplicationSentListing { app_id, pages }) => {
                    {
                        let mut reg = reader_state.registry.write().await;
                        reg.pages_by_app.insert(app_id, pages);
                    }
                    reader_state.listing_notify.notify_waiters();
                }
                Ok(WirRpcMessage::ApplicationSentData {
                    destination_id,
                    data,
                    ..
                }) => {
                    let senders = reader_state.senders.lock().await;
                    if let Some(tx) = senders.get(&destination_id) {
                        let _ = tx.send(data);
                    }
                }
                Ok(_) => {}
                Err(IosError::Timeout(_)) => continue,
                Err(_) => break,
            }
        }
    });

    // 3. Spawn HTTP + WebSocket accept loop with clean shutdown coordination.
    let accept_state = Arc::clone(&state);
    let bridge_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    let conn_state = Arc::clone(&accept_state);
                    tokio::spawn(async move {
                        let _ = handle_bridge_connection(stream, local_addr, conn_state).await;
                    });
                }
            }
        }
        reader_task.abort();
        writer_task.abort();
    });

    // Wait briefly for the first page listing so immediate `/json/list` requests succeed without
    // callers needing to sleep; returns immediately once notified.
    let _ = timeout(Duration::from_millis(250), state.listing_notify.notified()).await;

    Ok(WebInspectorCdpBridge {
        local_addr,
        shutdown_tx: Some(shutdown_tx),
        task: Some(bridge_task),
    })
}

/// Starts a local loopback HTTP + WebSocket CDP bridge connected to a real USB-attached iOS
/// device via `com.apple.webinspector` (`usbmuxd` + Lockdown).
///
/// # Errors
/// Returns [`IosError::Unsupported`] without `--features idevice-host`, or transport/bind errors.
pub async fn start_webinspector_cdp_bridge_usb(
    udid: Option<&str>,
    config: &HostProviderConfig,
    bind_addr: SocketAddr,
) -> Result<WebInspectorCdpBridge, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (socket, resolved_udid) = connect_webinspector_usb_socket(udid, config).await?;
        start_webinspector_cdp_bridge_with_transport(socket, bind_addr, true, Some(resolved_udid))
            .await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config, bind_addr);
        Err(IosError::idevice_host_disabled(
            "iOS Web Inspector USB CDP bridge",
        ))
    }
}

async fn handle_bridge_connection(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    state: Arc<BridgeState>,
) -> Result<(), IosError> {
    // 1. Read HTTP/1.1 request head into a bounded buffer without losing bytes needed for WS.
    let raw_head = read_http_request_head(&mut stream).await?;
    let head_str = std::str::from_utf8(&raw_head)
        .map_err(|_| IosError::Protocol("CDP bridge received non-UTF8 HTTP request".to_string()))?;

    let mut lines = head_str.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut host_header: Option<String> = None;
    let mut is_websocket_upgrade = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    host_header = Some(trimmed.to_string());
                }
            } else if name.eq_ignore_ascii_case("upgrade")
                && value.trim().eq_ignore_ascii_case("websocket")
            {
                is_websocket_upgrade = true;
            }
        }
    }
    let bridge_host = host_header.unwrap_or_else(|| local_addr.to_string());

    // 2. Dispatch WebSocket DevTools target connections vs plain JSON HTTP endpoints.
    if is_websocket_upgrade {
        let Some((app_id, page_id)) = parse_devtools_page_path(path) else {
            write_http_json_response(
                &mut stream,
                404,
                "Not Found",
                &json!({"error": "expected /devtools/page/<app_id>/<page_id>"}),
            )
            .await?;
            return Ok(());
        };
        let prefixed = PrefixedStream::new(raw_head, stream);
        let ws = tokio_tungstenite::accept_async(prefixed)
            .await
            .map_err(|e| IosError::Protocol(format!("CDP WebSocket handshake failed: {e}")))?;
        run_devtools_ws_session(ws, app_id, page_id, state).await;
        return Ok(());
    }

    if method != "GET" {
        write_http_json_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &json!({"error": "only GET is supported"}),
        )
        .await?;
        return Ok(());
    }

    match path {
        "/json/version" => {
            let body = format_cdp_json_version(&bridge_host, state.udid.as_deref());
            write_http_json_response(&mut stream, 200, "OK", &body).await?;
        }
        "/json/list" | "/json" => {
            let targets = state.registry.read().await.targets();
            let body = format_cdp_json_list(&targets, &bridge_host);
            write_http_json_response(&mut stream, 200, "OK", &body).await?;
        }
        _ => {
            write_http_json_response(
                &mut stream,
                404,
                "Not Found",
                &json!({"error": format!("unknown CDP bridge path '{path}'")}),
            )
            .await?;
        }
    }

    Ok(())
}

async fn run_devtools_ws_session(
    ws: tokio_tungstenite::WebSocketStream<PrefixedStream<TcpStream>>,
    app_id: String,
    page_id: u64,
    state: Arc<BridgeState>,
) {
    let sender_id = generate_wir_uuid();
    let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    {
        let mut senders = state.senders.lock().await;
        senders.insert(sender_id.clone(), inbound_tx);
    }

    let expect_target_mux = state
        .registry
        .read()
        .await
        .find_page(&app_id, page_id)
        .map(|p| p.page_type.uses_target_multiplexing())
        .unwrap_or(true);

    // 1. Attach to the page via `_rpc_forwardSocketSetup:`.
    let _ = state.wir_tx.send(WirRpcMessage::ForwardSocketSetup {
        connection_id: state.connection_id.clone(),
        app_id: app_id.clone(),
        page_id,
        sender_id: sender_id.clone(),
        automatically_pause: false,
    });

    let (mut ws_sink, mut ws_stream) = ws.split();
    let mut active_target_id: Option<String> = None;
    let mut wrapper_id_seq: u64 = 1_000_000;
    let mut pending_wrapper_ids: HashSet<u64> = HashSet::new();
    let mut queued_cmds: Vec<Value> = Vec::new();
    let mut mux_grace_deadline: Option<Instant> = None;

    // 2. Pump bidirectional JSON-RPC messages between WebSocket client and WIR transport.
    loop {
        let flush_sleep = async {
            if let Some(deadline) = mux_grace_deadline {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            _ = flush_sleep => {
                // Target.targetCreated did not arrive within grace window; flush directly.
                mux_grace_deadline = None;
                for cmd in queued_cmds.drain(..) {
                    send_wir_json(
                        &state,
                        &app_id,
                        page_id,
                        &sender_id,
                        &cmd,
                    );
                }
            }
            maybe_wir_bytes = inbound_rx.recv() => {
                let Some(bytes) = maybe_wir_bytes else {
                    break;
                };
                let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
                    continue;
                };

                // Record iOS 13+ Target creation and flush any early queued CDP commands.
                if let Some(target_id) = extract_webkit_target_created_id(&val) {
                    active_target_id = Some(target_id.clone());
                    mux_grace_deadline = None;
                    for cmd in queued_cmds.drain(..) {
                        wrapper_id_seq += 1;
                        let wrapped = wrap_webkit_target_message(&target_id, &cmd, wrapper_id_seq);
                        pending_wrapper_ids.insert(wrapper_id_seq);
                        send_wir_json(&state, &app_id, page_id, &sender_id, &wrapped);
                    }
                    continue;
                }

                // Swallow internal `Target.sendMessageToTarget` wrapper acknowledgements.
                if let Some(id) = val.get("id").and_then(Value::as_u64) {
                    if pending_wrapper_ids.remove(&id) && val.get("error").is_none() {
                        continue;
                    }
                }

                // Unwrap `Target.dispatchMessageFromTarget` envelopes before CDP translation.
                let unwrapped = match unwrap_webkit_target_message(&val) {
                    Ok(Some((target_id, inner))) => {
                        if active_target_id.is_none() {
                            active_target_id = Some(target_id);
                        }
                        inner
                    }
                    Ok(None) => val,
                    Err(_) => continue,
                };

                let translated = translate_webkit_to_cdp(&unwrapped);
                if ws_sink.send(WsMessage::Text(translated.to_string())).await.is_err() {
                    break;
                }
            }
            maybe_ws_msg = ws_stream.next() => {
                let Some(Ok(ws_msg)) = maybe_ws_msg else {
                    break;
                };
                match ws_msg {
                    WsMessage::Text(text) => {
                        let Ok(cdp_val) = serde_json::from_str::<Value>(&text) else {
                            continue;
                        };
                        let wk_cmd = translate_cdp_to_webkit(&cdp_val);
                        let is_target_cmd = wk_cmd
                            .get("method")
                            .and_then(Value::as_str)
                            .is_some_and(|m| m.starts_with("Target."));

                        if !is_target_cmd {
                            if let Some(target_id) = active_target_id.as_deref() {
                                wrapper_id_seq += 1;
                                let wrapped =
                                    wrap_webkit_target_message(target_id, &wk_cmd, wrapper_id_seq);
                                pending_wrapper_ids.insert(wrapper_id_seq);
                                send_wir_json(&state, &app_id, page_id, &sender_id, &wrapped);
                                continue;
                            }
                            if expect_target_mux {
                                queued_cmds.push(wk_cmd);
                                if mux_grace_deadline.is_none() {
                                    mux_grace_deadline =
                                        Some(Instant::now() + Duration::from_millis(250));
                                }
                                continue;
                            }
                        }

                        send_wir_json(&state, &app_id, page_id, &sender_id, &wk_cmd);
                    }
                    WsMessage::Ping(payload) => {
                        if ws_sink.send(WsMessage::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    WsMessage::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    let mut senders = state.senders.lock().await;
    senders.remove(&sender_id);
}

fn send_wir_json(
    state: &BridgeState,
    app_id: &str,
    page_id: u64,
    sender_id: &str,
    payload: &Value,
) {
    let bytes = payload.to_string().into_bytes();
    let _ = state.wir_tx.send(WirRpcMessage::ForwardSocketData {
        connection_id: state.connection_id.clone(),
        app_id: app_id.to_string(),
        page_id,
        sender_id: sender_id.to_string(),
        data: bytes,
    });
}

async fn read_http_request_head(stream: &mut TcpStream) -> Result<Vec<u8>, IosError> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    let read_timeout = Duration::from_secs(5);
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(IosError::Protocol(
                "CDP bridge HTTP request headers exceed 16 KiB".to_string(),
            ));
        }
        let n = timeout(read_timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| IosError::Timeout("CDP bridge HTTP header read timed out".to_string()))??;
        if n == 0 {
            return Err(IosError::Protocol(
                "CDP bridge client closed connection before completing HTTP headers".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn write_http_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
) -> Result<(), IosError> {
    let json_bytes = serde_json::to_vec(body)?;
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        json_bytes.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&json_bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// Parses `/devtools/page/<app_id>/<page_id>` (supporting raw `PID:123` and percent-encoded
/// `PID%3A123` segments).
fn parse_devtools_page_path(path: &str) -> Option<(String, u64)> {
    let rest = path.strip_prefix("/devtools/page/")?;
    let (raw_app_id, raw_page_id) = rest.rsplit_once('/')?;
    if raw_app_id.is_empty() || raw_page_id.is_empty() || raw_app_id.contains('/') {
        return None;
    }
    let app_id = percent_decode(raw_app_id)?;
    let page_id = raw_page_id.parse::<u64>().ok()?;
    Some((app_id, page_id))
}

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(hex_nibble(byte >> 4));
            out.push(hex_nibble(byte & 0x0f));
        }
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => '0',
    }
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = from_hex_digit(bytes[i + 1])?;
            let lo = from_hex_digit(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

const fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn build_target_list(
    apps: &BTreeMap<String, WebInspectorApp>,
    pages_by_app: &BTreeMap<String, Vec<WebInspectorPage>>,
) -> Vec<WebInspectorTarget> {
    let mut targets = Vec::new();
    for (app_id, pages) in pages_by_app {
        let app = apps.get(app_id).cloned().unwrap_or_else(|| WebInspectorApp {
            app_id: app_id.clone(),
            bundle_id: String::new(),
            name: String::new(),
            is_active: false,
            is_ready: true,
            host_app_id: None,
        });
        for page in pages {
            targets.push(WebInspectorTarget {
                app: app.clone(),
                page: page.clone(),
            });
        }
    }
    targets
}

fn generate_wir_uuid() -> String {
    #[cfg(feature = "idevice-host")]
    {
        uuid::Uuid::new_v4().to_string().to_uppercase()
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let a = (nanos >> 32) as u32;
        let b = ((nanos >> 16) as u16) ^ (seq as u16);
        let c = 0x4000u16 | ((nanos as u16) & 0x0fff);
        let d = 0x8000u16 | (((seq >> 16) as u16) & 0x3fff);
        let e = (nanos.rotate_left(17) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)) & 0xffff_ffff_ffff;
        format!("{a:08X}-{b:04X}-{c:04X}-{d:04X}-{e:012X}")
    }
}

/// Async stream wrapper that replays already-read HTTP upgrade bytes before delegating reads to
/// the underlying stream (avoids TCP fragmentation races with `TcpStream::peek`).
#[derive(Debug)]
struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let remaining = &this.prefix[this.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            this.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// Keep AtomicU64/SystemTime/UNIX_EPOCH imports clean when `idevice-host` is enabled.
#[allow(dead_code)]
fn _keep_uuid_fallback_imports_used() {
    let _ = (
        AtomicU64::new(0).load(Ordering::Relaxed),
        SystemTime::UNIX_EPOCH.duration_since(UNIX_EPOCH),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wir_frame_codec_and_large_chunk_reassembly_roundtrip() {
        // Construct a > 20 KiB RPC message to exercise 3+ 8 KiB chunks (WIRPartial + WIRFinal).
        let big_payload = "x".repeat(20_500);
        let rpc = WirRpcMessage::ForwardSocketData {
            connection_id: "CONN-1234".to_string(),
            app_id: "PID:42".to_string(),
            page_id: 7,
            sender_id: "SENDER-99".to_string(),
            data: big_payload.as_bytes().to_vec(),
        };

        let frames =
            encode_wir_chunked_frames(&rpc.to_plist(), WIR_DEFAULT_CHUNK_SIZE, false).unwrap();
        assert!(
            frames.len() >= 3,
            "expected >= 3 WIR chunks for >20 KiB payload, got {}",
            frames.len()
        );

        let mut reassembler = WirChunkReassembler::new();
        let mut decoded_inner = None;
        for (idx, frame_bytes) in frames.iter().enumerate() {
            let (payload, rest) = decode_wir_frame_bytes(frame_bytes).unwrap();
            assert!(rest.is_empty());
            let outer = decode_wir_plist_bytes(payload).unwrap();
            let res = reassembler.push_and_decode(outer).unwrap();
            if idx + 1 < frames.len() {
                assert!(res.is_none());
                assert!(reassembler.buffered_len() > 0);
            } else {
                decoded_inner = res;
            }
        }

        assert_eq!(reassembler.buffered_len(), 0);
        let parsed = parse_wir_rpc_message(&decoded_inner.unwrap()).unwrap();
        assert_eq!(parsed, rpc);
    }

    #[cfg(feature = "idevice-host")]
    #[test]
    fn wir_binary_plist_chunk_roundtrip() {
        let rpc = WirRpcMessage::ReportIdentifier {
            connection_id: "11111111-2222-4333-8444-555555555555".to_string(),
        };
        let frames =
            encode_wir_chunked_frames(&rpc.to_plist(), WIR_DEFAULT_CHUNK_SIZE, true).unwrap();
        assert_eq!(frames.len(), 1);
        let (payload, _) = decode_wir_frame_bytes(&frames[0]).unwrap();
        assert!(payload.starts_with(b"bplist00"));

        let outer = decode_wir_plist_bytes(payload).unwrap();
        let mut reassembler = WirChunkReassembler::new();
        let inner = reassembler.push_and_decode(outer).unwrap().unwrap();
        assert_eq!(parse_wir_rpc_message(&inner).unwrap(), rpc);
    }

    #[test]
    fn wir_rpc_builders_and_parsers_cover_all_selectors() {
        let app = WebInspectorApp {
            app_id: "PID:900".to_string(),
            bundle_id: "com.apple.mobilesafari".to_string(),
            name: "Safari".to_string(),
            is_active: true,
            is_ready: true,
            host_app_id: Some("PID:100".to_string()),
        };
        let page = WebInspectorPage {
            app_id: "PID:900".to_string(),
            page_id: 2,
            title: "Example Domain".to_string(),
            url: "https://example.com/".to_string(),
            page_type: WebInspectorPageType::WebPage,
        };

        let samples = vec![
            WirRpcMessage::ReportIdentifier {
                connection_id: "CONN-1".to_string(),
            },
            WirRpcMessage::ReportConnectedApplicationList {
                apps: vec![app.clone()],
            },
            WirRpcMessage::ForwardGetListing {
                connection_id: "CONN-1".to_string(),
                app_id: "PID:900".to_string(),
            },
            WirRpcMessage::ApplicationSentListing {
                app_id: "PID:900".to_string(),
                pages: vec![page.clone()],
            },
            WirRpcMessage::ForwardSocketSetup {
                connection_id: "CONN-1".to_string(),
                app_id: "PID:900".to_string(),
                page_id: 2,
                sender_id: "SND-1".to_string(),
                automatically_pause: false,
            },
            WirRpcMessage::ForwardSocketData {
                connection_id: "CONN-1".to_string(),
                app_id: "PID:900".to_string(),
                page_id: 2,
                sender_id: "SND-1".to_string(),
                data: br#"{"id":1,"method":"Runtime.enable"}"#.to_vec(),
            },
            WirRpcMessage::ApplicationSentData {
                app_id: "PID:900".to_string(),
                destination_id: "SND-1".to_string(),
                data: br#"{"id":1,"result":{}}"#.to_vec(),
            },
            WirRpcMessage::ApplicationConnected(app.clone()),
            WirRpcMessage::ApplicationUpdated(app.clone()),
            WirRpcMessage::ApplicationDisconnected {
                app_id: "PID:900".to_string(),
                app: Some(app),
            },
        ];

        for msg in samples {
            let encoded = msg.to_plist();
            let decoded = parse_wir_rpc_message(&encoded).unwrap();
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn target_multiplexing_and_cdp_webkit_translation() {
        let cdp_eval = json!({
            "id": 11,
            "method": "Runtime.evaluate",
            "params": {
                "expression": "document.title",
                "returnByValue": true,
                "silent": true,
                "userGesture": true,
                "awaitPromise": true
            }
        });
        let wk_eval = translate_cdp_to_webkit(&cdp_eval);
        assert_eq!(wk_eval["method"], "Runtime.evaluate");
        assert_eq!(wk_eval["params"]["expression"], "document.title");
        assert_eq!(wk_eval["params"]["returnByValue"], true);
        assert_eq!(wk_eval["params"]["doNotPauseOnExceptionsAndMuteConsole"], true);
        assert_eq!(wk_eval["params"]["emulateUserGesture"], true);
        assert!(wk_eval["params"].get("awaitPromise").is_none());

        let wrapped = wrap_webkit_target_message("page-1", &wk_eval, 500);
        assert_eq!(wrapped["method"], "Target.sendMessageToTarget");
        assert_eq!(wrapped["params"]["targetId"], "page-1");

        let dispatch = json!({
            "method": "Target.dispatchMessageFromTarget",
            "params": {
                "targetId": "page-1",
                "message": r#"{"id":11,"result":{"result":{"type":"object","description":"ReferenceError: nope"},"wasThrown":true}}"#
            }
        });
        let (target_id, inner) = unwrap_webkit_target_message(&dispatch).unwrap().unwrap();
        assert_eq!(target_id, "page-1");

        let cdp_resp = translate_webkit_to_cdp(&inner);
        assert_eq!(cdp_resp["id"], 11);
        assert_eq!(
            cdp_resp["result"]["exceptionDetails"]["text"],
            "ReferenceError: nope"
        );

        // Page.reload, Page.navigate, DOM.getDocument, and raw WebKit pass-through
        let wk_reload = translate_cdp_to_webkit(&json!({
            "id": 12,
            "method": "Page.reload",
            "params": {"ignoreCache": true}
        }));
        assert_eq!(wk_reload["params"]["ignoreCache"], true);
        assert_eq!(wk_reload["params"]["revalidateAllResources"], true);

        let wk_nav = translate_cdp_to_webkit(&json!({
            "id": 15,
            "method": "Page.navigate",
            "params": {"url": "https://webkit.org/", "transitionType": "typed"}
        }));
        assert_eq!(wk_nav["method"], "Page.navigate");
        assert_eq!(wk_nav["params"]["url"], "https://webkit.org/");
        assert!(wk_nav["params"].get("transitionType").is_none());

        let wk_doc = translate_cdp_to_webkit(&json!({
            "id": 13,
            "method": "DOM.getDocument",
            "params": {"depth": -1, "pierce": true}
        }));
        assert_eq!(wk_doc["params"]["depth"], -1);
        assert!(wk_doc["params"].get("pierce").is_none());

        let raw_webkit = json!({
            "id": 14,
            "method": "CSS.getComputedStyleForNode",
            "params": {"nodeId": 42}
        });
        assert_eq!(translate_cdp_to_webkit(&raw_webkit), raw_webkit);
    }

    #[test]
    fn reassembler_handles_direct_plist_and_enforces_size_limit() {
        let mut reassembler = WirChunkReassembler::with_max_len(16);
        let direct = build_rpc_report_identifier("DIRECT-1");
        let parsed = reassembler.push_and_decode(direct.clone()).unwrap().unwrap();
        assert_eq!(parsed, direct);

        let mut partial = BTreeMap::new();
        partial.insert(
            WIR_PARTIAL_MESSAGE_KEY.to_string(),
            PlistValue::Data(vec![0u8; 10]),
        );
        assert!(reassembler
            .push_frame(PlistValue::Dict(partial.clone()))
            .is_ok());
        // Second 10-byte chunk overflows 16-byte limit.
        assert!(matches!(
            reassembler.push_frame(PlistValue::Dict(partial)),
            Err(IosError::Protocol(_))
        ));
        assert_eq!(reassembler.buffered_len(), 0);
    }

    #[test]
    fn parses_raw_and_percent_encoded_devtools_page_paths() {
        assert_eq!(
            parse_devtools_page_path("/devtools/page/PID:777/1"),
            Some(("PID:777".to_string(), 1))
        );
        assert_eq!(
            parse_devtools_page_path("/devtools/page/PID%3A777/42"),
            Some(("PID:777".to_string(), 42))
        );
        assert_eq!(parse_devtools_page_path("/devtools/page/PID:777/abc"), None);
        assert_eq!(parse_devtools_page_path("/json/list"), None);
    }

    #[tokio::test]
    async fn discovery_from_stream_collects_apps_and_pages() {
        let (client_stream, mut server_stream) = tokio::io::duplex(32 * 1024);
        let server = tokio::spawn(async move {
            let mut reassembler = WirChunkReassembler::new();
            let t = Duration::from_secs(2);
            let _ = read_wir_rpc(&mut server_stream, &mut reassembler, t)
                .await
                .unwrap();
            let apps = vec![
                WebInspectorApp {
                    app_id: "PID:10".to_string(),
                    bundle_id: "com.apple.mobilesafari".to_string(),
                    name: "Safari".to_string(),
                    is_active: true,
                    is_ready: true,
                    host_app_id: None,
                },
                WebInspectorApp {
                    app_id: "PID:20".to_string(),
                    bundle_id: "com.example.hybrid".to_string(),
                    name: "HybridApp".to_string(),
                    is_active: false,
                    is_ready: true,
                    host_app_id: None,
                },
            ];
            write_wir_rpc(
                &mut server_stream,
                &WirRpcMessage::ReportConnectedApplicationList { apps },
                false,
                t,
            )
            .await
            .unwrap();

            for _ in 0..2 {
                let req = read_wir_rpc(&mut server_stream, &mut reassembler, t)
                    .await
                    .unwrap();
                if let WirRpcMessage::ForwardGetListing { app_id, .. } = req {
                    let page = if app_id == "PID:10" {
                        WebInspectorPage {
                            app_id: app_id.clone(),
                            page_id: 1,
                            title: "Home".to_string(),
                            url: "https://example.com".to_string(),
                            page_type: WebInspectorPageType::WebPage,
                        }
                    } else {
                        WebInspectorPage {
                            app_id: app_id.clone(),
                            page_id: 3,
                            title: "Embedded WKWebView".to_string(),
                            url: "app://localhost/index.html".to_string(),
                            page_type: WebInspectorPageType::Web,
                        }
                    };
                    write_wir_rpc(
                        &mut server_stream,
                        &WirRpcMessage::ApplicationSentListing {
                            app_id,
                            pages: vec![page],
                        },
                        false,
                        t,
                    )
                    .await
                    .unwrap();
                }
            }
        });

        let targets = list_webinspector_targets_from_stream(
            client_stream,
            false,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].app.bundle_id, "com.apple.mobilesafari");
        assert_eq!(targets[1].app.bundle_id, "com.example.hybrid");
        assert_eq!(targets[1].page.page_type, WebInspectorPageType::Web);

        let cdp_list = format_cdp_json_list(&targets, "127.0.0.1:9222");
        assert_eq!(cdp_list.as_array().unwrap().len(), 2);
        assert_eq!(
            cdp_list[0]["webSocketDebuggerUrl"],
            "ws://127.0.0.1:9222/devtools/page/PID:10/1"
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn discovery_timeout_returns_actionable_safari_web_inspector_hint() {
        let (client_stream, _silent_server) = tokio::io::duplex(4096);
        let err = list_webinspector_targets_from_stream(
            client_stream,
            false,
            Duration::from_millis(80),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, IosError::Timeout(_)));
        assert!(
            err.to_string()
                .contains("Settings -> Safari -> Advanced -> Web Inspector"),
            "unexpected timeout message: {err}"
        );
    }

    #[tokio::test]
    async fn local_cdp_bridge_serves_json_endpoints_and_multiplexed_ws() {
        let (bridge_stream, mut mock_device) = tokio::io::duplex(64 * 1024);

        let device_task = tokio::spawn(async move {
            let mut reassembler = WirChunkReassembler::new();
            let t = Duration::from_secs(5);

            // 1. Expect _rpc_reportIdentifier: and reply with Safari connected.
            let msg1 = read_wir_rpc(&mut mock_device, &mut reassembler, t)
                .await
                .unwrap();
            assert!(matches!(msg1, WirRpcMessage::ReportIdentifier { .. }));

            let safari = WebInspectorApp {
                app_id: "PID:777".to_string(),
                bundle_id: "com.apple.mobilesafari".to_string(),
                name: "Safari".to_string(),
                is_active: true,
                is_ready: true,
                host_app_id: None,
            };
            write_wir_rpc(
                &mut mock_device,
                &WirRpcMessage::ReportConnectedApplicationList { apps: vec![safari] },
                false,
                t,
            )
            .await
            .unwrap();

            // 2. Expect _rpc_forwardGetListing: and reply with one WebPage.
            let msg2 = read_wir_rpc(&mut mock_device, &mut reassembler, t)
                .await
                .unwrap();
            assert!(matches!(
                msg2,
                WirRpcMessage::ForwardGetListing { ref app_id, .. } if app_id == "PID:777"
            ));

            write_wir_rpc(
                &mut mock_device,
                &WirRpcMessage::ApplicationSentListing {
                    app_id: "PID:777".to_string(),
                    pages: vec![WebInspectorPage {
                        app_id: "PID:777".to_string(),
                        page_id: 1,
                        title: "Papz Mobile Test".to_string(),
                        url: "https://example.org/ios".to_string(),
                        page_type: WebInspectorPageType::WebPage,
                    }],
                },
                false,
                t,
            )
            .await
            .unwrap();

            // 3. Expect _rpc_forwardSocketSetup: and announce iOS 13+ Target.targetCreated.
            let msg3 = read_wir_rpc(&mut mock_device, &mut reassembler, t)
                .await
                .unwrap();
            let sender_id = match msg3 {
                WirRpcMessage::ForwardSocketSetup {
                    app_id,
                    page_id,
                    sender_id,
                    ..
                } => {
                    assert_eq!(app_id, "PID:777");
                    assert_eq!(page_id, 1);
                    sender_id
                }
                other => panic!("unexpected RPC: {other:?}"),
            };

            let target_created = json!({
                "method": "Target.targetCreated",
                "params": {
                    "targetInfo": {
                        "targetId": "page-1",
                        "type": "page"
                    }
                }
            });
            write_wir_rpc(
                &mut mock_device,
                &WirRpcMessage::ApplicationSentData {
                    app_id: "PID:777".to_string(),
                    destination_id: sender_id.clone(),
                    data: target_created.to_string().into_bytes(),
                },
                false,
                t,
            )
            .await
            .unwrap();

            // 4. Expect wrapped Target.sendMessageToTarget for Runtime.evaluate and reply!
            let msg4 = read_wir_rpc(&mut mock_device, &mut reassembler, t)
                .await
                .unwrap();
            let payload_val: Value = match msg4 {
                WirRpcMessage::ForwardSocketData { data, .. } => {
                    serde_json::from_slice(&data).unwrap()
                }
                other => panic!("unexpected RPC: {other:?}"),
            };
            assert_eq!(payload_val["method"], "Target.sendMessageToTarget");
            assert_eq!(payload_val["params"]["targetId"], "page-1");
            let wrapper_id = payload_val["id"].as_u64().unwrap();
            let inner_cmd: Value =
                serde_json::from_str(payload_val["params"]["message"].as_str().unwrap()).unwrap();
            assert_eq!(inner_cmd["method"], "Runtime.evaluate");
            assert_eq!(inner_cmd["params"]["expression"], "1 + 1");

            // Send wrapper ack (must be absorbed by bridge) + Target.dispatchMessageFromTarget.
            let ack = json!({"id": wrapper_id, "result": {}});
            write_wir_rpc(
                &mut mock_device,
                &WirRpcMessage::ApplicationSentData {
                    app_id: "PID:777".to_string(),
                    destination_id: sender_id.clone(),
                    data: ack.to_string().into_bytes(),
                },
                false,
                t,
            )
            .await
            .unwrap();

            let dispatch_reply = json!({
                "method": "Target.dispatchMessageFromTarget",
                "params": {
                    "targetId": "page-1",
                    "message": r#"{"id":42,"result":{"result":{"type":"number","value":2},"wasThrown":false}}"#
                }
            });
            write_wir_rpc(
                &mut mock_device,
                &WirRpcMessage::ApplicationSentData {
                    app_id: "PID:777".to_string(),
                    destination_id: sender_id,
                    data: dispatch_reply.to_string().into_bytes(),
                },
                false,
                t,
            )
            .await
            .unwrap();
        });

        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let bridge = start_webinspector_cdp_bridge_with_transport(
            bridge_stream,
            bind_addr,
            false,
            Some("00008130-TEST-UDID".to_string()),
        )
        .await
        .unwrap();

        // Check GET /json/version
        let version_json = http_get_json(bridge.local_addr(), "/json/version").await;
        assert_eq!(version_json["Protocol-Version"], "1.3");
        assert_eq!(version_json["iOS-UDID"], "00008130-TEST-UDID");

        // Check GET /json/list
        let list_json = http_get_json(bridge.local_addr(), "/json/list").await;
        let entries = list_json.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["title"], "Papz Mobile Test");
        assert_eq!(entries[0]["url"], "https://example.org/ios");
        assert_eq!(entries[0]["bundleId"], "com.apple.mobilesafari");
        let ws_url = entries[0]["webSocketDebuggerUrl"].as_str().unwrap();
        assert!(ws_url.ends_with("/devtools/page/PID:777/1"));

        // Connect WebSocket client and execute CDP Runtime.evaluate over iOS 13+ Target mux
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await.unwrap();
        ws.send(WsMessage::Text(
            json!({
                "id": 42,
                "method": "Runtime.evaluate",
                "params": {"expression": "1 + 1", "returnByValue": true}
            })
            .to_string(),
        ))
        .await
        .unwrap();

        let reply_msg = timeout(Duration::from_secs(3), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let reply_json: Value = serde_json::from_str(&reply_msg.into_text().unwrap()).unwrap();
        assert_eq!(reply_json["id"], 42);
        assert_eq!(reply_json["result"]["result"]["value"], 2);

        let _ = ws.close(None).await;
        bridge.shutdown().await;
        device_task.await.unwrap();
    }

    async fn http_get_json(addr: SocketAddr, path: &str) -> Value {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8(resp).unwrap();
        let (_, body) = text.split_once("\r\n\r\n").unwrap();
        serde_json::from_str(body).unwrap()
    }
}
