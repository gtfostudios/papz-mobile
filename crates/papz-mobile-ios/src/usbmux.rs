//! Pure-Rust cross-platform `usbmuxd` protocol client (Unix socket `/var/run/usbmuxd` +
//! TCP `127.0.0.1:27015` / `PAPZ_USBMUXD_ADDR` fallback).
//!
//! Speaks the Apple `usbmuxd` v1 XML-plist wire protocol (`u32 LE len`, `u32 LE version=1`,
//! `u32 LE type=8`, `u32 LE tag`) to discover USB-attached iOS devices, read pair records and
//! host BUID, and open raw multiplexed TCP streams to on-device services (`lockdownd`, runner).

use crate::error::IosError;
use crate::plist::PlistValue;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

#[cfg(unix)]
use tokio::net::UnixStream;

/// Default Unix domain socket path for `usbmuxd` on Linux and macOS.
pub const USBMUXD_UNIX_SOCKET: &str = "/var/run/usbmuxd";
/// Default TCP loopback address for `usbmuxd` on Windows (Apple Mobile Device Service) or tunnels.
pub const USBMUXD_TCP_ADDR: &str = "127.0.0.1:27015";
/// Primary environment override (`unix:///path/to/sock`, `unix:/path`, `/path`, `tcp:host:port`,
/// `tcp://host:port`, or `host:port`).
pub const USBMUXD_ADDR_ENV: &str = "PAPZ_USBMUXD_ADDR";
/// Standard `libimobiledevice` / `idevice` fallback environment variable for `usbmuxd` address.
pub const USBMUXD_SOCKET_ADDRESS_ENV: &str = "USBMUXD_SOCKET_ADDRESS";

/// Fixed binary header size preceding every `usbmuxd` message.
pub const USBMUX_HEADER_LEN: usize = 16;
/// Protocol version `1` (XML plist payloads).
pub const USBMUX_VERSION_PLIST: u32 = 1;
/// Message type `8` (XML plist payload).
pub const USBMUX_MSG_PLIST: u32 = 8;
/// Safety cap on a single `usbmuxd` response frame (4 MiB).
pub const MAX_USBMUX_FRAME_LEN: usize = 4 * 1024 * 1024;

/// 16-byte little-endian `usbmuxd` binary packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbmuxHeader {
    pub length: u32,
    pub version: u32,
    pub msg_type: u32,
    pub tag: u32,
}

impl UsbmuxHeader {
    /// Encodes the 16-byte little-endian header.
    #[must_use]
    pub fn encode(&self) -> [u8; USBMUX_HEADER_LEN] {
        let mut buf = [0u8; USBMUX_HEADER_LEN];
        buf[0..4].copy_from_slice(&self.length.to_le_bytes());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..12].copy_from_slice(&self.msg_type.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tag.to_le_bytes());
        buf
    }

    /// Decodes a 16-byte little-endian header.
    #[must_use]
    pub fn decode(bytes: &[u8; USBMUX_HEADER_LEN]) -> Self {
        let length = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let msg_type = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let tag = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        Self {
            length,
            version,
            msg_type,
            tag,
        }
    }
}

/// Encodes a TCP port into the big-endian integer representation expected by `usbmuxd` `Connect`.
///
/// Per the `usbmuxd` specification, `PortNumber` carries `htons(port)` (e.g. `62078` -> `32498`).
#[must_use]
pub const fn encode_usbmux_port(port: u16) -> u16 {
    port.to_be()
}

/// Decodes a `usbmuxd` big-endian `PortNumber` back into host byte order.
#[must_use]
pub const fn decode_usbmux_port(encoded: u16) -> u16 {
    u16::from_be(encoded)
}

/// Frames a [`PlistValue`] into a complete `usbmuxd` v1 binary packet (`header + XML plist`).
///
/// # Errors
/// Returns [`IosError::Protocol`] if the serialized payload exceeds [`MAX_USBMUX_FRAME_LEN`].
pub fn frame_plist_packet(payload: &PlistValue, tag: u32) -> Result<Vec<u8>, IosError> {
    let xml = payload.to_xml_bytes();
    let total_len = USBMUX_HEADER_LEN
        .checked_add(xml.len())
        .ok_or_else(|| IosError::Protocol("usbmuxd packet length overflow".to_string()))?;
    if total_len > MAX_USBMUX_FRAME_LEN {
        return Err(IosError::Protocol(format!(
            "usbmuxd packet length {total_len} exceeds max {MAX_USBMUX_FRAME_LEN}"
        )));
    }
    let header = UsbmuxHeader {
        length: total_len as u32,
        version: USBMUX_VERSION_PLIST,
        msg_type: USBMUX_MSG_PLIST,
        tag,
    };
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&xml);
    Ok(out)
}

/// Parses a complete framed `usbmuxd` v1 binary packet into its header and XML plist payload.
///
/// # Errors
/// Returns [`IosError::Protocol`] or [`IosError::Plist`] if framing or XML decoding fails.
pub fn parse_plist_packet(bytes: &[u8]) -> Result<(UsbmuxHeader, PlistValue), IosError> {
    if bytes.len() < USBMUX_HEADER_LEN {
        return Err(IosError::Protocol(format!(
            "usbmuxd frame truncated ({} bytes < {USBMUX_HEADER_LEN})",
            bytes.len()
        )));
    }
    let mut hdr_bytes = [0u8; USBMUX_HEADER_LEN];
    hdr_bytes.copy_from_slice(&bytes[..USBMUX_HEADER_LEN]);
    let header = UsbmuxHeader::decode(&hdr_bytes);
    let declared = header.length as usize;
    if declared < USBMUX_HEADER_LEN || declared > bytes.len() {
        return Err(IosError::Protocol(format!(
            "usbmuxd frame length mismatch (declared={declared}, actual={})",
            bytes.len()
        )));
    }
    if header.version != USBMUX_VERSION_PLIST || header.msg_type != USBMUX_MSG_PLIST {
        return Err(IosError::Protocol(format!(
            "unexpected usbmuxd header version={} type={} (expected 1/8)",
            header.version, header.msg_type
        )));
    }
    let plist = PlistValue::from_xml_bytes(&bytes[USBMUX_HEADER_LEN..declared])?;
    Ok((header, plist))
}

/// Metadata for an iOS device reported by `usbmuxd` `ListDevices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbmuxDevice {
    pub device_id: u32,
    pub serial: String,
    pub product_id: u32,
    pub connection_type: String,
}

/// Parses the plist response from a `usbmuxd` `ListDevices` request.
///
/// # Errors
/// Returns [`IosError::Protocol`] if the response does not contain a `DeviceList` array.
pub fn parse_device_list_plist(plist: &PlistValue) -> Result<Vec<UsbmuxDevice>, IosError> {
    let list = plist
        .get_array("DeviceList")
        .ok_or_else(|| IosError::Protocol("usbmuxd ListDevices missing DeviceList array".to_string()))?;

    let mut devices = Vec::with_capacity(list.len());
    for entry in list {
        let props = entry.get("Properties").unwrap_or(entry);
        let device_id = entry
            .get("DeviceID")
            .and_then(PlistValue::as_u32)
            .or_else(|| props.get("DeviceID").and_then(PlistValue::as_u32))
            .unwrap_or(0);
        let serial = props
            .get_str("SerialNumber")
            .unwrap_or_default()
            .trim()
            .to_string();
        if device_id == 0 || serial.is_empty() {
            continue;
        }
        let product_id = props
            .get("ProductID")
            .and_then(PlistValue::as_u32)
            .unwrap_or(0);
        let connection_type = props
            .get_str("ConnectionType")
            .unwrap_or("USB")
            .to_string();
        devices.push(UsbmuxDevice {
            device_id,
            serial,
            product_id,
            connection_type,
        });
    }
    Ok(devices)
}

/// Address configuration for connecting to `usbmuxd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbmuxEndpoint {
    /// Automatic platform default: `/var/run/usbmuxd` on Unix with `127.0.0.1:27015` fallback.
    Auto,
    /// Explicit Unix domain socket path.
    Unix(PathBuf),
    /// Explicit TCP `host:port` endpoint.
    Tcp(String),
}

impl UsbmuxEndpoint {
    /// Parses a raw `PAPZ_USBMUXD_ADDR` or `USBMUXD_SOCKET_ADDRESS` string into a
    /// [`UsbmuxEndpoint`].
    ///
    /// Supports `unix:///path`, `unix:/path`, `UNIX:/path`, bare `/path`, `tcp://host:port`,
    /// `tcp:host:port`, `TCP:host:port`, and bare `host:port` (e.g. `127.0.0.1:27015` for
    /// Windows 11 + WSL2 mirrored networking).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::Auto;
        }
        if let Some(rest) = strip_ascii_scheme_prefix(trimmed, "unix://")
            .or_else(|| strip_ascii_scheme_prefix(trimmed, "unix:"))
        {
            let path = rest.trim();
            return if path.is_empty() {
                Self::Auto
            } else {
                Self::Unix(PathBuf::from(path))
            };
        }
        if let Some(rest) = strip_ascii_scheme_prefix(trimmed, "tcp://")
            .or_else(|| strip_ascii_scheme_prefix(trimmed, "tcp:"))
        {
            let addr = rest.trim();
            return if addr.is_empty() {
                Self::Auto
            } else {
                Self::Tcp(addr.to_string())
            };
        }
        if trimmed.starts_with('/') {
            Self::Unix(PathBuf::from(trimmed))
        } else {
            Self::Tcp(trimmed.to_string())
        }
    }

    /// Resolves the endpoint from explicit env var values, preferring `PAPZ_USBMUXD_ADDR` and
    /// falling back to `USBMUXD_SOCKET_ADDRESS`, or [`Self::Auto`] if neither is non-empty.
    #[must_use]
    pub fn from_env_values(
        papz_usbmuxd_addr: Option<&str>,
        usbmuxd_socket_address: Option<&str>,
    ) -> Self {
        if let Some(raw) = papz_usbmuxd_addr.filter(|s| !s.trim().is_empty()) {
            return Self::parse(raw);
        }
        if let Some(raw) = usbmuxd_socket_address.filter(|s| !s.trim().is_empty()) {
            return Self::parse(raw);
        }
        Self::Auto
    }

    /// Resolves the endpoint from `PAPZ_USBMUXD_ADDR` if set, falling back to
    /// `USBMUXD_SOCKET_ADDRESS`, otherwise [`Self::Auto`].
    #[must_use]
    pub fn from_env() -> Self {
        let primary = std::env::var(USBMUXD_ADDR_ENV).ok();
        let fallback = std::env::var(USBMUXD_SOCKET_ADDRESS_ENV).ok();
        Self::from_env_values(primary.as_deref(), fallback.as_deref())
    }

    /// Formats this endpoint into a normalized `USBMUXD_SOCKET_ADDRESS` value (`host:port` for
    /// TCP or `/path/to/sock` for Unix) suitable for downstream `idevice` integration.
    ///
    /// Returns `None` for [`Self::Auto`] so callers can defer to the downstream library's
    /// platform default, or use [`format_usbmuxd_socket_address`] for a concrete default string.
    #[must_use]
    pub fn to_usbmuxd_socket_address(&self) -> Option<String> {
        match self {
            Self::Auto => None,
            Self::Unix(path) => {
                let raw = path.to_string_lossy();
                let normalized = normalize_unix_path(&raw);
                (!normalized.is_empty()).then(|| normalized.to_string())
            }
            Self::Tcp(addr) => {
                let normalized = normalize_tcp_addr(addr);
                (!normalized.is_empty()).then(|| normalized.to_string())
            }
        }
    }
}

/// Pure helper returning the normalized `USBMUXD_SOCKET_ADDRESS` string (`host:port` or Unix
/// socket path) for a [`UsbmuxEndpoint`], resolving [`UsbmuxEndpoint::Auto`] to the platform
/// default (`USBMUXD_UNIX_SOCKET` on Unix, `USBMUXD_TCP_ADDR` on non-Unix).
#[must_use]
pub fn format_usbmuxd_socket_address(endpoint: &UsbmuxEndpoint) -> String {
    endpoint.to_usbmuxd_socket_address().unwrap_or_else(|| {
        #[cfg(unix)]
        {
            USBMUXD_UNIX_SOCKET.to_string()
        }
        #[cfg(not(unix))]
        {
            USBMUXD_TCP_ADDR.to_string()
        }
    })
}

fn strip_ascii_scheme_prefix<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len() && input[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn normalize_tcp_addr(raw: &str) -> &str {
    let trimmed = raw.trim();
    strip_ascii_scheme_prefix(trimmed, "tcp://")
        .or_else(|| strip_ascii_scheme_prefix(trimmed, "tcp:"))
        .unwrap_or(trimmed)
        .trim()
}

fn normalize_unix_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    strip_ascii_scheme_prefix(trimmed, "unix://")
        .or_else(|| strip_ascii_scheme_prefix(trimmed, "unix:"))
        .unwrap_or(trimmed)
        .trim()
}

/// Platform-agnostic async stream connected to `usbmuxd` (Unix domain socket or TCP).
#[derive(Debug)]
pub enum UsbmuxStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl AsyncRead for UsbmuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UsbmuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Client for talking to the local `usbmuxd` daemon.
#[derive(Debug, Clone)]
pub struct UsbmuxClient {
    endpoint: UsbmuxEndpoint,
    io_timeout: Duration,
}

impl Default for UsbmuxClient {
    fn default() -> Self {
        Self::from_env()
    }
}

impl UsbmuxClient {
    /// Creates a client using `PAPZ_USBMUXD_ADDR` if configured or platform auto-detection.
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            endpoint: UsbmuxEndpoint::from_env(),
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Creates a client bound to an explicit [`UsbmuxEndpoint`].
    #[must_use]
    pub fn with_endpoint(endpoint: UsbmuxEndpoint) -> Self {
        Self {
            endpoint,
            io_timeout: Duration::from_secs(5),
        }
    }

    /// Overrides the per-operation connect/read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Returns the configured [`UsbmuxEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> &UsbmuxEndpoint {
        &self.endpoint
    }

    /// Opens a fresh control/data connection to `usbmuxd`.
    ///
    /// # Errors
    /// Returns [`IosError::UsbmuxdUnavailable`] cleanly when `usbmuxd` is not running.
    pub async fn connect_raw(&self) -> Result<UsbmuxStream, IosError> {
        match &self.endpoint {
            UsbmuxEndpoint::Unix(path) => connect_unix(path, self.io_timeout).await,
            UsbmuxEndpoint::Tcp(addr) => connect_tcp(addr, self.io_timeout).await,
            UsbmuxEndpoint::Auto => {
                #[cfg(unix)]
                {
                    let unix_path = PathBuf::from(USBMUXD_UNIX_SOCKET);
                    match connect_unix(&unix_path, self.io_timeout).await {
                        Ok(stream) => Ok(stream),
                        Err(unix_err) => {
                            if let Ok(tcp) = connect_tcp(USBMUXD_TCP_ADDR, self.io_timeout).await {
                                Ok(tcp)
                            } else {
                                Err(IosError::UsbmuxdUnavailable(format!(
                                    "{unix_err} (and TCP fallback {USBMUXD_TCP_ADDR} unreachable)"
                                )))
                            }
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    connect_tcp(USBMUXD_TCP_ADDR, self.io_timeout).await
                }
            }
        }
    }

    /// Lists currently attached USB (and network-bridged) iOS devices known to `usbmuxd`.
    pub async fn list_usb_devices(&self) -> Result<Vec<UsbmuxDevice>, IosError> {
        let mut stream = self.connect_raw().await?;
        let req = build_base_request("ListDevices");
        let resp = exchange_plist(&mut stream, &req, 1, self.io_timeout).await?;
        parse_device_list_plist(&resp)
    }

    /// Opens a multiplexed stream to `port` on `device_id` via `usbmuxd` `Connect`.
    ///
    /// After a successful `Result` (`Number == 0`), the returned [`UsbmuxStream`] is switched to
    /// raw TCP pass-through directly to the target iOS service (e.g. `lockdownd` port `62078`).
    pub async fn connect_device_port(
        &self,
        device_id: u32,
        port: u16,
    ) -> Result<UsbmuxStream, IosError> {
        let mut stream = self.connect_raw().await?;
        let mut map = base_request_map("Connect");
        map.insert("DeviceID".to_string(), PlistValue::Integer(i64::from(device_id)));
        map.insert(
            "PortNumber".to_string(),
            PlistValue::Integer(i64::from(encode_usbmux_port(port))),
        );
        let req = PlistValue::Dict(map);
        let resp = exchange_plist(&mut stream, &req, 2, self.io_timeout).await?;
        check_usbmux_result(&resp, "Connect")?;
        Ok(stream)
    }

    /// Reads the host System BUID from `usbmuxd` (`ReadBUID`).
    pub async fn read_buid(&self) -> Result<String, IosError> {
        let mut stream = self.connect_raw().await?;
        let req = build_base_request("ReadBUID");
        let resp = exchange_plist(&mut stream, &req, 3, self.io_timeout).await?;
        resp.get_str("BUID")
            .map(ToString::to_string)
            .ok_or_else(|| IosError::Protocol("usbmuxd ReadBUID missing BUID string".to_string()))
    }

    /// Reads and parses the stored pairing record plist for `udid` (`ReadPairRecord`).
    pub async fn read_pair_record(&self, udid: &str) -> Result<PlistValue, IosError> {
        let mut stream = self.connect_raw().await?;
        let mut map = base_request_map("ReadPairRecord");
        map.insert(
            "PairRecordID".to_string(),
            PlistValue::String(udid.to_string()),
        );
        let req = PlistValue::Dict(map);
        let resp = exchange_plist(&mut stream, &req, 4, self.io_timeout).await?;
        if resp.get_str("MessageType") == Some("Result") {
            check_usbmux_result(&resp, "ReadPairRecord")?;
        }
        let data = resp
            .get("PairRecordData")
            .and_then(PlistValue::as_data)
            .ok_or_else(|| {
                IosError::Protocol(format!(
                    "usbmuxd ReadPairRecord missing PairRecordData for {udid}"
                ))
            })?;
        PlistValue::from_xml_bytes(data)
    }
}

/// Lists attached USB iOS devices using the default `usbmuxd` endpoint.
pub async fn list_usb_devices() -> Result<Vec<UsbmuxDevice>, IosError> {
    UsbmuxClient::from_env().list_usb_devices().await
}

/// Connects to `port` on `device_id` via the default `usbmuxd` endpoint.
pub async fn connect_device_port(device_id: u32, port: u16) -> Result<UsbmuxStream, IosError> {
    UsbmuxClient::from_env()
        .connect_device_port(device_id, port)
        .await
}

/// Reads the host System BUID via the default `usbmuxd` endpoint.
pub async fn read_buid() -> Result<String, IosError> {
    UsbmuxClient::from_env().read_buid().await
}

/// Reads the stored pair record plist for `udid` via the default `usbmuxd` endpoint.
pub async fn read_pair_record(udid: &str) -> Result<PlistValue, IosError> {
    UsbmuxClient::from_env().read_pair_record(udid).await
}

/// Active loopback TCP port forwarder bridging `127.0.0.1:<local_port>` -> iOS USB
/// `<device_port>` via `usbmuxd` (analogous to `adb forward`).
///
/// Ideal for forwarding an iOS Flutter Dart VM Service port, companion runner port, or any other
/// device-local TCP server over USB. Dropping this handle or calling
/// [`UsbmuxTcpForwardHandle::shutdown`] stops accepting new connections cleanly.
#[derive(Debug)]
pub struct UsbmuxTcpForwardHandle {
    local_addr: SocketAddr,
    device_id: u32,
    device_port: u16,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl UsbmuxTcpForwardHandle {
    /// Bound loopback socket address (`127.0.0.1:<port>`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Bound localhost TCP port.
    #[must_use]
    pub const fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    /// Target `usbmuxd` `DeviceID` being forwarded.
    #[must_use]
    pub const fn device_id(&self) -> u32 {
        self.device_id
    }

    /// Target on-device TCP port being forwarded.
    #[must_use]
    pub const fn device_port(&self) -> u16 {
        self.device_port
    }

    /// Unwraps the handle into `(local_addr, shutdown_tx, accept_loop_handle)` for callers that
    /// manage task lifetimes directly.
    #[must_use]
    pub fn into_parts(mut self) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<()>) {
        let local_addr = self.local_addr;
        let shutdown_tx = self
            .shutdown_tx
            .take()
            .expect("UsbmuxTcpForwardHandle shutdown channel present until consumed");
        let task = self
            .task
            .take()
            .expect("UsbmuxTcpForwardHandle task present until consumed");
        (local_addr, shutdown_tx, task)
    }

    /// Signals the accept loop to stop and waits for it to exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            let _ = timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for UsbmuxTcpForwardHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
    }
}

/// Starts a loopback TCP port forwarder (`127.0.0.1:<local_port>` -> `device_id:<device_port>`)
/// using the default `usbmuxd` endpoint from the environment.
///
/// Pass `local_port = 0` to bind an OS-assigned ephemeral free port on `127.0.0.1`.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `device_port == 0`, or [`IosError::Io`] if binding the local
/// loopback TCP listener fails.
pub async fn start_tcp_port_forward(
    device_id: u32,
    device_port: u16,
    local_port: u16,
) -> Result<UsbmuxTcpForwardHandle, IosError> {
    start_tcp_port_forward_with_client(UsbmuxClient::from_env(), device_id, device_port, local_port)
        .await
}

/// Starts a loopback TCP port forwarder using an explicit [`UsbmuxClient`].
///
/// # Errors
/// Returns [`IosError::Protocol`] if `device_port == 0`, or [`IosError::Io`] if binding the local
/// loopback TCP listener fails.
pub async fn start_tcp_port_forward_with_client(
    client: UsbmuxClient,
    device_id: u32,
    device_port: u16,
    local_port: u16,
) -> Result<UsbmuxTcpForwardHandle, IosError> {
    if device_port == 0 {
        return Err(IosError::Protocol(
            "usbmuxd TCP port forward requires a non-zero device_port".to_string(),
        ));
    }

    let listener = TcpListener::bind(("127.0.0.1", local_port)).await?;
    let local_addr = listener.local_addr()?;
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((mut local_stream, _peer)) = accepted else {
                        break;
                    };
                    let client_clone = client.clone();
                    tokio::spawn(async move {
                        if let Ok(mut usb_stream) = client_clone
                            .connect_device_port(device_id, device_port)
                            .await
                        {
                            let _ = copy_bidirectional(&mut local_stream, &mut usb_stream).await;
                            let _ = usb_stream.shutdown().await;
                        }
                        let _ = local_stream.shutdown().await;
                    });
                }
            }
        }
    });

    Ok(UsbmuxTcpForwardHandle {
        local_addr,
        device_id,
        device_port,
        shutdown_tx: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Convenience wrapper around [`start_tcp_port_forward`] returning the raw
/// `(local_addr, shutdown_tx, accept_loop_handle)` tuple.
///
/// # Errors
/// Returns [`IosError::Protocol`] if `device_port == 0`, or [`IosError::Io`] if binding fails.
pub async fn bind_usbmux_tcp_forward(
    device_id: u32,
    device_port: u16,
    local_port: u16,
) -> Result<(SocketAddr, oneshot::Sender<()>, JoinHandle<()>), IosError> {
    let handle = start_tcp_port_forward(device_id, device_port, local_port).await?;
    Ok(handle.into_parts())
}

fn base_request_map(message_type: &str) -> BTreeMap<String, PlistValue> {
    let mut map = BTreeMap::new();
    map.insert(
        "MessageType".to_string(),
        PlistValue::String(message_type.to_string()),
    );
    map.insert(
        "ProgName".to_string(),
        PlistValue::String("papz-mobile".to_string()),
    );
    map.insert(
        "ClientVersionString".to_string(),
        PlistValue::String(format!("papz-mobile-ios/{}", env!("CARGO_PKG_VERSION"))),
    );
    map
}

fn build_base_request(message_type: &str) -> PlistValue {
    PlistValue::Dict(base_request_map(message_type))
}

fn check_usbmux_result(resp: &PlistValue, op: &str) -> Result<(), IosError> {
    let code = resp.get_i64("Number").unwrap_or(-1);
    if code == 0 {
        return Ok(());
    }
    let reason = match code {
        1 => "bad command",
        2 => "device not found",
        3 => "connection refused by device port",
        6 => "bad version",
        _ => "unknown error",
    };
    Err(IosError::Protocol(format!(
        "usbmuxd {op} failed with code {code} ({reason})"
    )))
}

async fn exchange_plist<S>(
    stream: &mut S,
    req: &PlistValue,
    tag: u32,
    io_timeout: Duration,
) -> Result<PlistValue, IosError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let framed = frame_plist_packet(req, tag)?;
    timeout(io_timeout, stream.write_all(&framed))
        .await
        .map_err(|_| IosError::Timeout("usbmuxd write timed out".to_string()))??;
    timeout(io_timeout, stream.flush())
        .await
        .map_err(|_| IosError::Timeout("usbmuxd flush timed out".to_string()))??;

    let mut hdr_buf = [0u8; USBMUX_HEADER_LEN];
    timeout(io_timeout, stream.read_exact(&mut hdr_buf))
        .await
        .map_err(|_| IosError::Timeout("usbmuxd header read timed out".to_string()))??;
    let hdr = UsbmuxHeader::decode(&hdr_buf);
    let total = hdr.length as usize;
    if !(USBMUX_HEADER_LEN..=MAX_USBMUX_FRAME_LEN).contains(&total) {
        return Err(IosError::Protocol(format!(
            "invalid usbmuxd response frame length: {total}"
        )));
    }
    let body_len = total - USBMUX_HEADER_LEN;
    let mut body = vec![0u8; body_len];
    timeout(io_timeout, stream.read_exact(&mut body))
        .await
        .map_err(|_| IosError::Timeout("usbmuxd body read timed out".to_string()))??;

    PlistValue::from_xml_bytes(&body)
}

#[cfg(unix)]
async fn connect_unix(path: &PathBuf, io_timeout: Duration) -> Result<UsbmuxStream, IosError> {
    match timeout(io_timeout, UnixStream::connect(path)).await {
        Ok(Ok(s)) => Ok(UsbmuxStream::Unix(s)),
        Ok(Err(e)) => Err(IosError::UsbmuxdUnavailable(format!(
            "could not connect to {}: {e}",
            path.display()
        ))),
        Err(_) => Err(IosError::UsbmuxdUnavailable(format!(
            "timed out connecting to {}",
            path.display()
        ))),
    }
}

#[cfg(not(unix))]
async fn connect_unix(path: &PathBuf, _io_timeout: Duration) -> Result<UsbmuxStream, IosError> {
    Err(IosError::UsbmuxdUnavailable(format!(
        "Unix socket {} is not supported on this OS; use TCP 127.0.0.1:27015",
        path.display()
    )))
}

async fn connect_tcp(addr: &str, io_timeout: Duration) -> Result<UsbmuxStream, IosError> {
    let normalized = normalize_tcp_addr(addr);
    match timeout(io_timeout, TcpStream::connect(normalized)).await {
        Ok(Ok(s)) => Ok(UsbmuxStream::Tcp(s)),
        Ok(Err(e)) => Err(IosError::UsbmuxdUnavailable(format!(
            "could not connect to {normalized}: {e}"
        ))),
        Err(_) => Err(IosError::UsbmuxdUnavailable(format!(
            "timed out connecting to {normalized}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usbmux_header_roundtrip_and_packet_framing() {
        let hdr = UsbmuxHeader {
            length: 256,
            version: USBMUX_VERSION_PLIST,
            msg_type: USBMUX_MSG_PLIST,
            tag: 99,
        };
        let encoded = hdr.encode();
        assert_eq!(&encoded[0..4], &256u32.to_le_bytes());
        assert_eq!(&encoded[4..8], &1u32.to_le_bytes());
        assert_eq!(&encoded[8..12], &8u32.to_le_bytes());
        assert_eq!(&encoded[12..16], &99u32.to_le_bytes());
        assert_eq!(UsbmuxHeader::decode(&encoded), hdr);

        let req = build_base_request("ListDevices");
        let packet = frame_plist_packet(&req, 42).unwrap();
        let (parsed_hdr, parsed_plist) = parse_plist_packet(&packet).unwrap();
        assert_eq!(parsed_hdr.tag, 42);
        assert_eq!(parsed_hdr.length as usize, packet.len());
        assert_eq!(parsed_plist.get_str("MessageType"), Some("ListDevices"));
    }

    #[test]
    fn usbmux_port_big_endian_encoding() {
        // 62078 = 0xF27E -> swapped network order bytes = 0x7EF2 = 32498 on LE hosts.
        let lock_port: u16 = 62078;
        let encoded = encode_usbmux_port(lock_port);
        assert_eq!(encoded.to_ne_bytes(), lock_port.to_be_bytes());
        assert_eq!(decode_usbmux_port(encoded), lock_port);

        let runner_port: u16 = 8468;
        assert_eq!(decode_usbmux_port(encode_usbmux_port(runner_port)), runner_port);
    }

    #[test]
    fn parses_device_list_plist_response() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>DeviceList</key>
  <array>
    <dict>
      <key>DeviceID</key>
      <integer>11</integer>
      <key>MessageType</key>
      <string>Attached</string>
      <key>Properties</key>
      <dict>
        <key>ConnectionType</key>
        <string>USB</string>
        <key>DeviceID</key>
        <integer>11</integer>
        <key>ProductID</key>
        <integer>4776</integer>
        <key>SerialNumber</key>
        <string>00008130-0011223344556677</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>"#;
        let plist = PlistValue::from_xml_str(xml).unwrap();
        let devices = parse_device_list_plist(&plist).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_id, 11);
        assert_eq!(devices[0].serial, "00008130-0011223344556677");
        assert_eq!(devices[0].product_id, 4776);
        assert_eq!(devices[0].connection_type, "USB");
    }

    #[tokio::test]
    async fn unavailable_usbmuxd_returns_graceful_error() {
        let client = UsbmuxClient::with_endpoint(UsbmuxEndpoint::Unix(PathBuf::from(
            "/tmp/nonexistent-papz-usbmuxd-test.sock",
        )))
        .with_timeout(Duration::from_millis(200));
        let err = client.list_usb_devices().await.unwrap_err();
        assert!(matches!(err, IosError::UsbmuxdUnavailable(_)));
    }

    #[test]
    fn parses_usbmux_endpoint_env_vars_and_precedence() {
        // Primary PAPZ_USBMUXD_ADDR takes precedence over USBMUXD_SOCKET_ADDRESS.
        assert_eq!(
            UsbmuxEndpoint::from_env_values(
                Some("127.0.0.1:27015"),
                Some("/var/run/usbmuxd")
            ),
            UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string())
        );

        // Fallback to USBMUXD_SOCKET_ADDRESS when primary is unset or blank.
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, Some("tcp:127.0.0.1:27015")),
            UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string())
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(Some("   "), Some("TCP:127.0.0.1:27015")),
            UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string())
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, Some("tcp://127.0.0.1:27015")),
            UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string())
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, Some("127.0.0.1:27015")),
            UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string())
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, Some("UNIX:/var/run/usbmuxd")),
            UsbmuxEndpoint::Unix(PathBuf::from("/var/run/usbmuxd"))
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, Some("unix:///run/usbmuxd.sock")),
            UsbmuxEndpoint::Unix(PathBuf::from("/run/usbmuxd.sock"))
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, Some("/var/run/usbmuxd")),
            UsbmuxEndpoint::Unix(PathBuf::from("/var/run/usbmuxd"))
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(None, None),
            UsbmuxEndpoint::Auto
        );
        assert_eq!(
            UsbmuxEndpoint::from_env_values(Some("tcp:"), Some("")),
            UsbmuxEndpoint::Auto
        );
    }

    #[test]
    fn formats_normalized_usbmuxd_socket_address() {
        let tcp = UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string());
        assert_eq!(
            tcp.to_usbmuxd_socket_address().as_deref(),
            Some("127.0.0.1:27015")
        );
        assert_eq!(format_usbmuxd_socket_address(&tcp), "127.0.0.1:27015");

        // Even if constructed manually with a scheme prefix, formatting normalizes to `host:port`.
        let tcp_prefixed = UsbmuxEndpoint::Tcp("tcp:127.0.0.1:27015".to_string());
        assert_eq!(
            format_usbmuxd_socket_address(&tcp_prefixed),
            "127.0.0.1:27015"
        );

        let unix = UsbmuxEndpoint::Unix(PathBuf::from("/var/run/usbmuxd"));
        assert_eq!(
            unix.to_usbmuxd_socket_address().as_deref(),
            Some("/var/run/usbmuxd")
        );
        assert_eq!(format_usbmuxd_socket_address(&unix), "/var/run/usbmuxd");

        assert_eq!(UsbmuxEndpoint::Auto.to_usbmuxd_socket_address(), None);
        #[cfg(unix)]
        assert_eq!(
            format_usbmuxd_socket_address(&UsbmuxEndpoint::Auto),
            USBMUXD_UNIX_SOCKET
        );
        #[cfg(not(unix))]
        assert_eq!(
            format_usbmuxd_socket_address(&UsbmuxEndpoint::Auto),
            USBMUXD_TCP_ADDR
        );
    }

    #[tokio::test]
    async fn tcp_port_forward_bridges_bytes_through_mock_usbmuxd() {
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();

        let mock_usbmuxd = tokio::spawn(async move {
            let (mut stream, _) = mock_listener.accept().await.unwrap();
            let mut hdr_buf = [0u8; USBMUX_HEADER_LEN];
            stream.read_exact(&mut hdr_buf).await.unwrap();
            let hdr = UsbmuxHeader::decode(&hdr_buf);
            let mut body = vec![0u8; hdr.length as usize - USBMUX_HEADER_LEN];
            stream.read_exact(&mut body).await.unwrap();
            let req = PlistValue::from_xml_bytes(&body).unwrap();
            assert_eq!(req.get_str("MessageType"), Some("Connect"));
            assert_eq!(req.get_i64("DeviceID"), Some(77));
            assert_eq!(
                req.get_i64("PortNumber"),
                Some(i64::from(encode_usbmux_port(54321)))
            );

            let mut reply = BTreeMap::new();
            reply.insert(
                "MessageType".to_string(),
                PlistValue::String("Result".to_string()),
            );
            reply.insert("Number".to_string(), PlistValue::Integer(0));
            let pkt = frame_plist_packet(&PlistValue::Dict(reply), hdr.tag).unwrap();
            stream.write_all(&pkt).await.unwrap();
            stream.flush().await.unwrap();

            // After Connect succeeds, echo raw forwarded bytes back to the local client.
            let mut echo_buf = [0u8; 16];
            let n = stream.read(&mut echo_buf).await.unwrap();
            stream.write_all(&echo_buf[..n]).await.unwrap();
            stream.flush().await.unwrap();
        });

        let client = UsbmuxClient::with_endpoint(UsbmuxEndpoint::Tcp(mock_addr.to_string()));
        let forward = start_tcp_port_forward_with_client(client, 77, 54321, 0)
            .await
            .unwrap();
        assert_eq!(forward.device_id(), 77);
        assert_eq!(forward.device_port(), 54321);
        assert_ne!(forward.local_port(), 0);

        let mut local_conn = TcpStream::connect(forward.local_addr()).await.unwrap();
        local_conn.write_all(b"dart-vm-ping").await.unwrap();
        local_conn.flush().await.unwrap();
        let mut echoed = [0u8; 12];
        local_conn.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"dart-vm-ping");

        drop(local_conn);
        forward.shutdown().await;
        mock_usbmuxd.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_port_forward_rejects_zero_device_port() {
        let err = start_tcp_port_forward(1, 0, 0).await.unwrap_err();
        assert!(matches!(err, IosError::Protocol(_)));
    }
}
