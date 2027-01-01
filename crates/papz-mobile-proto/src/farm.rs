//! Pure-Rust LAN Device Farm protocol (`papz-mobile-proto::farm`): pinned-TLS RPC server,
//! exclusive per-device lease manager with disconnect auto-reap, optional RFC 6762 mDNS
//! responder (`_papz-farm._tcp.local`), [`RemoteFarmClient`], and [`RemoteDevice`] driver.
//!
//! Wire framing & security boundaries:
//! - 4-byte big-endian `u32` length prefix + UTF-8 JSON payload, strictly capped at
//!   [`MAX_FARM_FRAME_BYTES`] (32 MiB) fail-closed BEFORE allocating.
//! - Peer IP CIDR allowlist (`is_lan_peer_allowed`) is enforced BEFORE `TlsAcceptor::accept`.
//! - Self-signed ECDSA P-256 TLS (`load_or_generate_broker_tls`) + mandatory client SHA-256
//!   leaf certificate fingerprint pinning (`PinnedFingerprintVerifier`).
//! - First frame must be [`FarmAuthRequest`] verified via constant-time `ct_eq_str` before any
//!   [`FarmRequest`] is processed. Bearer tokens are NEVER advertised in mDNS TXT records.

use crate::clearinghouse::{
    build_broker_tls_server_config, build_pinned_tls_connector, load_or_generate_broker_tls,
    normalize_sha256_pin, BrokerError,
};
use crate::discover::detect_primary_lan_ipv4;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use papz_mobile_core::{
    build_lan_cidr_set, ct_eq_str, default_broker_tls_dir, is_lan_peer_allowed, now_unix_ms,
    random_bytes_32, random_token_b64url, sha256_hex, DeviceDetails, DeviceDriver, DeviceInfo,
    DeviceOrientation, DeviceState, DriverCapabilities, MobileKey, Platform, SystemStateExt,
    TelemetryExt, TelemetrySummary,
};
use rustls_pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::TlsAcceptor;

/// Default TCP port for the LAN Device Farm pinned-TLS RPC listener.
pub const FARM_DEFAULT_PORT: u16 = 8469;

/// Wire protocol major version enforced during [`FarmAuthRequest`] / [`FarmAuthResponse`].
pub const FARM_PROTOCOL_VERSION: u32 = 1;

/// RFC 6762 mDNS service type advertised by LAN Device Farm hosts.
pub const FARM_MDNS_SERVICE: &str = "_papz-farm._tcp.local";

/// Hard per-frame wire size cap (32 MiB) for lossless Retina PNG screenshots (fail-closed BEFORE allocating).
pub const MAX_FARM_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Default per-device lease TTL in seconds.
pub const DEFAULT_FARM_LEASE_TTL_SECS: u64 = 300;

/// Maximum per-device lease TTL in seconds (1 hour).
const MAX_FARM_LEASE_TTL_SECS: u64 = 3_600;

/// Default timeout for establishing TCP + TLS + auth handshake to a farm host.
pub const DEFAULT_FARM_CONNECT_TIMEOUT_MS: u64 = 5_000;

/// Default timeout for a single farm RPC roundtrip (screenshots/UI dumps can take several seconds).
pub const DEFAULT_FARM_RPC_TIMEOUT_MS: u64 = 60_000;

const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

/// Object-safe boxed async future returned by [`FarmBackend`] methods (zero `async-trait` dep).
pub type FarmFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, FarmError>> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

/// Errors produced by the LAN Device Farm server, lease manager, framing layer, or remote client.
#[derive(Debug, Error)]
pub enum FarmError {
    #[error("farm I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("farm wire protocol error: {0}")]
    Protocol(String),
    #[error("farm unauthorized: {0}")]
    Unauthorized(String),
    #[error("farm TLS error: {0}")]
    Tls(String),
    #[error("invalid farm configuration: {0}")]
    Config(String),
    #[error("farm frame size {size} exceeds maximum {max} bytes")]
    FrameTooLarge { size: usize, max: usize },
    #[error("farm lease conflict on device '{serial}': held by '{holder}'")]
    LeaseConflict { serial: String, holder: String },
    #[error("farm lease '{lease_id}' not found or expired")]
    LeaseNotFound { lease_id: String },
    #[error("farm device '{serial}' not found")]
    DeviceNotFound { serial: String },
    #[error("farm remote error ({code}): {message}")]
    Remote { code: String, message: String },
}

impl FarmError {
    /// Returns the wire error code associated with this error, if applicable.
    #[must_use]
    pub fn error_code(&self) -> Option<&str> {
        match self {
            Self::LeaseConflict { .. } => Some("lease_conflict"),
            Self::LeaseNotFound { .. } => Some("lease_not_found"),
            Self::DeviceNotFound { .. } => Some("device_not_found"),
            Self::Unauthorized(_) => Some("unauthorized"),
            Self::FrameTooLarge { .. } => Some("frame_too_large"),
            Self::Protocol(_) => Some("protocol_error"),
            Self::Config(_) => Some("invalid_request"),
            Self::Remote { code, .. } => Some(code.as_str()),
            Self::Io(_) => Some("io_error"),
            Self::Tls(_) => Some("tls_error"),
        }
    }

    fn to_wire_response(&self) -> FarmResponse {
        let code = self.error_code().unwrap_or("internal_error").to_string();
        FarmResponse::Error {
            code,
            message: self.to_string(),
        }
    }
}

impl From<BrokerError> for FarmError {
    fn from(err: BrokerError) -> Self {
        match err {
            BrokerError::Io(e) => Self::Io(e),
            BrokerError::Tls(msg) => Self::Tls(msg),
            BrokerError::Config(msg) => Self::Config(msg),
            BrokerError::Unauthorized(msg) => Self::Unauthorized(msg),
            other => Self::Protocol(other.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Endpoint Parsing
// ---------------------------------------------------------------------------

/// Authenticated, certificate-pinned LAN Device Farm endpoint.
#[derive(Clone, PartialEq, Eq)]
pub struct FarmEndpoint {
    pub addr: String,
    pub token: String,
    pub pin_sha256: String,
}

impl fmt::Debug for FarmEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FarmEndpoint")
            .field("addr", &self.addr)
            .field("token", &"[REDACTED]")
            .field("pin_sha256", &self.pin_sha256)
            .finish()
    }
}

/// Parses a LAN Device Farm endpoint URL (`tls://host[:port]` or `farm://host[:port]`,
/// defaulting port to [`FARM_DEFAULT_PORT`] = `8469`), bearer token, and SHA-256 cert pin.
pub fn parse_farm_endpoint(url: &str, token: &str, pin: &str) -> Result<FarmEndpoint, FarmError> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err(FarmError::Config(
            "farm endpoint URL must not be empty".to_string(),
        ));
    }

    let authority = if let Some(rest) = trimmed.strip_prefix("tls://") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("farm://") {
        rest
    } else if trimmed.contains("://") {
        return Err(FarmError::Config(format!(
            "unsupported farm endpoint scheme in {url:?} (expected tls:// or farm://)"
        )));
    } else {
        trimmed
    };

    let authority = authority.trim().trim_end_matches('/');
    if authority.is_empty() || authority.contains('/') {
        return Err(FarmError::Config(format!(
            "invalid farm endpoint authority in {url:?}"
        )));
    }

    let addr = normalize_host_port(authority, FARM_DEFAULT_PORT)?;

    let clean_token = token.trim();
    if clean_token.is_empty() {
        return Err(FarmError::Config(
            "farm endpoint requires a non-empty bearer auth token".to_string(),
        ));
    }

    let normalized_pin = normalize_sha256_pin(pin)?;
    Ok(FarmEndpoint {
        addr,
        token: clean_token.to_string(),
        pin_sha256: normalized_pin,
    })
}

fn normalize_host_port(authority: &str, default_port: u16) -> Result<String, FarmError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return Err(FarmError::Config(format!(
                "unterminated IPv6 bracket in farm endpoint {authority:?}"
            )));
        };
        if host.is_empty() {
            return Err(FarmError::Config(
                "empty IPv6 host in farm endpoint".to_string(),
            ));
        }
        if tail.is_empty() {
            return Ok(format!("[{host}]:{default_port}"));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(FarmError::Config(format!(
                "invalid port suffix in farm endpoint {authority:?}"
            )));
        };
        let port = parse_nonzero_port(port_str, authority)?;
        return Ok(format!("[{host}]:{port}"));
    }

    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return Err(FarmError::Config(format!(
                "invalid host:port {authority:?} (wrap IPv6 addresses in brackets)"
            )));
        }
        let port = parse_nonzero_port(port_str, authority)?;
        Ok(format!("{host}:{port}"))
    } else {
        Ok(format!("{authority}:{default_port}"))
    }
}

fn parse_nonzero_port(port_str: &str, authority: &str) -> Result<u16, FarmError> {
    let port = port_str.parse::<u16>().map_err(|_| {
        FarmError::Config(format!(
            "invalid port {port_str:?} in farm endpoint {authority:?}"
        ))
    })?;
    if port == 0 {
        return Err(FarmError::Config(format!(
            "port must be non-zero in farm endpoint {authority:?}"
        )));
    }
    Ok(port)
}

// ---------------------------------------------------------------------------
// Bounded Length-Prefixed JSON Wire Framing
// ---------------------------------------------------------------------------

/// Reads a single 4-byte big-endian length-prefixed UTF-8 JSON frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary. Enforces `len <= MAX_FARM_FRAME_BYTES`
/// BEFORE allocating the payload buffer (fail-closed against OOM).
pub async fn read_farm_frame<R, T>(reader: &mut R) -> Result<Option<T>, FarmError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        let n = reader.read(&mut len_buf[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(FarmError::Protocol(
                "unexpected EOF while reading 4-byte farm frame length prefix".to_string(),
            ));
        }
        filled += n;
    }

    let frame_len = u32::from_be_bytes(len_buf) as usize;
    if frame_len == 0 {
        return Err(FarmError::Protocol(
            "received empty 0-byte farm frame".to_string(),
        ));
    }
    // Fail-closed BEFORE allocating any payload buffer.
    if frame_len > MAX_FARM_FRAME_BYTES {
        return Err(FarmError::FrameTooLarge {
            size: frame_len,
            max: MAX_FARM_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; frame_len];
    reader.read_exact(&mut payload).await?;
    let parsed = serde_json::from_slice(&payload)
        .map_err(|e| FarmError::Protocol(format!("malformed farm frame JSON: {e}")))?;
    Ok(Some(parsed))
}

/// Writes a single 4-byte big-endian length-prefixed UTF-8 JSON frame to `writer`.
pub async fn write_farm_frame<W, T>(writer: &mut W, value: &T) -> Result<(), FarmError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(value)
        .map_err(|e| FarmError::Protocol(format!("failed to serialize farm frame JSON: {e}")))?;
    if payload.len() > MAX_FARM_FRAME_BYTES {
        return Err(FarmError::FrameTooLarge {
            size: payload.len(),
            max: MAX_FARM_FRAME_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| FarmError::FrameTooLarge {
        size: payload.len(),
        max: MAX_FARM_FRAME_BYTES,
    })?;
    writer.write_all(&len_u32.to_be_bytes()).await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Wire Protocol Types
// ---------------------------------------------------------------------------

/// Mandatory initial authentication frame sent by every LAN Device Farm client.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FarmAuthRequest {
    pub token: String,
    pub client_name: String,
    pub protocol_version: u32,
}

impl fmt::Debug for FarmAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FarmAuthRequest")
            .field("token", &"[REDACTED]")
            .field("client_name", &self.client_name)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

/// Server reply to [`FarmAuthRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FarmAuthResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub host_name: String,
    pub server_version: String,
    pub protocol_version: u32,
}

/// Health & inventory summary returned by [`FarmRequest::Ping`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FarmPong {
    pub host_name: String,
    pub server_version: String,
    pub protocol_version: u32,
    pub uptime_ms: u64,
    pub device_count: usize,
    pub active_leases: usize,
}

/// Active exclusive lease grant returned by `AcquireLease` / `RenewLease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FarmLeaseGrant {
    pub lease_id: String,
    pub serial: String,
    pub agent_id: String,
    pub expires_at_ms: u64,
    pub ttl_secs: u64,
}

/// Device inventory entry returned by [`FarmRequest::ListDevices`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteDeviceEntry {
    pub info: DeviceInfo,
    pub capabilities: DriverCapabilities,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_holder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_expires_at_ms: Option<u64>,
}

/// RPC request frames dispatched over an authenticated LAN Device Farm TLS session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum FarmRequest {
    Ping,
    ListDevices,
    AcquireLease {
        serial: String,
        agent_id: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    RenewLease {
        lease_id: String,
        #[serde(default)]
        ttl_secs: Option<u64>,
    },
    ReleaseLease {
        lease_id: String,
    },
    DeviceDetails {
        serial: String,
        #[serde(default)]
        lease_id: Option<String>,
    },
    CaptureScreenshotPng {
        serial: String,
        #[serde(default)]
        display_id: Option<u32>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    DumpUiHierarchy {
        serial: String,
        #[serde(default)]
        display_id: Option<u32>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    Tap {
        serial: String,
        x: i32,
        y: i32,
        #[serde(default)]
        display_id: Option<u32>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    Swipe {
        serial: String,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        #[serde(default)]
        display_id: Option<u32>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    InputText {
        serial: String,
        text: String,
        #[serde(default)]
        display_id: Option<u32>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    PressKey {
        serial: String,
        key: MobileKey,
        #[serde(default)]
        display_id: Option<u32>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    LaunchApp {
        serial: String,
        package: String,
        #[serde(default)]
        lease_id: Option<String>,
    },
    ForceStopApp {
        serial: String,
        package: String,
        #[serde(default)]
        lease_id: Option<String>,
    },
    OpenUrl {
        serial: String,
        url: String,
        #[serde(default)]
        lease_id: Option<String>,
    },
    GetClipboard {
        serial: String,
        #[serde(default)]
        lease_id: Option<String>,
    },
    SetClipboard {
        serial: String,
        text: String,
        #[serde(default)]
        lease_id: Option<String>,
    },
    SetOrientation {
        serial: String,
        orientation: DeviceOrientation,
        #[serde(default)]
        lease_id: Option<String>,
    },
    SetDemoMode {
        serial: String,
        enabled: bool,
        #[serde(default)]
        lease_id: Option<String>,
    },
    CollectTelemetry {
        serial: String,
        #[serde(default)]
        package: Option<String>,
        #[serde(default)]
        lease_id: Option<String>,
    },
    ListPackages {
        serial: String,
        #[serde(default)]
        third_party_only: bool,
        #[serde(default)]
        lease_id: Option<String>,
    },
}

/// RPC response frames returned by a LAN Device Farm host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum FarmResponse {
    Pong(FarmPong),
    Devices(Vec<RemoteDeviceEntry>),
    LeaseGranted(FarmLeaseGrant),
    Details(DeviceDetails),
    PngBase64(String),
    Hierarchy(String),
    Message(String),
    Text(String),
    Telemetry(TelemetrySummary),
    Packages(Vec<String>),
    Ok,
    Error { code: String, message: String },
}

// ---------------------------------------------------------------------------
// Per-Device Exclusive Lease Manager
// ---------------------------------------------------------------------------

/// Internal lease record tracked by [`FarmLeaseManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FarmLeaseRecord {
    pub lease_id: String,
    pub serial: String,
    pub agent_id: String,
    pub conn_id: u64,
    pub expires_at_ms: u64,
    pub ttl_secs: u64,
}

impl FarmLeaseRecord {
    fn to_grant(&self) -> FarmLeaseGrant {
        FarmLeaseGrant {
            lease_id: self.lease_id.clone(),
            serial: self.serial.clone(),
            agent_id: self.agent_id.clone(),
            expires_at_ms: self.expires_at_ms,
            ttl_secs: self.ttl_secs,
        }
    }
}

/// Exclusive per-serial device lease tracker with lazy expiry eviction and per-connection auto-release.
#[derive(Debug, Clone)]
pub struct FarmLeaseManager {
    leases_by_serial: BTreeMap<String, FarmLeaseRecord>,
    serial_by_lease_id: BTreeMap<String, String>,
    default_ttl_secs: u64,
    require_lease: bool,
}

impl Default for FarmLeaseManager {
    fn default() -> Self {
        Self::new(DEFAULT_FARM_LEASE_TTL_SECS, false)
    }
}

impl FarmLeaseManager {
    #[must_use]
    pub fn new(default_ttl_secs: u64, require_lease: bool) -> Self {
        Self {
            leases_by_serial: BTreeMap::new(),
            serial_by_lease_id: BTreeMap::new(),
            default_ttl_secs: default_ttl_secs.clamp(1, MAX_FARM_LEASE_TTL_SECS),
            require_lease,
        }
    }

    #[must_use]
    pub const fn require_lease(&self) -> bool {
        self.require_lease
    }

    /// Evicts all leases whose `expires_at_ms <= now_ms`.
    pub fn evict_expired(&mut self, now_ms: u64) -> usize {
        let expired: Vec<(String, String)> = self
            .leases_by_serial
            .iter()
            .filter(|(_, rec)| rec.expires_at_ms <= now_ms)
            .map(|(serial, rec)| (serial.clone(), rec.lease_id.clone()))
            .collect();
        let count = expired.len();
        for (serial, lease_id) in expired {
            self.leases_by_serial.remove(&serial);
            self.serial_by_lease_id.remove(&lease_id);
        }
        count
    }

    /// Acquires an exclusive lease on `serial` for `(agent_id, conn_id)`.
    pub fn acquire(
        &mut self,
        serial: &str,
        agent_id: &str,
        conn_id: u64,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> Result<FarmLeaseGrant, FarmError> {
        let clean_serial = serial.trim();
        if clean_serial.is_empty() {
            return Err(FarmError::Config("device serial must not be empty".into()));
        }
        let clean_agent = if agent_id.trim().is_empty() {
            format!("conn-{conn_id}")
        } else {
            agent_id.trim().to_string()
        };

        self.evict_expired(now_ms);
        let ttl = ttl_secs
            .unwrap_or(self.default_ttl_secs)
            .clamp(1, MAX_FARM_LEASE_TTL_SECS);
        let expires_at_ms = now_ms.saturating_add(ttl.saturating_mul(1_000));

        if let Some(existing) = self.leases_by_serial.get_mut(clean_serial) {
            if existing.conn_id == conn_id && existing.agent_id == clean_agent {
                existing.ttl_secs = ttl;
                existing.expires_at_ms = expires_at_ms;
                return Ok(existing.to_grant());
            }
            return Err(FarmError::LeaseConflict {
                serial: clean_serial.to_string(),
                holder: existing.agent_id.clone(),
            });
        }

        let lease_id = format!("fl-{}", &sha256_hex(&random_bytes_32())[..16]);
        let record = FarmLeaseRecord {
            lease_id: lease_id.clone(),
            serial: clean_serial.to_string(),
            agent_id: clean_agent,
            conn_id,
            expires_at_ms,
            ttl_secs: ttl,
        };
        let grant = record.to_grant();
        self.serial_by_lease_id
            .insert(lease_id, clean_serial.to_string());
        self.leases_by_serial
            .insert(clean_serial.to_string(), record);
        Ok(grant)
    }

    /// Renews an existing lease owned by `conn_id`.
    pub fn renew(
        &mut self,
        lease_id: &str,
        conn_id: u64,
        ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> Result<FarmLeaseGrant, FarmError> {
        self.evict_expired(now_ms);
        let Some(serial) = self.serial_by_lease_id.get(lease_id).cloned() else {
            return Err(FarmError::LeaseNotFound {
                lease_id: lease_id.to_string(),
            });
        };
        let Some(record) = self.leases_by_serial.get_mut(&serial) else {
            self.serial_by_lease_id.remove(lease_id);
            return Err(FarmError::LeaseNotFound {
                lease_id: lease_id.to_string(),
            });
        };
        if record.conn_id != conn_id {
            return Err(FarmError::LeaseConflict {
                serial,
                holder: record.agent_id.clone(),
            });
        }
        let ttl = ttl_secs
            .unwrap_or(record.ttl_secs)
            .clamp(1, MAX_FARM_LEASE_TTL_SECS);
        record.ttl_secs = ttl;
        record.expires_at_ms = now_ms.saturating_add(ttl.saturating_mul(1_000));
        Ok(record.to_grant())
    }

    /// Explicitly releases a lease owned by `conn_id`.
    pub fn release(
        &mut self,
        lease_id: &str,
        conn_id: u64,
        now_ms: u64,
    ) -> Result<(), FarmError> {
        self.evict_expired(now_ms);
        let Some(serial) = self.serial_by_lease_id.get(lease_id).cloned() else {
            return Err(FarmError::LeaseNotFound {
                lease_id: lease_id.to_string(),
            });
        };
        if let Some(record) = self.leases_by_serial.get(&serial) {
            if record.conn_id != conn_id {
                return Err(FarmError::LeaseConflict {
                    serial,
                    holder: record.agent_id.clone(),
                });
            }
        }
        self.serial_by_lease_id.remove(lease_id);
        self.leases_by_serial.remove(&serial);
        Ok(())
    }

    /// Automatically releases every lease held by `conn_id` upon client disconnect.
    pub fn release_connection(&mut self, conn_id: u64) -> usize {
        let to_remove: Vec<(String, String)> = self
            .leases_by_serial
            .iter()
            .filter(|(_, rec)| rec.conn_id == conn_id)
            .map(|(serial, rec)| (serial.clone(), rec.lease_id.clone()))
            .collect();
        let count = to_remove.len();
        for (serial, lease_id) in to_remove {
            self.leases_by_serial.remove(&serial);
            self.serial_by_lease_id.remove(&lease_id);
        }
        count
    }

    /// Validates whether `conn_id` with optional `presented_lease_id` may execute a device RPC on `serial`.
    pub fn check_device_access(
        &mut self,
        serial: &str,
        presented_lease_id: Option<&str>,
        conn_id: u64,
        now_ms: u64,
    ) -> Result<(), FarmError> {
        self.evict_expired(now_ms);

        if let Some(active) = self.leases_by_serial.get(serial) {
            let matches_holder = presented_lease_id.is_some_and(|lid| {
                active.conn_id == conn_id && ct_eq_str(lid, &active.lease_id)
            });
            if matches_holder {
                return Ok(());
            }
            return Err(FarmError::LeaseConflict {
                serial: serial.to_string(),
                holder: active.agent_id.clone(),
            });
        }

        // Device has no active lease. Fail closed if caller presented a stale/unknown lease_id.
        if let Some(lid) = presented_lease_id.filter(|s| !s.trim().is_empty()) {
            return Err(FarmError::LeaseNotFound {
                lease_id: lid.to_string(),
            });
        }

        if self.require_lease {
            return Err(FarmError::LeaseConflict {
                serial: serial.to_string(),
                holder: "unleased (require_lease=true)".to_string(),
            });
        }
        Ok(())
    }

    /// Returns `(agent_id, expires_at_ms)` if `serial` currently has an active lease.
    pub fn active_lease_info(&mut self, serial: &str, now_ms: u64) -> Option<(String, u64)> {
        self.evict_expired(now_ms);
        self.leases_by_serial
            .get(serial)
            .map(|r| (r.agent_id.clone(), r.expires_at_ms))
    }

    /// Returns the number of currently active non-expired leases.
    pub fn active_lease_count(&mut self, now_ms: u64) -> usize {
        self.evict_expired(now_ms);
        self.leases_by_serial.len()
    }
}

// ---------------------------------------------------------------------------
// Decoupled Backend Trait
// ---------------------------------------------------------------------------

/// Object-safe async backend plugged into the LAN Device Farm server to expose local Android
/// and iOS devices without coupling `papz-mobile-proto` to platform driver crates.
pub trait FarmBackend: Send + Sync + 'static {
    fn list_devices(&self) -> FarmFuture<'_, Vec<(DeviceInfo, DriverCapabilities)>>;

    fn device_details<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, DeviceDetails>;

    fn capture_screenshot_png<'a>(
        &'a self,
        serial: &'a str,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, Vec<u8>>;

    fn dump_ui_hierarchy<'a>(
        &'a self,
        serial: &'a str,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, String>;

    fn tap<'a>(
        &'a self,
        serial: &'a str,
        x: i32,
        y: i32,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, ()>;

    #[allow(clippy::too_many_arguments)]
    fn swipe<'a>(
        &'a self,
        serial: &'a str,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, ()>;

    fn input_text<'a>(
        &'a self,
        serial: &'a str,
        text: &'a str,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, ()>;

    fn press_key<'a>(
        &'a self,
        serial: &'a str,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, ()>;

    fn launch_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, String>;

    fn force_stop_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, ()>;

    fn open_url<'a>(&'a self, serial: &'a str, url: &'a str) -> FarmFuture<'a, ()>;

    fn get_clipboard<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, String>;

    fn set_clipboard<'a>(&'a self, serial: &'a str, text: &'a str) -> FarmFuture<'a, ()>;

    fn set_orientation<'a>(
        &'a self,
        serial: &'a str,
        orientation: DeviceOrientation,
    ) -> FarmFuture<'a, ()>;

    fn set_demo_mode<'a>(&'a self, _serial: &'a str, _enabled: bool) -> FarmFuture<'a, ()> {
        Box::pin(async {
            Err(FarmError::Remote {
                code: "unsupported".to_string(),
                message: "set_demo_mode is not supported by this farm backend".to_string(),
            })
        })
    }

    fn collect_telemetry<'a>(
        &'a self,
        serial: &'a str,
        package: Option<&'a str>,
    ) -> FarmFuture<'a, TelemetrySummary>;

    fn list_packages<'a>(
        &'a self,
        serial: &'a str,
        third_party_only: bool,
    ) -> FarmFuture<'a, Vec<String>>;
}

// ---------------------------------------------------------------------------
// LAN Device Farm Server
// ---------------------------------------------------------------------------

/// Configuration options for starting a pinned-TLS LAN Device Farm host server.
#[derive(Clone)]
pub struct FarmServerOptions {
    pub listen_addr: SocketAddr,
    pub allowed_cidrs: Vec<String>,
    pub token: Option<String>,
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    pub host_name: String,
    pub require_lease: bool,
    pub default_lease_ttl_secs: u64,
    pub advertise_mdns: bool,
    /// Optional idle duration after which unleased devices are sent `MobileKey::Sleep` and
    /// automatically woken via `MobileKey::Wakeup` on the next device RPC (`None` = disabled).
    pub idle_sleep: Option<Duration>,
}

impl Default for FarmServerOptions {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([0, 0, 0, 0], FARM_DEFAULT_PORT)),
            allowed_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "::1/128".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            token: None,
            tls_cert_path: None,
            tls_key_path: None,
            host_name: detect_host_name(),
            require_lease: false,
            default_lease_ttl_secs: DEFAULT_FARM_LEASE_TTL_SECS,
            advertise_mdns: true,
            idle_sleep: None,
        }
    }
}

impl fmt::Debug for FarmServerOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FarmServerOptions")
            .field("listen_addr", &self.listen_addr)
            .field("allowed_cidrs", &self.allowed_cidrs)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("tls_cert_path", &self.tls_cert_path)
            .field("tls_key_path", &self.tls_key_path)
            .field("host_name", &self.host_name)
            .field("require_lease", &self.require_lease)
            .field("default_lease_ttl_secs", &self.default_lease_ttl_secs)
            .field("advertise_mdns", &self.advertise_mdns)
            .field("idle_sleep", &self.idle_sleep)
            .finish()
    }
}

/// Live handle returned by [`start_farm_server`].
pub struct FarmServerHandle {
    pub listen_addr: SocketAddr,
    pub pin_sha256: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub host_name: String,
    pub token: String,
    pub mdns_active: bool,
    pub shutdown_tx: watch::Sender<bool>,
    pub join_handle: JoinHandle<Result<(), FarmError>>,
}

impl fmt::Debug for FarmServerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FarmServerHandle")
            .field("listen_addr", &self.listen_addr)
            .field("pin_sha256", &self.pin_sha256)
            .field("cert_path", &self.cert_path)
            .field("key_path", &self.key_path)
            .field("host_name", &self.host_name)
            .field("token", &"[REDACTED]")
            .field("mdns_active", &self.mdns_active)
            .finish()
    }
}

impl FarmServerHandle {
    /// Signals graceful shutdown without awaiting listener teardown.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals graceful shutdown and awaits complete server teardown.
    pub async fn shutdown(self) -> Result<(), FarmError> {
        let _ = self.shutdown_tx.send(true);
        self.join_handle
            .await
            .map_err(|e| FarmError::Protocol(format!("farm server task failed: {e}")))?
    }

    /// Awaits natural server termination.
    pub async fn wait(self) -> Result<(), FarmError> {
        self.join_handle
            .await
            .map_err(|e| FarmError::Protocol(format!("farm server task failed: {e}")))?
    }
}

#[derive(Debug, Clone)]
struct DeviceActivityEntry {
    last_activity: Instant,
    asleep: bool,
}

struct FarmServerState {
    backend: Arc<dyn FarmBackend>,
    leases: Mutex<FarmLeaseManager>,
    activity: Mutex<HashMap<String, DeviceActivityEntry>>,
    wake_settle: Duration,
    expected_token: String,
    host_name: String,
    started_at: Instant,
    next_conn_id: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
}

/// Starts a pinned-TLS LAN Device Farm server in the background and returns [`FarmServerHandle`]
/// once the TCP listener and TLS identity are initialized.
pub async fn start_farm_server(
    opts: FarmServerOptions,
    backend: Arc<dyn FarmBackend>,
) -> Result<FarmServerHandle, FarmError> {
    // 1. Validate LAN CIDR allowlist (fail-closed if invalid).
    let cidr_set = build_lan_cidr_set(&opts.allowed_cidrs).map_err(FarmError::Config)?;

    // 2. Load or generate self-signed ECDSA P-256 TLS identity & server config.
    let tls_dir = default_broker_tls_dir();
    let cert_path = opts
        .tls_cert_path
        .unwrap_or_else(|| tls_dir.join("farm.crt.pem"));
    let key_path = opts
        .tls_key_path
        .unwrap_or_else(|| tls_dir.join("farm.key.pem"));
    let identity = load_or_generate_broker_tls(&cert_path, &key_path)?;
    let server_cfg = build_broker_tls_server_config(&identity.cert_der, &identity.key_der)?;
    let acceptor = TlsAcceptor::from(server_cfg);

    // 3. Resolve bearer token and host name.
    let token = match opts.token.as_deref().map(str::trim) {
        Some(t) if !t.is_empty() => t.to_string(),
        _ => random_token_b64url(32),
    };
    let host_name = if opts.host_name.trim().is_empty() {
        detect_host_name()
    } else {
        opts.host_name.trim().to_string()
    };

    // 4. Bind TCP listener.
    let tcp_listener = TcpListener::bind(opts.listen_addr).await?;
    let local_addr = tcp_listener.local_addr()?;

    // 5. Optionally start best-effort RFC 6762 mDNS responder (never fatal if port 5353 unavailable).
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mdns_socket = if opts.advertise_mdns {
        try_bind_mdns_socket().await
    } else {
        None
    };
    let mdns_active = mdns_socket.is_some();

    let idle_sleep = opts.idle_sleep.filter(|d| !d.is_zero());
    // Settle briefly after auto-waking a sleeping device so the display backlight and SpringBoard
    // transition finish before screenshots or taps; scale down for sub-second test timeouts.
    let wake_settle = idle_sleep
        .map(|d| (d / 2).min(Duration::from_millis(300)))
        .unwrap_or(Duration::from_millis(300));

    let state = Arc::new(FarmServerState {
        backend,
        leases: Mutex::new(FarmLeaseManager::new(
            opts.default_lease_ttl_secs,
            opts.require_lease,
        )),
        activity: Mutex::new(HashMap::new()),
        wake_settle,
        expected_token: token.clone(),
        host_name: host_name.clone(),
        started_at: Instant::now(),
        next_conn_id: AtomicU64::new(1),
        shutdown_tx: shutdown_tx.clone(),
    });

    let mdns_host = host_name.clone();
    let mdns_pin = identity.pin_sha256.clone();
    let mdns_ip = match local_addr.ip() {
        IpAddr::V4(v4) if !v4.is_unspecified() => v4,
        _ => detect_primary_lan_ipv4().unwrap_or(Ipv4Addr::LOCALHOST),
    };
    let mdns_port = local_addr.port();

    // 6. Spawn supervisor task owning TCP accept loop, optional mDNS responder, and optional
    // idle-sleep sweeper. Clone shutdown receivers BEFORE spawning so an immediate
    // `handle.shutdown()` cannot mark `true` as seen before child tasks subscribe.
    let mut accept_shutdown = shutdown_rx.clone();
    let mdns_shutdown = shutdown_rx.clone();
    let idle_shutdown = shutdown_rx.clone();
    let idle_state = Arc::clone(&state);
    let join_handle = tokio::spawn(async move {
        let mdns_task = mdns_socket.map(|sock| {
            tokio::spawn(async move {
                run_mdns_responder(sock, mdns_host, mdns_ip, mdns_port, mdns_pin, mdns_shutdown)
                    .await;
            })
        });

        let idle_task = idle_sleep.map(|idle_timeout| {
            tokio::spawn(async move {
                run_idle_sleep_sweeper(idle_state, idle_timeout, idle_shutdown).await;
            })
        });

        let accept_state = Arc::clone(&state);
        let accept_task = tokio::spawn(async move {
            loop {
                if *accept_shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    accept_res = tcp_listener.accept() => {
                        match accept_res {
                            Ok((tcp_stream, peer_addr)) => {
                                // Fail-closed CIDR check BEFORE TLS handshake.
                                if !is_lan_peer_allowed(peer_addr.ip(), &cidr_set) {
                                    drop(tcp_stream);
                                    continue;
                                }
                                let conn_acceptor = acceptor.clone();
                                let conn_state = Arc::clone(&accept_state);
                                let conn_id = conn_state
                                    .next_conn_id
                                    .fetch_add(1, Ordering::Relaxed);
                                tokio::spawn(async move {
                                    let tls_res = timeout(
                                        Duration::from_secs(5),
                                        conn_acceptor.accept(tcp_stream),
                                    )
                                    .await;
                                    if let Ok(Ok(tls_stream)) = tls_res {
                                        handle_farm_connection(tls_stream, conn_id, &conn_state).await;
                                        // Unconditionally release all leases held by this disconnected client.
                                        conn_state.leases.lock().await.release_connection(conn_id);
                                    }
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        }
                    }
                    changed = accept_shutdown.changed() => {
                        if changed.is_err() || *accept_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
        let _ = accept_task.await;
        if let Some(t) = mdns_task {
            let _ = t.await;
        }
        if let Some(t) = idle_task {
            let _ = t.await;
        }
        Ok(())
    });

    Ok(FarmServerHandle {
        listen_addr: local_addr,
        pin_sha256: identity.pin_sha256,
        cert_path: identity.cert_path,
        key_path: identity.key_path,
        host_name,
        token,
        mdns_active,
        shutdown_tx,
        join_handle,
    })
}

/// Starts the LAN Device Farm server and runs until `Ctrl-C` or shutdown signal.
pub async fn run_farm_server(
    opts: FarmServerOptions,
    backend: Arc<dyn FarmBackend>,
) -> Result<(), FarmError> {
    let handle = start_farm_server(opts, backend).await?;
    let shutdown_tx = handle.shutdown_tx.clone();
    let ctrl_c_watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = shutdown_tx.send(true);
        }
    });
    let res = handle.wait().await;
    ctrl_c_watcher.abort();
    res
}

async fn handle_farm_connection<S>(mut stream: S, conn_id: u64, state: &Arc<FarmServerState>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_version = env!("CARGO_PKG_VERSION").to_string();

    // 1. Enforce mandatory FarmAuthRequest as the first frame (constant-time token check).
    let auth_req: FarmAuthRequest = match timeout(Duration::from_secs(5), read_farm_frame(&mut stream)).await {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return,
        Ok(Err(err)) => {
            let _ = write_farm_frame(
                &mut stream,
                &FarmAuthResponse {
                    ok: false,
                    error: Some(err.to_string()),
                    host_name: state.host_name.clone(),
                    server_version,
                    protocol_version: FARM_PROTOCOL_VERSION,
                },
            )
            .await;
            return;
        }
        Err(_) => {
            let _ = write_farm_frame(
                &mut stream,
                &FarmAuthResponse {
                    ok: false,
                    error: Some("authentication handshake timed out".to_string()),
                    host_name: state.host_name.clone(),
                    server_version,
                    protocol_version: FARM_PROTOCOL_VERSION,
                },
            )
            .await;
            return;
        }
    };

    if auth_req.protocol_version != FARM_PROTOCOL_VERSION {
        let _ = write_farm_frame(
            &mut stream,
            &FarmAuthResponse {
                ok: false,
                error: Some(format!(
                    "unsupported farm protocol version {} (server supports {})",
                    auth_req.protocol_version, FARM_PROTOCOL_VERSION
                )),
                host_name: state.host_name.clone(),
                server_version,
                protocol_version: FARM_PROTOCOL_VERSION,
            },
        )
        .await;
        return;
    }

    let token_ok = !auth_req.token.is_empty() && ct_eq_str(&auth_req.token, &state.expected_token);
    if !token_ok {
        let _ = write_farm_frame(
            &mut stream,
            &FarmAuthResponse {
                ok: false,
                error: Some("invalid farm auth token".to_string()),
                host_name: state.host_name.clone(),
                server_version,
                protocol_version: FARM_PROTOCOL_VERSION,
            },
        )
        .await;
        return;
    }

    if write_farm_frame(
        &mut stream,
        &FarmAuthResponse {
            ok: true,
            error: None,
            host_name: state.host_name.clone(),
            server_version,
            protocol_version: FARM_PROTOCOL_VERSION,
        },
    )
    .await
    .is_err()
    {
        return;
    }

    // 2. Dispatch framed FarmRequest RPCs until EOF, error, or server shutdown.
    let mut shutdown_rx = state.shutdown_tx.subscribe();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let frame_res = tokio::select! {
            res = read_farm_frame::<_, FarmRequest>(&mut stream) => res,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
        };

        let req = match frame_res {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(err) => {
                let _ = write_farm_frame(&mut stream, &err.to_wire_response()).await;
                break;
            }
        };

        let resp = dispatch_farm_request(state, conn_id, req).await;
        if write_farm_frame(&mut stream, &resp).await.is_err() {
            break;
        }
    }
}

async fn dispatch_farm_request(
    state: &Arc<FarmServerState>,
    conn_id: u64,
    req: FarmRequest,
) -> FarmResponse {
    match req {
        FarmRequest::Ping => {
            let device_count = state.backend.list_devices().await.map(|v| v.len()).unwrap_or(0);
            let active_leases = state.leases.lock().await.active_lease_count(now_unix_ms());
            FarmResponse::Pong(FarmPong {
                host_name: state.host_name.clone(),
                server_version: env!("CARGO_PKG_VERSION").to_string(),
                protocol_version: FARM_PROTOCOL_VERSION,
                uptime_ms: state.started_at.elapsed().as_millis() as u64,
                device_count,
                active_leases,
            })
        }
        FarmRequest::ListDevices => match state.backend.list_devices().await {
            Ok(devices) => {
                let now_ms = now_unix_ms();
                let mut leases = state.leases.lock().await;
                let entries = devices
                    .into_iter()
                    .map(|(info, capabilities)| {
                        let lease_info = leases.active_lease_info(&info.serial, now_ms);
                        RemoteDeviceEntry {
                            info,
                            capabilities,
                            lease_holder: lease_info.as_ref().map(|(h, _)| h.clone()),
                            lease_expires_at_ms: lease_info.map(|(_, exp)| exp),
                        }
                    })
                    .collect();
                FarmResponse::Devices(entries)
            }
            Err(err) => err.to_wire_response(),
        },
        FarmRequest::AcquireLease {
            serial,
            agent_id,
            ttl_secs,
        } => {
            let res = {
                let mut leases = state.leases.lock().await;
                leases.acquire(&serial, &agent_id, conn_id, ttl_secs, now_unix_ms())
            };
            match res {
                Ok(grant) => {
                    ensure_device_awake(state, &serial, true).await;
                    FarmResponse::LeaseGranted(grant)
                }
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::RenewLease { lease_id, ttl_secs } => {
            let res = {
                let mut leases = state.leases.lock().await;
                leases.renew(&lease_id, conn_id, ttl_secs, now_unix_ms())
            };
            match res {
                Ok(grant) => {
                    ensure_device_awake(state, &grant.serial, false).await;
                    FarmResponse::LeaseGranted(grant)
                }
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::ReleaseLease { lease_id } => {
            let mut leases = state.leases.lock().await;
            match leases.release(&lease_id, conn_id, now_unix_ms()) {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::DeviceDetails { serial, lease_id } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.device_details(&serial).await {
                Ok(details) => FarmResponse::Details(details),
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::CaptureScreenshotPng {
            serial,
            display_id,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state
                .backend
                .capture_screenshot_png(&serial, display_id)
                .await
            {
                Ok(png_bytes) => FarmResponse::PngBase64(BASE64_STANDARD.encode(&png_bytes)),
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::DumpUiHierarchy {
            serial,
            display_id,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.dump_ui_hierarchy(&serial, display_id).await {
                Ok(xml) => FarmResponse::Hierarchy(xml),
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::Tap {
            serial,
            x,
            y,
            display_id,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.tap(&serial, x, y, display_id).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::Swipe {
            serial,
            x1,
            y1,
            x2,
            y2,
            duration_ms,
            display_id,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state
                .backend
                .swipe(&serial, x1, y1, x2, y2, duration_ms, display_id)
                .await
            {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::InputText {
            serial,
            text,
            display_id,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.input_text(&serial, &text, display_id).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::PressKey {
            serial,
            key,
            display_id,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            let is_sleep_key = matches!(key, MobileKey::Sleep | MobileKey::Power);
            if !is_sleep_key && key != MobileKey::Wakeup {
                ensure_device_awake(state, &serial, true).await;
            }
            match state.backend.press_key(&serial, key, display_id).await {
                Ok(()) => {
                    if is_sleep_key {
                        mark_device_asleep(state, &serial).await;
                    } else {
                        ensure_device_awake(state, &serial, false).await;
                    }
                    FarmResponse::Ok
                }
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::LaunchApp {
            serial,
            package,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.launch_app(&serial, &package).await {
                Ok(msg) => FarmResponse::Message(msg),
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::ForceStopApp {
            serial,
            package,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, false).await;
            match state.backend.force_stop_app(&serial, &package).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::OpenUrl {
            serial,
            url,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.open_url(&serial, &url).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::GetClipboard { serial, lease_id } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.get_clipboard(&serial).await {
                Ok(text) => FarmResponse::Text(text),
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::SetClipboard {
            serial,
            text,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.set_clipboard(&serial, &text).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::SetOrientation {
            serial,
            orientation,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, true).await;
            match state.backend.set_orientation(&serial, orientation).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::SetDemoMode {
            serial,
            enabled,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, false).await;
            match state.backend.set_demo_mode(&serial, enabled).await {
                Ok(()) => FarmResponse::Ok,
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::CollectTelemetry {
            serial,
            package,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, false).await;
            match state
                .backend
                .collect_telemetry(&serial, package.as_deref())
                .await
            {
                Ok(summary) => FarmResponse::Telemetry(summary),
                Err(err) => err.to_wire_response(),
            }
        }
        FarmRequest::ListPackages {
            serial,
            third_party_only,
            lease_id,
        } => {
            if let Err(err) = check_lease(state, &serial, lease_id.as_deref(), conn_id).await {
                return err.to_wire_response();
            }
            ensure_device_awake(state, &serial, false).await;
            match state.backend.list_packages(&serial, third_party_only).await {
                Ok(pkgs) => FarmResponse::Packages(pkgs),
                Err(err) => err.to_wire_response(),
            }
        }
    }
}

async fn mark_device_asleep(state: &Arc<FarmServerState>, serial: &str) {
    let mut map = state.activity.lock().await;
    map.insert(
        serial.to_string(),
        DeviceActivityEntry {
            last_activity: Instant::now(),
            asleep: true,
        },
    );
}

async fn ensure_device_awake(state: &Arc<FarmServerState>, serial: &str, trigger_wake: bool) {
    let was_asleep = {
        let mut map = state.activity.lock().await;
        let entry = map
            .entry(serial.to_string())
            .or_insert_with(|| DeviceActivityEntry {
                last_activity: Instant::now(),
                asleep: false,
            });
        entry.last_activity = Instant::now();
        let prev = entry.asleep;
        if trigger_wake {
            entry.asleep = false;
        }
        prev
    };

    if trigger_wake && was_asleep {
        let _ = state
            .backend
            .press_key(serial, MobileKey::Wakeup, None)
            .await;
        if !state.wake_settle.is_zero() {
            tokio::time::sleep(state.wake_settle).await;
        }
    }
}

/// Periodically puts idle, unleased farm devices to sleep via `MobileKey::Sleep` so displays turn
/// off cleanly when unused; the next device RPC automatically wakes them via `ensure_device_awake`.
async fn run_idle_sleep_sweeper(
    state: Arc<FarmServerState>,
    idle_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sweep_interval = (idle_timeout / 4).clamp(Duration::from_millis(25), Duration::from_secs(15));
    let mut tick = tokio::time::interval(sweep_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = tick.tick() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                let Ok(devices) = state.backend.list_devices().await else {
                    continue;
                };
                let now = Instant::now();
                let now_ms = now_unix_ms();
                let live_serials: std::collections::HashSet<String> = devices
                    .iter()
                    .filter(|(info, _)| info.state == DeviceState::Online)
                    .map(|(info, _)| info.serial.clone())
                    .collect();

                let mut to_sleep: Vec<String> = Vec::new();
                {
                    let mut activity = state.activity.lock().await;
                    let mut leases = state.leases.lock().await;
                    activity.retain(|serial, _| live_serials.contains(serial));
                    for serial in &live_serials {
                        let entry = activity
                            .entry(serial.clone())
                            .or_insert_with(|| DeviceActivityEntry {
                                last_activity: now,
                                asleep: false,
                            });
                        if leases.active_lease_info(serial, now_ms).is_some() {
                            entry.last_activity = now;
                            continue;
                        }
                        if !entry.asleep && now.duration_since(entry.last_activity) >= idle_timeout {
                            entry.asleep = true;
                            to_sleep.push(serial.clone());
                        }
                    }
                }

                for serial in to_sleep {
                    if state
                        .backend
                        .press_key(&serial, MobileKey::Sleep, None)
                        .await
                        .is_err()
                    {
                        let mut activity = state.activity.lock().await;
                        if let Some(entry) = activity.get_mut(&serial) {
                            entry.asleep = false;
                        }
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

async fn check_lease(
    state: &Arc<FarmServerState>,
    serial: &str,
    lease_id: Option<&str>,
    conn_id: u64,
) -> Result<(), FarmError> {
    let mut leases = state.leases.lock().await;
    leases.check_device_access(serial, lease_id, conn_id, now_unix_ms())
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 6762 mDNS Responder (Best-Effort, Zero Secrets in TXT)
// ---------------------------------------------------------------------------

async fn try_bind_mdns_socket() -> Option<UdpSocket> {
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, MDNS_PORT);
    let sock = UdpSocket::bind(bind_addr).await.ok()?;
    if sock
        .join_multicast_v4(MDNS_MULTICAST_V4, Ipv4Addr::UNSPECIFIED)
        .is_err()
    {
        return None;
    }
    let _ = sock.set_multicast_loop_v4(true);
    Some(sock)
}

async fn run_mdns_responder(
    sock: UdpSocket,
    host_name: String,
    ip: Ipv4Addr,
    port: u16,
    pin_sha256: String,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if *shutdown_rx.borrow() {
        return;
    }

    let response_pkt = build_farm_mdns_response(&host_name, ip, port, &pin_sha256);
    let mcast_target = SocketAddr::V4(SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT));

    // Unsolicited RFC 6762 announcement on startup.
    let _ = sock.send_to(&response_pkt, mcast_target).await;

    let mut announce_ticker = tokio::time::interval(Duration::from_secs(60));
    announce_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    announce_ticker.tick().await; // skip immediate duplicate tick

    let mut buf = [0u8; 4096];
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            recv_res = sock.recv_from(&mut buf) => {
                if let Ok((n, src)) = recv_res {
                    if let Some(unicast_requested) = mdns_query_matches_farm(&buf[..n]) {
                        let dest = if unicast_requested { src } else { mcast_target };
                        let _ = sock.send_to(&response_pkt, dest).await;
                    }
                }
            }
            _ = announce_ticker.tick() => {
                let _ = sock.send_to(&response_pkt, mcast_target).await;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

/// Builds a pure-Rust RFC 6762 mDNS response packet advertising `_papz-farm._tcp.local` with
/// PTR, SRV, TXT (`v=1`, `host=<host>`, `pin=<first 16 hex>`, `port=<port>`), and A records.
///
/// SECURITY: Never includes any bearer auth token in TXT records.
#[must_use]
pub fn build_farm_mdns_response(
    host_name: &str,
    ip: Ipv4Addr,
    port: u16,
    pin_sha256: &str,
) -> Vec<u8> {
    let safe_label = sanitize_dns_label(host_name);
    let instance_name = format!("{safe_label}.{FARM_MDNS_SERVICE}");
    let target_host = format!("{safe_label}.local");

    let clean_pin = pin_sha256
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(pin_sha256.trim())
        .replace(':', "")
        .to_ascii_lowercase();
    let pin_prefix = &clean_pin[..clean_pin.len().min(16)];

    let mut pkt = Vec::with_capacity(256);
    // DNS Header: ID=0, Flags=0x8400 (QR=1, AA=1), QDCOUNT=0, ANCOUNT=4, NSCOUNT=0, ARCOUNT=0.
    pkt.extend_from_slice(&[
        0x00, 0x00, // ID
        0x84, 0x00, // QR=1 (response), AA=1 (authoritative)
        0x00, 0x00, // QDCOUNT=0
        0x00, 0x04, // ANCOUNT=4 (PTR + SRV + TXT + A)
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ]);

    // 1. PTR record: _papz-farm._tcp.local -> <instance>._papz-farm._tcp.local
    let ptr_rdata = encode_dns_name(&instance_name);
    write_dns_rr(&mut pkt, FARM_MDNS_SERVICE, 12, 0x0001, 120, &ptr_rdata);

    // 2. SRV record: <instance>._papz-farm._tcp.local -> priority=0, weight=0, port, <host>.local
    let mut srv_rdata = Vec::with_capacity(6 + target_host.len() + 2);
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&0u16.to_be_bytes());
    srv_rdata.extend_from_slice(&port.to_be_bytes());
    srv_rdata.extend_from_slice(&encode_dns_name(&target_host));
    write_dns_rr(&mut pkt, &instance_name, 33, 0x8001, 120, &srv_rdata);

    // 3. TXT record: v=1, host=<host>, pin=<16 hex>, port=<port> (NEVER bearer token!)
    let txt_entries = [
        format!("v={FARM_PROTOCOL_VERSION}"),
        format!("host={}", host_name.trim()),
        format!("pin={pin_prefix}"),
        format!("port={port}"),
    ];
    let mut txt_rdata = Vec::new();
    for entry in &txt_entries {
        let bytes = entry.as_bytes();
        let clipped = &bytes[..bytes.len().min(255)];
        txt_rdata.push(clipped.len() as u8);
        txt_rdata.extend_from_slice(clipped);
    }
    write_dns_rr(&mut pkt, &instance_name, 16, 0x8001, 120, &txt_rdata);

    // 4. A record: <host>.local -> IPv4
    write_dns_rr(&mut pkt, &target_host, 1, 0x8001, 120, &ip.octets());

    pkt
}

/// Checks if a raw mDNS packet is a query targeting `_papz-farm._tcp.local`.
/// Returns `Some(unicast_requested)` on match, `None` otherwise.
fn mdns_query_matches_farm(pkt: &[u8]) -> Option<bool> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    // QR bit (0x8000) == 0 means query.
    if (flags & 0x8000) != 0 {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        let (name, next) = read_dns_qname_simple(pkt, pos)?;
        if next + 4 > pkt.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
        let lower = name.to_ascii_lowercase();
        if (qtype == 12 || qtype == 255)
            && (lower == FARM_MDNS_SERVICE || lower == "_services._dns-sd._udp.local")
        {
            let qu_bit = (qclass & 0x8000) != 0;
            return Some(qu_bit);
        }
        pos = next + 4;
    }
    None
}

fn read_dns_qname_simple(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some((labels.join("."), pos + 1));
        }
        if (len & 0xC0) != 0 {
            // Skip compressed names in queries gracefully.
            return None;
        }
        let l = len as usize;
        let next = pos + 1 + l;
        if next > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos + 1..next]).into_owned());
        pos = next;
    }
    None
}

fn write_dns_rr(pkt: &mut Vec<u8>, name: &str, rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) {
    pkt.extend_from_slice(&encode_dns_name(name));
    pkt.extend_from_slice(&rtype.to_be_bytes());
    pkt.extend_from_slice(&rclass.to_be_bytes());
    pkt.extend_from_slice(&ttl.to_be_bytes());
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(rdata);
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        let clipped = &bytes[..bytes.len().min(63)];
        out.push(clipped.len() as u8);
        out.extend_from_slice(clipped);
    }
    out.push(0);
    out
}

fn sanitize_dns_label(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch == ' ') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 63 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "papz-farm".to_string()
    } else {
        trimmed
    }
}

fn detect_host_name() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = std::env::var("COMPUTERNAME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "papz-farm".to_string()
}

// ---------------------------------------------------------------------------
// Remote Farm Client & RemoteDevice Driver
// ---------------------------------------------------------------------------

/// Authenticated, certificate-pinned client connected to a LAN Device Farm host.
pub struct RemoteFarmClient {
    endpoint_addr: String,
    host_name: String,
    server_version: String,
    client_name: String,
    stream: Mutex<ClientTlsStream<TcpStream>>,
    rpc_timeout: Duration,
}

impl fmt::Debug for RemoteFarmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteFarmClient")
            .field("endpoint_addr", &self.endpoint_addr)
            .field("host_name", &self.host_name)
            .field("server_version", &self.server_version)
            .field("client_name", &self.client_name)
            .finish()
    }
}

impl RemoteFarmClient {
    /// Connects to `endpoint` over pinned TLS and completes the [`FarmAuthRequest`] handshake.
    pub async fn connect(endpoint: &FarmEndpoint, client_name: &str) -> Result<Self, FarmError> {
        let connect_timeout = Duration::from_millis(DEFAULT_FARM_CONNECT_TIMEOUT_MS);
        let tcp = timeout(connect_timeout, TcpStream::connect(&endpoint.addr))
            .await
            .map_err(|_| {
                FarmError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out connecting to farm host {}", endpoint.addr),
                ))
            })??;

        let connector = build_pinned_tls_connector(&endpoint.pin_sha256)?;
        let server_name = ServerName::try_from("papz-mobile-broker".to_string())
            .map_err(|e| FarmError::Tls(e.to_string()))?;
        let mut tls_stream = timeout(connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| {
                FarmError::Tls(format!(
                    "TLS handshake timed out for farm host {}",
                    endpoint.addr
                ))
            })?
            .map_err(|e| {
                FarmError::Tls(format!(
                    "TLS handshake failed for farm host {}: {e}",
                    endpoint.addr
                ))
            })?;

        let clean_client_name = if client_name.trim().is_empty() {
            "papz-client".to_string()
        } else {
            client_name.trim().to_string()
        };

        let auth_req = FarmAuthRequest {
            token: endpoint.token.clone(),
            client_name: clean_client_name.clone(),
            protocol_version: FARM_PROTOCOL_VERSION,
        };
        write_farm_frame(&mut tls_stream, &auth_req).await?;

        let auth_resp: FarmAuthResponse = timeout(connect_timeout, read_farm_frame(&mut tls_stream))
            .await
            .map_err(|_| {
                FarmError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for farm auth response",
                ))
            })??
            .ok_or_else(|| {
                FarmError::Protocol(
                    "farm host closed connection before completing auth handshake".to_string(),
                )
            })?;

        if !auth_resp.ok {
            return Err(FarmError::Unauthorized(
                auth_resp
                    .error
                    .unwrap_or_else(|| "farm host rejected authentication".to_string()),
            ));
        }

        Ok(Self {
            endpoint_addr: endpoint.addr.clone(),
            host_name: auth_resp.host_name,
            server_version: auth_resp.server_version,
            client_name: clean_client_name,
            stream: Mutex::new(tls_stream),
            rpc_timeout: Duration::from_millis(DEFAULT_FARM_RPC_TIMEOUT_MS),
        })
    }

    #[must_use]
    pub fn endpoint_addr(&self) -> &str {
        &self.endpoint_addr
    }

    #[must_use]
    pub fn host_name(&self) -> &str {
        &self.host_name
    }

    #[must_use]
    pub fn server_version(&self) -> &str {
        &self.server_version
    }

    #[must_use]
    pub fn client_name(&self) -> &str {
        &self.client_name
    }

    async fn call(&self, req: &FarmRequest) -> Result<FarmResponse, FarmError> {
        let mut guard = self.stream.lock().await;
        write_farm_frame(&mut *guard, req).await?;
        let resp = timeout(self.rpc_timeout, read_farm_frame::<_, FarmResponse>(&mut *guard))
            .await
            .map_err(|_| {
                FarmError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for farm RPC response",
                ))
            })??
            .ok_or_else(|| {
                FarmError::Protocol("farm host closed connection mid-RPC".to_string())
            })?;

        if let FarmResponse::Error { code, message } = resp {
            return Err(map_farm_remote_error(code, message));
        }
        Ok(resp)
    }

    pub async fn ping(&self) -> Result<FarmPong, FarmError> {
        match self.call(&FarmRequest::Ping).await? {
            FarmResponse::Pong(pong) => Ok(pong),
            other => Err(unexpected_farm_response("Pong", &other)),
        }
    }

    pub async fn list_devices(&self) -> Result<Vec<RemoteDeviceEntry>, FarmError> {
        match self.call(&FarmRequest::ListDevices).await? {
            FarmResponse::Devices(devices) => Ok(devices),
            other => Err(unexpected_farm_response("Devices", &other)),
        }
    }

    pub async fn acquire_lease(
        &self,
        serial: &str,
        agent_id: &str,
        ttl_secs: Option<u64>,
    ) -> Result<FarmLeaseGrant, FarmError> {
        let req = FarmRequest::AcquireLease {
            serial: serial.to_string(),
            agent_id: agent_id.to_string(),
            ttl_secs,
        };
        match self.call(&req).await? {
            FarmResponse::LeaseGranted(grant) => Ok(grant),
            other => Err(unexpected_farm_response("LeaseGranted", &other)),
        }
    }

    pub async fn renew_lease(
        &self,
        lease_id: &str,
        ttl_secs: Option<u64>,
    ) -> Result<FarmLeaseGrant, FarmError> {
        let req = FarmRequest::RenewLease {
            lease_id: lease_id.to_string(),
            ttl_secs,
        };
        match self.call(&req).await? {
            FarmResponse::LeaseGranted(grant) => Ok(grant),
            other => Err(unexpected_farm_response("LeaseGranted", &other)),
        }
    }

    pub async fn release_lease(&self, lease_id: &str) -> Result<(), FarmError> {
        let req = FarmRequest::ReleaseLease {
            lease_id: lease_id.to_string(),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn device_details(
        &self,
        serial: &str,
        lease_id: Option<&str>,
    ) -> Result<DeviceDetails, FarmError> {
        let req = FarmRequest::DeviceDetails {
            serial: serial.to_string(),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Details(details) => Ok(details),
            other => Err(unexpected_farm_response("Details", &other)),
        }
    }

    pub async fn capture_screenshot_png(
        &self,
        serial: &str,
        display_id: Option<u32>,
        lease_id: Option<&str>,
    ) -> Result<Vec<u8>, FarmError> {
        let req = FarmRequest::CaptureScreenshotPng {
            serial: serial.to_string(),
            display_id,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::PngBase64(b64) => BASE64_STANDARD
                .decode(b64.as_bytes())
                .map_err(|e| FarmError::Protocol(format!("invalid base64 PNG payload: {e}"))),
            other => Err(unexpected_farm_response("PngBase64", &other)),
        }
    }

    pub async fn dump_ui_hierarchy(
        &self,
        serial: &str,
        display_id: Option<u32>,
        lease_id: Option<&str>,
    ) -> Result<String, FarmError> {
        let req = FarmRequest::DumpUiHierarchy {
            serial: serial.to_string(),
            display_id,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Hierarchy(xml) => Ok(xml),
            other => Err(unexpected_farm_response("Hierarchy", &other)),
        }
    }

    pub async fn tap(
        &self,
        serial: &str,
        x: i32,
        y: i32,
        display_id: Option<u32>,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::Tap {
            serial: serial.to_string(),
            x,
            y,
            display_id,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn swipe(
        &self,
        serial: &str,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::Swipe {
            serial: serial.to_string(),
            x1,
            y1,
            x2,
            y2,
            duration_ms,
            display_id,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn input_text(
        &self,
        serial: &str,
        text: &str,
        display_id: Option<u32>,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::InputText {
            serial: serial.to_string(),
            text: text.to_string(),
            display_id,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn press_key(
        &self,
        serial: &str,
        key: MobileKey,
        display_id: Option<u32>,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::PressKey {
            serial: serial.to_string(),
            key,
            display_id,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn launch_app(
        &self,
        serial: &str,
        package: &str,
        lease_id: Option<&str>,
    ) -> Result<String, FarmError> {
        let req = FarmRequest::LaunchApp {
            serial: serial.to_string(),
            package: package.to_string(),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Message(msg) => Ok(msg),
            other => Err(unexpected_farm_response("Message", &other)),
        }
    }

    pub async fn force_stop_app(
        &self,
        serial: &str,
        package: &str,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::ForceStopApp {
            serial: serial.to_string(),
            package: package.to_string(),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn open_url(
        &self,
        serial: &str,
        url: &str,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::OpenUrl {
            serial: serial.to_string(),
            url: url.to_string(),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn get_clipboard(
        &self,
        serial: &str,
        lease_id: Option<&str>,
    ) -> Result<String, FarmError> {
        let req = FarmRequest::GetClipboard {
            serial: serial.to_string(),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Text(text) => Ok(text),
            other => Err(unexpected_farm_response("Text", &other)),
        }
    }

    pub async fn set_clipboard(
        &self,
        serial: &str,
        text: &str,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::SetClipboard {
            serial: serial.to_string(),
            text: text.to_string(),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn set_orientation(
        &self,
        serial: &str,
        orientation: DeviceOrientation,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::SetOrientation {
            serial: serial.to_string(),
            orientation,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn set_demo_mode(
        &self,
        serial: &str,
        enabled: bool,
        lease_id: Option<&str>,
    ) -> Result<(), FarmError> {
        let req = FarmRequest::SetDemoMode {
            serial: serial.to_string(),
            enabled,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Ok => Ok(()),
            other => Err(unexpected_farm_response("Ok", &other)),
        }
    }

    pub async fn collect_telemetry(
        &self,
        serial: &str,
        package: Option<&str>,
        lease_id: Option<&str>,
    ) -> Result<TelemetrySummary, FarmError> {
        let req = FarmRequest::CollectTelemetry {
            serial: serial.to_string(),
            package: package.map(str::to_string),
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Telemetry(summary) => Ok(summary),
            other => Err(unexpected_farm_response("Telemetry", &other)),
        }
    }

    pub async fn list_packages(
        &self,
        serial: &str,
        third_party_only: bool,
        lease_id: Option<&str>,
    ) -> Result<Vec<String>, FarmError> {
        let req = FarmRequest::ListPackages {
            serial: serial.to_string(),
            third_party_only,
            lease_id: lease_id.map(str::to_string),
        };
        match self.call(&req).await? {
            FarmResponse::Packages(pkgs) => Ok(pkgs),
            other => Err(unexpected_farm_response("Packages", &other)),
        }
    }
}

fn map_farm_remote_error(code: String, message: String) -> FarmError {
    if code == "unauthorized" {
        FarmError::Unauthorized(message)
    } else {
        FarmError::Remote { code, message }
    }
}

fn unexpected_farm_response(expected: &str, got: &FarmResponse) -> FarmError {
    FarmError::Protocol(format!("expected {expected} response, got {got:?}"))
}

/// Platform-neutral remote device handle backed by a LAN Device Farm [`RemoteFarmClient`].
///
/// Implements [`DeviceDriver`], [`SystemStateExt`], and [`TelemetryExt`] so remote Android and
/// iOS devices plug directly into local `papz-mobile` session/MCP pipelines.
#[derive(Debug, Clone)]
pub struct RemoteDevice {
    client: Arc<RemoteFarmClient>,
    info: DeviceInfo,
    caps: DriverCapabilities,
    lease_id: Option<String>,
}

impl RemoteDevice {
    #[must_use]
    pub fn new(
        client: Arc<RemoteFarmClient>,
        info: DeviceInfo,
        caps: DriverCapabilities,
        lease_id: Option<String>,
    ) -> Self {
        Self {
            client,
            info,
            caps,
            lease_id,
        }
    }

    #[must_use]
    pub fn from_entry(
        client: Arc<RemoteFarmClient>,
        entry: RemoteDeviceEntry,
        lease_id: Option<String>,
    ) -> Self {
        Self::new(client, entry.info, entry.capabilities, lease_id)
    }

    #[must_use]
    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }

    #[must_use]
    pub fn lease_id(&self) -> Option<&str> {
        self.lease_id.as_deref()
    }

    #[must_use]
    pub fn client(&self) -> &Arc<RemoteFarmClient> {
        &self.client
    }

    #[must_use]
    pub fn endpoint_addr(&self) -> &str {
        self.client.endpoint_addr()
    }

    pub async fn launch_app(&self, package: &str) -> Result<String, FarmError> {
        self.client
            .launch_app(&self.info.serial, package, self.lease_id.as_deref())
            .await
    }

    pub async fn force_stop_app(&self, package: &str) -> Result<(), FarmError> {
        self.client
            .force_stop_app(&self.info.serial, package, self.lease_id.as_deref())
            .await
    }

    pub async fn open_url(&self, url: &str) -> Result<(), FarmError> {
        self.client
            .open_url(&self.info.serial, url, self.lease_id.as_deref())
            .await
    }

    pub async fn list_packages(&self, third_party_only: bool) -> Result<Vec<String>, FarmError> {
        self.client
            .list_packages(&self.info.serial, third_party_only, self.lease_id.as_deref())
            .await
    }

    pub async fn release_lease(&self) -> Result<(), FarmError> {
        if let Some(lid) = self.lease_id.as_deref() {
            self.client.release_lease(lid).await
        } else {
            Ok(())
        }
    }
}

impl DeviceDriver for RemoteDevice {
    type Error = FarmError;

    fn platform(&self) -> Platform {
        self.info.platform
    }

    fn serial(&self) -> &str {
        &self.info.serial
    }

    fn capabilities(&self) -> DriverCapabilities {
        self.caps
    }

    async fn device_details(&self) -> Result<DeviceDetails, Self::Error> {
        self.client
            .device_details(&self.info.serial, self.lease_id.as_deref())
            .await
    }

    async fn capture_screenshot_png(
        &self,
        display_id: Option<u32>,
    ) -> Result<Vec<u8>, Self::Error> {
        self.client
            .capture_screenshot_png(&self.info.serial, display_id, self.lease_id.as_deref())
            .await
    }

    async fn dump_ui_hierarchy(&self, display_id: Option<u32>) -> Result<String, Self::Error> {
        self.client
            .dump_ui_hierarchy(&self.info.serial, display_id, self.lease_id.as_deref())
            .await
    }

    async fn tap(&self, x: i32, y: i32, display_id: Option<u32>) -> Result<(), Self::Error> {
        self.client
            .tap(&self.info.serial, x, y, display_id, self.lease_id.as_deref())
            .await
    }

    async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    ) -> Result<(), Self::Error> {
        self.client
            .swipe(
                &self.info.serial,
                x1,
                y1,
                x2,
                y2,
                duration_ms,
                display_id,
                self.lease_id.as_deref(),
            )
            .await
    }

    async fn input_text(&self, text: &str, display_id: Option<u32>) -> Result<(), Self::Error> {
        self.client
            .input_text(&self.info.serial, text, display_id, self.lease_id.as_deref())
            .await
    }

    async fn press_key(
        &self,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> Result<(), Self::Error> {
        self.client
            .press_key(&self.info.serial, key, display_id, self.lease_id.as_deref())
            .await
    }
}

impl SystemStateExt for RemoteDevice {
    async fn get_clipboard(&self) -> Result<String, Self::Error> {
        self.client
            .get_clipboard(&self.info.serial, self.lease_id.as_deref())
            .await
    }

    async fn set_clipboard(&self, text: &str) -> Result<(), Self::Error> {
        self.client
            .set_clipboard(&self.info.serial, text, self.lease_id.as_deref())
            .await
    }

    async fn set_orientation(&self, orientation: DeviceOrientation) -> Result<(), Self::Error> {
        self.client
            .set_orientation(&self.info.serial, orientation, self.lease_id.as_deref())
            .await
    }

    async fn set_demo_mode(&self, enabled: bool) -> Result<(), Self::Error> {
        self.client
            .set_demo_mode(&self.info.serial, enabled, self.lease_id.as_deref())
            .await
    }
}

impl TelemetryExt for RemoteDevice {
    async fn collect_telemetry(
        &self,
        package: Option<&str>,
    ) -> Result<TelemetrySummary, Self::Error> {
        self.client
            .collect_telemetry(&self.info.serial, package, self.lease_id.as_deref())
            .await
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::{parse_mdns_response, DiscoverySource};
    use papz_mobile_core::{DeviceState, Transport};

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "papz-farm-{tag}-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[derive(Debug, PartialEq, Eq)]
    struct RecordedSwipe {
        serial: String,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: Option<u32>,
    }

    #[derive(Default)]
    struct MockFarmState {
        taps: Vec<(String, i32, i32, Option<u32>)>,
        swipes: Vec<RecordedSwipe>,
        texts: Vec<(String, String, Option<u32>)>,
        keys: Vec<(String, MobileKey, Option<u32>)>,
        launched: Vec<(String, String)>,
        stopped: Vec<(String, String)>,
        urls: Vec<(String, String)>,
        clipboard: String,
        orientation: Option<DeviceOrientation>,
        demo_mode: Option<bool>,
    }

    struct MockFarmBackend {
        devices: Vec<(DeviceInfo, DriverCapabilities)>,
        png_bytes: Vec<u8>,
        state: Mutex<MockFarmState>,
    }

    impl MockFarmBackend {
        fn new() -> Self {
            let info = DeviceInfo {
                serial: "PIXEL-FARM-01".to_string(),
                platform: Platform::Android,
                transport: Transport::Usb,
                state: DeviceState::Online,
                model: Some("Pixel 9 Pro".to_string()),
                product: Some("caiman".to_string()),
                device_name: Some("pixel9".to_string()),
                transport_id: Some("1".to_string()),
            };
            let caps = DriverCapabilities {
                clipboard: true,
                telemetry: true,
                ..DriverCapabilities::default()
            };
            Self {
                devices: vec![(info, caps)],
                png_bytes: vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4],
                state: Mutex::new(MockFarmState {
                    clipboard: "initial-clip".to_string(),
                    ..MockFarmState::default()
                }),
            }
        }

        fn find_device(&self, serial: &str) -> Result<DeviceInfo, FarmError> {
            self.devices
                .iter()
                .find(|(d, _)| d.serial == serial)
                .map(|(d, _)| d.clone())
                .ok_or_else(|| FarmError::DeviceNotFound {
                    serial: serial.to_string(),
                })
        }
    }

    impl FarmBackend for MockFarmBackend {
        fn list_devices(&self) -> FarmFuture<'_, Vec<(DeviceInfo, DriverCapabilities)>> {
            Box::pin(async move { Ok(self.devices.clone()) })
        }

        fn device_details<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, DeviceDetails> {
            Box::pin(async move {
                let info = self.find_device(serial)?;
                Ok(DeviceDetails {
                    info,
                    os_version: Some("15".to_string()),
                    api_level: Some(35),
                    screen_width: Some(1080),
                    screen_height: Some(2400),
                    density_dpi: Some(420),
                    foreground_package: Some("com.example.demo".to_string()),
                    foreground_activity: Some(".MainActivity".to_string()),
                })
            })
        }

        fn capture_screenshot_png<'a>(
            &'a self,
            serial: &'a str,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, Vec<u8>> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                Ok(self.png_bytes.clone())
            })
        }

        fn dump_ui_hierarchy<'a>(
            &'a self,
            serial: &'a str,
            display_id: Option<u32>,
        ) -> FarmFuture<'a, String> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                Ok(format!(
                    "<hierarchy serial=\"{serial}\" display=\"{}\"/>",
                    display_id.unwrap_or(0)
                ))
            })
        }

        fn tap<'a>(
            &'a self,
            serial: &'a str,
            x: i32,
            y: i32,
            display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state
                    .lock()
                    .await
                    .taps
                    .push((serial.to_string(), x, y, display_id));
                Ok(())
            })
        }

        fn swipe<'a>(
            &'a self,
            serial: &'a str,
            x1: i32,
            y1: i32,
            x2: i32,
            y2: i32,
            duration_ms: u32,
            display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state.lock().await.swipes.push(RecordedSwipe {
                    serial: serial.to_string(),
                    x1,
                    y1,
                    x2,
                    y2,
                    duration_ms,
                    display_id,
                });
                Ok(())
            })
        }

        fn input_text<'a>(
            &'a self,
            serial: &'a str,
            text: &'a str,
            display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state
                    .lock()
                    .await
                    .texts
                    .push((serial.to_string(), text.to_string(), display_id));
                Ok(())
            })
        }

        fn press_key<'a>(
            &'a self,
            serial: &'a str,
            key: MobileKey,
            display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state
                    .lock()
                    .await
                    .keys
                    .push((serial.to_string(), key, display_id));
                Ok(())
            })
        }

        fn launch_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, String> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state
                    .lock()
                    .await
                    .launched
                    .push((serial.to_string(), package.to_string()));
                Ok(format!("launched {package}"))
            })
        }

        fn force_stop_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state
                    .lock()
                    .await
                    .stopped
                    .push((serial.to_string(), package.to_string()));
                Ok(())
            })
        }

        fn open_url<'a>(&'a self, serial: &'a str, url: &'a str) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state
                    .lock()
                    .await
                    .urls
                    .push((serial.to_string(), url.to_string()));
                Ok(())
            })
        }

        fn get_clipboard<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, String> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                Ok(self.state.lock().await.clipboard.clone())
            })
        }

        fn set_clipboard<'a>(&'a self, serial: &'a str, text: &'a str) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state.lock().await.clipboard = text.to_string();
                Ok(())
            })
        }

        fn set_orientation<'a>(
            &'a self,
            serial: &'a str,
            orientation: DeviceOrientation,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state.lock().await.orientation = Some(orientation);
                Ok(())
            })
        }

        fn set_demo_mode<'a>(&'a self, serial: &'a str, enabled: bool) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                self.state.lock().await.demo_mode = Some(enabled);
                Ok(())
            })
        }

        fn collect_telemetry<'a>(
            &'a self,
            serial: &'a str,
            package: Option<&'a str>,
        ) -> FarmFuture<'a, TelemetrySummary> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                Ok(TelemetrySummary {
                    package: package.map(str::to_string),
                    janky_frame_pct: Some(1.5),
                    p50_ms: Some(6.2),
                    p90_ms: Some(11.4),
                    p95_ms: Some(13.8),
                    p99_ms: Some(16.1),
                    total_pss_kb: Some(42_000),
                    recent_crashes: 0,
                })
            })
        }

        fn list_packages<'a>(
            &'a self,
            serial: &'a str,
            third_party_only: bool,
        ) -> FarmFuture<'a, Vec<String>> {
            Box::pin(async move {
                let _ = self.find_device(serial)?;
                let mut pkgs = vec!["com.example.demo".to_string()];
                if !third_party_only {
                    pkgs.push("com.android.settings".to_string());
                }
                Ok(pkgs)
            })
        }
    }

    async fn spawn_test_farm(
        tag: &str,
        allowed_cidrs: Vec<String>,
        require_lease: bool,
    ) -> (FarmServerHandle, Arc<MockFarmBackend>, PathBuf) {
        let dir = temp_test_dir(tag);
        let backend = Arc::new(MockFarmBackend::new());
        let opts = FarmServerOptions {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allowed_cidrs,
            token: Some("super-secret-farm-token-123".to_string()),
            tls_cert_path: Some(dir.join("farm.crt.pem")),
            tls_key_path: Some(dir.join("farm.key.pem")),
            host_name: "lab-host".to_string(),
            require_lease,
            default_lease_ttl_secs: 120,
            advertise_mdns: false,
            idle_sleep: None,
        };
        let handle = start_farm_server(opts, backend.clone())
            .await
            .expect("start test farm server");
        (handle, backend, dir)
    }

    #[test]
    fn parse_farm_endpoint_supports_tls_farm_default_port_and_ipv6() {
        let pin = "aa".repeat(32);
        let ep1 = parse_farm_endpoint("tls://mac-mini.local", "tok", &pin).unwrap();
        assert_eq!(ep1.addr, format!("mac-mini.local:{FARM_DEFAULT_PORT}"));
        assert_eq!(ep1.pin_sha256, pin);

        let ep2 = parse_farm_endpoint("farm://10.0.0.12:9469", "tok", &format!("sha256:{pin}"))
            .unwrap();
        assert_eq!(ep2.addr, "10.0.0.12:9469");

        let ep3 = parse_farm_endpoint("tls://[::1]", "tok", &pin).unwrap();
        assert_eq!(ep3.addr, format!("[::1]:{FARM_DEFAULT_PORT}"));

        assert!(parse_farm_endpoint("http://127.0.0.1:8469", "tok", &pin).is_err());
        assert!(parse_farm_endpoint("tls://127.0.0.1:8469", "", &pin).is_err());
        assert!(parse_farm_endpoint("tls://127.0.0.1:8469", "tok", "deadbeef").is_err());
    }

    #[tokio::test]
    async fn frame_reader_rejects_oversized_length_before_allocating() {
        // Advertise 32 MiB + 1 byte without supplying any body bytes: must fail-closed immediately.
        let oversized = (MAX_FARM_FRAME_BYTES as u32) + 1;
        let header = oversized.to_be_bytes();
        let mut cursor = std::io::Cursor::new(&header[..]);
        let err = read_farm_frame::<_, FarmRequest>(&mut cursor)
            .await
            .expect_err("must reject frame exceeding MAX_FARM_FRAME_BYTES");
        assert!(matches!(
            err,
            FarmError::FrameTooLarge {
                size,
                max: MAX_FARM_FRAME_BYTES
            } if size == MAX_FARM_FRAME_BYTES + 1
        ));

        // Zero-length frame is also rejected.
        let zero = 0u32.to_be_bytes();
        let mut zcursor = std::io::Cursor::new(&zero[..]);
        assert!(matches!(
            read_farm_frame::<_, FarmRequest>(&mut zcursor).await,
            Err(FarmError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn wrong_tls_pin_is_rejected() {
        let (handle, _backend, dir) =
            spawn_test_farm("wrong-pin", vec!["127.0.0.0/8".to_string()], false).await;
        let wrong_pin = "ff".repeat(32);
        assert_ne!(wrong_pin, handle.pin_sha256);

        let ep = parse_farm_endpoint(
            &format!("tls://{}", handle.listen_addr),
            &handle.token,
            &wrong_pin,
        )
        .unwrap();
        let err = RemoteFarmClient::connect(&ep, "tester")
            .await
            .expect_err("wrong TLS pin must be rejected");
        assert!(matches!(err, FarmError::Tls(_)), "got {err:?}");

        handle.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn wrong_bearer_token_is_rejected() {
        let (handle, _backend, dir) =
            spawn_test_farm("wrong-token", vec!["127.0.0.0/8".to_string()], false).await;
        let ep = parse_farm_endpoint(
            &format!("farm://{}", handle.listen_addr),
            "wrong-token",
            &handle.pin_sha256,
        )
        .unwrap();
        let err = RemoteFarmClient::connect(&ep, "tester")
            .await
            .expect_err("wrong bearer token must be rejected");
        assert!(matches!(err, FarmError::Unauthorized(_)), "got {err:?}");

        handle.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cidr_allowlist_rejects_disallowed_peer_before_tls() {
        // Disallow 127.0.0.0/8 so loopback connection is dropped before TLS accept.
        let (handle, _backend, dir) =
            spawn_test_farm("cidr-deny", vec!["10.99.0.0/16".to_string()], false).await;
        let ep = parse_farm_endpoint(
            &format!("tls://{}", handle.listen_addr),
            &handle.token,
            &handle.pin_sha256,
        )
        .unwrap();
        let err = RemoteFarmClient::connect(&ep, "blocked-peer")
            .await
            .expect_err("disallowed peer IP must be rejected before TLS");
        assert!(
            matches!(err, FarmError::Tls(_) | FarmError::Io(_)),
            "expected TLS/IO close, got {err:?}"
        );

        handle.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn lease_lifecycle_conflict_renew_release_and_disconnect_autorelease() {
        let (handle, _backend, dir) =
            spawn_test_farm("leases", vec!["127.0.0.0/8".to_string()], false).await;
        let ep = parse_farm_endpoint(
            &format!("farm://{}", handle.listen_addr),
            &handle.token,
            &handle.pin_sha256,
        )
        .unwrap();

        let client1 = RemoteFarmClient::connect(&ep, "agent-1").await.unwrap();
        let client2 = RemoteFarmClient::connect(&ep, "agent-2").await.unwrap();

        // 1. Acquire lease on client1.
        let grant1 = client1
            .acquire_lease("PIXEL-FARM-01", "agent-1", Some(60))
            .await
            .unwrap();
        assert_eq!(grant1.serial, "PIXEL-FARM-01");
        assert_eq!(grant1.agent_id, "agent-1");

        // ListDevices is read-only and shows lease holder to client2.
        let devices = client2.list_devices().await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].lease_holder.as_deref(), Some("agent-1"));

        // 2. Client2 cannot acquire a conflicting lease or mutate the leased device.
        let err_acq = client2
            .acquire_lease("PIXEL-FARM-01", "agent-2", Some(60))
            .await
            .expect_err("second client acquire must fail");
        assert_eq!(err_acq.error_code(), Some("lease_conflict"));

        let err_tap = client2
            .tap("PIXEL-FARM-01", 10, 20, None, None)
            .await
            .expect_err("second client tap must fail");
        assert_eq!(err_tap.error_code(), Some("lease_conflict"));

        // 3. Lease holder succeeds with matching lease_id and can renew.
        client1
            .tap("PIXEL-FARM-01", 10, 20, None, Some(&grant1.lease_id))
            .await
            .unwrap();
        let renewed = client1
            .renew_lease(&grant1.lease_id, Some(180))
            .await
            .unwrap();
        assert_eq!(renewed.lease_id, grant1.lease_id);
        assert_eq!(renewed.ttl_secs, 180);

        // 4. Explicit release allows client2 to acquire.
        client1.release_lease(&grant1.lease_id).await.unwrap();
        let grant2 = client2
            .acquire_lease("PIXEL-FARM-01", "agent-2", Some(120))
            .await
            .unwrap();
        assert_eq!(grant2.agent_id, "agent-2");

        // 5. Dropping client2 disconnects its TLS stream and auto-releases its lease!
        drop(client2);

        // Wait briefly for server connection loop to observe EOF and run release_connection.
        let mut released = false;
        for _ in 0..40 {
            let pong = client1.ping().await.unwrap();
            if pong.active_leases == 0 {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(released, "server must auto-release leases on disconnect");

        // Client1 can now acquire cleanly again.
        let grant3 = client1
            .acquire_lease("PIXEL-FARM-01", "agent-1", Some(60))
            .await
            .unwrap();
        assert_eq!(grant3.agent_id, "agent-1");

        handle.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn full_remote_device_driver_roundtrip_over_pinned_tls() {
        let (handle, backend, dir) =
            spawn_test_farm("roundtrip", vec!["127.0.0.0/8".to_string()], true).await;
        let ep = parse_farm_endpoint(
            &format!("tls://{}", handle.listen_addr),
            &handle.token,
            &handle.pin_sha256,
        )
        .unwrap();

        let client = Arc::new(RemoteFarmClient::connect(&ep, "e2e-agent").await.unwrap());
        let pong = client.ping().await.unwrap();
        assert_eq!(pong.host_name, "lab-host");
        assert_eq!(pong.protocol_version, FARM_PROTOCOL_VERSION);
        assert_eq!(pong.device_count, 1);

        let entries = client.list_devices().await.unwrap();
        assert_eq!(entries.len(), 1);
        let entry = entries.into_iter().next().unwrap();

        // With require_lease=true, unleased tap must be rejected.
        let unleased_err = client
            .tap(&entry.info.serial, 5, 5, None, None)
            .await
            .expect_err("require_lease=true must reject unleased call");
        assert_eq!(unleased_err.error_code(), Some("lease_conflict"));

        let grant = client
            .acquire_lease(&entry.info.serial, "e2e-agent", Some(120))
            .await
            .unwrap();
        let dev = RemoteDevice::from_entry(Arc::clone(&client), entry, Some(grant.lease_id));

        assert_eq!(dev.platform(), Platform::Android);
        assert_eq!(dev.serial(), "PIXEL-FARM-01");
        assert!(dev.capabilities().clipboard);
        assert_eq!(dev.endpoint_addr(), handle.listen_addr.to_string());

        // DeviceDriver trait methods
        let details = dev.device_details().await.unwrap();
        assert_eq!(details.screen_width, Some(1080));
        assert_eq!(details.api_level, Some(35));

        let png = dev.capture_screenshot_png(Some(2)).await.unwrap();
        assert_eq!(png, backend.png_bytes);

        let xml = dev.dump_ui_hierarchy(Some(2)).await.unwrap();
        assert!(xml.contains("PIXEL-FARM-01"));
        assert!(xml.contains("display=\"2\""));

        dev.tap(100, 200, Some(0)).await.unwrap();
        dev.swipe(10, 20, 300, 400, 250, None).await.unwrap();
        dev.input_text("hello farm", None).await.unwrap();
        dev.press_key(MobileKey::Home, Some(0)).await.unwrap();

        // RemoteDevice app/package helpers
        let launch_msg = dev.launch_app("com.example.demo").await.unwrap();
        assert_eq!(launch_msg, "launched com.example.demo");
        dev.force_stop_app("com.example.demo").await.unwrap();
        dev.open_url("https://example.org").await.unwrap();
        let third_party = dev.list_packages(true).await.unwrap();
        assert_eq!(third_party, vec!["com.example.demo".to_string()]);
        let all_pkgs = dev.list_packages(false).await.unwrap();
        assert_eq!(all_pkgs.len(), 2);

        // SystemStateExt trait methods
        assert_eq!(dev.get_clipboard().await.unwrap(), "initial-clip");
        dev.set_clipboard("new-clip").await.unwrap();
        assert_eq!(dev.get_clipboard().await.unwrap(), "new-clip");
        dev.set_orientation(DeviceOrientation::LandscapeLeft)
            .await
            .unwrap();
        dev.set_demo_mode(true).await.unwrap();

        // TelemetryExt trait method
        let tel = dev
            .collect_telemetry(Some("com.example.demo"))
            .await
            .unwrap();
        assert_eq!(tel.package.as_deref(), Some("com.example.demo"));
        assert_eq!(tel.total_pss_kb, Some(42_000));

        // Verify mock backend recorded mutations
        {
            let st = backend.state.lock().await;
            assert_eq!(st.taps, vec![("PIXEL-FARM-01".into(), 100, 200, Some(0))]);
            assert_eq!(
                st.swipes,
                vec![RecordedSwipe {
                    serial: "PIXEL-FARM-01".into(),
                    x1: 10,
                    y1: 20,
                    x2: 300,
                    y2: 400,
                    duration_ms: 250,
                    display_id: None,
                }]
            );
            assert_eq!(
                st.texts,
                vec![("PIXEL-FARM-01".into(), "hello farm".into(), None)]
            );
            assert_eq!(
                st.keys,
                vec![("PIXEL-FARM-01".into(), MobileKey::Home, Some(0))]
            );
            assert_eq!(st.orientation, Some(DeviceOrientation::LandscapeLeft));
            assert_eq!(st.demo_mode, Some(true));
        }

        // Release lease via RemoteDevice helper
        dev.release_lease().await.unwrap();
        assert_eq!(client.ping().await.unwrap().active_leases, 0);

        handle.shutdown().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mdns_packet_builder_and_parser_roundtrip_excludes_token() {
        let pin = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let ip = Ipv4Addr::new(10, 20, 30, 40);
        let pkt = build_farm_mdns_response("Build Box 01", ip, 8469, pin);

        // Verify query matcher recognizes standard QU PTR query for _papz-farm._tcp.local
        let mut query = vec![0u8; 12];
        query[5] = 1;
        query.extend_from_slice(&encode_dns_name(FARM_MDNS_SERVICE));
        query.extend_from_slice(&[0x00, 0x0c, 0x80, 0x01]);
        assert_eq!(mdns_query_matches_farm(&query), Some(true));

        let parsed = parse_mdns_response(&pkt, Ipv4Addr::LOCALHOST);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].source, DiscoverySource::MdnsFarm);
        assert_eq!(parsed[0].ip, "10.20.30.40");
        assert_eq!(parsed[0].port, 8469);
        assert_eq!(parsed[0].farm_pin_prefix.as_deref(), Some("abcdef0123456789"));
        assert_eq!(parsed[0].host_name.as_deref(), Some("Build Box 01"));

        // Ensure no bearer token field appears in TXT wire bytes.
        let lossy = String::from_utf8_lossy(&pkt);
        assert!(!lossy.contains("token="));
    }

    #[test]
    fn lease_manager_lazy_expiry_evicts_expired_leases() {
        let mut mgr = FarmLeaseManager::new(60, false);
        let g = mgr.acquire("DEV-1", "agent-a", 1, Some(10), 1_000).unwrap();
        assert_eq!(g.expires_at_ms, 11_000);
        assert_eq!(mgr.active_lease_count(10_999), 1);

        // At t = 11_000ms lease is expired and evicted lazily.
        assert_eq!(mgr.active_lease_count(11_000), 0);
        assert!(mgr.check_device_access("DEV-1", None, 2, 11_000).is_ok());

        // Presenting an expired lease_id fails closed with LeaseNotFound.
        let err = mgr
            .check_device_access("DEV-1", Some(&g.lease_id), 1, 11_000)
            .expect_err("stale lease_id must fail closed");
        assert!(matches!(err, FarmError::LeaseNotFound { .. }));
    }

    #[tokio::test]
    async fn immediate_shutdown_without_prior_rpc_completes_promptly() {
        let dir = temp_test_dir("immediate-shutdown");
        let backend = Arc::new(MockFarmBackend::new());
        let opts = FarmServerOptions {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allowed_cidrs: vec!["127.0.0.0/8".to_string()],
            token: Some("immediate-shutdown-token".to_string()),
            tls_cert_path: Some(dir.join("farm.crt.pem")),
            tls_key_path: Some(dir.join("farm.key.pem")),
            host_name: "shutdown-race-host".to_string(),
            require_lease: false,
            default_lease_ttl_secs: 60,
            advertise_mdns: false,
            idle_sleep: None,
        };
        let handle = start_farm_server(opts, backend)
            .await
            .expect("start test farm server");

        tokio::time::timeout(Duration::from_secs(2), handle.shutdown())
            .await
            .expect("immediate shutdown must complete without hanging")
            .expect("farm server shutdown cleanly");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn farm_idle_sleep_skips_leased_device_sleeps_idle_and_auto_wakes_on_next_rpc() {
        let dir = temp_test_dir("idle-sleep");
        let mut raw_backend = MockFarmBackend::new();
        raw_backend.devices.push((
            DeviceInfo {
                serial: "IOS-IPAD-1".to_string(),
                platform: Platform::Ios,
                transport: Transport::Usb,
                state: DeviceState::Online,
                model: Some("iPad7,6".to_string()),
                product: Some("iPad".to_string()),
                device_name: Some("Lab iPad".to_string()),
                transport_id: Some("2".to_string()),
            },
            DriverCapabilities::default(),
        ));
        let backend = Arc::new(raw_backend);
        let opts = FarmServerOptions {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            allowed_cidrs: vec!["127.0.0.0/8".to_string()],
            token: Some("idle-sleep-token".to_string()),
            tls_cert_path: Some(dir.join("farm.crt.pem")),
            tls_key_path: Some(dir.join("farm.key.pem")),
            host_name: "idle-sleep-host".to_string(),
            require_lease: false,
            default_lease_ttl_secs: 60,
            advertise_mdns: false,
            idle_sleep: Some(Duration::from_millis(120)),
        };
        let handle = start_farm_server(opts, backend.clone())
            .await
            .expect("start idle-sleep farm server");

        let ep = parse_farm_endpoint(
            &format!("tls://{}", handle.listen_addr),
            &handle.token,
            &handle.pin_sha256,
        )
        .expect("parse endpoint");
        let client = RemoteFarmClient::connect(&ep, "idle-tester")
            .await
            .expect("connect");

        // 1. Hold a lease on IOS-IPAD-1 while PIXEL-FARM-01 remains unleased.
        let lease = client
            .acquire_lease("IOS-IPAD-1", "idle-tester", Some(30))
            .await
            .expect("acquire lease on IOS-IPAD-1");

        // Wait past idle timeout: PIXEL-FARM-01 should receive Sleep, IOS-IPAD-1 MUST NOT.
        tokio::time::sleep(Duration::from_millis(240)).await;
        {
            let st = backend.state.lock().await;
            assert!(
                st.keys
                    .iter()
                    .any(|(s, k, _)| s == "PIXEL-FARM-01" && *k == MobileKey::Sleep),
                "idle unleased PIXEL-FARM-01 must be put to sleep; keys={:?}",
                st.keys
            );
            assert!(
                !st.keys
                    .iter()
                    .any(|(s, k, _)| s == "IOS-IPAD-1" && *k == MobileKey::Sleep),
                "leased IOS-IPAD-1 must NOT be put to sleep; keys={:?}",
                st.keys
            );
        }

        // 2. Sending an interactive RPC to sleeping PIXEL-FARM-01 automatically sends Wakeup first.
        client
            .tap("PIXEL-FARM-01", 10, 20, None, None)
            .await
            .expect("tap wakes PIXEL-FARM-01");
        {
            let st = backend.state.lock().await;
            assert!(
                st.keys
                    .iter()
                    .any(|(s, k, _)| s == "PIXEL-FARM-01" && *k == MobileKey::Wakeup),
                "tap on sleeping PIXEL-FARM-01 must auto-wake; keys={:?}",
                st.keys
            );
            assert!(st
                .taps
                .iter()
                .any(|(s, x, y, _)| s == "PIXEL-FARM-01" && *x == 10 && *y == 20));
        }

        // 3. Releasing IOS-IPAD-1's lease allows it to sleep after the idle timeout.
        client
            .release_lease(&lease.lease_id)
            .await
            .expect("release lease");
        tokio::time::sleep(Duration::from_millis(240)).await;
        {
            let st = backend.state.lock().await;
            assert!(
                st.keys
                    .iter()
                    .any(|(s, k, _)| s == "IOS-IPAD-1" && *k == MobileKey::Sleep),
                "unleased IOS-IPAD-1 must sleep after idle timeout; keys={:?}",
                st.keys
            );
        }

        drop(client);
        handle.shutdown().await.expect("shutdown server");
        let _ = std::fs::remove_dir_all(dir);
    }
}
