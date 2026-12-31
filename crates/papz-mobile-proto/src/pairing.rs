//! Host-initiated pairing code + QR onboarding, BLAKE3/SHA-256 token ledger (`paired_devices.toml`),
//! `gtfo-net` CIDR + GCRA brute-force guards, and authenticated companion reverse-WebSocket server.

use crate::discover::detect_primary_lan_ipv4;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use gtfo_net::{CidrSet, GcraLimiter};
use gtfo_sec::{atomic_write_file, ct_eq_str, random_bytes_32, random_token_b64url, sha256_hex};
use papz_mobile_core::TrustedApprover;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{Mutex, Notify};

#[derive(Debug, Error)]
pub enum PairingError {
    #[error("pairing store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("pairing store parse error: {0}")]
    Parse(String),
    #[error("server bind error: {0}")]
    Bind(String),
}

/// Persisted record of a paired mobile companion device (`paired_devices.toml`, `0600`).
/// Server-mode (`pair-host`) stores only SHA-256 hashes; client-mode (`pair-app`, Host -> Phone)
/// stores the phone-issued outbound bearer token in the `0600` file (redacted from CLI output).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedDeviceRecord {
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub token_sha256: String,
    /// Outbound bearer token issued by the phone Companion App (`:8466`) for Host -> Phone queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_token: Option<String>,
    /// Phone Companion App TCP port (defaults to 8466).
    #[serde(default = "default_companion_port")]
    pub companion_port: u16,
    #[serde(default)]
    pub pinned_cert_sha256: String,
    #[serde(default)]
    pub last_ip: String,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub adb_connect_port: Option<u16>,
    #[serde(default)]
    pub adb_pair_port: Option<u16>,
    /// Whether this Dev Target requires a signed Approver Session Lease before granting access.
    #[serde(default)]
    pub require_lease: bool,
    /// Trusted Approver ECDSA P-256 public keys synced from the Dev Target.
    #[serde(default)]
    pub trusted_approvers: Vec<TrustedApprover>,
    pub paired_at_unix: u64,
    pub last_seen_unix: u64,
}

fn default_companion_port() -> u16 {
    crate::discover::COMPANION_DEFAULT_PORT
}

impl PairedDeviceRecord {
    /// Returns a copy with any secret outbound bearer token scrubbed for JSON/CLI display.
    #[must_use]
    pub fn redacted(&self) -> Self {
        let mut copy = self.clone();
        copy.client_token = None;
        copy
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct PairedStoreFile {
    #[serde(default)]
    devices: Vec<PairedDeviceRecord>,
}

/// File-backed paired mobile device ledger with atomic `0600` writes.
#[derive(Debug, Clone)]
pub struct PairedDeviceStore {
    path: PathBuf,
}

impl PairedDeviceStore {
    #[must_use]
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<PairedDeviceRecord>, PairingError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let parsed: PairedStoreFile =
            toml::from_str(&raw).map_err(|e| PairingError::Parse(e.to_string()))?;
        Ok(parsed.devices)
    }

    pub fn upsert(&self, record: PairedDeviceRecord) -> Result<(), PairingError> {
        let mut devices = self.list()?;
        if let Some(existing) = devices.iter_mut().find(|d| d.device_id == record.device_id) {
            *existing = record;
        } else {
            devices.push(record);
        }
        self.save(&devices)
    }

    pub fn revoke(&self, device_id: &str) -> Result<bool, PairingError> {
        let mut devices = self.list()?;
        let before = devices.len();
        devices.retain(|d| d.device_id != device_id);
        let removed = devices.len() != before;
        if removed {
            self.save(&devices)?;
        }
        Ok(removed)
    }

    /// Constant-time authentication check against stored SHA-256 token hash.
    pub fn verify_token(
        &self,
        device_id: &str,
        bearer_token: &str,
    ) -> Result<Option<PairedDeviceRecord>, PairingError> {
        let devices = self.list()?;
        let candidate_hash = sha256_hex(bearer_token.as_bytes());
        for dev in devices {
            if dev.device_id == device_id && ct_eq_str(&dev.token_sha256, &candidate_hash) {
                return Ok(Some(dev));
            }
        }
        Ok(None)
    }

    fn save(&self, devices: &[PairedDeviceRecord]) -> Result<(), PairingError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let file = PairedStoreFile {
            devices: devices.to_vec(),
        };
        let encoded =
            toml::to_string_pretty(&file).map_err(|e| PairingError::Parse(e.to_string()))?;
        atomic_write_file(&self.path, encoded.as_bytes(), 0o600)?;
        Ok(())
    }
}

/// Default paired device store path (`$XDG_CONFIG_HOME/papz-mobile/paired_devices.toml`).
#[must_use]
pub fn default_paired_store_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("papz-mobile/paired_devices.toml");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config/papz-mobile/paired_devices.toml");
        }
    }
    PathBuf::from("paired_devices.toml")
}

/// Generates a CSPRNG 6-digit pairing code (`000000..=999999`) via `gtfo-sec`.
#[must_use]
pub fn generate_six_digit_code() -> String {
    let bytes = random_bytes_32();
    let val = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) % 1_000_000;
    format!("{val:06}")
}

/// Options for running the host pairing & companion reverse-WebSocket listener (`papz-mobile pair-host`).
#[derive(Debug, Clone)]
pub struct PairHostOptions {
    pub bind: String,
    pub advertise_ip: Option<String>,
    pub ttl_secs: u64,
    pub once: bool,
    pub store_path: PathBuf,
    pub allowed_cidrs: CidrSet,
}

/// Public session banner emitted when `papz-mobile pair-host` starts.
#[derive(Debug, Clone, Serialize)]
pub struct PairSessionInfo {
    pub bind: String,
    pub host_ip: String,
    pub port: u16,
    pub code: String,
    pub expires_at_unix: u64,
    pub pair_uri: String,
}

#[derive(Debug, Deserialize)]
struct RedeemRequest {
    code: String,
    device_name: String,
    #[serde(default = "default_platform")]
    platform: String,
    #[serde(default)]
    pinned_cert_sha256: String,
    #[serde(default)]
    allowed_cidrs: Vec<String>,
    #[serde(default)]
    adb_connect_port: Option<u16>,
    #[serde(default)]
    adb_pair_port: Option<u16>,
}

fn default_platform() -> String {
    "android".to_string()
}

#[derive(Debug, Serialize)]
struct RedeemResponse {
    device_id: String,
    device_token: String,
    ws_path: &'static str,
    host_allowed_cidrs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CompanionHeartbeat {
    #[serde(default)]
    adb_connect_port: Option<u16>,
    #[serde(default)]
    adb_pair_port: Option<u16>,
    #[serde(default)]
    allowed_cidrs: Option<Vec<String>>,
}

struct ActivePairing {
    code: String,
    expires_at: u64,
    redeemed: bool,
}

struct PairHostState {
    pairing: Mutex<ActivePairing>,
    limiter: GcraLimiter<IpAddr>,
    allowed_cidrs: CidrSet,
    store: PairedDeviceStore,
    once: bool,
    done_notify: Arc<Notify>,
}

/// Starts the LAN-locked host pairing + companion reverse-WebSocket server.
/// Prints the 6-digit code and `papz-mobile://pair?...` URI via `on_ready` as soon as bound.
pub async fn run_pair_host_server<F>(
    opts: PairHostOptions,
    on_ready: F,
) -> Result<(), PairingError>
where
    F: FnOnce(&PairSessionInfo),
{
    let listener = tokio::net::TcpListener::bind(&opts.bind)
        .await
        .map_err(|e| PairingError::Bind(format!("{}: {e}", opts.bind)))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| PairingError::Bind(e.to_string()))?;

    let host_ip = opts
        .advertise_ip
        .clone()
        .or_else(|| detect_primary_lan_ipv4().map(|ip| ip.to_string()))
        .unwrap_or_else(|| local_addr.ip().to_string());
    let code = generate_six_digit_code();
    let expires_at_unix = now_unix().saturating_add(opts.ttl_secs.clamp(30, 3600));
    let pair_uri = format!(
        "papz-mobile://pair?host={host_ip}&port={}&code={code}",
        local_addr.port()
    );

    let info = PairSessionInfo {
        bind: local_addr.to_string(),
        host_ip,
        port: local_addr.port(),
        code: code.clone(),
        expires_at_unix,
        pair_uri,
    };
    on_ready(&info);

    let done_notify = Arc::new(Notify::new());
    let state = Arc::new(PairHostState {
        pairing: Mutex::new(ActivePairing {
            code,
            expires_at: expires_at_unix,
            redeemed: false,
        }),
        // Strict brute-force ceiling: burst 5 attempts per IP, replenishing 1 attempt per 30s.
        limiter: GcraLimiter::new(1.0 / 30.0, 5, 256),
        allowed_cidrs: opts.allowed_cidrs,
        store: PairedDeviceStore::open(opts.store_path),
        once: opts.once,
        done_notify: Arc::clone(&done_notify),
    });

    let app = Router::new()
        .route("/health", get(health_handler))
        .route("/api/pair/redeem", post(redeem_handler))
        .route("/ws/companion", get(companion_ws_handler))
        .with_state(state);

    let shutdown = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = done_notify.notified() => {}
        }
    };

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .map_err(|e| PairingError::Bind(e.to_string()))?;

    Ok(())
}

async fn health_handler(
    State(state): State<Arc<PairHostState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if !state.allowed_cidrs.contains(peer.ip()) {
        return (StatusCode::FORBIDDEN, "client IP outside allowed LAN CIDRs").into_response();
    }
    Json(serde_json::json!({
        "service": "papz-mobile-host",
        "version": env!("CARGO_PKG_VERSION"),
        "ok": true
    }))
    .into_response()
}

async fn redeem_handler(
    State(state): State<Arc<PairHostState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<RedeemRequest>,
) -> Response {
    // 1. Strict LAN-only CIDR gate before touching pairing state.
    if !state.allowed_cidrs.contains(peer.ip()) {
        return (StatusCode::FORBIDDEN, "client IP outside allowed LAN CIDRs").into_response();
    }

    // 2. Per-IP GCRA rate limit to neutralize 6-digit code brute-forcing.
    if !state.limiter.check(peer.ip()).is_allowed() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many pairing attempts; wait before retrying",
        )
            .into_response();
    }

    // 3. Constant-time code validation + TTL + one-time consumption.
    let mut guard = state.pairing.lock().await;
    if guard.redeemed || now_unix() > guard.expires_at {
        return (StatusCode::UNAUTHORIZED, "pairing code expired or already used").into_response();
    }
    if !ct_eq_str(req.code.trim(), &guard.code) {
        return (StatusCode::UNAUTHORIZED, "invalid pairing code").into_response();
    }
    guard.redeemed = true;
    drop(guard);

    // 4. Mint high-entropy device credentials and store only SHA-256 hash at rest.
    let device_id = format!("mob-{}", &sha256_hex(&random_bytes_32())[..12]);
    let device_token = random_token_b64url(32);
    let now = now_unix();
    let record = PairedDeviceRecord {
        device_id: device_id.clone(),
        device_name: req.device_name.trim().to_string(),
        platform: req.platform.trim().to_string(),
        token_sha256: sha256_hex(device_token.as_bytes()),
        client_token: None,
        companion_port: crate::discover::COMPANION_DEFAULT_PORT,
        pinned_cert_sha256: req.pinned_cert_sha256.trim().to_string(),
        last_ip: peer.ip().to_string(),
        allowed_cidrs: if req.allowed_cidrs.is_empty() {
            vec![format!("{}/32", peer.ip())]
        } else {
            req.allowed_cidrs
        },
        adb_connect_port: req.adb_connect_port,
        adb_pair_port: req.adb_pair_port,
        require_lease: false,
        trusted_approvers: Vec::new(),
        paired_at_unix: now,
        last_seen_unix: now,
    };

    if let Err(e) = state.store.upsert(record) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to persist paired device: {e}"),
        )
            .into_response();
    }

    if state.once {
        let notify = Arc::clone(&state.done_notify);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            notify.notify_one();
        });
    }

    (
        StatusCode::CREATED,
        Json(RedeemResponse {
            device_id,
            device_token,
            ws_path: "/ws/companion",
            host_allowed_cidrs: vec![format!("{}/32", peer.ip())],
        }),
    )
        .into_response()
}

async fn companion_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<PairHostState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if !state.allowed_cidrs.contains(peer.ip()) {
        return (StatusCode::FORBIDDEN, "client IP outside allowed LAN CIDRs").into_response();
    }
    let Some(device_id) = headers
        .get("x-papz-device-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return (StatusCode::UNAUTHORIZED, "missing X-Papz-Device-Id header").into_response();
    };
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(str::trim)
    else {
        return (StatusCode::UNAUTHORIZED, "missing Bearer token").into_response();
    };

    let Ok(Some(record)) = state.store.verify_token(device_id, token) else {
        return (StatusCode::UNAUTHORIZED, "invalid device credentials").into_response();
    };

    let peer_ip = peer.ip().to_string();
    ws.on_upgrade(move |socket| handle_companion_socket(socket, state, record, peer_ip))
}

async fn handle_companion_socket(
    mut socket: WebSocket,
    state: Arc<PairHostState>,
    mut record: PairedDeviceRecord,
    peer_ip: String,
) {
    let welcome = serde_json::json!({
        "type": "welcome",
        "device_id": record.device_id,
        "version": env!("CARGO_PKG_VERSION")
    });
    let _ = socket.send(Message::Text(welcome.to_string())).await;

    while let Some(Ok(msg)) = socket.next().await {
        match msg {
            Message::Text(txt) => {
                if let Ok(hb) = serde_json::from_str::<CompanionHeartbeat>(&txt) {
                    record.last_ip = peer_ip.clone();
                    record.last_seen_unix = now_unix();
                    if hb.adb_connect_port.is_some() {
                        record.adb_connect_port = hb.adb_connect_port;
                    }
                    if hb.adb_pair_port.is_some() {
                        record.adb_pair_port = hb.adb_pair_port;
                    }
                    if let Some(cidrs) = hb.allowed_cidrs {
                        if !cidrs.is_empty() {
                            record.allowed_cidrs = cidrs;
                        }
                    }
                    let _ = state.store.upsert(record.clone());
                    let _ = socket
                        .send(Message::Text(r#"{"type":"ack"}"#.to_string()))
                        .await;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_digit_code_is_always_six_ascii_digits() {
        for _ in 0..32 {
            let code = generate_six_digit_code();
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn paired_store_hashes_tokens_and_verifies_constant_time() {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-paired-test-{}",
            std::process::id()
        ));
        let path = dir.join("paired_devices.toml");
        let store = PairedDeviceStore::open(&path);
        let secret = "test-secret-token-xyz";
        let rec = PairedDeviceRecord {
            device_id: "mob-abc123".to_string(),
            device_name: "Pixel 8a".to_string(),
            platform: "android".to_string(),
            token_sha256: sha256_hex(secret.as_bytes()),
            client_token: None,
            companion_port: crate::discover::COMPANION_DEFAULT_PORT,
            pinned_cert_sha256: String::new(),
            last_ip: "192.168.1.50".to_string(),
            allowed_cidrs: vec!["192.168.1.0/24".to_string()],
            adb_connect_port: Some(45115),
            adb_pair_port: None,
            require_lease: false,
            trusted_approvers: Vec::new(),
            paired_at_unix: 1_700_000_000,
            last_seen_unix: 1_700_000_000,
        };
        store.upsert(rec).expect("upsert");

        // Ensure plaintext token is never stored on disk.
        let disk = std::fs::read_to_string(&path).expect("read");
        assert!(!disk.contains(secret));

        assert!(store.verify_token("mob-abc123", secret).unwrap().is_some());
        assert!(store.verify_token("mob-abc123", "wrong").unwrap().is_none());
        assert!(store.revoke("mob-abc123").unwrap());
        assert!(store.list().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
