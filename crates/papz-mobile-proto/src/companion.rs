//! Host-to-Phone (`Host -> Phone:8466`) companion client for public-ready LAN & USB pairing.
//!
//! Why Host -> Phone is the default public flow:
//! - Works natively across WSL2 NAT, macOS Application Firewall, Windows Defender Firewall,
//!   and Docker containers with zero inbound port-forwarding (`netsh portproxy`) required.
//! - The phone enforces Allowed IP/CIDR lockdown at socket accept and gates Wireless ADB port
//!   disclosure behind constant-time Bearer token auth + the user's on-device Kill Switch.

use crate::discover::COMPANION_DEFAULT_PORT;
use crate::pairing::{PairedDeviceRecord, PairedDeviceStore};
use gtfo_net::CidrSet;
use gtfo_sec::sha256_hex;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Error)]
pub enum CompanionError {
    #[error("network error contacting companion at {addr}: {detail}")]
    Network { addr: String, detail: String },
    #[error("target IP {0} is outside allowed LAN CIDRs (or loopback)")]
    DisallowedHost(String),
    #[error("companion returned HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("device is paused by the on-device Kill Switch")]
    Paused,
    #[error("invalid response from companion: {0}")]
    Protocol(String),
    #[error("pairing store error: {0}")]
    Store(#[from] crate::pairing::PairingError),
}

/// Unauthenticated `GET /hello` banner returned by the Android Companion App on `:8466`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanionHelloInfo {
    #[serde(default)]
    pub service: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub pairing_open: bool,
    #[serde(default)]
    pub paused: bool,
}

/// Response from `POST /api/pair/redeem` on the Android Companion App (`:8466`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanionPairResult {
    pub device_id: String,
    pub device_name: String,
    #[serde(default = "default_android")]
    pub platform: String,
    pub client_token: String,
    #[serde(default)]
    pub adb_connect_port: Option<u16>,
    #[serde(default)]
    pub adb_pair_port: Option<u16>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub paused: bool,
}

/// Authenticated `GET /api/status` response from the Android Companion App (`:8466`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompanionStatusInfo {
    pub device_id: String,
    pub device_name: String,
    #[serde(default = "default_android")]
    pub platform: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub adb_connect_port: Option<u16>,
    #[serde(default)]
    pub adb_pair_port: Option<u16>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub wifi_ip: String,
}

fn default_android() -> String {
    "android".to_string()
}

/// Validates that `host` resolves to a permitted private LAN IP (or loopback for USB `adb forward`).
pub fn resolve_companion_addr(
    host: &str,
    port: u16,
    allowed_cidrs: &CidrSet,
) -> Result<SocketAddr, CompanionError> {
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if ip.is_loopback() || allowed_cidrs.contains(ip) {
            return Ok(SocketAddr::new(ip, port));
        }
        return Err(CompanionError::DisallowedHost(ip.to_string()));
    }
    let addrs = std::net::ToSocketAddrs::to_socket_addrs(&(trimmed, port)).map_err(|e| {
        CompanionError::Network {
            addr: format!("{trimmed}:{port}"),
            detail: e.to_string(),
        }
    })?;
    for sock in addrs {
        let ip = sock.ip();
        if ip.is_loopback() || allowed_cidrs.contains(ip) {
            return Ok(sock);
        }
    }
    Err(CompanionError::DisallowedHost(trimmed.to_string()))
}

/// Queries unauthenticated `GET /hello` on a phone's Companion App (`:8466`).
pub async fn fetch_companion_hello(
    host: &str,
    port: u16,
    allowed_cidrs: &CidrSet,
) -> Result<CompanionHelloInfo, CompanionError> {
    let addr = resolve_companion_addr(host, port, allowed_cidrs)?;
    let (status, body) = http_json_request(addr, "GET", "/hello", &[], None).await?;
    if status != 200 {
        return Err(CompanionError::Http { status, body });
    }
    serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))
}

/// Pairs the host with a phone Companion App (`POST /api/pair/redeem`) using the 6-digit code
/// displayed on the phone, and saves the paired record in `store` (`0600`).
pub async fn pair_with_companion(
    host: &str,
    port: u16,
    code: &str,
    host_name: &str,
    allowed_cidrs: &CidrSet,
    store: &PairedDeviceStore,
) -> Result<(PairedDeviceRecord, CompanionPairResult), CompanionError> {
    let addr = resolve_companion_addr(host, port, allowed_cidrs)?;
    let payload = serde_json::json!({
        "code": code.trim(),
        "host_name": host_name.trim(),
    })
    .to_string();

    let (status, body) =
        http_json_request(addr, "POST", "/api/pair/redeem", &[], Some(&payload)).await?;
    if status == 423 {
        return Err(CompanionError::Paused);
    }
    if status != 200 && status != 201 {
        return Err(CompanionError::Http { status, body });
    }

    let res: CompanionPairResult =
        serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))?;

    let now = now_unix();
    let record = PairedDeviceRecord {
        device_id: res.device_id.clone(),
        device_name: if res.device_name.is_empty() {
            addr.ip().to_string()
        } else {
            res.device_name.clone()
        },
        platform: res.platform.clone(),
        token_sha256: sha256_hex(res.client_token.as_bytes()),
        client_token: Some(res.client_token.clone()),
        companion_port: port,
        pinned_cert_sha256: String::new(),
        last_ip: addr.ip().to_string(),
        allowed_cidrs: res.allowed_cidrs.clone(),
        adb_connect_port: res.adb_connect_port,
        adb_pair_port: res.adb_pair_port,
        paired_at_unix: now,
        last_seen_unix: now,
    };
    store.upsert(record.clone())?;
    Ok((record, res))
}

/// Fetches authenticated `GET /api/status` from a paired Companion App, refreshing `adb_connect_port`
/// and updating `store` on success.
pub async fn fetch_companion_status(
    record: &PairedDeviceRecord,
    allowed_cidrs: &CidrSet,
    store: &PairedDeviceStore,
) -> Result<CompanionStatusInfo, CompanionError> {
    let token = record.client_token.as_deref().ok_or_else(|| {
        CompanionError::Protocol(
            "paired record has no outbound client_token (was paired via pair-host reverse mode)"
                .to_string(),
        )
    })?;
    let port = if record.companion_port == 0 {
        COMPANION_DEFAULT_PORT
    } else {
        record.companion_port
    };
    let addr = resolve_companion_addr(&record.last_ip, port, allowed_cidrs)?;
    let headers = [
        ("X-Papz-Device-Id", record.device_id.as_str()),
        ("Authorization", &format!("Bearer {token}")),
    ];
    let header_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, *v)).collect();
    let (status, body) =
        http_json_request(addr, "GET", "/api/status", &header_refs, None).await?;
    if status == 423 {
        return Err(CompanionError::Paused);
    }
    if status != 200 {
        return Err(CompanionError::Http { status, body });
    }
    let info: CompanionStatusInfo =
        serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))?;

    let mut updated = record.clone();
    updated.last_seen_unix = now_unix();
    if !info.device_name.is_empty() {
        updated.device_name = info.device_name.clone();
    }
    if !info.wifi_ip.is_empty() && !addr.ip().is_loopback() {
        updated.last_ip = info.wifi_ip.clone();
    }
    updated.adb_connect_port = info.adb_connect_port;
    updated.adb_pair_port = info.adb_pair_port;
    if !info.allowed_cidrs.is_empty() {
        updated.allowed_cidrs = info.allowed_cidrs.clone();
    }
    store.upsert(updated)?;
    Ok(info)
}

async fn http_json_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), CompanionError> {
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| CompanionError::Network {
            addr: addr.to_string(),
            detail: "connection timed out (check phone Wi-Fi, Allowed CIDRs, and that Papz Mobile service is running)".to_string(),
        })?
        .map_err(|e| CompanionError::Network {
            addr: addr.to_string(),
            detail: e.to_string(),
        })?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nUser-Agent: papz-mobile/{}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n\r\n{b}", b.len()));
    } else {
        req.push_str("\r\n");
    }

    timeout(Duration::from_secs(3), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| CompanionError::Network {
            addr: addr.to_string(),
            detail: "write timed out".to_string(),
        })?
        .map_err(|e| CompanionError::Network {
            addr: addr.to_string(),
            detail: e.to_string(),
        })?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 256 * 1024 {
                    return Err(CompanionError::Protocol("response exceeded 256 KiB".to_string()));
                }
            }
            Ok(Err(e)) => {
                return Err(CompanionError::Network {
                    addr: addr.to_string(),
                    detail: e.to_string(),
                });
            }
            Err(_) => break,
        }
    }

    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| {
            CompanionError::Protocol(
                "connection closed without HTTP response (your IP may be blocked by the phone's Allowed CIDRs)"
                    .to_string(),
            )
        })?;
    let status_line = head.lines().next().unwrap_or_default();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| CompanionError::Protocol(format!("malformed status line: {status_line:?}")))?;

    Ok((status_code, resp_body.trim().to_string()))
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
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn host_to_phone_pair_and_status_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            // 1. Handle POST /api/pair/redeem
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("POST /api/pair/redeem"));
                assert!(req.contains("654321"));
                let body = r#"{"device_id":"mob-test01","device_name":"Pixel Test","platform":"android","client_token":"tok_abc123","adb_connect_port":41234,"allowed_cidrs":["127.0.0.1/32"],"paused":false}"#;
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
            // 2. Handle GET /api/status
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(req.contains("Bearer tok_abc123"));
                let body = r#"{"device_id":"mob-test01","device_name":"Pixel Test","platform":"android","version":"0.1.2","paused":false,"adb_connect_port":42999,"allowed_cidrs":["127.0.0.1/32"],"wifi_ip":"127.0.0.1"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let dir = std::env::temp_dir().join(format!("papz-companion-test-{}", std::process::id()));
        let store = PairedDeviceStore::open(dir.join("paired_devices.toml"));
        let allowed = CidrSet::from_entries(&["127.0.0.0/8".to_string()]).unwrap();

        let (rec, pair_res) =
            pair_with_companion("127.0.0.1", port, "654321", "dev-host", &allowed, &store)
                .await
                .expect("pair");
        assert_eq!(pair_res.adb_connect_port, Some(41234));
        assert_eq!(rec.device_id, "mob-test01");

        let status = fetch_companion_status(&rec, &allowed, &store)
            .await
            .expect("status");
        assert_eq!(status.adb_connect_port, Some(42999));

        let stored = store.list().unwrap();
        assert_eq!(stored[0].adb_connect_port, Some(42999));

        let _ = server.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
