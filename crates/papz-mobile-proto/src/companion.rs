//! Host-to-Phone (`Host -> Phone:8466`) companion client with pinned TLS 1.3 certificate
//! verification (`rustls` + constant-time SHA-256 fingerprint pinning).
//!
//! Why Host -> Phone is the default public flow:
//! - Works natively across WSL2 NAT, macOS Application Firewall, Windows Defender Firewall,
//!   and Docker containers with zero inbound port-forwarding (`netsh portproxy`) required.
//! - The phone enforces Allowed IP/CIDR lockdown at socket accept BEFORE TLS handshake,
//!   serves a hardware-backed AndroidKeyStore ECDSA P-256 cert pinned during 6-digit pairing,
//!   and gates Wireless ADB port disclosure behind constant-time Bearer auth + Kill Switch.

use crate::discover::COMPANION_DEFAULT_PORT;
use crate::pairing::{PairedDeviceRecord, PairedDeviceStore};
use papz_mobile_core::{
    ct_eq_str, now_unix_secs, sha256_hex, CidrSet, LeaseScope, SessionLeaseStore,
    SignedAdminCommand, SignedSessionLease, TrustedApprover,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    aws_lc_rs, verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

#[derive(Debug, Error)]
pub enum CompanionError {
    #[error("network error contacting companion at {addr}: {detail}")]
    Network { addr: String, detail: String },
    #[error("target IP {0} is outside allowed LAN CIDRs (or loopback)")]
    DisallowedHost(String),
    #[error("TLS certificate pin mismatch for {addr}: {detail}")]
    TlsPinMismatch { addr: String, detail: String },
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
    pub tls: bool,
    #[serde(default)]
    pub cert_sha256: String,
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
    pub cert_sha256: String,
    #[serde(default)]
    pub adb_connect_port: Option<u16>,
    #[serde(default)]
    pub adb_pair_port: Option<u16>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub require_lease: bool,
    #[serde(default)]
    pub trusted_approvers: Vec<TrustedApprover>,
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
    pub require_lease: bool,
    #[serde(default)]
    pub self_test_active: bool,
    #[serde(default)]
    pub adb_connect_port: Option<u16>,
    #[serde(default)]
    pub adb_pair_port: Option<u16>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub wifi_ip: String,
    #[serde(default)]
    pub trusted_approvers: Vec<TrustedApprover>,
    #[serde(default)]
    pub active_leases: usize,
    #[serde(default)]
    pub pending_requests: usize,
    #[serde(default)]
    pub active_lease: Option<SignedSessionLease>,
    #[serde(default)]
    pub active_lease_approver: Option<TrustedApprover>,
    /// Battery charge percentage (`0..=100`), reported on-demand from `ACTION_BATTERY_CHANGED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_pct: Option<u8>,
    /// Battery temperature in Celsius (e.g. `28.4`), useful for lab swelling / thermal early warning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_temp_c: Option<f32>,
    /// Whether the battery is actively charging or full on external power.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_charging: Option<bool>,
    /// External power source (`"ac"`, `"usb"`, `"wireless"`, `"dock"`, or `"none"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_plugged: Option<String>,
    /// Whether the device display is currently interactive/awake (`PowerManager.isInteractive`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screen_on: Option<bool>,
}

/// Parameters for requesting a time-boxed, package-scoped Session Lease from a Dev Target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRequestParams {
    pub scope: LeaseScope,
    pub ttl_secs: u64,
    #[serde(default)]
    pub allowed_packages: Vec<String>,
    #[serde(default)]
    pub reason: String,
}

/// Response from `POST /api/lease/request` and `GET /api/lease/request/<id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRequestStatus {
    pub request_id: String,
    /// `"pending"`, `"approved"`, `"denied"`, or `"expired"`.
    pub status: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub lease: Option<SignedSessionLease>,
    #[serde(default)]
    pub approver: Option<TrustedApprover>,
}

/// Response from `POST /api/admin/command` on the Dev Target (`:8466`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminCommandResult {
    pub ok: bool,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub require_lease: bool,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub message: String,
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

/// Queries unauthenticated `GET /hello` on a phone's Companion App (`:8466`, TLS preferred).
pub async fn fetch_companion_hello(
    host: &str,
    port: u16,
    allowed_cidrs: &CidrSet,
) -> Result<CompanionHelloInfo, CompanionError> {
    let addr = resolve_companion_addr(host, port, allowed_cidrs)?;
    let (status, body, observed_fp) =
        http_json_request(addr, "GET", "/hello", &[], None, None).await?;
    if status != 200 {
        return Err(CompanionError::Http { status, body });
    }
    let mut info: CompanionHelloInfo =
        serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))?;
    if let Some(fp) = observed_fp {
        info.tls = true;
        if info.cert_sha256.is_empty() {
            info.cert_sha256 = fp;
        }
    }
    Ok(info)
}

/// Fast internal `/hello` probe for `discover.rs` over an already-validated SocketAddr.
pub(crate) async fn probe_hello_addr(addr: SocketAddr) -> Option<CompanionHelloInfo> {
    let (status, body, observed_fp) =
        http_json_request(addr, "GET", "/hello", &[], None, None)
            .await
            .ok()?;
    if status != 200 {
        return None;
    }
    let mut info: CompanionHelloInfo = serde_json::from_str(&body).ok()?;
    if let Some(fp) = observed_fp {
        info.tls = true;
        if info.cert_sha256.is_empty() {
            info.cert_sha256 = fp;
        }
    }
    Some(info)
}

/// Pairs the host with a phone Companion App (`POST /api/pair/redeem`) using the 6-digit code
/// displayed on the phone, pins its hardware TLS cert SHA-256 fingerprint, and saves to `store` (`0600`).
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

    let (status, body, observed_fp) =
        http_json_request(addr, "POST", "/api/pair/redeem", &[], Some(&payload), None).await?;
    if status == 423 {
        return Err(CompanionError::Paused);
    }
    if status != 200 && status != 201 {
        return Err(CompanionError::Http { status, body });
    }

    let res: CompanionPairResult =
        serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))?;

    // If TLS was used AND the phone reported a cert_sha256, verify constant-time agreement.
    let pinned_fp = match (&observed_fp, res.cert_sha256.trim()) {
        (Some(obs), claimed) if !claimed.is_empty() => {
            if !ct_eq_str(obs, &claimed.to_ascii_lowercase()) {
                return Err(CompanionError::TlsPinMismatch {
                    addr: addr.to_string(),
                    detail: "observed TLS certificate SHA-256 did not match pairing payload"
                        .to_string(),
                });
            }
            obs.clone()
        }
        (Some(obs), _) => obs.clone(),
        (None, claimed) => claimed.to_ascii_lowercase(),
    };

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
        pinned_cert_sha256: pinned_fp,
        last_ip: addr.ip().to_string(),
        allowed_cidrs: res.allowed_cidrs.clone(),
        adb_connect_port: res.adb_connect_port,
        adb_pair_port: res.adb_pair_port,
        require_lease: res.require_lease,
        trusted_approvers: res.trusted_approvers.clone(),
        paired_at_unix: now,
        last_seen_unix: now,
    };
    store.upsert(record.clone())?;
    Ok((record, res))
}

/// Fetches authenticated `GET /api/status` from a paired Companion App, enforcing pinned TLS
/// when `record.pinned_cert_sha256` is present (forbidding downgrade to plaintext HTTP).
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
    let auth_val = format!("Bearer {token}");
    let headers = [
        ("X-Papz-Device-Id", record.device_id.as_str()),
        ("Authorization", auth_val.as_str()),
    ];
    let pinned = if record.pinned_cert_sha256.trim().is_empty() {
        None
    } else {
        Some(record.pinned_cert_sha256.trim())
    };
    let (status, body, observed_fp) =
        http_json_request(addr, "GET", "/api/status", &headers, None, pinned).await?;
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
    if updated.pinned_cert_sha256.is_empty() {
        if let Some(fp) = observed_fp {
            updated.pinned_cert_sha256 = fp;
        }
    }
    if !info.device_name.is_empty() {
        updated.device_name = info.device_name.clone();
    }
    if !info.wifi_ip.is_empty() && !addr.ip().is_loopback() {
        updated.last_ip = info.wifi_ip.clone();
    }
    updated.adb_connect_port = info.adb_connect_port;
    updated.adb_pair_port = info.adb_pair_port;
    updated.require_lease = info.require_lease;
    if !info.trusted_approvers.is_empty() {
        updated.trusted_approvers = info.trusted_approvers.clone();
    }
    if !info.allowed_cidrs.is_empty() {
        updated.allowed_cidrs = info.allowed_cidrs.clone();
    }
    store.upsert(updated.clone())?;

    // If the phone has an active self-signed Local Test lease, cryptographically verify it
    // against the phone's trusted approvers and store it in `leases.toml` automatically.
    if let Some(ref lease) = info.active_lease {
        let mut approvers = updated.trusted_approvers.clone();
        if let Some(ref a) = info.active_lease_approver {
            if !approvers.iter().any(|x| x.approver_id == a.approver_id) {
                approvers.push(a.clone());
            }
        }
        if lease
            .verify_with_approvers(&approvers, Some(&updated.device_id), now_unix())
            .is_ok()
        {
            let lease_store = papz_mobile_core::session_lease::SessionLeaseStore::open(
                papz_mobile_core::session_lease::default_lease_store_path(),
            );
            let _ = lease_store.upsert(lease.clone());
        }
    }
    Ok(info)
}

/// Enrolls an Approver ECDSA P-256 public key on a Dev Target using a 6-digit pairing code
/// (used by local workstation approver fallback or CLI automation; Android Controller Mode uses
/// the exact same `POST /api/pair/redeem` wire contract with `role = "approver"`).
pub async fn pair_approver_with_companion(
    host: &str,
    port: u16,
    code: &str,
    approver: &TrustedApprover,
    allowed_cidrs: &CidrSet,
    store: &PairedDeviceStore,
) -> Result<(PairedDeviceRecord, CompanionPairResult), CompanionError> {
    let addr = resolve_companion_addr(host, port, allowed_cidrs)?;
    let payload = serde_json::json!({
        "code": code.trim(),
        "host_name": approver.approver_name.trim(),
        "role": "approver",
        "approver_id": approver.approver_id.trim(),
        "approver_name": approver.approver_name.trim(),
        "approver_pubkey_spki_b64": approver.pubkey_spki_b64.trim(),
    })
    .to_string();

    let (status, body, observed_fp) =
        http_json_request(addr, "POST", "/api/pair/redeem", &[], Some(&payload), None).await?;
    if status == 423 {
        return Err(CompanionError::Paused);
    }
    if status != 200 && status != 201 {
        return Err(CompanionError::Http { status, body });
    }
    let res: CompanionPairResult =
        serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))?;

    let pinned_fp = match (&observed_fp, res.cert_sha256.trim()) {
        (Some(obs), claimed) if !claimed.is_empty() => {
            if !ct_eq_str(obs, &claimed.to_ascii_lowercase()) {
                return Err(CompanionError::TlsPinMismatch {
                    addr: addr.to_string(),
                    detail: "observed TLS certificate SHA-256 did not match pairing payload"
                        .to_string(),
                });
            }
            obs.clone()
        }
        (Some(obs), _) => obs.clone(),
        (None, claimed) => claimed.to_ascii_lowercase(),
    };

    let now = now_unix();
    let mut approvers = res.trusted_approvers.clone();
    if !approvers.iter().any(|a| a.approver_id == approver.approver_id) {
        approvers.push(approver.clone());
    }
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
        pinned_cert_sha256: pinned_fp,
        last_ip: addr.ip().to_string(),
        allowed_cidrs: res.allowed_cidrs.clone(),
        adb_connect_port: res.adb_connect_port,
        adb_pair_port: res.adb_pair_port,
        require_lease: res.require_lease,
        trusted_approvers: approvers,
        paired_at_unix: now,
        last_seen_unix: now,
    };
    store.upsert(record.clone())?;
    Ok((record, res))
}

/// Submits a Session Lease access request (`POST /api/lease/request`) to a paired Dev Target.
pub async fn request_companion_lease(
    record: &PairedDeviceRecord,
    params: &LeaseRequestParams,
    allowed_cidrs: &CidrSet,
) -> Result<LeaseRequestStatus, CompanionError> {
    let (addr, auth_val, pinned) = companion_auth_target(record, allowed_cidrs)?;
    let headers = [
        ("X-Papz-Device-Id", record.device_id.as_str()),
        ("Authorization", auth_val.as_str()),
    ];
    let payload = serde_json::json!({
        "scope": params.scope.as_wire(),
        "ttl_secs": params.ttl_secs,
        "allowed_packages": params.allowed_packages,
        "reason": params.reason,
    })
    .to_string();
    let (status, body, _) = http_json_request(
        addr,
        "POST",
        "/api/lease/request",
        &headers,
        Some(&payload),
        pinned.as_deref(),
    )
    .await?;
    if status == 423 {
        return Err(CompanionError::Paused);
    }
    if status != 200 && status != 201 && status != 202 {
        return Err(CompanionError::Http { status, body });
    }
    serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))
}

/// Polls a pending Session Lease request (`GET /api/lease/request/<request_id>`).
pub async fn poll_companion_lease(
    record: &PairedDeviceRecord,
    request_id: &str,
    allowed_cidrs: &CidrSet,
) -> Result<LeaseRequestStatus, CompanionError> {
    let (addr, auth_val, pinned) = companion_auth_target(record, allowed_cidrs)?;
    let headers = [
        ("X-Papz-Device-Id", record.device_id.as_str()),
        ("Authorization", auth_val.as_str()),
    ];
    let path = format!("/api/lease/request/{}", request_id.trim());
    let (status, body, _) = http_json_request(
        addr,
        "GET",
        &path,
        &headers,
        None,
        pinned.as_deref(),
    )
    .await?;
    if status == 423 {
        return Err(CompanionError::Paused);
    }
    if status != 200 {
        return Err(CompanionError::Http { status, body });
    }
    serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))
}

/// Requests a Session Lease, waits up to `wait_timeout` for biometric/on-device approval,
/// verifies the returned ECDSA P-256 signature locally via `aws-lc-rs`, and stores it (`0600`).
pub async fn request_and_wait_lease(
    record: &PairedDeviceRecord,
    params: &LeaseRequestParams,
    wait_timeout: Duration,
    allowed_cidrs: &CidrSet,
    paired_store: &PairedDeviceStore,
    lease_store: &SessionLeaseStore,
) -> Result<LeaseRequestStatus, CompanionError> {
    let mut cur = request_companion_lease(record, params, allowed_cidrs).await?;
    let deadline = tokio::time::Instant::now() + wait_timeout;

    while cur.status == "pending" && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(800)).await;
        cur = poll_companion_lease(record, &cur.request_id, allowed_cidrs).await?;
    }

    if cur.status == "approved" {
        let lease = cur.lease.as_ref().ok_or_else(|| {
            CompanionError::Protocol("companion marked lease approved without signed lease payload".to_string())
        })?;

        // Build candidate trusted approver list (already-paired approvers + self-reported approver if present).
        let mut approvers = record.trusted_approvers.clone();
        if let Some(ref apr) = cur.approver {
            if !approvers.iter().any(|a| a.approver_id == apr.approver_id) {
                approvers.push(apr.clone());
                let mut updated = record.clone();
                updated.trusted_approvers = approvers.clone();
                let _ = paired_store.upsert(updated);
            }
        }
        lease
            .verify_with_approvers(&approvers, Some(&record.device_id), now_unix_secs())
            .map_err(|e| CompanionError::Protocol(format!("signed lease verification failed: {e}")))?;

        lease_store
            .upsert(lease.clone())
            .map_err(|e| CompanionError::Protocol(format!("failed to persist verified lease: {e}")))?;
    }
    Ok(cur)
}

/// Sends an ECDSA P-256 signed remote Admin command (`POST /api/admin/command`) to a paired Dev Target.
pub async fn send_signed_admin_command(
    record: &PairedDeviceRecord,
    cmd: &SignedAdminCommand,
    allowed_cidrs: &CidrSet,
) -> Result<AdminCommandResult, CompanionError> {
    let (addr, auth_val, pinned) = companion_auth_target(record, allowed_cidrs)?;
    let headers = [
        ("X-Papz-Device-Id", record.device_id.as_str()),
        ("Authorization", auth_val.as_str()),
    ];
    let payload = serde_json::to_string(cmd)
        .map_err(|e| CompanionError::Protocol(e.to_string()))?;
    let (status, body, _) = http_json_request(
        addr,
        "POST",
        "/api/admin/command",
        &headers,
        Some(&payload),
        pinned.as_deref(),
    )
    .await?;
    if status != 200 {
        return Err(CompanionError::Http { status, body });
    }
    serde_json::from_str(&body).map_err(|e| CompanionError::Protocol(e.to_string()))
}

fn companion_auth_target(
    record: &PairedDeviceRecord,
    allowed_cidrs: &CidrSet,
) -> Result<(SocketAddr, String, Option<String>), CompanionError> {
    let token = record.client_token.as_deref().ok_or_else(|| {
        CompanionError::Protocol(
            "paired record has no outbound client_token (pair via `pair-app` first)".to_string(),
        )
    })?;
    let port = if record.companion_port == 0 {
        COMPANION_DEFAULT_PORT
    } else {
        record.companion_port
    };
    let addr = resolve_companion_addr(&record.last_ip, port, allowed_cidrs)?;
    let pinned = if record.pinned_cert_sha256.trim().is_empty() {
        None
    } else {
        Some(record.pinned_cert_sha256.trim().to_string())
    };
    Ok((addr, format!("Bearer {token}"), pinned))
}

type ObservedFp = Arc<Mutex<Option<String>>>;

#[derive(Debug)]
struct PinnedOrCaptureVerifier {
    expected_fp: Option<String>,
    observed_fp: ObservedFp,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedOrCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = sha256_hex(end_entity.as_ref());
        if let Ok(mut guard) = self.observed_fp.lock() {
            *guard = Some(got.clone());
        }
        if let Some(expected) = self.expected_fp.as_deref() {
            if !ct_eq_str(&got, expected) {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

fn build_tls_connector(
    expected_fp: Option<&str>,
) -> Result<(TlsConnector, ObservedFp), CompanionError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let observed = Arc::new(Mutex::new(None));
    let verifier = Arc::new(PinnedOrCaptureVerifier {
        expected_fp: expected_fp.map(|s| s.trim().to_ascii_lowercase()),
        observed_fp: Arc::clone(&observed),
        algs: provider.signature_verification_algorithms,
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| CompanionError::Protocol(format!("tls config: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok((TlsConnector::from(Arc::new(cfg)), observed))
}

async fn http_json_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
    pinned_cert_sha256: Option<&str>,
) -> Result<(u16, String, Option<String>), CompanionError> {
    // 1. Try TLS 1.3/1.2 first (mandatory whenever `pinned_cert_sha256` is configured).
    let tls_attempt = http_json_over_tls(addr, method, path, extra_headers, body, pinned_cert_sha256).await;
    match tls_attempt {
        Ok(res) => return Ok(res),
        Err(err) => {
            if pinned_cert_sha256.is_some() {
                // Never silently downgrade a pinned TLS device to plaintext HTTP.
                return Err(err);
            }
        }
    }

    // 2. Plain HTTP fallback ONLY for unpinned legacy v0.1.2 / loopback mock servers.
    let mut stream = connect_tcp(addr).await?;
    let (status, resp_body) =
        exchange_http11(&mut stream, addr, method, path, extra_headers, body).await?;
    Ok((status, resp_body, None))
}

async fn http_json_over_tls(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
    pinned_cert_sha256: Option<&str>,
) -> Result<(u16, String, Option<String>), CompanionError> {
    let tcp = connect_tcp(addr).await?;
    let (connector, observed) = build_tls_connector(pinned_cert_sha256)?;
    let server_name = ServerName::try_from("papz-mobile-companion".to_string())
        .map_err(|e| CompanionError::Protocol(e.to_string()))?;

    let mut tls_stream = timeout(Duration::from_secs(3), connector.connect(server_name, tcp))
        .await
        .map_err(|_| CompanionError::Network {
            addr: addr.to_string(),
            detail: "TLS handshake timed out".to_string(),
        })?
        .map_err(|e| {
            if pinned_cert_sha256.is_some() {
                CompanionError::TlsPinMismatch {
                    addr: addr.to_string(),
                    detail: e.to_string(),
                }
            } else {
                CompanionError::Network {
                    addr: addr.to_string(),
                    detail: format!("TLS handshake failed: {e}"),
                }
            }
        })?;

    let (status, resp_body) =
        exchange_http11(&mut tls_stream, addr, method, path, extra_headers, body).await?;
    let fp = observed.lock().ok().and_then(|g| g.clone());
    Ok((status, resp_body, fp))
}

async fn connect_tcp(addr: SocketAddr) -> Result<TcpStream, CompanionError> {
    timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| CompanionError::Network {
            addr: addr.to_string(),
            detail: "connection timed out (check phone Wi-Fi, Allowed CIDRs, and that Papz Mobile service is running)".to_string(),
        })?
        .map_err(|e| CompanionError::Network {
            addr: addr.to_string(),
            detail: e.to_string(),
        })
}

async fn exchange_http11<S>(
    stream: &mut S,
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), CompanionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
    let _ = timeout(Duration::from_secs(1), stream.flush()).await;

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
                // Some TLS servers close TCP without TLS close_notify after sending Content-Length.
                if !raw.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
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
            // Note: client probes TLS first (fails cleanly on plain TCP mock), then sends plain HTTP.
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /api/pair/redeem") {
                    assert!(req.contains("654321"));
                    let body = r#"{"device_id":"mob-test01","device_name":"Pixel Test","platform":"android","client_token":"tok_abc123","adb_connect_port":41234,"allowed_cidrs":["127.0.0.1/32"],"paused":false}"#;
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if req.starts_with("GET /api/status") {
                    assert!(req.contains("Bearer tok_abc123"));
                    let body = r#"{"device_id":"mob-test01","device_name":"Pixel Test","platform":"android","version":"0.1.3","paused":false,"adb_connect_port":42999,"allowed_cidrs":["127.0.0.1/32"],"wifi_ip":"127.0.0.1"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    break;
                }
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
