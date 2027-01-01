//! Clearing House transport layer: Local Unix Domain Socket broker, Opt-in LAN TLS broker
//! (ECDSA P-256 self-signed cert + SHA-256 fingerprint pinning + constant-time bearer auth),
//! unified [`ClearingHouseClient`], and RAII [`ClearingHouseLeaseGuard`].
//!
//! Wire framing:
//! - Line-delimited JSON (NDJSON), strictly capped at 256 KiB per line (fail-closed against OOM).
//! - Local Unix socket authenticates via OS permissions (`0o700` parent dir, `0o600` socket).
//! - LAN TLS checks `is_lan_peer_allowed` BEFORE TLS accept, pins the leaf cert SHA-256 on
//!   clients, and verifies an initial `{"auth_token":"<token>"}` line in constant time before
//!   dispatching any [`BrokerRequest`].

use papz_mobile_core::{
    atomic_write_file, build_lan_cidr_set, ct_eq_str, default_broker_socket_path,
    default_broker_tls_dir, is_lan_peer_allowed, now_unix_ms, random_bytes_32,
    random_token_b64url, sha256_hex, verify_broker_token, ActiveLease, BrokerEndpointInfo,
    BrokerRequest, BrokerResponse, BrokerStatusSnapshot, ClaimOutcome, ClaimRequest,
    ClearingHouseError, ClearingHouseScheduler, LocalApproverKey, ReapedLease, ReleasedLease,
    SchedulerConfig, TicketPollState, DEFAULT_LOCAL_HOST,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    aws_lc_rs, verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};

/// Hard ceiling for a single NDJSON wire frame (256 KiB, fail-closed).
pub const MAX_WIRE_LINE_BYTES: usize = 256 * 1024;

/// Default interval between background expired/dead-PID lease reap sweeps.
pub const DEFAULT_REAP_INTERVAL_MS: u64 = 2_000;

/// Default bounded `WaitTicket` poll chunk duration used by [`ClearingHouseClient::claim_and_wait`].
pub const DEFAULT_WAIT_CHUNK_MS: u64 = 5_000;

/// Default timeout for establishing a local Unix or LAN TLS broker connection.
pub const DEFAULT_BROKER_CONNECT_TIMEOUT_MS: u64 = 3_000;

/// Fixed 26-byte X.509 SubjectPublicKeyInfo prefix for `id-ecPublicKey` + `prime256v1` (P-256).
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Async hook invoked when the reaper evicts an active lease that had an attached virtual display.
pub type ReapDisplayHook =
    Arc<dyn Fn(ReapedLease) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Errors produced by the clearing house broker server, TLS/token loader, or client.
#[derive(Debug, Error)]
pub enum BrokerError {
    #[error("broker I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("broker wire protocol error: {0}")]
    Protocol(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("broker TLS error: {0}")]
    Tls(String),
    #[error("invalid broker configuration: {0}")]
    Config(String),
    #[error("broker rejected request ({code}): {message}")]
    Remote { code: String, message: String },
    #[error("timed out waiting for ticket '{ticket_id}' after {waited_ms}ms")]
    WaitTimeout { ticket_id: String, waited_ms: u64 },
    #[error("clearing house broker is already running at {}", socket_path.display())]
    AlreadyRunning { socket_path: PathBuf },
    #[error("failed to auto-start local broker daemon: {0}")]
    Spawn(String),
}

/// Loaded or freshly generated self-signed ECDSA P-256 TLS identity for LAN broker mode.
#[derive(Debug, Clone)]
pub struct BrokerTlsIdentity {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub pin_sha256: String,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

/// Response payload returned by [`ClearingHouseClient::ping`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerPong {
    pub version: String,
    pub pid: u32,
    pub uptime_ms: u64,
    pub mode: String,
}

/// Target endpoint for [`ClearingHouseClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerEndpoint {
    Unix(PathBuf),
    LanTls {
        addr: String,
        token: String,
        pin_sha256: String,
    },
}

/// Configuration options for starting the local Unix (and optional LAN TLS) broker server.
#[derive(Clone)]
pub struct BrokerServerOptions {
    pub socket_path: PathBuf,
    pub scheduler_config: SchedulerConfig,
    pub local_host: String,
    pub lan_listen_addr: Option<SocketAddr>,
    pub lan_allowed_cidrs: Vec<String>,
    pub lan_token: Option<String>,
    pub lan_tls_cert_path: Option<PathBuf>,
    pub lan_tls_key_path: Option<PathBuf>,
    pub reap_interval_ms: u64,
    pub idle_shutdown_secs: Option<u64>,
    pub on_reap_display: Option<ReapDisplayHook>,
}

impl Default for BrokerServerOptions {
    fn default() -> Self {
        Self {
            socket_path: default_broker_socket_path(),
            scheduler_config: SchedulerConfig::default(),
            local_host: DEFAULT_LOCAL_HOST.to_string(),
            lan_listen_addr: None,
            lan_allowed_cidrs: Vec::new(),
            lan_token: None,
            lan_tls_cert_path: None,
            lan_tls_key_path: None,
            reap_interval_ms: DEFAULT_REAP_INTERVAL_MS,
            idle_shutdown_secs: None,
            on_reap_display: None,
        }
    }
}

impl fmt::Debug for BrokerServerOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerServerOptions")
            .field("socket_path", &self.socket_path)
            .field("scheduler_config", &self.scheduler_config)
            .field("local_host", &self.local_host)
            .field("lan_listen_addr", &self.lan_listen_addr)
            .field("lan_allowed_cidrs", &self.lan_allowed_cidrs)
            .field("lan_token", &self.lan_token.as_ref().map(|_| "[REDACTED]"))
            .field("lan_tls_cert_path", &self.lan_tls_cert_path)
            .field("lan_tls_key_path", &self.lan_tls_key_path)
            .field("reap_interval_ms", &self.reap_interval_ms)
            .field("idle_shutdown_secs", &self.idle_shutdown_secs)
            .field("on_reap_display", &self.on_reap_display.is_some())
            .finish()
    }
}

/// Live handle returned by [`start_broker_server`], exposing bound addresses, TLS pin, and shutdown control.
pub struct BrokerHandle {
    pub socket_path: PathBuf,
    pub lan_addr: Option<SocketAddr>,
    pub lan_pin_sha256: Option<String>,
    pub lan_token: Option<String>,
    pub shutdown_tx: watch::Sender<bool>,
    join_handle: Option<JoinHandle<Result<(), BrokerError>>>,
}

impl fmt::Debug for BrokerHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrokerHandle")
            .field("socket_path", &self.socket_path)
            .field("lan_addr", &self.lan_addr)
            .field("lan_pin_sha256", &self.lan_pin_sha256)
            .field("lan_token", &self.lan_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl BrokerHandle {
    /// Signals graceful shutdown without awaiting task termination.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals graceful shutdown and awaits complete socket/listener teardown.
    pub async fn shutdown(mut self) -> Result<(), BrokerError> {
        let _ = self.shutdown_tx.send(true);
        self.wait_inner().await
    }

    /// Awaits natural broker termination (e.g. via RPC `Shutdown` or idle timeout).
    pub async fn wait(mut self) -> Result<(), BrokerError> {
        self.wait_inner().await
    }

    async fn wait_inner(&mut self) -> Result<(), BrokerError> {
        if let Some(handle) = self.join_handle.take() {
            handle
                .await
                .map_err(|e| BrokerError::Protocol(format!("broker supervisor task failed: {e}")))?
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanAuthHandshake {
    auth_token: String,
}

// ---------------------------------------------------------------------------
// TLS Identity & Token Management (Self-Signed ECDSA P-256 X.509v3, zero deps)
// ---------------------------------------------------------------------------

/// Loads an existing broker bearer token from `token_path`, or generates and atomically writes
/// a fresh 32-byte CSPRNG URL-safe base64 token (`0o600`).
pub fn load_or_generate_broker_token(token_path: &Path) -> Result<String, BrokerError> {
    if token_path.exists() {
        let raw = std::fs::read_to_string(token_path)?;
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    ensure_private_parent_dir(token_path)?;
    let token = random_token_b64url(32);
    let content = format!("{token}\n");
    atomic_write_file(token_path, content.as_bytes(), 0o600)?;
    Ok(token)
}

/// Loads an existing self-signed ECDSA P-256 TLS certificate and PKCS#8 private key from PEM,
/// or generates a fresh 10-year X.509v3 identity and persists it atomically (`0o600` key, `0o644` cert).
pub fn load_or_generate_broker_tls(
    cert_path: &Path,
    key_path: &Path,
) -> Result<BrokerTlsIdentity, BrokerError> {
    // 1. Load existing PEM pair if both files are present.
    if cert_path.exists() && key_path.exists() {
        let cert_pem = std::fs::read_to_string(cert_path)?;
        let key_pem = std::fs::read_to_string(key_path)?;
        let cert_der = pem_decode(&cert_pem, "CERTIFICATE")?;
        let key_der = pem_decode(&key_pem, "PRIVATE KEY")?;
        let _ = build_broker_tls_server_config(&cert_der, &key_der)?;
        let pin_sha256 = sha256_hex(&cert_der);
        return Ok(BrokerTlsIdentity {
            cert_der,
            key_der,
            pin_sha256,
            cert_path: cert_path.to_path_buf(),
            key_path: key_path.to_path_buf(),
        });
    }

    // 2. Generate fresh ECDSA P-256 PKCS#8 keypair via core's aws-lc-rs CSPRNG key generator.
    let (approver_key, key_der) = LocalApproverKey::generate("papz-mobile-broker")
        .map_err(|e| BrokerError::Tls(format!("P-256 key generation failed: {e}")))?;
    let spki_der = base64url_decode_nopad(approver_key.pubkey_spki_b64())?;
    if spki_der.len() != 91 || !spki_der.starts_with(&P256_SPKI_PREFIX) {
        return Err(BrokerError::Tls(
            "generated P-256 SPKI did not match expected 91-byte DER structure".to_string(),
        ));
    }

    // 3. Construct minimal RFC 5280 X.509v3 TBSCertificate and sign with ECDSA P-256 SHA-256.
    let cert_der = build_self_signed_p256_cert_der(&spki_der, &key_der)?;

    // 4. Verify rustls ServerConfig accepts the generated cert+key before writing to disk.
    let _ = build_broker_tls_server_config(&cert_der, &key_der)?;

    // 5. Persist PEM files atomically (0o600 private key, 0o644 certificate).
    ensure_private_parent_dir(key_path)?;
    ensure_private_parent_dir(cert_path)?;
    let cert_pem = pem_encode("CERTIFICATE", &cert_der);
    let key_pem = pem_encode("PRIVATE KEY", &key_der);
    atomic_write_file(key_path, key_pem.as_bytes(), 0o600)?;
    atomic_write_file(cert_path, cert_pem.as_bytes(), 0o644)?;

    let pin_sha256 = sha256_hex(&cert_der);
    Ok(BrokerTlsIdentity {
        cert_der,
        key_der,
        pin_sha256,
        cert_path: cert_path.to_path_buf(),
        key_path: key_path.to_path_buf(),
    })
}

fn build_self_signed_p256_cert_der(spki_der: &[u8], key_der: &[u8]) -> Result<Vec<u8>, BrokerError> {
    // 1. Version: [0] EXPLICIT INTEGER v3 (2).
    let version = der_explicit(0, &[0x02, 0x01, 0x02]);

    // 2. Serial number: 16 random bytes forced strictly positive without leading zero padding.
    let mut serial_bytes = [0u8; 16];
    serial_bytes.copy_from_slice(&random_bytes_32()[..16]);
    serial_bytes[0] = (serial_bytes[0] & 0x7F) | 0x40;
    let serial = der_tlv(0x02, &serial_bytes);

    // 3. Signature AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2), parameters omitted per RFC 5758.
    let sig_alg_oid = der_oid(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]);
    let sig_alg = der_sequence(&[&sig_alg_oid]);

    // 4. Issuer & Subject Name: CN=papz-mobile-broker.
    let cn_oid = der_oid(&[0x55, 0x04, 0x03]);
    let cn_val = der_utf8_string("papz-mobile-broker");
    let atv = der_sequence(&[&cn_oid, &cn_val]);
    let rdn = der_set(&[&atv]);
    let name = der_sequence(&[&rdn]);

    // 5. Validity: now - 1 day .. now + 10 years.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let not_before = der_x509_time(now_secs.saturating_sub(86_400));
    let not_after = der_x509_time(now_secs.saturating_add(3_652 * 86_400));
    let validity = der_sequence(&[&not_before, &not_after]);

    // 6. X.509v3 Extensions: BasicConstraints (CA=false), KeyUsage (digitalSignature),
    //    EKU (serverAuth), SAN (DNS localhost + papz-mobile-broker, IP 127.0.0.1 + ::1).
    let ext_bc = der_extension(
        &[0x55, 0x1D, 0x13], // 2.5.29.19 BasicConstraints
        true,
        &der_sequence(&[]), // cA defaults to FALSE (omitted in DER)
    );
    let ext_ku = der_extension(
        &[0x55, 0x1D, 0x0F], // 2.5.29.15 KeyUsage
        true,
        &der_bit_string(7, &[0x80]), // digitalSignature (bit 0)
    );
    let eku_server_auth = der_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    let ext_eku = der_extension(
        &[0x55, 0x1D, 0x25], // 2.5.29.37 ExtendedKeyUsage
        false,
        &der_sequence(&[&eku_server_auth]),
    );
    let san_dns_localhost = der_tlv(0x82, b"localhost");
    let san_dns_broker = der_tlv(0x82, b"papz-mobile-broker");
    let san_ip_v4 = der_tlv(0x87, &[127, 0, 0, 1]);
    let san_ip_v6 = der_tlv(0x87, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let ext_san = der_extension(
        &[0x55, 0x1D, 0x11], // 2.5.29.17 SubjectAlternativeName
        false,
        &der_sequence(&[&san_dns_localhost, &san_dns_broker, &san_ip_v4, &san_ip_v6]),
    );
    let extensions_seq = der_sequence(&[&ext_bc, &ext_ku, &ext_eku, &ext_san]);
    let extensions = der_explicit(3, &extensions_seq);

    // 7. Assemble TBSCertificate and sign via rustls aws-lc-rs ECDSA P-256 SHA-256 signer.
    let tbs_der = der_sequence(&[
        &version,
        &serial,
        &sig_alg,
        &name,
        &validity,
        &name,
        spki_der,
        &extensions,
    ]);

    let provider = aws_lc_rs::default_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key_der.to_vec(),
        )))
        .map_err(|e| BrokerError::Tls(format!("failed to load generated P-256 key: {e}")))?;
    let signer = signing_key
        .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
        .ok_or_else(|| {
            BrokerError::Tls("P-256 key does not support ECDSA_NISTP256_SHA256".to_string())
        })?;
    let sig_der = signer
        .sign(&tbs_der)
        .map_err(|e| BrokerError::Tls(format!("failed to sign X.509 TBSCertificate: {e}")))?;

    let sig_bits = der_bit_string(0, &sig_der);
    Ok(der_sequence(&[&tbs_der, &sig_alg, &sig_bits]))
}

pub(crate) fn build_broker_tls_server_config(
    cert_der: &[u8],
    key_der: &[u8],
) -> Result<Arc<rustls::ServerConfig>, BrokerError> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let certs = vec![CertificateDer::from(cert_der.to_vec())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Tls(format!("TLS protocol version setup failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| BrokerError::Tls(format!("invalid broker TLS cert/key pair: {e}")))?;
    Ok(Arc::new(cfg))
}

#[derive(Debug)]
struct PinnedFingerprintVerifier {
    expected_fp: String,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedFingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = sha256_hex(end_entity.as_ref());
        if !ct_eq_str(&got, &self.expected_fp) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::UnknownIssuer,
            ));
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

pub(crate) fn build_pinned_tls_connector(pin_sha256: &str) -> Result<TlsConnector, BrokerError> {
    let normalized = normalize_sha256_pin(pin_sha256)?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let verifier = Arc::new(PinnedFingerprintVerifier {
        expected_fp: normalized,
        algs: provider.signature_verification_algorithms,
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BrokerError::Tls(format!("TLS client config error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub(crate) fn normalize_sha256_pin(raw: &str) -> Result<String, BrokerError> {
    let trimmed = raw
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(raw.trim())
        .replace(':', "")
        .to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BrokerError::Config(
            "pin_sha256 must be a 64-character hex SHA-256 certificate fingerprint".to_string(),
        ));
    }
    Ok(trimmed)
}

// ---------------------------------------------------------------------------
// Broker Server
// ---------------------------------------------------------------------------

struct BrokerState {
    scheduler: Arc<Mutex<ClearingHouseScheduler>>,
    state_notify: Arc<Notify>,
    shutdown_tx: watch::Sender<bool>,
    started_at: Instant,
    last_activity_ms: AtomicU64,
    mode: String,
    socket_path: PathBuf,
    lan_listen_addr: Option<SocketAddr>,
    local_host: String,
    on_reap_display: Option<ReapDisplayHook>,
    idle_shutdown_secs: Option<u64>,
}

impl BrokerState {
    fn touch_activity(&self) {
        self.last_activity_ms.store(now_unix_ms(), Ordering::Relaxed);
    }

    fn endpoint_info(&self) -> BrokerEndpointInfo {
        BrokerEndpointInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            uptime_ms: self.started_at.elapsed().as_millis() as u64,
            mode: self.mode.clone(),
            socket_path: Some(self.socket_path.display().to_string()),
            lan_listen_addr: self.lan_listen_addr.map(|a| a.to_string()),
            local_host: self.local_host.clone(),
        }
    }
}

/// Starts the clearing house broker server in the background and returns a [`BrokerHandle`]
/// once all configured listeners (Unix socket and optional LAN TLS) are bound and ready.
pub async fn start_broker_server(opts: BrokerServerOptions) -> Result<BrokerHandle, BrokerError> {
    // 1. Bind Unix domain socket (never clobbering an already-live broker).
    #[cfg(not(unix))]
    {
        let _ = opts;
        return Err(BrokerError::Config(
            "Unix domain socket broker is only supported on Unix platforms".to_string(),
        ));
    }

    #[cfg(unix)]
    {
        let socket_path = opts.socket_path.clone();
        ensure_private_parent_dir(&socket_path)?;
        check_and_clear_stale_socket(&socket_path).await?;
        let unix_listener = UnixListener::bind(&socket_path)?;
        set_unix_mode(&socket_path, 0o600)?;

        // 2. Optionally configure and bind the LAN TLS listener.
        let mut lan_listener: Option<(TcpListener, TlsAcceptor, papz_mobile_core::CidrSet, String)> =
            None;
        let mut bound_lan_addr: Option<SocketAddr> = None;
        let mut lan_pin_sha256: Option<String> = None;
        let mut lan_token_out: Option<String> = None;

        if let Some(bind_addr) = opts.lan_listen_addr {
            let cidr_set =
                build_lan_cidr_set(&opts.lan_allowed_cidrs).map_err(BrokerError::Config)?;
            let tls_dir = default_broker_tls_dir();
            let cert_path = opts
                .lan_tls_cert_path
                .clone()
                .unwrap_or_else(|| tls_dir.join("broker.crt.pem"));
            let key_path = opts
                .lan_tls_key_path
                .clone()
                .unwrap_or_else(|| tls_dir.join("broker.key.pem"));
            let identity = load_or_generate_broker_tls(&cert_path, &key_path)?;
            let server_cfg = build_broker_tls_server_config(&identity.cert_der, &identity.key_der)?;
            let acceptor = TlsAcceptor::from(server_cfg);

            let token = match opts.lan_token.as_deref().map(str::trim) {
                Some(t) if !t.is_empty() => t.to_string(),
                _ => random_token_b64url(32),
            };

            let tcp_listener = TcpListener::bind(bind_addr).await?;
            let local_addr = tcp_listener.local_addr()?;

            bound_lan_addr = Some(local_addr);
            lan_pin_sha256 = Some(identity.pin_sha256);
            lan_token_out = Some(token.clone());
            lan_listener = Some((tcp_listener, acceptor, cidr_set, token));
        }

        // 3. Build shared broker state and supervisor task.
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let local_host = if opts.local_host.trim().is_empty() {
            DEFAULT_LOCAL_HOST.to_string()
        } else {
            opts.local_host.trim().to_string()
        };
        let mode = if bound_lan_addr.is_some() {
            "unix+lan_tls".to_string()
        } else {
            "unix".to_string()
        };
        // Never idle-shutdown when LAN mode is active.
        let idle_shutdown_secs = if bound_lan_addr.is_some() {
            None
        } else {
            opts.idle_shutdown_secs
        };

        let state = Arc::new(BrokerState {
            scheduler: Arc::new(Mutex::new(ClearingHouseScheduler::with_local_host(
                opts.scheduler_config,
                local_host.clone(),
            ))),
            state_notify: Arc::new(Notify::new()),
            shutdown_tx: shutdown_tx.clone(),
            started_at: Instant::now(),
            last_activity_ms: AtomicU64::new(now_unix_ms()),
            mode,
            socket_path: socket_path.clone(),
            lan_listen_addr: bound_lan_addr,
            local_host,
            on_reap_display: opts.on_reap_display,
            idle_shutdown_secs,
        });

        let reap_interval = Duration::from_millis(opts.reap_interval_ms.max(50));
        let supervisor_socket_path = socket_path.clone();
        let supervisor_state = Arc::clone(&state);

        let join_handle = tokio::spawn(async move {
            // 3a. Spawn background reaper + idle-shutdown watchdog.
            let reaper_state = Arc::clone(&supervisor_state);
            let mut reaper_shutdown = reaper_state.shutdown_tx.subscribe();
            let reaper_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(reap_interval);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            run_reap_cycle(&reaper_state).await;
                        }
                        _ = reaper_shutdown.changed() => {
                            if *reaper_shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            });

            // 3b. Spawn Unix accept loop.
            let unix_state = Arc::clone(&supervisor_state);
            let mut unix_shutdown = unix_state.shutdown_tx.subscribe();
            let unix_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        accept_res = unix_listener.accept() => {
                            match accept_res {
                                Ok((stream, _peer)) => {
                                    let conn_state = Arc::clone(&unix_state);
                                    tokio::spawn(async move {
                                        handle_rpc_stream(stream, conn_state, None).await;
                                    });
                                }
                                Err(_) => {
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                            }
                        }
                        _ = unix_shutdown.changed() => {
                            if *unix_shutdown.borrow() {
                                break;
                            }
                        }
                    }
                }
            });

            // 3c. Optionally spawn LAN TLS accept loop (CIDR check BEFORE TLS accept).
            let lan_task = lan_listener.map(|(tcp_listener, acceptor, cidr_set, token)| {
                let lan_state = Arc::clone(&supervisor_state);
                let mut lan_shutdown = lan_state.shutdown_tx.subscribe();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            accept_res = tcp_listener.accept() => {
                                match accept_res {
                                    Ok((tcp_stream, peer_addr)) => {
                                        // Fail-closed CIDR gate BEFORE TLS handshake.
                                        if !is_lan_peer_allowed(peer_addr.ip(), &cidr_set) {
                                            drop(tcp_stream);
                                            continue;
                                        }
                                        let conn_acceptor = acceptor.clone();
                                        let conn_state = Arc::clone(&lan_state);
                                        let expected_token = token.clone();
                                        tokio::spawn(async move {
                                            let tls_res = timeout(
                                                Duration::from_secs(5),
                                                conn_acceptor.accept(tcp_stream),
                                            )
                                            .await;
                                            if let Ok(Ok(tls_stream)) = tls_res {
                                                handle_rpc_stream(
                                                    tls_stream,
                                                    conn_state,
                                                    Some(expected_token),
                                                )
                                                .await;
                                            }
                                        });
                                    }
                                    Err(_) => {
                                        tokio::time::sleep(Duration::from_millis(25)).await;
                                    }
                                }
                            }
                            _ = lan_shutdown.changed() => {
                                if *lan_shutdown.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                })
            });

            // 3d. Wait for shutdown signal, then tear down listeners and unlink Unix socket.
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            supervisor_state.state_notify.notify_waiters();

            let _ = reaper_task.await;
            let _ = unix_task.await;
            if let Some(t) = lan_task {
                let _ = t.await;
            }
            let _ = std::fs::remove_file(&supervisor_socket_path);
            Ok(())
        });

        Ok(BrokerHandle {
            socket_path,
            lan_addr: bound_lan_addr,
            lan_pin_sha256,
            lan_token: lan_token_out,
            shutdown_tx,
            join_handle: Some(join_handle),
        })
    }
}

/// Starts the clearing house broker and runs until graceful shutdown (RPC `Shutdown`, idle timeout,
/// or `Ctrl-C`).
pub async fn run_broker_server(opts: BrokerServerOptions) -> Result<(), BrokerError> {
    let handle = start_broker_server(opts).await?;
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

async fn run_reap_cycle(state: &Arc<BrokerState>) {
    let now_ms = now_unix_ms();
    let (report, is_idle) = {
        let mut sched = state.scheduler.lock().await;
        let report = sched.reap_expired_local(now_ms);
        let snap = sched.status_snapshot(now_ms, state.endpoint_info());
        let idle = snap.total_active_leases == 0 && snap.total_queued_tickets == 0;
        (report, idle)
    };

    if !report.promoted.is_empty() || !report.reaped_leases.is_empty() {
        state.state_notify.notify_waiters();
    }

    // Invoke orphan virtual-display teardown hook outside the scheduler lock.
    if let Some(hook) = state.on_reap_display.as_ref() {
        for reaped in report.reaped_leases {
            if reaped.display_id.is_some() {
                hook(reaped).await;
            }
        }
    }

    if let Some(idle_secs) = state.idle_shutdown_secs {
        if is_idle {
            let last = state.last_activity_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last) >= idle_secs.saturating_mul(1_000) {
                let _ = state.shutdown_tx.send(true);
                state.state_notify.notify_waiters();
            }
        }
    }
}

async fn handle_rpc_stream<S>(
    stream: S,
    state: Arc<BrokerState>,
    required_auth_token: Option<String>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    // 1. For LAN TLS connections, enforce initial constant-time auth handshake line.
    if let Some(expected_token) = required_auth_token.as_deref() {
        let auth_line = match timeout(Duration::from_secs(5), read_json_line(&mut reader)).await {
            Ok(Ok(Some(line))) => line,
            _ => {
                let _ = write_json_line(
                    &mut write_half,
                    &BrokerResponse::Error {
                        code: "unauthorized".to_string(),
                        message: "missing auth handshake line".to_string(),
                    },
                )
                .await;
                return;
            }
        };
        let parsed = serde_json::from_str::<LanAuthHandshake>(&auth_line);
        let authorized = parsed
            .as_ref()
            .is_ok_and(|hs| verify_broker_token(&hs.auth_token, expected_token));
        if !authorized {
            let _ = write_json_line(
                &mut write_half,
                &BrokerResponse::Error {
                    code: "unauthorized".to_string(),
                    message: "invalid broker auth token".to_string(),
                },
            )
            .await;
            return;
        }
    }

    // 2. Process line-delimited BrokerRequest RPCs until EOF or protocol error.
    loop {
        let line = match read_json_line(&mut reader).await {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(err) => {
                let _ = write_json_line(
                    &mut write_half,
                    &BrokerResponse::Error {
                        code: "protocol_error".to_string(),
                        message: err.to_string(),
                    },
                )
                .await;
                break;
            }
        };
        if line.trim().is_empty() {
            continue;
        }

        state.touch_activity();
        let req = match serde_json::from_str::<BrokerRequest>(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = write_json_line(
                    &mut write_half,
                    &BrokerResponse::Error {
                        code: "invalid_request".to_string(),
                        message: format!("malformed request JSON: {e}"),
                    },
                )
                .await;
                continue;
            }
        };

        let is_shutdown = matches!(req, BrokerRequest::Shutdown);
        let resp = dispatch_broker_request(&state, req).await;
        if write_json_line(&mut write_half, &resp).await.is_err() {
            break;
        }
        if is_shutdown {
            let _ = state.shutdown_tx.send(true);
            state.state_notify.notify_waiters();
            break;
        }
    }
}

async fn dispatch_broker_request(state: &Arc<BrokerState>, req: BrokerRequest) -> BrokerResponse {
    match req {
        BrokerRequest::Ping => BrokerResponse::Pong {
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            uptime_ms: state.started_at.elapsed().as_millis() as u64,
            mode: state.mode.clone(),
        },
        BrokerRequest::Status { device_serial } => {
            let now_ms = now_unix_ms();
            let sched = state.scheduler.lock().await;
            BrokerResponse::Status(sched.status_snapshot_filtered(
                device_serial.as_deref(),
                now_ms,
                state.endpoint_info(),
            ))
        }
        BrokerRequest::Claim(claim_req) => {
            let now_ms = now_unix_ms();
            let mut sched = state.scheduler.lock().await;
            match sched.request_lease(claim_req, now_ms) {
                Ok(ClaimOutcome::Granted(lease)) => BrokerResponse::Claimed(lease),
                Ok(ClaimOutcome::Queued {
                    ticket_id,
                    position,
                    blocking_leases,
                }) => BrokerResponse::Queued {
                    ticket_id,
                    position,
                    blocking_leases,
                },
                Err(err) => clearinghouse_err_response(err),
            }
        }
        BrokerRequest::WaitTicket {
            ticket_id,
            timeout_ms,
        } => handle_wait_ticket(state, &ticket_id, timeout_ms).await,
        BrokerRequest::CancelTicket { ticket_id } => {
            let now_ms = now_unix_ms();
            let (cancelled, promoted_count) = {
                let mut sched = state.scheduler.lock().await;
                let (cancelled, promoted) = sched.cancel_ticket_at(&ticket_id, now_ms);
                (cancelled, promoted.len())
            };
            if promoted_count > 0 {
                state.state_notify.notify_waiters();
            }
            BrokerResponse::Cancelled { cancelled }
        }
        BrokerRequest::AttachDisplay {
            lease_id,
            display_id,
        } => {
            let mut sched = state.scheduler.lock().await;
            match sched.attach_display(&lease_id, display_id) {
                Ok(lease) => BrokerResponse::DisplayAttached(lease),
                Err(err) => clearinghouse_err_response(err),
            }
        }
        BrokerRequest::Heartbeat {
            lease_id,
            extend_ttl_secs,
        } => {
            let now_ms = now_unix_ms();
            let mut sched = state.scheduler.lock().await;
            match sched.heartbeat(&lease_id, extend_ttl_secs, now_ms) {
                Ok(lease) => BrokerResponse::HeartbeatAck(lease),
                Err(err) => clearinghouse_err_response(err),
            }
        }
        BrokerRequest::Release { lease_id } | BrokerRequest::ForceRelease { lease_id } => {
            let now_ms = now_unix_ms();
            let res = {
                let mut sched = state.scheduler.lock().await;
                sched.release(&lease_id, now_ms)
            };
            match res {
                Ok((lease, promoted)) => {
                    let promoted_count = promoted.len();
                    if promoted_count > 0 {
                        state.state_notify.notify_waiters();
                    }
                    BrokerResponse::Released {
                        lease,
                        promoted_count,
                    }
                }
                Err(err) => clearinghouse_err_response(err),
            }
        }
        BrokerRequest::LookupTab {
            tab_name,
            device_serial,
        } => {
            let now_ms = now_unix_ms();
            let sched = state.scheduler.lock().await;
            match sched.lookup_tab(&tab_name, device_serial.as_deref(), now_ms) {
                Ok(lease) => BrokerResponse::TabFound(lease),
                Err(err) => clearinghouse_err_response(err),
            }
        }
        BrokerRequest::ListTabs { device_serial } => {
            let now_ms = now_unix_ms();
            let sched = state.scheduler.lock().await;
            let tabs = sched.list_tabs(device_serial.as_deref(), now_ms);
            BrokerResponse::Tabs { tabs }
        }
        BrokerRequest::Shutdown => BrokerResponse::ShuttingDown,
    }
}

async fn handle_wait_ticket(
    state: &Arc<BrokerState>,
    ticket_id: &str,
    timeout_ms: u64,
) -> BrokerResponse {
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(timeout_ms.clamp(1, 60_000));
    let mut shutdown_rx = state.shutdown_tx.subscribe();

    loop {
        // 1. Arm Notify BEFORE acquiring scheduler mutex so no release/reap wakeup can be missed.
        let notified = state.state_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let poll_state = {
            let mut sched = state.scheduler.lock().await;
            sched.poll_ticket(ticket_id)
        };

        match poll_state {
            TicketPollState::Granted(lease) => return BrokerResponse::Claimed(lease),
            TicketPollState::NotFound => {
                return clearinghouse_err_response(ClearingHouseError::TicketNotFound {
                    ticket_id: ticket_id.to_string(),
                });
            }
            TicketPollState::Pending {
                position,
                blocking_leases,
            } => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return BrokerResponse::Queued {
                        ticket_id: ticket_id.to_string(),
                        position,
                        blocking_leases,
                    };
                }
                let remaining = deadline.saturating_duration_since(now);
                tokio::select! {
                    () = &mut notified => {
                        // Release/reap/cancel occurred; re-check immediately.
                    }
                    _ = tokio::time::sleep(remaining) => {
                        let mut sched = state.scheduler.lock().await;
                        return match sched.poll_ticket(ticket_id) {
                            TicketPollState::Granted(lease) => BrokerResponse::Claimed(lease),
                            TicketPollState::Pending {
                                position,
                                blocking_leases,
                            } => BrokerResponse::Queued {
                                ticket_id: ticket_id.to_string(),
                                position,
                                blocking_leases,
                            },
                            TicketPollState::NotFound => {
                                clearinghouse_err_response(ClearingHouseError::TicketNotFound {
                                    ticket_id: ticket_id.to_string(),
                                })
                            }
                        };
                    }
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            return BrokerResponse::ShuttingDown;
                        }
                    }
                }
            }
        }
    }
}

fn clearinghouse_err_response(err: ClearingHouseError) -> BrokerResponse {
    BrokerResponse::Error {
        code: err.error_code().to_string(),
        message: err.to_string(),
    }
}

#[cfg(unix)]
async fn check_and_clear_stale_socket(socket_path: &Path) -> Result<(), BrokerError> {
    if std::fs::symlink_metadata(socket_path).is_err() {
        return Ok(());
    }
    match timeout(Duration::from_millis(500), UnixStream::connect(socket_path)).await {
        Ok(Ok(_stream)) => Err(BrokerError::AlreadyRunning {
            socket_path: socket_path.to_path_buf(),
        }),
        Ok(Err(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            match std::fs::remove_file(socket_path) {
                Ok(()) => Ok(()),
                Err(rm_err) if rm_err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(rm_err) => Err(BrokerError::Io(rm_err)),
            }
        }
        Ok(Err(err)) => Err(BrokerError::Io(err)),
        Err(_) => Err(BrokerError::AlreadyRunning {
            socket_path: socket_path.to_path_buf(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Unified Client & Endpoint Parser
// ---------------------------------------------------------------------------

/// Parses a broker endpoint specification (`unix:///path`, `/path/to.sock`, or `tls://host:port`).
pub fn parse_broker_endpoint(
    spec: &str,
    token: Option<&str>,
    pin_sha256: Option<&str>,
) -> Result<BrokerEndpoint, BrokerError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(BrokerError::Config(
            "broker endpoint specification must not be empty".to_string(),
        ));
    }

    if let Some(path) = trimmed.strip_prefix("unix://") {
        let p = path.trim();
        if p.is_empty() {
            return Err(BrokerError::Config(
                "unix:// broker endpoint requires a non-empty socket path".to_string(),
            ));
        }
        return Ok(BrokerEndpoint::Unix(PathBuf::from(p)));
    }

    if let Some(rest) = trimmed.strip_prefix("tls://") {
        let addr = rest.trim().trim_end_matches('/');
        if addr.is_empty() || !addr.contains(':') {
            return Err(BrokerError::Config(format!(
                "tls:// broker endpoint must include host:port, got {spec:?}"
            )));
        }
        let tok = token
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrokerError::Config("tls:// broker endpoint requires an auth token".to_string())
            })?;
        let pin = pin_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BrokerError::Config(
                    "tls:// broker endpoint requires a pinned certificate SHA-256 fingerprint"
                        .to_string(),
                )
            })?;
        let normalized_pin = normalize_sha256_pin(pin)?;
        return Ok(BrokerEndpoint::LanTls {
            addr: addr.to_string(),
            token: tok.to_string(),
            pin_sha256: normalized_pin,
        });
    }

    if trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.ends_with(".sock")
    {
        return Ok(BrokerEndpoint::Unix(PathBuf::from(trimmed)));
    }

    Err(BrokerError::Config(format!(
        "unsupported broker endpoint {spec:?} (expected unix:///path, /path/to.sock, or tls://host:port)"
    )))
}

/// Async RPC client talking to either a local Unix socket broker or a pinned LAN TLS broker.
#[derive(Debug, Clone)]
pub struct ClearingHouseClient {
    endpoint: BrokerEndpoint,
    connect_timeout: Duration,
}

impl ClearingHouseClient {
    #[must_use]
    pub fn new(endpoint: BrokerEndpoint) -> Self {
        Self {
            endpoint,
            connect_timeout: Duration::from_millis(DEFAULT_BROKER_CONNECT_TIMEOUT_MS),
        }
    }

    #[must_use]
    pub const fn endpoint(&self) -> &BrokerEndpoint {
        &self.endpoint
    }

    pub async fn ping(&self) -> Result<BrokerPong, BrokerError> {
        match self
            .send_request(&BrokerRequest::Ping, Duration::from_secs(5))
            .await?
        {
            BrokerResponse::Pong {
                version,
                pid,
                uptime_ms,
                mode,
            } => Ok(BrokerPong {
                version,
                pid,
                uptime_ms,
                mode,
            }),
            other => Err(unexpected_response("Pong", &other)),
        }
    }

    pub async fn status(
        &self,
        device_serial: Option<&str>,
    ) -> Result<BrokerStatusSnapshot, BrokerError> {
        let req = BrokerRequest::Status {
            device_serial: device_serial.map(str::to_string),
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::Status(snap) => Ok(snap),
            other => Err(unexpected_response("Status", &other)),
        }
    }

    pub async fn claim(&self, req: ClaimRequest) -> Result<ClaimOutcome, BrokerError> {
        match self
            .send_request(&BrokerRequest::Claim(req), Duration::from_secs(5))
            .await?
        {
            BrokerResponse::Claimed(lease) => Ok(ClaimOutcome::Granted(lease)),
            BrokerResponse::Queued {
                ticket_id,
                position,
                blocking_leases,
            } => Ok(ClaimOutcome::Queued {
                ticket_id,
                position,
                blocking_leases,
            }),
            other => Err(unexpected_response("Claimed|Queued", &other)),
        }
    }

    pub async fn wait_ticket(
        &self,
        ticket_id: &str,
        timeout_ms: u64,
    ) -> Result<ClaimOutcome, BrokerError> {
        let clamped_ms = timeout_ms.clamp(1, 60_000);
        let read_timeout = Duration::from_millis(clamped_ms) + Duration::from_secs(5);
        let req = BrokerRequest::WaitTicket {
            ticket_id: ticket_id.to_string(),
            timeout_ms: clamped_ms,
        };
        match self.send_request(&req, read_timeout).await? {
            BrokerResponse::Claimed(lease) => Ok(ClaimOutcome::Granted(lease)),
            BrokerResponse::Queued {
                ticket_id,
                position,
                blocking_leases,
            } => Ok(ClaimOutcome::Queued {
                ticket_id,
                position,
                blocking_leases,
            }),
            other => Err(unexpected_response("Claimed|Queued", &other)),
        }
    }

    pub async fn cancel_ticket(&self, ticket_id: &str) -> Result<bool, BrokerError> {
        let req = BrokerRequest::CancelTicket {
            ticket_id: ticket_id.to_string(),
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::Cancelled { cancelled } => Ok(cancelled),
            other => Err(unexpected_response("Cancelled", &other)),
        }
    }

    pub async fn attach_display(
        &self,
        lease_id: &str,
        display_id: u32,
    ) -> Result<ActiveLease, BrokerError> {
        let req = BrokerRequest::AttachDisplay {
            lease_id: lease_id.to_string(),
            display_id,
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::DisplayAttached(lease) => Ok(lease),
            other => Err(unexpected_response("DisplayAttached", &other)),
        }
    }

    pub async fn heartbeat(
        &self,
        lease_id: &str,
        extend_ttl_secs: Option<u64>,
    ) -> Result<ActiveLease, BrokerError> {
        let req = BrokerRequest::Heartbeat {
            lease_id: lease_id.to_string(),
            extend_ttl_secs,
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::HeartbeatAck(lease) => Ok(lease),
            other => Err(unexpected_response("HeartbeatAck", &other)),
        }
    }

    pub async fn release(&self, lease_id: &str) -> Result<(ReleasedLease, usize), BrokerError> {
        let req = BrokerRequest::Release {
            lease_id: lease_id.to_string(),
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::Released {
                lease,
                promoted_count,
            } => Ok((lease, promoted_count)),
            other => Err(unexpected_response("Released", &other)),
        }
    }

    pub async fn force_release(
        &self,
        lease_id: &str,
    ) -> Result<(ReleasedLease, usize), BrokerError> {
        let req = BrokerRequest::ForceRelease {
            lease_id: lease_id.to_string(),
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::Released {
                lease,
                promoted_count,
            } => Ok((lease, promoted_count)),
            other => Err(unexpected_response("Released", &other)),
        }
    }

    pub async fn lookup_tab(
        &self,
        tab_name: &str,
        device_serial: Option<&str>,
    ) -> Result<ActiveLease, BrokerError> {
        let req = BrokerRequest::LookupTab {
            tab_name: tab_name.to_string(),
            device_serial: device_serial.map(str::to_string),
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::TabFound(lease) => Ok(lease),
            other => Err(unexpected_response("TabFound", &other)),
        }
    }

    pub async fn list_tabs(
        &self,
        device_serial: Option<&str>,
    ) -> Result<Vec<ActiveLease>, BrokerError> {
        let req = BrokerRequest::ListTabs {
            device_serial: device_serial.map(str::to_string),
        };
        match self.send_request(&req, Duration::from_secs(5)).await? {
            BrokerResponse::Tabs { tabs } => Ok(tabs),
            other => Err(unexpected_response("Tabs", &other)),
        }
    }

    pub async fn shutdown(&self) -> Result<(), BrokerError> {
        match self
            .send_request(&BrokerRequest::Shutdown, Duration::from_secs(5))
            .await?
        {
            BrokerResponse::ShuttingDown => Ok(()),
            other => Err(unexpected_response("ShuttingDown", &other)),
        }
    }

    /// Claims a slot and, if queued, waits in bounded chunks (invoking `on_queued` with queue
    /// position and blocking leases) until granted or `total_wait_timeout` expires (cancelling
    /// the ticket on timeout).
    pub async fn claim_and_wait<F>(
        &self,
        req: ClaimRequest,
        total_wait_timeout: Duration,
        mut on_queued: F,
    ) -> Result<ActiveLease, BrokerError>
    where
        F: FnMut(usize, &[ActiveLease]),
    {
        let start = Instant::now();
        let (ticket_id, initial_pos, initial_blockers) = match self.claim(req).await? {
            ClaimOutcome::Granted(lease) => return Ok(lease),
            ClaimOutcome::Queued {
                ticket_id,
                position,
                blocking_leases,
            } => (ticket_id, position, blocking_leases),
        };

        on_queued(initial_pos, &initial_blockers);

        let deadline = start + total_wait_timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                let _ = self.cancel_ticket(&ticket_id).await;
                return Err(BrokerError::WaitTimeout {
                    ticket_id,
                    waited_ms: start.elapsed().as_millis() as u64,
                });
            }

            let remaining = deadline.saturating_duration_since(now);
            let chunk_ms = remaining
                .min(Duration::from_millis(DEFAULT_WAIT_CHUNK_MS))
                .as_millis()
                .clamp(1, DEFAULT_WAIT_CHUNK_MS as u128) as u64;

            match self.wait_ticket(&ticket_id, chunk_ms).await? {
                ClaimOutcome::Granted(lease) => return Ok(lease),
                ClaimOutcome::Queued {
                    position,
                    blocking_leases,
                    ..
                } => {
                    on_queued(position, &blocking_leases);
                }
            }
        }
    }

    async fn send_request(
        &self,
        req: &BrokerRequest,
        read_timeout: Duration,
    ) -> Result<BrokerResponse, BrokerError> {
        match &self.endpoint {
            BrokerEndpoint::Unix(path) => {
                #[cfg(not(unix))]
                {
                    let _ = (path, req, read_timeout);
                    return Err(BrokerError::Config(
                        "Unix socket client is only supported on Unix platforms".to_string(),
                    ));
                }
                #[cfg(unix)]
                {
                    let stream = timeout(self.connect_timeout, UnixStream::connect(path))
                        .await
                        .map_err(|_| {
                            BrokerError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!("timed out connecting to {}", path.display()),
                            ))
                        })??;
                    exchange_rpc(stream, None, req, read_timeout).await
                }
            }
            BrokerEndpoint::LanTls {
                addr,
                token,
                pin_sha256,
            } => {
                let tcp = timeout(self.connect_timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| {
                        BrokerError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("timed out connecting to {addr}"),
                        ))
                    })??;
                let connector = build_pinned_tls_connector(pin_sha256)?;
                let server_name = ServerName::try_from("papz-mobile-broker".to_string())
                    .map_err(|e| BrokerError::Tls(e.to_string()))?;
                let tls_stream = timeout(self.connect_timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| BrokerError::Tls(format!("TLS handshake timed out for {addr}")))?
                    .map_err(|e| BrokerError::Tls(format!("TLS handshake failed for {addr}: {e}")))?;

                exchange_rpc(tls_stream, Some(token.as_str()), req, read_timeout).await
            }
        }
    }
}

async fn exchange_rpc<S>(
    stream: S,
    auth_token: Option<&str>,
    req: &BrokerRequest,
    read_timeout: Duration,
) -> Result<BrokerResponse, BrokerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);

    if let Some(tok) = auth_token {
        let hs = LanAuthHandshake {
            auth_token: tok.to_string(),
        };
        write_json_line(&mut write_half, &hs).await?;
    }
    write_json_line(&mut write_half, req).await?;

    let raw_line = timeout(read_timeout, read_json_line(&mut reader))
        .await
        .map_err(|_| {
            BrokerError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out waiting for broker response",
            ))
        })??
        .ok_or_else(|| {
            BrokerError::Protocol("broker closed connection without sending a response".to_string())
        })?;

    let resp: BrokerResponse = serde_json::from_str(&raw_line)
        .map_err(|e| BrokerError::Protocol(format!("malformed broker response JSON: {e}")))?;

    if let BrokerResponse::Error { code, message } = resp {
        return Err(map_remote_error(code, message));
    }
    Ok(resp)
}

fn map_remote_error(code: String, message: String) -> BrokerError {
    if code == "unauthorized" {
        BrokerError::Unauthorized(message)
    } else {
        BrokerError::Remote { code, message }
    }
}

fn unexpected_response(expected: &str, got: &BrokerResponse) -> BrokerError {
    BrokerError::Protocol(format!("expected {expected} response, got {got:?}"))
}

/// Ensures a local Unix clearing house broker is reachable at `socket_path`.
///
/// If unreachable, spawns `exe_path ch daemon --socket <socket_path> --idle-shutdown-secs 600`
/// detached (`stdin`/`stdout`/`stderr` redirected to null) and polls `Ping` for up to 3 seconds.
/// Returns `Ok(true)` if freshly spawned, or `Ok(false)` if already running.
pub async fn ensure_local_broker_running(
    socket_path: &Path,
    exe_path: &Path,
) -> Result<bool, BrokerError> {
    let client = ClearingHouseClient::new(BrokerEndpoint::Unix(socket_path.to_path_buf()));
    if client.ping().await.is_ok() {
        return Ok(false);
    }

    let mut cmd = Command::new(exe_path);
    cmd.args(["ch", "daemon", "--socket"])
        .arg(socket_path)
        .args(["--idle-shutdown-secs", "600"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Detach into its own process group so the broker daemon survives parent subshell exit.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.spawn()
        .map_err(|e| BrokerError::Spawn(format!("failed to spawn {}: {e}", exe_path.display())))?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if client.ping().await.is_ok() {
            return Ok(true);
        }
    }

    Err(BrokerError::Spawn(format!(
        "spawned broker daemon did not respond on {} within 3s",
        socket_path.display()
    )))
}

// ---------------------------------------------------------------------------
// RAII Lease Guard (Background Heartbeat + Drop Release)
// ---------------------------------------------------------------------------

/// Computes the background heartbeat interval for a lease TTL (`(ttl_secs / 3).clamp(5, 30)`).
#[must_use]
pub const fn heartbeat_interval_secs(ttl_secs: u64) -> u64 {
    let third = ttl_secs / 3;
    if third < 5 {
        5
    } else if third > 30 {
        30
    } else {
        third
    }
}

/// RAII guard for an active clearing house lease.
///
/// Spawns a background heartbeat task ticking every `(ttl_secs / 3).clamp(5, 30)` seconds and
/// ensures best-effort release on drop if [`Self::release`] was not explicitly called.
#[derive(Debug)]
pub struct ClearingHouseLeaseGuard {
    client: ClearingHouseClient,
    lease: ActiveLease,
    heartbeat_task: Option<JoinHandle<()>>,
    released: bool,
}

impl ClearingHouseLeaseGuard {
    /// Wraps an already-granted [`ActiveLease`] and starts its background heartbeat loop.
    #[must_use]
    pub fn new(client: ClearingHouseClient, lease: ActiveLease) -> Self {
        let interval = Duration::from_secs(heartbeat_interval_secs(lease.ttl_secs));
        Self::with_heartbeat_interval(client, lease, interval)
    }

    /// Wraps an active lease with an explicit heartbeat tick interval.
    #[must_use]
    pub fn with_heartbeat_interval(
        client: ClearingHouseClient,
        lease: ActiveLease,
        interval: Duration,
    ) -> Self {
        let hb_client = client.clone();
        let lease_id = lease.lease_id.clone();
        let ttl_secs = lease.ttl_secs;
        let tick_interval = interval.max(Duration::from_millis(20));
        let heartbeat_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate t=0 tick; lease was just acquired.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                match hb_client.heartbeat(&lease_id, Some(ttl_secs)).await {
                    Ok(_) => {}
                    Err(BrokerError::Remote { ref code, .. })
                        if code == "lease_not_found" || code == "lease_expired" =>
                    {
                        break;
                    }
                    Err(_) => {
                        // Transient network glitch; retry on next tick.
                    }
                }
            }
        });

        Self {
            client,
            lease,
            heartbeat_task: Some(heartbeat_task),
            released: false,
        }
    }

    /// Convenience helper that claims (waiting if queued) and wraps the granted lease in a guard.
    pub async fn acquire<F>(
        client: ClearingHouseClient,
        req: ClaimRequest,
        total_wait_timeout: Duration,
        on_queued: F,
    ) -> Result<Self, BrokerError>
    where
        F: FnMut(usize, &[ActiveLease]),
    {
        let lease = client
            .claim_and_wait(req, total_wait_timeout, on_queued)
            .await?;
        Ok(Self::new(client, lease))
    }

    #[must_use]
    pub const fn lease(&self) -> &ActiveLease {
        &self.lease
    }

    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease.lease_id
    }

    #[must_use]
    pub fn tab_name(&self) -> Option<&str> {
        self.lease.tab_name.as_deref()
    }

    #[must_use]
    pub const fn is_keep_alive(&self) -> bool {
        self.lease.keep_alive
    }

    /// Attaches a created virtual display ID to the active lease on the broker and updates
    /// the local lease copy.
    pub async fn attach_display(&mut self, display_id: u32) -> Result<ActiveLease, BrokerError> {
        let updated = self
            .client
            .attach_display(&self.lease.lease_id, display_id)
            .await?;
        self.lease = updated.clone();
        Ok(updated)
    }

    /// Immediately sends a heartbeat to the broker and updates the local lease copy.
    pub async fn heartbeat_now(
        &mut self,
        extend_ttl_secs: Option<u64>,
    ) -> Result<ActiveLease, BrokerError> {
        let updated = self
            .client
            .heartbeat(&self.lease.lease_id, extend_ttl_secs)
            .await?;
        self.lease = updated.clone();
        Ok(updated)
    }

    /// Detaches this guard without releasing the lease on the broker.
    ///
    /// Stops the background heartbeat task and disarms the `Drop` release so callers like
    /// `ch tab open` can intentionally leave a warm `keep_alive` lease active after exiting.
    #[must_use]
    pub fn detach(mut self) -> ActiveLease {
        self.released = true;
        if let Some(task) = self.heartbeat_task.take() {
            task.abort();
        }
        self.lease.clone()
    }

    /// Stops the heartbeat task and explicitly releases the lease on the broker.
    pub async fn release(mut self) -> Result<(ReleasedLease, usize), BrokerError> {
        self.released = true;
        if let Some(task) = self.heartbeat_task.take() {
            task.abort();
        }
        self.client.release(&self.lease.lease_id).await
    }
}

impl Drop for ClearingHouseLeaseGuard {
    fn drop(&mut self) {
        if let Some(task) = self.heartbeat_task.take() {
            task.abort();
        }
        if !self.released {
            self.released = true;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let client = self.client.clone();
                let lease_id = self.lease.lease_id.clone();
                handle.spawn(async move {
                    let _ = client.release(&lease_id).await;
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded NDJSON Framing Helpers
// ---------------------------------------------------------------------------

async fn read_json_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> Result<Option<String>, BrokerError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            if buf.len().saturating_add(chunk.len()) > MAX_WIRE_LINE_BYTES {
                return Err(BrokerError::Protocol(format!(
                    "wire line exceeded {MAX_WIRE_LINE_BYTES} byte limit"
                )));
            }
            buf.extend_from_slice(chunk);
            reader.consume(nl_pos + 1);
            break;
        }

        if buf.len().saturating_add(available.len()) > MAX_WIRE_LINE_BYTES {
            return Err(BrokerError::Protocol(format!(
                "wire line exceeded {MAX_WIRE_LINE_BYTES} byte limit"
            )));
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }

    if buf.last() == Some(&b'\r') {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| BrokerError::Protocol(format!("wire line is not valid UTF-8: {e}")))
}

async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), BrokerError> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| BrokerError::Protocol(format!("failed to serialize wire JSON: {e}")))?;
    if bytes.len().saturating_add(1) > MAX_WIRE_LINE_BYTES {
        return Err(BrokerError::Protocol(format!(
            "outgoing wire line exceeded {MAX_WIRE_LINE_BYTES} byte limit"
        )));
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Filesystem Permission Helpers
// ---------------------------------------------------------------------------

fn ensure_private_parent_dir(path: &Path) -> Result<(), BrokerError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        set_unix_mode(parent, 0o700)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) -> Result<(), BrokerError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust ASN.1 DER & PEM/Base64 Codec (zero extra deps)
// ---------------------------------------------------------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_concat(tag: u8, items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(tag, &body)
}

fn der_sequence(items: &[&[u8]]) -> Vec<u8> {
    der_concat(0x30, items)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    der_concat(0x31, items)
}

fn der_oid(encoded_oid: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded_oid)
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0C, s.as_bytes())
}

fn der_octet_string(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_bit_string(unused_bits: u8, content: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + content.len());
    body.push(unused_bits);
    body.extend_from_slice(content);
    der_tlv(0x03, &body)
}

fn der_explicit(tag_num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xA0 | (tag_num & 0x1F), inner)
}

fn der_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_bytes);
    let octets = der_octet_string(value_der);
    if critical {
        let crit = [0x01u8, 0x01, 0xFF];
        der_sequence(&[&oid, &crit, &octets])
    } else {
        der_sequence(&[&oid, &octets])
    }
}

fn der_x509_time(unix_secs: u64) -> Vec<u8> {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's Gregorian civil-from-days conversion (exact for all proleptic dates).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    if (1950..=2049).contains(&year) {
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            year, month, day, hour, minute, second
        );
        der_tlv(0x18, s.as_bytes())
    }
}

const B64_STD_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_STD_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_STD_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_STD_TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_STD_TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode_alphabet(input: &str, url_safe: bool) -> Result<Vec<u8>, BrokerError> {
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;

    for &b in &cleaned {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' if !url_safe => 62,
            b'/' if !url_safe => 63,
            b'-' if url_safe => 62,
            b'_' if url_safe => 63,
            _ => {
                return Err(BrokerError::Tls(format!(
                    "invalid base64 byte 0x{b:02x}"
                )));
            }
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn base64url_decode_nopad(input: &str) -> Result<Vec<u8>, BrokerError> {
    base64_decode_alphabet(input, true)
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64_encode_standard(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 48);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn pem_decode(pem: &str, expected_label: &str) -> Result<Vec<u8>, BrokerError> {
    let begin_marker = format!("-----BEGIN {expected_label}-----");
    let end_marker = format!("-----END {expected_label}-----");
    let start = pem
        .find(&begin_marker)
        .ok_or_else(|| BrokerError::Tls(format!("missing PEM header {begin_marker}")))?
        + begin_marker.len();
    let rest = &pem[start..];
    let end = rest
        .find(&end_marker)
        .ok_or_else(|| BrokerError::Tls(format!("missing PEM footer {end_marker}")))?;
    base64_decode_alphabet(&rest[..end], false)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{QueuePriority, ReapReason, SlotMode};
    use std::sync::atomic::AtomicUsize;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "papz-ch-{tag}-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn make_claim(serial: &str, mode: SlotMode, agent: &str) -> ClaimRequest {
        ClaimRequest {
            device_serial: serial.to_string(),
            mode,
            priority: QueuePriority::Normal,
            agent_id: agent.to_string(),
            label: "test".to_string(),
            pid: Some(std::process::id()),
            host: DEFAULT_LOCAL_HOST.to_string(),
            ttl_secs: Some(60),
            display_id: None,
            tab_name: None,
            keep_alive: false,
        }
    }

    #[test]
    fn parse_broker_endpoint_handles_unix_and_tls() {
        let u1 = parse_broker_endpoint("unix:///tmp/test.sock", None, None).expect("unix uri");
        assert_eq!(u1, BrokerEndpoint::Unix(PathBuf::from("/tmp/test.sock")));

        let u2 = parse_broker_endpoint("/tmp/plain.sock", None, None).expect("unix path");
        assert_eq!(u2, BrokerEndpoint::Unix(PathBuf::from("/tmp/plain.sock")));

        let pin = "a".repeat(64);
        let tls = parse_broker_endpoint("tls://127.0.0.1:9443", Some("secret-tok"), Some(&pin))
            .expect("tls uri");
        assert_eq!(
            tls,
            BrokerEndpoint::LanTls {
                addr: "127.0.0.1:9443".to_string(),
                token: "secret-tok".to_string(),
                pin_sha256: pin,
            }
        );

        // Missing token or pin must fail closed.
        assert!(parse_broker_endpoint("tls://127.0.0.1:9443", None, Some(&"b".repeat(64))).is_err());
        assert!(parse_broker_endpoint("tls://127.0.0.1:9443", Some("tok"), None).is_err());
        assert!(parse_broker_endpoint("tls://127.0.0.1:9443", Some("tok"), Some("short")).is_err());
    }

    #[test]
    fn heartbeat_interval_clamps_correctly() {
        assert_eq!(heartbeat_interval_secs(3), 5);
        assert_eq!(heartbeat_interval_secs(15), 5);
        assert_eq!(heartbeat_interval_secs(60), 20);
        assert_eq!(heartbeat_interval_secs(120), 30);
        assert_eq!(heartbeat_interval_secs(600), 30);
    }

    #[test]
    fn load_or_generate_tls_and_token_roundtrip() {
        let dir = temp_test_dir("tls-gen");
        let cert_path = dir.join("broker.crt.pem");
        let key_path = dir.join("broker.key.pem");
        let tok_path = dir.join("broker.token");

        let id1 = load_or_generate_broker_tls(&cert_path, &key_path).expect("generate tls");
        assert_eq!(id1.pin_sha256.len(), 64);
        assert!(cert_path.exists());
        assert!(key_path.exists());

        // Reloading existing PEM files must return identical DER and fingerprint.
        let id2 = load_or_generate_broker_tls(&cert_path, &key_path).expect("reload tls");
        assert_eq!(id1.cert_der, id2.cert_der);
        assert_eq!(id1.key_der, id2.key_der);
        assert_eq!(id1.pin_sha256, id2.pin_sha256);

        let t1 = load_or_generate_broker_token(&tok_path).expect("generate token");
        let t2 = load_or_generate_broker_token(&tok_path).expect("reload token");
        assert_eq!(t1, t2);
        assert!(t1.len() >= 32);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_unix_broker_parallel_vd_queue_and_exclusive_promotion() {
        let dir = temp_test_dir("unix-sched");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 100,
            ..Default::default()
        })
        .await
        .expect("start unix broker");

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        let pong = client.ping().await.expect("ping");
        assert_eq!(pong.mode, "unix");
        assert_eq!(pong.pid, std::process::id());

        // 1. Two distinct-package VirtualDisplay claims succeed immediately in parallel.
        let lease_a = match client
            .claim(make_claim(
                "emu-5554",
                SlotMode::VirtualDisplay {
                    package: "com.example.alpha".to_string(),
                },
                "agent-a",
            ))
            .await
            .expect("claim alpha")
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected immediate grant for alpha, got {other:?}"),
        };

        let lease_b = match client
            .claim(make_claim(
                "emu-5554",
                SlotMode::VirtualDisplay {
                    package: "com.example.beta".to_string(),
                },
                "agent-b",
            ))
            .await
            .expect("claim beta")
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected immediate grant for beta, got {other:?}"),
        };

        // 2. Same-package 3rd claim queues behind alpha and promotes immediately on alpha release.
        let queued_alpha2 = match client
            .claim(make_claim(
                "emu-5554",
                SlotMode::VirtualDisplay {
                    package: "com.example.alpha".to_string(),
                },
                "agent-a2",
            ))
            .await
            .expect("claim alpha2")
        {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected queued for duplicate alpha, got {other:?}"),
        };

        let waiter_client = client.clone();
        let wait_alpha2 = tokio::spawn(async move {
            waiter_client
                .wait_ticket(&queued_alpha2, 5_000)
                .await
                .expect("wait alpha2")
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let (_rel_a, promoted) = client.release(&lease_a.lease_id).await.expect("release a");
        assert_eq!(promoted, 1);

        let lease_a2 = match wait_alpha2.await.expect("join wait_alpha2") {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected promoted lease for alpha2, got {other:?}"),
        };
        assert_eq!(lease_a2.agent_id, "agent-a2");

        // 3. ExclusiveDevice queues behind active virtual displays (alpha2 + beta) and promotes
        //    only once BOTH release.
        let excl_client = client.clone();
        let queued_seen = Arc::new(AtomicUsize::new(0));
        let queued_seen_cb = Arc::clone(&queued_seen);
        let excl_task = tokio::spawn(async move {
            excl_client
                .claim_and_wait(
                    make_claim("emu-5554", SlotMode::ExclusiveDevice, "agent-excl"),
                    Duration::from_secs(5),
                    move |_pos, blockers| {
                        if !blockers.is_empty() {
                            queued_seen_cb.fetch_add(1, Ordering::SeqCst);
                        }
                    },
                )
                .await
                .expect("claim_and_wait exclusive")
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(queued_seen.load(Ordering::SeqCst) >= 1);

        // Release beta first: alpha2 is still active so exclusive must NOT promote yet.
        let (_, promoted_after_b) = client.release(&lease_b.lease_id).await.expect("release b");
        assert_eq!(promoted_after_b, 0);

        // Release alpha2: exclusive promotes immediately.
        let (_, promoted_after_a2) = client
            .release(&lease_a2.lease_id)
            .await
            .expect("release a2");
        assert_eq!(promoted_after_a2, 1);

        let excl_lease = excl_task.await.expect("join excl");
        assert_eq!(excl_lease.mode, SlotMode::ExclusiveDevice);
        assert_eq!(excl_lease.agent_id, "agent-excl");

        handle.shutdown().await.expect("shutdown");
        assert!(!sock.exists(), "socket file should be removed on shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn reaper_invokes_on_reap_display_and_promotes_waiter() {
        let dir = temp_test_dir("reap-hook");
        let sock = dir.join("broker.sock");
        let reaped_events: Arc<Mutex<Vec<ReapedLease>>> = Arc::new(Mutex::new(Vec::new()));
        let hook_events = Arc::clone(&reaped_events);

        let hook: ReapDisplayHook = Arc::new(move |reaped: ReapedLease| {
            let sink = Arc::clone(&hook_events);
            Box::pin(async move {
                sink.lock().await.push(reaped);
            })
        });

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 60,
            on_reap_display: Some(hook),
            ..Default::default()
        })
        .await
        .expect("start broker");

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));

        // Claim with a non-existent PID on local_host so reaper evicts it as DeadPid.
        let mut dead_req = make_claim(
            "emu-reap",
            SlotMode::VirtualDisplay {
                package: "com.example.crash".to_string(),
            },
            "crashed-agent",
        );
        dead_req.pid = Some(999_999_999);
        dead_req.display_id = Some(42);

        let dead_lease = match client.claim(dead_req).await.expect("claim dead") {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected granted dead lease, got {other:?}"),
        };
        assert_eq!(dead_lease.display_id, Some(42));

        // Immediately queue a second agent for the same package.
        let waiter_client = client.clone();
        let wait_task = tokio::spawn(async move {
            waiter_client
                .claim_and_wait(
                    make_claim(
                        "emu-reap",
                        SlotMode::VirtualDisplay {
                            package: "com.example.crash".to_string(),
                        },
                        "next-agent",
                    ),
                    Duration::from_secs(3),
                    |_, _| {},
                )
                .await
                .expect("waiter should promote after reap")
        });

        let promoted = wait_task.await.expect("join waiter");
        assert_eq!(promoted.agent_id, "next-agent");

        // Confirm on_reap_display received the orphaned display_id=42.
        let recorded = reaped_events.lock().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].lease_id, dead_lease.lease_id);
        assert_eq!(recorded[0].display_id, Some(42));
        assert_eq!(recorded[0].reason, ReapReason::DeadPid);
        drop(recorded);

        handle.shutdown().await.expect("shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn attach_display_heartbeat_force_release_and_rpc_shutdown() {
        let dir = temp_test_dir("rpc-ops");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start broker");

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        let lease = match client
            .claim(make_claim(
                "emu-ops",
                SlotMode::VirtualDisplay {
                    package: "com.example.ops".to_string(),
                },
                "agent-ops",
            ))
            .await
            .expect("claim")
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected grant, got {other:?}"),
        };

        let attached = client
            .attach_display(&lease.lease_id, 7)
            .await
            .expect("attach_display");
        assert_eq!(attached.display_id, Some(7));

        let hb = client
            .heartbeat(&lease.lease_id, Some(180))
            .await
            .expect("heartbeat");
        assert_eq!(hb.ttl_secs, 180);
        assert!(hb.expires_at_ms >= lease.expires_at_ms);

        let snap = client.status(Some("emu-ops")).await.expect("status");
        assert_eq!(snap.total_active_leases, 1);
        assert_eq!(snap.devices[0].active_leases[0].display_id, Some(7));

        let (forced, _) = client
            .force_release(&lease.lease_id)
            .await
            .expect("force_release");
        assert_eq!(forced.display_id, Some(7));

        let snap_after = client.status(None).await.expect("status after");
        assert_eq!(snap_after.total_active_leases, 0);

        client.shutdown().await.expect("rpc shutdown");
        handle.wait().await.expect("wait shutdown");
        assert!(!sock.exists(), "socket file must be unlinked after RPC shutdown");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lan_tls_broker_pinning_auth_and_cidr_enforcement() {
        let dir = temp_test_dir("lan-tls");
        let sock = dir.join("broker.sock");
        let cert_path = dir.join("broker.crt.pem");
        let key_path = dir.join("broker.key.pem");
        let token = "test-lan-token-0123456789abcdef";

        // 1. Start LAN TLS broker allowing loopback 127.0.0.1/32.
        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            lan_listen_addr: Some("127.0.0.1:0".parse().expect("addr")),
            lan_allowed_cidrs: vec!["127.0.0.1/32".to_string()],
            lan_token: Some(token.to_string()),
            lan_tls_cert_path: Some(cert_path.clone()),
            lan_tls_key_path: Some(key_path.clone()),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start lan tls broker");

        let lan_addr = handle.lan_addr.expect("bound lan addr");
        let pin = handle.lan_pin_sha256.clone().expect("tls pin");
        assert_eq!(pin.len(), 64);

        // 2. Valid pin + valid token succeeds.
        let good_client = ClearingHouseClient::new(BrokerEndpoint::LanTls {
            addr: lan_addr.to_string(),
            token: token.to_string(),
            pin_sha256: pin.clone(),
        });
        let pong = good_client.ping().await.expect("lan tls ping");
        assert_eq!(pong.mode, "unix+lan_tls");

        // 3. Wrong pin fails TLS certificate verification.
        let wrong_pin = if let Some(rest) = pin.strip_prefix('0') {
            format!("1{rest}")
        } else {
            format!("0{}", &pin[1..])
        };
        let bad_pin_client = ClearingHouseClient::new(BrokerEndpoint::LanTls {
            addr: lan_addr.to_string(),
            token: token.to_string(),
            pin_sha256: wrong_pin,
        });
        let pin_err = bad_pin_client.ping().await.expect_err("wrong pin must fail");
        assert!(
            matches!(pin_err, BrokerError::Tls(_)),
            "expected TLS error on wrong pin, got {pin_err:?}"
        );

        // 4. Right pin + wrong token fails with Unauthorized.
        let bad_tok_client = ClearingHouseClient::new(BrokerEndpoint::LanTls {
            addr: lan_addr.to_string(),
            token: "wrong-token-value".to_string(),
            pin_sha256: pin.clone(),
        });
        let auth_err = bad_tok_client
            .ping()
            .await
            .expect_err("wrong token must fail");
        assert!(
            matches!(auth_err, BrokerError::Unauthorized(_)),
            "expected Unauthorized error, got {auth_err:?}"
        );

        handle.shutdown().await.expect("shutdown lan broker");

        // 5. Disallowed CIDR (RFC 5737 TEST-NET-3 203.0.113.0/24 only) rejects 127.0.0.1 BEFORE TLS handshake.
        let sock2 = dir.join("broker2.sock");
        let handle2 = start_broker_server(BrokerServerOptions {
            socket_path: sock2.clone(),
            lan_listen_addr: Some("127.0.0.1:0".parse().expect("addr")),
            lan_allowed_cidrs: vec!["203.0.113.0/24".to_string()],
            lan_token: Some(token.to_string()),
            lan_tls_cert_path: Some(cert_path),
            lan_tls_key_path: Some(key_path),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start cidr-restricted broker");

        let blocked_addr = handle2.lan_addr.expect("bound addr 2");
        let blocked_client = ClearingHouseClient::new(BrokerEndpoint::LanTls {
            addr: blocked_addr.to_string(),
            token: token.to_string(),
            pin_sha256: pin,
        });
        let cidr_err = blocked_client
            .ping()
            .await
            .expect_err("disallowed CIDR must be rejected");
        assert!(
            matches!(cidr_err, BrokerError::Tls(_) | BrokerError::Io(_)),
            "expected connection drop / TLS EOF before handshake, got {cidr_err:?}"
        );

        handle2.shutdown().await.expect("shutdown cidr broker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lease_guard_heartbeats_attaches_and_releases_cleanly() {
        let dir = temp_test_dir("guard");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start broker");

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        let lease = match client
            .claim(make_claim(
                "emu-guard",
                SlotMode::VirtualDisplay {
                    package: "com.example.guard".to_string(),
                },
                "guard-agent",
            ))
            .await
            .expect("claim")
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected grant, got {other:?}"),
        };
        let initial_hb_ms = lease.last_heartbeat_ms;

        let mut guard = ClearingHouseLeaseGuard::with_heartbeat_interval(
            client.clone(),
            lease,
            Duration::from_millis(60),
        );
        guard.attach_display(11).await.expect("attach display");
        assert_eq!(guard.lease().display_id, Some(11));

        // Wait for at least one automatic background heartbeat tick.
        tokio::time::sleep(Duration::from_millis(160)).await;
        let snap = client.status(Some("emu-guard")).await.expect("status");
        assert_eq!(snap.total_active_leases, 1);
        assert!(
            snap.devices[0].active_leases[0].last_heartbeat_ms > initial_hb_ms,
            "background heartbeat should advance last_heartbeat_ms"
        );

        // Explicit release frees the slot immediately.
        let (released, _) = guard.release().await.expect("release guard");
        assert_eq!(released.display_id, Some(11));
        let snap_after = client.status(Some("emu-guard")).await.expect("status after");
        assert_eq!(snap_after.total_active_leases, 0);

        // Drop-based best-effort release also frees the slot.
        let lease2 = match client
            .claim(make_claim(
                "emu-guard",
                SlotMode::ReadOnlyShared,
                "drop-agent",
            ))
            .await
            .expect("claim2")
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected grant2, got {other:?}"),
        };
        let guard2 = ClearingHouseLeaseGuard::new(client.clone(), lease2);
        drop(guard2);

        tokio::time::sleep(Duration::from_millis(100)).await;
        let snap_drop = client.status(Some("emu-guard")).await.expect("status drop");
        assert_eq!(snap_drop.total_active_leases, 0);

        handle.shutdown().await.expect("shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stale_socket_is_cleared_but_live_broker_is_not_clobbered() {
        let dir = temp_test_dir("stale-sock");
        let sock = dir.join("broker.sock");

        // Create and immediately drop a UnixListener so the socket file remains stale on disk.
        {
            let _stale = UnixListener::bind(&sock).expect("bind stale socket");
        }
        assert!(sock.exists());

        // Starting a real broker must clear the stale socket and succeed.
        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start broker over stale socket");

        // Attempting to start a second broker on the same live socket must fail with AlreadyRunning.
        let err = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect_err("second broker must not clobber live socket");
        assert!(
            matches!(err, BrokerError::AlreadyRunning { .. }),
            "expected AlreadyRunning, got {err:?}"
        );

        // Original broker must still respond cleanly to ping.
        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        assert_eq!(client.ping().await.expect("ping live broker").mode, "unix");

        handle.shutdown().await.expect("shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn wire_framing_rejects_oversized_line_fail_closed() {
        let huge = vec![b'a'; MAX_WIRE_LINE_BYTES + 128];
        let mut reader = BufReader::new(huge.as_slice());
        let err = read_json_line(&mut reader)
            .await
            .expect_err("oversized frame must fail closed");
        assert!(
            matches!(err, BrokerError::Protocol(_)),
            "expected Protocol error, got {err:?}"
        );
    }

    #[tokio::test]
    async fn claim_and_wait_timeout_cancels_queued_ticket() {
        let dir = temp_test_dir("wait-timeout");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 200,
            ..Default::default()
        })
        .await
        .expect("start broker");

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
        let held = match client
            .claim(make_claim("emu-to", SlotMode::ExclusiveDevice, "holder"))
            .await
            .expect("claim holder")
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected grant, got {other:?}"),
        };

        let err = client
            .claim_and_wait(
                make_claim("emu-to", SlotMode::ExclusiveDevice, "waiter"),
                Duration::from_millis(120),
                |_, _| {},
            )
            .await
            .expect_err("wait should time out while exclusive lease is held");
        assert!(matches!(err, BrokerError::WaitTimeout { .. }));

        // Confirm the timed-out ticket was cancelled on the broker.
        let snap = client.status(Some("emu-to")).await.expect("status");
        assert_eq!(snap.total_active_leases, 1);
        assert_eq!(snap.total_queued_tickets, 0);

        let _ = client.release(&held.lease_id).await.expect("release");
        handle.shutdown().await.expect("shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn named_tabs_detach_lookup_list_conflict_and_keep_alive_reap() {
        let dir = temp_test_dir("warm-tabs");
        let sock = dir.join("broker.sock");
        let reaped_events: Arc<Mutex<Vec<ReapedLease>>> = Arc::new(Mutex::new(Vec::new()));
        let hook_events = Arc::clone(&reaped_events);

        let hook: ReapDisplayHook = Arc::new(move |reaped: ReapedLease| {
            let sink = Arc::clone(&hook_events);
            Box::pin(async move {
                sink.lock().await.push(reaped);
            })
        });

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            reap_interval_ms: 60,
            on_reap_display: Some(hook),
            ..Default::default()
        })
        .await
        .expect("start broker");

        let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));

        // 1. Open a warm keep_alive named tab with a dead local PID (simulating CLI exit),
        //    attach a virtual display, and detach the guard so Drop does NOT release it.
        let mut req = make_claim(
            "emu-tab-1",
            SlotMode::VirtualDisplay {
                package: "com.example.shop".to_string(),
            },
            "cli-open",
        );
        req.pid = Some(999_999_999);
        req.tab_name = Some("shop".to_string());
        req.keep_alive = true;
        req.ttl_secs = Some(60);

        let mut guard = ClearingHouseLeaseGuard::acquire(
            client.clone(),
            req,
            Duration::from_secs(2),
            |_, _| {},
        )
        .await
        .expect("acquire warm tab");
        assert_eq!(guard.tab_name(), Some("shop"));
        assert!(guard.is_keep_alive());
        guard.attach_display(15).await.expect("attach display");
        let detached = guard.detach();
        assert_eq!(detached.display_id, Some(15));
        assert_eq!(detached.tab_name.as_deref(), Some("shop"));
        assert!(detached.keep_alive);

        // Wait through multiple reap cycles: dead PID must NOT reap keep_alive tab,
        // and detach must NOT have sent Release on Drop.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let found = client
            .lookup_tab("shop", Some("emu-tab-1"))
            .await
            .expect("warm tab must still be active");
        assert_eq!(found.lease_id, detached.lease_id);
        assert_eq!(found.display_id, Some(15));
        assert!(found.keep_alive);

        let tabs = client.list_tabs(None).await.expect("list_tabs");
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].tab_name.as_deref(), Some("shop"));

        // 2. Duplicate tab_name on the same device fails with tab_name_conflict.
        let mut dup = make_claim(
            "emu-tab-1",
            SlotMode::VirtualDisplay {
                package: "com.example.other".to_string(),
            },
            "cli-dup",
        );
        dup.tab_name = Some("shop".to_string());
        let dup_err = client
            .claim(dup)
            .await
            .expect_err("duplicate tab_name must be rejected");
        assert!(
            matches!(dup_err, BrokerError::Remote { ref code, .. } if code == "tab_name_conflict"),
            "expected tab_name_conflict, got {dup_err:?}"
        );

        // 3. Unknown tab lookup fails with tab_not_found.
        let missing_err = client
            .lookup_tab("nonexistent", None)
            .await
            .expect_err("unknown tab must fail");
        assert!(
            matches!(missing_err, BrokerError::Remote { ref code, .. } if code == "tab_not_found"),
            "expected tab_not_found, got {missing_err:?}"
        );

        // 4. Short-TTL (1s) warm keep_alive tab STILL expires via TTL and invokes on_reap_display.
        let mut short_req = make_claim(
            "emu-tab-2",
            SlotMode::VirtualDisplay {
                package: "com.example.expiring".to_string(),
            },
            "cli-short",
        );
        short_req.pid = Some(999_999_999);
        short_req.tab_name = Some("ephemeral-warm".to_string());
        short_req.keep_alive = true;
        short_req.ttl_secs = Some(1);
        short_req.display_id = Some(21);
        let short_lease = match client.claim(short_req).await.expect("claim short warm") {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected grant, got {other:?}"),
        };

        // Wait past 1s TTL + reap interval.
        tokio::time::sleep(Duration::from_millis(1_250)).await;
        let recorded = reaped_events.lock().await;
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].lease_id, short_lease.lease_id);
        assert_eq!(recorded[0].display_id, Some(21));
        assert_eq!(recorded[0].tab_name.as_deref(), Some("ephemeral-warm"));
        assert!(recorded[0].keep_alive);
        assert_eq!(recorded[0].reason, ReapReason::Expired);
        drop(recorded);

        // Original 60s warm tab is still alive until explicitly released.
        assert!(client.lookup_tab("shop", Some("emu-tab-1")).await.is_ok());
        let (released, _) = client.release(&detached.lease_id).await.expect("release");
        assert_eq!(released.tab_name.as_deref(), Some("shop"));
        assert!(released.keep_alive);
        assert!(client.list_tabs(None).await.expect("list empty").is_empty());

        handle.shutdown().await.expect("shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
