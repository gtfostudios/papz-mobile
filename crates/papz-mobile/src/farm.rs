//! LAN Device Farm host backend (`LocalFarmBackend`), endpoint resolver (`resolve_farm_endpoint`),
//! server startup planner (`prepare_farm_server_options`), and readiness/signal helpers.
//!
//! Security boundaries:
//! - Raw bearer tokens are NEVER logged, printed, or written to readiness files.
//! - Every `LocalFarmBackend` RPC routes through `MobileSession` with `PolicyGuard` enforced.
//! - Per-serial `MobileSession` instances run with `broker_managed = true` because the farm
//!   server's `FarmLeaseManager` enforces exclusive per-device leasing across LAN clients.

use crate::session::MobileSession;
use anyhow::{anyhow, bail, Context, Result};
use papz_mobile_adb::AdbClient;
use papz_mobile_core::{
    atomic_write_file, default_farm_tls_cert_path, default_farm_tls_key_path,
    default_farm_token_path, DeviceDetails, DeviceDriver, DeviceInfo, DeviceOrientation,
    DeviceState, DriverCapabilities, FarmConfig, MobileConfig, MobileKey, Platform,
    TelemetrySummary,
};
use papz_mobile_ios::{discover_ios_devices, IosDevice};
use papz_mobile_proto::{
    load_or_generate_broker_tls, load_or_generate_broker_token, parse_farm_endpoint, FarmBackend,
    FarmEndpoint, FarmError, FarmFuture, FarmServerHandle, FarmServerOptions,
};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::Mutex;

/// Local host implementation of [`FarmBackend`] exposing all attached Android (USB / Wireless /
/// Emulator) and iOS (Simulator / USB `usbmuxd` + managed `PapzIosRunner`) devices over the
/// pinned-TLS LAN Device Farm protocol.
pub struct LocalFarmBackend {
    config: MobileConfig,
    adb: AdbClient,
    sessions: Mutex<HashMap<String, Arc<Mutex<MobileSession>>>>,
}

impl LocalFarmBackend {
    #[must_use]
    pub fn new(config: MobileConfig) -> Self {
        let adb = AdbClient::from_config(&config.adb);
        Self {
            config,
            adb,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    async fn session_for(&self, serial: &str) -> Result<Arc<Mutex<MobileSession>>, FarmError> {
        let clean = serial.trim();
        if clean.is_empty() {
            return Err(FarmError::Config("device serial must not be empty".into()));
        }

        let mut map = self.sessions.lock().await;
        if let Some(existing) = map.get(clean) {
            return Ok(Arc::clone(existing));
        }

        let mut sess = MobileSession::new(self.config.clone(), Some(clean.to_string()))
            .map_err(|e| FarmError::Config(format!("failed to initialize mobile session: {e:#}")))?;
        // Farm server's `FarmLeaseManager` enforces exclusive per-device leasing across clients;
        // bypass legacy local flock contention so multi-device farm RPCs stay non-blocking.
        sess.set_broker_managed(true);
        let arc = Arc::new(Mutex::new(sess));
        map.insert(clean.to_string(), Arc::clone(&arc));
        Ok(arc)
    }

    fn build_ios_device_caps(&self, d: &papz_mobile_ios::IosDiscoveredDevice) -> DriverCapabilities {
        let mut dev = IosDevice::from_target(d.target.clone())
            .with_runner_port(self.config.ios.runner_port)
            .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native);
        if let Some(ref model) = d.info.model {
            dev = dev.with_product_type(model.clone());
        }
        if let Some(train) = d.ddi_train {
            dev = dev.with_ddi_train(train);
        }
        DeviceDriver::capabilities(&dev)
    }
}

fn map_session_err(serial: &str, err: anyhow::Error) -> FarmError {
    let msg = format!("{err:#}");
    let lower = msg.to_ascii_lowercase();
    if lower.contains("not found in android/ios device list") {
        return FarmError::DeviceNotFound {
            serial: serial.to_string(),
        };
    }
    if lower.contains("read-only")
        || lower.contains("read_only")
        || lower.contains("blocked by policy")
        || lower.contains("allowlist")
        || lower.contains("session lease")
    {
        return FarmError::Remote {
            code: "policy_denied".to_string(),
            message: msg,
        };
    }
    FarmError::Remote {
        code: "backend_error".to_string(),
        message: msg,
    }
}

fn orientation_to_mode_str(orientation: DeviceOrientation) -> &'static str {
    match orientation {
        DeviceOrientation::Portrait => "portrait",
        DeviceOrientation::LandscapeLeft => "landscape",
        DeviceOrientation::PortraitUpsideDown => "reverse-portrait",
        DeviceOrientation::LandscapeRight => "reverse-landscape",
    }
}

impl FarmBackend for LocalFarmBackend {
    fn list_devices(&self) -> FarmFuture<'_, Vec<(DeviceInfo, DriverCapabilities)>> {
        Box::pin(async move {
            let (adb_res, ios_discovered) =
                tokio::join!(self.adb.list_devices(), discover_ios_devices());

            let mut entries: Vec<(DeviceInfo, DriverCapabilities)> = Vec::new();

            // 1. Enumerate local Android devices with accurate Android driver capabilities.
            if let Ok(android_devices) = adb_res {
                for info in android_devices {
                    let dev = self.adb.device(&info.serial);
                    let caps = DeviceDriver::capabilities(&dev);
                    entries.push((info, caps));
                }
            }

            // 2. Enumerate local iOS devices (Simulators + USB usbmuxd) with accurate capabilities.
            for d in ios_discovered {
                let caps = self.build_ios_device_caps(&d);
                entries.push((d.info, caps));
            }

            // 3. Include explicit `[ios].runner_addr` direct runner target if configured.
            if let Some(runner_addr) = self
                .config
                .ios
                .runner_addr
                .as_deref()
                .and_then(|s| non_empty(Some(s)))
            {
                let synthetic_id = format!("ios-runner:{runner_addr}");
                if !entries.iter().any(|(d, _)| d.serial == synthetic_id) {
                    if let Ok(sess) = MobileSession::new(self.config.clone(), None) {
                        if let Ok(ios_dev) =
                            sess.build_direct_ios_device_public(&synthetic_id, runner_addr)
                        {
                            let caps = DeviceDriver::capabilities(&ios_dev);
                            let info = DeviceInfo {
                                serial: synthetic_id,
                                platform: Platform::Ios,
                                transport: ios_dev.target().transport(),
                                state: DeviceState::Online,
                                model: None,
                                product: Some("PapzIosRunner".to_string()),
                                device_name: Some(runner_addr.to_string()),
                                transport_id: Some(runner_addr.to_string()),
                            };
                            entries.push((info, caps));
                        }
                    }
                }
            }

            Ok(entries)
        })
    }

    fn device_details<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, DeviceDetails> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.probe_details(Some(serial))
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn capture_screenshot_png<'a>(
        &'a self,
        serial: &'a str,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_active_display(display_id);
            sess.capture_raw_png(Some(serial), false)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn dump_ui_hierarchy<'a>(
        &'a self,
        serial: &'a str,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, String> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_active_display(display_id);
            sess.dump_ui_hierarchy_raw(Some(serial), display_id)
                .await
                .map_err(|e| map_session_err(serial, e))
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
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_active_display(display_id);
            sess.tap(Some(serial), None, Some((x, y)), None)
                .await
                .map(|_| ())
                .map_err(|e| map_session_err(serial, e))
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
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_active_display(display_id);
            sess.swipe(Some(serial), None, Some((x1, y1, x2, y2)), duration_ms)
                .await
                .map(|_| ())
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn input_text<'a>(
        &'a self,
        serial: &'a str,
        text: &'a str,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_active_display(display_id);
            sess.type_text_ex(Some(serial), None, None, text, false, false)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn press_key<'a>(
        &'a self,
        serial: &'a str,
        key: MobileKey,
        display_id: Option<u32>,
    ) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_active_display(display_id);
            sess.press_mobile_key(Some(serial), key)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn launch_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, String> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.launch(Some(serial), Some(package), None, None)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn force_stop_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.stop_app(Some(serial), package)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn open_url<'a>(&'a self, serial: &'a str, url: &'a str) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.launch(Some(serial), None, None, Some(url))
                .await
                .map(|_| ())
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn get_clipboard<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, String> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.clipboard_get(Some(serial))
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn set_clipboard<'a>(&'a self, serial: &'a str, text: &'a str) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.clipboard_set(Some(serial), text)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn set_orientation<'a>(
        &'a self,
        serial: &'a str,
        orientation: DeviceOrientation,
    ) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_orientation(Some(serial), orientation_to_mode_str(orientation))
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn set_demo_mode<'a>(&'a self, serial: &'a str, enabled: bool) -> FarmFuture<'a, ()> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.set_demo_mode(Some(serial), enabled)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn collect_telemetry<'a>(
        &'a self,
        serial: &'a str,
        package: Option<&'a str>,
    ) -> FarmFuture<'a, TelemetrySummary> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.collect_telemetry_summary(Some(serial), package)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }

    fn list_packages<'a>(
        &'a self,
        serial: &'a str,
        third_party_only: bool,
    ) -> FarmFuture<'a, Vec<String>> {
        Box::pin(async move {
            let sess_arc = self.session_for(serial).await?;
            let mut sess = sess_arc.lock().await;
            sess.list_packages(Some(serial), third_party_only)
                .await
                .map_err(|e| map_session_err(serial, e))
        })
    }
}

// ---------------------------------------------------------------------------
// Endpoint Resolution (CLI > Env > Config)
// ---------------------------------------------------------------------------

/// Resolves an authenticated, certificate-pinned LAN Device Farm client endpoint.
///
/// Strict precedence:
/// - URL:   `cli_remote` > `PAPZ_MOBILE_REMOTE` > `PAPZ_MOBILE_FARM_URL` > `cfg.remote_url`
/// - Token: `cli_token` > `PAPZ_MOBILE_REMOTE_TOKEN` > `PAPZ_MOBILE_FARM_TOKEN` > `cfg.remote_token_path` file (trimmed)
/// - Pin:   `cli_pin` > `PAPZ_MOBILE_REMOTE_PIN` > `PAPZ_MOBILE_FARM_PIN` > `cfg.remote_tls_pin_sha256`
///
/// Returns `Ok(None)` when no remote farm URL is configured.
pub fn resolve_farm_endpoint(
    cfg: &FarmConfig,
    cli_remote: Option<&str>,
    cli_token: Option<&str>,
    cli_pin: Option<&str>,
) -> Result<Option<FarmEndpoint>> {
    let env_remote = std::env::var("PAPZ_MOBILE_REMOTE").ok();
    let env_farm_url = std::env::var("PAPZ_MOBILE_FARM_URL").ok();
    let env_remote_token = std::env::var("PAPZ_MOBILE_REMOTE_TOKEN").ok();
    let env_farm_token = std::env::var("PAPZ_MOBILE_FARM_TOKEN").ok();
    let env_remote_pin = std::env::var("PAPZ_MOBILE_REMOTE_PIN").ok();
    let env_farm_pin = std::env::var("PAPZ_MOBILE_FARM_PIN").ok();

    resolve_farm_endpoint_with_env(
        cfg,
        cli_remote,
        cli_token,
        cli_pin,
        env_remote.as_deref(),
        env_farm_url.as_deref(),
        env_remote_token.as_deref(),
        env_farm_token.as_deref(),
        env_remote_pin.as_deref(),
        env_farm_pin.as_deref(),
    )
}

#[allow(clippy::too_many_arguments)]
fn resolve_farm_endpoint_with_env(
    cfg: &FarmConfig,
    cli_remote: Option<&str>,
    cli_token: Option<&str>,
    cli_pin: Option<&str>,
    env_remote: Option<&str>,
    env_farm_url: Option<&str>,
    env_remote_token: Option<&str>,
    env_farm_token: Option<&str>,
    env_remote_pin: Option<&str>,
    env_farm_pin: Option<&str>,
) -> Result<Option<FarmEndpoint>> {
    let url = non_empty(cli_remote)
        .or_else(|| non_empty(env_remote))
        .or_else(|| non_empty(env_farm_url))
        .or_else(|| non_empty(cfg.remote_url.as_deref()));

    let Some(url) = url else {
        return Ok(None);
    };

    let token = resolve_farm_token(cfg, cli_token, env_remote_token, env_farm_token)?;
    let pin = resolve_farm_pin(cfg, cli_pin, env_remote_pin, env_farm_pin)?;
    let ep = parse_farm_endpoint(url, &token, &pin).map_err(|e| anyhow!("{e}"))?;
    Ok(Some(ep))
}

fn resolve_farm_token(
    cfg: &FarmConfig,
    cli_token: Option<&str>,
    env_remote_token: Option<&str>,
    env_farm_token: Option<&str>,
) -> Result<String> {
    if let Some(tok) = non_empty(cli_token) {
        return Ok(tok.to_string());
    }
    if let Some(tok) = non_empty(env_remote_token) {
        return Ok(tok.to_string());
    }
    if let Some(tok) = non_empty(env_farm_token) {
        return Ok(tok.to_string());
    }
    if let Some(path_str) = non_empty(cfg.remote_token_path.as_deref()) {
        let path = Path::new(path_str);
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!(
                "failed to read remote farm bearer token from {}",
                path.display()
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("remote farm bearer token file {} is empty", path.display());
        }
        return Ok(trimmed.to_string());
    }
    bail!(
        "remote LAN Device Farm requires a bearer token (pass --remote-token, set PAPZ_MOBILE_REMOTE_TOKEN / PAPZ_MOBILE_FARM_TOKEN, or configure [farm].remote_token_path)"
    )
}

fn resolve_farm_pin(
    cfg: &FarmConfig,
    cli_pin: Option<&str>,
    env_remote_pin: Option<&str>,
    env_farm_pin: Option<&str>,
) -> Result<String> {
    if let Some(pin) = non_empty(cli_pin) {
        return Ok(pin.to_string());
    }
    if let Some(pin) = non_empty(env_remote_pin) {
        return Ok(pin.to_string());
    }
    if let Some(pin) = non_empty(env_farm_pin) {
        return Ok(pin.to_string());
    }
    if let Some(pin) = non_empty(cfg.remote_tls_pin_sha256.as_deref()) {
        return Ok(pin.to_string());
    }
    bail!(
        "remote LAN Device Farm requires a pinned SHA-256 TLS certificate fingerprint (pass --remote-pin, set PAPZ_MOBILE_REMOTE_PIN / PAPZ_MOBILE_FARM_PIN, or configure [farm].remote_tls_pin_sha256)"
    )
}

// ---------------------------------------------------------------------------
// Farm Server Startup Planner & Signal Lifecycle
// ---------------------------------------------------------------------------

/// Resolved LAN Device Farm startup options and non-secret metadata for operator output.
#[allow(dead_code)]
#[derive(Debug)]
pub struct ResolvedFarmServePlan {
    pub server_options: FarmServerOptions,
    pub token_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub pin_sha256: String,
    pub allowed_cidrs: Vec<String>,
    pub host_name: String,
    pub lease_ttl_secs: u64,
    pub require_lease: bool,
    pub advertise_mdns: bool,
    pub idle_sleep_secs: u64,
}

/// Resolves bind address, CIDR allowlist, P-256 TLS identity + SHA-256 pin, and 0600 bearer
/// token file for `papz-mobile serve`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_farm_server_options(
    cfg: &FarmConfig,
    bind_override: Option<&str>,
    allow_cidrs_override: &[String],
    no_mdns: bool,
    token_path_override: Option<PathBuf>,
    cert_path_override: Option<PathBuf>,
    key_path_override: Option<PathBuf>,
    host_name_override: Option<&str>,
    lease_ttl_override: Option<u64>,
    require_lease: bool,
    idle_sleep_override: Option<u64>,
) -> Result<ResolvedFarmServePlan> {
    let raw_bind = non_empty(bind_override).unwrap_or(cfg.listen_addr.as_str());
    let listen_addr: SocketAddr = raw_bind.parse().with_context(|| {
        format!("invalid --bind address {raw_bind:?} (expected ip:port, e.g. 0.0.0.0:8469)")
    })?;

    let allowed_cidrs = if !allow_cidrs_override.is_empty() {
        allow_cidrs_override.to_vec()
    } else {
        cfg.allowed_cidrs.clone()
    };

    let cert_path = cert_path_override
        .or_else(|| non_empty(cfg.tls_cert_path.as_deref()).map(PathBuf::from))
        .unwrap_or_else(default_farm_tls_cert_path);
    let key_path = key_path_override
        .or_else(|| non_empty(cfg.tls_key_path.as_deref()).map(PathBuf::from))
        .unwrap_or_else(default_farm_tls_key_path);
    let token_path = token_path_override
        .or_else(|| non_empty(cfg.token_path.as_deref()).map(PathBuf::from))
        .unwrap_or_else(default_farm_token_path);

    let identity = load_or_generate_broker_tls(&cert_path, &key_path)
        .context("failed to load or generate LAN Device Farm TLS identity")?;
    let token = load_or_generate_broker_token(&token_path)
        .context("failed to load or generate LAN Device Farm bearer token")?;

    let host_name = non_empty(host_name_override)
        .or_else(|| non_empty(cfg.host_name.as_deref()))
        .map(ToString::to_string)
        .unwrap_or_else(detect_default_host_name);

    let lease_ttl_secs = lease_ttl_override.unwrap_or(cfg.default_lease_ttl_secs);
    if !(1..=3_600).contains(&lease_ttl_secs) {
        bail!("--lease-ttl {lease_ttl_secs} out of allowed range 1..=3600 seconds");
    }

    let idle_sleep_secs = idle_sleep_override.unwrap_or(cfg.idle_sleep_secs);
    if idle_sleep_secs != 0 && !(10..=86_400).contains(&idle_sleep_secs) {
        bail!(
            "--idle-sleep-secs {idle_sleep_secs} must be 0 (disabled) or within 10..=86400 seconds"
        );
    }

    let advertise_mdns = !no_mdns && cfg.advertise_mdns;

    let server_options = FarmServerOptions {
        listen_addr,
        allowed_cidrs: allowed_cidrs.clone(),
        token: Some(token),
        tls_cert_path: Some(cert_path.clone()),
        tls_key_path: Some(key_path.clone()),
        host_name: host_name.clone(),
        require_lease,
        default_lease_ttl_secs: lease_ttl_secs,
        advertise_mdns,
        idle_sleep: (idle_sleep_secs > 0).then(|| std::time::Duration::from_secs(idle_sleep_secs)),
    };

    Ok(ResolvedFarmServePlan {
        server_options,
        token_path,
        cert_path,
        key_path,
        pin_sha256: identity.pin_sha256,
        allowed_cidrs,
        host_name,
        lease_ttl_secs,
        require_lease,
        advertise_mdns,
        idle_sleep_secs,
    })
}

/// Atomically writes non-secret JSON readiness metadata once the LAN Device Farm listener is live.
///
/// SECURITY: NEVER writes the raw bearer token—only `token_path` and `pin_sha256`.
pub fn write_farm_ready_file(
    path: &Path,
    handle: &FarmServerHandle,
    token_path: &Path,
    idle_sleep_secs: u64,
) -> Result<()> {
    let payload = json!({
        "listen_addr": handle.listen_addr.to_string(),
        "pin_sha256": handle.pin_sha256,
        "token_path": token_path,
        "cert_path": handle.cert_path,
        "host_name": handle.host_name,
        "mdns_active": handle.mdns_active,
        "idle_sleep_secs": idle_sleep_secs,
    });
    let serialized =
        serde_json::to_vec_pretty(&payload).context("failed to serialize farm ready file JSON")?;
    atomic_write_file(path, &serialized, 0o600)
        .with_context(|| format!("failed to write farm ready file {}", path.display()))
}

/// Runs a started [`FarmServerHandle`] in the foreground until `SIGINT` or (on Unix) `SIGTERM`.
pub async fn run_farm_foreground_until_signal(handle: FarmServerHandle) -> Result<()> {
    let shutdown_tx = handle.shutdown_tx.clone();
    let signal_watcher = tokio::spawn(async move {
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
        let _ = shutdown_tx.send(true);
    });

    let res = handle.wait().await;
    signal_watcher.abort();
    res.map_err(|e| anyhow!("{e}"))
}

fn non_empty(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|v| !v.is_empty())
}

fn detect_default_host_name() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        if let Some(clean) = non_empty(Some(&h)) {
            return clean.to_string();
        }
    }
    if let Ok(h) = std::env::var("COMPUTERNAME") {
        if let Some(clean) = non_empty(Some(&h)) {
            return clean.to_string();
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        if let Some(clean) = non_empty(Some(&h)) {
            return clean.to_string();
        }
    }
    "papz-farm".to_string()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{random_bytes_32, sha256_hex, Transport};
    use papz_mobile_proto::{start_farm_server, RemoteFarmClient};
    use papz_mobile_ui::AuditOptions;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "papz-farm-cli-{tag}-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn make_test_png(width: u32, height: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(width, height, image::Rgba([30, 32, 38, 255]));
        let mut out = std::io::Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png)
            .expect("encode test PNG");
        out.into_inner()
    }

    #[derive(Default)]
    struct MockDualState {
        taps: Vec<(String, i32, i32)>,
        launched: Vec<(String, String)>,
        opened_urls: Vec<(String, String)>,
        clipboard: HashMap<String, String>,
        orientations: Vec<(String, DeviceOrientation)>,
    }

    struct MockDualFarmBackend {
        devices: Vec<(DeviceInfo, DriverCapabilities)>,
        ios_png: Vec<u8>,
        android_png: Vec<u8>,
        state: Mutex<MockDualState>,
    }

    impl MockDualFarmBackend {
        fn new() -> Self {
            let ios_info = DeviceInfo {
                serial: "IOS-FARM-IPAD-01".to_string(),
                platform: Platform::Ios,
                transport: Transport::Usb,
                state: DeviceState::Online,
                model: Some("iPad7,5".to_string()),
                product: Some("iPad7,5".to_string()),
                device_name: Some("Lab iPad".to_string()),
                transport_id: Some("1".to_string()),
            };
            let ios_caps = DriverCapabilities {
                clipboard: true,
                telemetry: true,
                ios_native: true,
                ..DriverCapabilities::default()
            };
            let android_info = DeviceInfo {
                serial: "ANDROID-FARM-PIXEL-01".to_string(),
                platform: Platform::Android,
                transport: Transport::Usb,
                state: DeviceState::Online,
                model: Some("Pixel 9 Pro".to_string()),
                product: Some("caiman".to_string()),
                device_name: Some("Lab Pixel".to_string()),
                transport_id: Some("2".to_string()),
            };
            let android_caps = DriverCapabilities {
                virtual_displays: true,
                video_stream: true,
                clipboard: true,
                file_transfer: true,
                telemetry: true,
                ..DriverCapabilities::default()
            };
            Self {
                devices: vec![(ios_info, ios_caps), (android_info, android_caps)],
                ios_png: make_test_png(1536, 2048),
                android_png: make_test_png(1080, 2400),
                state: Mutex::new(MockDualState::default()),
            }
        }

        fn find(&self, serial: &str) -> Result<DeviceInfo, FarmError> {
            self.devices
                .iter()
                .find(|(d, _)| d.serial == serial)
                .map(|(d, _)| d.clone())
                .ok_or_else(|| FarmError::DeviceNotFound {
                    serial: serial.to_string(),
                })
        }
    }

    impl FarmBackend for MockDualFarmBackend {
        fn list_devices(&self) -> FarmFuture<'_, Vec<(DeviceInfo, DriverCapabilities)>> {
            Box::pin(async move { Ok(self.devices.clone()) })
        }

        fn device_details<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, DeviceDetails> {
            Box::pin(async move {
                let info = self.find(serial)?;
                if info.platform == Platform::Ios {
                    Ok(DeviceDetails {
                        info,
                        os_version: Some("17.7.11".to_string()),
                        api_level: None,
                        screen_width: Some(768),
                        screen_height: Some(1024),
                        density_dpi: Some(320),
                        foreground_package: Some("com.example.iosdemo".to_string()),
                        foreground_activity: None,
                    })
                } else {
                    Ok(DeviceDetails {
                        info,
                        os_version: Some("15".to_string()),
                        api_level: Some(35),
                        screen_width: Some(1080),
                        screen_height: Some(2400),
                        density_dpi: Some(420),
                        foreground_package: Some("com.example.androiddemo".to_string()),
                        foreground_activity: None,
                    })
                }
            })
        }

        fn capture_screenshot_png<'a>(
            &'a self,
            serial: &'a str,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, Vec<u8>> {
            Box::pin(async move {
                let info = self.find(serial)?;
                if info.platform == Platform::Ios {
                    Ok(self.ios_png.clone())
                } else {
                    Ok(self.android_png.clone())
                }
            })
        }

        fn dump_ui_hierarchy<'a>(
            &'a self,
            serial: &'a str,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, String> {
            Box::pin(async move {
                let info = self.find(serial)?;
                if info.platform == Platform::Ios {
                    Ok(serde_json::json!({
                        "bundle_id": "com.example.iosdemo",
                        "screen_width": 768,
                        "screen_height": 1024,
                        "scale_factor": 2.0,
                        "root": {
                            "type": "Application",
                            "label": "DemoApp",
                            "frame": { "x": 0.0, "y": 0.0, "width": 768.0, "height": 1024.0 },
                            "enabled": true,
                            "children": [
                                {
                                    "type": "Button",
                                    "identifier": "sign_in_btn",
                                    "label": "Sign In",
                                    "frame": { "x": 20.0, "y": 100.0, "width": 120.0, "height": 48.0 },
                                    "enabled": true
                                },
                                {
                                    "type": "Button",
                                    "identifier": "tiny_ios_btn",
                                    "label": "Tiny",
                                    "frame": { "x": 20.0, "y": 170.0, "width": 24.0, "height": 24.0 },
                                    "enabled": true
                                }
                            ]
                        }
                    })
                    .to_string())
                } else {
                    Ok(r#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.example.androiddemo" content-desc="" checkable="false" checked="false" clickable="false" enabled="true" focusable="false" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Continue" resource-id="com.example.androiddemo:id/continue_btn" class="android.widget.Button" package="com.example.androiddemo" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[40,200][340,340]" />
    <node index="1" text="" resource-id="com.example.androiddemo:id/small_icon" class="android.widget.ImageButton" package="com.example.androiddemo" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[40,400][80,440]" />
  </node>
</hierarchy>"#.to_string())
                }
            })
        }

        fn tap<'a>(
            &'a self,
            serial: &'a str,
            x: i32,
            y: i32,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                self.state.lock().await.taps.push((serial.to_string(), x, y));
                Ok(())
            })
        }

        fn swipe<'a>(
            &'a self,
            serial: &'a str,
            _x1: i32,
            _y1: i32,
            _x2: i32,
            _y2: i32,
            _duration_ms: u32,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                Ok(())
            })
        }

        fn input_text<'a>(
            &'a self,
            serial: &'a str,
            _text: &'a str,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                Ok(())
            })
        }

        fn press_key<'a>(
            &'a self,
            serial: &'a str,
            _key: MobileKey,
            _display_id: Option<u32>,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                Ok(())
            })
        }

        fn launch_app<'a>(&'a self, serial: &'a str, package: &'a str) -> FarmFuture<'a, String> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                self.state
                    .lock()
                    .await
                    .launched
                    .push((serial.to_string(), package.to_string()));
                Ok(format!("launched {package}"))
            })
        }

        fn force_stop_app<'a>(&'a self, serial: &'a str, _package: &'a str) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                Ok(())
            })
        }

        fn open_url<'a>(&'a self, serial: &'a str, url: &'a str) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                self.state
                    .lock()
                    .await
                    .opened_urls
                    .push((serial.to_string(), url.to_string()));
                Ok(())
            })
        }

        fn get_clipboard<'a>(&'a self, serial: &'a str) -> FarmFuture<'a, String> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                Ok(self
                    .state
                    .lock()
                    .await
                    .clipboard
                    .get(serial)
                    .cloned()
                    .unwrap_or_default())
            })
        }

        fn set_clipboard<'a>(&'a self, serial: &'a str, text: &'a str) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                self.state
                    .lock()
                    .await
                    .clipboard
                    .insert(serial.to_string(), text.to_string());
                Ok(())
            })
        }

        fn set_orientation<'a>(
            &'a self,
            serial: &'a str,
            orientation: DeviceOrientation,
        ) -> FarmFuture<'a, ()> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                self.state
                    .lock()
                    .await
                    .orientations
                    .push((serial.to_string(), orientation));
                Ok(())
            })
        }

        fn collect_telemetry<'a>(
            &'a self,
            serial: &'a str,
            package: Option<&'a str>,
        ) -> FarmFuture<'a, TelemetrySummary> {
            Box::pin(async move {
                let _ = self.find(serial)?;
                Ok(TelemetrySummary {
                    package: package.map(ToString::to_string),
                    janky_frame_pct: Some(1.5),
                    p50_ms: Some(6.0),
                    p90_ms: Some(11.0),
                    p95_ms: Some(13.0),
                    p99_ms: Some(15.5),
                    total_pss_kb: Some(42_000),
                    recent_crashes: 0,
                })
            })
        }

        fn list_packages<'a>(
            &'a self,
            serial: &'a str,
            _third_party_only: bool,
        ) -> FarmFuture<'a, Vec<String>> {
            Box::pin(async move {
                let info = self.find(serial)?;
                if info.platform == Platform::Ios {
                    Ok(vec!["com.example.iosdemo".to_string()])
                } else {
                    Ok(vec!["com.example.androiddemo".to_string()])
                }
            })
        }
    }

    #[test]
    fn resolve_farm_endpoint_enforces_strict_precedence() {
        let dir = temp_test_dir("precedence");
        let tok_file = dir.join("farm.token");
        std::fs::write(&tok_file, "  file-secret-token\n").expect("write token file");

        let pin_a = "a".repeat(64);
        let pin_b = "b".repeat(64);
        let pin_c = "c".repeat(64);
        let pin_d = "d".repeat(64);

        let empty_cfg = FarmConfig::default();
        assert_eq!(
            resolve_farm_endpoint_with_env(
                &empty_cfg, None, None, None, None, None, None, None, None, None
            )
            .expect("no url => Ok(None)"),
            None
        );

        let cfg = FarmConfig {
            remote_url: Some("tls://10.0.0.4:8469".to_string()),
            remote_token_path: Some(tok_file.to_string_lossy().into_owned()),
            remote_tls_pin_sha256: Some(pin_d.clone()),
            ..FarmConfig::default()
        };

        // 1. Config-only fallback reads token file trimmed.
        let ep_cfg = resolve_farm_endpoint_with_env(
            &cfg, None, None, None, None, None, None, None, None, None,
        )
        .expect("config fallback")
        .expect("some endpoint");
        assert_eq!(ep_cfg.addr, "10.0.0.4:8469");
        assert_eq!(ep_cfg.token, "file-secret-token");
        assert_eq!(ep_cfg.pin_sha256, pin_d);

        // 2. PAPZ_MOBILE_FARM_* overrides config.
        let ep_farm_env = resolve_farm_endpoint_with_env(
            &cfg,
            None,
            None,
            None,
            None,
            Some("farm://10.0.0.3:8470"),
            None,
            Some("farm-env-tok"),
            None,
            Some(&pin_c),
        )
        .expect("farm env override")
        .expect("some endpoint");
        assert_eq!(ep_farm_env.addr, "10.0.0.3:8470");
        assert_eq!(ep_farm_env.token, "farm-env-tok");
        assert_eq!(ep_farm_env.pin_sha256, pin_c);

        // 3. PAPZ_MOBILE_REMOTE_* overrides PAPZ_MOBILE_FARM_*.
        let ep_remote_env = resolve_farm_endpoint_with_env(
            &cfg,
            None,
            None,
            None,
            Some("tls://10.0.0.2"),
            Some("farm://10.0.0.3:8470"),
            Some("remote-env-tok"),
            Some("farm-env-tok"),
            Some(&pin_b),
            Some(&pin_c),
        )
        .expect("remote env override")
        .expect("some endpoint");
        assert_eq!(ep_remote_env.addr, "10.0.0.2:8469");
        assert_eq!(ep_remote_env.token, "remote-env-tok");
        assert_eq!(ep_remote_env.pin_sha256, pin_b);

        // 4. Explicit CLI args override everything.
        let ep_cli = resolve_farm_endpoint_with_env(
            &cfg,
            Some("tls://127.0.0.1:9999"),
            Some("cli-tok"),
            Some(&pin_a),
            Some("tls://10.0.0.2"),
            Some("farm://10.0.0.3:8470"),
            Some("remote-env-tok"),
            Some("farm-env-tok"),
            Some(&pin_b),
            Some(&pin_c),
        )
        .expect("cli override")
        .expect("some endpoint");
        assert_eq!(ep_cli.addr, "127.0.0.1:9999");
        assert_eq!(ep_cli.token, "cli-tok");
        assert_eq!(ep_cli.pin_sha256, pin_a);

        // 5. Missing token or pin when URL is set fails cleanly.
        assert!(resolve_farm_endpoint_with_env(
            &empty_cfg,
            Some("tls://127.0.0.1:8469"),
            None,
            Some(&pin_a),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());
        assert!(resolve_farm_endpoint_with_env(
            &empty_cfg,
            Some("tls://127.0.0.1:8469"),
            Some("tok"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prepare_farm_server_options_and_ready_file_never_leak_token() {
        let dir = temp_test_dir("serve-plan");
        let cfg = FarmConfig::default();
        let token_path = dir.join("farm.token");
        let cert_path = dir.join("farm-cert.der");
        let key_path = dir.join("farm-key.der");
        let ready_path = dir.join("ready.json");

        let plan = prepare_farm_server_options(
            &cfg,
            Some("127.0.0.1:0"),
            &["127.0.0.1/32".to_string()],
            true,
            Some(token_path.clone()),
            Some(cert_path.clone()),
            Some(key_path.clone()),
            Some("test-lab-host"),
            Some(120),
            true,
            Some(240),
        )
        .expect("prepare farm server options");

        assert_eq!(plan.pin_sha256.len(), 64);
        assert_eq!(plan.cert_path, cert_path);
        assert_eq!(plan.key_path, key_path);
        assert_eq!(plan.host_name, "test-lab-host");
        assert!(!plan.advertise_mdns);
        assert_eq!(plan.idle_sleep_secs, 240);
        assert!(token_path.exists());
        assert!(cert_path.exists());
        assert!(key_path.exists());
        let raw_token = std::fs::read_to_string(&token_path)
            .expect("read generated token")
            .trim()
            .to_string();
        assert!(!raw_token.is_empty());

        let backend = Arc::new(MockDualFarmBackend::new());
        let handle = start_farm_server(plan.server_options, backend)
            .await
            .expect("start farm server");
        write_farm_ready_file(&ready_path, &handle, &plan.token_path, plan.idle_sleep_secs)
            .expect("write ready file");

        let ready_raw = std::fs::read_to_string(&ready_path).expect("read ready file");
        assert!(
            !ready_raw.contains(&raw_token),
            "ready file MUST NEVER contain raw bearer token"
        );
        let ready_json: serde_json::Value =
            serde_json::from_str(&ready_raw).expect("parse ready json");
        assert_eq!(ready_json["pin_sha256"], handle.pin_sha256);
        assert_eq!(ready_json["host_name"], "test-lab-host");
        assert_eq!(ready_json["mdns_active"], false);
        assert_eq!(ready_json["idle_sleep_secs"], 240);

        // Verify a client can connect using the ready-file metadata + token file.
        let ep = parse_farm_endpoint(
            &format!("tls://{}", ready_json["listen_addr"].as_str().unwrap()),
            &raw_token,
            ready_json["pin_sha256"].as_str().unwrap(),
        )
        .expect("parse ready endpoint");
        let client = RemoteFarmClient::connect(&ep, "ready-probe")
            .await
            .expect("connect via ready metadata");
        let pong = client.ping().await.expect("ping via ready metadata");
        assert_eq!(pong.host_name, "test-lab-host");
        drop(client);

        handle.shutdown().await.expect("shutdown server");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn loopback_farm_session_end_to_end_ios_and_android() {
        let dir = temp_test_dir("e2e");
        let cfg = FarmConfig::default();
        let plan = prepare_farm_server_options(
            &cfg,
            Some("127.0.0.1:0"),
            &["127.0.0.1/32".to_string()],
            true,
            Some(dir.join("farm.token")),
            Some(dir.join("farm-cert.der")),
            Some(dir.join("farm-key.der")),
            Some("e2e-farm-host"),
            Some(60),
            true,
            None,
        )
        .expect("prepare plan");

        let backend = Arc::new(MockDualFarmBackend::new());
        let handle = start_farm_server(plan.server_options, Arc::clone(&backend) as Arc<dyn FarmBackend>)
            .await
            .expect("start loopback farm server");

        let endpoint = parse_farm_endpoint(
            &format!("tls://{}", handle.listen_addr),
            &handle.token,
            &handle.pin_sha256,
        )
        .expect("parse endpoint");

        let mut sess = MobileSession::new(MobileConfig::default(), None).expect("new session");
        sess.set_remote_farm(Some(endpoint.clone()));
        assert!(sess.is_remote_farm());

        // 1. list_devices enumerates both remote iOS and remote Android devices.
        let devices = sess.list_devices().await.expect("remote list_devices");
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0].serial, "IOS-FARM-IPAD-01");
        assert_eq!(devices[0].platform, Platform::Ios);
        assert_eq!(devices[1].serial, "ANDROID-FARM-PIXEL-01");
        assert_eq!(devices[1].platform, Platform::Android);

        // 2. Remote iOS end-to-end: probe_details, snap (JSON -> LogicalPt), shot (PNG -> WebP),
        //    tap by ref, launch_app, audit (Apple HIG), clipboard, orientation, packages, telemetry.
        let ios_details = sess
            .probe_details(Some("IOS-FARM-IPAD-01"))
            .await
            .expect("ios probe_details");
        assert_eq!(ios_details.info.platform, Platform::Ios);
        assert_eq!(ios_details.os_version.as_deref(), Some("17.7.11"));
        assert_eq!(ios_details.screen_width, Some(768));

        let (ios_snap, ios_fmt) = sess
            .snapshot(None, false, false, None)
            .await
            .expect("ios snap");
        assert_eq!(ios_snap.platform, Platform::Ios);
        assert_eq!(ios_snap.coord_unit, Some(papz_mobile_core::CoordUnit::LogicalPt));
        assert_eq!(ios_snap.scale_factor, Some(2.0));
        assert!(ios_fmt.contains("Sign In"));

        let ios_shot = sess
            .screenshot(None, Some("webp"), Some(75), Some(720), false, None)
            .await
            .expect("ios shot");
        assert_eq!(ios_shot.mime_type, "image/webp");
        assert!(!ios_shot.bytes.is_empty());

        let sign_in_ref = ios_snap
            .nodes
            .iter()
            .find(|n| n.label == "Sign In")
            .expect("Sign In button")
            .ref_id
            .clone();
        let (tx, ty) = sess
            .tap(None, Some(&sign_in_ref), None, None)
            .await
            .expect("ios ref tap");
        assert_eq!((tx, ty), (80, 124));

        let launch_msg = sess
            .launch(None, Some("com.example.iosdemo"), None, None)
            .await
            .expect("ios launch_app");
        assert!(launch_msg.contains("com.example.iosdemo"));

        let ios_audit = sess
            .audit_with_options(None, AuditOptions::default())
            .await
            .expect("ios audit");
        // Tiny 24x24pt iOS button must trigger Apple HIG 44pt touch target finding!
        assert!(
            ios_audit
                .findings
                .iter()
                .any(|f| f.detail.contains("44") || f.rule.contains("touch")),
            "expected Apple HIG touch target audit finding, got: {:?}",
            ios_audit.findings
        );

        sess.clipboard_set(None, "hello-farm")
            .await
            .expect("clipboard_set");
        assert_eq!(
            sess.clipboard_get(None).await.expect("clipboard_get"),
            "hello-farm"
        );
        sess.set_orientation(None, "landscape")
            .await
            .expect("set_orientation");
        let ios_pkgs = sess
            .list_packages(None, true)
            .await
            .expect("ios list_packages");
        assert_eq!(ios_pkgs, vec!["com.example.iosdemo".to_string()]);

        // 3. Switch to remote Android device: verifies lease handoff, XML snap, Material audit, tap, launch.
        let android_details = sess
            .probe_details(Some("ANDROID-FARM-PIXEL-01"))
            .await
            .expect("android probe_details");
        assert_eq!(android_details.info.platform, Platform::Android);
        assert_eq!(android_details.api_level, Some(35));

        let (android_snap, android_fmt) = sess
            .snapshot(None, false, false, None)
            .await
            .expect("android snap");
        assert_eq!(android_snap.platform, Platform::Android);
        assert!(android_fmt.contains("Continue"));

        let android_shot = sess
            .screenshot(None, Some("webp"), Some(75), Some(720), false, None)
            .await
            .expect("android shot");
        assert_eq!(android_shot.mime_type, "image/webp");

        let continue_ref = android_snap
            .nodes
            .iter()
            .find(|n| n.label == "Continue")
            .expect("Continue button")
            .ref_id
            .clone();
        let (ax, ay) = sess
            .tap(None, Some(&continue_ref), None, None)
            .await
            .expect("android ref tap");
        assert_eq!((ax, ay), (190, 270));

        let android_launch = sess
            .launch(None, Some("com.example.androiddemo"), None, None)
            .await
            .expect("android launch");
        assert!(android_launch.contains("com.example.androiddemo"));

        let android_audit = sess
            .audit_with_options(None, AuditOptions::default())
            .await
            .expect("android audit");
        assert!(
            android_audit.errors + android_audit.warnings > 0,
            "expected Material audit findings for unlabeled small ImageButton, got: {:?}",
            android_audit.findings
        );

        let gfx = sess
            .collect_gfxinfo(None, Some("com.example.androiddemo"))
            .await
            .expect("remote gfxinfo");
        assert!((gfx.janky_pct - 1.5).abs() < 0.01);

        // 4. Verify recorded backend calls.
        {
            let st = backend.state.lock().await;
            assert_eq!(
                st.taps,
                vec![
                    ("IOS-FARM-IPAD-01".to_string(), 80, 124),
                    ("ANDROID-FARM-PIXEL-01".to_string(), 190, 270),
                ]
            );
            assert_eq!(
                st.launched,
                vec![
                    ("IOS-FARM-IPAD-01".to_string(), "com.example.iosdemo".to_string()),
                    (
                        "ANDROID-FARM-PIXEL-01".to_string(),
                        "com.example.androiddemo".to_string()
                    ),
                ]
            );
            assert_eq!(
                st.orientations,
                vec![("IOS-FARM-IPAD-01".to_string(), DeviceOrientation::LandscapeLeft)]
            );
        }

        // 5. Release remote lease and verify server reports 0 active leases.
        sess.release_remote_lease().await;
        let observer = RemoteFarmClient::connect(&endpoint, "observer")
            .await
            .expect("observer connect");
        let pong = observer.ping().await.expect("observer ping");
        assert_eq!(pong.active_leases, 0);
        assert_eq!(pong.device_count, 2);
        assert_eq!(pong.host_name, "e2e-farm-host");

        handle.shutdown().await.expect("shutdown farm server");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
