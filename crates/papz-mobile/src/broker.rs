//! Papz Clearing House CLI broker connector, endpoint resolver, orphan display reaper hook,
//! transparent CLI check-in guard, and live `watch` status provider.
//!
//! Coordinates concurrent CLI invocations over the local Unix domain socket (auto-started on
//! demand) or opt-in pinned LAN TLS broker without holding `MobileSession` locks while queued.

use anyhow::{anyhow, bail, Context, Result};
use papz_mobile_adb::AdbClient;
use papz_mobile_core::{
    classify_operation, default_broker_socket_path, default_broker_tls_dir, ActiveLease,
    AdbConfig, ClaimRequest, ClearingHouseConfig, QueuePriority, ReapedLease, SchedulerConfig,
    SlotMode, VirtualDisplaySpec, DEFAULT_LOCAL_HOST,
};
use papz_mobile_media::watch::ClearingHouseStatusProvider;
use papz_mobile_proto::{
    ensure_local_broker_running, load_or_generate_broker_tls, load_or_generate_broker_token,
    parse_broker_endpoint, BrokerEndpoint, BrokerError, BrokerHandle, BrokerServerOptions,
    ClearingHouseClient, ClearingHouseLeaseGuard, ReapDisplayHook,
};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// CLI flags controlling Clearing House broker connection, leasing, and scheduling.
#[derive(Debug, Clone)]
pub struct CliBrokerOptions {
    pub lease_id: Option<String>,
    pub tab_name: Option<String>,
    pub no_broker: bool,
    pub broker: Option<String>,
    pub broker_token: Option<String>,
    pub broker_pin: Option<String>,
    pub agent_id: Option<String>,
    pub priority: QueuePriority,
    pub exclusive: bool,
    pub ch_package: Option<String>,
}

impl Default for CliBrokerOptions {
    fn default() -> Self {
        Self {
            lease_id: None,
            tab_name: None,
            no_broker: false,
            broker: None,
            broker_token: None,
            broker_pin: None,
            agent_id: None,
            priority: QueuePriority::Normal,
            exclusive: false,
            ch_package: None,
        }
    }
}

/// Resolved broker daemon startup parameters and non-secret LAN metadata for operator output.
#[derive(Debug)]
pub struct ResolvedDaemonPlan {
    pub server_options: BrokerServerOptions,
    pub token_path: Option<PathBuf>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub lan_pin_sha256: Option<String>,
    pub allowed_cidrs: Vec<String>,
}

/// Parses a CLI `--priority` value (`high`, `normal`, `low`).
pub fn parse_queue_priority(raw: &str) -> std::result::Result<QueuePriority, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" => Ok(QueuePriority::High),
        "normal" => Ok(QueuePriority::Normal),
        "low" => Ok(QueuePriority::Low),
        other => Err(format!(
            "invalid priority '{other}' (expected high, normal, or low)"
        )),
    }
}

/// Resolves the target broker endpoint with strict precedence:
/// `cli_broker` > `cfg.broker_url` > `cfg.socket_path` > `default_broker_socket_path()`.
///
/// For `tls://` endpoints:
/// - Token precedence: `cli_token` > `PAPZ_MOBILE_BROKER_TOKEN` > `cfg.lan_token_path` file (trimmed) > error.
/// - Pin precedence: `cli_pin` > `PAPZ_MOBILE_BROKER_PIN` > `cfg.lan_tls_pin_sha256` > error.
pub fn resolve_broker_endpoint(
    cfg: &ClearingHouseConfig,
    cli_broker: Option<&str>,
    cli_token: Option<&str>,
    cli_pin: Option<&str>,
) -> Result<BrokerEndpoint> {
    let env_token = std::env::var("PAPZ_MOBILE_BROKER_TOKEN").ok();
    let env_pin = std::env::var("PAPZ_MOBILE_BROKER_PIN").ok();
    resolve_broker_endpoint_with_env(
        cfg,
        cli_broker,
        cli_token,
        cli_pin,
        env_token.as_deref(),
        env_pin.as_deref(),
    )
}

fn resolve_broker_endpoint_with_env(
    cfg: &ClearingHouseConfig,
    cli_broker: Option<&str>,
    cli_token: Option<&str>,
    cli_pin: Option<&str>,
    env_token: Option<&str>,
    env_pin: Option<&str>,
) -> Result<BrokerEndpoint> {
    let explicit_spec = non_empty(cli_broker)
        .or_else(|| non_empty(cfg.broker_url.as_deref()))
        .or_else(|| non_empty(cfg.socket_path.as_deref()));

    let Some(spec) = explicit_spec else {
        return Ok(BrokerEndpoint::Unix(default_broker_socket_path()));
    };

    if spec.starts_with("tls://") {
        let token = resolve_lan_token(cfg, cli_token, env_token)?;
        let pin = resolve_lan_pin(cfg, cli_pin, env_pin)?;
        return parse_broker_endpoint(spec, Some(&token), Some(&pin))
            .map_err(|e| anyhow!("{e}"));
    }

    parse_broker_endpoint(spec, None, None).map_err(|e| anyhow!("{e}"))
}

fn resolve_lan_token(
    cfg: &ClearingHouseConfig,
    cli_token: Option<&str>,
    env_token: Option<&str>,
) -> Result<String> {
    if let Some(tok) = non_empty(cli_token) {
        return Ok(tok.to_string());
    }
    if let Some(tok) = non_empty(env_token) {
        return Ok(tok.to_string());
    }
    if let Some(path_str) = non_empty(cfg.lan_token_path.as_deref()) {
        let path = Path::new(path_str);
        let raw = std::fs::read_to_string(path).with_context(|| {
            format!(
                "failed to read clearing house LAN bearer token from {}",
                path.display()
            )
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!(
                "clearing house LAN bearer token file {} is empty",
                path.display()
            );
        }
        return Ok(trimmed.to_string());
    }
    bail!(
        "LAN TLS broker requires a bearer token (pass --broker-token, set PAPZ_MOBILE_BROKER_TOKEN, or configure clearinghouse.lan_token_path)"
    )
}

fn resolve_lan_pin(
    cfg: &ClearingHouseConfig,
    cli_pin: Option<&str>,
    env_pin: Option<&str>,
) -> Result<String> {
    if let Some(pin) = non_empty(cli_pin) {
        return Ok(pin.to_string());
    }
    if let Some(pin) = non_empty(env_pin) {
        return Ok(pin.to_string());
    }
    if let Some(pin) = non_empty(cfg.lan_tls_pin_sha256.as_deref()) {
        return Ok(pin.to_string());
    }
    bail!(
        "LAN TLS broker requires a pinned SHA-256 certificate fingerprint (pass --broker-pin, set PAPZ_MOBILE_BROKER_PIN, or configure clearinghouse.lan_tls_pin_sha256)"
    )
}

/// Connects to the resolved Clearing House broker, lazily auto-spawning the local Unix daemon
/// when `auto_start == true` and the endpoint is `BrokerEndpoint::Unix`.
pub async fn connect_broker(
    cfg: &ClearingHouseConfig,
    cli_broker: Option<&str>,
    cli_token: Option<&str>,
    cli_pin: Option<&str>,
    auto_start: bool,
) -> Result<ClearingHouseClient> {
    let endpoint = resolve_broker_endpoint(cfg, cli_broker, cli_token, cli_pin)?;
    if auto_start {
        if let BrokerEndpoint::Unix(ref sock) = endpoint {
            let exe = std::env::current_exe()
                .context("failed to determine current papz-mobile executable path")?;
            ensure_local_broker_running(sock, &exe)
                .await
                .with_context(|| {
                    format!(
                        "failed to start or reach local clearing house broker at {}",
                        sock.display()
                    )
                })?;
        }
    }
    Ok(ClearingHouseClient::new(endpoint))
}

/// Builds the broker reaper hook that destroys orphan Android virtual displays (5s bounded timeout)
/// whenever a lease with an attached `display_id` is evicted due to TTL expiry or a dead local PID.
#[must_use]
pub fn build_reap_display_hook(adb_cfg: AdbConfig) -> ReapDisplayHook {
    Arc::new(move |reaped: ReapedLease| {
        let adb_cfg = adb_cfg.clone();
        Box::pin(async move {
            let Some(did) = reaped.display_id else {
                return;
            };
            let dev = AdbClient::from_config(&adb_cfg).device(&reaped.device_serial);
            match tokio::time::timeout(Duration::from_secs(5), dev.destroy_virtual_display(did))
                .await
            {
                Ok(Ok(())) => {
                    eprintln!(
                        "[papz-mobile ch] destroyed orphan virtual display {did} on {} (lease={}, reason={:?})",
                        reaped.device_serial, reaped.lease_id, reaped.reason
                    );
                }
                Ok(Err(err)) => {
                    eprintln!(
                        "[papz-mobile ch] warning: failed to destroy orphan virtual display {did} on {} (lease={}): {err}",
                        reaped.device_serial, reaped.lease_id
                    );
                }
                Err(_) => {
                    eprintln!(
                        "[papz-mobile ch] warning: timed out after 5s destroying orphan virtual display {did} on {} (lease={})",
                        reaped.device_serial, reaped.lease_id
                    );
                }
            }
        })
    })
}

/// Builds a non-blocking, non-auto-starting [`ClearingHouseStatusProvider`] for `papz-mobile watch`
/// so operators can observe all active agent slots and FIFO queues live via `/api/clearinghouse`.
#[must_use]
pub fn build_watch_clearinghouse_provider(
    cfg: ClearingHouseConfig,
    cli_broker: Option<String>,
    cli_token: Option<String>,
    cli_pin: Option<String>,
    no_broker: bool,
) -> ClearingHouseStatusProvider {
    Arc::new(move || {
        let cfg = cfg.clone();
        let cli_broker = cli_broker.clone();
        let cli_token = cli_token.clone();
        let cli_pin = cli_pin.clone();
        Box::pin(async move {
            if no_broker || !cfg.enabled {
                return None;
            }
            let endpoint = resolve_broker_endpoint(
                &cfg,
                cli_broker.as_deref(),
                cli_token.as_deref(),
                cli_pin.as_deref(),
            )
            .ok()?;
            let client = ClearingHouseClient::new(endpoint);
            tokio::time::timeout(Duration::from_millis(1_500), client.status(None))
                .await
                .ok()?
                .ok()
        })
    })
}

/// Returns `true` for interactive operations eligible for automatic per-package virtual display
/// isolation when a `SlotMode::VirtualDisplay` lease is granted without an explicit `--display`.
#[must_use]
pub fn is_auto_vdisplay_op(op: &str) -> bool {
    matches!(
        op.trim().to_ascii_lowercase().replace('_', "-").as_str(),
        "snapshot"
            | "tap"
            | "type"
            | "swipe"
            | "key"
            | "screenshot"
            | "audit"
            | "batch"
            | "test"
            | "launch"
    )
}

/// Builds a default virtual display geometry spec for auto-isolated per-package CLI runs,
/// using `ClearingHouseConfig`'s configured defaults (`720x1600@320dpi` out of the box).
#[must_use]
pub fn default_auto_virtual_display_spec(
    cfg: &ClearingHouseConfig,
    package: &str,
) -> VirtualDisplaySpec {
    let mut sanitized: String = package
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(36)
        .collect();
    if sanitized.is_empty() {
        sanitized = "app".to_string();
    }
    VirtualDisplaySpec {
        width: cfg.default_vd_width,
        height: cfg.default_vd_height,
        density_dpi: cfg.default_vd_dpi,
        name: format!("papz-ch-{sanitized}"),
        desktop_mode: false,
    }
}

/// Parses an explicit `WxH` display size string (e.g. `720x1600` or `1080X2400`).
pub fn parse_vd_size_wxh(raw: &str) -> Result<(u32, u32)> {
    let trimmed = raw.trim();
    let (w_str, h_str) = trimmed
        .split_once('x')
        .or_else(|| trimmed.split_once('X'))
        .ok_or_else(|| anyhow!("invalid --size '{raw}' (expected WxH, e.g. 720x1600)"))?;
    let width: u32 = w_str
        .trim()
        .parse()
        .with_context(|| format!("invalid width in --size '{raw}'"))?;
    let height: u32 = h_str
        .trim()
        .parse()
        .with_context(|| format!("invalid height in --size '{raw}'"))?;
    if !(128..=4096).contains(&width) || !(128..=4096).contains(&height) {
        bail!("--size {width}x{height} out of allowed range 128..=4096");
    }
    Ok((width, height))
}

/// Builds a [`VirtualDisplaySpec`] for a named warm tab (`ch tab open` or MCP `tab_open`).
pub fn build_tab_virtual_display_spec(
    cfg: &ClearingHouseConfig,
    tab_name: &str,
    size_override: Option<(u32, u32)>,
    dpi_override: Option<u32>,
) -> Result<VirtualDisplaySpec> {
    let (width, height) = size_override.unwrap_or((cfg.default_vd_width, cfg.default_vd_height));
    let density_dpi = dpi_override.unwrap_or(cfg.default_vd_dpi);
    if !(128..=4096).contains(&width) || !(128..=4096).contains(&height) {
        bail!("virtual display dimensions {width}x{height} out of allowed range 128..=4096");
    }
    if !(72..=640).contains(&density_dpi) {
        bail!("virtual display DPI {density_dpi} out of allowed range 72..=640");
    }
    let mut sanitized: String = tab_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(36)
        .collect();
    if sanitized.is_empty() {
        sanitized = "tab".to_string();
    }
    Ok(VirtualDisplaySpec {
        width,
        height,
        density_dpi,
        name: format!("papz-tab-{sanitized}"),
        desktop_mode: false,
    })
}

/// Resolves the `host` identity placed on a [`ClaimRequest`].
///
/// Local Unix connections use [`DEFAULT_LOCAL_HOST`] so the local broker's PID liveness reaper
/// cleans up crashed local CLI processes; LAN TLS connections use the client's hostname so the
/// remote broker relies strictly on TTL/heartbeats rather than checking foreign PIDs.
#[must_use]
pub fn resolve_client_host(endpoint: &BrokerEndpoint) -> String {
    match endpoint {
        BrokerEndpoint::Unix(_) => DEFAULT_LOCAL_HOST.to_string(),
        BrokerEndpoint::LanTls { .. } => std::env::var("HOSTNAME")
            .ok()
            .and_then(|s| non_empty(Some(&s)).map(ToString::to_string))
            .or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .ok()
                    .and_then(|s| non_empty(Some(&s)).map(ToString::to_string))
            })
            .unwrap_or_else(|| "lan-client".to_string()),
    }
}

/// Resolves the default `agent_id` for a CLI check-in (`--agent` or `cli-<pid>`).
#[must_use]
pub fn resolve_default_agent_id(cli_agent: Option<&str>) -> String {
    non_empty(cli_agent)
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("cli-{}", std::process::id()))
}

/// Returns `true` when `err` indicates a local Unix broker socket is simply not running.
#[must_use]
pub fn is_local_broker_not_running(err: &BrokerError) -> bool {
    matches!(
        err,
        BrokerError::Io(io_err)
            if matches!(
                io_err.kind(),
                ErrorKind::NotFound | ErrorKind::ConnectionRefused
            )
    )
}

/// Prepares [`BrokerServerOptions`] plus non-secret TLS/token paths for `ch start` and `ch daemon`.
#[allow(clippy::too_many_arguments)]
pub fn prepare_daemon_plan(
    cfg: &ClearingHouseConfig,
    adb_cfg: AdbConfig,
    socket_override: Option<PathBuf>,
    lan_listen_override: Option<String>,
    lan_cidrs_override: &[String],
    tls_cert_override: Option<PathBuf>,
    tls_key_override: Option<PathBuf>,
    token_file_override: Option<PathBuf>,
    max_vd_override: Option<usize>,
    idle_shutdown_secs: Option<u64>,
) -> Result<ResolvedDaemonPlan> {
    let socket_path = socket_override
        .or_else(|| non_empty(cfg.socket_path.as_deref()).map(PathBuf::from))
        .unwrap_or_else(default_broker_socket_path);

    let mut scheduler_config = SchedulerConfig::from_clearinghouse_config(cfg);
    if let Some(max_vd) = max_vd_override {
        if !(1..=16).contains(&max_vd) {
            bail!("--max-vd {max_vd} out of allowed range 1..=16");
        }
        scheduler_config.max_virtual_displays = max_vd;
    }

    let lan_listen_raw = lan_listen_override
        .as_deref()
        .and_then(|s| non_empty(Some(s)))
        .or_else(|| non_empty(cfg.lan_listen_addr.as_deref()))
        .map(ToString::to_string);

    let mut lan_listen_addr: Option<SocketAddr> = None;
    let mut allowed_cidrs: Vec<String> = Vec::new();
    let mut lan_token: Option<String> = None;
    let mut cert_path_out: Option<PathBuf> = None;
    let mut key_path_out: Option<PathBuf> = None;
    let mut token_path_out: Option<PathBuf> = None;
    let mut lan_pin_sha256: Option<String> = None;

    if let Some(raw_addr) = lan_listen_raw {
        let parsed: SocketAddr = raw_addr.parse().with_context(|| {
            format!("invalid --lan-listen address {raw_addr:?} (expected ip:port)")
        })?;
        allowed_cidrs = if !lan_cidrs_override.is_empty() {
            lan_cidrs_override.to_vec()
        } else {
            cfg.lan_allowed_cidrs.clone()
        };

        let tls_dir = default_broker_tls_dir();
        let cert_path = tls_cert_override
            .or_else(|| non_empty(cfg.lan_tls_cert_path.as_deref()).map(PathBuf::from))
            .unwrap_or_else(|| tls_dir.join("broker.crt.pem"));
        let key_path = tls_key_override
            .or_else(|| non_empty(cfg.lan_tls_key_path.as_deref()).map(PathBuf::from))
            .unwrap_or_else(|| tls_dir.join("broker.key.pem"));
        let token_path = token_file_override
            .or_else(|| non_empty(cfg.lan_token_path.as_deref()).map(PathBuf::from))
            .unwrap_or_else(|| tls_dir.join("broker.token"));

        // Pre-initialize TLS identity & bearer token so pin/paths are known before bind or detach.
        let identity = load_or_generate_broker_tls(&cert_path, &key_path)
            .context("failed to load or generate clearing house LAN TLS identity")?;
        let token = load_or_generate_broker_token(&token_path)
            .context("failed to load or generate clearing house LAN bearer token")?;

        lan_listen_addr = Some(parsed);
        lan_token = Some(token);
        lan_pin_sha256 = Some(identity.pin_sha256);
        cert_path_out = Some(cert_path);
        key_path_out = Some(key_path);
        token_path_out = Some(token_path);
    }

    let server_options = BrokerServerOptions {
        socket_path,
        scheduler_config,
        local_host: DEFAULT_LOCAL_HOST.to_string(),
        lan_listen_addr,
        lan_allowed_cidrs: allowed_cidrs.clone(),
        lan_token,
        lan_tls_cert_path: cert_path_out.clone(),
        lan_tls_key_path: key_path_out.clone(),
        idle_shutdown_secs,
        on_reap_display: Some(build_reap_display_hook(adb_cfg)),
        ..BrokerServerOptions::default()
    };

    Ok(ResolvedDaemonPlan {
        server_options,
        token_path: token_path_out,
        cert_path: cert_path_out,
        key_path: key_path_out,
        lan_pin_sha256,
        allowed_cidrs,
    })
}

/// Runs a started [`BrokerHandle`] in the foreground until RPC `Shutdown`, idle timeout,
/// `SIGINT`, or (on Unix) `SIGTERM`, ensuring clean Unix socket teardown.
pub async fn run_broker_foreground_until_signal(handle: BrokerHandle) -> Result<()> {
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

#[derive(Debug)]
enum CliLeaseInner {
    Owned { guard: ClearingHouseLeaseGuard },
    External { client: ClearingHouseClient, lease: ActiveLease },
    WarmTab { client: ClearingHouseClient, lease: ActiveLease },
}

/// Transparent per-command Clearing House check-in handle.
///
/// Either owns a freshly acquired [`ClearingHouseLeaseGuard`] (released explicitly via
/// [`Self::release`]), references a caller-supplied sticky `--lease <id>`, or binds a
/// persistent warm named tab via `--tab <name>` (heartbeated without releasing or tearing
/// down the attached virtual display on command exit).
#[derive(Debug)]
pub struct CliBrokerLease {
    inner: CliLeaseInner,
}

impl CliBrokerLease {
    /// Looks up a warm named tab via `client.lookup_tab`, heartbeats its lease, and returns a
    /// non-owning [`CliBrokerLease`] handle whose display stays alive after the command exits.
    pub async fn acquire_warm_tab(
        cfg: &ClearingHouseConfig,
        opts: &CliBrokerOptions,
        tab_name: &str,
        serial_hint: Option<&str>,
    ) -> Result<Self> {
        let client = connect_broker(
            cfg,
            opts.broker.as_deref(),
            opts.broker_token.as_deref(),
            opts.broker_pin.as_deref(),
            true,
        )
        .await?;

        let found = client
            .lookup_tab(tab_name, non_empty(serial_hint))
            .await
            .with_context(|| {
                format!(
                    "failed to look up warm clearing house tab '{tab_name}' (open one with `papz-mobile ch tab open --name {tab_name} --package <pkg>`)"
                )
            })?;
        let lease = client
            .heartbeat(&found.lease_id, None)
            .await
            .with_context(|| {
                format!(
                    "failed to heartbeat warm clearing house tab '{tab_name}' (lease '{}')",
                    found.lease_id
                )
            })?;
        Ok(Self {
            inner: CliLeaseInner::WarmTab { client, lease },
        })
    }

    /// Checks in to the Clearing House for `(device_serial, op)` unless disabled by `--no-broker`
    /// or `clearinghouse.enabled = false`.
    pub async fn acquire(
        cfg: &ClearingHouseConfig,
        opts: &CliBrokerOptions,
        device_serial: &str,
        op: &str,
        package: Option<&str>,
        explicit_display: Option<u32>,
    ) -> Result<Option<Self>> {
        if let Some(tab) = non_empty(opts.tab_name.as_deref()) {
            if opts.no_broker || !cfg.enabled {
                bail!(
                    "--tab '{tab}' requires the Clearing House broker (cannot combine with --no-broker or clearinghouse.enabled = false)"
                );
            }
        }
        if opts.no_broker || !cfg.enabled {
            return Ok(None);
        }

        if non_empty(opts.tab_name.as_deref()).is_some()
            && non_empty(opts.lease_id.as_deref()).is_some()
        {
            bail!("cannot specify both --tab and --lease");
        }

        // 1a. Warm named tab mode (`--tab <name>`): lookup + heartbeat without creating/destroying VD.
        if let Some(tab) = non_empty(opts.tab_name.as_deref()) {
            let warm = Self::acquire_warm_tab(cfg, opts, tab, non_empty(Some(device_serial))).await?;
            return Ok(Some(warm));
        }

        let client = connect_broker(
            cfg,
            opts.broker.as_deref(),
            opts.broker_token.as_deref(),
            opts.broker_pin.as_deref(),
            true,
        )
        .await?;

        // 1b. Existing sticky lease mode (`--lease <id>`): heartbeat without claiming/releasing.
        if let Some(existing_id) = non_empty(opts.lease_id.as_deref()) {
            let lease = client
                .heartbeat(existing_id, None)
                .await
                .with_context(|| {
                    format!("failed to heartbeat existing clearing house lease '{existing_id}'")
                })?;
            return Ok(Some(Self {
                inner: CliLeaseInner::External { client, lease },
            }));
        }

        // 2. Transparent per-command lease acquisition via `classify_operation` + `claim_and_wait`.
        let effective_pkg =
            non_empty(package).or_else(|| non_empty(opts.ch_package.as_deref()));
        let mode = classify_operation(op, effective_pkg, explicit_display, opts.exclusive);
        let mode_label = mode.short_label();
        let serial_owned = device_serial.to_string();

        let req = ClaimRequest {
            device_serial: serial_owned.clone(),
            mode,
            priority: opts.priority,
            agent_id: resolve_default_agent_id(opts.agent_id.as_deref()),
            label: format!("cli:{op}"),
            pid: Some(std::process::id()),
            host: resolve_client_host(client.endpoint()),
            ttl_secs: Some(cfg.default_ttl_secs),
            display_id: explicit_display,
            tab_name: None,
            keep_alive: false,
        };

        let mut last_printed_pos: Option<usize> = None;
        let guard = ClearingHouseLeaseGuard::acquire(
            client,
            req,
            Duration::from_secs(cfg.wait_timeout_secs),
            |pos, _blockers| {
                if last_printed_pos != Some(pos) {
                    last_printed_pos = Some(pos);
                    eprintln!(
                        "[papz-mobile ch] queued #{pos} on {serial_owned} ({mode_label}) — waiting..."
                    );
                }
            },
        )
        .await
        .with_context(|| {
            format!("clearing house claim failed for '{op}' on device '{serial_owned}'")
        })?;

        Ok(Some(Self {
            inner: CliLeaseInner::Owned { guard },
        }))
    }

    #[must_use]
    pub fn lease(&self) -> &ActiveLease {
        match &self.inner {
            CliLeaseInner::Owned { guard } => guard.lease(),
            CliLeaseInner::External { lease, .. } | CliLeaseInner::WarmTab { lease, .. } => lease,
        }
    }

    #[must_use]
    pub fn slot_mode(&self) -> &SlotMode {
        &self.lease().mode
    }

    /// Returns `true` when this handle was bound to a warm named tab via `--tab <name>`.
    #[must_use]
    pub fn is_warm_tab(&self) -> bool {
        matches!(self.inner, CliLeaseInner::WarmTab { .. })
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_owned(&self) -> bool {
        matches!(self.inner, CliLeaseInner::Owned { .. })
    }

    /// Associates an active virtual display ID with this lease on the broker.
    pub async fn attach_display(&mut self, display_id: u32) -> Result<()> {
        match &mut self.inner {
            CliLeaseInner::Owned { guard } => {
                guard
                    .attach_display(display_id)
                    .await
                    .with_context(|| format!("failed to attach display {display_id} to lease"))?;
            }
            CliLeaseInner::External { client, lease }
            | CliLeaseInner::WarmTab { client, lease } => {
                let updated = client
                    .attach_display(&lease.lease_id, display_id)
                    .await
                    .with_context(|| format!("failed to attach display {display_id} to lease"))?;
                *lease = updated;
            }
        }
        Ok(())
    }

    /// Releases an owned lease explicitly before CLI exit (no-op for `--lease` and `--tab`).
    pub async fn release(self) -> Result<()> {
        match self.inner {
            CliLeaseInner::Owned { guard } => {
                guard
                    .release()
                    .await
                    .context("failed to release clearing house lease")?;
            }
            CliLeaseInner::External { .. } | CliLeaseInner::WarmTab { .. } => {}
        }
        Ok(())
    }
}

fn non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{random_bytes_32, sha256_hex};
    use papz_mobile_proto::start_broker_server;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "papz-cli-ch-{tag}-{}-{}",
            std::process::id(),
            &sha256_hex(&random_bytes_32())[..8]
        ));
        std::fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn resolve_endpoint_precedence_and_defaults() {
        let mut cfg = ClearingHouseConfig::default();

        // 1. Default falls back to default_broker_socket_path().
        let ep_default = resolve_broker_endpoint_with_env(&cfg, None, None, None, None, None)
            .expect("default endpoint");
        assert_eq!(ep_default, BrokerEndpoint::Unix(default_broker_socket_path()));

        // 2. cfg.socket_path overrides default.
        cfg.socket_path = Some("/tmp/from-cfg-sock.sock".to_string());
        let ep_sock = resolve_broker_endpoint_with_env(&cfg, None, None, None, None, None)
            .expect("cfg.socket_path");
        assert_eq!(
            ep_sock,
            BrokerEndpoint::Unix(PathBuf::from("/tmp/from-cfg-sock.sock"))
        );

        // 3. cfg.broker_url overrides cfg.socket_path.
        cfg.broker_url = Some("unix:///tmp/from-cfg-url.sock".to_string());
        let ep_url = resolve_broker_endpoint_with_env(&cfg, None, None, None, None, None)
            .expect("cfg.broker_url");
        assert_eq!(
            ep_url,
            BrokerEndpoint::Unix(PathBuf::from("/tmp/from-cfg-url.sock"))
        );

        // 4. cli_broker overrides cfg.broker_url.
        let ep_cli = resolve_broker_endpoint_with_env(
            &cfg,
            Some("unix:///tmp/from-cli.sock"),
            None,
            None,
            None,
            None,
        )
        .expect("cli_broker");
        assert_eq!(
            ep_cli,
            BrokerEndpoint::Unix(PathBuf::from("/tmp/from-cli.sock"))
        );
    }

    #[test]
    fn resolve_endpoint_lan_tls_token_and_pin_precedence() {
        let dir = temp_test_dir("tls-prec");
        let tok_file = dir.join("broker.token");
        std::fs::write(&tok_file, "  file-token-secret \n").expect("write token file");

        let pin_cfg = "a".repeat(64);
        let pin_env = "b".repeat(64);
        let pin_cli = "c".repeat(64);

        let cfg = ClearingHouseConfig {
            broker_url: Some("tls://127.0.0.1:9443".to_string()),
            lan_token_path: Some(tok_file.display().to_string()),
            lan_tls_pin_sha256: Some(pin_cfg.clone()),
            ..ClearingHouseConfig::default()
        };

        // File token + config pin.
        let ep_file = resolve_broker_endpoint_with_env(&cfg, None, None, None, None, None)
            .expect("resolve from file + cfg");
        assert_eq!(
            ep_file,
            BrokerEndpoint::LanTls {
                addr: "127.0.0.1:9443".to_string(),
                token: "file-token-secret".to_string(),
                pin_sha256: pin_cfg,
            }
        );

        // Env overrides file/config.
        let ep_env = resolve_broker_endpoint_with_env(
            &cfg,
            None,
            None,
            None,
            Some("env-token"),
            Some(&pin_env),
        )
        .expect("resolve from env");
        assert_eq!(
            ep_env,
            BrokerEndpoint::LanTls {
                addr: "127.0.0.1:9443".to_string(),
                token: "env-token".to_string(),
                pin_sha256: pin_env,
            }
        );

        // CLI overrides env + file/config.
        let ep_cli = resolve_broker_endpoint_with_env(
            &cfg,
            Some("tls://127.0.0.1:9444"),
            Some("cli-token"),
            Some(&pin_cli),
            Some("env-token"),
            Some("ignored"),
        )
        .expect("resolve from cli");
        assert_eq!(
            ep_cli,
            BrokerEndpoint::LanTls {
                addr: "127.0.0.1:9444".to_string(),
                token: "cli-token".to_string(),
                pin_sha256: pin_cli,
            }
        );

        // Fail-closed when token or pin missing.
        let bare_cfg = ClearingHouseConfig::default();
        assert!(resolve_broker_endpoint_with_env(
            &bare_cfg,
            Some("tls://127.0.0.1:9443"),
            None,
            Some(&"d".repeat(64)),
            None,
            None,
        )
        .is_err());
        assert!(resolve_broker_endpoint_with_env(
            &bare_cfg,
            Some("tls://127.0.0.1:9443"),
            Some("tok"),
            None,
            None,
            None,
        )
        .is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_queue_priority_and_auto_vdisplay_rules() {
        assert_eq!(parse_queue_priority("high"), Ok(QueuePriority::High));
        assert_eq!(parse_queue_priority("NORMAL"), Ok(QueuePriority::Normal));
        assert_eq!(parse_queue_priority(" low "), Ok(QueuePriority::Low));
        assert!(parse_queue_priority("urgent").is_err());

        for op in [
            "snapshot",
            "tap",
            "type",
            "swipe",
            "key",
            "screenshot",
            "audit",
            "batch",
            "test",
            "launch",
        ] {
            assert!(is_auto_vdisplay_op(op), "{op} should allow auto vdisplay");
            assert_eq!(
                classify_operation(op, Some("com.example.demo"), None, false),
                SlotMode::VirtualDisplay {
                    package: "com.example.demo".to_string()
                }
            );
        }

        assert!(!is_auto_vdisplay_op("install"));
        assert!(!is_auto_vdisplay_op("qa-matrix"));
        assert!(!is_auto_vdisplay_op("logs"));
        assert_eq!(
            classify_operation("logs", Some("com.example.demo"), None, false),
            SlotMode::ReadOnlyShared
        );
        assert_eq!(
            classify_operation("snapshot", Some("com.example.demo"), Some(0), false),
            SlotMode::ExclusiveDevice
        );
        assert_eq!(
            classify_operation("snapshot", Some("com.example.demo"), None, true),
            SlotMode::ExclusiveDevice
        );
    }

    #[test]
    fn resolve_client_host_distinguishes_local_unix_and_lan_tls() {
        assert_eq!(
            resolve_client_host(&BrokerEndpoint::Unix(PathBuf::from("/tmp/x.sock"))),
            DEFAULT_LOCAL_HOST
        );
        let lan_host = resolve_client_host(&BrokerEndpoint::LanTls {
            addr: "127.0.0.1:9443".to_string(),
            token: "tok".to_string(),
            pin_sha256: "a".repeat(64),
        });
        assert!(!lan_host.trim().is_empty());
    }

    #[test]
    fn prepare_daemon_plan_generates_lan_tls_and_token_files() {
        let dir = temp_test_dir("daemon-plan");
        let sock = dir.join("broker.sock");
        let cert = dir.join("broker.crt.pem");
        let key = dir.join("broker.key.pem");
        let tok = dir.join("broker.token");

        let cfg = ClearingHouseConfig::default();
        let plan = prepare_daemon_plan(
            &cfg,
            AdbConfig::default(),
            Some(sock.clone()),
            Some("127.0.0.1:0".to_string()),
            &["127.0.0.1/32".to_string()],
            Some(cert.clone()),
            Some(key.clone()),
            Some(tok.clone()),
            Some(4),
            None,
        )
        .expect("prepare daemon plan");

        assert_eq!(plan.server_options.socket_path, sock);
        assert_eq!(plan.server_options.scheduler_config.max_virtual_displays, 4);
        assert_eq!(plan.lan_pin_sha256.as_deref().map(str::len), Some(64));
        assert!(cert.exists());
        assert!(key.exists());
        assert!(tok.exists());
        assert_eq!(plan.allowed_cidrs, vec!["127.0.0.1/32".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cli_broker_lease_and_watch_provider_roundtrip() {
        let dir = temp_test_dir("roundtrip");
        let sock = dir.join("broker.sock");

        let handle = start_broker_server(BrokerServerOptions {
            socket_path: sock.clone(),
            ..BrokerServerOptions::default()
        })
        .await
        .expect("start temp unix broker");

        let cfg = ClearingHouseConfig {
            socket_path: Some(sock.display().to_string()),
            ..ClearingHouseConfig::default()
        };

        // 0. `connect_broker(..., true)` connects cleanly to the running Unix broker and returns status.
        let direct_client = connect_broker(&cfg, None, None, None, true)
            .await
            .expect("connect_broker to running unix broker");
        let initial_snap = direct_client.status(None).await.expect("initial status");
        assert_eq!(initial_snap.total_active_leases, 0);
        assert_eq!(initial_snap.broker.mode, "unix");

        // `connect_broker(..., false)` against a nonexistent Unix socket yields `is_local_broker_not_running`.
        let missing_cfg = ClearingHouseConfig {
            socket_path: Some(dir.join("missing.sock").display().to_string()),
            ..ClearingHouseConfig::default()
        };
        let missing_client = connect_broker(&missing_cfg, None, None, None, false)
            .await
            .expect("build client for missing socket");
        let missing_err = missing_client
            .status(None)
            .await
            .expect_err("missing socket must fail");
        assert!(is_local_broker_not_running(&missing_err));

        // 1. `--no-broker` bypass returns None.
        let bypass_opts = CliBrokerOptions {
            no_broker: true,
            ..CliBrokerOptions::default()
        };
        assert!(CliBrokerLease::acquire(
            &cfg,
            &bypass_opts,
            "emulator-5554",
            "snapshot",
            Some("com.example.alpha"),
            None,
        )
        .await
        .expect("no-broker acquire")
        .is_none());

        // 1b. `--tab` with `--no-broker` or `clearinghouse.enabled = false` must fail closed.
        let tab_no_broker_opts = CliBrokerOptions {
            tab_name: Some("warm-1".to_string()),
            no_broker: true,
            ..CliBrokerOptions::default()
        };
        assert!(
            CliBrokerLease::acquire(
                &cfg,
                &tab_no_broker_opts,
                "emulator-5554",
                "snapshot",
                None,
                None,
            )
            .await
            .is_err(),
            "--tab with --no-broker must fail closed"
        );
        let disabled_cfg = ClearingHouseConfig {
            enabled: false,
            ..cfg.clone()
        };
        let tab_only_opts = CliBrokerOptions {
            tab_name: Some("warm-1".to_string()),
            ..CliBrokerOptions::default()
        };
        assert!(
            CliBrokerLease::acquire(
                &disabled_cfg,
                &tab_only_opts,
                "emulator-5554",
                "snapshot",
                None,
                None,
            )
            .await
            .is_err(),
            "--tab with clearinghouse.enabled=false must fail closed"
        );

        // 2. Owned per-command lease acquires VirtualDisplay slot and attaches display_id.
        let opts = CliBrokerOptions {
            agent_id: Some("test-cli".to_string()),
            ..CliBrokerOptions::default()
        };
        let mut owned = CliBrokerLease::acquire(
            &cfg,
            &opts,
            "emulator-5554",
            "snapshot",
            Some("com.example.alpha"),
            None,
        )
        .await
        .expect("owned acquire")
        .expect("lease granted");
        assert!(owned.is_owned());
        assert_eq!(
            owned.slot_mode(),
            &SlotMode::VirtualDisplay {
                package: "com.example.alpha".to_string()
            }
        );
        owned.attach_display(7).await.expect("attach display 7");
        assert_eq!(owned.lease().display_id, Some(7));
        let active_lease_id = owned.lease().lease_id.clone();

        // 3. Watch status provider sees the active lease & attached display without blocking.
        let provider = build_watch_clearinghouse_provider(cfg.clone(), None, None, None, false);
        let snap = (provider)().await.expect("watch status snapshot");
        assert_eq!(snap.total_active_leases, 1);
        assert_eq!(snap.devices[0].active_leases[0].lease_id, active_lease_id);
        assert_eq!(snap.devices[0].active_leases[0].display_id, Some(7));

        // 4. External `--lease <id>` heartbeats without claiming or releasing on drop/release.
        let ext_opts = CliBrokerOptions {
            lease_id: Some(active_lease_id.clone()),
            ..CliBrokerOptions::default()
        };
        let ext = CliBrokerLease::acquire(
            &cfg,
            &ext_opts,
            "emulator-5554",
            "tap",
            None,
            None,
        )
        .await
        .expect("external lease heartbeat")
        .expect("external lease active");
        assert!(!ext.is_owned());
        ext.release().await.expect("external release is no-op");

        // Lease must still be active after external release.
        let snap_after_ext = (provider)().await.expect("snapshot after external release");
        assert_eq!(snap_after_ext.total_active_leases, 1);

        // 5. Releasing owned lease clears active leases.
        owned.release().await.expect("release owned lease");
        let snap_empty = (provider)().await.expect("snapshot after owned release");
        assert_eq!(snap_empty.total_active_leases, 0);

        // 6. Warm named tab (`--tab <name>`) lookup, heartbeat, detach, and non-destructive release.
        let tab_req = ClaimRequest {
            device_serial: "emulator-5554".to_string(),
            mode: SlotMode::VirtualDisplay {
                package: "com.example.warm".to_string(),
            },
            priority: QueuePriority::Normal,
            agent_id: "tab-opener".to_string(),
            label: "tab:warm-1".to_string(),
            pid: None,
            host: DEFAULT_LOCAL_HOST.to_string(),
            ttl_secs: Some(120),
            display_id: None,
            tab_name: Some("warm-1".to_string()),
            keep_alive: true,
        };
        let mut tab_guard = ClearingHouseLeaseGuard::acquire(
            direct_client.clone(),
            tab_req,
            Duration::from_secs(5),
            |_, _| {},
        )
        .await
        .expect("claim warm tab");
        tab_guard.attach_display(11).await.expect("attach display 11");
        let detached_lease = tab_guard.detach();
        assert_eq!(detached_lease.tab_name.as_deref(), Some("warm-1"));
        assert!(detached_lease.keep_alive);
        assert_eq!(detached_lease.display_id, Some(11));

        let tab_opts = CliBrokerOptions {
            tab_name: Some("warm-1".to_string()),
            ..CliBrokerOptions::default()
        };
        let warm_bound = CliBrokerLease::acquire(
            &cfg,
            &tab_opts,
            "emulator-5554",
            "snapshot",
            None,
            None,
        )
        .await
        .expect("acquire warm tab")
        .expect("warm tab lease");
        assert!(warm_bound.is_warm_tab());
        assert!(!warm_bound.is_owned());
        assert_eq!(warm_bound.lease().display_id, Some(11));
        assert_eq!(warm_bound.lease().tab_name.as_deref(), Some("warm-1"));
        warm_bound.release().await.expect("warm tab release is no-op");

        // Warm tab must remain alive and listed after CLI command exits.
        let tabs = direct_client
            .list_tabs(Some("emulator-5554"))
            .await
            .expect("list_tabs");
        assert_eq!(tabs.len(), 1);
        assert_eq!(tabs[0].tab_name.as_deref(), Some("warm-1"));
        assert_eq!(tabs[0].display_id, Some(11));

        // Clean up warm tab explicitly.
        let _ = direct_client
            .release(&detached_lease.lease_id)
            .await
            .expect("release warm tab");

        handle.shutdown().await.expect("shutdown temp broker");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_auto_and_tab_virtual_display_specs_use_config_defaults() {
        let default_cfg = ClearingHouseConfig::default();
        let spec = default_auto_virtual_display_spec(&default_cfg, "com.example.demo");
        assert_eq!(spec.width, 720);
        assert_eq!(spec.height, 1600);
        assert_eq!(spec.density_dpi, 320);
        assert_eq!(spec.name, "papz-ch-com.example.demo");

        let custom_cfg = ClearingHouseConfig {
            default_vd_width: 1080,
            default_vd_height: 2400,
            default_vd_dpi: 420,
            ..ClearingHouseConfig::default()
        };
        let tab_spec = build_tab_virtual_display_spec(&custom_cfg, "work-tab", None, None)
            .expect("default tab spec");
        assert_eq!(tab_spec.width, 1080);
        assert_eq!(tab_spec.height, 2400);
        assert_eq!(tab_spec.density_dpi, 420);
        assert_eq!(tab_spec.name, "papz-tab-work-tab");

        let (w, h) = parse_vd_size_wxh("900x1800").expect("parse WxH");
        assert_eq!((w, h), (900, 1800));
        assert!(parse_vd_size_wxh("bad").is_err());
        assert!(parse_vd_size_wxh("64x64").is_err());

        let override_spec =
            build_tab_virtual_display_spec(&default_cfg, "custom", Some((w, h)), Some(280))
                .expect("override tab spec");
        assert_eq!(override_spec.width, 900);
        assert_eq!(override_spec.height, 1800);
        assert_eq!(override_spec.density_dpi, 280);
    }
}
