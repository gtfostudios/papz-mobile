//! 4-tier TOML v1.1 configuration (`CLI > ENV > TOML > Default`).

use crate::net::IpCidr;
use crate::sec::redact_secrets;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Top-level `papz-mobile` configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MobileConfig {
    pub adb: AdbConfig,
    pub ios: IosConfig,
    pub network: NetworkConfig,
    pub policy: PolicyConfig,
    pub capture: CaptureConfig,
    pub mcp: McpConfig,
    pub clearinghouse: ClearingHouseConfig,
    #[serde(default)]
    pub farm: FarmConfig,
    #[serde(default)]
    pub inventory: InventoryConfig,
}

/// `[inventory]` optional local TOML device inventory file (`[test_hardware.*]` / `[devices.*]`)
/// used for friendly `-s <alias>` resolution and fast Tier-0 LAN discovery seeding.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct InventoryConfig {
    /// Optional explicit path to a TOML inventory file (falls back to `~/.config/papz-mobile/devices.toml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// `[ios]` physical USB (`usbmuxd`), runner endpoint, and CoreDevice capability preferences.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct IosConfig {
    /// Optional `usbmuxd` override (`unix:///var/run/usbmuxd` or `host:port`, e.g. Windows Desktop `127.0.0.1:27015`).
    pub usbmuxd_addr: Option<String>,
    /// Optional direct `PapzIosRunner` endpoint (`127.0.0.1:8468`, `<lan-ip>:8468`, or `usb:<id>[:<port>]`).
    /// Accepts TOML alias `runner_url` alongside `runner_addr`.
    #[serde(alias = "runner_url")]
    pub runner_addr: Option<String>,
    /// Default on-device/loopback TCP port for `PapzIosRunner` (default `8468`).
    pub runner_port: u16,
    /// Optional Personalized Developer Disk Image (`DDI`) cache directory override.
    pub ddi_dir: Option<String>,
    /// Prefer native Apple CoreDevice services (`universalhidservice`/`displayservice`) on iOS/iPadOS 26+.
    pub prefer_coredevice_native: bool,
}

impl Default for IosConfig {
    fn default() -> Self {
        Self {
            usbmuxd_addr: None,
            runner_addr: None,
            runner_port: 8468,
            ddi_dir: None,
            prefer_coredevice_native: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdbConfig {
    pub host: String,
    pub port: u16,
    pub connect_timeout_ms: u64,
    pub command_timeout_ms: u64,
    pub auto_start_server: bool,
    /// Automatically query paired Companion App (`:8466/api/status`) and run `adb connect` when
    /// 0 online Android devices are present or a requested Android target is offline/missing.
    pub auto_reconnect: bool,
    /// Automatically wake sleeping Android physical displays (`KEYCODE_WAKEUP`) before visual or
    /// interactive commands (`snap`, `shot`, `tap`, `swipe`, `type`, `launch`, `watch`).
    pub auto_wake: bool,
}

impl Default for AdbConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 5037,
            connect_timeout_ms: 3_000,
            command_timeout_ms: 15_000,
            auto_start_server: true,
            auto_reconnect: true,
            auto_wake: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    /// Private LAN / loopback CIDRs permitted for Wireless ADB `connect` and `pair`.
    pub allowed_wireless_cidrs: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            allowed_wireless_cidrs: vec![
                "127.0.0.0/8".to_string(),
                "::1/128".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub read_only: bool,
    pub enforce_package_allowlist: bool,
    pub require_lease: bool,
    pub require_biometric_lease: bool,
    pub allowed_packages: Vec<String>,
    pub scrub_passwords: bool,
    pub redact_secrets: bool,
    pub lock_dir: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            read_only: false,
            enforce_package_allowlist: false,
            require_lease: false,
            require_biometric_lease: false,
            allowed_packages: vec![
                "com.gtfostudios.*".to_string(),
                "com.android.permissioncontroller".to_string(),
                "com.google.android.permissioncontroller".to_string(),
            ],
            scrub_passwords: true,
            redact_secrets: true,
            lock_dir: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CaptureConfig {
    pub default_format: String,
    pub default_quality: u8,
    pub default_max_dimension: u32,
    pub settle_quiet_ms: u64,
    pub settle_timeout_ms: u64,
    pub settle_max_hamming: u32,
    pub max_snapshot_chars: usize,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            default_format: "webp".to_string(),
            default_quality: 80,
            default_max_dimension: 720,
            settle_quiet_ms: 200,
            settle_timeout_ms: 2_500,
            settle_max_hamming: 2,
            max_snapshot_chars: 24_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpConfig {
    /// `"standard"` (all `mobile_*` tools) or `"code"` (token-lean 2-tool batch profile).
    pub mode: String,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            mode: "standard".to_string(),
        }
    }
}

/// Default headless virtual-display width for Clearing House auto-provisioned tabs.
pub const DEFAULT_VD_WIDTH: u32 = 720;

/// Default headless virtual-display height for Clearing House auto-provisioned tabs.
pub const DEFAULT_VD_HEIGHT: u32 = 1600;

/// Default headless virtual-display density DPI for Clearing House auto-provisioned tabs.
pub const DEFAULT_VD_DPI: u32 = 320;

const fn default_vd_width() -> u32 {
    DEFAULT_VD_WIDTH
}

const fn default_vd_height() -> u32 {
    DEFAULT_VD_HEIGHT
}

const fn default_vd_dpi() -> u32 {
    DEFAULT_VD_DPI
}

/// `[clearinghouse]` broker and multi-agent slot scheduling configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClearingHouseConfig {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_url: Option<String>,
    pub default_ttl_secs: u64,
    pub wait_timeout_secs: u64,
    pub max_virtual_displays: usize,
    pub starvation_threshold_secs: u64,
    #[serde(default = "default_vd_width")]
    pub default_vd_width: u32,
    #[serde(default = "default_vd_height")]
    pub default_vd_height: u32,
    #[serde(default = "default_vd_dpi")]
    pub default_vd_dpi: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_listen_addr: Option<String>,
    pub lan_allowed_cidrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_token_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_tls_cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_tls_key_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_tls_pin_sha256: Option<String>,
}

impl Default for ClearingHouseConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            socket_path: None,
            broker_url: None,
            default_ttl_secs: 120,
            wait_timeout_secs: 90,
            max_virtual_displays: 3,
            starvation_threshold_secs: 30,
            default_vd_width: DEFAULT_VD_WIDTH,
            default_vd_height: DEFAULT_VD_HEIGHT,
            default_vd_dpi: DEFAULT_VD_DPI,
            lan_listen_addr: None,
            lan_allowed_cidrs: vec![
                "127.0.0.1/32".to_string(),
                "::1/128".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            lan_token_path: None,
            lan_tls_cert_path: None,
            lan_tls_key_path: None,
            lan_tls_pin_sha256: None,
        }
    }
}

/// `[farm]` remote Device Farm server and client configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FarmConfig {
    /// Remote farm target URL (e.g. `tls://192.168.1.50:8469` or `farm://192.168.1.50:8469`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_url: Option<String>,
    /// Optional path to bearer token file for authenticating to a remote farm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_token_path: Option<String>,
    /// Optional SHA-256 TLS certificate pin (64 hex chars, optional `sha256:` prefix) for remote farm.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_tls_pin_sha256: Option<String>,
    /// Socket address to bind when hosting a farm daemon.
    pub listen_addr: String,
    /// Private LAN / loopback CIDRs permitted to connect to a hosted farm daemon.
    pub allowed_cidrs: Vec<String>,
    /// Optional override for the hosted farm bearer token file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_path: Option<String>,
    /// Optional override for the hosted farm TLS certificate file path (DER).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,
    /// Optional override for the hosted farm TLS private key file path (DER).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,
    /// Whether the hosted farm daemon advertises itself over LAN mDNS.
    pub advertise_mdns: bool,
    /// Default device lease TTL in seconds for farm clients (must be `>= 10`).
    pub default_lease_ttl_secs: u64,
    /// Optional idle timeout in seconds after which unleased farm devices are put to sleep
    /// (`MobileKey::Sleep`) and automatically woken on the next RPC (`0` = disabled).
    #[serde(default)]
    pub idle_sleep_secs: u64,
    /// Optional human-readable host name advertised by the farm daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
}

impl Default for FarmConfig {
    fn default() -> Self {
        Self {
            remote_url: None,
            remote_token_path: None,
            remote_tls_pin_sha256: None,
            listen_addr: "0.0.0.0:8469".to_string(),
            allowed_cidrs: vec![
                "127.0.0.1/32".to_string(),
                "::1/128".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            token_path: None,
            tls_cert_path: None,
            tls_key_path: None,
            advertise_mdns: true,
            default_lease_ttl_secs: 300,
            idle_sleep_secs: 0,
            host_name: None,
        }
    }
}

/// Resolves the default directory storing Device Farm runtime state (token and TLS material).
///
/// Precedence:
/// 1. `$XDG_STATE_HOME/papz-mobile/farm`
/// 2. `$HOME/.local/state/papz-mobile/farm`
/// 3. `<std::env::temp_dir()>/papz-mobile-farm`
#[must_use]
pub fn default_farm_dir() -> PathBuf {
    resolve_farm_dir(
        std::env::var("XDG_STATE_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::temp_dir(),
    )
}

fn resolve_farm_dir(xdg_state: Option<&str>, home: Option<&str>, temp_dir: PathBuf) -> PathBuf {
    if let Some(state_dir) = xdg_state.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(state_dir).join("papz-mobile").join("farm");
    }
    if let Some(home_dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(home_dir)
            .join(".local")
            .join("state")
            .join("papz-mobile")
            .join("farm");
    }
    temp_dir.join("papz-mobile-farm")
}

/// Resolves the default Device Farm bearer token file path.
#[must_use]
pub fn default_farm_token_path() -> PathBuf {
    default_farm_dir().join("farm.token")
}

/// Resolves the default Device Farm TLS certificate path (DER).
#[must_use]
pub fn default_farm_tls_cert_path() -> PathBuf {
    default_farm_dir().join("farm-cert.der")
}

/// Resolves the default Device Farm TLS private key path (DER).
#[must_use]
pub fn default_farm_tls_key_path() -> PathBuf {
    default_farm_dir().join("farm-key.der")
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML config {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("environment override error: {0}")]
    Env(String),
    #[error("invalid configuration:\n{0}")]
    Validation(String),
}

/// Loaded configuration plus its discovered source path (if any).
#[derive(Debug, Clone)]
pub struct LoadedConfig {
    pub config: MobileConfig,
    pub source_path: Option<PathBuf>,
}

impl MobileConfig {
    /// Loads configuration with 4-tier precedence (`CLI > PAPZ_MOBILE_* > TOML > Default`).
    pub fn load(cli_config: Option<&Path>) -> Result<LoadedConfig, ConfigError> {
        let cwd = std::env::current_dir().ok();
        let discovered = discover_config_path("papz-mobile", cli_config, cwd.as_deref());
        let (mut cfg, source_path) = match discovered {
            Some(p) => {
                let raw = std::fs::read_to_string(&p).map_err(|source| ConfigError::Io {
                    path: p.clone(),
                    source,
                })?;
                let parsed: Self = toml::from_str(&raw).map_err(|source| ConfigError::Toml {
                    path: p.clone(),
                    source,
                })?;
                (parsed, Some(p))
            }
            None => (Self::default(), None),
        };

        // Apply strict PAPZ_MOBILE_* environment overrides.
        let mut env = EnvOverrides::from_env("PAPZ_MOBILE");
        if let Some(host) = env.get_string("adb_host") {
            cfg.adb.host = host;
        }
        if let Some(port) = env.get_u16("adb_port").map_err(ConfigError::Env)? {
            cfg.adb.port = port;
        }
        if let Some(ro) = env.get_bool("read_only").map_err(ConfigError::Env)? {
            cfg.policy.read_only = ro;
        }
        if let Some(enforce) = env
            .get_bool("enforce_package_allowlist")
            .map_err(ConfigError::Env)?
        {
            cfg.policy.enforce_package_allowlist = enforce;
        }
        if let Some(req_lease) = env.get_bool("require_lease").map_err(ConfigError::Env)? {
            cfg.policy.require_lease = req_lease;
        }
        if let Some(req_bio) = env
            .get_bool("require_biometric_lease")
            .map_err(ConfigError::Env)?
        {
            cfg.policy.require_biometric_lease = req_bio;
        }
        if let Some(fmt) = env.get_string("capture_format") {
            cfg.capture.default_format = fmt;
        }
        if let Some(mode) = env.get_string("mcp_mode") {
            cfg.mcp.mode = mode;
        }
        if let Some(lock_dir) = env.get_string("lock_dir") {
            cfg.policy.lock_dir = lock_dir;
        }
        if let Some(sock) = env.get_string("broker_sock") {
            let trimmed = sock.trim();
            cfg.clearinghouse.socket_path = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(url) = env.get_string("broker_url") {
            let trimmed = url.trim();
            cfg.clearinghouse.broker_url = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(enabled) = env
            .get_bool("clearinghouse_enabled")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.enabled = enabled;
        }
        if let Some(ttl) = env
            .get_u64("clearinghouse_default_ttl_secs")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_ttl_secs = ttl;
        }
        if let Some(wait) = env
            .get_u64("clearinghouse_wait_timeout_secs")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.wait_timeout_secs = wait;
        }
        if let Some(max_vd) = env
            .get_usize("clearinghouse_max_virtual_displays")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.max_virtual_displays = max_vd;
        }
        if let Some(starv) = env
            .get_u64("clearinghouse_starvation_threshold_secs")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.starvation_threshold_secs = starv;
        }
        if let Some(w) = env
            .get_u32("clearinghouse_default_vd_width")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_vd_width = w;
        }
        if let Some(w) = env
            .get_u32("clearinghouse_vd_width")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_vd_width = w;
        }
        if let Some(h) = env
            .get_u32("clearinghouse_default_vd_height")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_vd_height = h;
        }
        if let Some(h) = env
            .get_u32("clearinghouse_vd_height")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_vd_height = h;
        }
        if let Some(dpi) = env
            .get_u32("clearinghouse_default_vd_dpi")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_vd_dpi = dpi;
        }
        if let Some(dpi) = env
            .get_u32("clearinghouse_vd_dpi")
            .map_err(ConfigError::Env)?
        {
            cfg.clearinghouse.default_vd_dpi = dpi;
        }
        if let Some(addr) = env.get_string("clearinghouse_lan_listen_addr") {
            let trimmed = addr.trim();
            cfg.clearinghouse.lan_listen_addr = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(tok_path) = env.get_string("clearinghouse_lan_token_path") {
            let trimmed = tok_path.trim();
            cfg.clearinghouse.lan_token_path =
                (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(pin) = env.get_string("clearinghouse_lan_tls_pin_sha256") {
            let trimmed = pin.trim();
            cfg.clearinghouse.lan_tls_pin_sha256 =
                (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        // CLI/MCP Clearing House runtime env overrides (consumed cleanly so `finish_strict()` passes).
        if let Some(broker) = env.get_string("broker") {
            let trimmed = broker.trim();
            if !trimmed.is_empty() {
                cfg.clearinghouse.broker_url = Some(trimmed.to_string());
            }
        }
        if let Some(pin) = env.get_string("broker_pin") {
            let trimmed = pin.trim();
            if !trimmed.is_empty() {
                cfg.clearinghouse.lan_tls_pin_sha256 = Some(trimmed.to_string());
            }
        }
        if let Some(true) = env.get_bool("no_broker").map_err(ConfigError::Env)? {
            cfg.clearinghouse.enabled = false;
        }
        if let Some(usbmux) = env.get_string("ios_usbmuxd_addr") {
            let trimmed = usbmux.trim();
            cfg.ios.usbmuxd_addr = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(runner) = env.get_string("ios_runner_addr") {
            let trimmed = runner.trim();
            cfg.ios.runner_addr = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(runner) = env.get_string("ios_runner_url") {
            let trimmed = runner.trim();
            cfg.ios.runner_addr = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(port) = env.get_u16("ios_runner_port").map_err(ConfigError::Env)? {
            cfg.ios.runner_port = port;
        }
        if let Some(ddi) = env.get_string("ios_ddi_dir") {
            let trimmed = ddi.trim();
            cfg.ios.ddi_dir = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(prefer) = env
            .get_bool("ios_prefer_coredevice_native")
            .map_err(ConfigError::Env)?
        {
            cfg.ios.prefer_coredevice_native = prefer;
        }
        // Device Farm environment overrides (`PAPZ_MOBILE_REMOTE*` / `PAPZ_MOBILE_FARM_*`).
        if let Some(url) = env.get_string("farm_url") {
            let trimmed = url.trim();
            cfg.farm.remote_url = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(remote) = env.get_string("remote") {
            let trimmed = remote.trim();
            if !trimmed.is_empty() {
                cfg.farm.remote_url = Some(trimmed.to_string());
            }
        }
        if let Some(pin) = env.get_string("farm_pin") {
            let trimmed = pin.trim();
            cfg.farm.remote_tls_pin_sha256 = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        if let Some(pin) = env.get_string("remote_pin") {
            let trimmed = pin.trim();
            if !trimmed.is_empty() {
                cfg.farm.remote_tls_pin_sha256 = Some(trimmed.to_string());
            }
        }
        if let Some(listen) = env.get_string("farm_listen") {
            let trimmed = listen.trim();
            if !trimmed.is_empty() {
                cfg.farm.listen_addr = trimmed.to_string();
            }
        }
        if let Some(mdns) = env.get_bool("farm_mdns").map_err(ConfigError::Env)? {
            cfg.farm.advertise_mdns = mdns;
        }
        if let Some(auto_reconnect) = env.get_bool("auto_reconnect").map_err(ConfigError::Env)? {
            cfg.adb.auto_reconnect = auto_reconnect;
        }
        if let Some(auto_wake) = env.get_bool("auto_wake").map_err(ConfigError::Env)? {
            cfg.adb.auto_wake = auto_wake;
        }
        if let Some(true) = env.get_bool("no_auto_wake").map_err(ConfigError::Env)? {
            cfg.adb.auto_wake = false;
        }
        if let Some(inv_path) = env.get_string("inventory") {
            let trimmed = inv_path.trim();
            cfg.inventory.path = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
        // Consumed by CLI/MCP at runtime; never persisted into MobileConfig (keeps `--dump-config` secret-safe).
        let _ = env.get_string("lease");
        let _ = env.get_string("tab");
        let _ = env.get_string("broker_token");
        let _ = env.get_string("remote_token");
        let _ = env.get_string("farm_token");
        let _ = env.get_string("agent");
        let _ = env.get_string("ios_auto_start");
        env.finish_strict().map_err(ConfigError::Env)?;

        cfg.validate()?;
        Ok(LoadedConfig {
            config: cfg,
            source_path,
        })
    }

    /// Fail-closed validation accumulating all startup errors in one pass.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors: Vec<String> = Vec::new();
        if self.adb.host.trim().is_empty() {
            errors.push("adb.host: must not be empty".to_string());
        }
        if self.adb.port == 0 {
            errors.push("adb.port: must be in 1..=65535".to_string());
        }
        if self.ios.runner_port == 0 {
            errors.push("ios.runner_port: must be in 1..=65535".to_string());
        }
        if !(100..=60_000).contains(&self.adb.connect_timeout_ms) {
            errors.push(format!(
                "adb.connect_timeout_ms: {} out of range 100..=60000",
                self.adb.connect_timeout_ms
            ));
        }
        if !(500..=300_000).contains(&self.adb.command_timeout_ms) {
            errors.push(format!(
                "adb.command_timeout_ms: {} out of range 500..=300000",
                self.adb.command_timeout_ms
            ));
        }
        if !(40..=100).contains(&self.capture.default_quality) {
            errors.push(format!(
                "capture.default_quality: {} out of range 40..=100",
                self.capture.default_quality
            ));
        }
        if !(1_024..=512_000).contains(&self.capture.max_snapshot_chars) {
            errors.push(format!(
                "capture.max_snapshot_chars: {} out of range 1024..=512000",
                self.capture.max_snapshot_chars
            ));
        }

        let fmt = self.capture.default_format.to_ascii_lowercase();
        if fmt != "webp" && fmt != "png" {
            errors.push(format!(
                "capture.default_format: must be \"webp\" or \"png\", got {:?}",
                self.capture.default_format
            ));
        }

        let mode = self.mcp.mode.to_ascii_lowercase();
        if mode != "standard" && mode != "code" {
            errors.push(format!(
                "mcp.mode: must be \"standard\" or \"code\", got {:?}",
                self.mcp.mode
            ));
        }

        for cidr in &self.network.allowed_wireless_cidrs {
            if IpCidr::parse(cidr).is_none() {
                errors.push(format!(
                    "network.allowed_wireless_cidrs: invalid CIDR entry: {cidr:?}"
                ));
            }
        }

        if !(1..=16).contains(&self.clearinghouse.max_virtual_displays) {
            errors.push(format!(
                "clearinghouse.max_virtual_displays: {} out of range 1..=16",
                self.clearinghouse.max_virtual_displays
            ));
        }
        if !(5..=3_600).contains(&self.clearinghouse.default_ttl_secs) {
            errors.push(format!(
                "clearinghouse.default_ttl_secs: {} out of range 5..=3600",
                self.clearinghouse.default_ttl_secs
            ));
        }
        if !(1..=3_600).contains(&self.clearinghouse.wait_timeout_secs) {
            errors.push(format!(
                "clearinghouse.wait_timeout_secs: {} out of range 1..=3600",
                self.clearinghouse.wait_timeout_secs
            ));
        }
        if !(1..=600).contains(&self.clearinghouse.starvation_threshold_secs) {
            errors.push(format!(
                "clearinghouse.starvation_threshold_secs: {} out of range 1..=600",
                self.clearinghouse.starvation_threshold_secs
            ));
        }
        if !(128..=4_096).contains(&self.clearinghouse.default_vd_width) {
            errors.push(format!(
                "clearinghouse.default_vd_width: {} out of range 128..=4096",
                self.clearinghouse.default_vd_width
            ));
        }
        if !(128..=4_096).contains(&self.clearinghouse.default_vd_height) {
            errors.push(format!(
                "clearinghouse.default_vd_height: {} out of range 128..=4096",
                self.clearinghouse.default_vd_height
            ));
        }
        if !(72..=640).contains(&self.clearinghouse.default_vd_dpi) {
            errors.push(format!(
                "clearinghouse.default_vd_dpi: {} out of range 72..=640",
                self.clearinghouse.default_vd_dpi
            ));
        }
        for cidr in &self.clearinghouse.lan_allowed_cidrs {
            if IpCidr::parse(cidr).is_none() {
                errors.push(format!(
                    "clearinghouse.lan_allowed_cidrs: invalid CIDR entry: {cidr:?}"
                ));
            }
        }
        if let Some(pin) = &self.clearinghouse.lan_tls_pin_sha256 {
            let clean = pin
                .trim()
                .strip_prefix("sha256:")
                .unwrap_or(pin.trim());
            if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                errors.push(format!(
                    "clearinghouse.lan_tls_pin_sha256: must be 64 hex chars (optional 'sha256:' prefix), got {pin:?}"
                ));
            }
        }

        for cidr in &self.farm.allowed_cidrs {
            if IpCidr::parse(cidr).is_none() {
                errors.push(format!(
                    "farm.allowed_cidrs: invalid CIDR entry: {cidr:?}"
                ));
            }
        }
        if self.farm.default_lease_ttl_secs < 10 {
            errors.push(format!(
                "farm.default_lease_ttl_secs: {} must be >= 10",
                self.farm.default_lease_ttl_secs
            ));
        }
        if self.farm.idle_sleep_secs != 0 && !(10..=86_400).contains(&self.farm.idle_sleep_secs) {
            errors.push(format!(
                "farm.idle_sleep_secs: {} must be 0 (disabled) or within 10..=86400",
                self.farm.idle_sleep_secs
            ));
        }
        if let Some(pin) = &self.farm.remote_tls_pin_sha256 {
            let trimmed = pin.trim();
            if !trimmed.is_empty() {
                let clean = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
                if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                    errors.push(format!(
                        "farm.remote_tls_pin_sha256: must be 64 hex chars (optional 'sha256:' prefix), got {pin:?}"
                    ));
                }
            }
        }
        if let Some(url) = &self.farm.remote_url {
            let trimmed = url.trim();
            if !trimmed.is_empty()
                && !(trimmed.starts_with("tls://") || trimmed.starts_with("farm://"))
            {
                errors.push(format!(
                    "farm.remote_url: must start with \"tls://\" or \"farm://\", got {url:?}"
                ));
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors.join("\n")))
        }
    }

    /// Serializes the active config as redacted TOML for `--dump-config`.
    #[must_use]
    pub fn dump_redacted_toml(&self) -> String {
        let raw = toml::to_string_pretty(self).unwrap_or_default();
        redact_secrets(&raw)
    }

    /// Resolves the directory used for exclusive per-device lockfiles.
    #[must_use]
    pub fn resolved_lock_dir(&self) -> PathBuf {
        if !self.policy.lock_dir.trim().is_empty() {
            PathBuf::from(self.policy.lock_dir.trim())
        } else {
            std::env::temp_dir().join("papz-mobile-locks")
        }
    }
}

fn discover_config_path(app: &str, cli_path: Option<&Path>, cwd: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = cli_path {
        return Some(p.to_path_buf());
    }
    let env_key = format!("{}_CONFIG", app.to_ascii_uppercase().replace('-', "_"));
    if let Ok(val) = std::env::var(&env_key) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Some(dir) = cwd {
        let local = dir.join(format!("{app}.toml"));
        if local.is_file() {
            return Some(local);
        }
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let candidate = PathBuf::from(xdg).join(app).join("config.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let candidate = PathBuf::from(home)
            .join(".config")
            .join(app)
            .join("config.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

struct EnvOverrides {
    prefix: String,
    remaining: BTreeMap<String, String>,
}

impl EnvOverrides {
    fn from_env(prefix: &str) -> Self {
        let full = format!("{prefix}_");
        let mut remaining = BTreeMap::new();
        for (k, v) in std::env::vars() {
            if let Some(suffix) = k.strip_prefix(&full) {
                let norm = suffix.to_ascii_lowercase();
                if norm != "config" {
                    remaining.insert(norm, v);
                }
            }
        }
        Self {
            prefix: prefix.to_string(),
            remaining,
        }
    }

    fn get_string(&mut self, key: &str) -> Option<String> {
        self.remaining.remove(&key.to_ascii_lowercase())
    }

    fn get_u16(&mut self, key: &str) -> Result<Option<u16>, String> {
        match self.get_string(key) {
            Some(v) => v
                .trim()
                .parse::<u16>()
                .map(Some)
                .map_err(|_| format!("{}_{}: invalid u16 {:?}", self.prefix, key.to_ascii_uppercase(), v)),
            None => Ok(None),
        }
    }

    fn get_u32(&mut self, key: &str) -> Result<Option<u32>, String> {
        match self.get_string(key) {
            Some(v) => v
                .trim()
                .parse::<u32>()
                .map(Some)
                .map_err(|_| format!("{}_{}: invalid u32 {:?}", self.prefix, key.to_ascii_uppercase(), v)),
            None => Ok(None),
        }
    }

    fn get_u64(&mut self, key: &str) -> Result<Option<u64>, String> {
        match self.get_string(key) {
            Some(v) => v
                .trim()
                .parse::<u64>()
                .map(Some)
                .map_err(|_| format!("{}_{}: invalid u64 {:?}", self.prefix, key.to_ascii_uppercase(), v)),
            None => Ok(None),
        }
    }

    fn get_usize(&mut self, key: &str) -> Result<Option<usize>, String> {
        match self.get_string(key) {
            Some(v) => v
                .trim()
                .parse::<usize>()
                .map(Some)
                .map_err(|_| {
                    format!(
                        "{}_{}: invalid usize {:?}",
                        self.prefix,
                        key.to_ascii_uppercase(),
                        v
                    )
                }),
            None => Ok(None),
        }
    }

    fn get_bool(&mut self, key: &str) -> Result<Option<bool>, String> {
        match self.get_string(key) {
            Some(v) => match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Ok(Some(true)),
                "0" | "false" | "no" | "off" => Ok(Some(false)),
                _ => Err(format!(
                    "{}_{}: invalid boolean {:?}",
                    self.prefix,
                    key.to_ascii_uppercase(),
                    v
                )),
            },
            None => Ok(None),
        }
    }

    fn finish_strict(self) -> Result<(), String> {
        if self.remaining.is_empty() {
            return Ok(());
        }
        let unknown: Vec<String> = self
            .remaining
            .keys()
            .map(|k| format!("{}_{}", self.prefix, k.to_ascii_uppercase()))
            .collect();
        Err(format!("unknown environment variable(s): {}", unknown.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Serialize tests that mutate process-global PAPZ_MOBILE_* env vars.
    static ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct EnvGuard(Vec<(&'static str, Option<String>)>);

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (k, prev) in &self.0 {
                match prev {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn default_config_validates_and_dumps() {
        let cfg = MobileConfig::default();
        cfg.validate().expect("default config should validate");
        let dumped = cfg.dump_redacted_toml();
        assert!(dumped.contains("port = 5037"));
        assert!(dumped.contains("default_format = \"webp\""));
        assert!(dumped.contains("default_vd_width = 720"));
        assert!(dumped.contains("default_vd_height = 1600"));
        assert!(dumped.contains("default_vd_dpi = 320"));
    }

    #[test]
    fn invalid_cidr_and_format_fail_closed() {
        let mut cfg = MobileConfig::default();
        cfg.capture.default_format = "bmp".to_string();
        cfg.network.allowed_wireless_cidrs.push("not-a-cidr".to_string());
        let err = cfg.validate().expect_err("must reject invalid config");
        let msg = err.to_string();
        assert!(msg.contains("capture.default_format"));
        assert!(msg.contains("allowed_wireless_cidrs"));
    }

    #[test]
    fn clearinghouse_config_defaults_and_validation() {
        let cfg = MobileConfig::default();
        assert!(cfg.clearinghouse.enabled);
        assert_eq!(cfg.clearinghouse.default_ttl_secs, 120);
        assert_eq!(cfg.clearinghouse.wait_timeout_secs, 90);
        assert_eq!(cfg.clearinghouse.max_virtual_displays, 3);
        assert_eq!(cfg.clearinghouse.starvation_threshold_secs, 30);
        assert_eq!(cfg.clearinghouse.default_vd_width, 720);
        assert_eq!(cfg.clearinghouse.default_vd_height, 1600);
        assert_eq!(cfg.clearinghouse.default_vd_dpi, 320);
        assert_eq!(cfg.clearinghouse.lan_allowed_cidrs.len(), 5);

        // Partial TOML without default_vd_* preserves lightweight 720x1600@320 defaults.
        let partial: MobileConfig = toml::from_str("[clearinghouse]\nmax_virtual_displays = 4\n")
            .expect("partial clearinghouse TOML must parse");
        assert_eq!(partial.clearinghouse.max_virtual_displays, 4);
        assert_eq!(partial.clearinghouse.default_vd_width, 720);
        assert_eq!(partial.clearinghouse.default_vd_height, 1600);
        assert_eq!(partial.clearinghouse.default_vd_dpi, 320);

        // Explicit TOML overrides for default_vd_* parse and validate cleanly.
        let custom: MobileConfig = toml::from_str(
            "[clearinghouse]\ndefault_vd_width = 1080\ndefault_vd_height = 2400\ndefault_vd_dpi = 420\n",
        )
        .expect("custom default_vd_* TOML must parse");
        custom.validate().expect("custom default_vd_* must validate");
        assert_eq!(custom.clearinghouse.default_vd_width, 1080);
        assert_eq!(custom.clearinghouse.default_vd_height, 2400);
        assert_eq!(custom.clearinghouse.default_vd_dpi, 420);

        let mut bad = cfg;
        bad.clearinghouse.max_virtual_displays = 0;
        bad.clearinghouse.default_vd_width = 64;
        bad.clearinghouse.default_vd_height = 8192;
        bad.clearinghouse.default_vd_dpi = 50;
        bad.clearinghouse.lan_allowed_cidrs.push("bad-cidr".into());
        bad.clearinghouse.lan_tls_pin_sha256 = Some("not-hex".into());
        let err = bad.validate().expect_err("must reject invalid clearinghouse config");
        let msg = err.to_string();
        assert!(msg.contains("clearinghouse.max_virtual_displays"));
        assert!(msg.contains("clearinghouse.default_vd_width"));
        assert!(msg.contains("clearinghouse.default_vd_height"));
        assert!(msg.contains("clearinghouse.default_vd_dpi"));
        assert!(msg.contains("clearinghouse.lan_allowed_cidrs"));
        assert!(msg.contains("clearinghouse.lan_tls_pin_sha256"));
    }

    #[test]
    fn mobile_config_load_accepts_clearinghouse_cli_mcp_env_vars() {
        let _lock = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let keys = [
            "PAPZ_MOBILE_LEASE",
            "PAPZ_MOBILE_TAB",
            "PAPZ_MOBILE_NO_BROKER",
            "PAPZ_MOBILE_BROKER",
            "PAPZ_MOBILE_BROKER_TOKEN",
            "PAPZ_MOBILE_BROKER_PIN",
            "PAPZ_MOBILE_AGENT",
            "PAPZ_MOBILE_CLEARINGHOUSE_VD_WIDTH",
            "PAPZ_MOBILE_CLEARINGHOUSE_VD_HEIGHT",
            "PAPZ_MOBILE_CLEARINGHOUSE_VD_DPI",
        ];
        let saved = keys
            .iter()
            .map(|&k| (k, std::env::var(k).ok()))
            .collect::<Vec<_>>();
        let _guard = EnvGuard(saved);

        let pin = "a".repeat(64);
        std::env::set_var("PAPZ_MOBILE_LEASE", "lease_env_test");
        std::env::set_var("PAPZ_MOBILE_TAB", "warm-shop");
        std::env::set_var("PAPZ_MOBILE_NO_BROKER", "true");
        std::env::set_var("PAPZ_MOBILE_BROKER", "tls://127.0.0.1:9443");
        std::env::set_var("PAPZ_MOBILE_BROKER_TOKEN", "ephemeral-secret-token");
        std::env::set_var("PAPZ_MOBILE_BROKER_PIN", &pin);
        std::env::set_var("PAPZ_MOBILE_AGENT", "ci-agent-1");
        std::env::set_var("PAPZ_MOBILE_CLEARINGHOUSE_VD_WIDTH", "1080");
        std::env::set_var("PAPZ_MOBILE_CLEARINGHOUSE_VD_HEIGHT", "1920");
        std::env::set_var("PAPZ_MOBILE_CLEARINGHOUSE_VD_DPI", "400");

        let loaded = MobileConfig::load(None).expect("load must accept clearinghouse runtime env vars");
        assert!(!loaded.config.clearinghouse.enabled);
        assert_eq!(loaded.config.clearinghouse.default_vd_width, 1080);
        assert_eq!(loaded.config.clearinghouse.default_vd_height, 1920);
        assert_eq!(loaded.config.clearinghouse.default_vd_dpi, 400);
        assert_eq!(
            loaded.config.clearinghouse.broker_url.as_deref(),
            Some("tls://127.0.0.1:9443")
        );
        assert_eq!(
            loaded.config.clearinghouse.lan_tls_pin_sha256.as_deref(),
            Some(pin.as_str())
        );
        // Secret token must never appear in redacted config dumps.
        let dumped = loaded.config.dump_redacted_toml();
        assert!(!dumped.contains("ephemeral-secret-token"));
    }

    #[test]
    fn mobile_config_load_accepts_ios_auto_start_env_var() {
        let _lock = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved = vec![(
            "PAPZ_MOBILE_IOS_AUTO_START",
            std::env::var("PAPZ_MOBILE_IOS_AUTO_START").ok(),
        )];
        let _guard = EnvGuard(saved);

        for val in ["0", "1", "false", "true"] {
            std::env::set_var("PAPZ_MOBILE_IOS_AUTO_START", val);
            MobileConfig::load(None).unwrap_or_else(|err| {
                panic!("MobileConfig::load must accept PAPZ_MOBILE_IOS_AUTO_START={val}: {err}")
            });
        }
    }

    #[test]
    fn ios_config_accepts_runner_url_alias() {
        let parsed: MobileConfig = toml::from_str(
            r#"
[ios]
runner_url = "127.0.0.1:8468"
usbmuxd_addr = "127.0.0.1:27015"
"#,
        )
        .expect("parse ios.runner_url alias");
        assert_eq!(parsed.ios.runner_addr.as_deref(), Some("127.0.0.1:8468"));
        assert_eq!(parsed.ios.usbmuxd_addr.as_deref(), Some("127.0.0.1:27015"));
    }

    #[test]
    fn farm_config_defaults_and_toml_roundtrip() {
        let cfg = MobileConfig::default();
        cfg.validate().expect("default farm config must validate");
        assert_eq!(cfg.farm.listen_addr, "0.0.0.0:8469");
        assert_eq!(cfg.farm.allowed_cidrs.len(), 5);
        assert!(cfg.farm.advertise_mdns);
        assert_eq!(cfg.farm.default_lease_ttl_secs, 300);
        assert_eq!(cfg.farm.idle_sleep_secs, 0);
        assert!(cfg.farm.remote_url.is_none());
        assert!(cfg.farm.remote_token_path.is_none());
        assert!(cfg.farm.remote_tls_pin_sha256.is_none());
        assert!(cfg.farm.token_path.is_none());
        assert!(cfg.farm.tls_cert_path.is_none());
        assert!(cfg.farm.tls_key_path.is_none());
        assert!(cfg.farm.host_name.is_none());

        let serialized = toml::to_string_pretty(&cfg).expect("serialize MobileConfig");
        assert!(serialized.contains("[farm]"));
        assert!(serialized.contains("listen_addr = \"0.0.0.0:8469\""));
        assert!(serialized.contains("default_lease_ttl_secs = 300"));

        let roundtripped: MobileConfig =
            toml::from_str(&serialized).expect("roundtrip default MobileConfig");
        roundtripped
            .validate()
            .expect("roundtripped config must validate");
        assert_eq!(roundtripped.farm.listen_addr, cfg.farm.listen_addr);
        assert_eq!(roundtripped.farm.allowed_cidrs, cfg.farm.allowed_cidrs);
        assert_eq!(roundtripped.farm.advertise_mdns, cfg.farm.advertise_mdns);
        assert_eq!(
            roundtripped.farm.default_lease_ttl_secs,
            cfg.farm.default_lease_ttl_secs
        );

        let pin = "b".repeat(64);
        let custom_toml = format!(
            r#"
[farm]
remote_url = "farm://192.168.1.50:8469"
remote_tls_pin_sha256 = "sha256:{pin}"
listen_addr = "127.0.0.1:9469"
advertise_mdns = false
default_lease_ttl_secs = 600
host_name = "lab-rack-1"
"#
        );
        let custom: MobileConfig = toml::from_str(&custom_toml).expect("parse custom [farm]");
        custom.validate().expect("custom [farm] must validate");
        assert_eq!(
            custom.farm.remote_url.as_deref(),
            Some("farm://192.168.1.50:8469")
        );
        assert_eq!(custom.farm.listen_addr, "127.0.0.1:9469");
        assert!(!custom.farm.advertise_mdns);
        assert_eq!(custom.farm.default_lease_ttl_secs, 600);
        assert_eq!(custom.farm.host_name.as_deref(), Some("lab-rack-1"));
    }

    #[test]
    fn farm_config_validation_rejects_invalid_pin_url_ttl_and_cidr() {
        let mut bad = MobileConfig::default();
        bad.farm.allowed_cidrs.push("not-a-cidr".to_string());
        bad.farm.default_lease_ttl_secs = 9;
        bad.farm.idle_sleep_secs = 5;
        bad.farm.remote_tls_pin_sha256 = Some("sha256:short".to_string());
        bad.farm.remote_url = Some("http://192.168.1.50:8469".to_string());

        let err = bad.validate().expect_err("must reject invalid farm config");
        let msg = err.to_string();
        assert!(msg.contains("farm.allowed_cidrs"));
        assert!(msg.contains("farm.default_lease_ttl_secs"));
        assert!(msg.contains("farm.idle_sleep_secs"));
        assert!(msg.contains("farm.remote_tls_pin_sha256"));
        assert!(msg.contains("farm.remote_url"));
    }

    #[test]
    fn mobile_config_load_accepts_farm_env_vars_strictly() {
        let _lock = ENV_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let keys = [
            "PAPZ_MOBILE_REMOTE",
            "PAPZ_MOBILE_FARM_URL",
            "PAPZ_MOBILE_REMOTE_TOKEN",
            "PAPZ_MOBILE_FARM_TOKEN",
            "PAPZ_MOBILE_REMOTE_PIN",
            "PAPZ_MOBILE_FARM_PIN",
            "PAPZ_MOBILE_FARM_LISTEN",
            "PAPZ_MOBILE_FARM_MDNS",
        ];
        let saved = keys
            .iter()
            .map(|&k| (k, std::env::var(k).ok()))
            .collect::<Vec<_>>();
        let _guard = EnvGuard(saved);

        let pin = "c".repeat(64);
        std::env::set_var("PAPZ_MOBILE_FARM_URL", "farm://192.168.1.20:8469");
        std::env::set_var("PAPZ_MOBILE_REMOTE", "tls://192.168.1.50:8469");
        std::env::set_var("PAPZ_MOBILE_REMOTE_TOKEN", "ephemeral-remote-secret");
        std::env::set_var("PAPZ_MOBILE_FARM_TOKEN", "ephemeral-farm-secret");
        std::env::set_var("PAPZ_MOBILE_FARM_PIN", "d".repeat(64));
        std::env::set_var("PAPZ_MOBILE_REMOTE_PIN", format!("sha256:{pin}"));
        std::env::set_var("PAPZ_MOBILE_FARM_LISTEN", "127.0.0.1:8470");
        std::env::set_var("PAPZ_MOBILE_FARM_MDNS", "false");

        let loaded = MobileConfig::load(None).expect("load must accept farm env vars strictly");
        assert_eq!(
            loaded.config.farm.remote_url.as_deref(),
            Some("tls://192.168.1.50:8469")
        );
        assert_eq!(
            loaded.config.farm.remote_tls_pin_sha256.as_deref(),
            Some(format!("sha256:{pin}").as_str())
        );
        assert_eq!(loaded.config.farm.listen_addr, "127.0.0.1:8470");
        assert!(!loaded.config.farm.advertise_mdns);

        // Secret tokens must never be persisted into MobileConfig dumps.
        let dumped = loaded.config.dump_redacted_toml();
        assert!(!dumped.contains("ephemeral-remote-secret"));
        assert!(!dumped.contains("ephemeral-farm-secret"));

        // Verify PAPZ_MOBILE_FARM_URL and PAPZ_MOBILE_FARM_PIN work standalone too.
        std::env::remove_var("PAPZ_MOBILE_REMOTE");
        std::env::remove_var("PAPZ_MOBILE_REMOTE_PIN");
        let loaded_farm = MobileConfig::load(None).expect("load must accept FARM_URL/FARM_PIN");
        assert_eq!(
            loaded_farm.config.farm.remote_url.as_deref(),
            Some("farm://192.168.1.20:8469")
        );
        assert_eq!(
            loaded_farm.config.farm.remote_tls_pin_sha256.as_deref(),
            Some("d".repeat(64).as_str())
        );
    }

    #[test]
    fn default_farm_paths_follow_xdg_state_precedence() {
        let tmp = PathBuf::from("/tmp/fallback");
        assert_eq!(
            resolve_farm_dir(Some("/var/state"), Some("/home/alice"), tmp.clone()),
            PathBuf::from("/var/state/papz-mobile/farm")
        );
        assert_eq!(
            resolve_farm_dir(None, Some("/home/alice"), tmp.clone()),
            PathBuf::from("/home/alice/.local/state/papz-mobile/farm")
        );
        assert_eq!(
            resolve_farm_dir(Some("  "), Some(""), tmp),
            PathBuf::from("/tmp/fallback/papz-mobile-farm")
        );
        assert_eq!(
            default_farm_token_path().file_name().and_then(|s| s.to_str()),
            Some("farm.token")
        );
        assert_eq!(
            default_farm_tls_cert_path()
                .file_name()
                .and_then(|s| s.to_str()),
            Some("farm-cert.der")
        );
        assert_eq!(
            default_farm_tls_key_path()
                .file_name()
                .and_then(|s| s.to_str()),
            Some("farm-key.der")
        );
    }
}
