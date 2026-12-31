//! 4-tier TOML v1.1 configuration (`CLI > ENV > TOML > Default`) backed by `gtfo-config`.

use gtfo_config::{
    discover_config_file, redact_toml_secrets, EnvOverrides, ValidationReport,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Top-level `papz-mobile` configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MobileConfig {
    pub adb: AdbConfig,
    pub network: NetworkConfig,
    pub policy: PolicyConfig,
    pub capture: CaptureConfig,
    pub mcp: McpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdbConfig {
    pub host: String,
    pub port: u16,
    pub connect_timeout_ms: u64,
    pub command_timeout_ms: u64,
    pub auto_start_server: bool,
}

impl Default for AdbConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 5037,
            connect_timeout_ms: 3_000,
            command_timeout_ms: 15_000,
            auto_start_server: true,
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
        let discovered = discover_config_file("papz-mobile", cli_config, cwd.as_deref());
        let (mut cfg, source_path) = match discovered {
            Some(source) => {
                let p = source.path().to_path_buf();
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
        if let Some(port) = env
            .get_u16("adb_port")
            .map_err(|e| ConfigError::Env(e.to_string()))?
        {
            cfg.adb.port = port;
        }
        if let Some(ro) = env
            .get_bool("read_only")
            .map_err(|e| ConfigError::Env(e.to_string()))?
        {
            cfg.policy.read_only = ro;
        }
        if let Some(enforce) = env
            .get_bool("enforce_package_allowlist")
            .map_err(|e| ConfigError::Env(e.to_string()))?
        {
            cfg.policy.enforce_package_allowlist = enforce;
        }
        if let Some(req_lease) = env
            .get_bool("require_lease")
            .map_err(|e| ConfigError::Env(e.to_string()))?
        {
            cfg.policy.require_lease = req_lease;
        }
        if let Some(req_bio) = env
            .get_bool("require_biometric_lease")
            .map_err(|e| ConfigError::Env(e.to_string()))?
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
        env.finish_strict()
            .map_err(|e| ConfigError::Env(e.to_string()))?;

        cfg.validate()?;
        Ok(LoadedConfig {
            config: cfg,
            source_path,
        })
    }

    /// Fail-closed validation accumulating all startup errors in one pass.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut v = ValidationReport::new();
        v.require_non_empty("adb.host", &self.adb.host);
        v.require_range_u64("adb.port", u64::from(self.adb.port), 1, 65_535);
        v.require_range_u64(
            "adb.connect_timeout_ms",
            self.adb.connect_timeout_ms,
            100,
            60_000,
        );
        v.require_range_u64(
            "adb.command_timeout_ms",
            self.adb.command_timeout_ms,
            500,
            300_000,
        );
        v.require_range_u64(
            "capture.default_quality",
            u64::from(self.capture.default_quality),
            40,
            100,
        );
        v.require_range_u64(
            "capture.max_snapshot_chars",
            self.capture.max_snapshot_chars as u64,
            1_024,
            512_000,
        );

        let fmt = self.capture.default_format.to_ascii_lowercase();
        if fmt != "webp" && fmt != "png" {
            v.push(
                "capture.default_format",
                format!("must be \"webp\" or \"png\", got {:?}", self.capture.default_format),
            );
        }

        let mode = self.mcp.mode.to_ascii_lowercase();
        if mode != "standard" && mode != "code" {
            v.push(
                "mcp.mode",
                format!("must be \"standard\" or \"code\", got {:?}", self.mcp.mode),
            );
        }

        // Validate every configured wireless CIDR with gtfo-net.
        for cidr in &self.network.allowed_wireless_cidrs {
            if gtfo_net::IpCidr::parse(cidr).is_none() {
                v.push(
                    "network.allowed_wireless_cidrs",
                    format!("invalid CIDR entry: {cidr:?}"),
                );
            }
        }

        v.finish()
            .map_err(|e| ConfigError::Validation(e.to_string()))
    }

    /// Serializes the active config as redacted TOML for `--dump-config`.
    #[must_use]
    pub fn dump_redacted_toml(&self) -> String {
        let raw = toml::to_string_pretty(self).unwrap_or_default();
        redact_toml_secrets(&raw)
    }

    /// Resolves the directory used for exclusive per-device `flock` leases.
    #[must_use]
    pub fn resolved_lock_dir(&self) -> PathBuf {
        if !self.policy.lock_dir.trim().is_empty() {
            PathBuf::from(self.policy.lock_dir.trim())
        } else {
            std::env::temp_dir().join("papz-mobile-locks")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_validates_and_dumps() {
        let cfg = MobileConfig::default();
        cfg.validate().expect("default config should validate");
        let dumped = cfg.dump_redacted_toml();
        assert!(dumped.contains("port = 5037"));
        assert!(dumped.contains("default_format = \"webp\""));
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
}
