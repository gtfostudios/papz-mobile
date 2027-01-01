//! Optional local device inventory & friendly alias loader (`[test_hardware.<alias>]` or
//! `[devices.<alias>]` TOML tables).
//!
//! Allows users and agents to reference devices by short human names (e.g. `-s pixel-8a`,
//! `-s ipad`) and seed LAN discovery across WSL2 NAT or multi-subnet setups without scanning `/24`s.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// One device entry parsed from a local TOML device inventory file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryDevice {
    /// Table key used as the primary short alias (e.g. `"pixel-8a"`, `"ipad"`).
    pub alias: String,
    /// Optional human display name (e.g. `"Google Pixel 8a"`).
    pub name: Option<String>,
    /// Normalized lowercase platform (`"android"` or `"ios"`), if declared.
    pub platform: Option<String>,
    /// Optional static LAN IPv4/IPv6 address (for Wireless ADB / Companion discovery).
    pub ip: Option<String>,
    /// Optional LAN hostname (e.g. `"pixel-8a.lan"`).
    pub hostname: Option<String>,
    /// Optional hardware serial (e.g. USB Android serial).
    pub serial: Option<String>,
    /// Optional iOS UDID.
    pub udid: Option<String>,
    /// Optional Companion App HTTPS port (`companion_port` or `services.papz_companion_port`).
    pub companion_port: Option<u16>,
}

impl InventoryDevice {
    /// Returns `true` if `query` matches this device's alias, name, serial, UDID, IP, or hostname.
    #[must_use]
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return false;
        }
        if self.alias.eq_ignore_ascii_case(q) {
            return true;
        }
        if self
            .name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case(q) || slugify(n) == slugify(q))
        {
            return true;
        }
        if self.serial.as_deref().is_some_and(|s| s == q) {
            return true;
        }
        if self
            .udid
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(q))
        {
            return true;
        }
        if let Some(ip) = self.ip.as_deref() {
            if ip == q || q.strip_prefix(ip).is_some_and(|rest| rest.starts_with(':')) {
                return true;
            }
        }
        self.hostname
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(q))
    }

    /// Returns `true` if a live ADB/iOS device serial corresponds to this inventory entry.
    #[must_use]
    pub fn matches_live_serial(&self, live_serial: &str) -> bool {
        let s = live_serial.trim();
        if s.is_empty() {
            return false;
        }
        if self
            .udid
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case(s))
        {
            return true;
        }
        if self.serial.as_deref().is_some_and(|ser| ser == s) {
            return true;
        }
        if let Some(ip) = self.ip.as_deref() {
            if s == ip || s.strip_prefix(ip).is_some_and(|rest| rest.starts_with(':')) {
                return true;
            }
        }
        false
    }

    /// Returns `true` when this inventory entry explicitly declares `platform = "ios"` or has an iOS `udid`.
    #[must_use]
    pub fn is_ios(&self) -> bool {
        self.platform
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("ios"))
            || self.udid.is_some()
    }
}

/// Collection of devices loaded from a local TOML inventory file.
#[derive(Debug, Clone, Default)]
pub struct DeviceInventory {
    pub source_path: Option<PathBuf>,
    pub devices: Vec<InventoryDevice>,
}

/// Returns the default user inventory file path (`$XDG_CONFIG_HOME/papz-mobile/devices.toml`
/// or `$HOME/.config/papz-mobile/devices.toml`).
#[must_use]
pub fn default_inventory_path() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("papz-mobile").join("devices.toml"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(
                PathBuf::from(trimmed)
                    .join(".config")
                    .join("papz-mobile")
                    .join("devices.toml"),
            );
        }
    }
    None
}

impl DeviceInventory {
    /// Loads device inventory from `configured_path` if provided, otherwise from
    /// [`default_inventory_path`] when present. Missing or unreadable files return an empty inventory.
    #[must_use]
    pub fn load(configured_path: Option<&str>) -> Self {
        let path = configured_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde)
            .or_else(default_inventory_path);
        let Some(p) = path else {
            return Self::default();
        };
        if !p.is_file() {
            return Self::default();
        }
        Self::load_from_path(&p).unwrap_or_default()
    }

    /// Parses a TOML inventory file supporting `[test_hardware.<alias>]` and `[devices.<alias>]`.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read inventory {}: {e}", path.display()))?;
        let mut inv = Self::parse_toml(&raw)?;
        inv.source_path = Some(path.to_path_buf());
        Ok(inv)
    }

    /// Parses inventory entries from raw TOML text (ignoring unrelated tables/keys).
    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let root: toml::Table =
            toml::from_str(raw).map_err(|e| format!("invalid inventory TOML: {e}"))?;
        let mut devices = Vec::new();
        let mut seen_aliases = BTreeSet::new();

        for section in ["test_hardware", "devices"] {
            if let Some(toml::Value::Table(group)) = root.get(section) {
                for (alias, value) in group {
                    let Some(tbl) = value.as_table() else {
                        continue;
                    };
                    let key_lower = alias.to_ascii_lowercase();
                    if !seen_aliases.insert(key_lower) {
                        continue;
                    }
                    let companion_port = tbl
                        .get("companion_port")
                        .and_then(toml::Value::as_integer)
                        .or_else(|| {
                            tbl.get("services")
                                .and_then(toml::Value::as_table)
                                .and_then(|s| s.get("papz_companion_port"))
                                .and_then(toml::Value::as_integer)
                        })
                        .and_then(|p| u16::try_from(p).ok())
                        .filter(|&p| p > 0);

                    devices.push(InventoryDevice {
                        alias: alias.clone(),
                        name: table_str(tbl, "name").or_else(|| table_str(tbl, "device_name")),
                        platform: table_str(tbl, "platform").map(|p| p.to_ascii_lowercase()),
                        ip: table_str(tbl, "ip"),
                        hostname: table_str(tbl, "hostname"),
                        serial: table_str(tbl, "serial"),
                        udid: table_str(tbl, "udid"),
                        companion_port,
                    });
                }
            }
        }

        Ok(Self {
            source_path: None,
            devices,
        })
    }

    /// Looks up the first inventory device matching an alias, name, IP, hostname, serial, or UDID.
    #[must_use]
    pub fn find(&self, query: &str) -> Option<&InventoryDevice> {
        self.devices.iter().find(|d| d.matches_query(query))
    }

    /// Returns unique static LAN IPs from inventory entries (for Tier-0 discovery seeding).
    #[must_use]
    pub fn known_ips(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for d in &self.devices {
            if let Some(ip) = d.ip.as_deref() {
                if !ip.is_empty() {
                    set.insert(ip.to_string());
                }
            }
        }
        set.into_iter().collect()
    }
}

fn table_str(tbl: &toml::Table, key: &str) -> Option<String> {
    tbl.get(key)
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home.trim()).join(rest);
            }
        }
    }
    PathBuf::from(raw)
}

/// Converts a device display name into a lowercase hyphenated slug for fuzzy alias matching.
#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_TOML: &str = r#"
schema_version = 1

[hosts.buildbox]
ip = "192.0.2.10"

[test_hardware.pixel-dev]
name = "Pixel Test Phone"
hostname = "pixel-dev.local"
ip = "192.0.2.20"
platform = "android"
serial = "ABC1234567"
services = { papz_companion_port = 8466 }

[test_hardware.tablet-ios]
name = "Test Tablet"
platform = "ios"
udid = "00008020-0011223344556677"
serial = "DMP00000001"

[devices.emu-phone]
name = "Emulator Phone"
ip = "127.0.0.1"
platform = "android"
companion_port = 8466
"#;

    #[test]
    fn parses_test_hardware_and_devices_ignoring_hosts() {
        let inv = DeviceInventory::parse_toml(SAMPLE_TOML).expect("parse");
        assert_eq!(inv.devices.len(), 3);
        assert_eq!(inv.known_ips(), vec!["127.0.0.1", "192.0.2.20"]);

        let pixel = inv.find("pixel-dev").expect("pixel alias");
        assert_eq!(pixel.ip.as_deref(), Some("192.0.2.20"));
        assert_eq!(pixel.companion_port, Some(8466));
        assert!(pixel.matches_query("Pixel Test Phone"));
        assert!(pixel.matches_query("pixel-test-phone"));
        assert!(pixel.matches_query("192.0.2.20"));
        assert!(pixel.matches_query("192.0.2.20:41999"));
        assert!(pixel.matches_live_serial("192.0.2.20:41999"));
        assert!(pixel.matches_live_serial("ABC1234567"));
        assert!(!pixel.is_ios());

        let ios = inv.find("tablet-ios").expect("ios alias");
        assert!(ios.is_ios());
        assert!(ios.matches_live_serial("00008020-0011223344556677"));
    }
}
