//! Android Emulator `pid_<PID>.ini` runtime descriptor discovery.
//!
//! Scans standard Android Emulator runtime directories across Linux, macOS, and Windows to locate
//! running emulator instances, their console TCP ports, and gRPC endpoint metadata without
//! spawning external processes.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Metadata parsed from a running Android Emulator `pid_<PID>.ini` descriptor file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulatorInstance {
    pub pid: u32,
    pub serial: String,
    pub console_port: u16,
    pub grpc_port: Option<u16>,
    pub grpc_token: Option<String>,
    pub avd_id: Option<String>,
    pub avd_dir: Option<String>,
}

/// Returns the ordered, deduplicated list of standard Android Emulator runtime directories
/// (`avd/running`) to scan on the current host.
#[must_use]
pub fn runtime_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(4);

    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            dirs.push(PathBuf::from(trimmed).join("avd").join("running"));
        }
    }

    if let Ok(user) = std::env::var("USER").or_else(|_| std::env::var("USERNAME")) {
        let trimmed = user.trim();
        if !trimmed.is_empty() {
            dirs.push(PathBuf::from(format!("/tmp/android-{trimmed}")).join("running"));
        }
    }

    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            dirs.push(
                PathBuf::from(trimmed)
                    .join("Library")
                    .join("Caches")
                    .join("TemporaryItems")
                    .join("avd")
                    .join("running"),
            );
        }
    }

    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty() {
            dirs.push(
                PathBuf::from(trimmed)
                    .join("Temp")
                    .join("avd")
                    .join("running"),
            );
        }
    }

    // Deduplicate while preserving discovery priority order.
    let mut unique = Vec::with_capacity(dirs.len());
    for dir in dirs {
        if !unique.contains(&dir) {
            unique.push(dir);
        }
    }
    unique
}

/// Parses the contents of an Android Emulator `pid_<PID>.ini` file into an [`EmulatorInstance`].
///
/// Returns `None` if no valid console port can be determined from `port.serial` (or fallback
/// `port.adb`).
#[must_use]
pub fn parse_emulator_ini(pid: u32, content: &str) -> Option<EmulatorInstance> {
    let mut map: HashMap<&str, String> = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = trim_ini_value(v);
        if !key.is_empty() && !val.is_empty() {
            map.insert(key, val);
        }
    }

    let console_port = map
        .get("port.serial")
        .and_then(|v| parse_console_port(v))
        .or_else(|| {
            // Android Emulator uses console_port = N (even) and adb_port = N + 1 (odd).
            map.get("port.adb")
                .and_then(|v| v.parse::<u16>().ok())
                .and_then(|adb_port| adb_port.checked_sub(1))
                .filter(|&p| p > 0)
        })?;

    let serial = format!("emulator-{console_port}");
    let grpc_port = map
        .get("grpc.port")
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p > 0);
    let grpc_token = map.get("grpc.token").cloned();
    let avd_id = map
        .get("avd.id")
        .or_else(|| map.get("avd.name"))
        .cloned();
    let avd_dir = map.get("avd.dir").cloned();

    Some(EmulatorInstance {
        pid,
        serial,
        console_port,
        grpc_port,
        grpc_token,
        avd_id,
        avd_dir,
    })
}

/// Discovers all Android Emulator instances across the host's standard runtime directories.
#[must_use]
pub fn discover_emulators() -> Vec<EmulatorInstance> {
    let dirs = runtime_search_dirs();
    discover_emulators_in_dirs(&dirs)
}

/// Discovers Android Emulator `pid_*.ini` descriptors in a single directory (useful for tests
/// or custom `ANDROID_EMULATOR_HOME` layouts).
#[must_use]
pub fn discover_emulators_in_dir(dir: &Path) -> Vec<EmulatorInstance> {
    discover_emulators_in_dirs(&[dir.to_path_buf()])
}

/// Discovers Android Emulator `pid_*.ini` descriptors across an explicit slice of directories.
///
/// If multiple files claim the same `emulator-<port>` serial (for example, a stale descriptor
/// left behind by a crashed emulator), a live Linux PID wins over a dead one, and higher PIDs
/// break ties deterministically.
#[must_use]
pub fn discover_emulators_in_dirs(dirs: &[PathBuf]) -> Vec<EmulatorInstance> {
    let mut by_serial: HashMap<String, EmulatorInstance> = HashMap::new();

    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(pid) = parse_pid_filename(file_name) else {
                continue;
            };
            let Ok(content) = std::fs::read_to_string(&path) else {
                continue;
            };
            let Some(inst) = parse_emulator_ini(pid, &content) else {
                continue;
            };

            match by_serial.get(&inst.serial) {
                Some(existing) if !prefer_candidate(&inst, existing) => {}
                _ => {
                    by_serial.insert(inst.serial.clone(), inst);
                }
            }
        }
    }

    let mut instances: Vec<EmulatorInstance> = by_serial.into_values().collect();
    instances.sort_by_key(|i| (i.console_port, i.pid));
    instances
}

/// Finds a discovered emulator matching an ADB serial such as `"emulator-5554"` (or bare console
/// port `"5554"`).
#[must_use]
pub fn find_emulator_for_serial(serial: &str) -> Option<EmulatorInstance> {
    let trimmed = serial.trim();
    let port_hint = trimmed.parse::<u16>().ok();
    discover_emulators().into_iter().find(|inst| {
        inst.serial == trimmed || port_hint.is_some_and(|port| inst.console_port == port)
    })
}

fn parse_pid_filename(file_name: &str) -> Option<u32> {
    let middle = file_name.strip_prefix("pid_")?.strip_suffix(".ini")?;
    middle.parse::<u32>().ok().filter(|&p| p > 0)
}

fn parse_console_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let port_str = trimmed.strip_prefix("emulator-").unwrap_or(trimmed);
    port_str.parse::<u16>().ok().filter(|&p| p > 0)
}

fn trim_ini_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn prefer_candidate(candidate: &EmulatorInstance, existing: &EmulatorInstance) -> bool {
    let cand_alive = pid_looks_alive(candidate.pid);
    let exist_alive = pid_looks_alive(existing.pid);
    match (cand_alive, exist_alive) {
        (Some(true), Some(false)) => true,
        (Some(false), Some(true)) => false,
        _ => candidate.pid > existing.pid,
    }
}

/// Best-effort liveness probe used only as a duplicate-serial tie-breaker on Linux.
fn pid_looks_alive(pid: u32) -> Option<bool> {
    let proc_root = Path::new("/proc");
    if proc_root.is_dir() {
        Some(proc_root.join(pid.to_string()).exists())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_emulator_pid_ini() {
        let ini = "\
port.serial=5554
port.adb=5555
avd.name=Pixel_8_Pro_API_35
avd.dir=/home/dev/.android/avd/Pixel_8_Pro_API_35.avd
avd.id=Pixel_8_Pro_API_35
grpc.port=8554
grpc.token=secret-token-value
";
        let inst = parse_emulator_ini(42123, ini).expect("parsed ini");
        assert_eq!(inst.pid, 42123);
        assert_eq!(inst.serial, "emulator-5554");
        assert_eq!(inst.console_port, 5554);
        assert_eq!(inst.grpc_port, Some(8554));
        assert_eq!(inst.grpc_token.as_deref(), Some("secret-token-value"));
        assert_eq!(inst.avd_id.as_deref(), Some("Pixel_8_Pro_API_35"));
        assert_eq!(
            inst.avd_dir.as_deref(),
            Some("/home/dev/.android/avd/Pixel_8_Pro_API_35.avd")
        );
    }

    #[test]
    fn parses_ini_with_quotes_comments_crlf_and_adb_port_fallback() {
        let ini = "# comment\r\nport.adb = 5557\r\navd.name = \"Foldable_API_34\"\r\n";
        let inst = parse_emulator_ini(9001, ini).expect("parsed fallback ini");
        assert_eq!(inst.console_port, 5556);
        assert_eq!(inst.serial, "emulator-5556");
        assert_eq!(inst.avd_id.as_deref(), Some("Foldable_API_34"));
        assert_eq!(inst.grpc_port, None);
    }

    #[test]
    fn rejects_ini_without_ports() {
        assert_eq!(parse_emulator_ini(1234, "avd.id=NoPorts\ngrpc.port=8554\n"), None);
    }

    #[test]
    fn discovers_emulators_from_custom_dir() {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-emu-disc-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        std::fs::write(
            dir.join("pid_1001.ini"),
            "port.serial=5556\ngrpc.port=8556\navd.id=Second\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("pid_1000.ini"),
            "port.serial=5554\ngrpc.port=8554\ngrpc.token=tok1\navd.id=First\n",
        )
        .unwrap();
        std::fs::write(dir.join("ignored.txt"), "port.serial=5558\n").unwrap();

        let found = discover_emulators_in_dir(&dir);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(found.len(), 2);
        assert_eq!(found[0].serial, "emulator-5554");
        assert_eq!(found[0].grpc_port, Some(8554));
        assert_eq!(found[0].grpc_token.as_deref(), Some("tok1"));
        assert_eq!(found[1].serial, "emulator-5556");
        assert_eq!(found[1].avd_id.as_deref(), Some("Second"));
    }
}
