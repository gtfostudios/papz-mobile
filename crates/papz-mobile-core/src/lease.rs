//! Exclusive per-device RAII leases backed by `crate::os::FileLock`, plus atomic recording state.
//!
//! Scoped locks (`"dev"` -> `dev-<safe>.lock`, `"rec"` -> `rec-<safe>.lock`) prevent concurrent
//! UI sessions from interleaving taps while allowing screen recording to run alongside automation.

use crate::os::FileLock;
use crate::sec::atomic_write_file;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("device '{serial}' is currently leased by another papz-mobile session ({path})")]
    Busy { serial: String, path: PathBuf },
    #[error("failed to acquire device lease for '{serial}': {message}")]
    Io { serial: String, message: String },
}

/// RAII exclusive lease on a single mobile device serial + scope. Released automatically on drop.
pub struct DeviceLease {
    serial: String,
    scope: String,
    _lock: FileLock,
}

impl DeviceLease {
    /// Attempts a non-blocking exclusive `"dev"` UI-automation lease (`LOCK_EX | LOCK_NB`) on `serial`.
    pub fn try_acquire(lock_dir: &Path, serial: &str) -> Result<Self, LeaseError> {
        Self::try_acquire_scoped(lock_dir, serial, "dev")
    }

    /// Attempts a non-blocking exclusive scoped lease (`<scope>-<safe_serial>.lock`) on `serial`.
    ///
    /// Standard scopes: `"dev"` for interactive UI automation and `"rec"` for screen recording.
    pub fn try_acquire_scoped(
        lock_dir: &Path,
        serial: &str,
        scope: &str,
    ) -> Result<Self, LeaseError> {
        let normalized_scope = sanitize_scope(scope);
        let lock_path = scoped_lock_file_path(lock_dir, serial, &normalized_scope);
        match FileLock::try_acquire(&lock_path) {
            Ok(Some(lock)) => Ok(Self {
                serial: serial.to_string(),
                scope: normalized_scope,
                _lock: lock,
            }),
            Ok(None) => Err(LeaseError::Busy {
                serial: serial.to_string(),
                path: lock_path,
            }),
            Err(message) => Err(LeaseError::Io {
                serial: serial.to_string(),
                message,
            }),
        }
    }

    #[must_use]
    pub fn serial(&self) -> &str {
        &self.serial
    }

    #[must_use]
    pub fn scope(&self) -> &str {
        &self.scope
    }
}

/// Persisted metadata for an active detached on-device `screenrecord` session (`rec-<safe>.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingState {
    pub serial: String,
    pub pid: u32,
    pub remote_path: String,
    pub started_at_unix: u64,
    pub max_duration_secs: u32,
    pub bit_rate_bps: u32,
}

impl RecordingState {
    /// Returns the flat state file path `<lock_dir>/rec-<safe_serial>.json`.
    #[must_use]
    pub fn state_file_path(lock_dir: &Path, serial: &str) -> PathBuf {
        let safe = sanitize_serial(serial);
        lock_dir.join(format!("rec-{safe}.json"))
    }

    /// Reads the persisted recording state for `serial`, returning `Ok(None)` when absent.
    pub fn read(lock_dir: &Path, serial: &str) -> std::io::Result<Option<Self>> {
        let path = Self::state_file_path(lock_dir, serial);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let state = serde_json::from_slice(&bytes)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(Some(state))
    }

    /// Atomically persists this recording state (`0600`) to `<lock_dir>/rec-<safe_serial>.json`.
    pub fn write(&self, lock_dir: &Path) -> std::io::Result<PathBuf> {
        let path = Self::state_file_path(lock_dir, &self.serial);
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        atomic_write_file(&path, &bytes, 0o600)?;
        Ok(path)
    }

    /// Removes `<lock_dir>/rec-<safe_serial>.json`, returning `Ok(false)` if it did not exist.
    pub fn remove(lock_dir: &Path, serial: &str) -> std::io::Result<bool> {
        let path = Self::state_file_path(lock_dir, serial);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
}

fn sanitize_serial(serial: &str) -> String {
    // Sanitize serial (e.g. Wireless ADB `192.168.1.50:5555`) into a safe flat filename.
    serial
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn sanitize_scope(scope: &str) -> String {
    let cleaned: String = scope
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    if cleaned.is_empty() {
        "dev".to_string()
    } else {
        cleaned.to_ascii_lowercase()
    }
}

fn scoped_lock_file_path(lock_dir: &Path, serial: &str, scope: &str) -> PathBuf {
    let safe = sanitize_serial(serial);
    lock_dir.join(format!("{scope}-{safe}.lock"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_lock_dir(suffix: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "papz-mobile-lease-test-{suffix}-{}",
            std::process::id()
        ))
    }

    #[test]
    fn device_lease_blocks_second_holder_until_dropped() {
        let dir = test_lock_dir("basic");
        let first = DeviceLease::try_acquire(&dir, "192.168.1.50:5555").expect("first lease");
        assert_eq!(first.serial(), "192.168.1.50:5555");
        assert_eq!(first.scope(), "dev");
        let second = DeviceLease::try_acquire(&dir, "192.168.1.50:5555");
        assert!(matches!(second, Err(LeaseError::Busy { .. })));
        drop(first);
        let third = DeviceLease::try_acquire(&dir, "192.168.1.50:5555").expect("re-acquired");
        drop(third);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scoped_leases_allow_concurrent_dev_and_rec_and_block_duplicate_rec() {
        let dir = test_lock_dir("scoped");
        let serial = "192.168.1.50:41889";
        let dev = DeviceLease::try_acquire(&dir, serial).expect("dev lease");
        let rec = DeviceLease::try_acquire_scoped(&dir, serial, "rec")
            .expect("rec lease must coexist with dev lease");
        assert_eq!(dev.scope(), "dev");
        assert_eq!(rec.scope(), "rec");

        // Second `rec` lease on the same serial must fail with Busy.
        let rec_dup = DeviceLease::try_acquire_scoped(&dir, serial, "rec");
        assert!(matches!(rec_dup, Err(LeaseError::Busy { .. })));

        // Second `dev` lease on the same serial still fails with Busy.
        let dev_dup = DeviceLease::try_acquire_scoped(&dir, serial, "dev");
        assert!(matches!(dev_dup, Err(LeaseError::Busy { .. })));

        // Dropping `rec` lets a new `rec` lease succeed while `dev` stays held.
        drop(rec);
        let rec2 = DeviceLease::try_acquire_scoped(&dir, serial, "rec")
            .expect("re-acquire rec while dev held");
        drop(rec2);
        drop(dev);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recording_state_atomic_roundtrip_and_remove() {
        let dir = test_lock_dir("recstate");
        let serial = "emulator-5554";
        assert_eq!(
            RecordingState::read(&dir, serial).expect("missing read"),
            None
        );

        let state = RecordingState {
            serial: serial.to_string(),
            pid: 4242,
            remote_path: "/data/local/tmp/papz-rec-123-abcd1234.mp4".to_string(),
            started_at_unix: 1_750_000_000,
            max_duration_secs: 180,
            bit_rate_bps: 4_000_000,
        };
        let written_path = state.write(&dir).expect("write state");
        assert_eq!(written_path, RecordingState::state_file_path(&dir, serial));
        assert!(written_path.is_file());

        let loaded = RecordingState::read(&dir, serial)
            .expect("read state")
            .expect("state present");
        assert_eq!(loaded, state);

        assert!(RecordingState::remove(&dir, serial).expect("remove first"));
        assert!(!RecordingState::remove(&dir, serial).expect("remove second"));
        assert_eq!(
            RecordingState::read(&dir, serial).expect("read after remove"),
            None
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
