//! Exclusive per-device advisory `flock` leases backed by `gtfo-os::FileLock`.
//!
//! Prevents concurrent AI agents or swarm workers from interleaving taps on the same physical phone.

use gtfo_os::FileLock;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LeaseError {
    #[error("device '{serial}' is currently leased by another papz-mobile session ({path})")]
    Busy { serial: String, path: PathBuf },
    #[error("failed to acquire device lease for '{serial}': {message}")]
    Io { serial: String, message: String },
}

/// RAII exclusive lease on a single mobile device serial. Released automatically on drop.
pub struct DeviceLease {
    serial: String,
    _lock: FileLock,
}

impl DeviceLease {
    /// Attempts a non-blocking exclusive lease (`LOCK_EX | LOCK_NB`) on `serial`.
    pub fn try_acquire(lock_dir: &Path, serial: &str) -> Result<Self, LeaseError> {
        let lock_path = lock_file_path(lock_dir, serial);
        match FileLock::try_acquire(&lock_path) {
            Ok(Some(lock)) => Ok(Self {
                serial: serial.to_string(),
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
}

fn lock_file_path(lock_dir: &Path, serial: &str) -> PathBuf {
    // Sanitize serial (e.g. Wireless ADB `192.168.86.42:5555`) into a safe flat filename.
    let safe: String = serial
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    lock_dir.join(format!("dev-{safe}.lock"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_lease_blocks_second_holder_until_dropped() {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-lease-test-{}",
            std::process::id()
        ));
        let first = DeviceLease::try_acquire(&dir, "192.168.86.42:5555").expect("first lease");
        assert_eq!(first.serial(), "192.168.86.42:5555");
        let second = DeviceLease::try_acquire(&dir, "192.168.86.42:5555");
        assert!(matches!(second, Err(LeaseError::Busy { .. })));
        drop(first);
        let third = DeviceLease::try_acquire(&dir, "192.168.86.42:5555").expect("re-acquired");
        drop(third);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
