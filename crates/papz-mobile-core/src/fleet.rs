//! Cross-process RAII per-device fleet locks and multi-device parallel sharding/reporting types.
//!
//! Pure-Rust `#![forbid(unsafe_code)]` primitives shared by CLI/MCP multi-device fleet runners:
//! atomic `create_new` lockfiles with JSON ownership metadata, TTL + Linux `/proc/<pid>` stale
//! reaping, deterministic round-robin / broadcast suite assignment, and aggregate run reports.

use crate::sec::random_token_b64url;
use crate::types::Platform;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Default directory name appended to XDG runtime/cache or OS temp directories.
const DEFAULT_LOCK_DIR_NAME: &str = "papz-mobile-fleet-locks";

/// Default lock TTL (10 minutes) suggested for callers that do not pass an explicit duration.
pub const DEFAULT_LOCK_TTL_SECS: u64 = 600;

/// Grace period before an empty/corrupt lockfile is considered abandoned and eligible for reaping.
/// Prevents reaping a lockfile that another process just created and is still flushing to disk.
const CORRUPT_LOCK_GRACE: Duration = Duration::from_secs(2);

/// Maximum `create_new` acquisition retries when racing against stale-lock reaping or mid-write files.
const MAX_ACQUIRE_ATTEMPTS: usize = 4;

/// Errors produced while acquiring or managing per-device fleet locks.
#[derive(Debug, Error)]
pub enum FleetError {
    #[error("invalid device serial: serial must not be empty")]
    InvalidSerial,
    #[error(
        "device '{serial}' is already locked by '{owner}' (pid {pid}, expires_at_ms {expires_at_ms}) at {path}"
    )]
    Locked {
        serial: String,
        owner: String,
        pid: u32,
        expires_at_ms: u64,
        path: PathBuf,
    },
    #[error("device '{serial}' lockfile at {path} is currently contended")]
    Contended { serial: String, path: PathBuf },
    #[error("fleet lock I/O error for '{serial}' at {path}: {source}")]
    Io {
        serial: String,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// JSON metadata written inside each per-device fleet lockfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLockRecord {
    pub pid: u32,
    pub serial: String,
    pub owner: String,
    /// Per-acquisition CSPRNG token so `Drop` never removes a lock later re-acquired by another worker.
    #[serde(default)]
    pub token: String,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
}

impl DeviceLockRecord {
    /// Returns `true` when `now_ms` has reached or passed `expires_at_ms`.
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    /// Returns `true` if the lock has expired OR its owning process is no longer alive.
    #[must_use]
    pub fn is_stale(&self, now_ms: u64) -> bool {
        self.is_expired(now_ms) || !is_pid_alive(self.pid)
    }
}

/// Cross-process RAII exclusive lock on a single mobile device serial/UDID.
///
/// Dropping this handle removes the underlying lockfile only if it is still owned by this
/// lock's `(pid, token)` pair, preventing accidental deletion of a lock reaped after expiry.
#[derive(Debug)]
pub struct DeviceFleetLock {
    path: PathBuf,
    record: DeviceLockRecord,
    released: bool,
}

impl DeviceFleetLock {
    /// Attempts a non-blocking exclusive fleet lock for `serial` under `dir`.
    ///
    /// Automatically reaps an existing lockfile if its TTL has elapsed or (on Linux) its
    /// holding `/proc/<pid>` no longer exists, then retries atomic `create_new` acquisition.
    pub fn try_acquire(
        dir: &Path,
        serial: &str,
        owner: &str,
        ttl_secs: u64,
    ) -> Result<Self, FleetError> {
        // 1. Validate serial and ensure lock directory exists.
        let trimmed_serial = serial.trim();
        if trimmed_serial.is_empty() {
            return Err(FleetError::InvalidSerial);
        }
        let normalized_owner = {
            let t = owner.trim();
            if t.is_empty() {
                "papz-mobile".to_string()
            } else {
                t.to_string()
            }
        };

        let path = fleet_lock_path(dir, trimmed_serial);
        ensure_lock_dir(dir, trimmed_serial)?;

        // 2. Build ownership metadata with a unique CSPRNG token.
        let acquired_at_ms = now_unix_ms();
        let expires_at_ms = acquired_at_ms.saturating_add(ttl_secs.saturating_mul(1_000));
        let record = DeviceLockRecord {
            pid: std::process::id(),
            serial: trimmed_serial.to_string(),
            owner: normalized_owner,
            token: random_token_b64url(16),
            acquired_at_ms,
            expires_at_ms,
        };
        let payload = serde_json::to_vec_pretty(&record).map_err(|e| FleetError::Io {
            serial: trimmed_serial.to_string(),
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
        })?;

        // 3. Atomic create_new acquisition loop with stale-lock reaping.
        for attempt in 0..MAX_ACQUIRE_ATTEMPTS {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }

            match opts.open(&path) {
                Ok(mut file) => {
                    if let Err(source) = file.write_all(&payload).and_then(|()| file.flush()) {
                        let _ = std::fs::remove_file(&path);
                        return Err(FleetError::Io {
                            serial: trimmed_serial.to_string(),
                            path,
                            source,
                        });
                    }
                    return Ok(Self {
                        path,
                        record,
                        released: false,
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let now_ms = now_unix_ms();
                    match read_lock_record(&path) {
                        Ok(existing) => {
                            if existing.is_stale(now_ms) {
                                let _ = std::fs::remove_file(&path);
                                continue;
                            }
                            return Err(FleetError::Locked {
                                serial: trimmed_serial.to_string(),
                                owner: existing.owner,
                                pid: existing.pid,
                                expires_at_ms: existing.expires_at_ms,
                                path,
                            });
                        }
                        Err(read_err) if read_err.kind() == std::io::ErrorKind::NotFound => {
                            // Holder released between create_new and read; retry immediately.
                            continue;
                        }
                        Err(_) => {
                            // Empty or partial JSON: only reap if older than CORRUPT_LOCK_GRACE
                            // so we do not race a concurrent creator flushing its JSON payload.
                            if is_file_older_than(&path, CORRUPT_LOCK_GRACE) {
                                let _ = std::fs::remove_file(&path);
                                continue;
                            }
                            if attempt + 1 < MAX_ACQUIRE_ATTEMPTS {
                                std::thread::sleep(Duration::from_millis(10));
                                continue;
                            }
                            return Err(FleetError::Contended {
                                serial: trimmed_serial.to_string(),
                                path,
                            });
                        }
                    }
                }
                Err(source) => {
                    return Err(FleetError::Io {
                        serial: trimmed_serial.to_string(),
                        path,
                        source,
                    });
                }
            }
        }

        Err(FleetError::Contended {
            serial: trimmed_serial.to_string(),
            path,
        })
    }

    /// Returns the recorded metadata for this lock.
    #[must_use]
    pub const fn record(&self) -> &DeviceLockRecord {
        &self.record
    }

    /// Returns the path of the underlying lockfile on disk.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the locked device serial/UDID.
    #[must_use]
    pub fn serial(&self) -> &str {
        &self.record.serial
    }

    /// Returns the owner tag recorded for this lock.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.record.owner
    }

    /// Returns the unique CSPRNG token guarding safe release on drop.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.record.token
    }

    /// Explicitly releases the lock immediately (identical to `drop(lock)`).
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for DeviceFleetLock {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        // Guard against removing a lock re-acquired by another worker after TTL expiry.
        if let Ok(existing) = read_lock_record(&self.path) {
            if existing.pid == self.record.pid && existing.token == self.record.token {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Attempts to acquire a per-device cross-process fleet lock under `dir`.
pub fn try_acquire_device_lock(
    dir: &Path,
    serial: &str,
    owner: &str,
    ttl_secs: u64,
) -> Result<DeviceFleetLock, FleetError> {
    DeviceFleetLock::try_acquire(dir, serial, owner, ttl_secs)
}

/// Lists all currently active (non-expired, live-PID) device lock records in `dir`.
///
/// Read-only inspection: ignores missing directories, non-lock files, and stale locks without
/// mutating disk state. Returned records are sorted deterministically by `(serial, acquired_at_ms)`.
#[must_use]
pub fn list_active_locks(dir: &Path) -> Vec<DeviceLockRecord> {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return Vec::new(),
    };
    let now_ms = now_unix_ms();
    let mut active = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_fleet_lock_file(&path) {
            continue;
        }
        if let Ok(record) = read_lock_record(&path) {
            if !record.is_stale(now_ms) {
                active.push(record);
            }
        }
    }
    active.sort_by(|a, b| {
        a.serial
            .cmp(&b.serial)
            .then_with(|| a.acquired_at_ms.cmp(&b.acquired_at_ms))
    });
    active
}

/// Removes expired or dead-PID lockfiles in `dir`, returning the number of files reaped.
#[must_use]
pub fn reap_stale_locks(dir: &Path) -> usize {
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(_) => return 0,
    };
    let now_ms = now_unix_ms();
    let mut reaped = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !is_fleet_lock_file(&path) {
            continue;
        }
        let should_reap = match read_lock_record(&path) {
            Ok(record) => record.is_stale(now_ms),
            Err(_) => is_file_older_than(&path, CORRUPT_LOCK_GRACE),
        };
        if should_reap && std::fs::remove_file(&path).is_ok() {
            reaped += 1;
        }
    }
    reaped
}

/// Returns the default directory for cross-process fleet lockfiles.
///
/// Resolution order:
/// 1. `$XDG_RUNTIME_DIR/papz-mobile-fleet-locks`
/// 2. `$XDG_CACHE_HOME/papz-mobile-fleet-locks`
/// 3. `<std::env::temp_dir()>/papz-mobile-fleet-locks`
#[must_use]
pub fn default_fleet_lock_dir() -> PathBuf {
    for env_key in ["XDG_RUNTIME_DIR", "XDG_CACHE_HOME"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join(DEFAULT_LOCK_DIR_NAME);
            }
        }
    }
    std::env::temp_dir().join(DEFAULT_LOCK_DIR_NAME)
}

/// Sanitizes a device serial/UDID to safe filename characters (`[A-Za-z0-9._-]`).
#[must_use]
pub fn sanitize_device_serial(serial: &str) -> String {
    serial
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Returns the lockfile path `<dir>/fleet-<sanitized_serial>.lock`.
#[must_use]
pub fn fleet_lock_path(dir: &Path, serial: &str) -> PathBuf {
    let safe = sanitize_device_serial(serial.trim());
    dir.join(format!("fleet-{safe}.lock"))
}

/// Current Unix wall-clock timestamp in milliseconds.
#[must_use]
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Checks whether a host process PID is alive.
///
/// On Linux, inspects `/proc/<pid>` without unsafe syscalls; on non-Linux hosts returns `true`
/// for any non-zero PID so stale recovery falls back to lock TTL expiration.
#[must_use]
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Target mobile device selected for a multi-device fleet run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDeviceTarget {
    pub serial: String,
    pub platform: Platform,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl FleetDeviceTarget {
    #[must_use]
    pub fn new(serial: impl Into<String>, platform: Platform, label: Option<String>) -> Self {
        Self {
            serial: serial.into(),
            platform,
            label,
        }
    }
}

/// Suite paths assigned to a single device in a fleet execution plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetShardAssignment {
    pub device: FleetDeviceTarget,
    pub suite_paths: Vec<PathBuf>,
}

/// Assigns `suite` to every device in `devices` for parallel broadcast execution across N devices.
#[must_use]
pub fn assign_broadcast(
    devices: &[FleetDeviceTarget],
    suite: impl AsRef<Path>,
) -> Vec<FleetShardAssignment> {
    if devices.is_empty() {
        return Vec::new();
    }
    let suite_path = suite.as_ref().to_path_buf();
    devices
        .iter()
        .cloned()
        .map(|device| FleetShardAssignment {
            device,
            suite_paths: vec![suite_path.clone()],
        })
        .collect()
}

/// Deterministically distributes `suites` across `devices` via round-robin sharding.
///
/// When `suites.len() == 1`, delegates to [`assign_broadcast`] so a single suite runs in parallel
/// across all target devices. Devices that receive zero suites (e.g. more devices than suites
/// when `suites.len() >= 2`) are omitted from the returned assignment list.
#[must_use]
pub fn assign_shards_round_robin(
    devices: &[FleetDeviceTarget],
    suites: &[PathBuf],
) -> Vec<FleetShardAssignment> {
    if devices.is_empty() || suites.is_empty() {
        return Vec::new();
    }
    if suites.len() == 1 {
        return assign_broadcast(devices, &suites[0]);
    }

    let mut buckets: Vec<Vec<PathBuf>> = vec![Vec::new(); devices.len()];
    for (idx, suite) in suites.iter().enumerate() {
        buckets[idx % devices.len()].push(suite.clone());
    }

    devices
        .iter()
        .cloned()
        .zip(buckets)
        .filter(|(_, assigned)| !assigned.is_empty())
        .map(|(device, suite_paths)| FleetShardAssignment {
            device,
            suite_paths,
        })
        .collect()
}

/// Per-suite execution outcome on a single device within a fleet run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDeviceOutcome {
    pub serial: String,
    pub platform: Platform,
    pub suite_name: String,
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate report across all device/suite runs in a multi-device fleet execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRunReport {
    pub mode: String,
    pub total_runs: usize,
    pub passed_runs: usize,
    pub failed_runs: usize,
    pub ok: bool,
    pub elapsed_ms: u64,
    pub outcomes: Vec<FleetDeviceOutcome>,
}

impl FleetRunReport {
    /// Aggregates per-device outcomes into a [`FleetRunReport`].
    ///
    /// `ok` is `true` only when at least one run executed and every run passed.
    #[must_use]
    pub fn from_outcomes(
        mode: impl Into<String>,
        elapsed_ms: u64,
        outcomes: Vec<FleetDeviceOutcome>,
    ) -> Self {
        let total_runs = outcomes.len();
        let passed_runs = outcomes.iter().filter(|o| o.ok).count();
        let failed_runs = total_runs.saturating_sub(passed_runs);
        let ok = total_runs > 0 && failed_runs == 0;
        Self {
            mode: mode.into(),
            total_runs,
            passed_runs,
            failed_runs,
            ok,
            elapsed_ms,
            outcomes,
        }
    }
}

fn ensure_lock_dir(dir: &Path, serial: &str) -> Result<(), FleetError> {
    std::fs::create_dir_all(dir).map_err(|source| FleetError::Io {
        serial: serial.to_string(),
        path: dir.to_path_buf(),
        source,
    })
}

fn read_lock_record(path: &Path) -> std::io::Result<DeviceLockRecord> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn is_fleet_lock_file(path: &Path) -> bool {
    path.is_file()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.starts_with("fleet-") && name.ends_with(".lock"))
}

fn is_file_older_than(path: &Path, min_age: Duration) -> bool {
    std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mtime| mtime.elapsed().ok())
        .is_some_and(|age| age > min_age)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-fleet-test-{name}-{}-{}",
            std::process::id(),
            random_token_b64url(6)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn target(serial: &str, platform: Platform) -> FleetDeviceTarget {
        FleetDeviceTarget {
            serial: serial.to_string(),
            platform,
            label: None,
        }
    }

    #[test]
    fn lock_acquire_contention_drop_and_reacquire() {
        let dir = test_dir("lifecycle");
        let serial = "192.168.1.50:5555";

        let lock1 = try_acquire_device_lock(&dir, serial, "runner-a", 60).expect("first acquire");
        assert_eq!(lock1.serial(), serial);
        assert_eq!(lock1.owner(), "runner-a");
        assert!(lock1.path().is_file());
        assert_eq!(lock1.record().pid, std::process::id());
        assert!(!lock1.token().is_empty());

        // Active lock listing must expose the acquired record.
        let active = list_active_locks(&dir);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0], *lock1.record());

        // Second concurrent acquire must be rejected with Locked metadata.
        let err = try_acquire_device_lock(&dir, serial, "runner-b", 60)
            .expect_err("second acquire must fail while held");
        match err {
            FleetError::Locked {
                serial: s,
                owner,
                pid,
                ..
            } => {
                assert_eq!(s, serial);
                assert_eq!(owner, "runner-a");
                assert_eq!(pid, std::process::id());
            }
            other => panic!("expected FleetError::Locked, got {other:?}"),
        }

        // Drop releases the lockfile cleanly and allows re-acquisition.
        let lock_path = lock1.path().to_path_buf();
        drop(lock1);
        assert!(!lock_path.exists());
        assert!(list_active_locks(&dir).is_empty());

        let lock2 = try_acquire_device_lock(&dir, serial, "runner-b", 60).expect("re-acquire");
        assert_eq!(lock2.owner(), "runner-b");
        drop(lock2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn expired_lock_is_reaped_and_old_drop_preserves_new_owner() {
        let dir = test_dir("expired");
        let serial = "00008110-001234567890001E";

        // Acquire with 0s TTL so `now_ms >= expires_at_ms` immediately.
        let expired_lock =
            try_acquire_device_lock(&dir, serial, "stale-worker", 0).expect("zero-ttl acquire");
        assert!(list_active_locks(&dir).is_empty());

        // Next caller automatically reaps the expired lock and takes ownership.
        let fresh_lock =
            try_acquire_device_lock(&dir, serial, "fresh-worker", 120).expect("reap + acquire");
        assert_eq!(fresh_lock.owner(), "fresh-worker");
        assert_ne!(fresh_lock.token(), expired_lock.token());

        // Dropping the old expired handle must NOT unlink the new owner's lockfile!
        drop(expired_lock);
        assert!(fresh_lock.path().is_file());
        let active = list_active_locks(&dir);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].owner, "fresh-worker");
        assert_eq!(active[0].token, fresh_lock.token());

        // Dropping the fresh lock finally cleans up the file.
        drop(fresh_lock);
        assert!(list_active_locks(&dir).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dead_pid_lock_is_reaped_even_with_future_expiry() {
        let dir = test_dir("dead-pid");
        std::fs::create_dir_all(&dir).expect("create test dir");
        let serial = "emulator-5554";
        let path = fleet_lock_path(&dir, serial);

        // Write a lockfile owned by a non-existent PID with a far-future expiration.
        let now_ms = now_unix_ms();
        let dead_pid = u32::MAX - 1;
        assert!(!is_pid_alive(dead_pid));
        let stale_json = serde_json::json!({
            "pid": dead_pid,
            "serial": serial,
            "owner": "crashed-worker",
            "acquired_at_ms": now_ms,
            "expires_at_ms": now_ms + 3_600_000,
        });
        std::fs::write(&path, serde_json::to_vec(&stale_json).expect("json")).expect("write");

        // Dead-PID lock must not appear as active.
        assert!(list_active_locks(&dir).is_empty());

        // Acquisition must reap the dead-PID lock and succeed.
        let acquired =
            try_acquire_device_lock(&dir, serial, "new-worker", 60).expect("reap dead pid");
        assert_eq!(acquired.owner(), "new-worker");
        assert_eq!(acquired.record().pid, std::process::id());
        drop(acquired);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_serial_and_reject_empty_serial() {
        assert_eq!(
            sanitize_device_serial("192.168.1.50:5555"),
            "192.168.1.50_5555"
        );
        assert_eq!(
            sanitize_device_serial("00008110-001234567890001E"),
            "00008110-001234567890001E"
        );
        assert_eq!(sanitize_device_serial("../a/b c"), ".._a_b_c");

        let dir = test_dir("empty-serial");
        let err = try_acquire_device_lock(&dir, "   ", "runner", 60)
            .expect_err("empty serial must fail");
        assert!(matches!(err, FleetError::InvalidSerial));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reap_stale_locks_cleans_only_stale_entries() {
        let dir = test_dir("reap-helper");
        let active = try_acquire_device_lock(&dir, "dev-live", "worker-1", 120).expect("live");
        let _expired =
            try_acquire_device_lock(&dir, "dev-expired", "worker-2", 0).expect("expired");

        let reaped = reap_stale_locks(&dir);
        assert_eq!(reaped, 1);

        let remaining = list_active_locks(&dir);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].serial, "dev-live");

        drop(active);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_robin_sharding_across_two_and_three_devices() {
        let devices_2 = vec![
            target("dev-1", Platform::Android),
            target("dev-2", Platform::Android),
        ];
        let suites_5: Vec<PathBuf> = (1..=5)
            .map(|i| PathBuf::from(format!("suites/s{i}.toml")))
            .collect();

        let plan_2 = assign_shards_round_robin(&devices_2, &suites_5);
        assert_eq!(plan_2.len(), 2);
        assert_eq!(plan_2[0].device.serial, "dev-1");
        assert_eq!(
            plan_2[0].suite_paths,
            vec![
                PathBuf::from("suites/s1.toml"),
                PathBuf::from("suites/s3.toml"),
                PathBuf::from("suites/s5.toml"),
            ]
        );
        assert_eq!(plan_2[1].device.serial, "dev-2");
        assert_eq!(
            plan_2[1].suite_paths,
            vec![
                PathBuf::from("suites/s2.toml"),
                PathBuf::from("suites/s4.toml"),
            ]
        );

        let devices_3 = vec![
            target("dev-1", Platform::Android),
            target("dev-2", Platform::Ios),
            target("dev-3", Platform::Android),
        ];
        let plan_3 = assign_shards_round_robin(&devices_3, &suites_5);
        assert_eq!(plan_3.len(), 3);
        assert_eq!(plan_3[0].suite_paths.len(), 2);
        assert_eq!(plan_3[1].suite_paths.len(), 2);
        assert_eq!(plan_3[2].suite_paths.len(), 1);
        assert_eq!(plan_3[2].suite_paths[0], PathBuf::from("suites/s3.toml"));

        // More devices than suites (when >= 2 suites) omits idle devices.
        let plan_sparse = assign_shards_round_robin(&devices_3, &suites_5[..2]);
        assert_eq!(plan_sparse.len(), 2);
        assert_eq!(plan_sparse[0].device.serial, "dev-1");
        assert_eq!(plan_sparse[1].device.serial, "dev-2");

        // Empty inputs produce empty plans.
        assert!(assign_shards_round_robin(&[], &suites_5).is_empty());
        assert!(assign_shards_round_robin(&devices_3, &[]).is_empty());
    }

    #[test]
    fn broadcast_mode_runs_single_suite_across_all_devices() {
        let devices = vec![
            FleetDeviceTarget::new("pixel-9", Platform::Android, Some("primary".into())),
            FleetDeviceTarget::new("iphone-16", Platform::Ios, Some("secondary".into())),
            FleetDeviceTarget::new("emulator-5554", Platform::Android, None),
        ];
        let suite = PathBuf::from("suites/smoke.toml");

        let direct = assign_broadcast(&devices, &suite);
        assert_eq!(direct.len(), 3);
        for (assignment, dev) in direct.iter().zip(&devices) {
            assert_eq!(&assignment.device, dev);
            assert_eq!(assignment.suite_paths, vec![suite.clone()]);
        }

        // Single-suite call to `assign_shards_round_robin` also broadcasts across all N devices.
        let via_rr = assign_shards_round_robin(&devices, std::slice::from_ref(&suite));
        assert_eq!(via_rr, direct);

        assert!(assign_broadcast(&[], &suite).is_empty());
    }

    #[test]
    fn fleet_run_report_aggregates_all_pass_partial_fail_and_empty() {
        let pass_1 = FleetDeviceOutcome {
            serial: "dev-1".to_string(),
            platform: Platform::Android,
            suite_name: "login".to_string(),
            ok: true,
            passed: 4,
            failed: 0,
            elapsed_ms: 1_200,
            error: None,
        };
        let pass_2 = FleetDeviceOutcome {
            serial: "dev-2".to_string(),
            platform: Platform::Ios,
            suite_name: "checkout".to_string(),
            ok: true,
            passed: 3,
            failed: 0,
            elapsed_ms: 1_450,
            error: None,
        };
        let fail_1 = FleetDeviceOutcome {
            serial: "dev-3".to_string(),
            platform: Platform::Android,
            suite_name: "settings".to_string(),
            ok: false,
            passed: 2,
            failed: 1,
            elapsed_ms: 980,
            error: Some("assertion failed on toggle".to_string()),
        };

        let all_pass = FleetRunReport::from_outcomes(
            "shard",
            1_500,
            vec![pass_1.clone(), pass_2.clone()],
        );
        assert_eq!(all_pass.mode, "shard");
        assert_eq!(all_pass.total_runs, 2);
        assert_eq!(all_pass.passed_runs, 2);
        assert_eq!(all_pass.failed_runs, 0);
        assert!(all_pass.ok);
        assert_eq!(all_pass.elapsed_ms, 1_500);
        assert_eq!(all_pass.outcomes.len(), 2);

        let partial = FleetRunReport::from_outcomes(
            "broadcast",
            2_100,
            vec![pass_1, pass_2, fail_1],
        );
        assert_eq!(partial.mode, "broadcast");
        assert_eq!(partial.total_runs, 3);
        assert_eq!(partial.passed_runs, 2);
        assert_eq!(partial.failed_runs, 1);
        assert!(!partial.ok);
        assert_eq!(partial.elapsed_ms, 2_100);

        let empty = FleetRunReport::from_outcomes("shard", 0, Vec::new());
        assert_eq!(empty.total_runs, 0);
        assert_eq!(empty.passed_runs, 0);
        assert_eq!(empty.failed_runs, 0);
        assert!(!empty.ok);
    }
}
