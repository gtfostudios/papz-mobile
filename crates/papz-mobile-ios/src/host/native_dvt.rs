//! Native DVT (`dtservicehub`) and `os_trace_relay` host adapters:
//! - DVT `ScreenshotClient` (zero companion runner RAM — ideal fallback on 2 GiB 6th-gen iPads).
//! - DVT `SysmontapClient` system & process telemetry snapshot helper.
//! - `os_trace_relay` structured syslog reader for crash and runner diagnostics.

use crate::error::IosError;
use crate::host::HostProviderConfig;
use papz_mobile_core::TelemetrySummary;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default sampling interval for a single `sysmontap` telemetry capture.
pub const DEFAULT_SYSMON_INTERVAL_MS: u32 = 500;
/// Maximum number of `sysmontap` samples inspected to skip initial iOS baseline-only rows.
pub const MAX_SYSMON_SAMPLE_ATTEMPTS: usize = 3;
/// Minimum timeout applied to `usbmuxd` / `os_trace_relay` connect and `start_trace` handshakes
/// so short read windows still complete USB Lockdown setup while wedged daemons fail fast.
pub const MIN_OS_TRACE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Standard 8-byte PNG file header magic.
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Normalized snapshot extracted from a single DVT `sysmontap` sample row.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DvtSysmonSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_total_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_user_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_system_percent: Option<f32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_used_bytes: Option<u64>,
    pub process_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_process_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_process_memory_bytes: Option<u64>,
}

impl DvtSysmonSnapshot {
    /// Converts a DVT `sysmontap` snapshot into `papz-mobile-core`'s [`TelemetrySummary`].
    #[must_use]
    pub fn to_telemetry_summary(&self, package: Option<&str>) -> TelemetrySummary {
        let mem_bytes = self.matched_process_memory_bytes.or(self.memory_used_bytes);
        let total_pss_kb = mem_bytes.map(|b| b / 1024);
        TelemetrySummary {
            package: package.map(ToString::to_string),
            total_pss_kb,
            ..TelemetrySummary::default()
        }
    }
}

/// Structured severity level emitted by `com.apple.os_trace_relay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsTraceLevel {
    Notice,
    Info,
    Debug,
    Error,
    Fault,
}

/// Single structured log record read from `com.apple.os_trace_relay`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsTraceEntry {
    pub pid: u32,
    pub timestamp: String,
    pub level: OsTraceLevel,
    pub image_name: String,
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    pub message: String,
    pub mach_timestamp: u64,
}

/// Client-side filter and cap for bounded `os_trace_relay` reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsTraceFilter {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_contains: Option<String>,
    /// Maximum number of matching entries to collect before stopping.
    pub max_entries: usize,
}

impl Default for OsTraceFilter {
    fn default() -> Self {
        Self {
            pid: None,
            subsystem_prefix: None,
            message_contains: None,
            max_entries: 100,
        }
    }
}

impl OsTraceFilter {
    /// Returns `true` when `entry` satisfies all configured filter predicates.
    #[must_use]
    pub fn matches(&self, entry: &OsTraceEntry) -> bool {
        if let Some(pid) = self.pid {
            if entry.pid != pid {
                return false;
            }
        }
        if let Some(prefix) = &self.subsystem_prefix {
            let matches_sub = entry
                .subsystem
                .as_deref()
                .is_some_and(|s| s.starts_with(prefix.as_str()));
            if !matches_sub {
                return false;
            }
        }
        if let Some(needle) = &self.message_contains {
            if !entry.message.contains(needle.as_str()) {
                return false;
            }
        }
        true
    }
}

/// Returns `true` if `bytes` begins with the 8-byte PNG signature (`\x89PNG\r\n\x1a\n`).
#[must_use]
pub fn is_png_signature(bytes: &[u8]) -> bool {
    bytes.len() >= PNG_SIGNATURE.len() && bytes[..PNG_SIGNATURE.len()] == PNG_SIGNATURE
}

/// Returns `true` when `snapshot` represents an initial iOS `sysmontap` baseline/empty row
/// rather than a populated live telemetry sample.
///
/// On iPadOS 17.7+, the first sample emitted after `sysmontap::start()` carries no process table
/// (`process_count == 0`) and negative sentinel CPU loads (`-1.0`) because two ticks are needed
/// to compute CPU deltas.
#[must_use]
pub fn is_baseline_only_sample(snapshot: &DvtSysmonSnapshot) -> bool {
    let has_negative_cpu = snapshot.cpu_total_percent.is_some_and(|v| v < 0.0)
        || snapshot.cpu_user_percent.is_some_and(|v| v < 0.0)
        || snapshot.cpu_system_percent.is_some_and(|v| v < 0.0);
    let no_process_data = snapshot.process_count == 0 && snapshot.memory_used_bytes.is_none();
    has_negative_cpu || no_process_data
}

/// Computes the bounded connect/start timeout for [`read_os_trace_logs`], ensuring at least
/// [`MIN_OS_TRACE_CONNECT_TIMEOUT`] while respecting longer caller-requested read durations.
#[must_use]
pub fn os_trace_connect_timeout(read_duration: Duration) -> Duration {
    read_duration.max(MIN_OS_TRACE_CONNECT_TIMEOUT)
}

/// Captures a raw PNG screenshot through DVT `ScreenshotClient` over an active RSD userspace tunnel
/// (zero companion runner RAM).
#[cfg(feature = "idevice-host")]
pub async fn capture_dvt_screenshot_rsd(
    session: &mut crate::host::tunnel::UserspaceTunnelSession,
) -> Result<Vec<u8>, IosError> {
    let (adapter, handshake) = session.adapter_and_handshake_mut();
    let port = handshake
        .services
        .get("com.apple.instruments.dtservicehub")
        .map(|s| s.port)
        .ok_or_else(|| {
            IosError::Protocol(
                "RSD service 'com.apple.instruments.dtservicehub' not advertised".to_string(),
            )
        })?;
    let stream = adapter.connect(port).await?;
    let mut dvt = idevice::dvt::remote_server::RemoteServerClient::new(
        Box::new(stream) as Box<dyn idevice::ReadWrite>
    );
    // Consume the initial DVT capabilities greeting before opening service channels.
    dvt.read_message(0)
        .await
        .map_err(|e| IosError::from_idevice("DVT initial greeting", e))?;

    let mut screenshot = idevice::dvt::screenshot::ScreenshotClient::new(&mut dvt)
        .await
        .map_err(|e| IosError::from_idevice("DVT ScreenshotClient channel", e))?;
    screenshot
        .take_screenshot()
        .await
        .map_err(|e| IosError::from_idevice("DVT take_screenshot", e))
}

/// Captures a screenshot over USB using DVT `ScreenshotClient` (opening a zero-admin userspace
/// `CoreDeviceProxy` tunnel on iOS 17+, or falling back to Lockdown DVT on older iOS versions).
///
/// Consumes zero companion runner memory on the device, making it an ideal fallback for 2 GiB
/// 6th-gen iPads when `PapzIosRunner` is not running.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn capture_dvt_screenshot_usb(
    udid: Option<&str>,
    config: &HostProviderConfig,
) -> Result<Vec<u8>, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        match crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await {
            Ok(mut session) => capture_dvt_screenshot_rsd(&mut session).await,
            Err(_tunnel_err) => {
                // Fallback for pre-iOS 17 devices exposing Instruments over Lockdown directly.
                let mut dvt = <idevice::dvt::remote_server::RemoteServerClient<
                    Box<dyn idevice::ReadWrite + 'static>,
                > as idevice::IdeviceService>::connect(&provider)
                .await
                .map_err(|e| IosError::from_idevice("DVT Lockdown connect", e))?;
                dvt.read_message(0)
                    .await
                    .map_err(|e| IosError::from_idevice("DVT Lockdown greeting", e))?;
                let mut screenshot = idevice::dvt::screenshot::ScreenshotClient::new(&mut dvt)
                    .await
                    .map_err(|e| IosError::from_idevice("DVT Lockdown ScreenshotClient", e))?;
                screenshot
                    .take_screenshot()
                    .await
                    .map_err(|e| IosError::from_idevice("DVT Lockdown take_screenshot", e))
            }
        }
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled("DVT screenshot capture"))
    }
}

/// Captures a single system & process telemetry snapshot via DVT `SysmontapClient` over an active
/// RSD userspace tunnel.
#[cfg(feature = "idevice-host")]
pub async fn capture_sysmon_snapshot_rsd(
    session: &mut crate::host::tunnel::UserspaceTunnelSession,
    process_filter: Option<&str>,
    interval_ms: u32,
) -> Result<DvtSysmonSnapshot, IosError> {
    // 1. Connect DVT and discover supported sysmon attribute tables via DeviceInfoClient.
    let (adapter, handshake) = session.adapter_and_handshake_mut();
    let port = handshake
        .services
        .get("com.apple.instruments.dtservicehub")
        .map(|s| s.port)
        .ok_or_else(|| {
            IosError::Protocol(
                "RSD service 'com.apple.instruments.dtservicehub' not advertised".to_string(),
            )
        })?;
    let stream = adapter.connect(port).await?;
    let mut dvt = idevice::dvt::remote_server::RemoteServerClient::new(
        Box::new(stream) as Box<dyn idevice::ReadWrite>
    );
    dvt.read_message(0)
        .await
        .map_err(|e| IosError::from_idevice("DVT initial greeting", e))?;

    let (process_attributes, system_attributes) = {
        let mut info = idevice::dvt::device_info::DeviceInfoClient::new(&mut dvt)
            .await
            .map_err(|e| IosError::from_idevice("DVT DeviceInfoClient", e))?;
        let proc_attrs = info.sysmon_process_attributes().await.unwrap_or_default();
        let sys_attrs = info.sysmon_system_attributes().await.unwrap_or_default();
        (proc_attrs, sys_attrs)
    };

    // 2. Configure and start sysmontap, then read up to MAX_SYSMON_SAMPLE_ATTEMPTS samples so
    // an initial iOS baseline-only row (negative CPU / empty process table) is skipped.
    let mut tap = idevice::dvt::sysmontap::SysmontapClient::new(&mut dvt)
        .await
        .map_err(|e| IosError::from_idevice("DVT SysmontapClient", e))?;
    let effective_interval_ms = interval_ms.max(100);
    let cfg = idevice::dvt::sysmontap::SysmontapConfig {
        interval_ms: effective_interval_ms,
        process_attributes: process_attributes.clone(),
        system_attributes,
    };
    tap.set_config(&cfg)
        .await
        .map_err(|e| IosError::from_idevice("sysmontap set_config", e))?;
    tap.start()
        .await
        .map_err(|e| IosError::from_idevice("sysmontap start", e))?;

    // 3. Bound total sampling wait across retries; fall back to the last received sample if all
    // received rows remain baseline-only or a subsequent retry times out.
    let total_budget = Duration::from_secs(10)
        .max(Duration::from_millis(u64::from(effective_interval_ms).saturating_mul(4)));
    let deadline = tokio::time::Instant::now() + total_budget;
    let mut last_snapshot: Option<DvtSysmonSnapshot> = None;
    let mut last_error: Option<IosError> = None;

    for _ in 0..MAX_SYSMON_SAMPLE_ATTEMPTS {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        match tokio::time::timeout(remaining, tap.next_sample()).await {
            Ok(Ok(sample)) => {
                let snapshot = extract_sysmon_snapshot(&sample, &process_attributes, process_filter);
                let is_baseline = is_baseline_only_sample(&snapshot);
                last_snapshot = Some(snapshot);
                if !is_baseline {
                    break;
                }
            }
            Ok(Err(e)) => {
                last_error = Some(IosError::from_idevice("sysmontap next_sample", e));
                break;
            }
            Err(_) => {
                last_error = Some(IosError::Timeout(
                    "sysmontap next_sample timed out".to_string(),
                ));
                break;
            }
        }
    }
    let _ = tap.stop().await;

    if let Some(snapshot) = last_snapshot {
        return Ok(snapshot);
    }
    Err(last_error.unwrap_or_else(|| {
        IosError::Timeout("sysmontap next_sample timed out".to_string())
    }))
}

#[cfg(feature = "idevice-host")]
fn extract_sysmon_snapshot(
    sample: &idevice::dvt::sysmontap::SysmontapSample,
    process_attributes: &[String],
    process_filter: Option<&str>,
) -> DvtSysmonSnapshot {
    let mut snap = DvtSysmonSnapshot::default();

    if let Some(cpu) = &sample.system_cpu_usage {
        snap.cpu_total_percent = plist_as_f32(cpu.get("CPU_TotalLoad"));
        snap.cpu_user_percent = plist_as_f32(cpu.get("CPU_UserLoad"));
        snap.cpu_system_percent = plist_as_f32(cpu.get("CPU_SystemLoad"));
    }

    if let Some(procs) = &sample.processes {
        snap.process_count = procs.len();
        let name_idx = process_attributes.iter().position(|a| a == "name");
        let phys_idx = process_attributes
            .iter()
            .position(|a| a == "physFootprint" || a == "memResidentSize");

        let mut total_mem: u64 = 0;
        for (pid_str, val) in procs {
            let Some(arr) = val.as_array() else {
                continue;
            };
            let proc_mem = phys_idx
                .and_then(|i| arr.get(i))
                .and_then(plist::Value::as_unsigned_integer);
            if let Some(m) = proc_mem {
                total_mem = total_mem.saturating_add(m);
            }
            if let Some(filter) = process_filter {
                let proc_name = name_idx
                    .and_then(|i| arr.get(i))
                    .and_then(plist::Value::as_string)
                    .unwrap_or("");
                if proc_name.eq_ignore_ascii_case(filter) || proc_name.contains(filter) {
                    snap.matched_process_pid = pid_str.parse::<u32>().ok();
                    snap.matched_process_memory_bytes = proc_mem;
                }
            }
        }
        if total_mem > 0 {
            snap.memory_used_bytes = Some(total_mem);
        }
    }

    snap
}

#[cfg(feature = "idevice-host")]
fn plist_as_f32(val: Option<&plist::Value>) -> Option<f32> {
    match val? {
        plist::Value::Real(r) => Some(*r as f32),
        plist::Value::Integer(i) => i.as_signed().map(|v| v as f32),
        _ => None,
    }
}

/// Captures a one-shot DVT `sysmontap` snapshot over a USB userspace tunnel.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn capture_sysmon_snapshot_usb(
    udid: Option<&str>,
    process_filter: Option<&str>,
    interval_ms: u32,
    config: &HostProviderConfig,
) -> Result<DvtSysmonSnapshot, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        capture_sysmon_snapshot_rsd(&mut session, process_filter, interval_ms).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, process_filter, interval_ms, config);
        Err(IosError::idevice_host_disabled(
            "DVT sysmontap telemetry capture",
        ))
    }
}

/// Reads structured syslog entries from `com.apple.os_trace_relay` over USB until either
/// `filter.max_entries` matching entries are collected or `duration` elapses.
///
/// Works over USB Lockdown without requiring a DDI or CoreDevice tunnel.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`.
pub async fn read_os_trace_logs(
    udid: Option<&str>,
    filter: &OsTraceFilter,
    duration: Duration,
    config: &HostProviderConfig,
) -> Result<Vec<OsTraceEntry>, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        use idevice::IdeviceService as _;

        // 1. Bound provider lookup, connect, and start_trace so a wedged usbmuxd never hangs.
        let connect_timeout = os_trace_connect_timeout(duration);
        let connect_deadline = tokio::time::Instant::now() + connect_timeout;
        let remaining_connect = |stage: &str| -> Result<Duration, IosError> {
            connect_deadline
                .checked_duration_since(tokio::time::Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or_else(|| IosError::Timeout(format!("{stage} timed out")))
        };

        let (provider, _) = tokio::time::timeout(
            remaining_connect("os_trace_relay provider lookup")?,
            crate::host::build_usbmuxd_provider(udid, config),
        )
        .await
        .map_err(|_| IosError::Timeout("os_trace_relay provider lookup timed out".to_string()))??;

        let client = tokio::time::timeout(
            remaining_connect("os_trace_relay connect")?,
            idevice::os_trace_relay::OsTraceRelayClient::connect(&provider),
        )
        .await
        .map_err(|_| IosError::Timeout("os_trace_relay connect timed out".to_string()))?
        .map_err(|e| IosError::from_idevice("os_trace_relay connect", e))?;

        let mut receiver = tokio::time::timeout(
            remaining_connect("os_trace_relay start_trace")?,
            client.start_trace(filter.pid),
        )
        .await
        .map_err(|_| IosError::Timeout("os_trace_relay start_trace timed out".to_string()))?
        .map_err(|e| IosError::from_idevice("os_trace_relay start_trace", e))?;

        // 2. Collect filtered log entries up to cap or caller duration.

        let cap = filter.max_entries.max(1);
        let mut collected = Vec::with_capacity(cap.min(256));
        let deadline = tokio::time::Instant::now() + duration;

        while collected.len() < cap {
            let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now())
            else {
                break;
            };
            match tokio::time::timeout(remaining, receiver.next()).await {
                Ok(Ok(log)) => {
                    let level = match log.level {
                        idevice::os_trace_relay::LogLevel::Notice => OsTraceLevel::Notice,
                        idevice::os_trace_relay::LogLevel::Info => OsTraceLevel::Info,
                        idevice::os_trace_relay::LogLevel::Debug => OsTraceLevel::Debug,
                        idevice::os_trace_relay::LogLevel::Error => OsTraceLevel::Error,
                        idevice::os_trace_relay::LogLevel::Fault => OsTraceLevel::Fault,
                    };
                    let (subsystem, category) = match log.label {
                        Some(label) => (Some(label.subsystem), Some(label.category)),
                        None => (None, None),
                    };
                    let entry = OsTraceEntry {
                        pid: log.pid,
                        timestamp: log.timestamp.to_string(),
                        level,
                        image_name: log.image_name,
                        filename: log.filename,
                        subsystem,
                        category,
                        message: log.message,
                        mach_timestamp: log.mach_timestamp,
                    };
                    if filter.matches(&entry) {
                        collected.push(entry);
                    }
                }
                Ok(Err(e)) => {
                    if !collected.is_empty() {
                        break;
                    }
                    return Err(IosError::from_idevice("os_trace_relay next", e));
                }
                Err(_) => break,
            }
        }

        Ok(collected)
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, filter, duration, config);
        Err(IosError::idevice_host_disabled(
            "os_trace_relay syslog reader",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysmon_snapshot_converts_to_telemetry_summary() {
        let snap = DvtSysmonSnapshot {
            cpu_total_percent: Some(37.5),
            cpu_user_percent: Some(25.0),
            cpu_system_percent: Some(12.5),
            memory_used_bytes: Some(512 * 1024 * 1024),
            process_count: 140,
            matched_process_pid: Some(420),
            matched_process_memory_bytes: Some(64 * 1024 * 1024),
        };
        let summary = snap.to_telemetry_summary(Some("com.example.app"));
        assert_eq!(summary.package.as_deref(), Some("com.example.app"));
        assert_eq!(summary.total_pss_kb, Some(64 * 1024));
    }

    #[test]
    fn os_trace_filter_matches_pid_subsystem_and_substring() {
        let entry = OsTraceEntry {
            pid: 99,
            timestamp: "2026-01-01 00:00:00".to_string(),
            level: OsTraceLevel::Info,
            image_name: "PapzIosRunner".to_string(),
            filename: "Runner.swift".to_string(),
            subsystem: Some("com.papz.runner".to_string()),
            category: Some("http".to_string()),
            message: "listening on port 8468".to_string(),
            mach_timestamp: 12345,
        };
        let filter = OsTraceFilter {
            pid: Some(99),
            subsystem_prefix: Some("com.papz".to_string()),
            message_contains: Some("8468".to_string()),
            max_entries: 10,
        };
        assert!(filter.matches(&entry));

        let wrong_pid = OsTraceFilter {
            pid: Some(100),
            ..filter.clone()
        };
        assert!(!wrong_pid.matches(&entry));
    }

    #[test]
    fn png_signature_validator_detects_valid_and_invalid_headers() {
        let mut valid = PNG_SIGNATURE.to_vec();
        valid.extend_from_slice(&[0x00, 0x00, 0x00, 0x0D]);
        assert!(is_png_signature(&valid));
        assert!(!is_png_signature(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(!is_png_signature(&[]));
    }

    #[test]
    fn is_baseline_only_sample_detects_empty_and_negative_cpu_rows() {
        // Real iPadOS 17.7.12 first sysmontap row: negative sentinel CPU + 0 processes.
        let ipados_baseline = DvtSysmonSnapshot {
            cpu_total_percent: Some(100.0),
            cpu_user_percent: Some(-1.0),
            cpu_system_percent: Some(-1.0),
            memory_used_bytes: None,
            process_count: 0,
            matched_process_pid: None,
            matched_process_memory_bytes: None,
        };
        assert!(is_baseline_only_sample(&ipados_baseline));
        assert!(is_baseline_only_sample(&DvtSysmonSnapshot::default()));

        // Negative CPU sentinel even when process list is already populated.
        let neg_cpu_with_procs = DvtSysmonSnapshot {
            cpu_total_percent: Some(50.0),
            cpu_user_percent: Some(-1.0),
            cpu_system_percent: Some(5.0),
            memory_used_bytes: Some(256 * 1024 * 1024),
            process_count: 110,
            matched_process_pid: None,
            matched_process_memory_bytes: None,
        };
        assert!(is_baseline_only_sample(&neg_cpu_with_procs));

        // Empty process table & no memory even with non-negative CPU.
        let empty_procs = DvtSysmonSnapshot {
            cpu_total_percent: Some(15.0),
            cpu_user_percent: Some(10.0),
            cpu_system_percent: Some(5.0),
            memory_used_bytes: None,
            process_count: 0,
            matched_process_pid: None,
            matched_process_memory_bytes: None,
        };
        assert!(is_baseline_only_sample(&empty_procs));

        // Live populated sample.
        let live = DvtSysmonSnapshot {
            cpu_total_percent: Some(22.5),
            cpu_user_percent: Some(14.5),
            cpu_system_percent: Some(8.0),
            memory_used_bytes: Some(512 * 1024 * 1024),
            process_count: 142,
            matched_process_pid: Some(420),
            matched_process_memory_bytes: Some(64 * 1024 * 1024),
        };
        assert!(!is_baseline_only_sample(&live));

        // Idle live sample (0.0 CPU is valid, not negative).
        let idle_live = DvtSysmonSnapshot {
            cpu_total_percent: Some(0.0),
            cpu_user_percent: Some(0.0),
            cpu_system_percent: Some(0.0),
            memory_used_bytes: Some(128 * 1024 * 1024),
            process_count: 85,
            matched_process_pid: None,
            matched_process_memory_bytes: None,
        };
        assert!(!is_baseline_only_sample(&idle_live));

        // Live process sample with omitted CPU metrics.
        let procs_without_cpu = DvtSysmonSnapshot {
            cpu_total_percent: None,
            cpu_user_percent: None,
            cpu_system_percent: None,
            memory_used_bytes: Some(128 * 1024 * 1024),
            process_count: 75,
            matched_process_pid: None,
            matched_process_memory_bytes: None,
        };
        assert!(!is_baseline_only_sample(&procs_without_cpu));
    }

    #[test]
    fn os_trace_connect_timeout_enforces_minimum_and_respects_longer_duration() {
        assert_eq!(
            os_trace_connect_timeout(Duration::ZERO),
            MIN_OS_TRACE_CONNECT_TIMEOUT
        );
        assert_eq!(
            os_trace_connect_timeout(Duration::from_secs(2)),
            MIN_OS_TRACE_CONNECT_TIMEOUT
        );
        assert_eq!(
            os_trace_connect_timeout(Duration::from_secs(25)),
            Duration::from_secs(25)
        );
    }
}
