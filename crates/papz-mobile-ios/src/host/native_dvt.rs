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
/// Maximum number of `sysmontap` data ticks inspected to skip initial iOS baseline-only rows.
pub const MAX_SYSMON_SAMPLE_ATTEMPTS: usize = 6;
/// Apple arm64 iOS/iPadOS VM page size (16 KiB) used when converting `System.vmUsedCount` fallback.
#[cfg(feature = "idevice-host")]
const IOS_ARM64_VM_PAGE_BYTES: u64 = 16 * 1024;
/// DVT Instruments `sysmontap` channel identifier.
#[cfg(feature = "idevice-host")]
const SYSMONTAP_CHANNEL_IDENTIFIER: &str = "com.apple.instruments.server.services.sysmontap";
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

/// Captures a single system & process telemetry snapshot via DVT `sysmontap` over an active
/// RSD userspace tunnel.
///
/// Opens the raw `com.apple.instruments.server.services.sysmontap` DTX channel directly rather
/// than calling `idevice::dvt::sysmontap::SysmontapClient::next_sample()`, because on live
/// iPadOS 17.7+ each tick arrives as a multi-row `Value::Array` (`row[0]` = `System`/`SystemCPUUsage`,
/// `row[1]` = `Processes`) and `next_sample()` returns on `row[0]` while dropping `row[1]`.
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

    let (mut process_attributes, mut system_attributes) = {
        let mut info = idevice::dvt::device_info::DeviceInfoClient::new(&mut dvt)
            .await
            .map_err(|e| IosError::from_idevice("DVT DeviceInfoClient", e))?;
        let proc_attrs = info.sysmon_process_attributes().await.unwrap_or_default();
        let sys_attrs = info.sysmon_system_attributes().await.unwrap_or_default();
        (proc_attrs, sys_attrs)
    };

    // 2. Open the raw sysmontap DTX channel, send setConfig: + start, and read all rows in each
    // pushed Array (avoiding idevice::SysmontapClient::next_sample dropping row[1] Processes).
    let mut channel = dvt
        .make_channel(SYSMONTAP_CHANNEL_IDENTIFIER)
        .await
        .map_err(|e| IosError::from_idevice("DVT sysmontap channel", e))?;

    let effective_interval_ms = interval_ms.max(100);
    let mut cfg = plist::Dictionary::new();
    cfg.insert(
        "ur".into(),
        plist::Value::Integer(i64::from(effective_interval_ms).into()),
    );
    cfg.insert("bm".into(), plist::Value::Integer(0i64.into()));
    cfg.insert(
        "procAttrs".into(),
        plist::Value::Array(
            process_attributes
                .iter()
                .map(|s| plist::Value::String(s.clone()))
                .collect(),
        ),
    );
    cfg.insert(
        "sysAttrs".into(),
        plist::Value::Array(
            system_attributes
                .iter()
                .map(|s| plist::Value::String(s.clone()))
                .collect(),
        ),
    );
    cfg.insert("cpuUsage".into(), plist::Value::Boolean(true));
    cfg.insert("physFootprint".into(), plist::Value::Boolean(true));
    cfg.insert(
        "sampleInterval".into(),
        plist::Value::Integer((i64::from(effective_interval_ms) * 1_000_000).into()),
    );

    channel
        .call_method(
            Some(plist::Value::String("setConfig:".into())),
            Some(vec![idevice::dvt::message::AuxValue::archived_value(
                plist::Value::Dictionary(cfg),
            )]),
            false,
        )
        .await
        .map_err(|e| IosError::from_idevice("sysmontap setConfig:", e))?;

    channel
        .call_method(Some(plist::Value::String("start".into())), None, false)
        .await
        .map_err(|e| IosError::from_idevice("sysmontap start", e))?;

    // 3. Bound total sampling wait across retries; skip DTTapMessagePlist ack/heartbeat frames and
    // tick-1 baseline rows (`EnabledCPUs == 0` / NSNull cpuUsage), merging all rows per tick.
    let total_budget = Duration::from_secs(10)
        .max(Duration::from_millis(u64::from(effective_interval_ms).saturating_mul(6)));
    let deadline = tokio::time::Instant::now() + total_budget;
    let mut data_ticks_seen = 0usize;
    let mut last_snapshot: Option<DvtSysmonSnapshot> = None;
    let mut last_error: Option<IosError> = None;

    while data_ticks_seen < MAX_SYSMON_SAMPLE_ATTEMPTS {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        match tokio::time::timeout(remaining, channel.read_message()).await {
            Ok(Ok(msg)) => {
                let Some(decoded) = msg.data else { continue };
                let rows: Vec<plist::Value> = match decoded {
                    plist::Value::Array(arr) => arr,
                    plist::Value::Dictionary(d) => vec![plist::Value::Dictionary(d)],
                    _ => continue,
                };
                // Pick up inline attribute tables if DeviceInfoClient returned empty lists.
                if process_attributes.is_empty() {
                    if let Some(inline_proc) = extract_inline_string_array(&rows, "ProcessesAttributes") {
                        process_attributes = inline_proc;
                    }
                }
                if system_attributes.is_empty() {
                    if let Some(inline_sys) = extract_inline_string_array(&rows, "SystemAttributes") {
                        system_attributes = inline_sys;
                    }
                }

                let Some(tick) = parse_sysmon_dtx_rows(
                    &rows,
                    &process_attributes,
                    &system_attributes,
                    process_filter,
                ) else {
                    // Non-data DTTapMessagePlist ack or heartbeat message — do not count as a tick.
                    continue;
                };
                data_ticks_seen += 1;

                // Merge with prior tick when an OS delivers CPU and Processes in adjacent messages.
                let merged = merge_sysmon_snapshots(last_snapshot.as_ref(), &tick.snapshot);
                let is_baseline = tick.is_baseline() || is_baseline_only_sample(&merged);
                last_snapshot = Some(merged);
                if !is_baseline {
                    break;
                }
            }
            Ok(Err(e)) => {
                last_error = Some(IosError::from_idevice("sysmontap read_message", e));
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

    let _ = channel
        .call_method(Some(plist::Value::String("stop".into())), None, false)
        .await;

    if let Some(snapshot) = last_snapshot {
        return Ok(snapshot);
    }
    Err(last_error.unwrap_or_else(|| {
        IosError::Timeout("sysmontap next_sample timed out".to_string())
    }))
}

/// Parsed single DTX `sysmontap` data tick combining all row dicts in a pushed `Value::Array`.
#[cfg(feature = "idevice-host")]
#[derive(Debug, Clone, PartialEq)]
struct ParsedSysmonTick {
    snapshot: DvtSysmonSnapshot,
    enabled_cpus: Option<u64>,
    has_process_cpu_usage: bool,
}

#[cfg(feature = "idevice-host")]
impl ParsedSysmonTick {
    fn is_baseline(&self) -> bool {
        // Live iPadOS 17.7.12 tick 1 sets `EnabledCPUs = 0` and `CPU_TotalLoad = 0.0` with NSNull
        // `cpuUsage` on every process row even though the process table is already populated.
        if self.enabled_cpus == Some(0) {
            return true;
        }
        if is_baseline_only_sample(&self.snapshot) {
            return true;
        }
        // Fallback when EnabledCPUs is omitted: 0.0 total CPU + no numeric process cpuUsage yet.
        self.enabled_cpus.is_none()
            && self.snapshot.cpu_total_percent == Some(0.0)
            && !self.has_process_cpu_usage
    }
}

#[cfg(feature = "idevice-host")]
fn extract_inline_string_array(rows: &[plist::Value], key: &str) -> Option<Vec<String>> {
    for row in rows {
        if let Some(arr) = row
            .as_dictionary()
            .and_then(|d| d.get(key))
            .and_then(plist::Value::as_array)
        {
            let vals: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_string().map(ToString::to_string))
                .collect();
            if !vals.is_empty() {
                return Some(vals);
            }
        }
    }
    None
}

#[cfg(feature = "idevice-host")]
fn merge_sysmon_snapshots(
    prev: Option<&DvtSysmonSnapshot>,
    curr: &DvtSysmonSnapshot,
) -> DvtSysmonSnapshot {
    let Some(prev) = prev else {
        return curr.clone();
    };
    DvtSysmonSnapshot {
        cpu_total_percent: curr.cpu_total_percent.or(prev.cpu_total_percent),
        cpu_user_percent: curr.cpu_user_percent.or(prev.cpu_user_percent),
        cpu_system_percent: curr.cpu_system_percent.or(prev.cpu_system_percent),
        memory_used_bytes: curr.memory_used_bytes.or(prev.memory_used_bytes),
        process_count: if curr.process_count > 0 {
            curr.process_count
        } else {
            prev.process_count
        },
        matched_process_pid: curr.matched_process_pid.or(prev.matched_process_pid),
        matched_process_memory_bytes: curr
            .matched_process_memory_bytes
            .or(prev.matched_process_memory_bytes),
    }
}

/// Parses and merges all row dictionaries in a single DTX `sysmontap` payload (`Value::Array` or
/// single `Value::Dictionary`).
///
/// Returns `None` for non-data messages (such as `DTTapMessagePlist` start acks or heartbeats).
#[cfg(feature = "idevice-host")]
fn parse_sysmon_dtx_rows(
    rows: &[plist::Value],
    process_attributes: &[String],
    system_attributes: &[String],
    process_filter: Option<&str>,
) -> Option<ParsedSysmonTick> {
    let mut saw_data = false;
    let mut snap = DvtSysmonSnapshot::default();
    let mut enabled_cpus: Option<u64> = None;
    let mut has_process_cpu_usage = false;
    let mut system_mem_fallback: Option<u64> = None;

    for row in rows {
        let Some(dict) = row.as_dictionary() else {
            continue;
        };
        let has_known_section = dict.contains_key("Processes")
            || dict.contains_key("System")
            || dict.contains_key("SystemCPUUsage");
        if !has_known_section {
            continue;
        }
        saw_data = true;

        if let Some(ec) = dict
            .get("EnabledCPUs")
            .and_then(plist::Value::as_unsigned_integer)
        {
            enabled_cpus = Some(ec);
        }

        if let Some(cpu) = dict
            .get("SystemCPUUsage")
            .and_then(plist::Value::as_dictionary)
        {
            // iPadOS 17.7+ reports `-1.0` sentinels for CPU_UserLoad / CPU_SystemLoad even on
            // live ticks; sanitize negative sentinels to None instead of propagating -1.0.
            snap.cpu_total_percent = plist_as_non_negative_f32(cpu.get("CPU_TotalLoad"));
            snap.cpu_user_percent = plist_as_non_negative_f32(cpu.get("CPU_UserLoad"));
            snap.cpu_system_percent = plist_as_non_negative_f32(cpu.get("CPU_SystemLoad"));
        }

        if let Some(sys_arr) = dict.get("System").and_then(plist::Value::as_array) {
            let vm_used_idx = system_attributes.iter().position(|a| a == "vmUsedCount");
            if let Some(pages) = vm_used_idx
                .and_then(|i| sys_arr.get(i))
                .and_then(plist::Value::as_unsigned_integer)
            {
                if pages > 0 {
                    system_mem_fallback = Some(pages.saturating_mul(IOS_ARM64_VM_PAGE_BYTES));
                }
            }
        }

        if let Some(procs) = dict.get("Processes").and_then(plist::Value::as_dictionary) {
            snap.process_count = procs.len();
            let name_idx = process_attributes.iter().position(|a| a == "name");
            let comm_idx = process_attributes.iter().position(|a| a == "comm");
            let phys_idx = process_attributes.iter().position(|a| a == "physFootprint");
            let rss_idx = process_attributes
                .iter()
                .position(|a| a == "memResidentSize");
            let cpu_idx = process_attributes.iter().position(|a| a == "cpuUsage");

            let mut total_mem: u64 = 0;
            for (pid_str, val) in procs {
                let Some(arr) = val.as_array() else {
                    continue;
                };
                if !has_process_cpu_usage
                    && cpu_idx
                        .and_then(|i| plist_as_non_negative_f32(arr.get(i)))
                        .is_some()
                {
                    has_process_cpu_usage = true;
                }
                // Prefer physFootprint (true iOS Jetsam accounting) over memResidentSize even when
                // memResidentSize appears earlier in DeviceInfoClient::sysmon_process_attributes().
                let proc_mem = phys_idx
                    .and_then(|i| arr.get(i))
                    .and_then(plist::Value::as_unsigned_integer)
                    .or_else(|| {
                        rss_idx
                            .and_then(|i| arr.get(i))
                            .and_then(plist::Value::as_unsigned_integer)
                    });
                if let Some(m) = proc_mem {
                    total_mem = total_mem.saturating_add(m);
                }
                if let Some(filter) = process_filter {
                    let proc_name = name_idx
                        .and_then(|i| arr.get(i))
                        .and_then(plist::Value::as_string)
                        .or_else(|| {
                            comm_idx
                                .and_then(|i| arr.get(i))
                                .and_then(plist::Value::as_string)
                        })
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
    }

    if !saw_data {
        return None;
    }
    if snap.memory_used_bytes.is_none() {
        snap.memory_used_bytes = system_mem_fallback;
    }

    Some(ParsedSysmonTick {
        snapshot: snap,
        enabled_cpus,
        has_process_cpu_usage,
    })
}

#[cfg(feature = "idevice-host")]
fn plist_as_non_negative_f32(val: Option<&plist::Value>) -> Option<f32> {
    let raw = match val? {
        plist::Value::Real(r) => *r as f32,
        plist::Value::Integer(i) => i.as_signed()? as f32,
        _ => return None,
    };
    (raw.is_finite() && raw >= 0.0).then_some(raw)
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

/// Convenience alias for [`read_os_trace_logs`] capturing bounded structured syslog entries
/// over USB Lockdown (`com.apple.os_trace_relay`).
pub async fn stream_syslog_usb(
    udid: Option<&str>,
    filter: &OsTraceFilter,
    duration: Duration,
    config: &HostProviderConfig,
) -> Result<Vec<OsTraceEntry>, IosError> {
    read_os_trace_logs(udid, filter, duration, config).await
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

    #[cfg(feature = "idevice-host")]
    #[test]
    fn parse_sysmon_dtx_rows_handles_real_ipados17_two_row_ticks_and_ack() {
        // 1. Non-data DTTapMessagePlist ack / heartbeat dicts must return None.
        let mut ack = plist::Dictionary::new();
        ack.insert("DTTapMessagePlist".into(), plist::Value::Integer(2.into()));
        assert!(parse_sysmon_dtx_rows(&[plist::Value::Dictionary(ack)], &[], &[], None).is_none());

        // Real iPadOS 17.7.12 column ordering where `memResidentSize` precedes `physFootprint`.
        let proc_attrs: Vec<String> = vec![
            "memResidentSize".into(),
            "cpuUsage".into(),
            "name".into(),
            "physFootprint".into(),
        ];
        let sys_attrs: Vec<String> = vec!["physMemSize".into(), "vmUsedCount".into()];

        let make_nsnull = || {
            let mut d = plist::Dictionary::new();
            d.insert("$class".into(), plist::Value::Integer(551.into()));
            plist::Value::Dictionary(d)
        };

        // 2. Tick 1 baseline (`EnabledCPUs=0`, `CPU_TotalLoad=0.0`, User/Sys=-1.0, NSNull cpuUsage).
        let mut tick1_cpu = plist::Dictionary::new();
        tick1_cpu.insert("CPU_TotalLoad".into(), plist::Value::Real(0.0));
        tick1_cpu.insert("CPU_UserLoad".into(), plist::Value::Real(-1.0));
        tick1_cpu.insert("CPU_SystemLoad".into(), plist::Value::Real(-1.0));
        tick1_cpu.insert("CPU_NiceLoad".into(), plist::Value::Real(0.0));

        let mut tick1_row0 = plist::Dictionary::new();
        tick1_row0.insert("Type".into(), plist::Value::Integer(43.into()));
        tick1_row0.insert("CPUCount".into(), plist::Value::Integer(2.into()));
        tick1_row0.insert("EnabledCPUs".into(), plist::Value::Integer(0.into()));
        tick1_row0.insert("SystemCPUUsage".into(), plist::Value::Dictionary(tick1_cpu));
        tick1_row0.insert(
            "System".into(),
            plist::Value::Array(vec![
                plist::Value::Integer(126_676.into()),
                plist::Value::Integer(124_611.into()),
            ]),
        );

        let mut tick1_procs = plist::Dictionary::new();
        tick1_procs.insert(
            "431".into(),
            plist::Value::Array(vec![
                plist::Value::Integer(26_460_160.into()),
                make_nsnull(),
                plist::Value::String("PapzIosRunner".into()),
                plist::Value::Integer(6_521_656.into()),
            ]),
        );
        let mut tick1_row1 = plist::Dictionary::new();
        tick1_row1.insert("Type".into(), plist::Value::Integer(5.into()));
        tick1_row1.insert("Processes".into(), plist::Value::Dictionary(tick1_procs));

        let parsed_t1 = parse_sysmon_dtx_rows(
            &[
                plist::Value::Dictionary(tick1_row0),
                plist::Value::Dictionary(tick1_row1),
            ],
            &proc_attrs,
            &sys_attrs,
            Some("PapzIosRunner"),
        )
        .expect("tick 1 should parse");
        assert!(parsed_t1.is_baseline());
        assert_eq!(parsed_t1.snapshot.cpu_user_percent, None);
        assert_eq!(parsed_t1.snapshot.cpu_system_percent, None);

        // 3. Tick 2 live iPadOS 17.7.12 sample (`EnabledCPUs=2`, `CPU_TotalLoad=33.107`,
        //    User/Sys=-1.0 sentinel, and row[1] Processes with 2 entries).
        let mut tick2_cpu = plist::Dictionary::new();
        tick2_cpu.insert("CPU_TotalLoad".into(), plist::Value::Real(33.107));
        tick2_cpu.insert("CPU_UserLoad".into(), plist::Value::Real(-1.0));
        tick2_cpu.insert("CPU_SystemLoad".into(), plist::Value::Real(-1.0));
        tick2_cpu.insert("CPU_NiceLoad".into(), plist::Value::Real(0.0));

        let mut tick2_row0 = plist::Dictionary::new();
        tick2_row0.insert("Type".into(), plist::Value::Integer(41.into()));
        tick2_row0.insert("CPUCount".into(), plist::Value::Integer(2.into()));
        tick2_row0.insert("EnabledCPUs".into(), plist::Value::Integer(2.into()));
        tick2_row0.insert("SystemCPUUsage".into(), plist::Value::Dictionary(tick2_cpu));
        tick2_row0.insert(
            "System".into(),
            plist::Value::Array(vec![
                plist::Value::Integer(126_676.into()),
                plist::Value::Integer(124_611.into()),
            ]),
        );

        let mut tick2_procs = plist::Dictionary::new();
        tick2_procs.insert(
            "431".into(),
            plist::Value::Array(vec![
                plist::Value::Integer(26_460_160.into()),
                plist::Value::Real(4.25),
                plist::Value::String("PapzIosRunner".into()),
                plist::Value::Integer(6_521_656.into()),
            ]),
        );
        tick2_procs.insert(
            "391".into(),
            plist::Value::Array(vec![
                plist::Value::Integer(50_000_000.into()),
                plist::Value::Real(12.5),
                plist::Value::String("SpringBoard".into()),
                plist::Value::Integer(18_000_000.into()),
            ]),
        );
        let mut tick2_row1 = plist::Dictionary::new();
        tick2_row1.insert("Type".into(), plist::Value::Integer(5.into()));
        tick2_row1.insert("Processes".into(), plist::Value::Dictionary(tick2_procs));

        let parsed_t2 = parse_sysmon_dtx_rows(
            &[
                plist::Value::Dictionary(tick2_row0),
                plist::Value::Dictionary(tick2_row1),
            ],
            &proc_attrs,
            &sys_attrs,
            Some("PapzIosRunner"),
        )
        .expect("tick 2 should parse");

        assert!(!parsed_t2.is_baseline());
        assert!(!is_baseline_only_sample(&parsed_t2.snapshot));
        assert_eq!(parsed_t2.snapshot.cpu_total_percent, Some(33.107));
        assert_eq!(parsed_t2.snapshot.cpu_user_percent, None);
        assert_eq!(parsed_t2.snapshot.cpu_system_percent, None);
        assert_eq!(parsed_t2.snapshot.process_count, 2);
        // Must sum physFootprint (6_521_656 + 18_000_000), not memResidentSize.
        assert_eq!(
            parsed_t2.snapshot.memory_used_bytes,
            Some(6_521_656 + 18_000_000)
        );
        assert_eq!(parsed_t2.snapshot.matched_process_pid, Some(431));
        assert_eq!(
            parsed_t2.snapshot.matched_process_memory_bytes,
            Some(6_521_656)
        );
    }

    #[cfg(feature = "idevice-host")]
    #[test]
    fn parse_sysmon_dtx_rows_preserves_positive_user_sys_cpu_and_system_mem_fallback() {
        let sys_attrs: Vec<String> = vec!["physMemSize".into(), "vmUsedCount".into()];
        let mut cpu = plist::Dictionary::new();
        cpu.insert("CPU_TotalLoad".into(), plist::Value::Real(22.5));
        cpu.insert("CPU_UserLoad".into(), plist::Value::Real(14.5));
        cpu.insert("CPU_SystemLoad".into(), plist::Value::Real(8.0));

        let mut row0 = plist::Dictionary::new();
        row0.insert("EnabledCPUs".into(), plist::Value::Integer(6.into()));
        row0.insert("SystemCPUUsage".into(), plist::Value::Dictionary(cpu));
        row0.insert(
            "System".into(),
            plist::Value::Array(vec![
                plist::Value::Integer(126_676.into()),
                plist::Value::Integer(100_000.into()),
            ]),
        );

        let parsed = parse_sysmon_dtx_rows(
            &[plist::Value::Dictionary(row0)],
            &[],
            &sys_attrs,
            None,
        )
        .expect("system-only row should parse");
        assert!(!parsed.is_baseline());
        assert_eq!(parsed.snapshot.cpu_total_percent, Some(22.5));
        assert_eq!(parsed.snapshot.cpu_user_percent, Some(14.5));
        assert_eq!(parsed.snapshot.cpu_system_percent, Some(8.0));
        assert_eq!(
            parsed.snapshot.memory_used_bytes,
            Some(100_000 * IOS_ARM64_VM_PAGE_BYTES)
        );
    }
}
