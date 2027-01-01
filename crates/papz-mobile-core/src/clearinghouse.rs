//! Pure-Rust `#![forbid(unsafe_code)]` Papz Clearing House scheduler, slot/conflict
//! classifier, wire RPC protocol types, LAN auth helpers, and `--ai` formatters.
//!
//! Coordinates concurrent multi-agent access to physical and emulated mobile devices:
//! - Distinct packages share one device via isolated `VirtualDisplay` slots up to
//!   `max_virtual_displays`.
//! - Same-package virtual-display requests serialize cleanly.
//! - Global device mutations acquire `ExclusiveDevice` and serialize against all other slots.
//! - Lightweight telemetry/inspection runs as `ReadOnlyShared` alongside `VirtualDisplay`
//!   slots and yields only to `ExclusiveDevice`.
//! - Anti-starvation aging prevents continuous `VirtualDisplay` traffic from starving
//!   an aged `ExclusiveDevice` (or same-package/capacity-blocked) queued ticket.

use crate::config::ClearingHouseConfig;
use crate::fleet::is_pid_alive;
use crate::net::CidrSet;
use crate::sec::{ct_eq_str, random_token_b64url};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use thiserror::Error;

/// Default maximum concurrent per-package virtual displays on a single device.
pub const DEFAULT_MAX_VIRTUAL_DISPLAYS: usize = 3;

/// Default lease time-to-live in seconds.
pub const DEFAULT_LEASE_TTL_SECS: u64 = 120;

/// Maximum lease time-to-live in seconds.
pub const DEFAULT_MAX_LEASE_TTL_SECS: u64 = 3_600;

/// Default wait threshold (ms) after which a queued ticket triggers anti-starvation barriers.
pub const DEFAULT_STARVATION_THRESHOLD_MS: u64 = 30_000;

/// Default client wait timeout in seconds for queued ticket promotion.
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 90;

/// Default local host identifier for local PID liveness checks.
pub const DEFAULT_LOCAL_HOST: &str = "localhost";

/// Execution slot compatibility mode for a clearing house lease.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SlotMode {
    /// Isolated per-package virtual display slot on a device.
    /// Multiple distinct packages may run concurrently up to `max_virtual_displays`;
    /// two requests for the same package serialize.
    VirtualDisplay { package: String },
    /// Exclusive control of the entire device; conflicts with every other lease on the device.
    ExclusiveDevice,
    /// Lightweight non-mutating read/telemetry slot; compatible with `ReadOnlyShared` and
    /// `VirtualDisplay`, serialized behind `ExclusiveDevice`.
    ReadOnlyShared,
}

impl SlotMode {
    /// Returns `true` if this mode demands exclusive control of the whole device.
    #[must_use]
    pub const fn is_exclusive(&self) -> bool {
        matches!(self, Self::ExclusiveDevice)
    }

    /// Returns the package name if this is a `VirtualDisplay` slot.
    #[must_use]
    pub fn package(&self) -> Option<&str> {
        match self {
            Self::VirtualDisplay { package } => Some(package.as_str()),
            Self::ExclusiveDevice | Self::ReadOnlyShared => None,
        }
    }

    /// Compact single-token label used in `--ai` status output.
    #[must_use]
    pub fn short_label(&self) -> String {
        match self {
            Self::VirtualDisplay { package } => format!("vd:{package}"),
            Self::ExclusiveDevice => "exclusive".to_string(),
            Self::ReadOnlyShared => "ro".to_string(),
        }
    }
}

/// Classifies a CLI/MCP operation into its clearing house [`SlotMode`].
///
/// - `force_exclusive` or `explicit_display == Some(0)` always yields [`SlotMode::ExclusiveDevice`].
/// - Global device mutations yield [`SlotMode::ExclusiveDevice`].
/// - Read-only inspection/telemetry operations yield [`SlotMode::ReadOnlyShared`].
/// - Interactive/UI operations yield [`SlotMode::VirtualDisplay`] when a non-empty `package` is
///   provided, otherwise fail-closed to [`SlotMode::ExclusiveDevice`].
/// - Unknown operations fail-closed to [`SlotMode::ExclusiveDevice`].
#[must_use]
pub fn classify_operation(
    op: &str,
    package: Option<&str>,
    explicit_display: Option<u32>,
    force_exclusive: bool,
) -> SlotMode {
    if force_exclusive || explicit_display == Some(0) {
        return SlotMode::ExclusiveDevice;
    }

    let normalized = op.trim().to_ascii_lowercase().replace('_', "-");
    match normalized.as_str() {
        // Global-mutation / device-wide operations.
        "qa-matrix" | "voice" | "location" | "gpx" | "orientation" | "dark-mode"
        | "font-scale" | "density" | "permissions" | "settings" | "reboot" | "wake"
        | "unlock" | "sleep" | "install" | "uninstall" | "clear-data" | "grant" | "revoke"
        | "takeover" | "watch" => SlotMode::ExclusiveDevice,

        // Read-only telemetry & inspection operations.
        "status" | "devices" | "info" | "logs" | "crashes" | "perf" | "meminfo" | "gfx"
        | "health" | "notifications" | "apk-audit" | "battery" | "network-info" => {
            SlotMode::ReadOnlyShared
        }

        // Interactive/UI operations that can isolate onto a per-package virtual display.
        "snapshot" | "tap" | "type" | "swipe" | "key" | "screenshot" | "audit" | "batch"
        | "test" | "suite" | "launch" | "stop" | "wait" | "assert" | "diff" | "record"
        | "replay" | "flutter" | "talkback" => match package.map(str::trim) {
            Some(pkg) if !pkg.is_empty() => SlotMode::VirtualDisplay {
                package: pkg.to_string(),
            },
            _ => SlotMode::ExclusiveDevice,
        },

        // Fail-closed for unrecognized operations.
        _ => SlotMode::ExclusiveDevice,
    }
}

/// Queue scheduling priority ordered `High > Normal > Low` (FIFO within the same priority).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueuePriority {
    High,
    #[default]
    Normal,
    Low,
}

impl QueuePriority {
    #[must_use]
    const fn rank(self) -> u8 {
        match self {
            Self::Low => 0,
            Self::Normal => 1,
            Self::High => 2,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }
}

impl PartialOrd for QueuePriority {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for QueuePriority {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.rank().cmp(&other.rank())
    }
}

/// Errors produced by [`ClearingHouseScheduler`] operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ClearingHouseError {
    #[error("invalid device serial: must not be empty")]
    InvalidDeviceSerial,
    #[error("invalid package name for virtual display slot: must not be empty")]
    InvalidPackage,
    #[error("lease '{lease_id}' not found")]
    LeaseNotFound { lease_id: String },
    #[error("lease '{lease_id}' has expired")]
    LeaseExpired { lease_id: String },
    #[error("ticket '{ticket_id}' not found")]
    TicketNotFound { ticket_id: String },
    #[error("tab '{tab_name}' already exists on device '{device_serial}'")]
    TabNameConflict {
        device_serial: String,
        tab_name: String,
    },
    #[error("tab '{tab_name}' not found")]
    TabNotFound { tab_name: String },
    #[error("tab '{tab_name}' matches multiple devices ({devices}); specify device_serial")]
    TabNameAmbiguous { tab_name: String, devices: String },
    #[error(
        "invalid tab name '{tab_name}': must be 1..=48 ASCII characters matching [a-zA-Z0-9._-]"
    )]
    InvalidTabName { tab_name: String },
    #[error("invalid request: {0}")]
    InvalidRequest(String),
}

impl ClearingHouseError {
    /// Stable snake_case error code suitable for [`BrokerResponse::Error`].
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidDeviceSerial => "invalid_device_serial",
            Self::InvalidPackage => "invalid_package",
            Self::LeaseNotFound { .. } => "lease_not_found",
            Self::LeaseExpired { .. } => "lease_expired",
            Self::TicketNotFound { .. } => "ticket_not_found",
            Self::TabNameConflict { .. } => "tab_name_conflict",
            Self::TabNotFound { .. } => "tab_not_found",
            Self::TabNameAmbiguous { .. } => "tab_name_ambiguous",
            Self::InvalidTabName { .. } => "invalid_tab_name",
            Self::InvalidRequest(_) => "invalid_request",
        }
    }
}

/// Validates and normalizes an optional named-tab identifier (`[a-zA-Z0-9._-]{1,48}`).
pub fn validate_tab_name(raw: &str) -> Result<String, ClearingHouseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 48
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ClearingHouseError::InvalidTabName {
            tab_name: raw.to_string(),
        });
    }
    Ok(trimmed.to_string())
}

/// Tuning parameters for [`ClearingHouseScheduler`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SchedulerConfig {
    pub max_virtual_displays: usize,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub starvation_threshold_ms: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_virtual_displays: DEFAULT_MAX_VIRTUAL_DISPLAYS,
            default_ttl_secs: DEFAULT_LEASE_TTL_SECS,
            max_ttl_secs: DEFAULT_MAX_LEASE_TTL_SECS,
            starvation_threshold_ms: DEFAULT_STARVATION_THRESHOLD_MS,
        }
    }
}

impl SchedulerConfig {
    /// Builds scheduler parameters from a TOML `[clearinghouse]` config block.
    #[must_use]
    pub fn from_clearinghouse_config(cfg: &ClearingHouseConfig) -> Self {
        Self {
            max_virtual_displays: cfg.max_virtual_displays.max(1),
            default_ttl_secs: cfg.default_ttl_secs.max(1),
            max_ttl_secs: DEFAULT_MAX_LEASE_TTL_SECS.max(cfg.default_ttl_secs),
            starvation_threshold_ms: cfg.starvation_threshold_secs.saturating_mul(1_000),
        }
    }
}

/// Request to acquire a clearing house slot on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimRequest {
    pub device_serial: String,
    pub mode: SlotMode,
    #[serde(default)]
    pub priority: QueuePriority,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default)]
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_name: Option<String>,
    #[serde(default)]
    pub keep_alive: bool,
}

/// An active granted lease held on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveLease {
    pub lease_id: String,
    pub device_serial: String,
    pub mode: SlotMode,
    pub agent_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_name: Option<String>,
    #[serde(default)]
    pub keep_alive: bool,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
    pub last_heartbeat_ms: u64,
    pub ttl_secs: u64,
}

impl ActiveLease {
    /// Returns `true` when `now_ms` has reached or passed `expires_at_ms`.
    #[must_use]
    pub const fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    /// Remaining lease lifetime in milliseconds at `now_ms`.
    #[must_use]
    pub const fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.expires_at_ms.saturating_sub(now_ms)
    }
}

/// A queued ticket waiting for a compatible slot on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedTicket {
    pub ticket_id: String,
    pub device_serial: String,
    pub mode: SlotMode,
    pub priority: QueuePriority,
    pub agent_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_name: Option<String>,
    #[serde(default)]
    pub keep_alive: bool,
    pub ttl_secs: u64,
    pub enqueued_at_ms: u64,
}

impl QueuedTicket {
    /// Duration in milliseconds this ticket has waited as of `now_ms`.
    #[must_use]
    pub const fn waited_ms(&self, now_ms: u64) -> u64 {
        now_ms.saturating_sub(self.enqueued_at_ms)
    }
}

/// Immediate outcome of [`ClearingHouseScheduler::request_lease`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ClaimOutcome {
    Granted(ActiveLease),
    Queued {
        ticket_id: String,
        /// 1-based queue position (1 = front of queue).
        position: usize,
        blocking_leases: Vec<ActiveLease>,
    },
}

/// Poll state returned by [`ClearingHouseScheduler::poll_ticket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum TicketPollState {
    Pending {
        /// 1-based queue position (1 = front of queue).
        position: usize,
        blocking_leases: Vec<ActiveLease>,
    },
    Granted(ActiveLease),
    NotFound,
}

/// Summary of a released lease returned by [`ClearingHouseScheduler::release`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasedLease {
    pub lease_id: String,
    pub device_serial: String,
    pub mode: SlotMode,
    pub agent_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_name: Option<String>,
    #[serde(default)]
    pub keep_alive: bool,
    pub held_ms: u64,
}

/// A queued ticket that was promoted into an active lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotedLease {
    pub ticket_id: String,
    pub lease: ActiveLease,
    pub waited_ms: u64,
}

/// Reason a lease was reaped during [`ClearingHouseScheduler::reap_expired`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReapReason {
    Expired,
    DeadPid,
}

/// Record of an active lease evicted during reaping (includes `display_id` for orphan teardown).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapedLease {
    pub device_serial: String,
    pub lease_id: String,
    pub mode: SlotMode,
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_name: Option<String>,
    #[serde(default)]
    pub keep_alive: bool,
    pub reason: ReapReason,
}

/// Aggregate result of a [`ClearingHouseScheduler::reap_expired`] sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReapReport {
    pub reaped_leases: Vec<ReapedLease>,
    pub reaped_tickets: Vec<String>,
    pub promoted: Vec<PromotedLease>,
}

/// Broker process and endpoint metadata included in [`BrokerStatusSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerEndpointInfo {
    pub version: String,
    pub pid: u32,
    pub uptime_ms: u64,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_listen_addr: Option<String>,
    pub local_host: String,
}

/// Per-device slot occupancy and queue state in [`BrokerStatusSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSlotStatus {
    pub device_serial: String,
    pub max_virtual_displays: usize,
    pub active_virtual_displays: usize,
    pub has_exclusive: bool,
    pub active_leases: Vec<ActiveLease>,
    pub queued_tickets: Vec<QueuedTicket>,
}

/// Point-in-time snapshot of all broker leases and queued tickets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerStatusSnapshot {
    pub timestamp_ms: u64,
    pub broker: BrokerEndpointInfo,
    pub config: SchedulerConfig,
    pub total_active_leases: usize,
    pub total_queued_tickets: usize,
    pub devices: Vec<DeviceSlotStatus>,
}

/// Wire RPC request sent by CLI/MCP/LAN clients to the clearing house broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BrokerRequest {
    Ping,
    Status {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_serial: Option<String>,
    },
    Claim(ClaimRequest),
    WaitTicket {
        ticket_id: String,
        timeout_ms: u64,
    },
    CancelTicket {
        ticket_id: String,
    },
    AttachDisplay {
        lease_id: String,
        display_id: u32,
    },
    Heartbeat {
        lease_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        extend_ttl_secs: Option<u64>,
    },
    Release {
        lease_id: String,
    },
    ForceRelease {
        lease_id: String,
    },
    LookupTab {
        tab_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_serial: Option<String>,
    },
    ListTabs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_serial: Option<String>,
    },
    Shutdown,
}

/// Wire RPC response returned by the clearing house broker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BrokerResponse {
    Pong {
        version: String,
        pid: u32,
        uptime_ms: u64,
        mode: String,
    },
    Status(BrokerStatusSnapshot),
    Claimed(ActiveLease),
    Queued {
        ticket_id: String,
        position: usize,
        blocking_leases: Vec<ActiveLease>,
    },
    HeartbeatAck(ActiveLease),
    Released {
        lease: ReleasedLease,
        promoted_count: usize,
    },
    Cancelled {
        cancelled: bool,
    },
    DisplayAttached(ActiveLease),
    TabFound(ActiveLease),
    // Internally tagged serde enums require struct/map variants rather than bare Vec newtypes.
    Tabs {
        tabs: Vec<ActiveLease>,
    },
    ShuttingDown,
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Default)]
struct DeviceScheduleState {
    active: Vec<ActiveLease>,
    /// Maintained in `(priority DESC, FIFO)` insertion order.
    queue: VecDeque<QueuedTicket>,
}

/// In-memory multi-device clearing house scheduler with virtual-display slot concurrency,
/// priority queueing, anti-starvation aging, and crash/TTL lease reaping.
#[derive(Debug)]
pub struct ClearingHouseScheduler {
    config: SchedulerConfig,
    local_host: String,
    devices: BTreeMap<String, DeviceScheduleState>,
    /// Tickets recently promoted into active leases, keyed by `ticket_id`, awaiting RPC pickup.
    recently_granted: HashMap<String, ActiveLease>,
}

impl Default for ClearingHouseScheduler {
    fn default() -> Self {
        Self::new(SchedulerConfig::default())
    }
}

impl ClearingHouseScheduler {
    /// Creates a new scheduler with `local_host` set to [`DEFAULT_LOCAL_HOST`].
    #[must_use]
    pub fn new(config: SchedulerConfig) -> Self {
        Self::with_local_host(config, DEFAULT_LOCAL_HOST)
    }

    /// Creates a new scheduler with an explicit local hostname for PID liveness checks.
    #[must_use]
    pub fn with_local_host(mut config: SchedulerConfig, local_host: impl Into<String>) -> Self {
        config.max_virtual_displays = config.max_virtual_displays.max(1);
        config.default_ttl_secs = config.default_ttl_secs.max(1);
        config.max_ttl_secs = config.max_ttl_secs.max(config.default_ttl_secs);
        let host = local_host.into();
        let normalized_host = if host.trim().is_empty() {
            DEFAULT_LOCAL_HOST.to_string()
        } else {
            host.trim().to_string()
        };
        Self {
            config,
            local_host: normalized_host,
            devices: BTreeMap::new(),
            recently_granted: HashMap::new(),
        }
    }

    #[must_use]
    pub const fn config(&self) -> &SchedulerConfig {
        &self.config
    }

    #[must_use]
    pub fn local_host(&self) -> &str {
        &self.local_host
    }

    pub fn set_local_host(&mut self, host: impl Into<String>) {
        let h = host.into();
        if !h.trim().is_empty() {
            self.local_host = h.trim().to_string();
        }
    }

    /// Validates a tab name according to `[a-zA-Z0-9._-]{1,48}`.
    pub fn validate_tab_name(raw: &str) -> Result<String, ClearingHouseError> {
        validate_tab_name(raw)
    }

    /// Requests a lease on `req.device_serial`, either granting immediately or enqueueing a ticket.
    ///
    /// Rejects empty `device_serial`, invalid `tab_name`, or duplicate per-device `tab_name`
    /// across active leases and queued tickets.
    pub fn request_lease(
        &mut self,
        req: ClaimRequest,
        now_ms: u64,
    ) -> Result<ClaimOutcome, ClearingHouseError> {
        let device_serial = req.device_serial.trim().to_string();
        if device_serial.is_empty() {
            return Err(ClearingHouseError::InvalidDeviceSerial);
        }

        let tab_name = match req.tab_name.as_deref() {
            Some(raw) => Some(validate_tab_name(raw)?),
            None => None,
        };

        // 1. Enforce per-device unique tab_name across both active leases and queued tickets
        //    before mutating device state.
        if let Some(ref name) = tab_name {
            if let Some(existing) = self.devices.get(&device_serial) {
                let active_dup = existing
                    .active
                    .iter()
                    .any(|l| l.tab_name.as_deref() == Some(name.as_str()));
                let queued_dup = existing
                    .queue
                    .iter()
                    .any(|t| t.tab_name.as_deref() == Some(name.as_str()));
                if active_dup || queued_dup {
                    return Err(ClearingHouseError::TabNameConflict {
                        device_serial,
                        tab_name: name.clone(),
                    });
                }
            }
        }

        let mode = normalize_mode(req.mode);
        let agent_id = normalize_non_empty(&req.agent_id, "anonymous");
        let label = req.label.trim().to_string();
        let host = normalize_non_empty(&req.host, &self.local_host);
        let ttl_secs = self.clamp_ttl(req.ttl_secs);
        let keep_alive = req.keep_alive;
        let max_vd = self.config.max_virtual_displays;
        let threshold_ms = self.config.starvation_threshold_ms;

        let state = self.devices.entry(device_serial.clone()).or_default();

        // 2. Check whether active leases AND any aged starving queued tickets permit immediate grant.
        let active_ok = can_grant_against_active(&state.active, &mode, max_vd);
        let blocked_by_starving = has_starving_barrier(
            &state.queue,
            &state.active,
            &mode,
            max_vd,
            threshold_ms,
            now_ms,
        );

        if active_ok && !blocked_by_starving {
            let lease = ActiveLease {
                lease_id: generate_lease_id(),
                device_serial,
                mode,
                agent_id,
                label,
                pid: req.pid,
                host,
                display_id: req.display_id,
                tab_name,
                keep_alive,
                acquired_at_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(ttl_secs.saturating_mul(1_000)),
                last_heartbeat_ms: now_ms,
                ttl_secs,
            };
            state.active.push(lease.clone());
            return Ok(ClaimOutcome::Granted(lease));
        }

        // 3. Enqueue in `(priority DESC, FIFO)` order and return blocking leases + 1-based position.
        let ticket_id = generate_ticket_id();
        let ticket = QueuedTicket {
            ticket_id: ticket_id.clone(),
            device_serial,
            mode: mode.clone(),
            priority: req.priority,
            agent_id,
            label,
            pid: req.pid,
            host,
            tab_name,
            keep_alive,
            ttl_secs,
            enqueued_at_ms: now_ms,
        };
        let idx = insert_ticket_ordered(&mut state.queue, ticket);
        let blocking_leases = blocking_leases_for(&state.active, &mode, max_vd, blocked_by_starving);

        Ok(ClaimOutcome::Queued {
            ticket_id,
            position: idx + 1,
            blocking_leases,
        })
    }

    /// Looks up an active unexpired named tab across one device or all devices.
    pub fn lookup_tab(
        &self,
        tab_name: &str,
        device_serial: Option<&str>,
        now_ms: u64,
    ) -> Result<ActiveLease, ClearingHouseError> {
        let target = tab_name.trim();
        if target.is_empty() {
            return Err(ClearingHouseError::TabNotFound {
                tab_name: tab_name.to_string(),
            });
        }
        let filter = device_serial.map(str::trim).filter(|s| !s.is_empty());
        let mut matches: Vec<ActiveLease> = Vec::new();

        for (serial, state) in &self.devices {
            if let Some(expected_serial) = filter {
                if serial != expected_serial {
                    continue;
                }
            }
            for lease in &state.active {
                if !lease.is_expired(now_ms) && lease.tab_name.as_deref() == Some(target) {
                    matches.push(lease.clone());
                }
            }
        }

        match matches.len() {
            0 => Err(ClearingHouseError::TabNotFound {
                tab_name: target.to_string(),
            }),
            1 => Ok(matches.remove(0)),
            _ => {
                let devices = matches
                    .iter()
                    .map(|l| l.device_serial.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(ClearingHouseError::TabNameAmbiguous {
                    tab_name: target.to_string(),
                    devices,
                })
            }
        }
    }

    /// Lists all active unexpired named tabs, optionally filtered to a single `device_serial`.
    #[must_use]
    pub fn list_tabs(&self, device_serial: Option<&str>, now_ms: u64) -> Vec<ActiveLease> {
        let filter = device_serial.map(str::trim).filter(|s| !s.is_empty());
        let mut out = Vec::new();
        for (serial, state) in &self.devices {
            if let Some(expected_serial) = filter {
                if serial != expected_serial {
                    continue;
                }
            }
            for lease in &state.active {
                if !lease.is_expired(now_ms) && lease.tab_name.is_some() {
                    out.push(lease.clone());
                }
            }
        }
        out
    }

    /// Associates a created virtual display ID with an active lease for Watch UI visibility
    /// and orphan teardown if the client crashes or its lease expires.
    pub fn attach_display(
        &mut self,
        lease_id: &str,
        display_id: u32,
    ) -> Result<ActiveLease, ClearingHouseError> {
        for state in self.devices.values_mut() {
            if let Some(lease) = state.active.iter_mut().find(|l| ct_eq_str(&l.lease_id, lease_id)) {
                lease.display_id = Some(display_id);
                let updated = lease.clone();
                sync_recently_granted(&mut self.recently_granted, &updated);
                return Ok(updated);
            }
        }
        Err(ClearingHouseError::LeaseNotFound {
            lease_id: lease_id.to_string(),
        })
    }

    /// Extends an active lease's TTL and updates `last_heartbeat_ms`.
    pub fn heartbeat(
        &mut self,
        lease_id: &str,
        extend_ttl_secs: Option<u64>,
        now_ms: u64,
    ) -> Result<ActiveLease, ClearingHouseError> {
        let max_ttl = self.config.max_ttl_secs;
        for state in self.devices.values_mut() {
            if let Some(lease) = state.active.iter_mut().find(|l| ct_eq_str(&l.lease_id, lease_id)) {
                if lease.is_expired(now_ms) {
                    return Err(ClearingHouseError::LeaseExpired {
                        lease_id: lease_id.to_string(),
                    });
                }
                let ttl = extend_ttl_secs.unwrap_or(lease.ttl_secs).clamp(1, max_ttl.max(1));
                lease.ttl_secs = ttl;
                lease.last_heartbeat_ms = now_ms;
                lease.expires_at_ms = now_ms.saturating_add(ttl.saturating_mul(1_000));
                let updated = lease.clone();
                sync_recently_granted(&mut self.recently_granted, &updated);
                return Ok(updated);
            }
        }
        Err(ClearingHouseError::LeaseNotFound {
            lease_id: lease_id.to_string(),
        })
    }

    /// Releases an active lease and immediately promotes any newly unblocked queued tickets.
    pub fn release(
        &mut self,
        lease_id: &str,
        now_ms: u64,
    ) -> Result<(ReleasedLease, Vec<PromotedLease>), ClearingHouseError> {
        let mut found_serial: Option<String> = None;
        let mut removed_lease: Option<ActiveLease> = None;

        for (serial, state) in &mut self.devices {
            if let Some(pos) = state.active.iter().position(|l| ct_eq_str(&l.lease_id, lease_id)) {
                removed_lease = Some(state.active.remove(pos));
                found_serial = Some(serial.clone());
                break;
            }
        }

        let (Some(serial), Some(lease)) = (found_serial, removed_lease) else {
            return Err(ClearingHouseError::LeaseNotFound {
                lease_id: lease_id.to_string(),
            });
        };

        self.recently_granted
            .retain(|_, granted| !ct_eq_str(&granted.lease_id, &lease.lease_id));

        let released = ReleasedLease {
            lease_id: lease.lease_id,
            device_serial: lease.device_serial,
            mode: lease.mode,
            agent_id: lease.agent_id,
            label: lease.label,
            display_id: lease.display_id,
            tab_name: lease.tab_name,
            keep_alive: lease.keep_alive,
            held_ms: now_ms.saturating_sub(lease.acquired_at_ms),
        };

        let promoted = self.promote_device_queue(&serial, now_ms);
        self.prune_empty_device(&serial);

        Ok((released, promoted))
    }

    /// Cancels a pending queued ticket by ID. Returns `true` if removed from a queue.
    pub fn cancel_ticket(&mut self, ticket_id: &str) -> bool {
        let mut target_serial: Option<String> = None;
        for (serial, state) in &mut self.devices {
            if let Some(pos) = state
                .queue
                .iter()
                .position(|t| ct_eq_str(&t.ticket_id, ticket_id))
            {
                state.queue.remove(pos);
                target_serial = Some(serial.clone());
                break;
            }
        }
        if let Some(serial) = target_serial {
            self.prune_empty_device(&serial);
            true
        } else {
            false
        }
    }

    /// Cancels a pending queued ticket and promotes any newly unblocked tickets at `now_ms`.
    pub fn cancel_ticket_at(
        &mut self,
        ticket_id: &str,
        now_ms: u64,
    ) -> (bool, Vec<PromotedLease>) {
        let mut target_serial: Option<String> = None;
        for (serial, state) in &mut self.devices {
            if let Some(pos) = state
                .queue
                .iter()
                .position(|t| ct_eq_str(&t.ticket_id, ticket_id))
            {
                state.queue.remove(pos);
                target_serial = Some(serial.clone());
                break;
            }
        }
        if let Some(serial) = target_serial {
            let promoted = self.promote_device_queue(&serial, now_ms);
            self.prune_empty_device(&serial);
            (true, promoted)
        } else {
            (false, Vec::new())
        }
    }

    /// Polls the status of a queued or recently promoted ticket.
    ///
    /// When a promoted ticket is returned as [`TicketPollState::Granted`], it is removed from
    /// the internal `recently_granted` handoff cache (cleaned up on claim).
    pub fn poll_ticket(&mut self, ticket_id: &str) -> TicketPollState {
        // 1. Check recently promoted handoff cache first.
        if let Some(cached) = self.recently_granted.remove(ticket_id) {
            // Return freshest copy from active leases if still active (e.g. after display attach).
            if let Some(live) = self
                .devices
                .get(&cached.device_serial)
                .and_then(|s| s.active.iter().find(|l| ct_eq_str(&l.lease_id, &cached.lease_id)))
            {
                return TicketPollState::Granted(live.clone());
            }
            return TicketPollState::Granted(cached);
        }

        // 2. Otherwise inspect pending device queues.
        let max_vd = self.config.max_virtual_displays;
        for state in self.devices.values() {
            if let Some((idx, ticket)) = state
                .queue
                .iter()
                .enumerate()
                .find(|(_, t)| ct_eq_str(&t.ticket_id, ticket_id))
            {
                let blocking_leases =
                    blocking_leases_for(&state.active, &ticket.mode, max_vd, false);
                return TicketPollState::Pending {
                    position: idx + 1,
                    blocking_leases,
                };
            }
        }

        TicketPollState::NotFound
    }

    /// Sweeps expired leases and dead local-host PIDs, then promotes newly unblocked tickets.
    ///
    /// `is_local_pid_alive` is ONLY consulted when `lease.host == local_host` and
    /// `!lease.keep_alive`; warm `keep_alive` tabs and remote LAN clients rely solely on
    /// lease TTL, heartbeats, and explicit release/close.
    pub fn reap_expired<F>(&mut self, now_ms: u64, mut is_local_pid_alive: F) -> ReapReport
    where
        F: FnMut(u32) -> bool,
    {
        let mut report = ReapReport::default();
        let serials: Vec<String> = self.devices.keys().cloned().collect();

        for serial in serials {
            // 1. Reap expired or dead-local-PID active leases (skipping dead-PID check for keep_alive).
            let mut reaped_ids: Vec<String> = Vec::new();
            if let Some(state) = self.devices.get_mut(&serial) {
                let mut kept_active = Vec::with_capacity(state.active.len());
                for lease in state.active.drain(..) {
                    let reason = if lease.is_expired(now_ms) {
                        Some(ReapReason::Expired)
                    } else if !lease.keep_alive && lease.host == self.local_host {
                        lease
                            .pid
                            .filter(|&pid| !is_local_pid_alive(pid))
                            .map(|_| ReapReason::DeadPid)
                    } else {
                        None
                    };

                    if let Some(reason) = reason {
                        reaped_ids.push(lease.lease_id.clone());
                        report.reaped_leases.push(ReapedLease {
                            device_serial: lease.device_serial,
                            lease_id: lease.lease_id,
                            mode: lease.mode,
                            agent_id: lease.agent_id,
                            display_id: lease.display_id,
                            tab_name: lease.tab_name,
                            keep_alive: lease.keep_alive,
                            reason,
                        });
                    } else {
                        kept_active.push(lease);
                    }
                }
                state.active = kept_active;

                // 2. Drop queued tickets whose local-host process has died.
                let mut kept_queue = VecDeque::with_capacity(state.queue.len());
                for ticket in state.queue.drain(..) {
                    let dead_local = ticket.host == self.local_host
                        && ticket.pid.is_some_and(|pid| !is_local_pid_alive(pid));
                    if dead_local {
                        report.reaped_tickets.push(ticket.ticket_id);
                    } else {
                        kept_queue.push_back(ticket);
                    }
                }
                state.queue = kept_queue;
            }

            if !reaped_ids.is_empty() {
                self.recently_granted
                    .retain(|_, g| !reaped_ids.iter().any(|id| ct_eq_str(id, &g.lease_id)));
            }

            // 3. Promote any tickets unblocked by reaping (or newly eligible on this device).
            let mut promoted = self.promote_device_queue(&serial, now_ms);
            report.promoted.append(&mut promoted);
            self.prune_empty_device(&serial);
        }

        // 4. Evict any unclaimed recently_granted entries whose lease has expired.
        self.recently_granted
            .retain(|_, granted| !granted.is_expired(now_ms));

        report
    }

    /// Convenience wrapper over [`Self::reap_expired`] using [`crate::fleet::is_pid_alive`].
    pub fn reap_expired_local(&mut self, now_ms: u64) -> ReapReport {
        self.reap_expired(now_ms, is_pid_alive)
    }

    /// Returns a full status snapshot across all tracked devices.
    #[must_use]
    pub fn status_snapshot(
        &self,
        now_ms: u64,
        broker_info: BrokerEndpointInfo,
    ) -> BrokerStatusSnapshot {
        self.status_snapshot_filtered(None, now_ms, broker_info)
    }

    /// Returns a status snapshot optionally filtered to a single `device_serial`.
    #[must_use]
    pub fn status_snapshot_filtered(
        &self,
        device_serial: Option<&str>,
        now_ms: u64,
        broker_info: BrokerEndpointInfo,
    ) -> BrokerStatusSnapshot {
        let filter = device_serial.map(str::trim).filter(|s| !s.is_empty());
        let mut devices = Vec::new();
        let mut total_active_leases = 0usize;
        let mut total_queued_tickets = 0usize;

        for (serial, state) in &self.devices {
            if let Some(target) = filter {
                if serial != target {
                    continue;
                }
            }
            let active_virtual_displays = state
                .active
                .iter()
                .filter(|l| matches!(l.mode, SlotMode::VirtualDisplay { .. }))
                .count();
            let has_exclusive = state.active.iter().any(|l| l.mode.is_exclusive());
            total_active_leases += state.active.len();
            total_queued_tickets += state.queue.len();
            devices.push(DeviceSlotStatus {
                device_serial: serial.clone(),
                max_virtual_displays: self.config.max_virtual_displays,
                active_virtual_displays,
                has_exclusive,
                active_leases: state.active.clone(),
                queued_tickets: state.queue.iter().cloned().collect(),
            });
        }

        BrokerStatusSnapshot {
            timestamp_ms: now_ms,
            broker: broker_info,
            config: self.config.clone(),
            total_active_leases,
            total_queued_tickets,
            devices,
        }
    }

    /// Validates that `lease_id` is currently active and unexpired on `device_serial`.
    #[must_use]
    pub fn validate_lease(
        &self,
        lease_id: &str,
        device_serial: &str,
        now_ms: u64,
    ) -> Option<ActiveLease> {
        let state = self.devices.get(device_serial.trim())?;
        state
            .active
            .iter()
            .find(|l| ct_eq_str(&l.lease_id, lease_id) && !l.is_expired(now_ms))
            .cloned()
    }

    fn clamp_ttl(&self, requested: Option<u64>) -> u64 {
        requested
            .unwrap_or(self.config.default_ttl_secs)
            .clamp(1, self.config.max_ttl_secs.max(1))
    }

    fn prune_empty_device(&mut self, serial: &str) {
        if let Some(state) = self.devices.get(serial) {
            if state.active.is_empty() && state.queue.is_empty() {
                self.devices.remove(serial);
            }
        }
    }

    /// Scans a device's queue in `(starving DESC, priority DESC, FIFO)` order and promotes
    /// every eligible ticket while respecting anti-starvation barriers.
    fn promote_device_queue(&mut self, serial: &str, now_ms: u64) -> Vec<PromotedLease> {
        let max_vd = self.config.max_virtual_displays;
        let threshold_ms = self.config.starvation_threshold_ms;
        let Some(state) = self.devices.get_mut(serial) else {
            return Vec::new();
        };

        if state.queue.is_empty() {
            return Vec::new();
        }

        // 1. Order candidate indices: starving tickets first (oldest/highest priority),
        //    then non-starving tickets in existing `(priority DESC, FIFO)` order.
        let mut scan_order: Vec<usize> = (0..state.queue.len()).collect();
        scan_order.sort_by(|&a, &b| {
            let ta = &state.queue[a];
            let tb = &state.queue[b];
            let sa = is_ticket_starving(ta, threshold_ms, now_ms);
            let sb = is_ticket_starving(tb, threshold_ms, now_ms);
            sb.cmp(&sa)
                .then_with(|| tb.priority.cmp(&ta.priority))
                .then_with(|| a.cmp(&b))
        });

        // 2. Walk candidates, recording ungranted starving tickets as barriers.
        let mut promoted_indices: Vec<usize> = Vec::new();
        let mut promoted_leases: Vec<PromotedLease> = Vec::new();
        let mut starving_barriers: Vec<SlotMode> = Vec::new();

        for idx in scan_order {
            let ticket = &state.queue[idx];
            let starving = is_ticket_starving(ticket, threshold_ms, now_ms);
            let blocked_by_barrier = starving_barriers
                .iter()
                .any(|barrier| barrier_blocks_mode(barrier, &ticket.mode, &state.active, max_vd));

            if !blocked_by_barrier && can_grant_against_active(&state.active, &ticket.mode, max_vd) {
                let ttl_secs = ticket.ttl_secs.clamp(1, self.config.max_ttl_secs.max(1));
                let lease = ActiveLease {
                    lease_id: generate_lease_id(),
                    device_serial: ticket.device_serial.clone(),
                    mode: ticket.mode.clone(),
                    agent_id: ticket.agent_id.clone(),
                    label: ticket.label.clone(),
                    pid: ticket.pid,
                    host: ticket.host.clone(),
                    display_id: None,
                    tab_name: ticket.tab_name.clone(),
                    keep_alive: ticket.keep_alive,
                    acquired_at_ms: now_ms,
                    expires_at_ms: now_ms.saturating_add(ttl_secs.saturating_mul(1_000)),
                    last_heartbeat_ms: now_ms,
                    ttl_secs,
                };
                state.active.push(lease.clone());
                self.recently_granted
                    .insert(ticket.ticket_id.clone(), lease.clone());
                promoted_leases.push(PromotedLease {
                    ticket_id: ticket.ticket_id.clone(),
                    lease,
                    waited_ms: ticket.waited_ms(now_ms),
                });
                promoted_indices.push(idx);
            } else if starving {
                starving_barriers.push(ticket.mode.clone());
            }
        }

        // 3. Remove promoted indices in descending order so remaining indices stay valid.
        promoted_indices.sort_unstable_by(|a, b| b.cmp(a));
        for idx in promoted_indices {
            state.queue.remove(idx);
        }

        promoted_leases
    }
}

fn generate_lease_id() -> String {
    format!("lease_{}", random_token_b64url(16))
}

fn generate_ticket_id() -> String {
    format!("tkt_{}", random_token_b64url(16))
}

fn normalize_non_empty(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_mode(mode: SlotMode) -> SlotMode {
    match mode {
        SlotMode::VirtualDisplay { package } => {
            let trimmed = package.trim();
            if trimmed.is_empty() {
                SlotMode::ExclusiveDevice
            } else {
                SlotMode::VirtualDisplay {
                    package: trimmed.to_string(),
                }
            }
        }
        other => other,
    }
}

const fn is_ticket_starving(ticket: &QueuedTicket, threshold_ms: u64, now_ms: u64) -> bool {
    ticket.waited_ms(now_ms) >= threshold_ms
}

fn active_virtual_display_count(active: &[ActiveLease]) -> usize {
    active
        .iter()
        .filter(|l| matches!(l.mode, SlotMode::VirtualDisplay { .. }))
        .count()
}

/// Returns `true` if `candidate` is compatible with all currently active leases on the device.
fn can_grant_against_active(active: &[ActiveLease], candidate: &SlotMode, max_vd: usize) -> bool {
    if active.is_empty() {
        return true;
    }
    if active.iter().any(|l| l.mode.is_exclusive()) {
        return false;
    }
    match candidate {
        SlotMode::ExclusiveDevice => false,
        SlotMode::ReadOnlyShared => true,
        SlotMode::VirtualDisplay { package } => {
            let mut vd_count = 0usize;
            for lease in active {
                if let SlotMode::VirtualDisplay { package: active_pkg } = &lease.mode {
                    if active_pkg == package {
                        return false;
                    }
                    vd_count += 1;
                }
            }
            vd_count < max_vd
        }
    }
}

/// Returns `true` when an aged/starving queued ticket with mode `barrier` must prevent
/// `candidate` from jumping ahead.
fn barrier_blocks_mode(
    barrier: &SlotMode,
    candidate: &SlotMode,
    active: &[ActiveLease],
    max_vd: usize,
) -> bool {
    match barrier {
        // An aged ExclusiveDevice ticket blocks ALL new grants until active drains.
        SlotMode::ExclusiveDevice => true,
        // An aged VirtualDisplay ticket blocks exclusive, same-package, or capacity-stealing VDs.
        SlotMode::VirtualDisplay { package: bp } => match candidate {
            SlotMode::ExclusiveDevice => true,
            SlotMode::VirtualDisplay { package: cp } => {
                cp == bp || active_virtual_display_count(active) + 1 >= max_vd
            }
            SlotMode::ReadOnlyShared => false,
        },
        SlotMode::ReadOnlyShared => matches!(candidate, SlotMode::ExclusiveDevice),
    }
}

fn has_starving_barrier(
    queue: &VecDeque<QueuedTicket>,
    active: &[ActiveLease],
    candidate: &SlotMode,
    max_vd: usize,
    threshold_ms: u64,
    now_ms: u64,
) -> bool {
    queue.iter().any(|ticket| {
        is_ticket_starving(ticket, threshold_ms, now_ms)
            && barrier_blocks_mode(&ticket.mode, candidate, active, max_vd)
    })
}

fn blocking_leases_for(
    active: &[ActiveLease],
    mode: &SlotMode,
    max_vd: usize,
    blocked_by_starving: bool,
) -> Vec<ActiveLease> {
    if blocked_by_starving {
        return active.to_vec();
    }
    match mode {
        SlotMode::ExclusiveDevice => active.to_vec(),
        SlotMode::ReadOnlyShared => active
            .iter()
            .filter(|l| l.mode.is_exclusive())
            .cloned()
            .collect(),
        SlotMode::VirtualDisplay { package } => {
            let mut blockers: Vec<ActiveLease> = active
                .iter()
                .filter(|l| match &l.mode {
                    SlotMode::ExclusiveDevice => true,
                    SlotMode::VirtualDisplay { package: p } => p == package,
                    SlotMode::ReadOnlyShared => false,
                })
                .cloned()
                .collect();
            if blockers.is_empty() && active_virtual_display_count(active) >= max_vd {
                blockers = active
                    .iter()
                    .filter(|l| matches!(l.mode, SlotMode::VirtualDisplay { .. }))
                    .cloned()
                    .collect();
            }
            if blockers.is_empty() {
                // Queued behind an aged starving barrier; report active leases draining ahead of it.
                active.to_vec()
            } else {
                blockers
            }
        }
    }
}

/// Inserts `ticket` after all existing tickets with `priority >= ticket.priority` (FIFO within tier).
fn insert_ticket_ordered(queue: &mut VecDeque<QueuedTicket>, ticket: QueuedTicket) -> usize {
    let insert_pos = queue
        .iter()
        .position(|existing| existing.priority < ticket.priority)
        .unwrap_or(queue.len());
    queue.insert(insert_pos, ticket);
    insert_pos
}

fn sync_recently_granted(cache: &mut HashMap<String, ActiveLease>, updated: &ActiveLease) {
    for cached in cache.values_mut() {
        if ct_eq_str(&cached.lease_id, &updated.lease_id) {
            *cached = updated.clone();
        }
    }
}

/// Resolves the default Unix domain socket path for the local clearing house broker.
///
/// Precedence:
/// 1. `PAPZ_MOBILE_BROKER_SOCK`
/// 2. `$XDG_RUNTIME_DIR/papz-mobile/broker.sock`
/// 3. `$HOME/.cache/papz-mobile/broker.sock`
/// 4. `<std::env::temp_dir()>/papz-mobile-broker.sock`
#[must_use]
pub fn default_broker_socket_path() -> PathBuf {
    resolve_broker_socket_path(
        std::env::var("PAPZ_MOBILE_BROKER_SOCK").ok().as_deref(),
        std::env::var("XDG_RUNTIME_DIR").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::temp_dir(),
    )
}

fn resolve_broker_socket_path(
    env_sock: Option<&str>,
    xdg_runtime: Option<&str>,
    home: Option<&str>,
    temp_dir: PathBuf,
) -> PathBuf {
    if let Some(sock) = env_sock.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(sock);
    }
    if let Some(runtime) = xdg_runtime.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(runtime)
            .join("papz-mobile")
            .join("broker.sock");
    }
    if let Some(home_dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(home_dir)
            .join(".cache")
            .join("papz-mobile")
            .join("broker.sock");
    }
    temp_dir.join("papz-mobile-broker.sock")
}

/// Resolves the default directory storing broker LAN TLS certificates and keys.
///
/// Precedence:
/// 1. `$XDG_CONFIG_HOME/papz-mobile/broker-tls`
/// 2. `$HOME/.config/papz-mobile/broker-tls`
/// 3. `<std::env::temp_dir()>/papz-mobile-broker-tls`
#[must_use]
pub fn default_broker_tls_dir() -> PathBuf {
    resolve_broker_tls_dir(
        std::env::var("XDG_CONFIG_HOME").ok().as_deref(),
        std::env::var("HOME").ok().as_deref(),
        std::env::temp_dir(),
    )
}

fn resolve_broker_tls_dir(
    xdg_config: Option<&str>,
    home: Option<&str>,
    temp_dir: PathBuf,
) -> PathBuf {
    if let Some(cfg_dir) = xdg_config.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(cfg_dir)
            .join("papz-mobile")
            .join("broker-tls");
    }
    if let Some(home_dir) = home.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(home_dir)
            .join(".config")
            .join("papz-mobile")
            .join("broker-tls");
    }
    temp_dir.join("papz-mobile-broker-tls")
}

/// Builds a [`CidrSet`] from clearing house `lan_allowed_cidrs` config entries.
pub fn build_lan_cidr_set(entries: &[String]) -> Result<CidrSet, String> {
    CidrSet::from_entries(entries)
}

/// Checks whether a remote peer IP is permitted by `allowed`.
#[must_use]
pub fn is_lan_peer_allowed(peer_ip: IpAddr, allowed: &CidrSet) -> bool {
    allowed.contains(peer_ip)
}

/// Constant-time bearer token verification for LAN clearing house RPC clients.
#[must_use]
pub fn verify_broker_token(presented: &str, expected: &str) -> bool {
    let p = presented.trim();
    let e = expected.trim();
    !p.is_empty() && !e.is_empty() && ct_eq_str(p, e)
}

/// Formats a single [`ActiveLease`] into a compact, single-line `--ai` representation.
#[must_use]
pub fn format_lease_ai(lease: &ActiveLease) -> String {
    let pid = lease
        .pid
        .map_or_else(|| "-".to_string(), |p| p.to_string());
    let disp = lease
        .display_id
        .map_or_else(|| "-".to_string(), |d| d.to_string());
    let label = sanitize_ai_token(&lease.label);
    let agent = sanitize_ai_token(&lease.agent_id);
    let host = sanitize_ai_token(&lease.host);
    let mut out = format!(
        "lease={} dev={} mode={} agent={} label={} host={} pid={} disp={} ttl={}s exp={}",
        lease.lease_id,
        sanitize_ai_token(&lease.device_serial),
        lease.mode.short_label(),
        agent,
        label,
        host,
        pid,
        disp,
        lease.ttl_secs,
        lease.expires_at_ms
    );
    if let Some(tab) = lease.tab_name.as_deref() {
        let _ = write!(out, " tab={}", sanitize_ai_token(tab));
    }
    if lease.keep_alive {
        out.push_str(" keep_alive=1");
    }
    out
}

/// Formats a [`BrokerStatusSnapshot`] into a compact, token-lean `--ai` summary.
#[must_use]
pub fn format_broker_status_ai(snap: &BrokerStatusSnapshot) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "clearinghouse mode={} pid={} uptime_ms={} active={} queued={} max_vd={}",
        sanitize_ai_token(&snap.broker.mode),
        snap.broker.pid,
        snap.broker.uptime_ms,
        snap.total_active_leases,
        snap.total_queued_tickets,
        snap.config.max_virtual_displays
    );

    if snap.devices.is_empty() {
        out.push_str("devices=none\n");
        return out;
    }

    for dev in &snap.devices {
        let _ = writeln!(
            out,
            "device={} vd={}/{} exclusive={} active={} queued={}",
            sanitize_ai_token(&dev.device_serial),
            dev.active_virtual_displays,
            dev.max_virtual_displays,
            u8::from(dev.has_exclusive),
            dev.active_leases.len(),
            dev.queued_tickets.len()
        );
        for lease in &dev.active_leases {
            let _ = writeln!(out, "  active {}", format_lease_ai(lease));
        }
        for (idx, ticket) in dev.queued_tickets.iter().enumerate() {
            let _ = write!(
                out,
                "  queued pos={} ticket={} mode={} prio={} agent={} host={} wait_ms={}",
                idx + 1,
                ticket.ticket_id,
                ticket.mode.short_label(),
                ticket.priority.as_str(),
                sanitize_ai_token(&ticket.agent_id),
                sanitize_ai_token(&ticket.host),
                ticket.waited_ms(snap.timestamp_ms)
            );
            if let Some(tab) = ticket.tab_name.as_deref() {
                let _ = write!(out, " tab={}", sanitize_ai_token(tab));
            }
            if ticket.keep_alive {
                out.push_str(" keep_alive=1");
            }
            out.push('\n');
        }
    }

    out
}

fn sanitize_ai_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "-".to_string();
    }
    trimmed
        .chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(serial: &str, mode: SlotMode, agent: &str) -> ClaimRequest {
        ClaimRequest {
            device_serial: serial.to_string(),
            mode,
            priority: QueuePriority::Normal,
            agent_id: agent.to_string(),
            label: "test".to_string(),
            pid: Some(4242),
            host: DEFAULT_LOCAL_HOST.to_string(),
            ttl_secs: None,
            display_id: None,
            tab_name: None,
            keep_alive: false,
        }
    }

    #[test]
    fn classify_operation_covers_all_slot_modes() {
        assert_eq!(
            classify_operation("snapshot", Some("com.example.alpha"), None, false),
            SlotMode::VirtualDisplay {
                package: "com.example.alpha".to_string()
            }
        );
        assert_eq!(
            classify_operation("tap", None, None, false),
            SlotMode::ExclusiveDevice
        );
        assert_eq!(
            classify_operation("tap", Some("  "), None, false),
            SlotMode::ExclusiveDevice
        );
        assert_eq!(
            classify_operation("snapshot", Some("com.example.alpha"), Some(0), false),
            SlotMode::ExclusiveDevice
        );
        assert_eq!(
            classify_operation("snapshot", Some("com.example.alpha"), None, true),
            SlotMode::ExclusiveDevice
        );
        assert_eq!(
            classify_operation("snapshot", Some("com.example.alpha"), Some(2), false),
            SlotMode::VirtualDisplay {
                package: "com.example.alpha".to_string()
            }
        );
        for op in [
            "qa-matrix",
            "qa_matrix",
            "voice",
            "location",
            "gpx",
            "orientation",
            "dark-mode",
            "font-scale",
            "density",
            "permissions",
            "settings",
            "reboot",
            "wake",
            "unlock",
            "sleep",
            "install",
            "uninstall",
            "clear-data",
            "clear_data",
            "grant",
            "revoke",
            "takeover",
            "watch",
        ] {
            assert_eq!(
                classify_operation(op, Some("com.example.alpha"), None, false),
                SlotMode::ExclusiveDevice,
                "global op {op} must be exclusive"
            );
        }
        for op in [
            "status",
            "devices",
            "info",
            "logs",
            "crashes",
            "perf",
            "meminfo",
            "gfx",
            "health",
            "notifications",
            "apk-audit",
            "battery",
            "network-info",
        ] {
            assert_eq!(
                classify_operation(op, Some("com.example.alpha"), None, false),
                SlotMode::ReadOnlyShared,
                "read-only op {op} must be ReadOnlyShared"
            );
        }
    }

    #[test]
    fn distinct_packages_share_device_up_to_max_and_same_package_serializes() {
        let mut sched = ClearingHouseScheduler::new(SchedulerConfig {
            max_virtual_displays: 2,
            ..SchedulerConfig::default()
        });

        let g1 = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.a".into(),
                    },
                    "agent-1",
                ),
                1_000,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // Same package must queue even while VD capacity remains.
        let same_pkg_tkt = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.a".into(),
                    },
                    "agent-2",
                ),
                1_100,
            )
            .unwrap()
        {
            ClaimOutcome::Queued {
                ticket_id,
                position,
                blocking_leases,
            } => {
                assert_eq!(position, 1);
                assert_eq!(blocking_leases.len(), 1);
                assert_eq!(blocking_leases[0].lease_id, g1.lease_id);
                ticket_id
            }
            other => panic!("expected Queued for same package, got {other:?}"),
        };

        // Distinct package granted concurrently (slot 2 of 2).
        let g2 = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.b".into(),
                    },
                    "agent-3",
                ),
                1_200,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted for distinct package, got {other:?}"),
        };

        // Third distinct package queues because max_virtual_displays == 2.
        let cap_tkt = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.c".into(),
                    },
                    "agent-4",
                ),
                1_300,
            )
            .unwrap()
        {
            ClaimOutcome::Queued {
                ticket_id,
                position,
                blocking_leases,
            } => {
                assert_eq!(position, 2);
                assert_eq!(blocking_leases.len(), 2);
                ticket_id
            }
            other => panic!("expected Queued at max VD cap, got {other:?}"),
        };

        // ReadOnlyShared still runs concurrently alongside VirtualDisplay leases.
        assert!(matches!(
            sched
                .request_lease(claim("dev-1", SlotMode::ReadOnlyShared, "reader"), 1_400)
                .unwrap(),
            ClaimOutcome::Granted(_)
        ));

        // Releasing g1 (com.example.a) immediately promotes same_pkg_tkt (com.example.a),
        // keeping cap_tkt queued because slots are still 2/2.
        let (rel, promoted) = sched.release(&g1.lease_id, 2_000).unwrap();
        assert_eq!(rel.held_ms, 1_000);
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].ticket_id, same_pkg_tkt);

        // Polling promoted ticket hands off the granted lease once.
        assert!(matches!(
            sched.poll_ticket(&same_pkg_tkt),
            TicketPollState::Granted(l) if l.lease_id == promoted[0].lease.lease_id
        ));
        assert_eq!(sched.poll_ticket(&same_pkg_tkt), TicketPollState::NotFound);

        // Releasing g2 promotes cap_tkt.
        let (_, promoted2) = sched.release(&g2.lease_id, 2_500).unwrap();
        assert_eq!(promoted2.len(), 1);
        assert_eq!(promoted2[0].ticket_id, cap_tkt);
    }

    #[test]
    fn exclusive_serializes_everything_and_priority_fifo_orders_queue() {
        let mut sched = ClearingHouseScheduler::default();

        let excl = match sched
            .request_lease(
                claim("dev-1", SlotMode::ExclusiveDevice, "agent-excl"),
                1_000,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // ReadOnlyShared queues behind ExclusiveDevice.
        let mut ro_req = claim("dev-1", SlotMode::ReadOnlyShared, "ro-low");
        ro_req.priority = QueuePriority::Low;
        let ro_tkt = match sched.request_lease(ro_req, 1_100).unwrap() {
            ClaimOutcome::Queued {
                ticket_id,
                position,
                ..
            } => {
                assert_eq!(position, 1);
                ticket_id
            }
            other => panic!("expected Queued, got {other:?}"),
        };

        // Normal exclusive queues ahead of Low.
        let mut norm_req = claim("dev-1", SlotMode::ExclusiveDevice, "norm-1");
        norm_req.priority = QueuePriority::Normal;
        let norm_tkt = match sched.request_lease(norm_req, 1_200).unwrap() {
            ClaimOutcome::Queued {
                ticket_id,
                position,
                ..
            } => {
                assert_eq!(position, 1);
                ticket_id
            }
            other => panic!("expected Queued, got {other:?}"),
        };

        // Two High exclusive requests stay FIFO relative to each other, ahead of Normal & Low.
        let mut hi1_req = claim("dev-1", SlotMode::ExclusiveDevice, "high-1");
        hi1_req.priority = QueuePriority::High;
        let hi1_tkt = match sched.request_lease(hi1_req, 1_300).unwrap() {
            ClaimOutcome::Queued {
                ticket_id,
                position,
                ..
            } => {
                assert_eq!(position, 1);
                ticket_id
            }
            other => panic!("expected Queued, got {other:?}"),
        };

        let mut hi2_req = claim("dev-1", SlotMode::ExclusiveDevice, "high-2");
        hi2_req.priority = QueuePriority::High;
        let hi2_tkt = match sched.request_lease(hi2_req, 1_400).unwrap() {
            ClaimOutcome::Queued {
                ticket_id,
                position,
                ..
            } => {
                assert_eq!(position, 2);
                ticket_id
            }
            other => panic!("expected Queued, got {other:?}"),
        };

        assert!(QueuePriority::High > QueuePriority::Normal);
        assert!(QueuePriority::Normal > QueuePriority::Low);

        // Release initial exclusive -> promotes high-1 first.
        let (_, p1) = sched.release(&excl.lease_id, 2_000).unwrap();
        assert_eq!(p1.len(), 1);
        assert_eq!(p1[0].ticket_id, hi1_tkt);

        // Release high-1 -> promotes high-2 next.
        let (_, p2) = sched.release(&p1[0].lease.lease_id, 2_500).unwrap();
        assert_eq!(p2.len(), 1);
        assert_eq!(p2[0].ticket_id, hi2_tkt);

        // Cancel norm_tkt; releasing high-2 then promotes ro_tkt.
        assert!(sched.cancel_ticket(&norm_tkt));
        let (_, p3) = sched.release(&p2[0].lease.lease_id, 3_000).unwrap();
        assert_eq!(p3.len(), 1);
        assert_eq!(p3[0].ticket_id, ro_tkt);
    }

    #[test]
    fn anti_starvation_blocks_new_virtual_displays_after_threshold() {
        let mut sched = ClearingHouseScheduler::new(SchedulerConfig {
            max_virtual_displays: 3,
            starvation_threshold_ms: 30_000,
            ..SchedulerConfig::default()
        });

        // 1. Grant VD for com.example.a at t=0.
        let vd_a = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.a".into(),
                    },
                    "a",
                ),
                0,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // 2. ExclusiveDevice enqueues at t=1_000.
        let excl_tkt = match sched
            .request_lease(claim("dev-1", SlotMode::ExclusiveDevice, "excl"), 1_000)
            .unwrap()
        {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected Queued, got {other:?}"),
        };

        // 3. Before starvation threshold (t=10_000, waited=9_000 < 30_000), distinct VD is allowed.
        let vd_b = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.b".into(),
                    },
                    "b",
                ),
                10_000,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted before starvation threshold, got {other:?}"),
        };

        // 4. At t=31_000 (waited=30_000 >= 30_000), exclusive is starving: even a High-priority
        //    distinct VD must NOT jump ahead.
        let mut vd_c_req = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.c".into(),
            },
            "c",
        );
        vd_c_req.priority = QueuePriority::High;
        let vd_c_tkt = match sched.request_lease(vd_c_req, 31_000).unwrap() {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected Queued due to anti-starvation barrier, got {other:?}"),
        };

        // 5. Releasing vd_a alone still cannot promote excl (vd_b active), and vd_c remains blocked.
        let (_, p_after_a) = sched.release(&vd_a.lease_id, 32_000).unwrap();
        assert!(p_after_a.is_empty());

        // 6. Releasing vd_b drains active -> starving excl_tkt is promoted ahead of High vd_c_tkt!
        let (_, p_after_b) = sched.release(&vd_b.lease_id, 33_000).unwrap();
        assert_eq!(p_after_b.len(), 1);
        assert_eq!(p_after_b[0].ticket_id, excl_tkt);
        assert_eq!(p_after_b[0].waited_ms, 32_000);

        // 7. Releasing excl promotes vd_c_tkt.
        let (_, p_after_excl) = sched.release(&p_after_b[0].lease.lease_id, 34_000).unwrap();
        assert_eq!(p_after_excl.len(), 1);
        assert_eq!(p_after_excl[0].ticket_id, vd_c_tkt);
    }

    #[test]
    fn reap_expired_checks_local_pid_only_and_preserves_remote_lan_leases() {
        let mut sched = ClearingHouseScheduler::with_local_host(
            SchedulerConfig {
                default_ttl_secs: 60,
                ..SchedulerConfig::default()
            },
            "host-local",
        );

        // Local lease with dead PID (99999) and attached virtual display ID 7.
        let mut local_req = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.local".into(),
            },
            "local-agent",
        );
        local_req.host = "host-local".to_string();
        local_req.pid = Some(99_999);
        let local_lease = match sched.request_lease(local_req, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };
        let attached = sched.attach_display(&local_lease.lease_id, 7).unwrap();
        assert_eq!(attached.display_id, Some(7));

        // Remote LAN lease (RFC 5737 TEST-NET-1 IP) with same PID 99999 — must NOT be PID-reaped.
        let mut remote_req = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.remote".into(),
            },
            "lan-agent",
        );
        remote_req.host = "192.0.2.10".to_string();
        remote_req.pid = Some(99_999);
        let remote_lease = match sched.request_lease(remote_req, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // Queued same-package waiter behind local_lease.
        let waiter_tkt = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.local".into(),
                    },
                    "waiter",
                ),
                2_000,
            )
            .unwrap()
        {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected Queued, got {other:?}"),
        };

        // At t=5_000 (unexpired), dead local PID 99_999 is reaped; remote lease survives; waiter promotes.
        let report = sched.reap_expired(5_000, |pid| pid != 99_999);
        assert_eq!(report.reaped_leases.len(), 1);
        assert_eq!(report.reaped_leases[0].lease_id, local_lease.lease_id);
        assert_eq!(report.reaped_leases[0].display_id, Some(7));
        assert_eq!(report.reaped_leases[0].reason, ReapReason::DeadPid);
        assert_eq!(report.promoted.len(), 1);
        assert_eq!(report.promoted[0].ticket_id, waiter_tkt);
        assert!(sched
            .validate_lease(&remote_lease.lease_id, "dev-1", 5_000)
            .is_some());

        // Heartbeat extends remote lease; past old TTL (62_000) it remains valid.
        let hb = sched
            .heartbeat(&remote_lease.lease_id, Some(120), 50_000)
            .unwrap();
        assert_eq!(hb.expires_at_ms, 170_000);
        assert!(sched
            .validate_lease(&remote_lease.lease_id, "dev-1", 65_000)
            .is_some());

        // Past extended TTL (170_000), remote lease is reaped as Expired.
        let report2 = sched.reap_expired(171_000, |_| true);
        assert!(report2
            .reaped_leases
            .iter()
            .any(|r| r.lease_id == remote_lease.lease_id && r.reason == ReapReason::Expired));
    }

    #[test]
    fn rpc_protocol_round_trips_and_ai_formatters_are_compact() {
        let mut sched = ClearingHouseScheduler::default();
        let lease = match sched
            .request_lease(
                claim(
                    "emulator-5554",
                    SlotMode::VirtualDisplay {
                        package: "com.example.shop".into(),
                    },
                    "worker-1",
                ),
                10_000,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };
        let lease = sched.attach_display(&lease.lease_id, 3).unwrap();

        let snap = sched.status_snapshot(
            12_000,
            BrokerEndpointInfo {
                version: "0.1.0".into(),
                pid: 1234,
                uptime_ms: 5_000,
                mode: "local+lan".into(),
                socket_path: Some("/tmp/papz-mobile-broker.sock".into()),
                lan_listen_addr: Some("192.0.2.10:8443".into()),
                local_host: DEFAULT_LOCAL_HOST.into(),
            },
        );

        let lease_ai = format_lease_ai(&lease);
        assert!(lease_ai.contains("dev=emulator-5554"));
        assert!(lease_ai.contains("mode=vd:com.example.shop"));
        assert!(lease_ai.contains("disp=3"));

        let status_ai = format_broker_status_ai(&snap);
        assert!(status_ai.contains("clearinghouse mode=local+lan"));
        assert!(status_ai.contains("device=emulator-5554 vd=1/3"));

        let reqs = vec![
            BrokerRequest::Ping,
            BrokerRequest::Status {
                device_serial: Some("emulator-5554".into()),
            },
            BrokerRequest::Claim(claim("emulator-5554", SlotMode::ReadOnlyShared, "a")),
            BrokerRequest::WaitTicket {
                ticket_id: "tkt_1".into(),
                timeout_ms: 5_000,
            },
            BrokerRequest::CancelTicket {
                ticket_id: "tkt_1".into(),
            },
            BrokerRequest::AttachDisplay {
                lease_id: lease.lease_id.clone(),
                display_id: 3,
            },
            BrokerRequest::Heartbeat {
                lease_id: lease.lease_id.clone(),
                extend_ttl_secs: Some(90),
            },
            BrokerRequest::Release {
                lease_id: lease.lease_id.clone(),
            },
            BrokerRequest::ForceRelease {
                lease_id: lease.lease_id.clone(),
            },
            BrokerRequest::LookupTab {
                tab_name: "shop".into(),
                device_serial: Some("emulator-5554".into()),
            },
            BrokerRequest::ListTabs {
                device_serial: None,
            },
            BrokerRequest::Shutdown,
        ];
        for req in reqs {
            let json = serde_json::to_string(&req).expect("serialize request");
            let back: BrokerRequest = serde_json::from_str(&json).expect("deserialize request");
            assert_eq!(req, back);
        }

        let resps = vec![
            BrokerResponse::Pong {
                version: "0.1.0".into(),
                pid: 1234,
                uptime_ms: 5_000,
                mode: "local".into(),
            },
            BrokerResponse::Status(snap),
            BrokerResponse::Claimed(lease.clone()),
            BrokerResponse::Queued {
                ticket_id: "tkt_2".into(),
                position: 1,
                blocking_leases: vec![lease.clone()],
            },
            BrokerResponse::HeartbeatAck(lease.clone()),
            BrokerResponse::Released {
                lease: ReleasedLease {
                    lease_id: lease.lease_id.clone(),
                    device_serial: lease.device_serial.clone(),
                    mode: lease.mode.clone(),
                    agent_id: lease.agent_id.clone(),
                    label: lease.label.clone(),
                    display_id: lease.display_id,
                    tab_name: lease.tab_name.clone(),
                    keep_alive: lease.keep_alive,
                    held_ms: 2_000,
                },
                promoted_count: 1,
            },
            BrokerResponse::Cancelled { cancelled: true },
            BrokerResponse::DisplayAttached(lease.clone()),
            BrokerResponse::TabFound(lease.clone()),
            BrokerResponse::Tabs { tabs: vec![lease] },
            BrokerResponse::ShuttingDown,
            BrokerResponse::Error {
                code: "lease_not_found".into(),
                message: "missing".into(),
            },
        ];
        for resp in resps {
            let json = serde_json::to_string(&resp).expect("serialize response");
            let back: BrokerResponse = serde_json::from_str(&json).expect("deserialize response");
            assert_eq!(resp, back);
        }
    }

    #[test]
    fn path_resolvers_and_lan_security_helpers_work() {
        let p_env = resolve_broker_socket_path(
            Some("/run/custom/broker.sock"),
            Some("/run/user/1000"),
            Some("/home/tester"),
            PathBuf::from("/tmp"),
        );
        assert_eq!(p_env, PathBuf::from("/run/custom/broker.sock"));

        let p_xdg = resolve_broker_socket_path(
            None,
            Some("/run/user/1000"),
            Some("/home/tester"),
            PathBuf::from("/tmp"),
        );
        assert_eq!(p_xdg, PathBuf::from("/run/user/1000/papz-mobile/broker.sock"));

        let p_home = resolve_broker_socket_path(
            None,
            None,
            Some("/home/tester"),
            PathBuf::from("/tmp"),
        );
        assert_eq!(
            p_home,
            PathBuf::from("/home/tester/.cache/papz-mobile/broker.sock")
        );

        let p_tmp = resolve_broker_socket_path(None, None, None, PathBuf::from("/tmp"));
        assert_eq!(p_tmp, PathBuf::from("/tmp/papz-mobile-broker.sock"));

        let tls_xdg = resolve_broker_tls_dir(
            Some("/home/tester/.xdg-cfg"),
            Some("/home/tester"),
            PathBuf::from("/tmp"),
        );
        assert_eq!(
            tls_xdg,
            PathBuf::from("/home/tester/.xdg-cfg/papz-mobile/broker-tls")
        );

        let cidrs =
            build_lan_cidr_set(&["127.0.0.1/32".into(), "192.0.2.0/24".into()]).unwrap();
        assert!(is_lan_peer_allowed("192.0.2.10".parse().unwrap(), &cidrs));
        assert!(!is_lan_peer_allowed("198.51.100.5".parse().unwrap(), &cidrs));

        assert!(verify_broker_token("secret-token-value", "secret-token-value"));
        assert!(!verify_broker_token("wrong", "secret-token-value"));
        assert!(!verify_broker_token("", ""));
    }

    #[test]
    fn multi_device_isolation_and_error_paths() {
        let mut sched = ClearingHouseScheduler::new(SchedulerConfig {
            max_virtual_displays: 2,
            default_ttl_secs: 60,
            max_ttl_secs: 300,
            starvation_threshold_ms: 10_000,
        });

        let d1 = match sched
            .request_lease(claim("dev-1", SlotMode::ExclusiveDevice, "a1"), 1_000)
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted on dev-1, got {other:?}"),
        };
        // dev-2 is completely independent of dev-1's exclusive lock.
        let d2 = match sched
            .request_lease(claim("dev-2", SlotMode::ExclusiveDevice, "a2"), 1_000)
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted on dev-2, got {other:?}"),
        };
        assert_ne!(d1.lease_id, d2.lease_id);

        // Heartbeat clamps to max_ttl_secs and rejects expired/unknown leases.
        let extended = sched.heartbeat(&d1.lease_id, Some(9_999), 2_000).unwrap();
        assert_eq!(extended.ttl_secs, 300);
        assert_eq!(extended.expires_at_ms, 302_000);
        assert_eq!(
            sched.heartbeat(&d1.lease_id, None, 302_000).unwrap_err(),
            ClearingHouseError::LeaseExpired {
                lease_id: d1.lease_id.clone()
            }
        );
        assert_eq!(
            sched.heartbeat("lease_missing", None, 2_000).unwrap_err(),
            ClearingHouseError::LeaseNotFound {
                lease_id: "lease_missing".into()
            }
        );
        assert_eq!(
            sched.attach_display("lease_missing", 5).unwrap_err(),
            ClearingHouseError::LeaseNotFound {
                lease_id: "lease_missing".into()
            }
        );
        assert_eq!(
            sched.release("lease_missing", 2_000).unwrap_err(),
            ClearingHouseError::LeaseNotFound {
                lease_id: "lease_missing".into()
            }
        );

        // Filtered status snapshot only returns requested device.
        let snap_d2 = sched.status_snapshot_filtered(
            Some("dev-2"),
            2_000,
            BrokerEndpointInfo {
                mode: "local".into(),
                ..BrokerEndpointInfo::default()
            },
        );
        assert_eq!(snap_d2.devices.len(), 1);
        assert_eq!(snap_d2.devices[0].device_serial, "dev-2");
        assert!(snap_d2.devices[0].has_exclusive);
    }

    #[test]
    fn dead_local_queued_ticket_reaped_and_cancel_unblocks_starvation_waiter() {
        let mut sched = ClearingHouseScheduler::with_local_host(
            SchedulerConfig {
                max_virtual_displays: 3,
                default_ttl_secs: 120,
                max_ttl_secs: 3600,
                starvation_threshold_ms: 10_000,
            },
            "host-a",
        );

        let vd_a = match sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.a".into(),
                    },
                    "a",
                ),
                0,
            )
            .unwrap()
        {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // Enqueue local exclusive ticket (will become starving at t=10_000).
        let mut excl_req = claim("dev-1", SlotMode::ExclusiveDevice, "excl");
        excl_req.host = "host-a".into();
        excl_req.pid = Some(5555);
        let excl_tkt = match sched.request_lease(excl_req, 0).unwrap() {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected Queued, got {other:?}"),
        };

        // At t=12_000, distinct VD is blocked by starving excl_tkt.
        let mut vd_b_req = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.b".into(),
            },
            "b",
        );
        vd_b_req.host = "192.0.2.20".into();
        vd_b_req.pid = Some(5555);
        let vd_b_tkt = match sched.request_lease(vd_b_req, 12_000).unwrap() {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected Queued behind starving exclusive, got {other:?}"),
        };

        // Poll vd_b_tkt reports Pending with non-empty blocking_leases.
        assert!(matches!(
            sched.poll_ticket(&vd_b_tkt),
            TicketPollState::Pending {
                blocking_leases,
                ..
            } if !blocking_leases.is_empty()
        ));

        // Reaping dead local PID 5555 drops local excl_tkt, keeps remote vd_b_tkt (same PID!),
        // and immediately promotes vd_b_tkt alongside active vd_a!
        let reap = sched.reap_expired(13_000, |pid| pid != 5555);
        assert_eq!(reap.reaped_tickets, vec![excl_tkt]);
        assert_eq!(reap.promoted.len(), 1);
        assert_eq!(reap.promoted[0].ticket_id, vd_b_tkt);
        assert!(sched.validate_lease(&vd_a.lease_id, "dev-1", 13_000).is_some());

        // Empty status AI formatter renders devices=none cleanly.
        let empty = ClearingHouseScheduler::default();
        let ai = format_broker_status_ai(&empty.status_snapshot(
            1_000,
            BrokerEndpointInfo {
                mode: "local".into(),
                ..BrokerEndpointInfo::default()
            },
        ));
        assert!(ai.contains("devices=none"));
    }

    #[test]
    fn tab_name_validation_and_per_device_uniqueness() {
        let mut sched = ClearingHouseScheduler::new(SchedulerConfig {
            max_virtual_displays: 2,
            ..SchedulerConfig::default()
        });

        // 1. Reject invalid tab names (empty, spaces, slashes, >48 chars).
        for bad in ["", "   ", "has space", "bad/slash", &"a".repeat(49)] {
            let mut req = claim(
                "dev-1",
                SlotMode::VirtualDisplay {
                    package: "com.example.a".into(),
                },
                "agent-1",
            );
            req.tab_name = Some(bad.to_string());
            let err = sched
                .request_lease(req, 1_000)
                .expect_err("invalid tab name must be rejected");
            assert_eq!(err.error_code(), "invalid_tab_name");
        }

        // 2. Valid trimmed tab name succeeds and is normalized.
        let mut req_a = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.a".into(),
            },
            "agent-1",
        );
        req_a.tab_name = Some("  shop_tab-1.0  ".into());
        let lease_a = match sched.request_lease(req_a, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };
        assert_eq!(lease_a.tab_name.as_deref(), Some("shop_tab-1.0"));

        // 3. Duplicate tab_name on SAME device conflicts even for a different package.
        let mut dup_active = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.b".into(),
            },
            "agent-2",
        );
        dup_active.tab_name = Some("shop_tab-1.0".into());
        let err = sched
            .request_lease(dup_active, 1_100)
            .expect_err("duplicate active tab_name must conflict");
        assert_eq!(err.error_code(), "tab_name_conflict");
        assert_eq!(
            err,
            ClearingHouseError::TabNameConflict {
                device_serial: "dev-1".into(),
                tab_name: "shop_tab-1.0".into(),
            }
        );

        // 4. Same tab_name on a DIFFERENT device is allowed.
        let mut other_dev = claim(
            "dev-2",
            SlotMode::VirtualDisplay {
                package: "com.example.a".into(),
            },
            "agent-3",
        );
        other_dev.tab_name = Some("shop_tab-1.0".into());
        let lease_dev2 = match sched.request_lease(other_dev, 1_200).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted on dev-2, got {other:?}"),
        };
        assert_eq!(lease_dev2.device_serial, "dev-2");

        // 5. Duplicate tab_name against a QUEUED ticket on the same device also conflicts.
        let mut queued_tab = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.a".into(),
            },
            "agent-4",
        );
        queued_tab.tab_name = Some("queued-a".into());
        let queued_tkt = match sched.request_lease(queued_tab, 1_300).unwrap() {
            ClaimOutcome::Queued { ticket_id, .. } => ticket_id,
            other => panic!("expected Queued, got {other:?}"),
        };
        let mut dup_queued = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.c".into(),
            },
            "agent-5",
        );
        dup_queued.tab_name = Some("queued-a".into());
        let err2 = sched
            .request_lease(dup_queued, 1_400)
            .expect_err("duplicate queued tab_name must conflict");
        assert_eq!(err2.error_code(), "tab_name_conflict");

        // 6. Releasing lease_a promotes queued_tkt with tab_name preserved and allows reusing shop_tab-1.0.
        let (released, promoted) = sched.release(&lease_a.lease_id, 2_000).unwrap();
        assert_eq!(released.tab_name.as_deref(), Some("shop_tab-1.0"));
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].ticket_id, queued_tkt);
        assert_eq!(promoted[0].lease.tab_name.as_deref(), Some("queued-a"));

        let mut reuse = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.b".into(),
            },
            "agent-6",
        );
        reuse.tab_name = Some("shop_tab-1.0".into());
        assert!(matches!(
            sched.request_lease(reuse, 2_100).unwrap(),
            ClaimOutcome::Granted(_)
        ));
    }

    #[test]
    fn keep_alive_survives_dead_pid_reap_but_respects_ttl_expiry() {
        let mut sched = ClearingHouseScheduler::with_local_host(
            SchedulerConfig {
                default_ttl_secs: 60,
                ..SchedulerConfig::default()
            },
            "host-local",
        );

        // Warm keep_alive tab with a local PID that immediately exits.
        let mut warm_req = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.warm".into(),
            },
            "cli-tab-open",
        );
        warm_req.host = "host-local".into();
        warm_req.pid = Some(88_888);
        warm_req.tab_name = Some("warm-shop".into());
        warm_req.keep_alive = true;
        warm_req.ttl_secs = Some(60);
        let warm = match sched.request_lease(warm_req, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };
        assert!(warm.keep_alive);
        assert_eq!(warm.tab_name.as_deref(), Some("warm-shop"));
        let warm = sched.attach_display(&warm.lease_id, 9).unwrap();

        // Ephemeral (keep_alive = false) local lease with same dead PID.
        let mut ephem_req = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.ephem".into(),
            },
            "cli-ephem",
        );
        ephem_req.host = "host-local".into();
        ephem_req.pid = Some(88_888);
        ephem_req.keep_alive = false;
        let ephem = match sched.request_lease(ephem_req, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // At t=10_000 (unexpired), dead PID 88_888 reaps ephemeral lease ONLY; warm tab survives!
        let r1 = sched.reap_expired(10_000, |pid| pid != 88_888);
        assert_eq!(r1.reaped_leases.len(), 1);
        assert_eq!(r1.reaped_leases[0].lease_id, ephem.lease_id);
        assert_eq!(r1.reaped_leases[0].reason, ReapReason::DeadPid);
        assert!(!r1.reaped_leases[0].keep_alive);
        assert!(sched.lookup_tab("warm-shop", Some("dev-1"), 10_000).is_ok());

        // At t=61_000 (past 60s TTL), warm keep_alive tab IS reaped as Expired with display_id=9!
        let r2 = sched.reap_expired(61_000, |_| true);
        assert_eq!(r2.reaped_leases.len(), 1);
        assert_eq!(r2.reaped_leases[0].lease_id, warm.lease_id);
        assert_eq!(r2.reaped_leases[0].display_id, Some(9));
        assert_eq!(r2.reaped_leases[0].tab_name.as_deref(), Some("warm-shop"));
        assert!(r2.reaped_leases[0].keep_alive);
        assert_eq!(r2.reaped_leases[0].reason, ReapReason::Expired);
        assert_eq!(
            sched
                .lookup_tab("warm-shop", Some("dev-1"), 61_000)
                .unwrap_err()
                .error_code(),
            "tab_not_found"
        );
    }

    #[test]
    fn lookup_tab_list_tabs_ai_formatters_and_legacy_json_compat() {
        let mut sched = ClearingHouseScheduler::default();

        // Untabbed lease (must not appear in list_tabs).
        let _untabbed = sched
            .request_lease(
                claim(
                    "dev-1",
                    SlotMode::VirtualDisplay {
                        package: "com.example.anon".into(),
                    },
                    "anon",
                ),
                1_000,
            )
            .unwrap();

        // Named tab on dev-1 and same-named tab on dev-2.
        let mut t1 = claim(
            "dev-1",
            SlotMode::VirtualDisplay {
                package: "com.example.shop".into(),
            },
            "a1",
        );
        t1.tab_name = Some("shop".into());
        t1.keep_alive = true;
        t1.ttl_secs = Some(30);
        let l1 = match sched.request_lease(t1, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        let mut t2 = claim(
            "dev-2",
            SlotMode::VirtualDisplay {
                package: "com.example.shop".into(),
            },
            "a2",
        );
        t2.tab_name = Some("shop".into());
        let l2 = match sched.request_lease(t2, 1_000).unwrap() {
            ClaimOutcome::Granted(l) => l,
            other => panic!("expected Granted, got {other:?}"),
        };

        // list_tabs excludes untabbed lease and supports optional device filter.
        assert_eq!(sched.list_tabs(None, 2_000).len(), 2);
        let dev1_tabs = sched.list_tabs(Some("dev-1"), 2_000);
        assert_eq!(dev1_tabs.len(), 1);
        assert_eq!(dev1_tabs[0].lease_id, l1.lease_id);

        // lookup_tab with explicit device succeeds; without device errors as ambiguous.
        assert_eq!(
            sched.lookup_tab("shop", Some("dev-2"), 2_000).unwrap().lease_id,
            l2.lease_id
        );
        assert_eq!(
            sched.lookup_tab("shop", None, 2_000).unwrap_err().error_code(),
            "tab_name_ambiguous"
        );
        assert_eq!(
            sched
                .lookup_tab("missing", None, 2_000)
                .unwrap_err()
                .error_code(),
            "tab_not_found"
        );
        // Expired tab is not returned by lookup_tab or list_tabs.
        assert_eq!(
            sched
                .lookup_tab("shop", Some("dev-1"), 31_000)
                .unwrap_err()
                .error_code(),
            "tab_not_found"
        );
        assert!(sched.list_tabs(Some("dev-1"), 31_000).is_empty());

        // --ai formatters include tab=<name> when present.
        let lease_ai = format_lease_ai(&l1);
        assert!(lease_ai.contains("tab=shop"));
        assert!(lease_ai.contains("keep_alive=1"));
        let status_ai = format_broker_status_ai(&sched.status_snapshot(
            2_000,
            BrokerEndpointInfo {
                mode: "unix".into(),
                ..BrokerEndpointInfo::default()
            },
        ));
        assert!(status_ai.contains("tab=shop"));

        // Wire JSON backwards compatibility: legacy payloads omitting tab_name & keep_alive deserialize cleanly.
        let legacy_claim_json = r#"{"device_serial":"emu-5554","mode":{"kind":"exclusive_device"}}"#;
        let parsed_claim: ClaimRequest =
            serde_json::from_str(legacy_claim_json).expect("legacy ClaimRequest must deserialize");
        assert_eq!(parsed_claim.tab_name, None);
        assert!(!parsed_claim.keep_alive);

        let legacy_lease_json = r#"{
            "lease_id":"lease_old",
            "device_serial":"emu-5554",
            "mode":{"kind":"read_only_shared"},
            "agent_id":"a",
            "label":"l",
            "host":"localhost",
            "acquired_at_ms":1,
            "expires_at_ms":2,
            "last_heartbeat_ms":1,
            "ttl_secs":1
        }"#;
        let parsed_lease: ActiveLease =
            serde_json::from_str(legacy_lease_json).expect("legacy ActiveLease must deserialize");
        assert_eq!(parsed_lease.tab_name, None);
        assert!(!parsed_lease.keep_alive);
    }
}
