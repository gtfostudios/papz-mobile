//! `papz-mobile-core` — Platform-agnostic mobile automation types, TOML v1.1 config,
//! LAN/package/read-only safety policies, cryptographic session leases, and standalone
//! zero-unsafe security/network/OS primitives.

#![forbid(unsafe_code)]

pub mod clearinghouse;
pub mod config;
pub mod driver;
pub mod fleet;
pub mod history;
pub mod inventory;
pub mod lease;
pub mod net;
pub mod os;
pub mod policy;
pub mod sec;
pub mod session_lease;
pub mod types;

pub use clearinghouse::{
    build_lan_cidr_set, classify_operation, default_broker_socket_path, default_broker_tls_dir,
    format_broker_status_ai, format_lease_ai, is_lan_peer_allowed, verify_broker_token,
    ActiveLease, BrokerEndpointInfo, BrokerRequest, BrokerResponse, BrokerStatusSnapshot,
    ClaimOutcome, ClaimRequest, ClearingHouseError, ClearingHouseScheduler, DeviceSlotStatus,
    PromotedLease, QueuePriority, QueuedTicket, ReapReason, ReapReport, ReapedLease,
    ReleasedLease, SchedulerConfig, SlotMode, TicketPollState, DEFAULT_LEASE_TTL_SECS,
    DEFAULT_LOCAL_HOST, DEFAULT_MAX_LEASE_TTL_SECS, DEFAULT_MAX_VIRTUAL_DISPLAYS,
    DEFAULT_STARVATION_THRESHOLD_MS, DEFAULT_WAIT_TIMEOUT_SECS,
};
pub use config::{
    default_farm_dir, default_farm_tls_cert_path, default_farm_tls_key_path,
    default_farm_token_path, AdbConfig, CaptureConfig, ClearingHouseConfig, ConfigError,
    FarmConfig, InventoryConfig, IosConfig, LoadedConfig, McpConfig, MobileConfig, NetworkConfig,
    PolicyConfig,
};
pub use history::{
    default_baselines_dir, default_data_dir, default_history_path, generate_run_id,
    normalize_baseline_name, BaselineMetadata, BaselineStore, HistoryError, RunHistoryEntry,
    RunHistoryStore,
};
pub use inventory::{default_inventory_path, slugify, DeviceInventory, InventoryDevice};
pub use driver::{
    CrashEntry, CrashKind, DeviceDriver, DeviceOrientation, DriverCapabilities, FileTransferExt,
    GfxStats, LaunchState, MemInfoMetrics, RemoteFileEntry, StartupMetrics, SystemHealth,
    SystemStateExt, TelemetryExt, TelemetrySummary, ThermalStatus, VideoCodec, VideoStreamConfig,
    VideoStreamExt, VirtualDisplayExt, VirtualDisplaySpec,
};
pub use fleet::{
    assign_broadcast, assign_shards_round_robin, default_fleet_lock_dir, fleet_lock_path,
    is_pid_alive, list_active_locks, now_unix_ms, reap_stale_locks, sanitize_device_serial,
    try_acquire_device_lock, DeviceFleetLock, DeviceLockRecord, FleetDeviceOutcome,
    FleetDeviceTarget, FleetError, FleetRunReport, FleetShardAssignment, DEFAULT_LOCK_TTL_SECS,
};
pub use lease::{DeviceLease, LeaseError, RecordingState};
pub use net::{normalize_ip, parse_ip, CidrSet, GcraLimiter, IpCidr};
pub use os::{run_cmd, CmdOutput, FileLock};
pub use policy::{PolicyError, PolicyGuard};
pub use sec::{
    atomic_write_file, ct_eq_str, ensure_confined_output_path, random_bytes_32,
    random_token_b64url, redact_secrets, scrub_untrusted_text, sha256_hex,
};
pub use session_lease::{
    default_lease_store_path, default_local_approver_key_path, now_unix_secs, parse_duration_secs,
    verify_ecdsa_p256_spki, AdminCommandClaims, LeaseAuthLevel, LeaseScope, LocalApproverKey,
    SessionLeaseClaims, SessionLeaseError, SessionLeaseStore, SignedAdminCommand,
    SignedSessionLease, TrustedApprover,
};
pub use types::{
    CoordScaleHint, CoordUnit, CropRegion, DeviceDetails, DeviceInfo, DeviceState, MobileKey,
    Platform, Rect, SwipeDirection, Transport, UiNode, UiSnapshot,
};
