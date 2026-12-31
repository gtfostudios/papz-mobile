//! `papz-mobile-proto`: 3-tier LAN/port discovery (mDNS + fixed-port/stickybeak + paced single-host
//! Wireless ADB port probe) and mutual-auth companion pairing protocol (`pair-host` + reverse WS).
#![forbid(unsafe_code)]

pub mod companion;
pub mod discover;
pub mod pairing;
pub mod serve_apk;

pub use companion::{
    fetch_companion_hello, fetch_companion_status, pair_approver_with_companion,
    pair_with_companion, poll_companion_lease, request_and_wait_lease, request_companion_lease,
    resolve_companion_addr, send_signed_admin_command, AdminCommandResult, CompanionError,
    CompanionHelloInfo, CompanionPairResult, CompanionStatusInfo, LeaseRequestParams,
    LeaseRequestStatus,
};
pub use discover::{
    discover_devices, probe_single_host_adb_ports, DiscoverOptions, DiscoverReport,
    DiscoveredEndpoint, DiscoverySource, COMPANION_DEFAULT_PORT,
};
pub use pairing::{
    default_paired_store_path, generate_six_digit_code, run_pair_host_server, PairHostOptions,
    PairSessionInfo, PairedDeviceRecord, PairedDeviceStore, PairingError,
};
pub use serve_apk::{
    run_serve_apk_server, ServeApkInfo, ServeApkOptions, UpdateManifest, SERVE_APK_DEFAULT_PORT,
};
