//! `papz-mobile-proto`: 3-tier LAN/port discovery (mDNS + fixed-port/stickybeak + paced single-host
//! Wireless ADB port probe), mutual-auth companion pairing protocol (`pair-host` + reverse WS),
//! Clearing House broker transport (local Unix socket + opt-in pinned LAN TLS), and LAN Device
//! Farm pinned-TLS RPC transport (`farm`).
#![forbid(unsafe_code)]

pub mod clearinghouse;
pub mod companion;
pub mod discover;
pub mod farm;
pub mod pairing;
pub mod serve_apk;

pub use clearinghouse::{
    ensure_local_broker_running, heartbeat_interval_secs, load_or_generate_broker_tls,
    load_or_generate_broker_token, parse_broker_endpoint, run_broker_server, start_broker_server,
    BrokerEndpoint, BrokerError, BrokerHandle, BrokerPong, BrokerServerOptions, BrokerTlsIdentity,
    ClearingHouseClient, ClearingHouseLeaseGuard, ReapDisplayHook,
    DEFAULT_BROKER_CONNECT_TIMEOUT_MS, DEFAULT_REAP_INTERVAL_MS, DEFAULT_WAIT_CHUNK_MS,
    MAX_WIRE_LINE_BYTES,
};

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
pub use farm::{
    build_farm_mdns_response, parse_farm_endpoint, read_farm_frame, run_farm_server,
    start_farm_server, write_farm_frame, FarmAuthRequest, FarmAuthResponse, FarmBackend,
    FarmEndpoint, FarmError, FarmFuture, FarmLeaseGrant, FarmLeaseManager, FarmLeaseRecord,
    FarmPong, FarmRequest, FarmResponse, FarmServerHandle, FarmServerOptions, RemoteDevice,
    RemoteDeviceEntry, RemoteFarmClient, DEFAULT_FARM_CONNECT_TIMEOUT_MS,
    DEFAULT_FARM_LEASE_TTL_SECS, DEFAULT_FARM_RPC_TIMEOUT_MS, FARM_DEFAULT_PORT,
    FARM_MDNS_SERVICE, FARM_PROTOCOL_VERSION, MAX_FARM_FRAME_BYTES,
};
pub use pairing::{
    default_paired_store_path, generate_six_digit_code, run_pair_host_server, PairHostOptions,
    PairSessionInfo, PairedDeviceRecord, PairedDeviceStore, PairingError,
};
pub use serve_apk::{
    run_serve_apk_server, ServeApkInfo, ServeApkOptions, UpdateManifest, SERVE_APK_DEFAULT_PORT,
};
