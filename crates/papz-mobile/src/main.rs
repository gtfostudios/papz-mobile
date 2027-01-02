//! `papz-mobile` — Native Rust mobile automation MCP server & three-mode QA CLI
//! (Human / `--json` / `--ai` per `AGENT_CLI_OUTPUT_STANDARD`).

#![forbid(unsafe_code)]

mod broker;
mod farm;
mod mcp;
mod session;
mod suite;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcp::{run_stdio_server, McpCapabilities, McpMode};
use papz_mobile_adb::{
    audit_artifact, parse_encoders_response, AdbClient, ApkAuditReport, ArtifactKind,
    AuditSeverity, AudioUsage, DetailedCrashEntry, HardwareEncoderInfo, HwProbeReport, InputMode,
    UhidKind,
};
use papz_mobile_core::clearinghouse::validate_tab_name;
use papz_mobile_core::{
    default_fleet_lock_dir, default_lease_store_path, default_local_approver_key_path,
    format_broker_status_ai, format_lease_ai, list_active_locks, now_unix_ms, now_unix_secs,
    parse_duration_secs, reap_stale_locks, redact_secrets, scrub_untrusted_text,
    AdminCommandClaims, BaselineStore, BrokerEndpointInfo, BrokerStatusSnapshot, CidrSet,
    ClaimRequest, CropRegion, DeviceState, LeaseScope, LocalApproverKey, MobileConfig, Platform,
    QueuePriority, RunHistoryEntry, RunHistoryStore, SchedulerConfig, SessionLeaseStore, SlotMode,
    SwipeDirection, VideoCodec, VideoStreamConfig, DEFAULT_LOCAL_HOST, DEFAULT_LOCK_TTL_SECS,
};
use papz_mobile_emu::EmulatorSensor;
use papz_mobile_ios::{
    ddi_cache_dir, discover_ios_devices,
    host::{
        ddi::{locate_personalized_ddi_assets, mount_personalized_ddi_usb, rsd_has_testmanagerd},
        host_stack_enabled,
        installer::{list_installed_apps, AppFilter, InstalledAppInfo},
        list_usbmuxd_devices,
        native_dvt::{capture_dvt_screenshot_usb, is_png_signature},
        parse_usbmuxd_target,
        tunnel::discover_rsd_over_usb,
        xctest_host::{is_valid_bundle_id, launch_xctest_runner, XctestLaunchOptions},
        HostConnectionKind, HostProviderConfig,
    },
    simctl as ios_simctl, start_webinspector_cdp_bridge_usb, DdiTrain, IosTarget,
    IosVoiceSttRequest, IosVoiceTtsRequest, PapzIosRunnerClient, PrivacyAction,
    ProvisioningHealth, SimAppearance, WebInspectorTarget, DEFAULT_RUNNER_PORT,
    WEBINSPECTOR_ENABLE_HINT,
};
use papz_mobile_media::{
    inspect_lmirec, run_watch_server_with_config, serve_watch_backend, start_watch_server,
    DeviceDriverWatchBackend, Pmv1Packet, WatchHandle, WatchOptions, WatchServerConfig,
    WatchVideoMode,
};
use papz_mobile_proto::{
    default_paired_store_path, discover_devices, fetch_companion_status,
    pair_approver_with_companion, pair_with_companion, request_and_wait_lease,
    request_companion_lease, run_pair_host_server, send_signed_admin_command, start_broker_server,
    start_farm_server, BrokerEndpoint, ClearingHouseClient, ClearingHouseLeaseGuard,
    DiscoverOptions, LeaseRequestParams, PairHostOptions, PairedDeviceStore, RemoteFarmClient,
    COMPANION_DEFAULT_PORT,
};
use papz_mobile_ui::{format_snapshot, UiSelector};
use serde_json::json;
use session::{
    empty_devices_hint, empty_devices_hints, inspect_ios_ddi_status, inspect_ios_device_info,
    inspect_ios_webviews, inspect_managed_ios_runners, ios_runner_log_path, ios_runner_state_path,
    parse_ios_runner_client, parse_virtual_display_spec, read_ios_runner_state,
    read_live_ios_runner_state, remove_ios_runner_state, run_fleet_suites, run_ios_sign_check,
    save_output_bytes, stop_managed_ios_runners, terminate_managed_pid, ActiveDriver,
    AudioCaptureRequest, AudioRouteKind, DeviceSimulateAction, FleetRunMode, FleetRunOptions,
    IosDoctorReport, IosRunnerState, IosRunnerStateGuard, MobileSession, VoiceSpeakRequest,
    WebviewsReport, PAPZ_FLUTTER_URI_ENV, PAPZ_MOBILE_IOS_AUTO_START_ENV,
};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Human,
    Json,
    Ai,
}

#[derive(Debug, Parser)]
#[command(
    name = "papz-mobile",
    version,
    about = "Rust mobile automation MCP server and QA CLI for Android (USB/Wireless/Emulator) and iOS (Simulator/USB) dev devices"
)]
struct Cli {
    /// Explicit TOML v1.1 config file path
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Target device serial (USB serial, Wireless IP:port, iOS UDID, or emulator-5554)
    #[arg(long, short = 's', global = true)]
    serial: Option<String>,

    /// Explicit `PapzIosRunner` endpoint (`127.0.0.1:8468`, `<desktop-ip>:8468`, or `usb:<id>[:<port>]`)
    #[arg(long, global = true, env = "PAPZ_IOS_RUNNER_ADDR")]
    ios_runner: Option<String>,

    /// Target an existing Android display ID (e.g. a virtual display ID created via `vdisplay create`)
    #[arg(long, alias = "display", global = true)]
    display_id: Option<u32>,

    /// Provision an ephemeral focus-isolated virtual display (WxH@DPI or WxH) for this command and destroy it on exit
    #[arg(long, global = true, env = "PAPZ_VIRTUAL_DISPLAY")]
    virtual_display: Option<String>,

    /// Enforce read-only inspection mode (blocks all taps, typing, installs, and launches)
    #[arg(long, global = true)]
    read_only: bool,

    /// Disable automatic display wakeup (`KEYCODE_WAKEUP`) before visual/interactive commands
    #[arg(long, global = true, env = "PAPZ_MOBILE_NO_AUTO_WAKE")]
    no_auto_wake: bool,

    /// Require a cryptographically signed Approver Session Lease before mutating actions
    #[arg(long, global = true)]
    require_lease: bool,

    /// Require biometric/device-credential strength on Session Leases (rejects dev_unlocked)
    #[arg(long, global = true)]
    require_biometric_lease: bool,

    /// Reuse an existing sticky Clearing House lease ID (heartbeats without claiming or releasing)
    #[arg(long, global = true, env = "PAPZ_MOBILE_LEASE", conflicts_with = "tab")]
    lease: Option<String>,

    /// Target a warm named Clearing House VirtualDisplay tab (heartbeats & binds its display without creating/destroying it)
    #[arg(long, global = true, env = "PAPZ_MOBILE_TAB", conflicts_with = "lease")]
    tab: Option<String>,

    /// Bypass the Clearing House broker for this invocation
    #[arg(long, global = true, env = "PAPZ_MOBILE_NO_BROKER")]
    no_broker: bool,

    /// Override Clearing House broker endpoint (`unix:///path`, `/path.sock`, or `tls://host:port`)
    #[arg(long, global = true, env = "PAPZ_MOBILE_BROKER")]
    broker: Option<String>,

    /// Bearer token for a `tls://` LAN Clearing House broker
    #[arg(long, global = true, env = "PAPZ_MOBILE_BROKER_TOKEN")]
    broker_token: Option<String>,

    /// Pinned SHA-256 certificate fingerprint for a `tls://` LAN Clearing House broker
    #[arg(long, global = true, env = "PAPZ_MOBILE_BROKER_PIN")]
    broker_pin: Option<String>,

    /// Logical agent identifier recorded on Clearing House leases and queue tickets
    #[arg(long, global = true, env = "PAPZ_MOBILE_AGENT")]
    agent: Option<String>,

    /// Clearing House queue priority (`high`, `normal`, or `low`)
    #[arg(
        long,
        global = true,
        default_value = "normal",
        value_parser = broker::parse_queue_priority
    )]
    priority: QueuePriority,

    /// Force an `ExclusiveDevice` Clearing House slot instead of virtual display sharing
    #[arg(long, global = true)]
    exclusive: bool,

    /// Target Android package hint for Clearing House virtual display slot isolation
    #[arg(long, global = true)]
    ch_package: Option<String>,

    /// Remote LAN Device Farm endpoint (`tls://host[:port]` or `farm://host[:port]`)
    #[arg(long, global = true, env = "PAPZ_MOBILE_REMOTE")]
    remote: Option<String>,

    /// Bearer token for authenticating to a remote LAN Device Farm (`--remote`)
    #[arg(long, global = true, env = "PAPZ_MOBILE_REMOTE_TOKEN")]
    remote_token: Option<String>,

    /// Pinned SHA-256 TLS certificate fingerprint for a remote LAN Device Farm (`--remote`)
    #[arg(long, global = true, env = "PAPZ_MOBILE_REMOTE_PIN")]
    remote_pin: Option<String>,

    /// Machine-readable JSON output
    #[arg(long, global = true, conflicts_with = "ai")]
    json: bool,

    /// Token-lean Agent CLI output (AGENT_CLI_OUTPUT_STANDARD)
    #[arg(long, global = true, conflicts_with = "json")]
    ai: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the stdio JSON-RPC 2.0 MCP server
    Mcp {
        /// MCP tool profile: "standard" (modular --caps) or "code" (2-tool batch mode)
        #[arg(long)]
        mode: Option<String>,
        /// Comma-separated MCP capability groups for standard mode (core,device,flutter,webview,media,perf,all)
        #[arg(long, default_value = "core")]
        caps: String,
    },
    /// Verify ADB daemon connectivity, active config, and attached dev devices (pass `--hw-report` for hardware/SoC/Android 18 diagnostics)
    Doctor {
        /// Probe attached Android/iOS hardware encoders, /dev/uhid, OLED power, Android 18 hooks, and emit a privacy-safe COMPATIBILITY.md row
        #[arg(long)]
        hw_report: bool,
    },
    /// List connected Android (USB, Wireless ADB, Emulator) and iOS (Simulator, USB) devices
    Devices,
    /// Manage `adb reverse` TCP dev-server tunnels (`device 127.0.0.1:<port> -> host 127.0.0.1:<local>`)
    Tunnel {
        /// Remote port on the Android device to expose (and default host port unless --local is set)
        port: Option<u16>,
        /// Local host TCP port to forward to (defaults to the same port as `port`)
        #[arg(long)]
        local: Option<u16>,
        /// List all active `adb reverse` tunnels on the target device
        #[arg(long, conflicts_with_all = ["remove", "remove_all"])]
        list: bool,
        /// Remove one active `adb reverse` tunnel by remote device port
        #[arg(long, conflicts_with_all = ["list", "remove_all"])]
        remove: Option<u16>,
        /// Remove all active `adb reverse` tunnels on the target device
        #[arg(long, conflicts_with_all = ["list", "remove"])]
        remove_all: bool,
    },
    /// Auto-discover LAN phones & ports (mDNS + fixed-port 8466/5555 + stickybeak + opt-in --probe-adb)
    Discover {
        /// Optional explicit IPv4 /24 subnet CIDR to sweep (e.g. 192.168.1.0/24)
        #[arg(long)]
        subnet: Option<String>,
        /// Optional single private LAN IP or hostname to probe for randomized Wireless ADB ports
        #[arg(long)]
        probe_adb: Option<String>,
        /// Lower bound for --probe-adb port scan
        #[arg(long, default_value_t = 30_000)]
        port_min: u16,
        /// Upper bound for --probe-adb port scan
        #[arg(long, default_value_t = 49_151)]
        port_max: u16,
        /// Automatically run `adb connect` on discovered Wireless ADB endpoints
        #[arg(long)]
        connect: bool,
        /// Skip mDNS wait
        #[arg(long)]
        skip_mdns: bool,
        /// Skip optional stickybeak LAN inventory lookup
        #[arg(long)]
        skip_stickybeak: bool,
        /// Max rows displayed in --ai mode (emits `> omitted=N` if clipped)
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Pair with the Android Companion App (Host -> Phone :8466, works across WSL2 NAT & firewalls)
    PairApp {
        /// 6-digit pairing code displayed in the Papz Mobile Android app
        code: String,
        /// Optional phone LAN IP or hostname (auto-discovered via mDNS/:8466 sweep if omitted)
        #[arg(long)]
        host: Option<String>,
        /// Phone Companion App TCP port (default 8466)
        #[arg(long, default_value_t = COMPANION_DEFAULT_PORT)]
        port: u16,
        /// Optional IPv4 /24 subnet to sweep when --host is omitted (useful in WSL2 NAT)
        #[arg(long)]
        subnet: Option<String>,
        /// Skip automatic `adb connect` when the phone reports its Wireless ADB port
        #[arg(long)]
        no_connect: bool,
    },
    /// Query paired Companion App(s) via :8466/api/status and optionally auto-connect Wireless ADB
    CompanionStatus {
        /// Optional device_id, name, or IP filter (queries all Host->Phone paired devices if omitted)
        #[arg(long)]
        device: Option<String>,
        /// Automatically run `adb connect` using each phone's live NsdManager Wireless ADB port
        #[arg(long)]
        connect: bool,
    },
    /// Start LAN-locked host pairing server (Reverse/Relay mode: Phone -> Host :8465)
    PairHost {
        /// Listen bind address (default 0.0.0.0:8465)
        #[arg(long, default_value = "0.0.0.0:8465")]
        bind: String,
        /// Explicit LAN IP to advertise in the pairing URI (auto-detected if omitted)
        #[arg(long)]
        advertise_ip: Option<String>,
        /// Pairing code TTL in seconds (default 300)
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        /// Exit cleanly once a single device finishes pairing
        #[arg(long)]
        once: bool,
    },
    /// List or revoke paired mobile companion devices
    PairedDevices {
        /// Revoke a paired device by device_id
        #[arg(long)]
        revoke: Option<String>,
        /// Max rows displayed in --ai mode
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Request a time-boxed & package-scoped Session Lease (approved via Controller phone fingerprint or Dev Target)
    RequestLease {
        /// Optional device_id, name, or IP filter (defaults to the first paired Companion device)
        #[arg(long)]
        device: Option<String>,
        /// Capability scope: read_only, control, install, or admin
        #[arg(long, default_value = "control")]
        scope: String,
        /// Lease duration (e.g. 15m, 30m, 2h, 900s)
        #[arg(long, default_value = "30m")]
        ttl: String,
        /// Optional comma-separated package patterns (e.g. com.gtfostudios.*)
        #[arg(long)]
        packages: Option<String>,
        /// Human-readable reason displayed on the Approver prompt
        #[arg(long, default_value = "AI development & QA session")]
        reason: String,
        /// Poll and wait until approved, denied, or timed out (verifies signature & saves lease)
        #[arg(long)]
        wait: bool,
        /// Max wait timeout in seconds when --wait is set
        #[arg(long, default_value_t = 120)]
        timeout_s: u64,
    },
    /// Inspect or revoke active verified Approver-signed Session Leases
    Leases {
        /// Revoke a single local lease by lease_id
        #[arg(long)]
        revoke: Option<String>,
        /// Clear all locally stored Session Leases
        #[arg(long)]
        clear: bool,
    },
    /// Enroll this workstation's local ECDSA P-256 Approver key on a Dev Target (solo/CI admin fallback)
    PairApprover {
        /// 6-digit pairing code displayed in the Papz Mobile Dev Target app
        code: String,
        /// Dev Target LAN IP or hostname
        #[arg(long)]
        host: String,
        /// Dev Target Companion App port (default 8466)
        #[arg(long, default_value_t = COMPANION_DEFAULT_PORT)]
        port: u16,
        /// Display name for this Approver key
        #[arg(long)]
        name: Option<String>,
    },
    /// Send a cryptographically signed remote Admin command (pause, resume, add_cidr, remove_cidr, revoke_host, set_require_lease)
    RemoteAdmin {
        /// Action: pause, resume, add_cidr, remove_cidr, revoke_host, set_require_lease
        action: String,
        /// Optional action argument (e.g. CIDR, host_id, or true/false)
        arg: Option<String>,
        /// Optional device_id, name, or IP filter
        #[arg(long)]
        device: Option<String>,
    },
    /// Connect to a Wireless ADB dev phone (LAN CIDRs only)
    Connect {
        /// Target LAN host:port (e.g. 192.168.1.50:41889)
        address: String,
    },
    /// Disconnect a Wireless ADB dev phone
    Disconnect {
        /// Target host:port
        address: String,
    },
    /// Pair an Android 11+ Wireless Debugging phone (LAN CIDRs only)
    Pair {
        /// Pairing host:port displayed on the phone
        address: String,
        /// 6-digit pairing code
        code: String,
    },
    /// Inspect model, Android OS version, screen size, DPI, and foreground app
    Info,
    /// Capture a compact ref-addressed semantic accessibility snapshot
    Snap {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        max_chars: Option<usize>,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Capture a downscaled WebP/PNG screenshot (optionally cropped by --ref or --clip x,y,w,h)
    Shot {
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Optional snapshot ref (e.g. `e11`) to crop screenshot to its bounds
        #[arg(long = "ref")]
        ref_id: Option<String>,
        /// Optional pixel crop region in `x,y,w,h` format
        #[arg(long)]
        clip: Option<String>,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        quality: Option<u8>,
        #[arg(long)]
        max_dimension: Option<u32>,
        #[arg(long)]
        settle: bool,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Capture a Set-of-Mark [1]..[N] annotated screenshot
    Annotate {
        #[arg(long, short = 'o')]
        out: PathBuf,
        #[arg(long)]
        format: Option<String>,
        #[arg(long)]
        max_dimension: Option<u32>,
        #[arg(long, default_value_t = 40)]
        max_marks: usize,
    },
    /// Tap by semantic ref (`tap e11`), Compose `--test-tag`, OR raw pixel coordinates (`tap 540 1077`)
    Tap {
        /// Snapshot ref (e.g. `e11`) or raw X pixel coordinate (omit when using `--test-tag`)
        target: Option<String>,
        /// Optional Y pixel coordinate (required when `target` is an X coordinate)
        y: Option<i32>,
        /// Jetpack Compose `Modifier.testTag(...)` exposed via `testTagsAsResourceId = true`
        #[arg(long)]
        test_tag: Option<String>,
        #[arg(long)]
        long_press_ms: Option<u32>,
        /// Input injection mode: `auto` (SDK with automatic /dev/uhid fallback), `sdk`, or `uhid`
        #[arg(long, default_value = "auto")]
        input_mode: String,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Type text into the focused field (optionally tapping `--ref e19` or `--test-tag` and/or `--clear` first)
    Type {
        text: String,
        /// Optional snapshot ref (e.g. `e19`) to tap before typing
        #[arg(long = "ref")]
        ref_id: Option<String>,
        /// Optional Jetpack Compose `Modifier.testTag(...)` to tap before typing
        #[arg(long)]
        test_tag: Option<String>,
        /// Clear existing text in the focused field before typing
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        submit: bool,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Double-tap by semantic ref (`double-tap e11`), Compose `--test-tag`, OR raw pixel coordinates (`double-tap 540 1077`)
    DoubleTap {
        /// Snapshot ref (e.g. `e11`) or raw X pixel coordinate (omit when using `--test-tag`)
        target: Option<String>,
        /// Optional Y pixel coordinate (required when `target` is an X coordinate)
        y: Option<i32>,
        /// Jetpack Compose `Modifier.testTag(...)` exposed via `testTagsAsResourceId = true`
        #[arg(long)]
        test_tag: Option<String>,
    },
    /// Long-press drag between two refs (`drag e1 e5`) OR pixel coordinates (`drag x1 y1 x2 y2`)
    Drag {
        /// Start ref (e.g. `e1`) or start X pixel coordinate
        from: String,
        /// End ref (e.g. `e5`) or start Y pixel coordinate
        to: String,
        /// End X pixel coordinate (required for 4-coordinate pixel drag)
        x2: Option<i32>,
        /// End Y pixel coordinate (required for 4-coordinate pixel drag)
        y2: Option<i32>,
        #[arg(long, default_value_t = 400)]
        duration_ms: u32,
    },
    /// 2-finger pinch/zoom centered on `--ref`, `--cx/--cy`, or screen center
    Pinch {
        /// Optional snapshot ref to center the pinch gesture on
        #[arg(long = "ref")]
        ref_id: Option<String>,
        #[arg(long)]
        cx: Option<i32>,
        #[arg(long)]
        cy: Option<i32>,
        #[arg(long, default_value_t = 120)]
        start_dist: u32,
        #[arg(long, default_value_t = 360)]
        end_dist: u32,
        #[arg(long, default_value_t = 300)]
        duration_ms: u32,
    },
    /// Scroll until a semantic UI selector matches, with momentum bounds re-stabilization
    ScrollTo {
        #[arg(long)]
        text: Option<String>,
        #[arg(long)]
        resource_id: Option<String>,
        /// Jetpack Compose `Modifier.testTag(...)` exposed via `testTagsAsResourceId = true`
        #[arg(long)]
        test_tag: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        regex: Option<String>,
        #[arg(long, default_value_t = 0)]
        index: usize,
        #[arg(long, default_value = "up")]
        direction: String,
        #[arg(long, default_value_t = 6)]
        max_scrolls: usize,
        #[arg(long, default_value_t = 300)]
        duration_ms: u32,
    },
    /// Cleanly dismiss the on-screen soft keyboard if currently visible
    HideKeyboard,
    /// Read or write the device clipboard via `papz-helper.dex`
    Clipboard {
        #[command(subcommand)]
        action: ClipboardAction,
    },
    /// Push a local file to the device over pure-Rust ADB sync
    Push {
        local: PathBuf,
        remote: String,
        /// Trigger Android MediaScanner on the pushed remote file
        #[arg(long)]
        media_scan: bool,
    },
    /// Pull a remote file from the device over pure-Rust ADB sync
    Pull {
        remote: String,
        local: PathBuf,
    },
    /// Clear app data and cache for a package (`pm clear`)
    AppClear { package: String },
    /// List installed Android packages (`pm list packages`)
    Packages {
        /// List only third-party installed packages (`-3`)
        #[arg(long)]
        third_party: bool,
        /// Max rows shown in --ai mode
        #[arg(long, default_value_t = 50)]
        top: usize,
    },
    /// Uninstall an Android package (`pm uninstall`)
    Uninstall { package: String },
    /// Grant or revoke a runtime Android permission for a package
    Permission {
        #[command(subcommand)]
        action: PermissionAction,
    },
    /// Set device screen orientation (portrait|landscape|reverse-portrait|reverse-landscape|auto)
    Orientation { mode: String },
    /// Enable or disable Android SystemUI Demo Mode (on|off)
    DemoMode { state: String },
    /// Enable or disable Android global animation scales (on|off)
    Animations { state: String },
    /// Read secret-redacted active device notifications
    Notifications {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, default_value_t = 20)]
        top: usize,
    },
    /// Inject a mock GPS fix (`location <lat> <lon>`) or play a GPX/KML route (`location play-gpx <path>`)
    Location {
        #[command(subcommand)]
        action: Option<LocationAction>,
        #[arg(allow_hyphen_values = true)]
        lat: Option<f64>,
        #[arg(allow_hyphen_values = true)]
        lon: Option<f64>,
    },
    /// Two-way voice injection, playback audio capture, and local TTS/STT provider discovery
    Voice {
        #[command(subcommand)]
        action: VoiceAction,
    },
    /// Camera frame injection (Flutter `ext.papz.camera.inject` or emulator `v4l2loopback` hint)
    Camera {
        #[command(subcommand)]
        action: CameraAction,
    },
    /// Simulate emulator/device hardware events (`fingerprint`, `sensor`, `shake`, `posture`, `battery`)
    Simulate {
        #[command(subcommand)]
        action: SimulateAction,
    },
    /// Accessibility sweeps including TalkBack announcement + audio verification
    A11y {
        #[command(subcommand)]
        action: A11yAction,
    },
    /// Set per-app locale tag (Android 13+ `cmd locale set-app-locales`)
    Locale {
        package: String,
        tag: String,
    },
    /// Poll UI snapshots until a node matching `query` or Compose `--test-tag` appears (returns matched ref & coords)
    WaitFor {
        /// Case-insensitive substring on label/id or exact ref (e.g. "Listening on"; omit when using `--test-tag`)
        query: Option<String>,
        /// Jetpack Compose `Modifier.testTag(...)` exposed via `testTagsAsResourceId = true`
        #[arg(long)]
        test_tag: Option<String>,
        /// Timeout in milliseconds (default 10000)
        #[arg(long, default_value_t = 10_000)]
        timeout_ms: u64,
        /// Poll interval in milliseconds (default 350)
        #[arg(long, default_value_t = 350)]
        poll_ms: u64,
    },
    /// Assert that `text` is present (or --absent) on the live screen
    AssertText {
        text: String,
        /// Assert the text is NOT present on screen
        #[arg(long)]
        absent: bool,
    },
    /// Assert UI/accessibility audit passes within error/warning ceilings
    AssertAudit {
        #[arg(long, default_value_t = 0)]
        max_errors: usize,
        #[arg(long)]
        max_warnings: Option<usize>,
        /// Also run WCAG 2.1 pixel contrast checks against a live screenshot
        #[arg(long)]
        wcag: bool,
        /// Promote density and blank-media placeholder audit warnings to errors
        #[arg(long)]
        strict_density: bool,
    },
    /// Execute a JSON array of mobile steps in a single CLI invocation (or @steps.json)
    Batch {
        /// JSON array of step objects, or @path/to/steps.json
        steps: String,
        /// Continue executing remaining steps after a failure
        #[arg(long)]
        continue_on_error: bool,
        /// Record the batch run to an H.264 `.mp4` file (always stopped & pulled even on step failure)
        #[arg(long)]
        record_video: Option<PathBuf>,
        /// Video bitrate in bps when `--record-video` is set (default 4000000)
        #[arg(long, default_value_t = 4_000_000)]
        record_bitrate: u32,
        /// Optional WxH resolution cap when `--record-video` is set (e.g. 720x1600)
        #[arg(long)]
        record_size: Option<String>,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Run a declarative TOML v1.1 / v2 AI test suite file
    Test {
        /// Path to a TOML test suite file
        file: PathBuf,
        /// Additional TOML test suite files (run concurrently with `--parallel-tabs` or sequentially)
        #[arg(value_name = "EXTRA_SUITE")]
        extra_files: Vec<PathBuf>,
        /// Run multiple test suites concurrently on isolated per-package VirtualDisplay tabs via Tokio JoinSet
        #[arg(long)]
        parallel_tabs: bool,
        /// Continue executing remaining steps after a failure
        #[arg(long)]
        continue_on_error: bool,
        /// Optional path to write a redacted `.papztrace` bundle (H.264 replay + screenshot + UI tree + crashes) on failure
        #[arg(long)]
        trace_out: Option<PathBuf>,
        /// Record the test suite run to an H.264 `.mp4` file (always stopped & pulled even on failure)
        #[arg(long)]
        record_video: Option<PathBuf>,
        /// Video bitrate in bps when `--record-video` is set (default 4000000)
        #[arg(long, default_value_t = 4_000_000)]
        record_bitrate: u32,
        /// Optional WxH resolution cap when `--record-video` is set (e.g. 720x1600)
        #[arg(long)]
        record_size: Option<String>,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Swipe by direction (up|down|left|right)
    Swipe {
        direction: String,
        #[arg(long, default_value_t = 300)]
        duration_ms: u32,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Send a hardware/navigation key (back, home, recents, enter, del, power)
    Key {
        key: String,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Launch a package or deep-link URI
    Launch {
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        activity: Option<String>,
        #[arg(long)]
        uri: Option<String>,
    },
    /// Force-stop a package
    Stop { package: String },
    /// Push and install a local .apk via pure-Rust ADB sync
    Install {
        apk: PathBuf,
        #[arg(long)]
        grant_permissions: bool,
    },
    /// Read recent secret-redacted logcat lines
    Logcat {
        #[arg(long, default_value_t = 80)]
        lines: usize,
        #[arg(long)]
        package: Option<String>,
        #[arg(long)]
        level: Option<String>,
    },
    /// Audit screen for <48dp touch targets, unlabeled controls, clipped bounds, overlaps, density/blank-media issues, and optional WCAG 2.1 contrast
    Audit {
        /// Max findings shown in --ai mode (emits `> omitted=N` receipt if clipped)
        #[arg(long, default_value_t = 15)]
        top: usize,
        /// Capture screenshot and run WCAG 2.1 pixel-level contrast auditing
        #[arg(long)]
        wcag: bool,
        /// Promote density and blank-media placeholder audit warnings to errors
        #[arg(long)]
        strict_density: bool,
        /// Target Android package for Clearing House virtual display slot isolation
        #[arg(long)]
        package: Option<String>,
    },
    /// Compare live screen against a baseline PNG using 8x8 SSIM heatmaps and optional 3-up diff strips
    VisualRegression {
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        update_baseline: bool,
        #[arg(long)]
        heatmap: Option<PathBuf>,
        /// Optional output path for a 3-up Baseline | Current | Heatmap PNG strip
        #[arg(long)]
        diff_strip: Option<PathBuf>,
        /// Optional output path for a standalone zero-CDN HTML visual diff report
        #[arg(long)]
        html_out: Option<PathBuf>,
        #[arg(long, default_value_t = 0.98)]
        min_ssim: f64,
    },
    /// Performance profiling: frame jank (`gfxinfo`), app startup latency (`am start -W`), and memory (`meminfo`)
    Perf {
        #[command(subcommand)]
        action: PerfAction,
    },
    /// Collect recent secret-redacted app crashes, ANRs, native JNI tombstones, and Rust panics
    Crashes {
        /// Optional Android package filter
        #[arg(long)]
        package: Option<String>,
        /// Maximum crash entries to collect (default 10)
        #[arg(long, default_value_t = 10)]
        limit: usize,
        /// Max rows shown in --ai mode
        #[arg(long, default_value_t = 10)]
        top: usize,
    },
    /// Offline Android 15/16/17 16 KB page-size ELF & ZIP alignment audit for local `.apk`, `.aab`, or `.so` files
    ApkAudit {
        /// Local path to an `.apk`, `.aab`, or standalone `.so` artifact
        path: PathBuf,
        /// Max rows shown per section in `--ai` mode
        #[arg(long, default_value_t = 30)]
        top: usize,
    },
    /// Inspect device battery, charging, and thermal throttling health
    Health,
    /// Toggle Wi-Fi, mobile data, or airplane mode (Wireless ADB safety guard blocks self-disconnect unless --force)
    Network {
        /// Set Wi-Fi state (on|off)
        #[arg(long)]
        wifi: Option<String>,
        /// Set mobile data state (on|off)
        #[arg(long)]
        data: Option<String>,
        /// Set airplane mode state (on|off)
        #[arg(long)]
        airplane: Option<String>,
        /// Override Wireless ADB self-disconnect protection
        #[arg(long)]
        force: bool,
    },
    /// Request or resolve a cross-process human takeover (coordinated with `papz-mobile watch` banner)
    Takeover {
        #[command(subcommand)]
        action: TakeoverAction,
    },
    /// List debuggable WebViews (Android DevTools sockets or iOS WebKit Web Inspector targets)
    Webviews,
    /// Forward an Android WebView DevTools socket to a local TCP port for papz CDP inspection
    WebviewForward {
        #[arg(long)]
        socket: Option<String>,
        #[arg(long, default_value_t = 0)]
        local_port: u16,
    },
    /// Inspect a running Flutter app's live Widget tree via Dart VM Service (Android ADB or iOS)
    FlutterTree {
        #[arg(long, env = PAPZ_FLUTTER_URI_ENV)]
        ws_uri: Option<String>,
        #[arg(long, default_value_t = 16)]
        max_depth: u16,
        #[arg(long, default_value_t = 150)]
        max_nodes: usize,
    },
    /// Trigger Flutter Hot Reload (or --restart reassemble) via Dart VM Service (Android ADB or iOS)
    FlutterReload {
        #[arg(long, env = PAPZ_FLUTTER_URI_ENV)]
        ws_uri: Option<String>,
        #[arg(long)]
        restart: bool,
        #[arg(long)]
        force: bool,
    },
    /// Record hardware-encoded H.264 .mp4 screen video (one-shot `-d <secs> -o <out.mp4>` or non-blocking `start` / `stop`)
    RecordVideo {
        #[command(subcommand)]
        action: Option<RecordVideoAction>,
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        #[arg(long, short = 'd', default_value_t = 8)]
        duration: u32,
        #[arg(long, default_value_t = 4_000_000)]
        bitrate: u32,
        #[arg(long)]
        size: Option<String>,
    },
    /// Manage focus-isolated Android virtual displays (`create`, `resize`, `destroy`, `list`)
    Vdisplay {
        #[command(subcommand)]
        action: VdisplayAction,
    },
    /// Toggle physical OLED/LCD panel power (`off` keeps streaming active with crash-proof restore)
    ScreenPower {
        /// Target display panel power state: `off` or `on`
        state: String,
    },
    /// Reset Android display idle sleep timer without injecting synthetic touch or key events
    KeepActive {
        /// Optional Android display ID (defaults to Display 0)
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Kernel `/dev/uhid` virtual USB HID input control (`probe`, `tap`, `key`, `leds`)
    Uhid {
        #[command(subcommand)]
        action: UhidAction,
    },
    /// Pure-Rust USB-to-Wi-Fi ADB auto-handoff (enables `tcpip:<port>`, resolves `wlan0` IPv4, and connects)
    Tcpip {
        /// TCP port for `adbd` to listen on (default: 5555)
        #[arg(long, default_value_t = 5555)]
        port: u16,
    },
    /// Capture a hardware MediaCodec H.264 instant replay (`.mp4` or `--trace` `.papztrace` bundle)
    Replay {
        /// Capture duration in seconds (default 5)
        #[arg(long, default_value_t = 5)]
        duration_secs: u64,
        /// Maximum encoded video width in pixels (default 720)
        #[arg(long, default_value_t = 720)]
        max_width: u32,
        /// Target encoder frame rate (default 30)
        #[arg(long, default_value_t = 30)]
        fps: u32,
        /// Output file path (defaults to `replay.mp4` or `replay.papztrace` when `--trace` is set)
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
        /// Write a redacted `.papztrace` bundle (MP4 + screenshot + UI tree + crashes) instead of raw `.mp4`
        #[arg(long)]
        trace: bool,
    },
    /// Start the live browser watch & human takeover server (H.264 WebCodecs / WebP + optional `.lmirec`)
    Watch {
        #[arg(long, default_value = "127.0.0.1:8465")]
        bind: String,
        #[arg(long, default_value_t = 4.0)]
        fps: f32,
        #[arg(long, default_value_t = 720)]
        max_dimension: u32,
        #[arg(long, default_value_t = 75)]
        quality: u8,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        record: Option<PathBuf>,
        /// Video transport mode: `auto` (H.264/HEVC/AV1 with WebP fallback), `h264`, or `webp`
        #[arg(long, default_value = "auto")]
        stream: String,
        /// Hardware video codec for WebCodecs live watch: `h264`, `hevc`, or `av1`
        #[arg(long, default_value = "h264")]
        codec: String,
    },
    /// Inspect a secret-redacted .lmirec session recording
    ReplayInfo { file: PathBuf },
    /// Sweep light/dark themes x font scales (and optional isolated virtual displays), emitting WebP captures, piccy contact sheet, and standalone HTML5 QA report
    QaMatrix {
        #[arg(long, short = 'o')]
        out_dir: PathBuf,
        /// Comma-separated font scales (default: 1.0,1.3)
        #[arg(long, default_value = "1.0,1.3")]
        font_scales: String,
        /// Optional explicit output path for the standalone zero-CDN HTML5 QA report (defaults to `<out_dir>/qa_report.html`)
        #[arg(long)]
        html_out: Option<PathBuf>,
        /// Include WCAG 2.1 contrast auditing on every matrix screen
        #[arg(long)]
        wcag: bool,
        /// Promote density and blank-media placeholder audit warnings to errors on every matrix screen
        #[arg(long)]
        strict_density: bool,
        /// Optional comma-separated virtual display viewports to sweep in isolation (e.g. `720x1280@320,1080x2400@420`)
        #[arg(long)]
        virtual_displays: Option<String>,
    },
    /// Serve a local Beta APK + SHA-256 `version.json` update feed over LAN (CIDR-locked)
    ServeApk {
        /// Path to the signed `.apk` file to serve
        apk: PathBuf,
        /// Listen address (default: 0.0.0.0:8468)
        #[arg(long, default_value = "0.0.0.0:8468")]
        bind: String,
        /// Android `versionCode` advertised in `version.json`
        #[arg(long, default_value_t = 4)]
        version_code: u32,
        /// Android `versionName` advertised in `version.json` (defaults to CLI version)
        #[arg(long)]
        version_name: Option<String>,
        /// Optional release notes string included in `version.json`
        #[arg(long, default_value = "Local LAN Beta build")]
        notes: String,
        /// Allowed peer CIDRs (defaults to RFC1918 LAN + loopback)
        #[arg(long = "allow-cidr")]
        allow_cidr: Vec<String>,
    },
    /// Inspect and control iOS Simulators, USB usbmuxd/lockdownd devices, DDI cache, and PapzIosRunner
    Ios {
        #[command(subcommand)]
        action: IosAction,
    },
    /// Multi-device fleet pool locks and parallel sharded/broadcast suite runner
    Fleet {
        #[command(subcommand)]
        action: FleetAction,
    },
    /// Inspect or clear local append-only QA run history (`list`, `show`, `clear`)
    History {
        #[command(subcommand)]
        action: HistoryAction,
    },
    /// Manage named visual-regression SSIM baselines (`save`, `list`, `diff`, `delete`)
    Baseline {
        #[command(subcommand)]
        action: BaselineAction,
    },
    /// Papz Clearing House multi-agent device broker (`start`, `daemon`, `status`, `queue`, `claim`, `heartbeat`, `release`, `stop`)
    Ch {
        #[command(subcommand)]
        action: ClearingHouseCmd,
    },
    /// Start a pinned-TLS LAN Device Farm host exposing local Android and iOS devices over the LAN
    Serve {
        /// TCP bind address (defaults to config farm.listen_addr, "0.0.0.0:8469")
        #[arg(long)]
        bind: Option<String>,
        /// Repeatable allowed client CIDR(s) (overrides config farm.allowed_cidrs if provided)
        #[arg(long = "allow-cidr")]
        allow_cidr: Vec<String>,
        /// Disable RFC 6762 mDNS `_papz-farm._tcp.local` advertisement
        #[arg(long)]
        no_mdns: bool,
        /// Path to bearer token file (auto-generated with 0600 perms if missing)
        #[arg(long)]
        token_path: Option<PathBuf>,
        /// Path to self-signed ECDSA P-256 TLS certificate file (auto-generated if missing)
        #[arg(long)]
        cert_path: Option<PathBuf>,
        /// Path to self-signed ECDSA P-256 TLS private key file (auto-generated if missing)
        #[arg(long)]
        key_path: Option<PathBuf>,
        /// Human-readable host name advertised to clients and over mDNS
        #[arg(long)]
        host_name: Option<String>,
        /// Default per-device exclusive lease TTL in seconds (1..=3600)
        #[arg(long)]
        lease_ttl: Option<u64>,
        /// Require clients to explicitly acquire a device lease before executing device RPCs
        #[arg(long)]
        require_lease: bool,
        /// Put unleased idle devices to sleep after N seconds (10..=86400; 0 disables) and auto-wake on next RPC
        #[arg(long)]
        idle_sleep_secs: Option<u64>,
        /// Atomically write non-secret JSON readiness metadata once listening (zero secrets written)
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Inspect a remote LAN Device Farm host (`status`)
    Farm {
        #[command(subcommand)]
        action: FarmAction,
    },
    /// Print active configuration as redacted TOML
    DumpConfig,
}

#[derive(Debug, Subcommand)]
enum FarmAction {
    /// Query remote LAN Device Farm host health, uptime, active leases, and attached devices
    Status,
}

#[derive(Debug, Subcommand)]
enum ClearingHouseCmd {
    /// Start the Clearing House broker (detached by default, or `--foreground`)
    Start {
        /// Explicit Unix domain socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional LAN TLS listen address (e.g. 0.0.0.0:9443)
        #[arg(long)]
        lan_listen: Option<String>,
        /// Allowed LAN peer CIDRs (repeatable; defaults to private RFC1918 + loopback)
        #[arg(long = "lan-cidr")]
        lan_cidr: Vec<String>,
        /// Custom TLS certificate PEM path for LAN mode
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Custom TLS private key PEM path for LAN mode
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Custom bearer token file path for LAN mode
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Maximum concurrent per-package virtual displays per device (1..=16)
        #[arg(long)]
        max_vd: Option<usize>,
        /// Run in the foreground instead of spawning a detached background daemon
        #[arg(long)]
        foreground: bool,
    },
    /// Foreground Clearing House broker daemon (used by auto-spawn and `ch start --foreground`)
    Daemon {
        /// Explicit Unix domain socket path
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Optional LAN TLS listen address (e.g. 0.0.0.0:9443)
        #[arg(long)]
        lan_listen: Option<String>,
        /// Allowed LAN peer CIDRs (repeatable; defaults to private RFC1918 + loopback)
        #[arg(long = "lan-cidr")]
        lan_cidr: Vec<String>,
        /// Custom TLS certificate PEM path for LAN mode
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Custom TLS private key PEM path for LAN mode
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Custom bearer token file path for LAN mode
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Maximum concurrent per-package virtual displays per device (1..=16)
        #[arg(long)]
        max_vd: Option<usize>,
        /// Auto-exit after N idle seconds with zero active leases/tickets (Unix-only mode)
        #[arg(long)]
        idle_shutdown_secs: Option<u64>,
    },
    /// Show active Clearing House leases, virtual display slots, and FIFO queue status
    Status {
        /// Optional device serial filter
        #[arg(long)]
        device: Option<String>,
    },
    /// Show concise queued tickets waiting for device slots
    Queue {
        /// Optional device serial filter
        #[arg(long)]
        device: Option<String>,
    },
    /// Acquire a sticky Clearing House lease (uses global `--exclusive`, `--read-only`, `--priority`, `--agent`)
    Claim {
        /// Target device serial (defaults to --serial or the single connected online Android device)
        #[arg(long)]
        device: Option<String>,
        /// Target Android package for a focus-isolated VirtualDisplay slot
        #[arg(long)]
        package: Option<String>,
        /// Lease TTL in seconds (defaults to config `clearinghouse.default_ttl_secs`)
        #[arg(long)]
        ttl: Option<u64>,
        /// Max wait timeout in seconds when queued (defaults to config `clearinghouse.wait_timeout_secs`)
        #[arg(long)]
        wait: Option<u64>,
        /// Human-readable label shown in `ch status` and `watch`
        #[arg(long)]
        label: Option<String>,
    },
    /// Refresh an active Clearing House lease TTL
    Heartbeat {
        /// Active lease ID to refresh
        lease_id: String,
        /// Optional new TTL in seconds
        #[arg(long)]
        ttl: Option<u64>,
    },
    /// Release an active Clearing House lease (use `--force` for operator override)
    Release {
        /// Active lease ID to release
        lease_id: String,
        /// Force-release a lease owned by another agent
        #[arg(long)]
        force: bool,
    },
    /// Manage warm named VirtualDisplay tabs (`open`, `list`, `close`)
    Tab {
        #[command(subcommand)]
        action: ClearingHouseTabCmd,
    },
    /// Gracefully shut down the local Clearing House broker daemon
    Stop,
}

#[derive(Debug, Subcommand)]
enum ClearingHouseTabCmd {
    /// Open a persistent warm named VirtualDisplay tab (stays alive after CLI exits)
    Open {
        /// Unique tab name on the target device (`[a-zA-Z0-9._-]{1,48}`)
        #[arg(long)]
        name: String,
        /// Target Android package isolated on this virtual display
        #[arg(long)]
        package: String,
        /// Target device serial (defaults to --serial or single connected online device)
        #[arg(long)]
        device: Option<String>,
        /// Virtual display resolution WxH (defaults to config clearinghouse.default_vd_width x height)
        #[arg(long)]
        size: Option<String>,
        /// Virtual display DPI (defaults to config clearinghouse.default_vd_dpi)
        #[arg(long)]
        dpi: Option<u32>,
        /// Lease TTL in seconds (defaults to config clearinghouse.default_ttl_secs)
        #[arg(long)]
        ttl: Option<u64>,
        /// Max wait timeout in seconds when queued (defaults to config clearinghouse.wait_timeout_secs)
        #[arg(long)]
        wait: Option<u64>,
        /// Launch the package onto the newly created virtual display
        #[arg(long)]
        launch: bool,
        /// Optional human-readable label recorded on the broker lease
        #[arg(long)]
        label: Option<String>,
    },
    /// List active warm named VirtualDisplay tabs on the Clearing House broker
    List {
        /// Optional device serial filter
        #[arg(long)]
        device: Option<String>,
    },
    /// Close a warm named VirtualDisplay tab (destroys its virtual display BEFORE releasing its lease)
    Close {
        /// Tab name to close
        name: String,
        /// Optional device serial disambiguator if the same tab name exists on multiple devices
        #[arg(long)]
        device: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum RecordVideoAction {
    /// Start a detached on-device `screenrecord` session and return immediately
    Start {
        /// Maximum recording duration in seconds (1..=180, default 180)
        #[arg(long, short = 'd', alias = "duration", default_value_t = 180)]
        max_duration: u32,
        /// Encoder bitrate in bps (500000..=16000000, default 4000000)
        #[arg(long, default_value_t = 4_000_000)]
        bitrate: u32,
        /// Optional WxH resolution cap (e.g. 720x1600)
        #[arg(long)]
        size: Option<String>,
    },
    /// Gracefully stop the active recording (`SIGINT` + flush wait) and pull the `.mp4` locally
    Stop {
        /// Local `.mp4` output path
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ClipboardAction {
    /// Read and sanitize the current device clipboard text
    Get,
    /// Write UTF-8 text to the device clipboard
    Set { text: String },
}

#[derive(Debug, Subcommand)]
enum PermissionAction {
    /// Grant a runtime permission to a package (`pm grant`)
    Grant { package: String, permission: String },
    /// Revoke a runtime permission from a package (`pm revoke`)
    Revoke { package: String, permission: String },
}

#[derive(Debug, Subcommand)]
enum PerfAction {
    /// Reset or collect frame jank and p50/p90/p95/p99 frame times (`dumpsys gfxinfo`)
    Jank {
        /// Reset gfxinfo counters instead of collecting
        #[arg(long)]
        reset: bool,
        /// Optional Android package (defaults to foreground app)
        #[arg(long)]
        package: Option<String>,
    },
    /// Measure app startup latency (`am start -W [-S]`)
    Startup {
        /// Force-stop before launching for cold start measurement
        #[arg(long)]
        cold: bool,
        /// Target package or `pkg/activity` component
        target: String,
    },
    /// Collect process memory footprint and object counts (`dumpsys meminfo`)
    Meminfo {
        /// Optional Android package (defaults to foreground app)
        #[arg(long)]
        package: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TakeoverAction {
    /// Pause and request human intervention via `papz-mobile watch` or `takeover resolve`
    Request {
        /// Reason displayed in the Watch banner and operator prompt
        reason: String,
        /// Wait timeout in seconds (default 300)
        #[arg(long, default_value_t = 300)]
        timeout: u64,
    },
    /// Resolve any active human takeover request so waiting agents resume
    Resolve,
}

#[derive(Debug, Subcommand)]
enum VdisplayAction {
    /// Create a focus-isolated virtual display (`WxH@DPI` or `WxH`, default DPI 420)
    Create {
        /// Geometry spec such as `1080x2400@420` or `720x1280`
        spec: String,
        /// Optional display name label
        #[arg(long)]
        name: Option<String>,
        /// Enable Android 17+ (API 37+) freeform Desktop Windowing mode (`1 << 17`)
        #[arg(long)]
        desktop_mode: bool,
    },
    /// Resize an existing virtual display to a new `WxH@DPI` geometry
    Resize {
        /// Virtual display ID returned by `vdisplay create`
        id: u32,
        /// New geometry spec such as `1080x2400@420` or `720x1280`
        spec: String,
    },
    /// Destroy a virtual display and release its backing ImageReader
    Destroy {
        /// Virtual display ID to destroy
        id: u32,
    },
    /// List active helper-managed virtual displays
    List,
}

#[derive(Debug, Subcommand)]
enum UhidAction {
    /// Probe whether kernel `/dev/uhid` is accessible under ADB shell UID
    Probe,
    /// Inject a multi-touch tap via `/dev/uhid` digitizer (bypasses OEM INJECT_EVENTS blocks)
    Tap {
        /// X coordinate in device pixels
        x: i32,
        /// Y coordinate in device pixels
        y: i32,
        /// Press duration in milliseconds
        #[arg(long, default_value_t = 25)]
        duration_ms: u32,
        /// Optional Android display ID (API 35+ port-to-display association)
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Send a USB HID boot keyboard usage code via `/dev/uhid` (e.g. `4` for 'a', `40` for Enter)
    Key {
        /// USB HID Keyboard Usage ID (0..=101)
        usage: u8,
        /// USB HID modifier bitmask (bit0=LCtrl, bit1=LShift, bit2=LAlt, bit3=LGui)
        #[arg(long, default_value_t = 0)]
        mods: u8,
        /// Optional Android display ID (API 35+ port-to-display association)
        #[arg(long)]
        display_id: Option<u32>,
    },
    /// Read current virtual keyboard LED state (`UHID_OUTPUT`: NumLock/CapsLock/ScrollLock)
    Leds,
}

#[derive(Debug, Subcommand)]
enum LocationAction {
    /// Parse a GPX 1.1 / KML route file and play interpolated GPS fixes to emulator or mock location
    PlayGpx {
        /// Path to a `.gpx` or `.kml` route file
        path: PathBuf,
        /// Playback speed in meters/second (default 10.0)
        #[arg(long, default_value_t = 10.0)]
        speed_mps: f64,
        /// Interpolation fix interval in milliseconds (default 500)
        #[arg(long, default_value_t = 500)]
        step_ms: u64,
        /// Maximum number of GPS fixes to play (default 50)
        #[arg(long, default_value_t = 50)]
        max_points: usize,
    },
}

#[derive(Debug, clap::Args)]
struct VoiceSpeakArgs {
    /// Text to synthesize via local TTS provider
    #[arg(long)]
    text: Option<String>,
    /// Local RIFF/WAV file path to inject
    #[arg(long)]
    wav: Option<PathBuf>,
    /// Deterministic sine wave frequency in Hz
    #[arg(long)]
    tone_hz: Option<f64>,
    /// Sine tone duration in milliseconds (default 1000)
    #[arg(long)]
    duration_ms: Option<u32>,
    /// TTS provider: auto|android-native|espeak-ng|piper|papz-voice-sidecar|tone (default auto)
    #[arg(long)]
    provider: Option<String>,
    /// Optional TTS voice identifier/model
    #[arg(long)]
    voice: Option<String>,
    /// BCP-47 language tag for TTS and STT (default en-US)
    #[arg(long)]
    lang: Option<String>,
    /// Optional Android TTS speech rate multiplier (default 1.0)
    #[arg(long)]
    rate: Option<f32>,
    /// Optional Android TTS speech pitch multiplier (default 1.0)
    #[arg(long)]
    pitch: Option<f32>,
    /// Optional Android package name for UID-scoped AudioPolicy routing
    #[arg(long)]
    package: Option<String>,
    /// Optional leading & trailing silence padding in milliseconds
    #[arg(long)]
    pad_ms: Option<u32>,
    /// Optional deterministic white-noise mixing SNR in dB
    #[arg(long, allow_hyphen_values = true)]
    snr_db: Option<f32>,
    /// Audio route: auto|emu-grpc|app-bridge|android-policy|host-audio
    #[arg(long, default_value = "auto")]
    route: String,
    /// Concurrently capture device reply audio via full-duplex AudioPolicy
    #[arg(long)]
    listen_reply: bool,
    /// Reply capture window after injection completes in milliseconds (default 3000)
    #[arg(long, default_value_t = 3_000)]
    reply_ms: u32,
    /// Optional target tone frequency (Hz) for Goertzel spectral verification on captured reply
    #[arg(long)]
    verify_tone_hz: Option<f64>,
    /// Run Tier-1 Android on-device STT (with host fallback) on captured reply audio
    #[arg(long)]
    transcribe: bool,
    /// Optional explicit STT provider: auto|android-native|whisper-cli|tinyasr|papz-voice-sidecar
    #[arg(long)]
    stt_provider: Option<String>,
    /// Optional output path to save captured reply audio as RIFF/WAV
    #[arg(long)]
    save_wav: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum VoiceAction {
    /// List Tier-1 Android on-device TTS/STT engines (if connected) and local host fallback providers
    Providers,
    /// List offline Android on-device TTS voices (optionally filtered by BCP-47 locale prefix)
    Voices {
        /// Optional BCP-47 language/locale prefix filter (e.g. en-US)
        #[arg(long)]
        lang: Option<String>,
    },
    /// Synthesize speech text to a local RIFF/WAV file (Tier-1 Android on-device TTS with host fallback)
    Synth {
        /// Speech text to synthesize
        text: String,
        /// Output RIFF/WAV file path
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// BCP-47 language tag (default en-US)
        #[arg(long)]
        lang: Option<String>,
        /// Optional TTS voice identifier/model
        #[arg(long)]
        voice: Option<String>,
        /// Speech rate multiplier (default 1.0)
        #[arg(long, default_value_t = 1.0)]
        rate: f32,
        /// Speech pitch multiplier (default 1.0)
        #[arg(long, default_value_t = 1.0)]
        pitch: f32,
        /// TTS provider: auto|android-native|espeak-ng|piper|papz-voice-sidecar|tone (default auto)
        #[arg(long)]
        provider: Option<String>,
    },
    /// Transcribe a local RIFF/WAV file (Tier-1 Android on-device STT with host fallback)
    Transcribe {
        /// Local RIFF/WAV file path to transcribe
        wav_path: PathBuf,
        /// BCP-47 language tag (default en-US)
        #[arg(long)]
        lang: Option<String>,
        /// STT provider: auto|android-native|whisper-cli|tinyasr|papz-voice-sidecar (default auto)
        #[arg(long)]
        provider: Option<String>,
    },
    /// Inject TTS speech, a WAV file, or a sine tone via the 4-tier audio route resolver
    Speak(Box<VoiceSpeakArgs>),
    /// Capture Android playback audio (`media|a11y|voice|all`) via `papz-helper.dex` AudioPolicy
    Capture {
        /// Playback usage selector: media|a11y|voice|all (default all)
        #[arg(long, default_value = "all")]
        usage: String,
        /// Capture duration in milliseconds (default 3000)
        #[arg(long, default_value_t = 3_000)]
        duration_ms: u32,
        /// Optional Android package name for UID-scoped capture
        #[arg(long)]
        package: Option<String>,
        /// Optional target tone frequency (Hz) for Goertzel spectral verification
        #[arg(long)]
        verify_tone_hz: Option<f64>,
        /// Run Tier-1 Android on-device STT (with host fallback) on captured audio
        #[arg(long)]
        transcribe: bool,
        /// BCP-47 language tag for STT transcription (default en-US)
        #[arg(long)]
        lang: Option<String>,
        /// Optional explicit STT provider: auto|android-native|whisper-cli|tinyasr|papz-voice-sidecar
        #[arg(long)]
        stt_provider: Option<String>,
        /// Optional output path to save captured audio as RIFF/WAV
        #[arg(long)]
        save_wav: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum CameraAction {
    /// Inject an image frame into Flutter `ext.papz.camera.inject` (or print emulator v4l2 hint)
    Inject {
        /// Path to a local PNG, JPEG, or WebP frame
        image_path: PathBuf,
    },
    /// List hardware Camera2 devices (facing, max MediaCodec size, flash, zoom range)
    List,
    /// Toggle hardware camera torch/flash (`on` or `off`)
    Torch {
        /// Target torch state: `on` or `off`
        state: String,
    },
    /// Adjust active Camera2 zoom ratio (e.g. `2.0`)
    Zoom {
        /// Zoom ratio factor (e.g. `1.0`, `2.0`)
        factor: f32,
    },
}

#[derive(Debug, Subcommand)]
enum SimulateAction {
    /// Touch or lift a simulated biometric fingerprint (`finger touch <id>` / `finger remove`)
    Fingerprint {
        /// Numeric fingerprint ID (default 1)
        id: i32,
        /// Lift finger instead of touching
        #[arg(long)]
        remove: bool,
    },
    /// Set a 3-axis Android Emulator hardware sensor (`sensor set <name> x:y:z`)
    Sensor {
        /// Sensor name (acceleration, gyroscope, magnetic-field, light, proximity, pressure, humidity, temperature, hinge-angle0)
        name: String,
        #[arg(allow_hyphen_values = true)]
        x: f32,
        #[arg(allow_hyphen_values = true)]
        y: f32,
        #[arg(allow_hyphen_values = true)]
        z: f32,
    },
    /// Execute a deterministic 7-sample accelerometer shake gesture macro
    Shake,
    /// Set foldable device hinge posture angle in degrees (`0..=360`)
    Posture {
        #[arg(allow_hyphen_values = true)]
        deg: f32,
    },
    /// Set simulated battery percentage (`0..=100`) and optional AC charging state
    Battery {
        /// Battery percentage (`0..=100`)
        pct: u8,
        /// Mark AC charger connected
        #[arg(long)]
        charging: bool,
    },
}

#[derive(Debug, Subcommand)]
enum A11yAction {
    /// Collect TalkBack `TYPE_ANNOUNCEMENT` events and optionally capture/transcribe accessibility audio
    Talkback {
        /// Sweep duration in milliseconds (default 2000)
        #[arg(long, default_value_t = 2_000)]
        duration_ms: u64,
        /// Also capture `AudioUsage::Accessibility` playback audio during the sweep
        #[arg(long)]
        capture_audio: bool,
        /// Run Tier-1 Android on-device STT (with host fallback) on captured TalkBack audio
        #[arg(long)]
        transcribe: bool,
        /// BCP-47 language tag for TalkBack STT transcription (default en-US)
        #[arg(long)]
        lang: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum IosAction {
    /// List discovered iOS Simulators (macOS simctl) and USB physical iOS devices (usbmuxd)
    Devices,
    /// Inspect local Personalized Developer Disk Image (DDI) cache and train capability matrix
    DdiStatus,
    /// Fetch metadata for a physical USB iOS device (Lockdown/Usbmux) or macOS Simulator
    Info {
        /// Target iOS device or simulator UDID
        udid: String,
    },
    /// Launch PapzIosRunner (or custom .xctrunner) over pure-Rust USB XCTest + port forward
    Start {
        /// Target physical iOS device UDID (auto-selects first USB device if omitted)
        #[arg(long)]
        udid: Option<String>,
        /// Explicit .xctrunner bundle ID (auto-discovers installed *.xctrunner* app if omitted)
        #[arg(long)]
        bundle_id: Option<String>,
        /// Local Personalized DDI directory (Image.dmg + BuildManifest.plist + *.trustcache)
        #[arg(long)]
        ddi_dir: Option<PathBuf>,
        /// On-device HTTP port exposed by PapzIosRunner (default 8468)
        #[arg(long, default_value_t = DEFAULT_RUNNER_PORT)]
        port: u16,
        /// Max seconds to wait for runner /health readiness (default 20 with --daemon, 45 foreground)
        #[arg(long)]
        timeout_secs: Option<u64>,
        /// Spawn a detached background runner daemon, wait for /health readiness, and return cleanly
        #[arg(long, alias = "background")]
        daemon: bool,
    },
    /// Report managed iOS runner daemon liveness, /health status, UDID, port, and bundle ID
    Status {
        /// Optional physical iOS device UDID filter (inspects all managed runners if omitted)
        #[arg(long)]
        udid: Option<String>,
    },
    /// Cleanly terminate a managed iOS runner daemon (SIGTERM) and remove its state file
    Stop {
        /// Target physical iOS device UDID (stops the sole managed runner if omitted, or pass --all)
        #[arg(long)]
        udid: Option<String>,
        /// Stop all managed iOS runner daemons
        #[arg(long)]
        all: bool,
    },
    /// List installed iOS applications on a USB-connected device via pure-Rust installation_proxy
    Apps {
        /// Target physical iOS device UDID (auto-selects first USB device if omitted)
        #[arg(long)]
        udid: Option<String>,
        /// Application type filter: `user`, `system`, or `all` (default `user`)
        #[arg(long = "type", default_value = "user")]
        app_type: String,
    },
    /// Capture a zero-runner-RAM PNG screenshot directly via DVT ScreenshotClient over RSD
    DvtShot {
        /// Output PNG file path
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Target physical iOS device UDID (auto-selects first USB device if omitted)
        #[arg(long)]
        udid: Option<String>,
    },
    /// List inspectable Mobile Safari tabs and WKWebView pages via USB Web Inspector
    Webviews {
        /// Target physical iOS device UDID (auto-selects first USB device if omitted)
        #[arg(long)]
        udid: Option<String>,
    },
    /// Start a local Chrome DevTools Protocol (CDP) bridge for iOS Safari/WKWebView (`papz` handoff)
    WebkitBridge {
        /// Target physical iOS device UDID (auto-selects first USB device if omitted)
        #[arg(long)]
        udid: Option<String>,
        /// Local bind address for HTTP `/json/list` & WebSocket CDP bridge
        #[arg(long, default_value = "127.0.0.1:9222")]
        bind: String,
    },
    /// Inspect host iOS signing tools and optional `.ipa` / `.mobileprovision` certificate expiry
    SignCheck {
        /// Path to a signed `.ipa` archive containing `Payload/*.app/embedded.mobileprovision`
        #[arg(long, conflicts_with = "profile")]
        ipa: Option<PathBuf>,
        /// Path to a raw `.mobileprovision` provisioning profile
        #[arg(long, conflicts_with = "ipa")]
        profile: Option<PathBuf>,
    },
    /// Pass-through controls for macOS `xcrun simctl` iOS Simulators
    Simctl {
        #[command(subcommand)]
        action: IosSimctlAction,
    },
    /// Communicate with `ios/PapzIosRunner/` HTTP/1.1 XCTest + native Apple voice endpoints
    Runner {
        /// Runner endpoint (`127.0.0.1:8468` or `usb:<device_id>[:<port>]`)
        #[arg(long, global = true, default_value = "127.0.0.1:8468")]
        addr: String,
        #[command(subcommand)]
        action: IosRunnerAction,
    },
}

#[derive(Debug, Subcommand)]
enum IosSimctlAction {
    /// Boot an iOS Simulator
    Boot { udid: String },
    /// Shut down an iOS Simulator
    Shutdown { udid: String },
    /// Apply deterministic demo status bar (`09:41`, 100% battery, 3 Wi-Fi bars)
    DemoBar { udid: String },
    /// Clear status bar override
    ClearBar { udid: String },
    /// Switch Simulator UI appearance (`light` or `dark`)
    Appearance {
        udid: String,
        /// Appearance mode: `light` or `dark`
        mode: String,
    },
    /// Grant or revoke a TCC privacy permission on a Simulator
    Privacy {
        udid: String,
        /// Action: `grant` or `revoke`
        action: String,
        /// Privacy service (e.g. `all`, `photos`, `camera`, `location`)
        service: String,
        /// Optional target app bundle identifier
        bundle_id: Option<String>,
    },
    /// Set simulated GPS coordinates on a Simulator
    Location {
        udid: String,
        #[arg(allow_hyphen_values = true)]
        lat: f64,
        #[arg(allow_hyphen_values = true)]
        lon: f64,
    },
    /// Open a URL or deep link inside a Simulator
    OpenUrl { udid: String, url: String },
}

#[derive(Debug, Subcommand)]
enum IosRunnerAction {
    /// Probe `GET /health` on `PapzIosRunner`
    Health,
    /// Fetch `GET /snapshot` and format the semantic iOS accessibility tree
    Snap {
        /// Logical-point scale factor (default 3.0)
        #[arg(long, default_value_t = 3.0)]
        scale: f32,
    },
    /// Capture a PNG screenshot from `GET /screenshot`
    Shot {
        /// Output PNG file path
        #[arg(long, short = 'o')]
        out: PathBuf,
    },
    /// Dispatch a logical-point tap via `POST /tap`
    Tap {
        #[arg(allow_hyphen_values = true)]
        x: f32,
        #[arg(allow_hyphen_values = true)]
        y: f32,
    },
    /// Type UTF-8 text into the focused element via `POST /type`
    Type { text: String },
    /// Synthesize offline WAV speech via `POST /voice/tts` (`AVSpeechSynthesizer.write`)
    Tts {
        /// Text to synthesize
        text: String,
        /// Output RIFF/WAV file path
        #[arg(long, short = 'o')]
        out: PathBuf,
        /// Optional BCP-47 language tag (e.g. en-US)
        #[arg(long)]
        lang: Option<String>,
        /// Optional speech rate multiplier
        #[arg(long)]
        rate: Option<f32>,
    },
    /// Transcribe an offline WAV file via `POST /voice/stt` (`SpeechAnalyzer` / `SFSpeechRecognizer`)
    Stt {
        /// Local RIFF/WAV file path to transcribe
        wav_path: PathBuf,
        /// Optional BCP-47 locale identifier (e.g. en-US)
        #[arg(long)]
        locale: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum HistoryAction {
    /// List recent persisted QA test, qa-matrix, and baseline-diff runs (newest first)
    List {
        /// Maximum number of runs to return (0 = all)
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Optional substring filter on device serial or alias
        #[arg(long)]
        device: Option<String>,
        /// Optional filter on run kind (`test`, `qa-matrix`, `baseline-diff`)
        #[arg(long)]
        kind: Option<String>,
    },
    /// Show full details for one persisted run by run_id (or prefix)
    Show {
        /// Run identifier (exact or prefix, e.g. `run-1700000000-a1b2c3`)
        run_id: String,
    },
    /// Clear the local run-history JSONL log
    Clear,
}

#[derive(Debug, Subcommand)]
enum BaselineAction {
    /// Capture the current settled screen and save it as a named visual baseline
    Save {
        /// Human-readable baseline name (normalized to `[a-z0-9_-]`)
        name: String,
    },
    /// List all saved named visual baselines and their metadata
    List,
    /// Capture the current screen and compare it against a saved named baseline using 8x8 SSIM
    Diff {
        /// Saved baseline name to compare against
        name: String,
        /// Minimum acceptable mean SSIM threshold (default: 0.95)
        #[arg(long, default_value_t = 0.95)]
        min_ssim: f64,
        /// Overwrite the saved baseline with the newly captured screen
        #[arg(long)]
        update: bool,
        /// Optional output path for a thermal diff heatmap PNG
        #[arg(long)]
        heatmap: Option<PathBuf>,
        /// Optional output path for a 3-panel side-by-side diff strip PNG
        #[arg(long)]
        diff_strip: Option<PathBuf>,
        /// Optional output path for a self-contained visual diff HTML report
        #[arg(long = "html")]
        html_out: Option<PathBuf>,
    },
    /// Delete a saved named visual baseline and its metadata
    Delete {
        /// Baseline name to remove
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum FleetAction {
    /// List active cross-process RAII device fleet locks (optionally reaping stale locks first)
    Locks {
        /// Reap expired or dead-PID lockfiles before listing active locks
        #[arg(long)]
        reap: bool,
    },
    /// Execute TOML test suites concurrently across multiple devices with RAII per-device locks
    Run {
        /// Comma-separated TOML suite paths (`s1.toml,s2.toml,...`)
        #[arg(long, value_delimiter = ',', required = true)]
        suites: Vec<PathBuf>,
        /// Optional comma-separated target device serials (auto-discovers online Android devices if omitted)
        #[arg(long, value_delimiter = ',')]
        devices: Vec<String>,
        /// Distribution strategy: `shard` (round-robin) or `broadcast` (all suites on every device)
        #[arg(long, default_value = "shard")]
        mode: String,
        /// Per-device RAII lock TTL in seconds (default 600)
        #[arg(long, default_value_t = DEFAULT_LOCK_TTL_SECS)]
        lock_ttl: u64,
        /// Continue remaining steps/suites/devices after an error
        #[arg(long)]
        continue_on_error: bool,
    },
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // Match Linux's 8 MiB main-thread stack so JoinSet parallel-tab MCP/suite workers never
        // overflow the default 2 MiB Tokio worker stack in unoptimized debug builds.
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("failed to build Tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    let cli = Cli::parse();
    let env_ai = std::env::var("GTFO_OUTPUT")
        .map(|v| v.eq_ignore_ascii_case("ai"))
        .unwrap_or(false);
    let mode = if cli.json {
        OutputMode::Json
    } else if cli.ai || env_ai {
        OutputMode::Ai
    } else {
        OutputMode::Human
    };

    if let Err(err) = run(cli, mode).await {
        let full = format!("{err:#}");
        match mode {
            OutputMode::Ai => {
                let single = sanitize_field(&full);
                eprintln!("!err runtime_error: {single}");
            }
            OutputMode::Json => {
                let payload = json!({ "error": full });
                eprintln!("{}", payload);
            }
            OutputMode::Human => {
                eprintln!("error: {full}");
            }
        }
        std::process::exit(1);
    }
}

async fn run(cli: Cli, mode: OutputMode) -> Result<()> {
    let mut loaded = MobileConfig::load(cli.config.as_deref())?;
    if cli.read_only {
        loaded.config.policy.read_only = true;
    }
    if cli.require_lease {
        loaded.config.policy.require_lease = true;
    }
    if cli.require_biometric_lease {
        loaded.config.policy.require_biometric_lease = true;
    }

    let ch_opts = broker::CliBrokerOptions {
        lease_id: cli.lease.clone(),
        tab_name: cli.tab.clone(),
        no_broker: cli.no_broker,
        broker: cli.broker.clone(),
        broker_token: cli.broker_token.clone(),
        broker_pin: cli.broker_pin.clone(),
        agent_id: cli.agent.clone(),
        priority: cli.priority,
        exclusive: cli.exclusive,
        ch_package: cli.ch_package.clone(),
    };

    if let Commands::DumpConfig = cli.command {
        println!("{}", loaded.config.dump_redacted_toml());
        return Ok(());
    }

    if let Commands::Ch { action } = cli.command {
        return run_ch_command(
            &loaded.config,
            cli.serial.as_deref(),
            &ch_opts,
            cli.read_only,
            action,
            mode,
        )
        .await;
    }

    if let Commands::Serve {
        bind,
        allow_cidr,
        no_mdns,
        token_path,
        cert_path,
        key_path,
        host_name,
        lease_ttl,
        require_lease,
        idle_sleep_secs,
        ready_file,
    } = cli.command
    {
        let plan = farm::prepare_farm_server_options(
            &loaded.config.farm,
            bind.as_deref(),
            &allow_cidr,
            no_mdns,
            token_path,
            cert_path,
            key_path,
            host_name.as_deref(),
            lease_ttl,
            require_lease,
            idle_sleep_secs,
        )?;
        let backend = Arc::new(farm::LocalFarmBackend::new(loaded.config));
        let handle = start_farm_server(plan.server_options, backend)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;

        if let Some(ref ready_path) = ready_file {
            farm::write_farm_ready_file(ready_path, &handle, &plan.token_path, plan.idle_sleep_secs)?;
        }

        print_farm_serve_started(
            mode,
            &handle,
            &plan.token_path,
            &plan.allowed_cidrs,
            plan.lease_ttl_secs,
            plan.require_lease,
            plan.idle_sleep_secs,
        )?;
        return farm::run_farm_foreground_until_signal(handle).await;
    }

    if let Commands::Farm { action } = cli.command {
        return run_farm_command(
            &loaded.config.farm,
            cli.remote.as_deref(),
            cli.remote_token.as_deref(),
            cli.remote_pin.as_deref(),
            cli.agent.as_deref(),
            action,
            mode,
        )
        .await;
    }

    if let Commands::ApkAudit { path, top } = cli.command {
        let report = audit_artifact(&path)?;
        print_apk_audit_report(mode, &report, top)?;
        if !report.compliant_16kb {
            bail!(
                "16 KB page-size audit failed for {}: {} of {} checked 64-bit native lib(s) non-compliant",
                report.path,
                report.failed_libs,
                report.checked_64bit_libs
            );
        }
        return Ok(());
    }

    if let Commands::ServeApk {
        apk,
        bind,
        version_code,
        version_name,
        notes,
        allow_cidr,
    } = cli.command
    {
        let ver_name = version_name.unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        papz_mobile_proto::run_serve_apk_server(
            papz_mobile_proto::ServeApkOptions {
                apk_path: apk,
                bind_addr: bind,
                version_code,
                version_name: ver_name,
                release_notes: notes,
                allowed_cidrs: allow_cidr,
                shutdown: None,
            },
            |info| match mode {
                OutputMode::Json => {
                    if let Ok(s) = serde_json::to_string_pretty(info) {
                        println!("{s}");
                    }
                }
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=serve-apk bind={} landing={} feed={} apk={} ver={} code={} bytes={} sha256={}",
                        sanitize_field(&info.bind_addr),
                        sanitize_field(&info.landing_url),
                        sanitize_field(&info.feed_url),
                        sanitize_field(&info.apk_url),
                        sanitize_field(&info.version_name),
                        info.version_code,
                        info.size_bytes,
                        info.sha256
                    );
                }
                OutputMode::Human => {
                    println!("Papz Mobile LAN APK & Update Feed Server");
                    println!("  Browser Install: {}", info.landing_url);
                    println!("  Update Feed URL: {}", info.feed_url);
                    println!("  Direct APK URL:  {}", info.apk_url);
                    println!(
                        "  Build:           v{} (#{}, {} KB)",
                        info.version_name,
                        info.version_code,
                        info.size_bytes / 1024
                    );
                    println!("  SHA-256:         {}", info.sha256);
                    println!("  Allowed CIDRs:   {}", info.allowed_cidrs.join(", "));
                    println!("  Press Ctrl-C to stop.");
                }
            },
        )
        .await?;
        return Ok(());
    }

    if cli.display_id.is_some() && cli.virtual_display.is_some() {
        bail!("cannot specify both --display-id and --virtual-display");
    }
    if cli.tab.is_some() && (cli.display_id.is_some() || cli.virtual_display.is_some()) {
        bail!("cannot combine --tab with --display-id or --virtual-display");
    }

    let remote_farm_ep = farm::resolve_farm_endpoint(
        &loaded.config.farm,
        cli.remote.as_deref(),
        cli.remote_token.as_deref(),
        cli.remote_pin.as_deref(),
    )?;

    if let Commands::Mcp {
        mode: mcp_mode_arg,
        caps,
    } = cli.command
    {
        let effective = mcp_mode_arg
            .as_deref()
            .unwrap_or(&loaded.config.mcp.mode);
        let mcp_mode = McpMode::from_str_lossy(effective);
        let parsed_caps = McpCapabilities::parse(&caps)?;
        let mut raw_sess = MobileSession::new(loaded.config, cli.serial)?;
        if cli.no_auto_wake {
            raw_sess.set_auto_wake(false);
        }
        if let Some(ep) = remote_farm_ep {
            raw_sess.set_remote_farm(Some(ep));
        }
        if cli.ios_runner.is_some() {
            raw_sess.set_ios_runner_override(cli.ios_runner.clone());
        }
        if let Some(did) = cli.display_id {
            raw_sess.set_active_display(Some(did));
        }
        let ephemeral_vd = if let Some(spec_str) = cli.virtual_display.as_deref() {
            let spec = parse_virtual_display_spec(spec_str)?;
            Some(raw_sess.create_virtual_display(None, &spec, true).await?)
        } else {
            None
        };
        let sess = Arc::new(Mutex::new(raw_sess));
        let srv_res = run_stdio_server(Arc::clone(&sess), mcp_mode, parsed_caps).await;
        if let Some(vd_id) = ephemeral_vd {
            let mut guard = sess.lock().await;
            let _ = guard.destroy_virtual_display(None, vd_id).await;
        }
        sess.lock().await.release_remote_lease().await;
        return srv_res;
    }

    let serial_hint = cli.serial.clone();
    let skip_local_broker = remote_farm_ep.is_some();
    let mut sess = MobileSession::new(loaded.config, cli.serial)?;
    if cli.no_auto_wake {
        sess.set_auto_wake(false);
    }
    if let Some(ep) = remote_farm_ep {
        sess.set_remote_farm(Some(ep));
    }
    if cli.ios_runner.is_some() {
        sess.set_ios_runner_override(cli.ios_runner.clone());
    }
    if let Some(did) = cli.display_id {
        sess.set_active_display(Some(did));
    }

    // 1. Transparent Clearing House check-in for device-interacting commands (plus `--tab` binding for `watch`).
    // Bypass local Clearing House when targeting a remote LAN Device Farm (the farm host enforces per-device leasing).
    let ch_classification = classify_cli_command(&cli.command);
    let is_watch_cmd = matches!(cli.command, Commands::Watch { .. });
    let mut ch_lease: Option<broker::CliBrokerLease> = None;
    let mut ch_target_platform: Option<Platform> = None;
    if !skip_local_broker {
        if let Some(ref tab_name) = cli.tab {
            if ch_classification.is_some() || is_watch_cmd {
                if ch_opts.no_broker || !sess.config.clearinghouse.enabled {
                    bail!(
                        "--tab '{tab_name}' requires the Clearing House broker (cannot combine with --no-broker or clearinghouse.enabled = false)"
                    );
                }
                let warm = broker::CliBrokerLease::acquire_warm_tab(
                    &sess.config.clearinghouse,
                    &ch_opts,
                    tab_name,
                    serial_hint.as_deref(),
                )
                .await?;
                let warm_serial = warm.lease().device_serial.clone();
                let warm_did = warm.lease().display_id;
                sess.set_preferred_serial(warm_serial);
                sess.select_tab(tab_name);
                sess.set_active_display(warm_did);
                ch_lease = Some(warm);
            }
        } else if let Some((ch_op, ref cmd_pkg)) = ch_classification {
            if let Some((target_serial, platform)) =
                resolve_broker_target(&sess, serial_hint.as_deref()).await
            {
                sess.set_preferred_serial(target_serial.clone());
                ch_target_platform = platform;
                ch_lease = broker::CliBrokerLease::acquire(
                    &sess.config.clearinghouse,
                    &ch_opts,
                    &target_serial,
                    ch_op,
                    cmd_pkg.as_deref(),
                    cli.display_id,
                )
                .await?;
            }
        }
    }
    if ch_lease.is_some() {
        sess.set_broker_managed(true);
    }

    let skip_ephemeral_vd = skip_local_broker
        || ch_lease
            .as_ref()
            .is_some_and(broker::CliBrokerLease::is_warm_tab)
        || matches!(
            cli.command,
            Commands::ReplayInfo { .. }
                | Commands::PairedDevices { .. }
                | Commands::Leases { .. }
                | Commands::PairHost { .. }
                | Commands::Vdisplay { .. }
                | Commands::Ios { .. }
                | Commands::Fleet { .. }
                | Commands::History { .. }
                | Commands::Baseline {
                    action: BaselineAction::List | BaselineAction::Delete { .. }
                }
                | Commands::Voice {
                    action: VoiceAction::Providers
                }
        );

    // 2. Provision ephemeral `--virtual-display` OR auto virtual display for isolated parallel package runs.
    let mut ephemeral_vd: Option<u32> = None;
    let mut auto_vd: Option<u32> = None;
    let mut setup_err: Option<anyhow::Error> = None;

    if !skip_ephemeral_vd {
        if let Some(spec_str) = cli.virtual_display.as_deref() {
            match parse_virtual_display_spec(spec_str) {
                Ok(spec) => match sess.create_virtual_display(None, &spec, true).await {
                    Ok(did) => {
                        ephemeral_vd = Some(did);
                        if let Some(lease) = ch_lease.as_mut() {
                            if let Err(err) = lease.attach_display(did).await {
                                eprintln!(
                                    "[papz-mobile ch] warning: failed to attach display {did} to lease: {err}"
                                );
                            }
                        }
                    }
                    Err(err) => setup_err = Some(err),
                },
                Err(err) => setup_err = Some(err),
            }
        } else if let Some(did) = cli.display_id {
            if let Some(lease) = ch_lease.as_mut() {
                if let Err(err) = lease.attach_display(did).await {
                    eprintln!(
                        "[papz-mobile ch] warning: failed to attach display {did} to lease: {err}"
                    );
                }
            }
        } else if let Some(lease) = ch_lease.as_mut() {
            if let SlotMode::VirtualDisplay { package } = lease.slot_mode().clone() {
                let eligible = ch_classification
                    .as_ref()
                    .is_some_and(|(op, _)| broker::is_auto_vdisplay_op(op));
                if eligible && !sess.policy.read_only {
                    // Auto virtual displays are Android-only (`papz-helper.dex`); skip on iOS
                    // targets so `launch`/`snap`/`audit` do not emit a spurious warning.
                    // Resolving via `select_device` (already broker-managed) populates `active_ios`
                    // and marks `device_resolved = true`, avoiding a second discovery round-trip.
                    let target_platform = match ch_target_platform {
                        Some(p) => Some(p),
                        None => sess
                            .select_device(serial_hint.as_deref())
                            .await
                            .ok()
                            .map(|info| info.platform),
                    };
                    if should_attempt_auto_virtual_display(target_platform) {
                        let spec = broker::default_auto_virtual_display_spec(
                            &sess.config.clearinghouse,
                            &package,
                        );
                        match sess.create_virtual_display(None, &spec, true).await {
                            Ok(did) => {
                                sess.set_active_display(Some(did));
                                if let Err(err) = lease.attach_display(did).await {
                                    eprintln!(
                                        "[papz-mobile ch] warning: failed to attach auto virtual display {did} to lease: {err}"
                                    );
                                }
                                auto_vd = Some(did);
                                // Standalone inspection commands do not launch the package themselves;
                                // launch onto the freshly created virtual display so `snap`/`shot`/`audit`
                                // captures the target app instead of an empty black display.
                                let standalone_inspect = matches!(
                                    cli.command,
                                    Commands::Snap { .. }
                                        | Commands::Shot { .. }
                                        | Commands::Audit { .. }
                                );
                                if standalone_inspect {
                                    match sess.launch(None, Some(&package), None, None).await {
                                        Ok(_) => {
                                            tokio::time::sleep(std::time::Duration::from_millis(
                                                500,
                                            ))
                                            .await;
                                        }
                                        Err(err) => {
                                            eprintln!(
                                                "[papz-mobile ch] warning: auto-launch of {package} on virtual display {did} failed: {err}"
                                            );
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                eprintln!(
                                    "[papz-mobile ch] warning: auto virtual display creation failed for {package} ({err}); continuing on Display 0"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Dispatch command, then tear down virtual displays BEFORE releasing the Clearing House lease.
    let cmd_res = match setup_err {
        Some(err) => Err(err),
        None => {
            run_cli_command(
                &mut sess,
                cli.command,
                &ch_opts,
                mode,
                loaded.source_path.as_ref(),
            )
            .await
        }
    };

    if let Some(vd_id) = auto_vd {
        let _ = sess.destroy_virtual_display(None, vd_id).await;
    }
    if let Some(vd_id) = ephemeral_vd {
        let _ = sess.destroy_virtual_display(None, vd_id).await;
    }
    if let Some(lease) = ch_lease {
        let _ = lease.release().await;
    }
    sess.set_broker_managed(false);
    sess.release_remote_lease().await;
    cmd_res
}

async fn run_cli_command(
    sess: &mut MobileSession,
    command: Commands,
    ch_opts: &broker::CliBrokerOptions,
    mode: OutputMode,
    config_source_path: Option<&PathBuf>,
) -> Result<()> {
    match command {
        Commands::Doctor { hw_report } => {
            let ver = sess.adb.server_version().await.ok();
            let ios_report = sess.diagnose_ios().await;
            let devices = sess.list_all_devices().await.unwrap_or_default();
            let cfg_src = config_source_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "defaults".to_string());
            let adb_addr = sess.adb.addr();
            if hw_report {
                let hw_entries = collect_android_hw_reports(sess, &devices).await;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&build_doctor_hw_json(
                            &adb_addr,
                            ver,
                            &ios_report,
                            &cfg_src,
                            sess.policy.read_only,
                            &devices,
                            &hw_entries,
                        ))?
                    ),
                    OutputMode::Ai => print!(
                        "{}",
                        format_doctor_hw_ai(
                            &adb_addr,
                            ver,
                            &ios_report,
                            sess.policy.read_only,
                            &devices,
                            &hw_entries,
                        )
                    ),
                    OutputMode::Human => print!(
                        "{}",
                        format_doctor_hw_human(
                            &adb_addr,
                            ver,
                            &ios_report,
                            &cfg_src,
                            sess.policy.read_only,
                            &devices,
                            &hw_entries,
                        )
                    ),
                }
            } else {
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&build_doctor_json(
                            &adb_addr,
                            ver,
                            &ios_report,
                            &cfg_src,
                            sess.policy.read_only,
                            &devices,
                        ))?
                    ),
                    OutputMode::Ai => print!(
                        "{}",
                        format_doctor_ai(
                            &adb_addr,
                            ver,
                            &ios_report,
                            sess.policy.read_only,
                            &devices,
                        )
                    ),
                    OutputMode::Human => print!(
                        "{}",
                        format_doctor_human(
                            &adb_addr,
                            ver,
                            &ios_report,
                            &cfg_src,
                            sess.policy.read_only,
                            &devices,
                        )
                    ),
                }
            }
        }
        Commands::Devices => {
            let devices = sess.list_all_devices().await?;
            let android_count = devices
                .iter()
                .filter(|d| d.platform == Platform::Android)
                .count();
            let ios_count = devices
                .iter()
                .filter(|d| d.platform == Platform::Ios)
                .count();
            match mode {
                OutputMode::Json => {
                    if devices.is_empty() {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "devices": devices,
                                "hint": empty_devices_hint(),
                                "next_steps": empty_devices_hints(),
                            }))?
                        );
                    } else {
                        println!("{}", serde_json::to_string_pretty(&devices)?);
                    }
                }
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=devices total={} android={} ios={} adb={}",
                        devices.len(),
                        android_count,
                        ios_count,
                        sess.adb.addr()
                    );
                    println!(
                        "#devices[{}/{}]\tserial\tplatform\ttransport\tstate\tmodel",
                        devices.len(),
                        devices.len()
                    );
                    for d in &devices {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&d.serial),
                            d.platform,
                            d.transport,
                            d.state,
                            sanitize_field(d.model.as_deref().unwrap_or("-"))
                        );
                    }
                    if devices.is_empty() {
                        println!("> hint={:?}", empty_devices_hint());
                    }
                }
                OutputMode::Human => {
                    if devices.is_empty() {
                        println!("No connected Android or iOS devices.");
                        for step in empty_devices_hints() {
                            println!("  - {step}");
                        }
                    } else {
                        for d in &devices {
                            println!(
                                "{:<36} platform={:<8} {:<10} {:<12} {}",
                                d.serial,
                                d.platform,
                                d.transport,
                                d.state,
                                d.model.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
            }
        }
        Commands::Connect { address } => {
            let reply = sess.connect_wireless(&address).await?;
            print_simple(mode, "connect", &reply, json!({ "address": address, "reply": reply }))?;
        }
        Commands::Tunnel {
            port,
            local,
            list,
            remove,
            remove_all,
        } => {
            let dev = sess.active_device(None).await?;
            let serial = dev.serial().to_string();
            if remove_all {
                sess.adb.remove_all_reverses(&serial).await?;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        json!({ "ok": true, "serial": serial, "action": "remove_all" })
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=tunnel ok=true action=remove_all serial={}",
                        sanitize_field(&serial)
                    ),
                    OutputMode::Human => println!("Removed all reverse tunnels on {serial}"),
                }
            } else if let Some(remote_port) = remove {
                sess.adb.remove_reverse(&serial, remote_port).await?;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        json!({ "ok": true, "serial": serial, "action": "remove", "remote_port": remote_port })
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=tunnel ok=true action=remove serial={} remote_port={}",
                        sanitize_field(&serial),
                        remote_port
                    ),
                    OutputMode::Human => {
                        println!("Removed reverse tunnel tcp:{remote_port} on {serial}")
                    }
                }
            } else if let Some(remote_port) = if list { None } else { port } {
                let local_port = local.unwrap_or(remote_port);
                let bound = sess.adb.reverse_port(&serial, remote_port, local_port).await?;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        json!({
                            "ok": true,
                            "serial": serial,
                            "action": "add",
                            "remote_port": bound,
                            "local_port": local_port,
                            "device_url": format!("http://127.0.0.1:{bound}")
                        })
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=tunnel ok=true action=add serial={} remote_port={} local_port={} url=http://127.0.0.1:{}",
                        sanitize_field(&serial),
                        bound,
                        local_port,
                        bound
                    ),
                    OutputMode::Human => println!(
                        "Tunnel active on {serial}: device 127.0.0.1:{bound} -> host 127.0.0.1:{local_port}"
                    ),
                }
            } else {
                let tunnels = sess.adb.list_reverses(&serial).await?;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "serial": serial,
                            "tunnels": tunnels
                        }))?
                    ),
                    OutputMode::Ai => {
                        println!(
                            "@papz-mobile cmd=tunnel ok=true action=list serial={} count={}",
                            sanitize_field(&serial),
                            tunnels.len()
                        );
                        println!("#tunnels[{}/{}]\tremote\tlocal", tunnels.len(), tunnels.len());
                        for t in &tunnels {
                            println!("{}\t{}", sanitize_field(&t.remote), sanitize_field(&t.local));
                        }
                    }
                    OutputMode::Human => {
                        if tunnels.is_empty() {
                            println!("No active reverse tunnels on {serial}");
                        } else {
                            println!("Active reverse tunnels on {serial} ({}):", tunnels.len());
                            for t in &tunnels {
                                println!("  device {} -> host {}", t.remote, t.local);
                            }
                        }
                    }
                }
            }
        }
        Commands::Disconnect { address } => {
            let reply = sess.disconnect_wireless(&address).await?;
            print_simple(mode, "disconnect", &reply, json!({ "address": address, "reply": reply }))?;
        }
        Commands::Pair { address, code } => {
            let reply = sess.pair_wireless(&address, &code).await?;
            print_simple(mode, "pair", &reply, json!({ "address": address, "reply": reply }))?;
        }
        Commands::Info => {
            let details = sess.probe_details(None).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&details)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=info serial={} os={} api={} screen={}x{} dpi={} pkg={}",
                        sanitize_field(&details.info.serial),
                        sanitize_field(details.os_version.as_deref().unwrap_or("-")),
                        details.api_level.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                        details.screen_width.unwrap_or(0),
                        details.screen_height.unwrap_or(0),
                        details.density_dpi.unwrap_or(0),
                        sanitize_field(details.foreground_package.as_deref().unwrap_or("-"))
                    );
                }
                OutputMode::Human => println!("{}", serde_json::to_string_pretty(&details)?),
            }
        }
        Commands::Snap {
            all,
            max_chars,
            package: _,
        } => {
            let (snap, text) = sess.snapshot(None, false, all, max_chars).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&snap)?),
                OutputMode::Ai | OutputMode::Human => print!("{text}"),
            }
        }
        Commands::Shot {
            out,
            ref_id,
            clip,
            format,
            quality,
            max_dimension,
            settle,
            package: _,
        } => {
            let parsed_clip = clip.as_deref().map(parse_clip_spec).transpose()?;
            let (img, hint) = sess
                .screenshot_cropped(
                    None,
                    ref_id.as_deref(),
                    parsed_clip,
                    format.as_deref(),
                    quality,
                    max_dimension,
                    settle,
                    Some(&out),
                )
                .await?;
            let hint_line = hint.format_one_line();
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": out,
                        "width": img.width,
                        "height": img.height,
                        "mime": img.mime_type,
                        "bytes": img.bytes.len(),
                        "dhash": img.dhash,
                        "coord_scale": hint,
                        "coord_hint": hint_line
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=shot path={} w={} h={} mime={} bytes={} dhash={} hint={}",
                    sanitize_field(&out.display().to_string()),
                    img.width,
                    img.height,
                    img.mime_type,
                    img.bytes.len(),
                    img.dhash,
                    sanitize_field(&hint_line)
                ),
                OutputMode::Human => {
                    println!(
                        "Saved {} ({}x{}, {}, {} bytes, dhash={})",
                        out.display(),
                        img.width,
                        img.height,
                        img.mime_type,
                        img.bytes.len(),
                        img.dhash
                    );
                    println!("  {hint_line}");
                }
            }
        }
        Commands::Annotate {
            out,
            format,
            max_dimension,
            max_marks,
        } => {
            let (_, annotated) = sess
                .annotate(None, format.as_deref(), None, max_dimension, max_marks, Some(&out))
                .await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "path": out,
                        "width": annotated.image.width,
                        "height": annotated.image.height,
                        "marks": annotated.marks
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=annotate path={} w={} h={} marks={}",
                        sanitize_field(&out.display().to_string()),
                        annotated.image.width,
                        annotated.image.height,
                        annotated.marks.len()
                    );
                    println!(
                        "#marks[{}/{}]\tmark\tref\trole\tlabel\tx\ty",
                        annotated.marks.len(),
                        annotated.marks.len()
                    );
                    for m in &annotated.marks {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            m.mark,
                            m.ref_id,
                            m.role,
                            sanitize_field(&m.label),
                            m.center_x,
                            m.center_y
                        );
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Saved {} ({}x{}, {} marks)",
                        out.display(),
                        annotated.image.width,
                        annotated.image.height,
                        annotated.marks.len()
                    );
                    for m in &annotated.marks {
                        println!(
                            "  [{}] ({}) {} {:?} @({},{})",
                            m.mark, m.ref_id, m.role, m.label, m.center_x, m.center_y
                        );
                    }
                }
            }
        }
        Commands::Tap {
            target,
            y,
            test_tag,
            long_press_ms,
            input_mode,
            package: _,
        } => {
            let parsed_input_mode = InputMode::from_str(&input_mode)?;
            if parsed_input_mode == InputMode::Uhid {
                let target_str = target.ok_or_else(|| {
                    anyhow::anyhow!("tap --input-mode uhid requires numeric X and Y coordinates")
                })?;
                let y_coord = y.ok_or_else(|| {
                    anyhow::anyhow!("tap --input-mode uhid requires numeric Y coordinate")
                })?;
                let x_coord = target_str.parse::<i32>().map_err(|_| {
                    anyhow::anyhow!("expected numeric X coordinate, got {target_str:?}")
                })?;
                let dev = sess.active_device(None).await?;
                let (w, h) = dev.screen_size().await.unwrap_or((1080, 1920));
                let nx = ((x_coord.max(0) as f64 / w.max(1) as f64) * 32_767.0)
                    .round()
                    .clamp(0.0, 32_767.0) as u16;
                let ny = ((y_coord.max(0) as f64 / h.max(1) as f64) * 32_767.0)
                    .round()
                    .clamp(0.0, 32_767.0) as u16;
                let disp = sess.active_display_id();
                dev.uhid_open(9001, UhidKind::Touch, disp).await?;
                tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                dev.uhid_touch_tap(9001, nx, ny, long_press_ms.unwrap_or(25))
                    .await?;
                print_simple(
                    mode,
                    "tap",
                    &format!("tapped ({x_coord},{y_coord}) via /dev/uhid"),
                    json!({ "target": target_str, "x": x_coord, "y": y_coord, "input_mode": "uhid" }),
                )?;
            } else {
                let (target_label, (tx, ty)) = if let Some(tag) = test_tag {
                    if target.is_some() || y.is_some() {
                        bail!("cannot combine --test-tag with positional target/coordinates");
                    }
                    let sel = UiSelector {
                        test_tag: Some(tag.clone()),
                        ..UiSelector::default()
                    };
                    let coords = sess
                        .tap_ex(None, None, Some(&sel), None, false, long_press_ms)
                        .await?;
                    (format!("test_tag:{tag}"), coords)
                } else {
                    let target_str = target.ok_or_else(|| {
                        anyhow::anyhow!(
                            "tap requires a target ref, (x, y) coordinates, or --test-tag"
                        )
                    })?;
                    let coords = if let Some(y_coord) = y {
                        let x_coord = target_str.parse::<i32>().map_err(|_| {
                            anyhow::anyhow!(
                                "expected numeric X coordinate before Y ({y_coord}), got {target_str:?}"
                            )
                        })?;
                        sess.tap(None, None, Some((x_coord, y_coord)), long_press_ms)
                            .await?
                    } else {
                        sess.tap(None, Some(&target_str), None, long_press_ms)
                            .await?
                    };
                    (target_str, coords)
                };
                print_simple(
                    mode,
                    "tap",
                    &format!("tapped ({tx},{ty})"),
                    json!({ "target": target_label, "x": tx, "y": ty, "input_mode": parsed_input_mode.to_string() }),
                )?;
            }
        }
        Commands::Type {
            text,
            ref_id,
            test_tag,
            clear,
            submit,
            package: _,
        } => {
            if ref_id.is_some() && test_tag.is_some() {
                bail!("cannot specify both --ref and --test-tag on `type`");
            }
            let sel = test_tag.as_ref().map(|tag| UiSelector {
                test_tag: Some(tag.clone()),
                ..UiSelector::default()
            });
            sess.type_text_ex(None, ref_id.as_deref(), sel.as_ref(), &text, clear, submit)
                .await?;
            print_simple(
                mode,
                "type",
                &format!(
                    "typed {} chars (clear={clear}, submit={submit})",
                    text.chars().count()
                ),
                json!({
                    "ref": ref_id,
                    "test_tag": test_tag,
                    "chars": text.chars().count(),
                    "clear": clear,
                    "submit": submit
                }),
            )?;
        }
        Commands::DoubleTap {
            target,
            y,
            test_tag,
        } => {
            let (target_label, (tx, ty)) = if let Some(tag) = test_tag {
                if target.is_some() || y.is_some() {
                    bail!("cannot combine --test-tag with positional target/coordinates");
                }
                let sel = UiSelector {
                    test_tag: Some(tag.clone()),
                    ..UiSelector::default()
                };
                let coords = sess.double_tap(None, None, Some(&sel), None).await?;
                (format!("test_tag:{tag}"), coords)
            } else {
                let target_str = target.ok_or_else(|| {
                    anyhow::anyhow!(
                        "double-tap requires a target ref, (x, y) coordinates, or --test-tag"
                    )
                })?;
                let coords = if let Some(y_coord) = y {
                    let x_coord = target_str.parse::<i32>().map_err(|_| {
                        anyhow::anyhow!(
                            "expected numeric X coordinate before Y ({y_coord}), got {target_str:?}"
                        )
                    })?;
                    sess.double_tap(None, None, None, Some((x_coord, y_coord)))
                        .await?
                } else {
                    sess.double_tap(None, Some(&target_str), None, None).await?
                };
                (target_str, coords)
            };
            print_simple(
                mode,
                "double-tap",
                &format!("double-tapped ({tx},{ty})"),
                json!({ "target": target_label, "x": tx, "y": ty }),
            )?;
        }
        Commands::Drag {
            from,
            to,
            x2,
            y2,
            duration_ms,
        } => {
            let (sx, sy, ex, ey) = if let (Some(ex), Some(ey)) = (x2, y2) {
                let sx = from.parse::<i32>().map_err(|_| {
                    anyhow::anyhow!("expected numeric x1 before y1 x2 y2, got {from:?}")
                })?;
                let sy = to.parse::<i32>().map_err(|_| {
                    anyhow::anyhow!("expected numeric y1 before x2 y2, got {to:?}")
                })?;
                sess.drag(None, None, None, Some((sx, sy, ex, ey)), duration_ms)
                    .await?
            } else {
                sess.drag(None, Some(&from), Some(&to), None, duration_ms)
                    .await?
            };
            print_simple(
                mode,
                "drag",
                &format!("dragged ({sx},{sy})->({ex},{ey}) {duration_ms}ms"),
                json!({ "x1": sx, "y1": sy, "x2": ex, "y2": ey, "duration_ms": duration_ms }),
            )?;
        }
        Commands::Pinch {
            ref_id,
            cx,
            cy,
            start_dist,
            end_dist,
            duration_ms,
        } => {
            let center = match (cx, cy) {
                (Some(x), Some(y)) => Some((x, y)),
                (None, None) => None,
                _ => bail!("specify both --cx and --cy, or neither"),
            };
            let (px, py) = sess
                .pinch(
                    None,
                    ref_id.as_deref(),
                    center,
                    start_dist,
                    end_dist,
                    duration_ms,
                )
                .await?;
            print_simple(
                mode,
                "pinch",
                &format!("pinched ({px},{py}) {start_dist}->{end_dist}px {duration_ms}ms"),
                json!({ "cx": px, "cy": py, "start_dist": start_dist, "end_dist": end_dist, "duration_ms": duration_ms }),
            )?;
        }
        Commands::ScrollTo {
            text,
            resource_id,
            test_tag,
            role,
            regex,
            index,
            direction,
            max_scrolls,
            duration_ms,
        } => {
            let dir = SwipeDirection::parse(&direction).ok_or_else(|| {
                anyhow::anyhow!("invalid direction '{direction}' (use up|down|left|right)")
            })?;
            let sel = UiSelector {
                text,
                resource_id,
                test_tag,
                role,
                regex,
                index,
                ..UiSelector::default()
            };
            let m = sess
                .scroll_to(None, &sel, dir, max_scrolls, duration_ms)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&m)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=scroll-to ok=true ref={} role={} x={} y={} scrolls={} restabilized={} label={}",
                    m.ref_id,
                    m.role,
                    m.center_x,
                    m.center_y,
                    m.scrolls,
                    m.restabilized,
                    sanitize_field(&m.label)
                ),
                OutputMode::Human => println!(
                    "Found {} ({} {:?}) @({},{}) after {} scrolls (restabilized={})",
                    m.ref_id, m.role, m.label, m.center_x, m.center_y, m.scrolls, m.restabilized
                ),
            }
        }
        Commands::HideKeyboard => {
            sess.hide_keyboard(None).await?;
            print_simple(
                mode,
                "hide-keyboard",
                "keyboard dismissed (if visible)",
                json!({ "ok": true }),
            )?;
        }
        Commands::Clipboard { action } => match action {
            ClipboardAction::Get => {
                let text = sess.clipboard_get(None).await?;
                match mode {
                    OutputMode::Json => {
                        println!("{}", serde_json::to_string_pretty(&json!({ "text": text }))?)
                    }
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=clipboard-get chars={} text={}",
                        text.chars().count(),
                        sanitize_field(&text)
                    ),
                    OutputMode::Human => println!("{text}"),
                }
            }
            ClipboardAction::Set { text } => {
                sess.clipboard_set(None, &text).await?;
                print_simple(
                    mode,
                    "clipboard-set",
                    &format!("clipboard set ({} chars)", text.chars().count()),
                    json!({ "ok": true, "chars": text.chars().count() }),
                )?;
            }
        },
        Commands::Push {
            local,
            remote,
            media_scan,
        } => {
            let bytes = sess.push_file(None, &local, &remote).await?;
            let scan_out = if media_scan {
                Some(sess.media_scan(None, &remote).await?)
            } else {
                None
            };
            print_simple(
                mode,
                "push",
                &format!("pushed {} -> {} ({bytes} bytes)", local.display(), remote),
                json!({
                    "local": local,
                    "remote": remote,
                    "bytes": bytes,
                    "media_scan": scan_out
                }),
            )?;
        }
        Commands::Pull { remote, local } => {
            let bytes = sess.pull_file(None, &remote, &local).await?;
            print_simple(
                mode,
                "pull",
                &format!("pulled {} -> {} ({bytes} bytes)", remote, local.display()),
                json!({ "remote": remote, "local": local, "bytes": bytes }),
            )?;
        }
        Commands::AppClear { package } => {
            let res = sess.clear_app_data(None, &package).await?;
            print_simple(
                mode,
                "app-clear",
                &format!("cleared {package}: {res}"),
                json!({ "package": package, "result": res }),
            )?;
        }
        Commands::Packages { third_party, top } => {
            let pkgs = sess.list_packages(None, third_party).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&pkgs)?),
                OutputMode::Ai => {
                    let total = pkgs.len();
                    let shown = total.min(top.max(1));
                    println!(
                        "@papz-mobile cmd=packages total={} third_party={}",
                        total, third_party
                    );
                    println!("#packages[{shown}/{total}]\tpackage");
                    for p in pkgs.iter().take(shown) {
                        println!("{}", sanitize_field(p));
                    }
                    if total > shown {
                        println!(
                            "> omitted={} next=\"papz-mobile packages --top {} --ai\"",
                            total - shown,
                            total
                        );
                    }
                }
                OutputMode::Human => {
                    for p in &pkgs {
                        println!("{p}");
                    }
                }
            }
        }
        Commands::Uninstall { package } => {
            let res = sess.uninstall_package(None, &package).await?;
            print_simple(
                mode,
                "uninstall",
                &format!("uninstalled {package}: {res}"),
                json!({ "package": package, "result": res }),
            )?;
        }
        Commands::Permission { action } => match action {
            PermissionAction::Grant {
                package,
                permission,
            } => {
                sess.grant_permission(None, &package, &permission).await?;
                print_simple(
                    mode,
                    "permission-grant",
                    &format!("granted {permission} to {package}"),
                    json!({ "package": package, "permission": permission, "action": "grant" }),
                )?;
            }
            PermissionAction::Revoke {
                package,
                permission,
            } => {
                sess.revoke_permission(None, &package, &permission).await?;
                print_simple(
                    mode,
                    "permission-revoke",
                    &format!("revoked {permission} from {package}"),
                    json!({ "package": package, "permission": permission, "action": "revoke" }),
                )?;
            }
        },
        Commands::Orientation { mode: orient_mode } => {
            sess.set_orientation(None, &orient_mode).await?;
            print_simple(
                mode,
                "orientation",
                &format!("orientation={orient_mode}"),
                json!({ "orientation": orient_mode }),
            )?;
        }
        Commands::DemoMode { state } => {
            let enabled = parse_toggle_state(&state)?;
            sess.set_demo_mode(None, enabled).await?;
            print_simple(
                mode,
                "demo-mode",
                &format!("demo_mode={enabled}"),
                json!({ "enabled": enabled }),
            )?;
        }
        Commands::Animations { state } => {
            let enabled = parse_toggle_state(&state)?;
            sess.set_animations_enabled(None, enabled).await?;
            print_simple(
                mode,
                "animations",
                &format!("animations={enabled}"),
                json!({ "enabled": enabled }),
            )?;
        }
        Commands::Notifications { limit, top } => {
            let notifs = sess.read_notifications(None, limit).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&notifs)?),
                OutputMode::Ai => {
                    let total = notifs.len();
                    let shown = total.min(top.max(1));
                    println!("@papz-mobile cmd=notifications total={total}");
                    println!("#notifications[{shown}/{total}]\tpackage\ttitle\ttext\tpost_time");
                    for n in notifs.iter().take(shown) {
                        println!(
                            "{}\t{}\t{}\t{}",
                            sanitize_field(&n.package),
                            sanitize_field(&n.title),
                            sanitize_field(&n.text),
                            n.post_time
                        );
                    }
                    if total > shown {
                        println!(
                            "> omitted={} next=\"papz-mobile notifications --limit {} --top {} --ai\"",
                            total - shown,
                            limit,
                            total
                        );
                    }
                }
                OutputMode::Human => {
                    if notifs.is_empty() {
                        println!("No active notifications.");
                    } else {
                        for n in &notifs {
                            println!("  [{}] {} — {}", n.package, n.title, n.text);
                        }
                    }
                }
            }
        }
        Commands::Location { action, lat, lon } => match action {
            Some(LocationAction::PlayGpx {
                path,
                speed_mps,
                step_ms,
                max_points,
            }) => {
                let rep = sess
                    .location_play_gpx(None, &path, speed_mps, step_ms, max_points)
                    .await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&rep)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=location-play-gpx backend={} waypoints={} interpolated={} played={} capped={} elapsed_ms={} path={}",
                        sanitize_field(&rep.backend),
                        rep.waypoints_parsed,
                        rep.fixes_interpolated,
                        rep.fixes_played,
                        rep.capped,
                        rep.elapsed_ms,
                        sanitize_field(&rep.path.display().to_string())
                    ),
                    OutputMode::Human => {
                        println!(
                            "Played {}/{} GPX fixes via {} in {} ms (waypoints={}, capped={})",
                            rep.fixes_played,
                            rep.fixes_interpolated,
                            rep.backend,
                            rep.elapsed_ms,
                            rep.waypoints_parsed,
                            rep.capped
                        );
                        if let Some(last) = &rep.last_fix {
                            println!(
                                "  final fix: lat={:.6}, lon={:.6}, alt={:.1}m, speed={:.2}m/s",
                                last.lat, last.lon, last.altitude_m, last.speed_mps
                            );
                        }
                    }
                }
            }
            None => {
                let (Some(lat_v), Some(lon_v)) = (lat, lon) else {
                    bail!(
                        "location requires either `<lat> <lon>` or `play-gpx <path>` (try `papz-mobile location --help`)"
                    );
                };
                sess.set_mock_location(None, lat_v, lon_v).await?;
                print_simple(
                    mode,
                    "location",
                    &format!("mock GPS set to {lat_v:.6},{lon_v:.6}"),
                    json!({ "lat": lat_v, "lon": lon_v }),
                )?;
            }
        },
        Commands::Voice { action } => match action {
            VoiceAction::Providers => {
                let providers = sess.voice_providers_with_device().await;
                let available = providers.iter().filter(|p| p.available).count();
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&providers)?),
                    OutputMode::Ai => {
                        println!(
                            "@papz-mobile cmd=voice-providers total={} available={}",
                            providers.len(),
                            available
                        );
                        println!(
                            "#providers[{}/{}]\tname\tkind\tavailable\tlicense\tpath",
                            providers.len(),
                            providers.len()
                        );
                        for p in &providers {
                            println!(
                                "{}\t{}\t{}\t{}\t{}",
                                sanitize_field(&p.name),
                                sanitize_field(&p.kind),
                                p.available,
                                sanitize_field(&p.license),
                                sanitize_field(p.binary_path.as_deref().unwrap_or("-"))
                            );
                        }
                    }
                    OutputMode::Human => {
                        println!(
                            "Voice providers ({available}/{} available):",
                            providers.len()
                        );
                        for p in &providers {
                            let mark = if p.available { "OK  " } else { "MISS" };
                            let path_str = p.binary_path.as_deref().unwrap_or("built-in/none");
                            println!(
                                "  [{mark}] {:<24} {:<4} {:<20} {}",
                                p.name, p.kind, p.license, path_str
                            );
                        }
                    }
                }
            }
            VoiceAction::Voices { lang } => {
                let catalog = sess.voice_list_voices(lang.as_deref()).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&catalog)?),
                    OutputMode::Ai => {
                        println!(
                            "@papz-mobile cmd=voice-voices engine={} total={} lang={}",
                            sanitize_field(&catalog.engine),
                            catalog.voices.len(),
                            sanitize_field(lang.as_deref().unwrap_or("-"))
                        );
                        println!(
                            "#voices[{}/{}]\tname\tlocale\tquality\tlatency",
                            catalog.voices.len(),
                            catalog.voices.len()
                        );
                        for v in &catalog.voices {
                            println!(
                                "{}\t{}\t{}\t{}",
                                sanitize_field(&v.name),
                                sanitize_field(&v.locale),
                                v.quality,
                                v.latency
                            );
                        }
                    }
                    OutputMode::Human => {
                        println!(
                            "Android TTS engine: {} ({} offline voice(s))",
                            catalog.engine,
                            catalog.voices.len()
                        );
                        for v in &catalog.voices {
                            println!(
                                "  {:<32} {:<10} quality={} latency={}",
                                v.name, v.locale, v.quality, v.latency
                            );
                        }
                    }
                }
            }
            VoiceAction::Synth {
                text,
                out,
                lang,
                voice,
                rate,
                pitch,
                provider,
            } => {
                let res = sess
                    .voice_synth_to_wav(
                        &text,
                        &out,
                        lang.as_deref(),
                        voice.as_deref(),
                        rate,
                        pitch,
                        provider.as_deref(),
                    )
                    .await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&res)?),
                    OutputMode::Ai => {
                        println!(
                            "@papz-mobile cmd=voice-synth engine={} path={} sr={} dur_ms={} elapsed_ms={} bytes={}",
                            sanitize_field(&res.engine),
                            sanitize_field(&res.path.display().to_string()),
                            res.sample_rate,
                            res.duration_ms,
                            res.elapsed_ms,
                            res.bytes
                        );
                    }
                    OutputMode::Human => {
                        println!(
                            "Synthesized WAV [{}]: {} ({}ms @ {}Hz, {} bytes, {}ms)",
                            res.engine,
                            res.path.display(),
                            res.duration_ms,
                            res.sample_rate,
                            res.bytes,
                            res.elapsed_ms
                        );
                    }
                }
            }
            VoiceAction::Transcribe {
                wav_path,
                lang,
                provider,
            } => {
                let tr = sess
                    .voice_transcribe_wav(&wav_path, lang.as_deref(), provider.as_deref())
                    .await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&tr)?),
                    OutputMode::Ai => {
                        println!(
                            "@papz-mobile cmd=voice-transcribe provider={} elapsed_ms={} text={}",
                            sanitize_field(&tr.provider),
                            tr.elapsed_ms,
                            sanitize_field(&tr.text)
                        );
                    }
                    OutputMode::Human => {
                        println!(
                            "Transcript [{}] ({}ms): {:?}",
                            tr.provider, tr.elapsed_ms, tr.text
                        );
                    }
                }
            }
            VoiceAction::Speak(args) => {
                let VoiceSpeakArgs {
                    text,
                    wav,
                    tone_hz,
                    duration_ms,
                    provider,
                    voice,
                    lang,
                    rate,
                    pitch,
                    package,
                    pad_ms,
                    snr_db,
                    route,
                    listen_reply,
                    reply_ms,
                    verify_tone_hz,
                    transcribe,
                    stt_provider,
                    save_wav,
                } = *args;
                let parsed_route = AudioRouteKind::from_str(&route)?;
                let req = VoiceSpeakRequest {
                    text,
                    wav_path: wav,
                    tone_hz,
                    duration_ms,
                    provider,
                    voice,
                    lang,
                    rate,
                    pitch,
                    package,
                    pad_ms,
                    snr_db,
                    route: parsed_route,
                    listen_reply,
                    reply_ms,
                    verify_tone_hz,
                    transcribe,
                    stt_provider,
                    save_wav,
                };
                let rep = sess.voice_speak(None, req).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&rep)?),
                    OutputMode::Ai => {
                        let rms = rep
                            .reply_report
                            .as_ref()
                            .map(|r| format!("{:.1}", r.rms_dbfs))
                            .unwrap_or_else(|| "-".to_string());
                        let speech = rep
                            .reply_report
                            .as_ref()
                            .map(|r| r.has_speech.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let transcript = rep
                            .transcript
                            .as_ref()
                            .map(|t| sanitize_field(&t.text))
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "@papz-mobile cmd=voice-speak route={} source={} injected_ms={} samples={} sr={} reply_rms={} reply_speech={} transcript={} detail={}",
                            rep.route_used,
                            sanitize_field(&rep.source),
                            rep.injected_duration_ms,
                            rep.injected_samples,
                            rep.sample_rate,
                            rms,
                            speech,
                            transcript,
                            sanitize_field(&rep.detail)
                        );
                    }
                    OutputMode::Human => {
                        println!(
                            "Voice speak [{}] source={} injected={}ms ({} samples @ {}Hz)",
                            rep.route_used,
                            rep.source,
                            rep.injected_duration_ms,
                            rep.injected_samples,
                            rep.sample_rate
                        );
                        println!("  detail: {}", rep.detail);
                        if let Some(rr) = &rep.reply_report {
                            println!(
                                "  reply:  {}ms rms={:.1}dBFS peak={:.1}dBFS speech={} ({}ms)",
                                rr.duration_ms,
                                rr.rms_dbfs,
                                rr.peak_dbfs,
                                rr.has_speech,
                                rr.speech_duration_ms
                            );
                            if let (Some(hz), Some(db)) = (rr.target_tone_hz, rr.target_tone_db) {
                                println!("  tone:   {hz:.1}Hz = {db:.1}dBFS");
                            }
                        }
                        if let Some(wp) = &rep.reply_wav_path {
                            println!("  wav:    {}", wp.display());
                        }
                        if let Some(tr) = &rep.transcript {
                            println!("  stt:    [{}] {:?}", tr.provider, tr.text);
                        } else if let Some(err) = &rep.transcript_error {
                            println!("  stt:    unavailable ({err})");
                        }
                    }
                }
            }
            VoiceAction::Capture {
                usage,
                duration_ms,
                package,
                verify_tone_hz,
                transcribe,
                lang,
                stt_provider,
                save_wav,
            } => {
                let parsed_usage = AudioUsage::from_str(&usage)
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let req = AudioCaptureRequest {
                    usage: parsed_usage,
                    duration_ms,
                    sample_rate: 16_000,
                    package,
                    verify_tone_hz,
                    transcribe,
                    stt_provider,
                    lang,
                    save_wav,
                };
                let cap = sess.audio_capture(None, req).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&cap)?),
                    OutputMode::Ai => {
                        let tone_db = cap
                            .report
                            .target_tone_db
                            .map(|d| format!("{d:.1}"))
                            .unwrap_or_else(|| "-".to_string());
                        let transcript = cap
                            .transcript
                            .as_ref()
                            .map(|t| sanitize_field(&t.text))
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "@papz-mobile cmd=voice-capture usage={} dur_ms={} sr={} rms_dbfs={:.1} peak_dbfs={:.1} clip={:.4} speech={} speech_ms={} tone_db={} wav={} transcript={}",
                            cap.usage,
                            cap.report.duration_ms,
                            cap.report.sample_rate,
                            cap.report.rms_dbfs,
                            cap.report.peak_dbfs,
                            cap.report.clipping_ratio,
                            cap.report.has_speech,
                            cap.report.speech_duration_ms,
                            tone_db,
                            cap.wav_path
                                .as_ref()
                                .map(|p| sanitize_field(&p.display().to_string()))
                                .unwrap_or_else(|| "-".to_string()),
                            transcript
                        );
                    }
                    OutputMode::Human => {
                        println!(
                            "Captured {}ms ({}Hz, usage={}, uid={:?}): rms={:.1}dBFS peak={:.1}dBFS clip={:.3}% speech={} ({}ms)",
                            cap.report.duration_ms,
                            cap.report.sample_rate,
                            cap.usage,
                            cap.uid,
                            cap.report.rms_dbfs,
                            cap.report.peak_dbfs,
                            cap.report.clipping_ratio * 100.0,
                            cap.report.has_speech,
                            cap.report.speech_duration_ms
                        );
                        if let (Some(hz), Some(db)) =
                            (cap.report.target_tone_hz, cap.report.target_tone_db)
                        {
                            println!("  tone:   {hz:.1}Hz = {db:.1}dBFS");
                        }
                        if let Some(wp) = &cap.wav_path {
                            println!("  wav:    {}", wp.display());
                        }
                        if let Some(tr) = &cap.transcript {
                            println!("  stt:    [{}] {:?}", tr.provider, tr.text);
                        } else if let Some(err) = &cap.transcript_error {
                            println!("  stt:    unavailable ({err})");
                        }
                    }
                }
            }
        },
        Commands::Camera { action } => match action {
            CameraAction::Inject { image_path } => {
                let rep = sess.camera_inject(None, &image_path).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&rep)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=camera-inject injected={} route={} mime={} bytes={} detail={} hint={}",
                        rep.injected,
                        sanitize_field(&rep.route),
                        sanitize_field(&rep.mime_type),
                        rep.bytes,
                        sanitize_field(&rep.detail),
                        sanitize_field(rep.hint.as_deref().unwrap_or("-"))
                    ),
                    OutputMode::Human => {
                        println!(
                            "Camera inject [{}] injected={} ({}, {} bytes): {}",
                            rep.route, rep.injected, rep.mime_type, rep.bytes, rep.detail
                        );
                        if let Some(hint) = &rep.hint {
                            println!("  hint: {hint}");
                        }
                    }
                }
            }
            CameraAction::List => {
                let dev = sess.active_device(None).await?;
                let cams = dev.camera_list().await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&cams)?),
                    OutputMode::Ai => {
                        println!("@papz-mobile cmd=camera-list count={}", cams.len());
                        println!(
                            "#cameras[{}/{}]\tid\tfacing\tmax_size\tflash\tzoom",
                            cams.len(),
                            cams.len()
                        );
                        for c in &cams {
                            println!(
                                "{}\t{}\t{}x{}\t{}\t{}",
                                sanitize_field(&c.id),
                                sanitize_field(&c.facing),
                                c.max_width,
                                c.max_height,
                                c.flash,
                                sanitize_field(&c.zoom_range)
                            );
                        }
                    }
                    OutputMode::Human => {
                        if cams.is_empty() {
                            println!("No cameras reported.");
                        } else {
                            for c in &cams {
                                println!(
                                    "  camera id={} facing={} max={}x{} flash={} zoom={}",
                                    c.id, c.facing, c.max_width, c.max_height, c.flash, c.zoom_range
                                );
                            }
                        }
                    }
                }
            }
            CameraAction::Torch { state } => {
                let on = match state.trim().to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" => true,
                    "off" | "0" | "false" => false,
                    other => bail!("invalid torch state {other:?}; expected `on` or `off`"),
                };
                let dev = sess.active_device(None).await?;
                dev.camera_torch(on).await?;
                print_simple(
                    mode,
                    "camera-torch",
                    &format!("camera torch {}", if on { "on" } else { "off" }),
                    json!({ "ok": true, "torch_on": on }),
                )?;
            }
            CameraAction::Zoom { factor } => {
                let dev = sess.active_device(None).await?;
                dev.camera_zoom(factor).await?;
                print_simple(
                    mode,
                    "camera-zoom",
                    &format!("camera zoom set to {factor:.2}x"),
                    json!({ "ok": true, "zoom": factor }),
                )?;
            }
        },
        Commands::Simulate { action } => {
            let sim_action = match action {
                SimulateAction::Fingerprint { id, remove } => {
                    DeviceSimulateAction::Fingerprint {
                        finger_id: id,
                        remove,
                    }
                }
                SimulateAction::Sensor { name, x, y, z } => {
                    let sensor =
                        EmulatorSensor::from_str(&name).map_err(|e| anyhow::anyhow!("{e}"))?;
                    DeviceSimulateAction::Sensor {
                        sensor,
                        values: [x, y, z],
                    }
                }
                SimulateAction::Shake => DeviceSimulateAction::Shake,
                SimulateAction::Posture { deg } => {
                    DeviceSimulateAction::Posture { hinge_angle_deg: deg }
                }
                SimulateAction::Battery { pct, charging } => DeviceSimulateAction::Battery {
                    level_pct: pct,
                    charging,
                },
            };
            let rep = sess.device_simulate(None, sim_action).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&rep)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=simulate serial={} backend={} action={} detail={}",
                    sanitize_field(&rep.serial),
                    sanitize_field(&rep.backend),
                    sanitize_field(&rep.action),
                    sanitize_field(&rep.detail)
                ),
                OutputMode::Human => println!(
                    "Simulated {} on {} [{}]: {}",
                    rep.action, rep.serial, rep.backend, rep.detail
                ),
            }
        }
        Commands::A11y { action } => match action {
            A11yAction::Talkback {
                duration_ms,
                capture_audio,
                transcribe,
                lang,
            } => {
                let rep = sess
                    .a11y_talkback_sweep(
                        None,
                        duration_ms,
                        capture_audio,
                        transcribe,
                        lang.as_deref(),
                    )
                    .await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&rep)?),
                    OutputMode::Ai => {
                        let rms = rep
                            .audio_report
                            .as_ref()
                            .map(|r| format!("{:.1}", r.rms_dbfs))
                            .unwrap_or_else(|| "-".to_string());
                        let speech = rep
                            .audio_report
                            .as_ref()
                            .map(|r| r.has_speech.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        let transcript = rep
                            .transcript
                            .as_ref()
                            .map(|t| sanitize_field(&t.text))
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "@papz-mobile cmd=a11y-talkback dur_ms={} announcements={} audio_rms={} audio_speech={} transcript={}",
                            rep.duration_ms,
                            rep.announcements.len(),
                            rms,
                            speech,
                            transcript
                        );
                        println!(
                            "#announcements[{}/{}]\tseq\tts_ms\tpackage\ttext",
                            rep.announcements.len(),
                            rep.announcements.len()
                        );
                        for ev in &rep.announcements {
                            println!(
                                "{}\t{}\t{}\t{}",
                                ev.seq,
                                ev.timestamp_ms,
                                sanitize_field(&ev.package),
                                sanitize_field(&ev.text)
                            );
                        }
                    }
                    OutputMode::Human => {
                        println!(
                            "TalkBack sweep ({}ms): {} announcement(s)",
                            rep.duration_ms,
                            rep.announcements.len()
                        );
                        for ev in &rep.announcements {
                            println!("  [#{} {}] {}", ev.seq, ev.package, ev.text);
                        }
                        if let Some(ar) = &rep.audio_report {
                            println!(
                                "  audio:  {}ms rms={:.1}dBFS speech={} ({}ms)",
                                ar.duration_ms, ar.rms_dbfs, ar.has_speech, ar.speech_duration_ms
                            );
                        }
                        if let Some(tr) = &rep.transcript {
                            println!("  stt:    [{}] {:?}", tr.provider, tr.text);
                        } else if let Some(err) = &rep.transcript_error {
                            println!("  stt:    unavailable ({err})");
                        }
                    }
                }
            }
        },
        Commands::Locale { package, tag } => {
            sess.set_app_locale(None, &package, &tag).await?;
            print_simple(
                mode,
                "locale",
                &format!("locale for {package} set to {tag}"),
                json!({ "package": package, "locale": tag }),
            )?;
        }
        Commands::WaitFor {
            query,
            test_tag,
            timeout_ms,
            poll_ms,
        } => {
            let m = if let Some(tag) = test_tag {
                if query.is_some() {
                    bail!("cannot combine positional query with --test-tag on `wait-for`");
                }
                let sel = UiSelector {
                    test_tag: Some(tag),
                    ..UiSelector::default()
                };
                sess.wait_for_selector(None, &sel, timeout_ms, poll_ms)
                    .await?
            } else {
                let q = query.ok_or_else(|| {
                    anyhow::anyhow!("wait-for requires a positional query or --test-tag")
                })?;
                sess.wait_for(None, &q, timeout_ms, poll_ms).await?
            };
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&m)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=wait-for ok=true ref={} role={} x={} y={} elapsed_ms={} attempts={} label={}",
                    m.ref_id,
                    m.role,
                    m.center_x,
                    m.center_y,
                    m.elapsed_ms,
                    m.attempts,
                    sanitize_field(&m.label)
                ),
                OutputMode::Human => println!(
                    "Matched {} ({} {:?}) @({},{}) in {} ms ({} polls)",
                    m.ref_id, m.role, m.label, m.center_x, m.center_y, m.elapsed_ms, m.attempts
                ),
            }
        }
        Commands::AssertText { text, absent } => {
            let detail = sess.assert_text(None, &text, absent).await?;
            print_simple(
                mode,
                "assert-text",
                &detail,
                json!({ "ok": true, "text": text, "absent": absent, "detail": detail }),
            )?;
        }
        Commands::AssertAudit {
            max_errors,
            max_warnings,
            wcag,
            strict_density,
        } => {
            let report = sess
                .audit_with_options(
                    None,
                    papz_mobile_ui::AuditOptions {
                        include_wcag: wcag,
                        strict_density,
                    },
                )
                .await?;
            let pass_err = report.errors <= max_errors;
            let pass_warn = max_warnings.map(|mw| report.warnings <= mw).unwrap_or(true);
            let pass = pass_err && pass_warn;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "pass": pass,
                        "errors": report.errors,
                        "warnings": report.warnings,
                        "max_errors": max_errors,
                        "max_warnings": max_warnings,
                        "wcag_checks": report.wcag_checks.len(),
                        "findings": report.findings
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=assert-audit pass={} errors={} warnings={} max_errors={} wcag_checks={}",
                    pass, report.errors, report.warnings, max_errors, report.wcag_checks.len()
                ),
                OutputMode::Human => println!(
                    "Audit assertion: pass={} (errors={} max={}, warnings={}, wcag_checks={})",
                    pass, report.errors, max_errors, report.warnings, report.wcag_checks.len()
                ),
            }
            if !pass {
                bail!(
                    "audit assertion failed (errors={} max_errors={}, warnings={} max_warnings={:?})",
                    report.errors,
                    max_errors,
                    report.warnings,
                    max_warnings
                );
            }
        }
        Commands::Batch {
            steps,
            continue_on_error,
            record_video,
            record_bitrate,
            record_size,
            package: _,
        } => {
            let parsed = suite::parse_batch_steps(&steps)?;
            if let Some(video_out) = &record_video {
                session::resolve_confined_output_path(video_out)?;
                sess.start_video_recording(None, 180, record_bitrate, record_size.as_deref())
                    .await?;
            }
            let run_res =
                suite::run_batch_steps(sess, "cli-batch", &parsed, continue_on_error).await;
            let stop_res = match &record_video {
                Some(video_out) => Some(sess.stop_video_recording(None, video_out).await),
                None => None,
            };
            let mut report = match run_res {
                Ok(r) => r,
                Err(run_err) => {
                    if let Some(Ok(outcome)) = stop_res {
                        eprintln!(
                            "Saved batch failure video: {} ({} bytes)",
                            outcome.path.display(),
                            outcome.bytes
                        );
                    }
                    return Err(run_err);
                }
            };
            let mut video_err: Option<anyhow::Error> = None;
            if let Some(res) = stop_res {
                match res {
                    Ok(outcome) => {
                        report.video_path = Some(outcome.path);
                        report.video_bytes = Some(outcome.bytes);
                    }
                    Err(e) => {
                        report.video_error = Some(e.to_string());
                        video_err = Some(e);
                    }
                }
            }
            print_suite_report(mode, "batch", &report)?;
            if !report.ok {
                bail!("batch failed ({}/{} steps failed)", report.failed, report.steps.len());
            }
            if let Some(e) = video_err {
                return Err(e);
            }
        }
        Commands::Test {
            file,
            extra_files,
            parallel_tabs,
            continue_on_error,
            trace_out,
            record_video,
            record_bitrate,
            record_size,
            package,
        } => {
            if parallel_tabs && !extra_files.is_empty() {
                if record_video.is_some() {
                    bail!("--record-video cannot be combined with multi-suite --parallel-tabs");
                }
                let mut all_files = Vec::with_capacity(1 + extra_files.len());
                all_files.push(file);
                all_files.extend(extra_files);
                run_parallel_tab_suites(
                    sess,
                    &all_files,
                    package.as_deref(),
                    ch_opts,
                    continue_on_error,
                    trace_out.as_deref(),
                    mode,
                )
                .await?;
            } else {
                let mut all_files = Vec::with_capacity(1 + extra_files.len());
                all_files.push(file);
                all_files.extend(extra_files);
                if record_video.is_some() && all_files.len() > 1 {
                    bail!("--record-video supports a single suite file");
                }
                for suite_file in all_files {
                    let loaded_suite = suite::load_toml_suite(&suite_file)?;
                    if let Some(video_out) = &record_video {
                        session::resolve_confined_output_path(video_out)?;
                        sess.start_video_recording(
                            None,
                            180,
                            record_bitrate,
                            record_size.as_deref(),
                        )
                        .await?;
                    }
                    let run_res = suite::run_test_suite_with_base_dir(
                        sess,
                        &loaded_suite,
                        suite_file.parent(),
                        Some(&suite_file),
                        continue_on_error,
                        trace_out.as_deref(),
                    )
                    .await;
                    let stop_res = match &record_video {
                        Some(video_out) => Some(sess.stop_video_recording(None, video_out).await),
                        None => None,
                    };
                    let mut report = match run_res {
                        Ok(r) => r,
                        Err(run_err) => {
                            if let Some(Ok(outcome)) = stop_res {
                                eprintln!(
                                    "Saved test failure video: {} ({} bytes)",
                                    outcome.path.display(),
                                    outcome.bytes
                                );
                            }
                            return Err(run_err);
                        }
                    };
                    let mut video_err: Option<anyhow::Error> = None;
                    if let Some(res) = stop_res {
                        match res {
                            Ok(outcome) => {
                                report.video_path = Some(outcome.path);
                                report.video_bytes = Some(outcome.bytes);
                            }
                            Err(e) => {
                                report.video_error = Some(e.to_string());
                                video_err = Some(e);
                            }
                        }
                    }
                    print_suite_report(mode, "test", &report)?;
                    let mut artifacts = Vec::new();
                    if let Some(p) = &report.trace_path {
                        artifacts.push(p.display().to_string());
                    }
                    if let Some(p) = &report.video_path {
                        artifacts.push(p.display().to_string());
                    }
                    let _ = RunHistoryStore::default_store().append(&RunHistoryEntry {
                        run_id: String::new(),
                        timestamp_unix: now_unix_secs(),
                        kind: "test".to_string(),
                        name: Some(report.name.clone()),
                        device: sess.active_serial().map(ToString::to_string),
                        platform: None,
                        passed: report.passed,
                        failed: report.failed,
                        ok: report.ok,
                        duration_ms: report.elapsed_ms,
                        mean_ssim: None,
                        artifacts,
                    });
                    if !report.ok {
                        bail!(
                            "test suite {:?} failed ({}/{} steps failed)",
                            report.name,
                            report.failed,
                            report.steps.len()
                        );
                    }
                    if let Some(e) = video_err {
                        return Err(e);
                    }
                }
            }
        }
        Commands::Swipe {
            direction,
            duration_ms,
            package: _,
        } => {
            let dir = SwipeDirection::parse(&direction)
                .ok_or_else(|| anyhow::anyhow!("invalid direction '{direction}' (use up|down|left|right)"))?;
            let (x1, y1, x2, y2) = sess.swipe(None, Some(dir), None, duration_ms).await?;
            print_simple(
                mode,
                "swipe",
                &format!("({x1},{y1})->({x2},{y2}) {duration_ms}ms"),
                json!({ "x1": x1, "y1": y1, "x2": x2, "y2": y2, "duration_ms": duration_ms }),
            )?;
        }
        Commands::Key { key, package: _ } => {
            let parsed = sess.press_key(None, &key).await?;
            print_simple(mode, "key", &format!("{parsed:?}"), json!({ "key": format!("{parsed:?}") }))?;
        }
        Commands::Launch {
            package,
            activity,
            uri,
        } => {
            let out = sess
                .launch(None, package.as_deref(), activity.as_deref(), uri.as_deref())
                .await?;
            print_simple(mode, "launch", &out, json!({ "output": out }))?;
        }
        Commands::Stop { package } => {
            sess.stop_app(None, &package).await?;
            print_simple(mode, "stop", &format!("stopped {package}"), json!({ "package": package }))?;
        }
        Commands::Install {
            apk,
            grant_permissions,
        } => {
            let out = sess.install_apk(None, &apk, grant_permissions).await?;
            print_simple(mode, "install", &out, json!({ "apk": apk, "output": out }))?;
        }
        Commands::Logcat {
            lines,
            package,
            level,
        } => {
            let text = sess
                .logcat(None, lines, package.as_deref(), level.as_deref())
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&json!({ "logcat": text }))?),
                OutputMode::Ai | OutputMode::Human => print!("{text}"),
            }
        }
        Commands::Audit {
            top,
            wcag,
            strict_density,
            package: _,
        } => {
            let report = sess
                .audit_with_options(
                    None,
                    papz_mobile_ui::AuditOptions {
                        include_wcag: wcag,
                        strict_density,
                    },
                )
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => {
                    let total = report.findings.len();
                    let shown = total.min(top.max(1));
                    let wcag_fail = report.wcag_checks.iter().filter(|c| !c.passes_aa).count();
                    println!(
                        "@papz-mobile cmd=audit dpi={} interactive={} errors={} warnings={} strict_density={} wcag={} wcag_fail={}",
                        report.density_dpi,
                        report.interactive_nodes,
                        report.errors,
                        report.warnings,
                        strict_density,
                        report.wcag_checks.len(),
                        wcag_fail
                    );
                    println!("#findings[{shown}/{total}]\tseverity\trule\tref\tdetail");
                    for f in report.findings.iter().take(shown) {
                        println!(
                            "{:?}\t{}\t{}\t{}",
                            f.severity,
                            f.rule,
                            f.ref_id,
                            sanitize_field(&f.detail)
                        );
                    }
                    if total > shown {
                        println!(
                            "> omitted={} next=\"papz-mobile audit {}{}--top {} --ai\"",
                            total - shown,
                            if wcag { "--wcag " } else { "" },
                            if strict_density { "--strict-density " } else { "" },
                            total
                        );
                    }
                    if !report.wcag_checks.is_empty() {
                        let w_total = report.wcag_checks.len();
                        let w_shown = w_total.min(top.max(1));
                        println!("#wcag[{w_shown}/{w_total}]\tref\tratio\taa\taaa\tlarge\tlabel");
                        for c in report.wcag_checks.iter().take(w_shown) {
                            println!(
                                "{}\t{:.2}\t{}\t{}\t{}\t{}",
                                c.ref_id,
                                c.contrast_ratio,
                                c.passes_aa,
                                c.passes_aaa,
                                c.large_text,
                                sanitize_field(&c.label)
                            );
                        }
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Audit (dpi={}, interactive={}): {} errors, {} warnings{}",
                        report.density_dpi,
                        report.interactive_nodes,
                        report.errors,
                        report.warnings,
                        if wcag {
                            format!(", {} WCAG checks", report.wcag_checks.len())
                        } else {
                            String::new()
                        }
                    );
                    for f in &report.findings {
                        println!("  [{:?}] {} ({}): {}", f.severity, f.rule, f.ref_id, f.detail);
                    }
                    if !report.wcag_checks.is_empty() {
                        println!("WCAG 2.1 Contrast Checks:");
                        for c in &report.wcag_checks {
                            println!(
                                "  [{}] ({}) {:.2}:1 AA={} AAA={} {:?}",
                                if c.passes_aa { "PASS" } else { "FAIL" },
                                c.ref_id,
                                c.contrast_ratio,
                                c.passes_aa,
                                c.passes_aaa,
                                c.label
                            );
                        }
                    }
                }
            }
        }
        Commands::VisualRegression {
            baseline,
            update_baseline,
            heatmap,
            diff_strip,
            html_out,
            min_ssim,
        } => {
            let outcome = sess
                .visual_regression_ex(
                    None,
                    &baseline,
                    update_baseline,
                    None,
                    heatmap.as_deref(),
                    diff_strip.as_deref(),
                    html_out.as_deref(),
                )
                .await?;
            let pass = outcome.baseline_updated || outcome.mean_ssim >= min_ssim;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "pass": pass,
                        "baseline_updated": outcome.baseline_updated,
                        "mean_ssim": outcome.mean_ssim,
                        "min_block_ssim": outcome.min_block_ssim,
                        "changed_blocks": outcome.changed_blocks,
                        "total_blocks": outcome.total_blocks,
                        "heatmap": outcome.heatmap_path,
                        "diff_strip": outcome.diff_strip_path,
                        "html_report": outcome.html_report_path
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=visual-regression pass={} updated={} mean_ssim={:.5} min_ssim={:.5} changed={}/{} strip={} html={}",
                    pass,
                    outcome.baseline_updated,
                    outcome.mean_ssim,
                    outcome.min_block_ssim,
                    outcome.changed_blocks,
                    outcome.total_blocks,
                    outcome
                        .diff_strip_path
                        .as_ref()
                        .map(|p| sanitize_field(&p.display().to_string()))
                        .unwrap_or_else(|| "-".to_string()),
                    outcome
                        .html_report_path
                        .as_ref()
                        .map(|p| sanitize_field(&p.display().to_string()))
                        .unwrap_or_else(|| "-".to_string())
                ),
                OutputMode::Human => {
                    println!(
                        "Visual regression: pass={} updated={} mean_ssim={:.5} changed_blocks={}/{}",
                        pass,
                        outcome.baseline_updated,
                        outcome.mean_ssim,
                        outcome.changed_blocks,
                        outcome.total_blocks
                    );
                    if let Some(p) = &outcome.diff_strip_path {
                        println!("  diff strip:  {}", p.display());
                    }
                    if let Some(p) = &outcome.html_report_path {
                        println!("  html report: {}", p.display());
                    }
                }
            }
            if !pass {
                bail!(
                    "SSIM {:.5} fell below threshold {:.5}",
                    outcome.mean_ssim,
                    min_ssim
                );
            }
        }
        Commands::Perf { action } => match action {
            PerfAction::Jank { reset, package } => {
                if reset {
                    let resolved = sess.reset_gfxinfo(None, package.as_deref()).await?;
                    print_simple(
                        mode,
                        "perf-jank",
                        &format!("reset gfxinfo for {resolved}"),
                        json!({ "action": "reset", "package": resolved, "ok": true }),
                    )?;
                } else {
                    let stats = sess.collect_gfxinfo(None, package.as_deref()).await?;
                    match mode {
                        OutputMode::Json => println!("{}", serde_json::to_string_pretty(&stats)?),
                        OutputMode::Ai => println!(
                            "@papz-mobile cmd=perf-jank pkg={} total={} janky={} pct={:.2} p50={} p90={} p95={} p99={}",
                            sanitize_field(&stats.package),
                            stats.total_frames,
                            stats.janky_frames,
                            stats.janky_pct,
                            fmt_opt_f32(stats.p50_ms),
                            fmt_opt_f32(stats.p90_ms),
                            fmt_opt_f32(stats.p95_ms),
                            fmt_opt_f32(stats.p99_ms)
                        ),
                        OutputMode::Human => println!(
                            "Jank ({}): {}/{} frames ({:.2}%) | p50={}ms p90={}ms p95={}ms p99={}ms",
                            stats.package,
                            stats.janky_frames,
                            stats.total_frames,
                            stats.janky_pct,
                            fmt_opt_f32(stats.p50_ms),
                            fmt_opt_f32(stats.p90_ms),
                            fmt_opt_f32(stats.p95_ms),
                            fmt_opt_f32(stats.p99_ms)
                        ),
                    }
                }
            }
            PerfAction::Startup { cold, target } => {
                let m = sess.measure_startup(None, &target, cold).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&m)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=perf-startup component={} state={:?} total_ms={} wait_ms={} this_ms={}",
                        sanitize_field(&m.component),
                        m.launch_state,
                        m.total_time_ms,
                        m.wait_time_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        m.this_time_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".to_string())
                    ),
                    OutputMode::Human => println!(
                        "Startup ({}): state={:?} total={}ms wait={:?}ms this={:?}ms",
                        m.component, m.launch_state, m.total_time_ms, m.wait_time_ms, m.this_time_ms
                    ),
                }
            }
            PerfAction::Meminfo { package } => {
                let m = sess.collect_meminfo(None, package.as_deref()).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&m)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=perf-meminfo pkg={} pss_kb={} rss_kb={} java_kb={} native_kb={} views={} activities={} ctx={}",
                        sanitize_field(&m.package),
                        m.total_pss_kb,
                        fmt_opt_u64(m.total_rss_kb),
                        fmt_opt_u64(m.java_heap_kb),
                        fmt_opt_u64(m.native_heap_kb),
                        fmt_opt_u64(m.views),
                        fmt_opt_u64(m.activities),
                        fmt_opt_u64(m.app_contexts)
                    ),
                    OutputMode::Human => println!(
                        "MemInfo ({}): PSS={} KB ({:.1} MB) RSS={} KB Java={} KB Native={} KB | views={} activities={} contexts={}",
                        m.package,
                        m.total_pss_kb,
                        m.total_pss_kb as f64 / 1024.0,
                        fmt_opt_u64(m.total_rss_kb),
                        fmt_opt_u64(m.java_heap_kb),
                        fmt_opt_u64(m.native_heap_kb),
                        fmt_opt_u64(m.views),
                        fmt_opt_u64(m.activities),
                        fmt_opt_u64(m.app_contexts)
                    ),
                }
            }
        },
        Commands::Crashes {
            package,
            limit,
            top,
        } => {
            let crashes = sess
                .collect_crashes_detailed(None, package.as_deref(), Some(limit))
                .await?;
            print_crashes_report(mode, &crashes, package.as_deref(), limit, top)?;
        }
        Commands::ApkAudit { .. } => unreachable!("handled offline before MobileSession init"),
        Commands::Health => {
            let h = sess.collect_system_health(None).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&h)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=health battery_pct={} temp_c={} status={} plugged={} source={} thermal={:?}",
                    h.battery_level_pct
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    fmt_opt_f32(h.battery_temp_c),
                    sanitize_field(h.battery_status.as_deref().unwrap_or("-")),
                    h.plugged,
                    sanitize_field(h.plugged_source.as_deref().unwrap_or("-")),
                    h.thermal_status
                ),
                OutputMode::Human => println!(
                    "System Health: battery={}% ({}C, {}, plugged={} [{}]) thermal={:?}",
                    h.battery_level_pct
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    fmt_opt_f32(h.battery_temp_c),
                    h.battery_status.as_deref().unwrap_or("-"),
                    h.plugged,
                    h.plugged_source.as_deref().unwrap_or("none"),
                    h.thermal_status
                ),
            }
        }
        Commands::Network {
            wifi,
            data,
            airplane,
            force,
        } => {
            let wifi_b = wifi.as_deref().map(parse_toggle_state).transpose()?;
            let data_b = data.as_deref().map(parse_toggle_state).transpose()?;
            let airplane_b = airplane.as_deref().map(parse_toggle_state).transpose()?;
            if wifi_b.is_none() && data_b.is_none() && airplane_b.is_none() {
                bail!("specify at least one of --wifi on|off, --data on|off, or --airplane on|off");
            }
            sess.set_network_state(None, wifi_b, data_b, airplane_b, force)
                .await?;
            print_simple(
                mode,
                "network",
                &format!(
                    "network updated (wifi={wifi_b:?}, data={data_b:?}, airplane={airplane_b:?})"
                ),
                json!({
                    "ok": true,
                    "wifi": wifi_b,
                    "mobile_data": data_b,
                    "airplane_mode": airplane_b,
                    "force": force
                }),
            )?;
        }
        Commands::Takeover { action } => match action {
            TakeoverAction::Request { reason, timeout } => {
                let outcome = sess.request_human_takeover(None, &reason, timeout).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&outcome)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=takeover-request resolved={} elapsed_ms={} reason={}",
                        outcome.resolved,
                        outcome.elapsed_ms,
                        sanitize_field(&outcome.reason)
                    ),
                    OutputMode::Human => println!(
                        "Human takeover {}: {} ({} ms)",
                        if outcome.resolved {
                            "resolved"
                        } else {
                            "timed out"
                        },
                        outcome.reason,
                        outcome.elapsed_ms
                    ),
                }
                if !outcome.resolved {
                    bail!("human takeover timed out after {} ms", outcome.elapsed_ms);
                }
            }
            TakeoverAction::Resolve => {
                let resolved = MobileSession::resolve_human_takeover()?;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "resolved": resolved.is_some(),
                            "state": resolved
                        }))?
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=takeover-resolve ok=true resolved={}",
                        resolved.is_some()
                    ),
                    OutputMode::Human => {
                        if let Some(st) = resolved {
                            println!("Resolved human takeover: {}", st.reason);
                        } else {
                            println!("No active human takeover request found.");
                        }
                    }
                }
            }
        },
        Commands::Webviews => match sess.list_webviews(None).await? {
            WebviewsReport::Android { sockets, .. } => match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&sockets)?),
                OutputMode::Ai => {
                    println!("@papz-mobile cmd=webviews total={}", sockets.len());
                    println!("#sockets[{}/{}]\tname", sockets.len(), sockets.len());
                    for s in &sockets {
                        println!("{}", sanitize_field(s));
                    }
                }
                OutputMode::Human => {
                    if sockets.is_empty() {
                        println!("No debuggable WebView DevTools sockets found.");
                    } else {
                        for s in &sockets {
                            println!("  localabstract:{s}");
                        }
                    }
                }
            },
            WebviewsReport::Ios {
                udid,
                targets,
                hint,
            } => {
                print_ios_webviews(mode, "webviews", Some(&udid), &targets, hint.as_deref())?;
            }
        },
        Commands::WebviewForward { socket, local_port } => {
            let info = sess
                .forward_webview_cdp(None, socket.as_deref(), local_port)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&info)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=webview-forward serial={} socket={} port={} url={}",
                    sanitize_field(&info.serial),
                    sanitize_field(&info.socket),
                    info.local_port,
                    info.cdp_http_url
                ),
                OutputMode::Human => println!(
                    "Forwarded localabstract:{} -> {} (connect papz CDP here)",
                    info.socket, info.cdp_http_url
                ),
            }
        }
        Commands::FlutterTree {
            ws_uri,
            max_depth,
            max_nodes,
        } => {
            let (summary, nodes, formatted) = sess
                .flutter_tree(None, ws_uri.as_deref(), max_depth, max_nodes)
                .await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "vm": summary, "widgets": nodes }))?
                ),
                OutputMode::Ai | OutputMode::Human => print!("{formatted}"),
            }
        }
        Commands::FlutterReload {
            ws_uri,
            restart,
            force,
        } => {
            let report = sess
                .flutter_reload(None, ws_uri.as_deref(), restart, force)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=flutter-reload mode={} ok={} reloaded={}/{}",
                    report.mode,
                    report.success,
                    report.reloaded_libraries,
                    report.total_libraries
                ),
                OutputMode::Human => println!(
                    "Flutter {} ok={} ({}/{} libraries)",
                    report.mode, report.success, report.reloaded_libraries, report.total_libraries
                ),
            }
        }
        Commands::RecordVideo {
            action,
            out,
            duration,
            bitrate,
            size,
        } => match action {
            Some(RecordVideoAction::Start {
                max_duration,
                bitrate,
                size,
            }) => {
                let state = sess
                    .start_video_recording(None, max_duration, bitrate, size.as_deref())
                    .await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&state)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=record-video-start ok=true serial={} pid={} remote={} max_secs={} bitrate={}",
                        sanitize_field(&state.serial),
                        state.pid,
                        sanitize_field(&state.remote_path),
                        state.max_duration_secs,
                        state.bit_rate_bps
                    ),
                    OutputMode::Human => println!(
                        "Started screen recording on {} (pid={}, max {}s, remote={})",
                        state.serial, state.pid, state.max_duration_secs, state.remote_path
                    ),
                }
            }
            Some(RecordVideoAction::Stop { out }) => {
                let outcome = sess.stop_video_recording(None, &out).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&outcome)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=record-video-stop ok=true path={} secs={} bytes={}",
                        sanitize_field(&outcome.path.display().to_string()),
                        outcome.duration_secs,
                        outcome.bytes
                    ),
                    OutputMode::Human => println!(
                        "Saved {} ({}s, {} bytes)",
                        outcome.path.display(),
                        outcome.duration_secs,
                        outcome.bytes
                    ),
                }
            }
            None => {
                let out = out.ok_or_else(|| {
                    anyhow::anyhow!(
                        "missing required `-o/--out <PATH>` (or use `record-video start` / `record-video stop -o <PATH>`)"
                    )
                })?;
                let outcome = sess
                    .record_video(None, duration, bitrate, size.as_deref(), &out)
                    .await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&outcome)?),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=record-video path={} secs={} bytes={}",
                        sanitize_field(&outcome.path.display().to_string()),
                        outcome.duration_secs,
                        outcome.bytes
                    ),
                    OutputMode::Human => println!(
                        "Saved {} ({}s, {} bytes)",
                        outcome.path.display(),
                        outcome.duration_secs,
                        outcome.bytes
                    ),
                }
            }
        },
        Commands::ScreenPower { state } => {
            let on = match state.trim().to_ascii_lowercase().as_str() {
                "on" | "1" | "true" => true,
                "off" | "0" | "false" => false,
                other => bail!("invalid screen-power state {other:?}; expected `on` or `off`"),
            };
            let dev = sess.active_device(None).await?;
            dev.set_display_power(on).await?;
            print_simple(
                mode,
                "screen-power",
                &format!(
                    "physical display power set to {}",
                    if on { "on" } else { "off" }
                ),
                json!({ "ok": true, "power_on": on }),
            )?;
        }
        Commands::KeepActive { display_id } => {
            let dev = sess.active_device(None).await?;
            dev.keep_active(display_id).await?;
            print_simple(
                mode,
                "keep-active",
                &format!(
                    "display {} activity timer refreshed",
                    display_id.unwrap_or(0)
                ),
                json!({ "ok": true, "display_id": display_id.unwrap_or(0) }),
            )?;
        }
        Commands::Uhid { action } => {
            let dev = sess.active_device(None).await?;
            match action {
                UhidAction::Probe => {
                    let (avail, count) = dev.uhid_probe().await?;
                    print_simple(
                        mode,
                        "uhid-probe",
                        &format!("/dev/uhid available={avail} active_devices={count}"),
                        json!({ "ok": true, "available": avail, "active_devices": count }),
                    )?;
                }
                UhidAction::Tap {
                    x,
                    y,
                    duration_ms,
                    display_id,
                } => {
                    let (w, h) = dev.screen_size().await.unwrap_or((1080, 1920));
                    let nx = ((x.max(0) as f64 / w.max(1) as f64) * 32_767.0)
                        .round()
                        .clamp(0.0, 32_767.0) as u16;
                    let ny = ((y.max(0) as f64 / h.max(1) as f64) * 32_767.0)
                        .round()
                        .clamp(0.0, 32_767.0) as u16;
                    dev.uhid_open(9001, UhidKind::Touch, display_id).await?;
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    dev.uhid_touch_tap(9001, nx, ny, duration_ms).await?;
                    print_simple(
                        mode,
                        "uhid-tap",
                        &format!("tapped ({x},{y}) [norm {nx},{ny}] via /dev/uhid"),
                        json!({ "ok": true, "x": x, "y": y, "norm_x": nx, "norm_y": ny }),
                    )?;
                }
                UhidAction::Key {
                    usage,
                    mods,
                    display_id,
                } => {
                    dev.uhid_open(9002, UhidKind::Keyboard, display_id).await?;
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    dev.uhid_key(9002, usage, mods).await?;
                    let leds = dev.uhid_leds(9002).await.unwrap_or(0);
                    print_simple(
                        mode,
                        "uhid-key",
                        &format!("sent HID usage={usage} mods={mods} (leds=0x{leds:02x})"),
                        json!({ "ok": true, "usage": usage, "mods": mods, "leds": leds }),
                    )?;
                }
                UhidAction::Leds => {
                    let leds = dev.uhid_leds(9002).await.unwrap_or(0);
                    print_simple(
                        mode,
                        "uhid-leds",
                        &format!(
                            "leds=0x{leds:02x} (num={} caps={} scroll={})",
                            (leds & 1) != 0,
                            (leds & 2) != 0,
                            (leds & 4) != 0
                        ),
                        json!({
                            "ok": true,
                            "mask": leds,
                            "num_lock": (leds & 1) != 0,
                            "caps_lock": (leds & 2) != 0,
                            "scroll_lock": (leds & 4) != 0
                        }),
                    )?;
                }
            }
        }
        Commands::Tcpip { port } => {
            let dev = sess.active_device(None).await?;
            let endpoint = dev.enable_tcpip_handoff(port).await?;
            print_simple(
                mode,
                "tcpip",
                &format!("switched device to Wireless ADB at {endpoint}"),
                json!({ "ok": true, "endpoint": endpoint, "port": port }),
            )?;
        }
        Commands::Vdisplay { action } => match action {
            VdisplayAction::Create {
                spec,
                name,
                desktop_mode,
            } => {
                let mut parsed = parse_virtual_display_spec(&spec)?;
                if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
                    parsed.name = n;
                }
                parsed.desktop_mode = desktop_mode;
                let id = sess.create_virtual_display(None, &parsed, true).await?;
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "display_id": id,
                            "width": parsed.width,
                            "height": parsed.height,
                            "density_dpi": parsed.density_dpi,
                            "name": parsed.name,
                            "desktop_mode": parsed.desktop_mode
                        }))?
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=vdisplay-create ok=true id={} w={} h={} dpi={} desktop_mode={} name={}",
                        id,
                        parsed.width,
                        parsed.height,
                        parsed.density_dpi,
                        parsed.desktop_mode,
                        sanitize_field(&parsed.name)
                    ),
                    OutputMode::Human => println!(
                        "Created virtual display id={} ({}x{}@{} dpi, desktop_mode={}, name={})",
                        id, parsed.width, parsed.height, parsed.density_dpi, parsed.desktop_mode, parsed.name
                    ),
                }
            }
            VdisplayAction::Resize { id, spec } => {
                let parsed = parse_virtual_display_spec(&spec)?;
                sess.resize_virtual_display(None, id, parsed.width, parsed.height, parsed.density_dpi)
                    .await?;
                print_simple(
                    mode,
                    "vdisplay-resize",
                    &format!(
                        "resized display_id={id} to {}x{}@{} dpi",
                        parsed.width, parsed.height, parsed.density_dpi
                    ),
                    json!({
                        "ok": true,
                        "display_id": id,
                        "width": parsed.width,
                        "height": parsed.height,
                        "density_dpi": parsed.density_dpi
                    }),
                )?;
            }
            VdisplayAction::Destroy { id } => {
                sess.destroy_virtual_display(None, id).await?;
                print_simple(
                    mode,
                    "vdisplay-destroy",
                    &format!("destroyed display_id={id}"),
                    json!({ "ok": true, "display_id": id }),
                )?;
            }
            VdisplayAction::List => {
                let displays = sess.list_virtual_displays(None).await?;
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&displays)?),
                    OutputMode::Ai => {
                        println!("@papz-mobile cmd=vdisplay-list total={}", displays.len());
                        println!(
                            "#displays[{}/{}]\tid\twidth\theight\tdpi\tframe_seq",
                            displays.len(),
                            displays.len()
                        );
                        for d in &displays {
                            println!(
                                "{}\t{}\t{}\t{}\t{}",
                                d.display_id, d.width, d.height, d.density_dpi, d.frame_seq
                            );
                        }
                    }
                    OutputMode::Human => {
                        if displays.is_empty() {
                            println!("No active virtual displays.");
                        } else {
                            for d in &displays {
                                println!(
                                    "  id={}  {}x{}@{} dpi  frame_seq={}",
                                    d.display_id, d.width, d.height, d.density_dpi, d.frame_seq
                                );
                            }
                        }
                    }
                }
            }
        },
        Commands::Replay {
            duration_secs,
            max_width,
            fps,
            out,
            trace,
        } => {
            let target_path = out.unwrap_or_else(|| {
                if trace {
                    PathBuf::from("replay.papztrace")
                } else {
                    PathBuf::from("replay.mp4")
                }
            });
            let outcome = sess
                .save_replay(None, &target_path, duration_secs, max_width, fps, trace)
                .await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&outcome)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=replay ok=true format={} path={} bytes={} secs={} frames={} w={} h={}",
                    outcome.format,
                    sanitize_field(&outcome.path.display().to_string()),
                    outcome.bytes,
                    outcome.duration_secs,
                    outcome.frames,
                    outcome.width,
                    outcome.height
                ),
                OutputMode::Human => println!(
                    "Saved {} replay to {} ({}x{}, {} frames, {}s, {} bytes)",
                    outcome.format,
                    outcome.path.display(),
                    outcome.width,
                    outcome.height,
                    outcome.frames,
                    outcome.duration_secs,
                    outcome.bytes
                ),
            }
        }
        Commands::Watch {
            bind,
            fps,
            max_dimension,
            quality,
            token,
            record,
            stream,
            codec,
        } => {
            let video_codec = VideoCodec::from_str(&codec).map_err(anyhow::Error::msg)?;
            let (video_mode, prefer_h264) = match stream.trim().to_ascii_lowercase().as_str() {
                "auto" => (WatchVideoMode::Auto, true),
                "h264" => (WatchVideoMode::H264Preferred, true),
                "webp" => (WatchVideoMode::WebPOnly, false),
                other => bail!("invalid --stream '{other}' (expected auto, h264, or webp)"),
            };
            let driver = sess.active_driver(None).await?;
            let opts = WatchOptions {
                bind_addr: bind,
                fps,
                max_dimension,
                quality,
                read_only: sess.policy.read_only,
                token,
                record_lmirec: record,
            };
            let ch_provider = broker::build_watch_clearinghouse_provider(
                sess.config.clearinghouse.clone(),
                ch_opts.broker.clone(),
                ch_opts.broker_token.clone(),
                ch_opts.broker_pin.clone(),
                ch_opts.no_broker,
            );
            match driver {
                ActiveDriver::Ios(ios) => {
                    if video_mode == WatchVideoMode::H264Preferred {
                        bail!(
                            "H.264 hardware streaming (`--stream h264`) is Android-only; use `--stream auto` or `--stream webp` for iOS live watch"
                        );
                    }
                    let (logical_w, logical_h, device_info) =
                        sess.resolve_ios_watch_metadata(&ios).await;
                    let mut backend = DeviceDriverWatchBackend::new(Arc::new(ios))
                        .with_platform(Platform::Ios)
                        .with_logical_size(logical_w, logical_h);
                    if let Some(info) = device_info {
                        backend = backend.with_device_info(info);
                    }
                    let config = WatchServerConfig {
                        options: opts,
                        prefer_h264: false,
                        video_mode: WatchVideoMode::WebPOnly,
                        ..WatchServerConfig::default()
                    }
                    .with_clearinghouse_status(ch_provider);
                    serve_watch_backend(Arc::new(backend), config).await?;
                }
                ActiveDriver::Remote(rem) => {
                    if video_mode == WatchVideoMode::H264Preferred {
                        bail!(
                            "H.264 hardware streaming (`--stream h264`) is not supported over remote LAN Device Farm; use `--stream auto` or `--stream webp`"
                        );
                    }
                    let platform = rem.info().platform;
                    let (logical_w, logical_h, device_info) =
                        sess.resolve_remote_watch_metadata(&rem).await;
                    let mut backend = DeviceDriverWatchBackend::new(Arc::new(rem))
                        .with_platform(platform)
                        .with_logical_size(logical_w, logical_h);
                    if let Some(info) = device_info {
                        backend = backend.with_device_info(info);
                    }
                    let config = WatchServerConfig {
                        options: opts,
                        prefer_h264: false,
                        video_mode: WatchVideoMode::WebPOnly,
                        ..WatchServerConfig::default()
                    }
                    .with_clearinghouse_status(ch_provider);
                    serve_watch_backend(Arc::new(backend), config).await?;
                }
                ActiveDriver::Android(dev) => {
                    sess.ensure_android_screen_awake(&dev).await;
                    let config = WatchServerConfig {
                        options: opts,
                        prefer_h264,
                        video_mode,
                        ..WatchServerConfig::default()
                    }
                    .with_initial_display(sess.active_display_id())
                    .with_clearinghouse_status(ch_provider);

                    if video_mode == WatchVideoMode::WebPOnly {
                        run_watch_server_with_config(dev, config).await?;
                    } else {
                        let (handle, mut server_task) =
                            start_watch_server(dev.clone(), config).await?;
                        let h264_fps = if fps >= 10.0 {
                            (fps.round() as u32).clamp(10, 60)
                        } else {
                            30
                        };
                        let h264_max_width = max_dimension.clamp(240, 1920);
                        let mut display_rx = handle.subscribe_display();
                        let initial_display = *display_rx.borrow_and_update();

                        let (mut video_started, mut pump_stop_tx, mut pump_task) =
                            match start_watch_h264_pump(
                                &dev,
                                &handle,
                                initial_display,
                                h264_max_width,
                                h264_fps,
                                video_codec,
                            )
                            .await
                            {
                                Ok((tx, task)) => (true, Some(tx), Some(task)),
                                Err(e) => {
                                    if video_mode == WatchVideoMode::H264Preferred {
                                        handle.shutdown();
                                        let _ = server_task.await;
                                        bail!("{e}");
                                    }
                                    eprintln!(
                                        "[papz-mobile] H.264 video stream unavailable ({e}); falling back to WebP watch mode"
                                    );
                                    (false, None, None)
                                }
                            };

                        // Wait for watch server exit, SIGINT/SIGTERM, or live display tab switches so
                        // `papz-video-mirror` always restarts onto the chosen display and tears down cleanly.
                        let server_res = loop {
                            tokio::select! {
                                biased;
                                res = &mut server_task => break res,
                                _ = wait_shutdown_signal() => {
                                    handle.shutdown();
                                    break server_task.await;
                                }
                                changed = display_rx.changed() => {
                                    if changed.is_err() {
                                        break server_task.await;
                                    }
                                    let next_display = *display_rx.borrow_and_update();
                                    stop_watch_h264_pump(
                                        &dev,
                                        video_started,
                                        pump_stop_tx.take(),
                                        pump_task.take(),
                                    )
                                    .await;
                                    video_started = false;
                                    handle.reset_video_stream_state().await;
                                    match start_watch_h264_pump(
                                        &dev,
                                        &handle,
                                        next_display,
                                        h264_max_width,
                                        h264_fps,
                                        video_codec,
                                    )
                                    .await
                                    {
                                        Ok((tx, task)) => {
                                            video_started = true;
                                            pump_stop_tx = Some(tx);
                                            pump_task = Some(task);
                                        }
                                        Err(e) => {
                                            eprintln!(
                                                "[papz-mobile] H.264 stream restart for display {:?} failed ({e}); WebP fallback active",
                                                next_display
                                            );
                                        }
                                    }
                                }
                            }
                        };
                        stop_watch_h264_pump(&dev, video_started, pump_stop_tx, pump_task).await;
                        match server_res {
                            Ok(Ok(())) => {}
                            Ok(Err(e)) => return Err(e.into()),
                            Err(e) => bail!("watch server task panicked: {e}"),
                        }
                    }
                }
            }
        }
        Commands::ReplayInfo { file } => {
            let summary = inspect_lmirec(&file)?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&summary)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=replay-info path={} frames={} display={} taps={} keys={} notes={} dur_ms={}",
                    sanitize_field(&file.display().to_string()),
                    summary.total_frames,
                    summary.display_frames,
                    summary.pointer_events,
                    summary.key_events,
                    summary.notes,
                    summary.duration_ms
                ),
                OutputMode::Human => println!("{}", serde_json::to_string_pretty(&summary)?),
            }
        }
        Commands::QaMatrix {
            out_dir,
            font_scales,
            html_out,
            wcag,
            strict_density,
            virtual_displays,
        } => {
            let scales: Vec<f32> = font_scales
                .split(',')
                .filter_map(|s| s.trim().parse::<f32>().ok())
                .collect();
            let scales = if scales.is_empty() {
                vec![1.0, 1.3]
            } else {
                scales
            };
            let vd_specs = match virtual_displays.as_deref() {
                Some(raw) if !raw.trim().is_empty() => raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(parse_virtual_display_spec)
                    .collect::<Result<Vec<_>>>()?,
                _ => Vec::new(),
            };
            let qa_started = std::time::Instant::now();
            let report = sess
                .qa_matrix(
                    None,
                    &out_dir,
                    &scales,
                    html_out.as_deref(),
                    wcag,
                    strict_density,
                    &vd_specs,
                )
                .await?;
            let qa_elapsed_ms = qa_started.elapsed().as_millis() as u64;
            let qa_failed = report.entries.iter().filter(|e| e.errors > 0).count();
            let qa_passed = report.entries.len().saturating_sub(qa_failed);
            let mut qa_artifacts = Vec::new();
            if let Some(p) = &report.contact_sheet_path {
                qa_artifacts.push(p.display().to_string());
            }
            if let Some(p) = &report.html_report_path {
                qa_artifacts.push(p.display().to_string());
            }
            let _ = RunHistoryStore::default_store().append(&RunHistoryEntry {
                run_id: String::new(),
                timestamp_unix: now_unix_secs(),
                kind: "qa-matrix".to_string(),
                name: Some(out_dir.display().to_string()),
                device: sess.active_serial().map(ToString::to_string),
                platform: None,
                passed: qa_passed,
                failed: qa_failed,
                ok: qa_failed == 0,
                duration_ms: qa_elapsed_ms,
                mean_ssim: None,
                artifacts: qa_artifacts,
            });
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=qa-matrix dir={} runs={} vdisplays={} sheet={} html={}",
                        sanitize_field(&out_dir.display().to_string()),
                        report.entries.len(),
                        vd_specs.len(),
                        report
                            .contact_sheet_path
                            .as_ref()
                            .map(|p| sanitize_field(&p.display().to_string()))
                            .unwrap_or_else(|| "-".to_string()),
                        report
                            .html_report_path
                            .as_ref()
                            .map(|p| sanitize_field(&p.display().to_string()))
                            .unwrap_or_else(|| "-".to_string())
                    );
                    println!(
                        "#matrix[{}/{}]\tviewport\ttheme\tscale\tpath\terrors\twarnings",
                        report.entries.len(),
                        report.entries.len()
                    );
                    for e in &report.entries {
                        println!(
                            "{}\t{}\t{:.2}\t{}\t{}\t{}",
                            sanitize_field(e.viewport.as_deref().unwrap_or("default")),
                            e.theme,
                            e.font_scale,
                            sanitize_field(&e.screenshot_path.display().to_string()),
                            e.errors,
                            e.warnings
                        );
                    }
                }
                OutputMode::Human => {
                    for e in &report.entries {
                        let vp = e
                            .viewport
                            .as_deref()
                            .map(|v| format!("{v} "))
                            .unwrap_or_default();
                        println!(
                            "  [{}{:<5} {:.2}x] {} -> {} errors, {} warnings",
                            vp,
                            e.theme,
                            e.font_scale,
                            e.screenshot_path.display(),
                            e.errors,
                            e.warnings
                        );
                    }
                    if let Some(sheet) = &report.contact_sheet_path {
                        println!("  contact sheet: {}", sheet.display());
                    }
                    if let Some(html) = &report.html_report_path {
                        println!("  html report:   {}", html.display());
                    }
                }
            }
        }
        Commands::Discover {
            subnet,
            probe_adb,
            port_min,
            port_max,
            connect,
            skip_mdns,
            skip_stickybeak,
            top,
        } => {
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let store = PairedDeviceStore::open(default_paired_store_path());
            let paired_records = store.list().unwrap_or_default();
            let known_ips = sess.seed_known_ips();
            let opts = DiscoverOptions {
                subnet,
                probe_adb_host: probe_adb,
                adb_port_min: port_min,
                adb_port_max: port_max,
                skip_mdns,
                skip_stickybeak,
                companion_port: COMPANION_DEFAULT_PORT,
                known_ips,
            };
            let mut report = discover_devices(&opts, &sess.policy, &allowed)
                .await
                .map_err(|e| anyhow::anyhow!(e))?;

            // Enrich discovered Companion App endpoints with authenticated `/api/status` ADB ports
            // when the device is already paired (keeps unauthenticated `/hello` zero-leak).
            for ep in &mut report.endpoints {
                if ep.adb_connect_port.is_none()
                    && matches!(
                        ep.source,
                        papz_mobile_proto::DiscoverySource::CompanionPort
                            | papz_mobile_proto::DiscoverySource::MdnsCompanion
                    )
                {
                    if let Some(rec) = paired_records
                        .iter()
                        .find(|r| r.client_token.is_some() && r.last_ip == ep.ip)
                    {
                        if let Ok(st) = fetch_companion_status(rec, &allowed, &store).await {
                            ep.adb_connect_port = st.adb_connect_port;
                            ep.adb_pair_port = st.adb_pair_port;
                            if !st.device_name.is_empty() {
                                ep.device_name = st.device_name;
                            }
                        }
                    }
                }
            }
            let mut auto_connected = Vec::new();
            if connect {
                for ep in &report.endpoints {
                    if let Some(adb_port) = ep.adb_connect_port {
                        let target = format!("{}:{}", ep.ip, adb_port);
                        if let Ok(msg) = sess.connect_wireless(&target).await {
                            auto_connected.push(format!("{target} ({msg})"));
                        }
                    }
                }
            }
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "report": report,
                        "auto_connected": auto_connected
                    }))?
                ),
                OutputMode::Ai => {
                    let total = report.endpoints.len();
                    let shown = total.min(top.max(1));
                    println!(
                        "@papz-mobile cmd=discover elapsed_ms={} found={} stickybeak={} connected={} tiers={}",
                        report.elapsed_ms,
                        total,
                        report.stickybeak_used,
                        auto_connected.len(),
                        sanitize_field(&report.tiers_run.join(","))
                    );
                    println!("#endpoints[{shown}/{total}]\tip\tport\tsource\tname\tadb_port");
                    for ep in report.endpoints.iter().take(shown) {
                        let display_name = if ep.source == papz_mobile_proto::DiscoverySource::MdnsFarm {
                            ep.host_name.as_deref().unwrap_or(&ep.device_name)
                        } else {
                            &ep.device_name
                        };
                        let extra_col = if ep.source == papz_mobile_proto::DiscoverySource::MdnsFarm {
                            ep.farm_pin_prefix
                                .as_deref()
                                .map(|p| format!("pin:{p}"))
                                .unwrap_or_else(|| "-".to_string())
                        } else {
                            ep.adb_connect_port
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "-".to_string())
                        };
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            ep.ip,
                            ep.port,
                            ep.source.as_str(),
                            sanitize_field(display_name),
                            sanitize_field(&extra_col)
                        );
                    }
                    if total > shown {
                        println!(
                            "> omitted={} next=\"papz-mobile discover --top {} --ai\"",
                            total - shown,
                            total
                        );
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Discovery complete in {} ms (tiers: {}, found {}):",
                        report.elapsed_ms,
                        report.tiers_run.join(", "),
                        report.endpoints.len()
                    );
                    for ep in &report.endpoints {
                        let extra_hint = if ep.source == papz_mobile_proto::DiscoverySource::MdnsFarm {
                            let host_part = ep
                                .host_name
                                .as_deref()
                                .filter(|h| !h.is_empty() && *h != ep.device_name.as_str())
                                .map(|h| format!(" host={h}"))
                                .unwrap_or_default();
                            let pin_part = ep
                                .farm_pin_prefix
                                .as_deref()
                                .map(|p| format!(" [pin:{p}]"))
                                .unwrap_or_default();
                            format!("{host_part}{pin_part}")
                        } else {
                            ep.adb_connect_port
                                .map(|p| format!(" [adb:{p}]"))
                                .unwrap_or_default()
                        };
                        println!(
                            "  {}:{}  [{}]  {}{}",
                            ep.ip,
                            ep.port,
                            ep.source.as_str(),
                            ep.device_name,
                            extra_hint
                        );
                    }
                    for c in &auto_connected {
                        println!("  auto-connected: {c}");
                    }
                }
            }
        }
        Commands::PairApp {
            code,
            host,
            port,
            subnet,
            no_connect,
        } => {
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let store = PairedDeviceStore::open(default_paired_store_path());

            // 1. Resolve target phone IP explicitly or via auto-discovery (`:8466`).
            let target_host = if let Some(h) = host {
                h
            } else {
                let opts = DiscoverOptions {
                    subnet,
                    probe_adb_host: None,
                    skip_mdns: false,
                    skip_stickybeak: false,
                    companion_port: port,
                    known_ips: sess.seed_known_ips(),
                    ..DiscoverOptions::default()
                };
                let report = discover_devices(&opts, &sess.policy, &allowed)
                    .await
                    .map_err(|e| anyhow::anyhow!(e))?;
                let found = report
                    .endpoints
                    .iter()
                    .find(|ep| ep.pairing_open)
                    .or_else(|| {
                        report.endpoints.iter().find(|ep| {
                            matches!(
                                ep.source,
                                papz_mobile_proto::DiscoverySource::CompanionPort
                                    | papz_mobile_proto::DiscoverySource::MdnsCompanion
                            )
                        })
                    });
                match found {
                    Some(ep) => ep.ip.clone(),
                    None => bail!(
                        "no Papz Mobile Companion App found on port {port}; pass --host <phone-ip> (or --subnet <cidr> inside WSL2 NAT)"
                    ),
                }
            };

            // 2. Redeem 6-digit pairing code directly against the phone (`Host -> Phone :8466`).
            let host_name = std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("USER"))
                .unwrap_or_else(|_| "papz-host".to_string());
            let (rec, res) =
                pair_with_companion(&target_host, port, &code, &host_name, &allowed, &store)
                    .await
                    .map_err(|e| anyhow::anyhow!(e))?;

            // 3. Best-effort Wireless ADB connect if phone's NsdManager reported a live port.
            let mut adb_status = None;
            if !no_connect {
                if let Some(adb_port) = res.adb_connect_port {
                    let target = format!("{}:{}", rec.last_ip, adb_port);
                    adb_status = Some(match sess.connect_wireless(&target).await {
                        Ok(msg) => format!("{target} ({msg})"),
                        Err(e) => format!("{target} (adb connect skipped: {e})"),
                    });
                }
            }

            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "device": rec.redacted(),
                        "adb_connect_port": res.adb_connect_port,
                        "adb_pair_port": res.adb_pair_port,
                        "adb_status": adb_status
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=pair-app ok=true id={} name={} ip={} adb_port={} adb={}",
                    rec.device_id,
                    sanitize_field(&rec.device_name),
                    rec.last_ip,
                    res.adb_connect_port
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    sanitize_field(adb_status.as_deref().unwrap_or("-"))
                ),
                OutputMode::Human => {
                    println!(
                        "Paired with {} ({}) at {}:{}",
                        rec.device_name, rec.device_id, rec.last_ip, port
                    );
                    if let Some(p) = res.adb_connect_port {
                        println!("  Wireless ADB port (NsdManager): {p}");
                    }
                    if let Some(st) = &adb_status {
                        println!("  ADB auto-connect: {st}");
                    }
                    println!("  Saved to: {}", store.path().display());
                }
            }
        }
        Commands::CompanionStatus { device, connect } => {
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let store = PairedDeviceStore::open(default_paired_store_path());
            let mut records: Vec<_> = store
                .list()?
                .into_iter()
                .filter(|r| r.client_token.is_some())
                .collect();
            if let Some(filter) = device.as_deref() {
                records.retain(|r| {
                    r.device_id == filter
                        || r.last_ip == filter
                        || r.device_name.eq_ignore_ascii_case(filter)
                });
            }
            if records.is_empty() {
                bail!("no paired Companion App devices found (run `papz-mobile pair-app <code> --host <ip>`)");
            }
            let mut statuses = Vec::new();
            let mut auto_connected = Vec::new();
            for rec in &records {
                match fetch_companion_status(rec, &allowed, &store).await {
                    Ok(st) => {
                        if connect {
                            if let Some(adb_port) = st.adb_connect_port {
                                let target = format!("{}:{}", rec.last_ip, adb_port);
                                if let Ok(msg) = sess.connect_wireless(&target).await {
                                    auto_connected.push(format!("{target} ({msg})"));
                                }
                            }
                        }
                        statuses.push(json!({
                            "ok": true,
                            "status": st
                        }));
                    }
                    Err(e) => {
                        statuses.push(json!({
                            "ok": false,
                            "device_id": rec.device_id,
                            "device_name": rec.device_name,
                            "ip": rec.last_ip,
                            "error": e.to_string()
                        }));
                    }
                }
            }
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "devices": statuses,
                        "auto_connected": auto_connected
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=companion-status queried={} connected={}",
                        statuses.len(),
                        auto_connected.len()
                    );
                    println!("#status[{}/{}]\tid\tname\tok\tpaused\tadb_port\tdetail", statuses.len(), statuses.len());
                    for entry in &statuses {
                        if entry.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                            let st = &entry["status"];
                            let detail = format_companion_health_summary(st);
                            println!(
                                "{}\t{}\ttrue\t{}\t{}\t{}",
                                st["device_id"].as_str().unwrap_or("-"),
                                sanitize_field(st["device_name"].as_str().unwrap_or("-")),
                                st["paused"].as_bool().unwrap_or(false),
                                st["adb_connect_port"]
                                    .as_u64()
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "-".to_string()),
                                sanitize_field(&detail)
                            );
                        } else {
                            println!(
                                "{}\t{}\tfalse\t-\t-\t{}",
                                entry["device_id"].as_str().unwrap_or("-"),
                                sanitize_field(entry["device_name"].as_str().unwrap_or("-")),
                                sanitize_field(entry["error"].as_str().unwrap_or("error"))
                            );
                        }
                    }
                }
                OutputMode::Human => {
                    for entry in &statuses {
                        if entry.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                            let st = &entry["status"];
                            let health = format_companion_health_summary(st);
                            println!(
                                "  {} ({})  ip={}  paused={}  adb_port={:?}  {}",
                                st["device_name"].as_str().unwrap_or("-"),
                                st["device_id"].as_str().unwrap_or("-"),
                                st["wifi_ip"].as_str().unwrap_or("-"),
                                st["paused"].as_bool().unwrap_or(false),
                                st["adb_connect_port"].as_u64(),
                                health
                            );
                        } else {
                            println!(
                                "  {} ({})  ERROR: {}",
                                entry["device_name"].as_str().unwrap_or("-"),
                                entry["device_id"].as_str().unwrap_or("-"),
                                entry["error"].as_str().unwrap_or("error")
                            );
                        }
                    }
                    for c in &auto_connected {
                        println!("  auto-connected: {c}");
                    }
                }
            }
        }
        Commands::PairHost {
            bind,
            advertise_ip,
            ttl,
            once,
        } => {
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let opts = PairHostOptions {
                bind,
                advertise_ip,
                ttl_secs: ttl,
                once,
                store_path: default_paired_store_path(),
                allowed_cidrs: allowed,
            };
            run_pair_host_server(opts, |info| match mode {
                OutputMode::Json => {
                    if let Ok(s) = serde_json::to_string_pretty(info) {
                        println!("{s}");
                    }
                }
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=pair-host bind={} host={} port={} code={} expires={} uri={}",
                        info.bind, info.host_ip, info.port, info.code, info.expires_at_unix, info.pair_uri
                    );
                }
                OutputMode::Human => {
                    println!("papz-mobile pairing host listening on {}", info.bind);
                    println!("  6-digit code : {}", info.code);
                    println!("  Pair URI     : {}", info.pair_uri);
                    println!("  LAN lockdown : enforced via allowed_wireless_cidrs");
                }
            })
            .await?;
        }
        Commands::PairedDevices { revoke, top } => {
            let store = PairedDeviceStore::open(default_paired_store_path());
            if let Some(id) = revoke {
                let removed = store.revoke(&id)?;
                print_simple(
                    mode,
                    "paired-devices",
                    if removed {
                        "revoked"
                    } else {
                        "device_id not found"
                    },
                    json!({ "device_id": id, "revoked": removed }),
                )?;
                return Ok(());
            }
            let devices = store.list()?;
            let redacted_devices: Vec<_> = devices.iter().map(|d| d.redacted()).collect();
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&redacted_devices)?),
                OutputMode::Ai => {
                    let total = devices.len();
                    let shown = total.min(top.max(1));
                    println!(
                        "@papz-mobile cmd=paired-devices total={} store={}",
                        total,
                        sanitize_field(&store.path().display().to_string())
                    );
                    println!("#paired[{shown}/{total}]\tid\tname\tplatform\tlast_ip\tadb_port\tallowed_cidrs");
                    for d in devices.iter().take(shown) {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            d.device_id,
                            sanitize_field(&d.device_name),
                            d.platform,
                            d.last_ip,
                            d.adb_connect_port
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            sanitize_field(&d.allowed_cidrs.join(","))
                        );
                    }
                    if total > shown {
                        println!(
                            "> omitted={} next=\"papz-mobile paired-devices --top {} --ai\"",
                            total - shown,
                            total
                        );
                    }
                }
                OutputMode::Human => {
                    if devices.is_empty() {
                        println!("No paired companion devices (run `papz-mobile pair-host`).");
                    } else {
                        for d in &devices {
                            println!(
                                "  {}  {} ({})  ip={}  adb={:?}  cidrs={}",
                                d.device_id,
                                d.device_name,
                                d.platform,
                                d.last_ip,
                                d.adb_connect_port,
                                d.allowed_cidrs.join(",")
                            );
                        }
                    }
                }
            }
        }
        Commands::RequestLease {
            device,
            scope,
            ttl,
            packages,
            reason,
            wait,
            timeout_s,
        } => {
            let parsed_scope = LeaseScope::parse_str(&scope).ok_or_else(|| {
                anyhow::anyhow!("invalid --scope '{scope}' (expected read_only, control, install, or admin)")
            })?;
            let ttl_secs = parse_duration_secs(&ttl).ok_or_else(|| {
                anyhow::anyhow!("invalid --ttl '{ttl}' (expected e.g. 15m, 30m, 2h, 900s)")
            })?;
            let allowed_packages: Vec<String> = packages
                .map(|p| {
                    p.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();

            let paired_store = PairedDeviceStore::open(default_paired_store_path());
            let record = select_paired_companion(&paired_store, device.as_deref())?;
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let params = LeaseRequestParams {
                scope: parsed_scope,
                ttl_secs,
                allowed_packages,
                reason,
            };

            let res = if wait {
                let lease_store = SessionLeaseStore::open(default_lease_store_path());
                request_and_wait_lease(
                    &record,
                    &params,
                    std::time::Duration::from_secs(timeout_s.max(5)),
                    &allowed,
                    &paired_store,
                    &lease_store,
                )
                .await?
            } else {
                request_companion_lease(&record, &params, &allowed).await?
            };

            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&res)?),
                OutputMode::Ai => {
                    let lease_id = res
                        .lease
                        .as_ref()
                        .map(|l| l.claims.lease_id.as_str())
                        .unwrap_or("-");
                    let auth = res
                        .lease
                        .as_ref()
                        .map(|l| l.claims.auth_level.as_wire())
                        .unwrap_or("-");
                    let rem = res
                        .lease
                        .as_ref()
                        .map(|l| l.claims.remaining_secs(now_unix_secs()))
                        .unwrap_or(0);
                    println!(
                        "@papz-mobile cmd=request-lease req_id={} status={} device={} scope={} lease_id={} auth={} rem_s={}",
                        sanitize_field(&res.request_id),
                        sanitize_field(&res.status),
                        sanitize_field(&record.device_id),
                        parsed_scope.as_wire(),
                        sanitize_field(lease_id),
                        auth,
                        rem
                    );
                }
                OutputMode::Human => {
                    println!(
                        "Lease request {} on {} ({}): {}",
                        res.request_id, record.device_name, record.device_id, res.status
                    );
                    if let Some(lease) = &res.lease {
                        println!(
                            "  verified lease_id={} scope={} auth={} remaining={}s approver={}",
                            lease.claims.lease_id,
                            lease.claims.scope,
                            lease.claims.auth_level,
                            lease.claims.remaining_secs(now_unix_secs()),
                            lease.claims.approver_id
                        );
                    } else if res.status == "pending" {
                        println!("  Approve on your Controller phone or Dev Target screen.");
                    }
                }
            }
            if wait && res.status != "approved" {
                bail!("lease request {} ended with status '{}'", res.request_id, res.status);
            }
        }
        Commands::Leases { revoke, clear } => {
            let store = SessionLeaseStore::open(default_lease_store_path());
            if clear {
                store.clear_all()?;
                print_simple(mode, "leases", "cleared all local session leases", json!({ "cleared": true }))?;
            } else if let Some(id) = revoke {
                let removed = store.revoke(&id)?;
                print_simple(
                    mode,
                    "leases",
                    &format!("revoked={removed} lease_id={id}"),
                    json!({ "revoked": removed, "lease_id": id }),
                )?;
            } else {
                let now = now_unix_secs();
                let leases: Vec<_> = store
                    .list()?
                    .into_iter()
                    .filter(|l| l.claims.expires_at > now)
                    .collect();
                match mode {
                    OutputMode::Json => println!("{}", serde_json::to_string_pretty(&leases)?),
                    OutputMode::Ai => {
                        println!(
                            "@papz-mobile cmd=leases active={} store={}",
                            leases.len(),
                            sanitize_field(&store.path().display().to_string())
                        );
                        println!(
                            "#leases[{}/{}]\tlease_id\tdevice\tscope\tauth\trem_s\tapprover\tpackages",
                            leases.len(),
                            leases.len()
                        );
                        for l in &leases {
                            let pkgs = if l.claims.allowed_packages.is_empty() {
                                "*".to_string()
                            } else {
                                l.claims.allowed_packages.join(",")
                            };
                            println!(
                                "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                                sanitize_field(&l.claims.lease_id),
                                sanitize_field(&l.claims.target_device_id),
                                l.claims.scope.as_wire(),
                                l.claims.auth_level.as_wire(),
                                l.claims.remaining_secs(now),
                                sanitize_field(&l.claims.approver_id),
                                sanitize_field(&pkgs),
                            );
                        }
                    }
                    OutputMode::Human => {
                        if leases.is_empty() {
                            println!("No active session leases.");
                        } else {
                            for l in &leases {
                                println!(
                                    "  {}  device={}  scope={}  auth={}  rem={}s  approver={}",
                                    l.claims.lease_id,
                                    l.claims.target_device_id,
                                    l.claims.scope,
                                    l.claims.auth_level,
                                    l.claims.remaining_secs(now),
                                    l.claims.approver_id
                                );
                            }
                        }
                    }
                }
            }
        }
        Commands::PairApprover {
            code,
            host,
            port,
            name,
        } => {
            let label = name.unwrap_or_else(|| {
                std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("USER"))
                    .unwrap_or_else(|_| "workstation-approver".to_string())
            });
            let key = LocalApproverKey::load_or_create(&default_local_approver_key_path(), &label)?;
            let approver = key.trusted_record();
            let store = PairedDeviceStore::open(default_paired_store_path());
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let (rec, _res) =
                pair_approver_with_companion(&host, port, &code, &approver, &allowed, &store)
                    .await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "approver_id": approver.approver_id,
                        "approver_name": approver.approver_name,
                        "pubkey_fp": approver.pubkey_fingerprint_short(),
                        "device_id": rec.device_id,
                        "device_name": rec.device_name,
                        "tls_pin": rec.pinned_cert_sha256,
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=pair-approver ok=true approver_id={} fp={} device={} ip={}",
                    sanitize_field(&approver.approver_id),
                    approver.pubkey_fingerprint_short(),
                    sanitize_field(&rec.device_id),
                    sanitize_field(&rec.last_ip),
                ),
                OutputMode::Human => println!(
                    "Enrolled Approver {} ({}) on {} ({} @ {})",
                    approver.approver_name,
                    approver.approver_id,
                    rec.device_name,
                    rec.device_id,
                    rec.last_ip
                ),
            }
        }
        Commands::RemoteAdmin {
            action,
            arg,
            device,
        } => {
            let key_path = default_local_approver_key_path();
            if !key_path.exists() {
                bail!("no workstation approver key found; run `papz-mobile pair-approver <code> --host <ip>` first");
            }
            let key = LocalApproverKey::load_or_create(&key_path, "workstation-approver")?;
            let store = PairedDeviceStore::open(default_paired_store_path());
            let record = select_paired_companion(&store, device.as_deref())?;
            let allowed = CidrSet::from_entries(&sess.config.network.allowed_wireless_cidrs)
                .map_err(|e| anyhow::anyhow!("invalid allowed_wireless_cidrs: {e}"))?;
            let now = now_unix_secs();
            let signed = key.sign_admin(AdminCommandClaims {
                approver_id: key.approver_id.clone(),
                target_device_id: record.device_id.clone(),
                action: action.clone(),
                arg: arg.clone().unwrap_or_default(),
                issued_at: now,
                expires_at: now + 60,
                nonce: String::new(),
            })?;
            let res = send_signed_admin_command(&record, &signed, &allowed).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&res)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=remote-admin ok={} action={} device={} paused={} require_lease={} cidrs={}",
                    res.ok,
                    sanitize_field(&res.action),
                    sanitize_field(&record.device_id),
                    res.paused,
                    res.require_lease,
                    res.allowed_cidrs.len()
                ),
                OutputMode::Human => println!(
                    "Remote admin '{}' on {}: ok={} paused={} require_lease={} ({})",
                    res.action, record.device_name, res.ok, res.paused, res.require_lease, res.message
                ),
            }
        }
        Commands::Ios { action } => {
            Box::pin(run_ios_command(sess, action, mode)).await?;
        }
        Commands::Fleet { action } => {
            run_fleet_command(sess, action, mode).await?;
        }
        Commands::History { action } => {
            run_history_command(action, mode)?;
        }
        Commands::Baseline { action } => {
            run_baseline_command(sess, action, mode).await?;
        }
        Commands::Mcp { .. }
        | Commands::DumpConfig
        | Commands::ServeApk { .. }
        | Commands::Serve { .. }
        | Commands::Farm { .. }
        | Commands::Ch { .. } => unreachable!(),
    }

    Ok(())
}

/// Maps a CLI command to its Clearing House `(operation_name, optional_package)` pair,
/// returning `None` for offline/meta commands and non-blocking `watch`.
fn classify_cli_command(cmd: &Commands) -> Option<(&'static str, Option<String>)> {
    match cmd {
        // Offline / meta / self-coordinated commands bypass transparent check-in.
        Commands::Ch { .. }
        | Commands::Serve { .. }
        | Commands::Farm { .. }
        | Commands::Mcp { .. }
        | Commands::DumpConfig
        | Commands::ApkAudit { .. }
        | Commands::ServeApk { .. }
        | Commands::Doctor { .. }
        | Commands::Devices
        | Commands::Discover { .. }
        | Commands::PairApp { .. }
        | Commands::CompanionStatus { .. }
        | Commands::PairHost { .. }
        | Commands::PairedDevices { .. }
        | Commands::RequestLease { .. }
        | Commands::Leases { .. }
        | Commands::PairApprover { .. }
        | Commands::RemoteAdmin { .. }
        | Commands::Connect { .. }
        | Commands::Tcpip { .. }
        | Commands::Tunnel { .. }
        | Commands::Disconnect { .. }
        | Commands::Pair { .. }
        | Commands::ReplayInfo { .. }
        | Commands::Fleet { .. }
        | Commands::Ios { .. }
        | Commands::History { .. }
        | Commands::Baseline {
            action: BaselineAction::List | BaselineAction::Delete { .. },
        }
        | Commands::Watch { .. }
        | Commands::Voice {
            action: VoiceAction::Providers,
        } => None,

        // Read-only telemetry & inspection operations (`ReadOnlyShared`).
        Commands::Info
        | Commands::Packages { .. }
        | Commands::Webviews
        | Commands::WebviewForward { .. }
        | Commands::Pull { .. } => Some(("info", None)),
        Commands::Logcat { package, .. } => Some(("logs", package.clone())),
        Commands::Crashes { package, .. } => Some(("crashes", package.clone())),
        Commands::Health => Some(("health", None)),
        Commands::Notifications { .. } => Some(("notifications", None)),
        Commands::Clipboard {
            action: ClipboardAction::Get,
        } => Some(("status", None)),
        Commands::Vdisplay {
            action: VdisplayAction::List,
        } => Some(("info", None)),
        Commands::Perf { action } => match action {
            PerfAction::Jank { package, .. } => Some(("gfx", package.clone())),
            PerfAction::Meminfo { package } => Some(("meminfo", package.clone())),
            PerfAction::Startup { target, .. } => {
                let pkg = target.split('/').next().map(ToString::to_string);
                Some(("launch", pkg))
            }
        },

        // Interactive UI operations (`VirtualDisplay { package }` when package present, else `ExclusiveDevice`).
        Commands::Snap { package, .. } => Some(("snapshot", package.clone())),
        Commands::Shot { package, .. } => Some(("screenshot", package.clone())),
        Commands::Annotate { .. } => Some(("screenshot", None)),
        Commands::Tap { package, .. } => Some(("tap", package.clone())),
        Commands::Type { package, .. } => Some(("type", package.clone())),
        Commands::DoubleTap { .. } => Some(("tap", None)),
        Commands::Drag { .. } | Commands::Pinch { .. } | Commands::ScrollTo { .. } => {
            Some(("swipe", None))
        }
        Commands::HideKeyboard => Some(("key", None)),
        Commands::Swipe { package, .. } => Some(("swipe", package.clone())),
        Commands::Key { package, .. } => Some(("key", package.clone())),
        Commands::Launch { package, .. } => Some(("launch", package.clone())),
        Commands::Stop { package } => Some(("stop", Some(package.clone()))),
        Commands::WaitFor { .. } => Some(("wait", None)),
        Commands::AssertText { .. } => Some(("assert", None)),
        Commands::AssertAudit { .. } => Some(("audit", None)),
        Commands::Audit { package, .. } => Some(("audit", package.clone())),
        Commands::VisualRegression { .. } => Some(("diff", None)),
        Commands::Baseline {
            action: BaselineAction::Save { .. },
        } => Some(("screenshot", None)),
        Commands::Baseline {
            action: BaselineAction::Diff { .. },
        } => Some(("diff", None)),
        Commands::Batch { package, .. } => Some(("batch", package.clone())),
        Commands::Test {
            package,
            parallel_tabs,
            extra_files,
            ..
        } => {
            if *parallel_tabs && !extra_files.is_empty() {
                None
            } else {
                Some(("test", package.clone()))
            }
        }
        Commands::FlutterTree { .. } | Commands::FlutterReload { .. } => Some(("flutter", None)),
        Commands::RecordVideo { .. } => Some(("record", None)),
        Commands::Replay { .. } => Some(("replay", None)),
        Commands::A11y {
            action: A11yAction::Talkback { .. },
        } => Some(("talkback", None)),

        // Global device-mutating operations (`ExclusiveDevice`).
        Commands::Install { .. } => Some(("install", None)),
        Commands::Uninstall { package } => Some(("uninstall", Some(package.clone()))),
        Commands::AppClear { package } => Some(("clear-data", Some(package.clone()))),
        Commands::Permission { action } => match action {
            PermissionAction::Grant { package, .. } | PermissionAction::Revoke { package, .. } => {
                Some(("permissions", Some(package.clone())))
            }
        },
        Commands::Orientation { .. } => Some(("orientation", None)),
        Commands::Location { .. } => Some(("location", None)),
        Commands::Voice { .. } => Some(("voice", None)),
        Commands::Takeover { .. } => Some(("takeover", None)),
        Commands::QaMatrix { .. } => Some(("qa-matrix", None)),
        Commands::DemoMode { .. }
        | Commands::Animations { .. }
        | Commands::Locale { .. }
        | Commands::Push { .. }
        | Commands::Clipboard {
            action: ClipboardAction::Set { .. },
        }
        | Commands::Camera { .. }
        | Commands::Simulate { .. }
        | Commands::Network { .. }
        | Commands::Vdisplay { .. }
        | Commands::ScreenPower { .. }
        | Commands::KeepActive { .. }
        | Commands::Uhid { .. } => Some(("settings", None)),
    }
}

/// Waits for `SIGINT` (Ctrl+C) or, on Unix, `SIGTERM` so long-running CLI commands like
/// `watch` always execute graceful device stream/display teardown on `kill <pid>`.
async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Returns `true` when automatic Clearing House virtual-display provisioning should be attempted.
/// Focus-isolated virtual displays are Android-only (`papz-helper.dex`), so iOS targets skip them.
const fn should_attempt_auto_virtual_display(platform: Option<Platform>) -> bool {
    !matches!(platform, Some(Platform::Ios))
}

/// Resolves a target device serial (and known platform, if already determined) for Clearing House
/// check-in without acquiring any local `MobileSession` advisory lock. Returns `None` if no unique
/// online device is found so the underlying CLI command surfaces its normal selection error.
async fn resolve_broker_target(
    sess: &MobileSession,
    preferred: Option<&str>,
) -> Option<(String, Option<Platform>)> {
    if let Some(resolved) = sess.resolve_broker_target_online(preferred).await {
        return Some(resolved);
    }
    if let Some(serial) = preferred.map(str::trim).filter(|s| !s.is_empty()) {
        return Some((serial.to_string(), None));
    }
    if let Some(runner) = sess.ios_runner_override() {
        return Some((format!("ios-runner:{runner}"), Some(Platform::Ios)));
    }
    None
}

/// Resolves a target device serial for Clearing House check-in without acquiring any local
/// `MobileSession` advisory lock.
async fn resolve_broker_target_serial(
    sess: &MobileSession,
    preferred: Option<&str>,
) -> Option<String> {
    resolve_broker_target(sess, preferred)
        .await
        .map(|(serial, _)| serial)
}

/// Formats optional battery/thermal/screen fields from Companion `/api/status` into a terse summary.
fn format_companion_health_summary(st: &serde_json::Value) -> String {
    let mut parts = Vec::new();
    if let Some(pct) = st.get("battery_pct").and_then(serde_json::Value::as_u64) {
        parts.push(format!("bat={pct}%"));
    }
    if let Some(temp) = st.get("battery_temp_c").and_then(serde_json::Value::as_f64) {
        parts.push(format!("temp={temp:.1}C"));
    }
    if let Some(plugged) = st.get("battery_plugged").and_then(serde_json::Value::as_str) {
        parts.push(format!("plugged={plugged}"));
    }
    if let Some(screen) = st.get("screen_on").and_then(serde_json::Value::as_bool) {
        parts.push(format!("screen={}", if screen { "on" } else { "off" }));
    }
    if parts.is_empty() {
        "ok".to_string()
    } else {
        parts.join(" ")
    }
}

fn print_farm_serve_started(
    mode: OutputMode,
    handle: &papz_mobile_proto::FarmServerHandle,
    token_path: &std::path::Path,
    allowed_cidrs: &[String],
    lease_ttl_secs: u64,
    require_lease: bool,
    idle_sleep_secs: u64,
) -> Result<()> {
    let connect_host = if handle.listen_addr.ip().is_unspecified() {
        "<host-lan-ip>".to_string()
    } else {
        handle.listen_addr.ip().to_string()
    };
    let port = handle.listen_addr.port();

    match mode {
        OutputMode::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "listen_addr": handle.listen_addr.to_string(),
                    "host_name": handle.host_name,
                    "pin_sha256": handle.pin_sha256,
                    "token_path": token_path,
                    "cert_path": handle.cert_path,
                    "allowed_cidrs": allowed_cidrs,
                    "mdns_active": handle.mdns_active,
                    "lease_ttl_secs": lease_ttl_secs,
                    "require_lease": require_lease,
                    "idle_sleep_secs": idle_sleep_secs,
                }))?
            );
        }
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd=serve listen={} host={} pin_sha256={} token_file={} mdns={} require_lease={} ttl_s={} idle_sleep_s={} cidrs={}",
                sanitize_field(&handle.listen_addr.to_string()),
                sanitize_field(&handle.host_name),
                sanitize_field(&handle.pin_sha256),
                sanitize_field(&token_path.display().to_string()),
                handle.mdns_active,
                require_lease,
                lease_ttl_secs,
                idle_sleep_secs,
                sanitize_field(&allowed_cidrs.join(",")),
            );
        }
        OutputMode::Human => {
            println!(
                "Papz Mobile LAN Device Farm listening on tls://{} (host={})",
                handle.listen_addr, handle.host_name
            );
            println!("  pin_sha256:    {}", handle.pin_sha256);
            println!("  token_path:    {}", token_path.display());
            println!("  cert_path:     {}", handle.cert_path.display());
            println!("  allowed_cidrs: {}", allowed_cidrs.join(", "));
            println!("  mdns_active:   {}", handle.mdns_active);
            println!(
                "  lease_policy:  ttl={}s, require_lease={}",
                lease_ttl_secs, require_lease
            );
            if idle_sleep_secs > 0 {
                println!("  idle_sleep:    {}s (auto-wake on next RPC)", idle_sleep_secs);
            }
            println!("  Connect from a LAN client:");
            println!(
                "    papz-mobile --remote tls://{connect_host}:{port} --remote-pin {} --remote-token \"$(cat '{}')\" devices",
                handle.pin_sha256,
                token_path.display()
            );
            println!("  Press Ctrl-C to stop.");
        }
    }
    Ok(())
}

async fn run_farm_command(
    farm_cfg: &papz_mobile_core::FarmConfig,
    cli_remote: Option<&str>,
    cli_token: Option<&str>,
    cli_pin: Option<&str>,
    cli_agent: Option<&str>,
    action: FarmAction,
    mode: OutputMode,
) -> Result<()> {
    match action {
        FarmAction::Status => {
            let Some(ep) = farm::resolve_farm_endpoint(farm_cfg, cli_remote, cli_token, cli_pin)?
            else {
                bail!(
                    "no remote LAN Device Farm configured (pass --remote tls://<host>:8469, set PAPZ_MOBILE_REMOTE, or configure [farm].remote_url)"
                );
            };
            let client_name = cli_agent
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("papz-cli-{}", std::process::id()));
            let client = RemoteFarmClient::connect(&ep, &client_name)
                .await
                .map_err(|e| anyhow::anyhow!("failed to connect to remote farm {}: {e}", ep.addr))?;
            let pong = client
                .ping()
                .await
                .map_err(|e| anyhow::anyhow!("remote farm ping failed: {e}"))?;
            let devices = client
                .list_devices()
                .await
                .map_err(|e| anyhow::anyhow!("remote farm list_devices failed: {e}"))?;

            match mode {
                OutputMode::Json => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "endpoint": ep.addr,
                            "host_name": pong.host_name,
                            "server_version": pong.server_version,
                            "protocol_version": pong.protocol_version,
                            "uptime_ms": pong.uptime_ms,
                            "device_count": pong.device_count,
                            "active_leases": pong.active_leases,
                            "devices": devices,
                        }))?
                    );
                }
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=farm-status endpoint={} host={} ver={} proto={} uptime_ms={} devices={} leases={}",
                        sanitize_field(&ep.addr),
                        sanitize_field(&pong.host_name),
                        sanitize_field(&pong.server_version),
                        pong.protocol_version,
                        pong.uptime_ms,
                        pong.device_count,
                        pong.active_leases,
                    );
                    println!(
                        "#devices[{}/{}]\tserial\tplatform\ttransport\tstate\tmodel\tlease_holder",
                        devices.len(),
                        devices.len()
                    );
                    for entry in &devices {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&entry.info.serial),
                            entry.info.platform,
                            entry.info.transport,
                            entry.info.state,
                            sanitize_field(entry.info.model.as_deref().unwrap_or("-")),
                            sanitize_field(entry.lease_holder.as_deref().unwrap_or("-")),
                        );
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Papz Mobile LAN Device Farm — {} (tls://{})",
                        pong.host_name, ep.addr
                    );
                    println!(
                        "  version:       v{} (protocol v{})",
                        pong.server_version, pong.protocol_version
                    );
                    println!("  uptime:        {} ms", pong.uptime_ms);
                    println!("  devices:       {}", pong.device_count);
                    println!("  active_leases: {}", pong.active_leases);
                    if devices.is_empty() {
                        println!("  (no attached devices)");
                    } else {
                        println!("  Devices:");
                        for entry in &devices {
                            let lease_note = match entry.lease_holder.as_deref() {
                                Some(holder) => format!(" [leased:{holder}]"),
                                None => String::new(),
                            };
                            println!(
                                "    {:<36} platform={:<8} {:<10} {:<10} {}{}",
                                entry.info.serial,
                                entry.info.platform,
                                entry.info.transport,
                                entry.info.state,
                                entry.info.model.as_deref().unwrap_or("-"),
                                lease_note
                            );
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

async fn run_ch_command(
    cfg: &MobileConfig,
    global_serial: Option<&str>,
    ch_opts: &broker::CliBrokerOptions,
    global_read_only: bool,
    action: ClearingHouseCmd,
    mode: OutputMode,
) -> Result<()> {
    match action {
        ClearingHouseCmd::Daemon {
            socket,
            lan_listen,
            lan_cidr,
            tls_cert,
            tls_key,
            token_file,
            max_vd,
            idle_shutdown_secs,
        } => {
            let plan = broker::prepare_daemon_plan(
                &cfg.clearinghouse,
                cfg.adb.clone(),
                socket,
                lan_listen,
                &lan_cidr,
                tls_cert,
                tls_key,
                token_file,
                max_vd,
                idle_shutdown_secs,
            )?;
            let handle = start_broker_server(plan.server_options).await?;
            broker::run_broker_foreground_until_signal(handle).await?;
        }
        ClearingHouseCmd::Start {
            socket,
            lan_listen,
            lan_cidr,
            tls_cert,
            tls_key,
            token_file,
            max_vd,
            foreground,
        } => {
            let plan = broker::prepare_daemon_plan(
                &cfg.clearinghouse,
                cfg.adb.clone(),
                socket,
                lan_listen,
                &lan_cidr,
                tls_cert,
                tls_key,
                token_file,
                max_vd,
                None,
            )?;
            if foreground {
                let handle = start_broker_server(plan.server_options).await?;
                let bound_lan = handle.lan_addr.map(|a| a.to_string());
                let bound_pin = handle
                    .lan_pin_sha256
                    .clone()
                    .or_else(|| plan.lan_pin_sha256.clone());
                let mode_str = if bound_lan.is_some() {
                    "unix+lan_tls"
                } else {
                    "unix"
                };
                print_ch_started(
                    mode,
                    &handle.socket_path,
                    std::process::id(),
                    mode_str,
                    false,
                    bound_lan.as_deref(),
                    bound_pin.as_deref(),
                    plan.token_path.as_deref(),
                    &plan.allowed_cidrs,
                )?;
                broker::run_broker_foreground_until_signal(handle).await?;
            } else {
                let sock = plan.server_options.socket_path.clone();
                let client = ClearingHouseClient::new(BrokerEndpoint::Unix(sock.clone()));
                if let Ok(snap) = client.status(None).await {
                    print_ch_started(
                        mode,
                        &sock,
                        snap.broker.pid,
                        &snap.broker.mode,
                        true,
                        snap.broker.lan_listen_addr.as_deref(),
                        plan.lan_pin_sha256.as_deref(),
                        plan.token_path.as_deref(),
                        &plan.allowed_cidrs,
                    )?;
                    return Ok(());
                }

                let exe = std::env::current_exe()
                    .map_err(|e| anyhow::anyhow!("failed to locate papz-mobile executable: {e}"))?;
                let mut cmd = std::process::Command::new(&exe);
                cmd.args(["ch", "daemon", "--socket"]).arg(&sock);
                cmd.args([
                    "--max-vd",
                    &plan.server_options.scheduler_config.max_virtual_displays.to_string(),
                ]);
                if let Some(lan_addr) = plan.server_options.lan_listen_addr {
                    cmd.args(["--lan-listen", &lan_addr.to_string()]);
                    for cidr in &plan.allowed_cidrs {
                        cmd.args(["--lan-cidr", cidr]);
                    }
                    if let Some(cert) = &plan.cert_path {
                        cmd.arg("--tls-cert").arg(cert);
                    }
                    if let Some(key) = &plan.key_path {
                        cmd.arg("--tls-key").arg(key);
                    }
                    if let Some(tok) = &plan.token_path {
                        cmd.arg("--token-file").arg(tok);
                    }
                }
                cmd.stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                cmd.spawn().map_err(|e| {
                    anyhow::anyhow!("failed to spawn detached clearing house daemon: {e}")
                })?;

                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut ready_snap: Option<BrokerStatusSnapshot> = None;
                while std::time::Instant::now() < deadline {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    if let Ok(snap) = client.status(None).await {
                        ready_snap = Some(snap);
                        break;
                    }
                }
                let snap = ready_snap.ok_or_else(|| {
                    anyhow::anyhow!(
                        "detached clearing house daemon did not respond on {} within 3s",
                        sock.display()
                    )
                })?;
                print_ch_started(
                    mode,
                    &sock,
                    snap.broker.pid,
                    &snap.broker.mode,
                    false,
                    snap.broker.lan_listen_addr.as_deref(),
                    plan.lan_pin_sha256.as_deref(),
                    plan.token_path.as_deref(),
                    &plan.allowed_cidrs,
                )?;
            }
        }
        ClearingHouseCmd::Status { device } => {
            let filter = device.as_deref().or(global_serial);
            let snap = fetch_ch_status_or_stopped(cfg, ch_opts, filter).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&snap)?),
                OutputMode::Ai => print!("{}", format_broker_status_ai(&snap)),
                OutputMode::Human => print_ch_status_human(&snap),
            }
        }
        ClearingHouseCmd::Queue { device } => {
            let filter = device.as_deref().or(global_serial);
            let snap = fetch_ch_status_or_stopped(cfg, ch_opts, filter).await?;
            print_ch_queue(mode, &snap)?;
        }
        ClearingHouseCmd::Claim {
            device,
            package,
            ttl,
            wait,
            label,
        } => {
            if ch_opts.exclusive && global_read_only {
                bail!("cannot specify both --exclusive and --read-only on `ch claim`");
            }
            let serial = match device.as_deref().or(global_serial) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    let adb = AdbClient::from_config(&cfg.adb);
                    let devices = adb.list_devices().await?;
                    let online: Vec<_> = devices
                        .into_iter()
                        .filter(|d| d.state == DeviceState::Online)
                        .collect();
                    match online.len() {
                        0 => bail!("no online Android devices found; pass --device <serial>"),
                        1 => online[0].serial.clone(),
                        n => {
                            let list = online
                                .iter()
                                .map(|d| d.serial.as_str())
                                .collect::<Vec<_>>()
                                .join(", ");
                            bail!("{n} online devices connected ({list}); specify --device <serial>")
                        }
                    }
                }
            };

            let eff_pkg = package
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    ch_opts
                        .ch_package
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            let slot_mode = if ch_opts.exclusive {
                SlotMode::ExclusiveDevice
            } else if global_read_only {
                SlotMode::ReadOnlyShared
            } else if let Some(pkg) = eff_pkg {
                SlotMode::VirtualDisplay {
                    package: pkg.to_string(),
                }
            } else {
                SlotMode::ExclusiveDevice
            };

            let client = broker::connect_broker(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
                true,
            )
            .await?;

            // Sticky manual claims intentionally set `pid: None` so the broker does not reap the
            // lease as `DeadPid` after `papz-mobile ch claim` exits.
            let mode_label = slot_mode.short_label();
            let req = ClaimRequest {
                device_serial: serial.clone(),
                mode: slot_mode,
                priority: ch_opts.priority,
                agent_id: broker::resolve_default_agent_id(ch_opts.agent_id.as_deref()),
                label: label.unwrap_or_else(|| "sticky-claim".to_string()),
                pid: None,
                host: broker::resolve_client_host(client.endpoint()),
                ttl_secs: Some(ttl.unwrap_or(cfg.clearinghouse.default_ttl_secs)),
                display_id: None,
                tab_name: None,
                keep_alive: false,
            };

            let wait_secs = wait.unwrap_or(cfg.clearinghouse.wait_timeout_secs);
            let mut last_pos: Option<usize> = None;
            let lease = client
                .claim_and_wait(
                    req,
                    std::time::Duration::from_secs(wait_secs),
                    |pos, _blockers| {
                        if last_pos != Some(pos) {
                            last_pos = Some(pos);
                            eprintln!(
                                "[papz-mobile ch] queued #{pos} on {serial} ({mode_label}) — waiting..."
                            );
                        }
                    },
                )
                .await?;

            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&lease)?),
                OutputMode::Ai => println!("{}", format_lease_ai(&lease)),
                OutputMode::Human => {
                    println!("Acquired Clearing House lease {}", lease.lease_id);
                    println!("  device: {}", lease.device_serial);
                    println!("  mode:   {}", lease.mode.short_label());
                    println!("  agent:  {}", lease.agent_id);
                    println!("  ttl:    {}s", lease.ttl_secs);
                }
            }
        }
        ClearingHouseCmd::Heartbeat { lease_id, ttl } => {
            let client = broker::connect_broker(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
                false,
            )
            .await?;
            let lease = client.heartbeat(&lease_id, ttl).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&lease)?),
                OutputMode::Ai => println!("{}", format_lease_ai(&lease)),
                OutputMode::Human => {
                    println!(
                        "Refreshed lease {} on {} (mode={}, ttl={}s)",
                        lease.lease_id,
                        lease.device_serial,
                        lease.mode.short_label(),
                        lease.ttl_secs
                    );
                }
            }
        }
        ClearingHouseCmd::Release { lease_id, force } => {
            let client = broker::connect_broker(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
                false,
            )
            .await?;
            let (released, promoted_count) = if force {
                client.force_release(&lease_id).await?
            } else {
                client.release(&lease_id).await?
            };
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "released": released,
                        "promoted_count": promoted_count,
                        "forced": force
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=ch-release lease={} dev={} mode={} held_ms={} promoted={} forced={}",
                    sanitize_field(&released.lease_id),
                    sanitize_field(&released.device_serial),
                    sanitize_field(&released.mode.short_label()),
                    released.held_ms,
                    promoted_count,
                    force
                ),
                OutputMode::Human => {
                    println!(
                        "Released lease {} on {} (held {}ms, promoted {} queued ticket(s))",
                        released.lease_id, released.device_serial, released.held_ms, promoted_count
                    );
                }
            }
        }
        ClearingHouseCmd::Tab { action } => {
            run_ch_tab_command(cfg, global_serial, ch_opts, action, mode).await?;
        }
        ClearingHouseCmd::Stop => {
            let endpoint = broker::resolve_broker_endpoint(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
            )?;
            let is_unix = matches!(endpoint, BrokerEndpoint::Unix(_));
            let client = ClearingHouseClient::new(endpoint);
            match client.shutdown().await {
                Ok(()) => print_simple(
                    mode,
                    "ch-stop",
                    "clearing house broker shutting down",
                    json!({ "stopped": true, "was_running": true }),
                )?,
                Err(ref err) if is_unix && broker::is_local_broker_not_running(err) => {
                    print_simple(
                        mode,
                        "ch-stop",
                        "clearing house broker is not running",
                        json!({ "stopped": true, "was_running": false }),
                    )?;
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

async fn start_watch_h264_pump(
    dev: &papz_mobile_adb::AndroidDevice,
    handle: &WatchHandle,
    display_id: Option<u32>,
    max_width: u32,
    max_fps: u32,
    codec: VideoCodec,
) -> Result<(watch::Sender<bool>, tokio::task::JoinHandle<()>)> {
    // Auto-select transport-appropriate initial bitrate: Wireless ADB (`ip:port`) starts at
    // 2.5 Mbps (cap 4 Mbps), USB starts at 4 Mbps (cap 6 Mbps).
    let is_wifi = dev.serial().contains(':');
    let target_bitrate: u32 = if is_wifi { 4_000_000 } else { 6_000_000 };
    let initial_bitrate: u32 = if is_wifi { 2_500_000 } else { 4_000_000 };
    let min_bitrate: u32 = 800_000;

    let stream_cfg = VideoStreamConfig {
        display_id,
        max_width,
        max_fps,
        bit_rate_bps: initial_bitrate,
        codec,
    };
    dev.start_video_stream(&stream_cfg)
        .await
        .map_err(|e| anyhow::anyhow!("failed to start hardware H.264 stream: {e}"))?;
    let mut vid_stream = match dev.connect_video_stream().await {
        Ok(s) => s,
        Err(e) => {
            let _ = dev.stop_video_stream().await;
            bail!("failed to connect hardware H.264 stream: {e}");
        }
    };
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let pump_handle = handle.clone();
    let tune_dev = dev.clone();
    let task = tokio::spawn(async move {
        // AIMD dynamic bitrate controller: steps down -30% on sustained stall/jitter, recovers
        // +15% after 10 s of smooth delivery via live `VIDEO_BITRATE` without dropping frames.
        let mut current_bitrate = initial_bitrate;
        let mut slow_streak: u8 = 0;
        let mut last_step_change = std::time::Instant::now();
        let mut last_packet_at = std::time::Instant::now();
        let mut recent_bytes: usize = 0;
        let mut window_start = std::time::Instant::now();

        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                pkt = Pmv1Packet::read_async(&mut vid_stream) => {
                    match pkt {
                        Ok(p) => {
                            let now = std::time::Instant::now();
                            let gap_ms = now.duration_since(last_packet_at).as_millis();
                            last_packet_at = now;
                            recent_bytes = recent_bytes.saturating_add(p.payload.len());

                            pump_handle.push_video_packet(p).await;

                            // Evaluate AIMD only on active motion (>32 KB/s) so idle repeats do not trigger false drops.
                            let win_elapsed = now.duration_since(window_start);
                            if win_elapsed >= std::time::Duration::from_secs(1) {
                                let bps = (recent_bytes as u64)
                                    .saturating_mul(8_000)
                                    / (win_elapsed.as_millis() as u64).max(1);
                                recent_bytes = 0;
                                window_start = now;
                                if bps > 256_000 && gap_ms > 280 {
                                    slow_streak = slow_streak.saturating_add(1);
                                } else {
                                    slow_streak = 0;
                                }

                                if slow_streak >= 2
                                    && current_bitrate > min_bitrate
                                    && now.duration_since(last_step_change)
                                        >= std::time::Duration::from_secs(3)
                                {
                                    let next = ((current_bitrate as u64 * 70) / 100)
                                        .max(min_bitrate as u64) as u32;
                                    if next < current_bitrate && tune_dev.set_video_bitrate(next).await.is_ok() {
                                        current_bitrate = next;
                                        last_step_change = now;
                                        slow_streak = 0;
                                    }
                                } else if slow_streak == 0
                                    && current_bitrate < target_bitrate
                                    && bps > 256_000
                                    && now.duration_since(last_step_change)
                                        >= std::time::Duration::from_secs(10)
                                {
                                    let next = ((current_bitrate as u64 * 115) / 100)
                                        .min(target_bitrate as u64) as u32;
                                    if next > current_bitrate && tune_dev.set_video_bitrate(next).await.is_ok() {
                                        current_bitrate = next;
                                        last_step_change = now;
                                    }
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
    Ok((stop_tx, task))
}

async fn stop_watch_h264_pump(
    dev: &papz_mobile_adb::AndroidDevice,
    video_started: bool,
    pump_stop_tx: Option<watch::Sender<bool>>,
    pump_task: Option<tokio::task::JoinHandle<()>>,
) {
    if let Some(tx) = pump_stop_tx {
        let _ = tx.send(true);
    }
    if video_started {
        let _ = dev.stop_video_stream().await;
    }
    if let Some(task) = pump_task {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(1500), task).await;
    }
}

async fn run_parallel_tab_suites(
    base_sess: &MobileSession,
    suite_files: &[PathBuf],
    package_fallback: Option<&str>,
    ch_opts: &broker::CliBrokerOptions,
    continue_on_error: bool,
    trace_out: Option<&std::path::Path>,
    mode: OutputMode,
) -> Result<()> {
    // 1. Load every TOML suite upfront and verify each has a target package for VD isolation.
    let mut loaded_entries: Vec<(usize, PathBuf, suite::TestSuiteFile, String)> =
        Vec::with_capacity(suite_files.len());
    for (idx, path) in suite_files.iter().enumerate() {
        let loaded = suite::load_toml_suite(path)?;
        let pkg = loaded
            .suite
            .package
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| package_fallback.map(str::trim).filter(|s| !s.is_empty()))
            .or_else(|| {
                ch_opts
                    .ch_package
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "parallel-tabs suite {} requires `package` in [suite] or `--package`",
                    path.display()
                )
            })?
            .to_string();
        loaded_entries.push((idx, path.clone(), loaded, pkg));
    }

    // 2. Resolve target online device serial once upfront outside any task.
    let target_serial = resolve_broker_target_serial(base_sess, base_sess.active_serial())
        .await
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no online Android device found for `test --parallel-tabs` (pass --serial)"
            )
        })?;

    // 3. Fan out suites concurrently via tokio::task::JoinSet on isolated virtual displays.
    let mut join_set: tokio::task::JoinSet<(usize, PathBuf, Result<suite::SuiteReport>)> =
        tokio::task::JoinSet::new();
    let ch_cfg = base_sess.config.clearinghouse.clone();
    let base_opts = ch_opts.clone();
    let read_only = base_sess.policy.read_only;

    for (idx, path, loaded, pkg) in loaded_entries {
        let mut tab_sess = base_sess.fork_for_tab(None)?;
        tab_sess.set_preferred_serial(target_serial.clone());
        let serial_owned = target_serial.clone();
        let ch_cfg_owned = ch_cfg.clone();
        let mut opts_owned = base_opts.clone();
        opts_owned.tab_name = None;
        opts_owned.lease_id = None;
        opts_owned.exclusive = false;
        let suite_trace = trace_out.map(|base_trace| {
            if suite_files.len() == 1 {
                base_trace.to_path_buf()
            } else {
                let stem = base_trace
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("trace");
                let ext = base_trace
                    .extension()
                    .and_then(|s| s.to_str())
                    .unwrap_or("papztrace");
                base_trace.with_file_name(format!("{stem}-tab{}.{ext}", idx + 1))
            }
        });

        join_set.spawn(async move {
            let res: Result<suite::SuiteReport> = async {
                let mut lease = broker::CliBrokerLease::acquire(
                    &ch_cfg_owned,
                    &opts_owned,
                    &serial_owned,
                    "test",
                    Some(&pkg),
                    None,
                )
                .await?;
                let mut created_vd: Option<u32> = None;
                let run_res = async {
                    if !read_only {
                        let spec = broker::default_auto_virtual_display_spec(&ch_cfg_owned, &pkg);
                        let did = tab_sess
                            .create_virtual_display(Some(&serial_owned), &spec, true)
                            .await?;
                        created_vd = Some(did);
                        if let Some(l) = lease.as_mut() {
                            let _ = l.attach_display(did).await;
                        }
                    }
                    suite::run_test_suite_with_base_dir(
                        &mut tab_sess,
                        &loaded,
                        path.parent(),
                        Some(&path),
                        continue_on_error,
                        suite_trace.as_deref(),
                    )
                    .await
                }
                .await;

                // Always destroy virtual display BEFORE releasing the Clearing House lease.
                if let Some(did) = created_vd {
                    let _ = tab_sess
                        .destroy_virtual_display(Some(&serial_owned), did)
                        .await;
                }
                if let Some(l) = lease {
                    let _ = l.release().await;
                }
                run_res
            }
            .await;
            (idx, path, res)
        });
    }

    let mut outcomes: Vec<(usize, PathBuf, Result<suite::SuiteReport>)> =
        Vec::with_capacity(suite_files.len());
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(item) => outcomes.push(item),
            Err(join_err) => bail!("parallel-tabs suite task panicked: {join_err}"),
        }
    }
    outcomes.sort_by_key(|(idx, _, _)| *idx);

    let mut reports = Vec::with_capacity(outcomes.len());
    let mut errors = Vec::new();
    for (_, path, res) in outcomes {
        match res {
            Ok(r) => reports.push(r),
            Err(e) => errors.push(format!("{}: {e}", path.display())),
        }
    }

    match mode {
        OutputMode::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "parallel_tabs": true,
                    "device_serial": target_serial,
                    "ok": errors.is_empty() && reports.iter().all(|r| r.ok),
                    "suites": reports,
                    "errors": errors,
                }))?
            );
        }
        OutputMode::Ai | OutputMode::Human => {
            for r in &reports {
                print_suite_report(mode, "test", r)?;
            }
            for e in &errors {
                eprintln!("[papz-mobile test --parallel-tabs] error: {e}");
            }
        }
    }

    if !errors.is_empty() {
        bail!(
            "parallel-tabs run had {} suite execution error(s): {}",
            errors.len(),
            errors.join("; ")
        );
    }
    let failed_suites: Vec<&str> = reports
        .iter()
        .filter(|r| !r.ok)
        .map(|r| r.name.as_str())
        .collect();
    if !failed_suites.is_empty() {
        bail!(
            "parallel-tabs failed in {} suite(s): {}",
            failed_suites.len(),
            failed_suites.join(", ")
        );
    }
    Ok(())
}

async fn run_ch_tab_command(
    cfg: &MobileConfig,
    global_serial: Option<&str>,
    ch_opts: &broker::CliBrokerOptions,
    action: ClearingHouseTabCmd,
    mode: OutputMode,
) -> Result<()> {
    match action {
        ClearingHouseTabCmd::Open {
            name,
            package,
            device,
            size,
            dpi,
            ttl,
            wait,
            launch,
            label,
        } => {
            let tab_name = validate_tab_name(&name).map_err(|e| anyhow::anyhow!("{e}"))?;
            if tab_name == session::DEFAULT_TAB_NAME {
                bail!(
                    "tab name '{}' is reserved for physical Display 0",
                    session::DEFAULT_TAB_NAME
                );
            }
            let pkg = package.trim();
            if pkg.is_empty() {
                bail!("`ch tab open` requires a non-empty --package");
            }
            let size_override = match size.as_deref() {
                Some(raw) => Some(broker::parse_vd_size_wxh(raw)?),
                None => None,
            };
            let spec = broker::build_tab_virtual_display_spec(
                &cfg.clearinghouse,
                &tab_name,
                size_override,
                dpi,
            )?;

            let serial = match device.as_deref().or(global_serial) {
                Some(s) if !s.trim().is_empty() => s.trim().to_string(),
                _ => {
                    let adb = AdbClient::from_config(&cfg.adb);
                    let devices = adb.list_devices().await?;
                    let online: Vec<_> = devices
                        .into_iter()
                        .filter(|d| d.state == DeviceState::Online)
                        .collect();
                    match online.len() {
                        0 => bail!("no online Android devices found; pass --device <serial>"),
                        1 => online[0].serial.clone(),
                        n => {
                            let list = online
                                .iter()
                                .map(|d| d.serial.as_str())
                                .collect::<Vec<_>>()
                                .join(", ");
                            bail!("{n} online devices connected ({list}); specify --device <serial>")
                        }
                    }
                }
            };

            let client = broker::connect_broker(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
                true,
            )
            .await?;

            // Warm tabs set `keep_alive: true` and `pid: None` so the lease persists after CLI exit
            // until explicitly closed (`ch tab close`) or TTL expiry.
            let slot_mode = SlotMode::VirtualDisplay {
                package: pkg.to_string(),
            };
            let mode_label = slot_mode.short_label();
            let req = ClaimRequest {
                device_serial: serial.clone(),
                mode: slot_mode,
                priority: ch_opts.priority,
                agent_id: broker::resolve_default_agent_id(ch_opts.agent_id.as_deref()),
                label: label.unwrap_or_else(|| format!("tab:{tab_name}")),
                pid: None,
                host: broker::resolve_client_host(client.endpoint()),
                ttl_secs: Some(ttl.unwrap_or(cfg.clearinghouse.default_ttl_secs)),
                display_id: None,
                tab_name: Some(tab_name.clone()),
                keep_alive: true,
            };

            let wait_secs = wait.unwrap_or(cfg.clearinghouse.wait_timeout_secs);
            let mut last_pos: Option<usize> = None;
            let mut guard = ClearingHouseLeaseGuard::acquire(
                client,
                req,
                std::time::Duration::from_secs(wait_secs),
                |pos, _blockers| {
                    if last_pos != Some(pos) {
                        last_pos = Some(pos);
                        eprintln!(
                            "[papz-mobile ch] queued #{pos} on {serial} ({mode_label}) for tab '{tab_name}' — waiting..."
                        );
                    }
                },
            )
            .await?;

            let mut sess = MobileSession::new(cfg.clone(), Some(serial.clone()))?;
            sess.set_broker_managed(true);
            let display_id = match sess.create_virtual_display(Some(&serial), &spec, true).await {
                Ok(did) => did,
                Err(err) => {
                    let _ = guard.release().await;
                    return Err(err);
                }
            };

            if let Err(err) = guard.attach_display(display_id).await {
                let _ = sess.destroy_virtual_display(Some(&serial), display_id).await;
                let _ = guard.release().await;
                return Err(anyhow::anyhow!(
                    "failed to attach display {display_id} to warm tab '{tab_name}': {err}"
                ));
            }

            let mut launch_output: Option<String> = None;
            let mut launch_error: Option<String> = None;
            if launch {
                match sess.launch(Some(&serial), Some(pkg), None, None).await {
                    Ok(out) => launch_output = Some(out),
                    Err(err) => {
                        eprintln!(
                            "[papz-mobile ch] warning: launch of {pkg} on tab '{tab_name}' (vd:{display_id}) failed: {err}"
                        );
                        launch_error = Some(err.to_string());
                    }
                }
            }

            // Detach guard so Drop does NOT release the warm tab lease on CLI exit.
            let lease = guard.detach();
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "tab_name": tab_name,
                        "device_serial": lease.device_serial,
                        "package": pkg,
                        "display_id": display_id,
                        "width": spec.width,
                        "height": spec.height,
                        "dpi": spec.density_dpi,
                        "launch_output": launch_output,
                        "launch_error": launch_error,
                        "lease": lease,
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=ch-tab-open tab={} dev={} vd={} pkg={} lease={} size={}x{}@{} ttl={}s keep_alive=true",
                    sanitize_field(&tab_name),
                    sanitize_field(&lease.device_serial),
                    display_id,
                    sanitize_field(pkg),
                    sanitize_field(&lease.lease_id),
                    spec.width,
                    spec.height,
                    spec.density_dpi,
                    lease.ttl_secs,
                ),
                OutputMode::Human => {
                    println!(
                        "Opened warm tab '{}' on {} (vd:{}, {}x{}@{}dpi)",
                        tab_name,
                        lease.device_serial,
                        display_id,
                        spec.width,
                        spec.height,
                        spec.density_dpi
                    );
                    println!("  package: {}", pkg);
                    println!(
                        "  lease:   {} (ttl={}s, keep_alive=true)",
                        lease.lease_id, lease.ttl_secs
                    );
                    println!("  use:     papz-mobile --tab {} snap", tab_name);
                }
            }
        }
        ClearingHouseTabCmd::List { device } => {
            let filter = device.as_deref().or(global_serial);
            let endpoint = broker::resolve_broker_endpoint(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
            )?;
            let is_unix = matches!(endpoint, BrokerEndpoint::Unix(_));
            let client = ClearingHouseClient::new(endpoint);
            let tabs = match client.list_tabs(filter).await {
                Ok(t) => t,
                Err(ref err) if is_unix && broker::is_local_broker_not_running(err) => Vec::new(),
                Err(err) => return Err(err.into()),
            };

            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "count": tabs.len(),
                        "tabs": tabs,
                    }))?
                ),
                OutputMode::Ai => {
                    println!("@papz-mobile cmd=ch-tab-list count={}", tabs.len());
                    println!(
                        "#tabs[{}/{}]\ttab\tdev\tvd\tmode\tlease\tttl_s\tkeep_alive",
                        tabs.len(),
                        tabs.len()
                    );
                    for t in &tabs {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(t.tab_name.as_deref().unwrap_or("-")),
                            sanitize_field(&t.device_serial),
                            t.display_id
                                .map(|d| d.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                            sanitize_field(&t.mode.short_label()),
                            sanitize_field(&t.lease_id),
                            t.ttl_secs,
                            t.keep_alive,
                        );
                    }
                }
                OutputMode::Human => {
                    if tabs.is_empty() {
                        println!("No active named VirtualDisplay tabs.");
                    } else {
                        println!("Active Clearing House tabs ({}):", tabs.len());
                        for t in &tabs {
                            println!(
                                "  {:<16} dev={} vd={} mode={} lease={} ttl={}s keep_alive={}",
                                t.tab_name.as_deref().unwrap_or("-"),
                                t.device_serial,
                                t.display_id
                                    .map(|d| d.to_string())
                                    .unwrap_or_else(|| "-".to_string()),
                                t.mode.short_label(),
                                t.lease_id,
                                t.ttl_secs,
                                t.keep_alive,
                            );
                        }
                    }
                }
            }
        }
        ClearingHouseTabCmd::Close { name, device } => {
            let tab_name = validate_tab_name(&name).map_err(|e| anyhow::anyhow!("{e}"))?;
            let filter = device.as_deref().or(global_serial);
            let client = broker::connect_broker(
                &cfg.clearinghouse,
                ch_opts.broker.as_deref(),
                ch_opts.broker_token.as_deref(),
                ch_opts.broker_pin.as_deref(),
                false,
            )
            .await?;
            let lease = client.lookup_tab(&tab_name, filter).await?;

            // Always destroy the attached virtual display BEFORE releasing the Clearing House lease.
            let mut display_destroyed = false;
            let mut destroy_error: Option<String> = None;
            if let Some(did) = lease.display_id {
                let dev = AdbClient::from_config(&cfg.adb).device(&lease.device_serial);
                match tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    dev.destroy_virtual_display(did),
                )
                .await
                {
                    Ok(Ok(())) => display_destroyed = true,
                    Ok(Err(e)) => {
                        eprintln!(
                            "[papz-mobile ch] warning: failed to destroy virtual display {did} on {} for tab '{tab_name}': {e}",
                            lease.device_serial
                        );
                        destroy_error = Some(e.to_string());
                    }
                    Err(_) => {
                        eprintln!(
                            "[papz-mobile ch] warning: timed out destroying virtual display {did} on {} for tab '{tab_name}'",
                            lease.device_serial
                        );
                        destroy_error = Some("timed out destroying virtual display".to_string());
                    }
                }
            }

            let (released, promoted_count) = client.release(&lease.lease_id).await?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "tab_name": tab_name,
                        "display_id": lease.display_id,
                        "display_destroyed": display_destroyed,
                        "destroy_error": destroy_error,
                        "released": released,
                        "promoted_count": promoted_count,
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=ch-tab-close tab={} dev={} vd={} destroyed={} lease={} held_ms={} promoted={}",
                    sanitize_field(&tab_name),
                    sanitize_field(&released.device_serial),
                    lease
                        .display_id
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "-".to_string()),
                    display_destroyed,
                    sanitize_field(&released.lease_id),
                    released.held_ms,
                    promoted_count,
                ),
                OutputMode::Human => {
                    println!(
                        "Closed tab '{}' on {} (vd={}, destroyed={}, lease={}, promoted={} queued)",
                        tab_name,
                        released.device_serial,
                        lease
                            .display_id
                            .map(|d| d.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        display_destroyed,
                        released.lease_id,
                        promoted_count,
                    );
                }
            }
        }
    }
    Ok(())
}

async fn fetch_ch_status_or_stopped(
    cfg: &MobileConfig,
    ch_opts: &broker::CliBrokerOptions,
    device_filter: Option<&str>,
) -> Result<BrokerStatusSnapshot> {
    let endpoint = broker::resolve_broker_endpoint(
        &cfg.clearinghouse,
        ch_opts.broker.as_deref(),
        ch_opts.broker_token.as_deref(),
        ch_opts.broker_pin.as_deref(),
    )?;
    let is_unix = matches!(endpoint, BrokerEndpoint::Unix(_));
    let client = ClearingHouseClient::new(endpoint.clone());
    match client.status(device_filter).await {
        Ok(snap) => Ok(snap),
        Err(ref err) if is_unix && broker::is_local_broker_not_running(err) => {
            let socket_path = match &endpoint {
                BrokerEndpoint::Unix(p) => Some(p.display().to_string()),
                BrokerEndpoint::LanTls { .. } => None,
            };
            Ok(BrokerStatusSnapshot {
                timestamp_ms: now_unix_ms(),
                broker: BrokerEndpointInfo {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    pid: 0,
                    uptime_ms: 0,
                    mode: "stopped".to_string(),
                    socket_path,
                    lan_listen_addr: None,
                    local_host: DEFAULT_LOCAL_HOST.to_string(),
                },
                config: SchedulerConfig::from_clearinghouse_config(&cfg.clearinghouse),
                total_active_leases: 0,
                total_queued_tickets: 0,
                devices: Vec::new(),
            })
        }
        Err(err) => Err(err.into()),
    }
}

#[allow(clippy::too_many_arguments)]
fn print_ch_started(
    mode: OutputMode,
    socket_path: &std::path::Path,
    pid: u32,
    broker_mode: &str,
    already_running: bool,
    lan_addr: Option<&str>,
    pin_sha256: Option<&str>,
    token_path: Option<&std::path::Path>,
    allowed_cidrs: &[String],
) -> Result<()> {
    match mode {
        OutputMode::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "socket_path": socket_path,
                    "pid": pid,
                    "mode": broker_mode,
                    "already_running": already_running,
                    "lan_addr": lan_addr,
                    "pin_sha256": pin_sha256,
                    "token_path": token_path,
                    "allowed_cidrs": allowed_cidrs,
                }))?
            );
        }
        OutputMode::Ai => {
            let mut line = format!(
                "@papz-mobile cmd=ch-start mode={} pid={} already_running={} socket={}",
                sanitize_field(broker_mode),
                pid,
                already_running,
                sanitize_field(&socket_path.display().to_string()),
            );
            if let Some(addr) = lan_addr {
                line.push_str(&format!(" lan_addr={}", sanitize_field(addr)));
            }
            if let Some(pin) = pin_sha256 {
                line.push_str(&format!(" pin_sha256={}", sanitize_field(pin)));
            }
            if let Some(tok) = token_path {
                line.push_str(&format!(
                    " token_file={}",
                    sanitize_field(&tok.display().to_string())
                ));
            }
            if !allowed_cidrs.is_empty() {
                line.push_str(&format!(
                    " allowed_cidrs={}",
                    sanitize_field(&allowed_cidrs.join(","))
                ));
            }
            println!("{line}");
        }
        OutputMode::Human => {
            let verb = if already_running {
                "already running"
            } else {
                "started"
            };
            println!("Papz Clearing House broker {verb} (pid={pid}, mode={broker_mode})");
            println!("  socket:        {}", socket_path.display());
            if let Some(addr) = lan_addr {
                println!("  lan_addr:      tls://{addr}");
            }
            if let Some(pin) = pin_sha256 {
                println!("  pin_sha256:    {pin}");
            }
            if let Some(tok) = token_path {
                println!("  token_file:    {}", tok.display());
            }
            if !allowed_cidrs.is_empty() {
                println!("  allowed_cidrs: {}", allowed_cidrs.join(", "));
            }
        }
    }
    Ok(())
}

fn print_ch_status_human(snap: &BrokerStatusSnapshot) {
    println!(
        "Papz Clearing House (mode={}, pid={}, uptime={}ms, active={}, queued={}, max_vd={})",
        snap.broker.mode,
        snap.broker.pid,
        snap.broker.uptime_ms,
        snap.total_active_leases,
        snap.total_queued_tickets,
        snap.config.max_virtual_displays
    );
    if let Some(sock) = &snap.broker.socket_path {
        println!("  socket:   {sock}");
    }
    if let Some(lan) = &snap.broker.lan_listen_addr {
        println!("  lan_tls:  tls://{lan}");
    }
    if snap.devices.is_empty() {
        println!("  No active leases or queued tickets.");
        return;
    }
    for dev in &snap.devices {
        println!(
            "  Device {} (vd={}/{}, exclusive={}, active={}, queued={})",
            dev.device_serial,
            dev.active_virtual_displays,
            dev.max_virtual_displays,
            dev.has_exclusive,
            dev.active_leases.len(),
            dev.queued_tickets.len()
        );
        for lease in &dev.active_leases {
            let rem_s = lease.remaining_ms(snap.timestamp_ms) / 1_000;
            let disp = lease
                .display_id
                .map_or_else(|| "-".to_string(), |d| d.to_string());
            println!(
                "    [ACTIVE] {:<22} mode={:<24} agent={:<14} disp={:<4} rem={}s label={}",
                lease.lease_id,
                lease.mode.short_label(),
                lease.agent_id,
                disp,
                rem_s,
                lease.label
            );
        }
        for (idx, ticket) in dev.queued_tickets.iter().enumerate() {
            println!(
                "    [QUEUE #{}] {:<20} mode={:<24} prio={:<6} agent={:<14} waited={}ms",
                idx + 1,
                ticket.ticket_id,
                ticket.mode.short_label(),
                ticket.priority.as_str(),
                ticket.agent_id,
                ticket.waited_ms(snap.timestamp_ms)
            );
        }
    }
}

fn print_ch_queue(mode: OutputMode, snap: &BrokerStatusSnapshot) -> Result<()> {
    match mode {
        OutputMode::Json => {
            let entries: Vec<_> = snap
                .devices
                .iter()
                .flat_map(|dev| {
                    dev.queued_tickets
                        .iter()
                        .enumerate()
                        .map(move |(idx, t)| {
                            json!({
                                "device_serial": dev.device_serial,
                                "position": idx + 1,
                                "ticket_id": t.ticket_id,
                                "mode": t.mode,
                                "priority": t.priority,
                                "agent_id": t.agent_id,
                                "host": t.host,
                                "waited_ms": t.waited_ms(snap.timestamp_ms),
                            })
                        })
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "broker_mode": snap.broker.mode,
                    "total_active_leases": snap.total_active_leases,
                    "total_queued_tickets": snap.total_queued_tickets,
                    "queue": entries
                }))?
            );
        }
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd=ch-queue mode={} queued={} active={}",
                sanitize_field(&snap.broker.mode),
                snap.total_queued_tickets,
                snap.total_active_leases
            );
            if snap.total_queued_tickets == 0 {
                println!("queue=empty");
            } else {
                println!(
                    "#queue[{}/{}]\tdevice\tpos\tticket\tmode\tprio\tagent\thost\twait_ms",
                    snap.total_queued_tickets, snap.total_queued_tickets
                );
                for dev in &snap.devices {
                    for (idx, t) in dev.queued_tickets.iter().enumerate() {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&dev.device_serial),
                            idx + 1,
                            sanitize_field(&t.ticket_id),
                            sanitize_field(&t.mode.short_label()),
                            t.priority.as_str(),
                            sanitize_field(&t.agent_id),
                            sanitize_field(&t.host),
                            t.waited_ms(snap.timestamp_ms)
                        );
                    }
                }
            }
        }
        OutputMode::Human => {
            if snap.total_queued_tickets == 0 {
                println!(
                    "Clearing House queue is empty (mode={}, {} active lease(s)).",
                    snap.broker.mode, snap.total_active_leases
                );
            } else {
                println!(
                    "Clearing House queue ({} waiting, {} active):",
                    snap.total_queued_tickets, snap.total_active_leases
                );
                for dev in &snap.devices {
                    for (idx, t) in dev.queued_tickets.iter().enumerate() {
                        println!(
                            "  {} #{} {} mode={} prio={} agent={} host={} waited={}ms",
                            dev.device_serial,
                            idx + 1,
                            t.ticket_id,
                            t.mode.short_label(),
                            t.priority.as_str(),
                            t.agent_id,
                            t.host,
                            t.waited_ms(snap.timestamp_ms)
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

fn resolve_ios_udid_alias(sess: &MobileSession, explicit: Option<&str>) -> Option<String> {
    let raw = explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| sess.active_serial())?;
    let inv = sess.load_inventory();
    if let Some(entry) = inv.find(raw) {
        if let Some(udid) = entry
            .udid
            .as_deref()
            .or(entry.serial.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(udid.to_string());
        }
    }
    Some(raw.to_string())
}

async fn run_ios_command(sess: &MobileSession, action: IosAction, mode: OutputMode) -> Result<()> {
    match action {
        IosAction::Devices => {
            let devs = discover_ios_devices().await;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&devs)?),
                OutputMode::Ai => {
                    println!("@papz-mobile cmd=ios-devices total={}", devs.len());
                    println!(
                        "#ios_devices[{}/{}]\tudid\tkind\tstate\tmodel\tos\tddi_train\tscale\tbackend\tmem_constrained",
                        devs.len(),
                        devs.len()
                    );
                    for d in &devs {
                        let kind = match d.target {
                            IosTarget::Simulator { .. } => "simulator",
                            IosTarget::PhysicalUsb { .. } => "usb",
                            IosTarget::DirectRunner { .. } => "runner",
                        };
                        let train = d
                            .ddi_train
                            .map(ddi_train_label)
                            .unwrap_or("-");
                        let backend = match d.capabilities.input_backend {
                            papz_mobile_ios::IosInputBackend::CoreDeviceNativeHid => "coredevice",
                            papz_mobile_ios::IosInputBackend::XctestRunner => "xctest",
                        };
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{:.1}x\t{}\t{}",
                            sanitize_field(&d.info.serial),
                            kind,
                            d.info.state,
                            sanitize_field(d.info.model.as_deref().unwrap_or("-")),
                            sanitize_field(d.os_version.as_deref().unwrap_or("-")),
                            train,
                            d.capabilities.scale_factor,
                            backend,
                            d.capabilities.memory_constrained
                        );
                    }
                }
                OutputMode::Human => {
                    if devs.is_empty() {
                        println!("No iOS simulators or USB devices found.");
                    } else {
                        for d in &devs {
                            let kind = match d.target {
                                IosTarget::Simulator { .. } => "simulator",
                                IosTarget::PhysicalUsb { .. } => "usb",
                                IosTarget::DirectRunner { .. } => "runner",
                            };
                            let train = d.ddi_train.map(ddi_train_label).unwrap_or("-");
                            let backend = match d.capabilities.input_backend {
                                papz_mobile_ios::IosInputBackend::CoreDeviceNativeHid => "coredevice",
                                papz_mobile_ios::IosInputBackend::XctestRunner => "xctest",
                            };
                            println!(
                                "{:<38} platform=ios kind={:<9} {:<8} {:<16} os={:<7} ddi={:<9} scale={:.1}x backend={}",
                                d.info.serial,
                                kind,
                                d.info.state,
                                d.info.model.as_deref().unwrap_or("-"),
                                d.os_version.as_deref().unwrap_or("-"),
                                train,
                                d.capabilities.scale_factor,
                                backend
                            );
                        }
                    }
                }
            }
        }
        IosAction::DdiStatus => {
            let report = inspect_ios_ddi_status();
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => {
                    let trains = if report.status.detected_trains.is_empty() {
                        "-".to_string()
                    } else {
                        report
                            .status
                            .detected_trains
                            .iter()
                            .copied()
                            .map(ddi_train_label)
                            .collect::<Vec<_>>()
                            .join(",")
                    };
                    println!(
                        "@papz-mobile cmd=ios-ddi-status env={} dir={} exists={} ready={} dmg={} manifest={} trustcache={} trains={}",
                        report.env_var,
                        sanitize_field(&report.status.cache_dir.display().to_string()),
                        report.status.exists,
                        report.ready,
                        report.status.has_image_dmg,
                        report.status.has_build_manifest,
                        report.status.has_trustcache,
                        trains
                    );
                    println!(
                        "#ddi_trains[{}/{}]\ttrain\tbuild\tios_range\tnative_hid\tdisplay_service\tpasteboard_pull",
                        report.reference_trains.len(),
                        report.reference_trains.len()
                    );
                    for t in &report.reference_trains {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            ddi_train_label(t.train),
                            t.reference_build,
                            t.ios_range,
                            t.supports_native_hid,
                            t.supports_display_service,
                            t.supports_pasteboard_pull
                        );
                    }
                    for g in &report.guidance {
                        println!("> guidance={}", sanitize_field(g));
                    }
                }
                OutputMode::Human => {
                    println!("iOS Personalized DDI Cache Status");
                    println!(
                        "  Env Override:  {}={}",
                        report.env_var,
                        report.env_override.as_deref().unwrap_or("(unset)")
                    );
                    println!("  Cache Dir:     {}", report.status.cache_dir.display());
                    println!(
                        "  Ready:         {} (exists={}, Image.dmg={}, BuildManifest.plist={}, trustcache={})",
                        report.ready,
                        report.status.exists,
                        report.status.has_image_dmg,
                        report.status.has_build_manifest,
                        report.status.has_trustcache
                    );
                    let trains = if report.status.detected_trains.is_empty() {
                        "none".to_string()
                    } else {
                        report
                            .status
                            .detected_trains
                            .iter()
                            .copied()
                            .map(ddi_train_label)
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    println!("  Cached Trains: {trains}");
                    println!("  Supported Trains:");
                    for t in &report.reference_trains {
                        println!(
                            "    - {} ({}): native_hid={} displayservice={} pasteboard_pull={}",
                            t.reference_build,
                            t.ios_range,
                            t.supports_native_hid,
                            t.supports_display_service,
                            t.supports_pasteboard_pull
                        );
                    }
                    for g in &report.guidance {
                        println!("  Guidance: {g}");
                    }
                }
            }
        }
        IosAction::Info { udid } => {
            let resolved_udid = resolve_ios_udid_alias(sess, Some(&udid)).unwrap_or(udid);
            let report = inspect_ios_device_info(&resolved_udid).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => {
                    let name = report
                        .lockdown
                        .as_ref()
                        .map(|d| d.name.as_str())
                        .or_else(|| report.simulator.as_ref().map(|s| s.name.as_str()))
                        .unwrap_or("-");
                    let model = report
                        .lockdown
                        .as_ref()
                        .map(|d| d.product_type.as_str())
                        .or_else(|| report.simulator.as_ref().map(|s| s.runtime.as_str()))
                        .unwrap_or("-");
                    let train = report.ddi_train.map(ddi_train_label).unwrap_or("-");
                    let backend = match report.capabilities.input_backend {
                        papz_mobile_ios::IosInputBackend::CoreDeviceNativeHid => "coredevice",
                        papz_mobile_ios::IosInputBackend::XctestRunner => "xctest",
                    };
                    println!(
                        "@papz-mobile cmd=ios-info udid={} kind={} name={} model={} os={} ddi_train={} scale={:.1}x backend={} mem_constrained={} max_nodes={}",
                        sanitize_field(&report.udid),
                        report.kind,
                        sanitize_field(name),
                        sanitize_field(model),
                        sanitize_field(report.os_version.as_deref().unwrap_or("-")),
                        train,
                        report.capabilities.scale_factor,
                        backend,
                        report.capabilities.memory_constrained,
                        report.capabilities.recommended_max_nodes
                    );
                }
                OutputMode::Human => {
                    println!("iOS Device Info ({}): {}", report.kind, report.udid);
                    if let Some(id) = report.device_id {
                        println!("  usbmux ID:  {id}");
                    }
                    if let Some(ver) = &report.os_version {
                        println!("  iOS Ver:    {ver}");
                    }
                    if let Some(train) = report.ddi_train {
                        println!("  DDI Train:  {}", ddi_train_label(train));
                    }
                    println!(
                        "  Profile:    scale={:.1}x mem_constrained={} max_depth={} max_nodes={}",
                        report.capabilities.scale_factor,
                        report.capabilities.memory_constrained,
                        report.capabilities.recommended_max_depth,
                        report.capabilities.recommended_max_nodes
                    );
                    if let Some(ld) = &report.lockdown {
                        println!("  Name:       {}", ld.name);
                        println!("  Model:      {} ({})", ld.product_type, ld.device_class);
                        println!("  Build:      {}", ld.build_version);
                    }
                    if let Some(sim) = &report.simulator {
                        println!("  Name:       {}", sim.name);
                        println!("  State:      {}", sim.state);
                        println!("  Runtime:    {}", sim.runtime);
                        println!("  Available:  {}", sim.is_available);
                    }
                }
            }
        }
        IosAction::Start {
            udid,
            bundle_id,
            ddi_dir,
            port,
            timeout_secs,
            daemon,
        } => {
            let resolved_udid = resolve_ios_udid_alias(sess, udid.as_deref());
            Box::pin(run_ios_start(
                sess,
                resolved_udid,
                bundle_id,
                ddi_dir,
                port,
                timeout_secs,
                daemon,
                mode,
            ))
            .await?;
        }
        IosAction::Status { udid } => {
            let resolved_udid = resolve_ios_udid_alias(sess, udid.as_deref());
            Box::pin(run_ios_status(resolved_udid.as_deref(), mode)).await?;
        }
        IosAction::Stop { udid, all } => {
            let resolved_udid = if all && udid.is_none() {
                None
            } else {
                resolve_ios_udid_alias(sess, udid.as_deref())
            };
            run_ios_stop(resolved_udid.as_deref(), all, mode)?;
        }
        IosAction::Apps { udid, app_type } => {
            let resolved_udid = resolve_ios_udid_alias(sess, udid.as_deref());
            Box::pin(run_ios_apps(sess, resolved_udid, &app_type, mode)).await?;
        }
        IosAction::DvtShot { out, udid } => {
            let resolved_udid = resolve_ios_udid_alias(sess, udid.as_deref());
            Box::pin(run_ios_dvt_shot(sess, out, resolved_udid, mode)).await?;
        }
        IosAction::Webviews { udid } => {
            let resolved_udid = resolve_ios_udid_alias(sess, udid.as_deref());
            Box::pin(run_ios_webviews(sess, resolved_udid, mode)).await?;
        }
        IosAction::WebkitBridge { udid, bind } => {
            let resolved_udid = resolve_ios_udid_alias(sess, udid.as_deref());
            Box::pin(run_ios_webkit_bridge(sess, resolved_udid, &bind, mode)).await?;
        }
        IosAction::SignCheck { ipa, profile } => {
            run_ios_sign_check_cmd(ipa.as_deref(), profile.as_deref(), mode)?;
        }
        IosAction::Simctl { action: sim_act } => {
            if sess.policy.read_only {
                bail!("read-only mode blocks mutating `ios simctl` commands");
            }
            match sim_act {
                IosSimctlAction::Boot { udid } => {
                    ios_simctl::boot(&udid).await?;
                    print_simple(
                        mode,
                        "ios-simctl-boot",
                        &format!("booted simulator {udid}"),
                        json!({ "ok": true, "action": "boot", "udid": udid }),
                    )?;
                }
                IosSimctlAction::Shutdown { udid } => {
                    ios_simctl::shutdown(&udid).await?;
                    print_simple(
                        mode,
                        "ios-simctl-shutdown",
                        &format!("shut down simulator {udid}"),
                        json!({ "ok": true, "action": "shutdown", "udid": udid }),
                    )?;
                }
                IosSimctlAction::DemoBar { udid } => {
                    ios_simctl::set_demo_status_bar(&udid).await?;
                    print_simple(
                        mode,
                        "ios-simctl-demo-bar",
                        &format!("demo status bar applied (09:41, 100%) on {udid}"),
                        json!({ "ok": true, "action": "demo-bar", "udid": udid }),
                    )?;
                }
                IosSimctlAction::ClearBar { udid } => {
                    ios_simctl::clear_status_bar(&udid).await?;
                    print_simple(
                        mode,
                        "ios-simctl-clear-bar",
                        &format!("status bar override cleared on {udid}"),
                        json!({ "ok": true, "action": "clear-bar", "udid": udid }),
                    )?;
                }
                IosSimctlAction::Appearance { udid, mode: app_mode } => {
                    let parsed = match app_mode.trim().to_ascii_lowercase().as_str() {
                        "light" => SimAppearance::Light,
                        "dark" => SimAppearance::Dark,
                        other => bail!("invalid appearance '{other}' (expected 'light' or 'dark')"),
                    };
                    ios_simctl::set_appearance(&udid, parsed).await?;
                    print_simple(
                        mode,
                        "ios-simctl-appearance",
                        &format!("appearance={} on {udid}", parsed.as_arg()),
                        json!({ "ok": true, "action": "appearance", "udid": udid, "appearance": parsed.as_arg() }),
                    )?;
                }
                IosSimctlAction::Privacy {
                    udid,
                    action: priv_act,
                    service,
                    bundle_id,
                } => {
                    let parsed = match priv_act.trim().to_ascii_lowercase().as_str() {
                        "grant" => PrivacyAction::Grant,
                        "revoke" => PrivacyAction::Revoke,
                        other => {
                            bail!("invalid privacy action '{other}' (expected 'grant' or 'revoke')")
                        }
                    };
                    ios_simctl::set_privacy(&udid, parsed, &service, bundle_id.as_deref()).await?;
                    print_simple(
                        mode,
                        "ios-simctl-privacy",
                        &format!("privacy {} {service} on {udid}", parsed.as_arg()),
                        json!({
                            "ok": true,
                            "action": "privacy",
                            "udid": udid,
                            "privacy_action": parsed.as_arg(),
                            "service": service,
                            "bundle_id": bundle_id
                        }),
                    )?;
                }
                IosSimctlAction::Location { udid, lat, lon } => {
                    ios_simctl::set_location(&udid, lat, lon).await?;
                    print_simple(
                        mode,
                        "ios-simctl-location",
                        &format!("location=({lat:.6},{lon:.6}) on {udid}"),
                        json!({ "ok": true, "action": "location", "udid": udid, "lat": lat, "lon": lon }),
                    )?;
                }
                IosSimctlAction::OpenUrl { udid, url } => {
                    ios_simctl::open_url(&udid, &url).await?;
                    print_simple(
                        mode,
                        "ios-simctl-open-url",
                        &format!("opened {url} on {udid}"),
                        json!({ "ok": true, "action": "open-url", "udid": udid, "url": url }),
                    )?;
                }
            }
        }
        IosAction::Runner {
            addr,
            action: runner_act,
        } => {
            let client = parse_ios_runner_client(&addr)?;
            match runner_act {
                IosRunnerAction::Health => {
                    let health = client.health().await?;
                    match mode {
                        OutputMode::Json => println!("{}", serde_json::to_string_pretty(&health)?),
                        OutputMode::Ai => println!(
                            "@papz-mobile cmd=ios-runner-health addr={} ok={} service={} ver={} bundle={} screen={}x{} scale={}",
                            sanitize_field(&addr),
                            health.ok,
                            sanitize_field(&health.service),
                            sanitize_field(&health.version),
                            sanitize_field(health.bundle_id.as_deref().unwrap_or("-")),
                            health.screen_width.unwrap_or(0),
                            health.screen_height.unwrap_or(0),
                            health.scale_factor.unwrap_or(0.0)
                        ),
                        OutputMode::Human => {
                            println!(
                                "PapzIosRunner ({addr}): ok={} service={} v{} bundle={}",
                                health.ok,
                                health.service,
                                health.version,
                                health.bundle_id.as_deref().unwrap_or("-")
                            );
                        }
                    }
                }
                IosRunnerAction::Snap { scale } => {
                    let snap = client.snapshot(scale).await?;
                    let tree = format_snapshot(&snap, sess.config.capture.max_snapshot_chars);
                    match mode {
                        OutputMode::Json => println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "addr": addr,
                                "platform": "ios",
                                "scale_factor": scale,
                                "node_count": snap.nodes.len(),
                                "tree": tree,
                                "snapshot": snap
                            }))?
                        ),
                        OutputMode::Ai => {
                            println!(
                                "@papz-mobile cmd=ios-runner-snap addr={} platform=ios nodes={} scale={scale}",
                                sanitize_field(&addr),
                                snap.nodes.len()
                            );
                            println!("{tree}");
                        }
                        OutputMode::Human => println!("{tree}"),
                    }
                }
                IosRunnerAction::Shot { out } => {
                    let png = client.screenshot_png().await?;
                    save_output_bytes(&out, &png)?;
                    print_simple(
                        mode,
                        "ios-runner-shot",
                        &format!("saved {} ({} bytes)", out.display(), png.len()),
                        json!({ "ok": true, "addr": addr, "out": out, "bytes": png.len() }),
                    )?;
                }
                IosRunnerAction::Tap { x, y } => {
                    if sess.policy.read_only {
                        bail!("read-only mode blocks mutating `ios runner tap`");
                    }
                    client.tap(x, y).await?;
                    print_simple(
                        mode,
                        "ios-runner-tap",
                        &format!("tapped ({x},{y}) pt via {addr}"),
                        json!({ "ok": true, "addr": addr, "x": x, "y": y }),
                    )?;
                }
                IosRunnerAction::Type { text } => {
                    if sess.policy.read_only {
                        bail!("read-only mode blocks mutating `ios runner type`");
                    }
                    client.type_text(&text).await?;
                    print_simple(
                        mode,
                        "ios-runner-type",
                        &format!("typed {} chars via {addr}", text.chars().count()),
                        json!({ "ok": true, "addr": addr, "chars": text.chars().count() }),
                    )?;
                }
                IosRunnerAction::Tts {
                    text,
                    out,
                    lang,
                    rate,
                } => {
                    let req = IosVoiceTtsRequest {
                        text,
                        language: lang,
                        rate,
                    };
                    let resp = client.voice_tts(&req).await?;
                    save_output_bytes(&out, &resp.wav_bytes)?;
                    match mode {
                        OutputMode::Json => println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "addr": addr,
                                "out": out,
                                "bytes": resp.wav_bytes.len(),
                                "sample_rate": resp.sample_rate,
                                "duration_ms": resp.duration_ms,
                                "engine": resp.engine
                            }))?
                        ),
                        OutputMode::Ai => println!(
                            "@papz-mobile cmd=ios-runner-tts ok=true engine={} sample_rate={} duration_ms={} bytes={} out={}",
                            sanitize_field(&resp.engine),
                            resp.sample_rate,
                            resp.duration_ms,
                            resp.wav_bytes.len(),
                            sanitize_field(&out.display().to_string())
                        ),
                        OutputMode::Human => println!(
                            "iOS TTS ({}) wrote {} ({} bytes, {} Hz, {} ms)",
                            resp.engine,
                            out.display(),
                            resp.wav_bytes.len(),
                            resp.sample_rate,
                            resp.duration_ms
                        ),
                    }
                }
                IosRunnerAction::Stt { wav_path, locale } => {
                    let wav_bytes = tokio::fs::read(&wav_path).await?;
                    let req = IosVoiceSttRequest { wav_bytes, locale };
                    let resp = client.voice_stt(&req).await?;
                    let safe_transcript = redact_secrets(&scrub_untrusted_text(&resp.transcript));
                    match mode {
                        OutputMode::Json => println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "ok": true,
                                "addr": addr,
                                "engine": resp.engine,
                                "confidence": resp.confidence,
                                "transcript": safe_transcript
                            }))?
                        ),
                        OutputMode::Ai => println!(
                            "@papz-mobile cmd=ios-runner-stt ok=true engine={} confidence={} transcript={}",
                            sanitize_field(&resp.engine),
                            resp.confidence
                                .map(|c| format!("{c:.3}"))
                                .unwrap_or_else(|| "-".to_string()),
                            sanitize_field(&safe_transcript)
                        ),
                        OutputMode::Human => println!(
                            "iOS STT ({}): {}",
                            resp.engine, safe_transcript
                        ),
                    }
                }
            }
        }
    }
    Ok(())
}

/// Standard fallback Personalized DDI cache path checked by `papz-mobile ios start`.
const FALLBACK_TMP_DDI_CACHE_DIR: &str = "/tmp/papz-ddi-cache";

fn ensure_idevice_host_enabled(subcommand: &str) -> Result<()> {
    if host_stack_enabled() {
        return Ok(());
    }
    bail!(
        "`papz-mobile {subcommand}` requires the opt-in `idevice-host` Cargo feature (not compiled into this binary).\n\
         Rebuild with:\n  cargo build -p papz-mobile --features idevice-host"
    );
}

fn resolve_ios_host_provider_config(sess: &MobileSession) -> Result<HostProviderConfig> {
    if let Some(raw) = sess
        .config
        .ios
        .usbmuxd_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let target = parse_usbmuxd_target(raw)?;
        return Ok(HostProviderConfig::with_target(target));
    }
    Ok(HostProviderConfig::from_env()?)
}

fn parse_ios_app_filter(raw: &str) -> Result<AppFilter> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "user" => Ok(AppFilter::User),
        "system" => Ok(AppFilter::System),
        "all" | "any" => Ok(AppFilter::All),
        other => bail!("invalid iOS app filter '{other}' (expected 'user', 'system', or 'all')"),
    }
}

/// Auto-discovers an installed `.xctrunner` bundle ID from `installation_proxy` results.
///
/// Prefers `PapzIosRunner` bundles (matching both `"papz"` and `"xctrunner"`), falling back to
/// any installed `*.xctrunner*` app (such as sideloaded/rewritten team-scoped bundle IDs).
fn select_xctrunner_bundle_id(apps: &[InstalledAppInfo]) -> Option<String> {
    let mut papz_candidates: Vec<&str> = Vec::new();
    let mut generic_candidates: Vec<&str> = Vec::new();

    for app in apps {
        let lower = app.bundle_id.to_ascii_lowercase();
        if !lower.contains("xctrunner") {
            continue;
        }
        if lower.contains("papz") {
            papz_candidates.push(app.bundle_id.as_str());
        } else {
            generic_candidates.push(app.bundle_id.as_str());
        }
    }

    papz_candidates.sort_unstable();
    generic_candidates.sort_unstable();
    papz_candidates
        .first()
        .or_else(|| generic_candidates.first())
        .map(|s| (*s).to_string())
}

fn resolve_ddi_dir_for_start(explicit_dir: Option<&std::path::Path>) -> Result<PathBuf> {
    if let Some(dir) = explicit_dir {
        locate_personalized_ddi_assets(dir)?;
        return Ok(dir.to_path_buf());
    }

    let primary_cache = ddi_cache_dir();
    if locate_personalized_ddi_assets(&primary_cache).is_ok() {
        return Ok(primary_cache);
    }

    let tmp_cache = PathBuf::from(FALLBACK_TMP_DDI_CACHE_DIR);
    if locate_personalized_ddi_assets(&tmp_cache).is_ok() {
        return Ok(tmp_cache);
    }

    bail!(
        "Personalized DDI is not mounted (`com.apple.dt.testmanagerd.remote` missing from RSD) and no local DDI bundle was found.\n\
         Pass `--ddi-dir <DIR>`, set `PAPZ_IOS_DDI_DIR`, or stage Image.dmg + BuildManifest.plist + *.trustcache in '{}' or '{}'.",
        primary_cache.display(),
        tmp_cache.display()
    );
}

/// Reads the tail of a daemon log file (bounded) for actionable error diagnostics.
fn read_log_tail(path: &std::path::Path, max_lines: usize) -> String {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = raw.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n").trim().to_string()
}

/// Waits for `SIGINT` or (on Unix) `SIGTERM` so `papz-mobile ios stop` shuts down cleanly.
async fn wait_for_ios_runner_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ios_start_daemon(
    sess: &MobileSession,
    target_udid: &str,
    target_device_id: u32,
    bundle_id: Option<String>,
    ddi_dir: Option<PathBuf>,
    port: u16,
    timeout_secs: u64,
    mode: OutputMode,
) -> Result<()> {
    use std::process::Stdio;
    use std::time::Duration;

    let state_path = ios_runner_state_path(target_udid);
    let log_path = ios_runner_log_path(target_udid);

    // 1. Idempotency check: reuse an already healthy managed daemon for this UDID.
    if let Some(existing) = read_live_ios_runner_state(target_udid) {
        let probe = PapzIosRunnerClient::new_tcp(&existing.host, existing.port)
            .with_timeout(Duration::from_millis(900));
        if let Ok(health) = probe.health().await {
            if health.ok {
                let local_url = format!("http://{}:{}", existing.host, existing.port);
                let usb_target = format!("usb:{target_device_id}:{}", existing.device_port.unwrap_or(port));
                match mode {
                    OutputMode::Json => println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "daemon": true,
                            "already_running": true,
                            "pid": existing.pid,
                            "udid": existing.udid,
                            "device_id": target_device_id,
                            "bundle_id": existing.bundle_id,
                            "host": existing.host,
                            "port": existing.port,
                            "device_port": existing.device_port.unwrap_or(port),
                            "local_url": local_url,
                            "usb_target": usb_target,
                            "state_path": state_path,
                            "log_path": log_path,
                            "health": health
                        }))?
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=ios-start ok=true daemon=true already_running=true pid={} udid={} bundle_id={} local_url={} usb_target={} log={}",
                        existing.pid,
                        sanitize_field(&existing.udid),
                        sanitize_field(&existing.bundle_id),
                        sanitize_field(&local_url),
                        sanitize_field(&usb_target),
                        sanitize_field(&log_path.display().to_string())
                    ),
                    OutputMode::Human => {
                        println!(
                            "PapzIosRunner daemon already running on {} (pid={})",
                            existing.udid, existing.pid
                        );
                        println!("  Bundle ID:  {}", existing.bundle_id);
                        println!("  Local URL:  {local_url}");
                        println!("  State File: {}", state_path.display());
                        println!("  Log File:   {}", log_path.display());
                    }
                }
                return Ok(());
            }
        }
    }

    // 2. Open restricted 0600 log file for detached child stdout/stderr.
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }
    let log_file = open_opts.open(&log_path).map_err(|e| {
        anyhow::anyhow!("failed to open iOS runner log {}: {e}", log_path.display())
    })?;
    let log_err = log_file.try_clone().map_err(|e| {
        anyhow::anyhow!(
            "failed to duplicate iOS runner log handle {}: {e}",
            log_path.display()
        )
    })?;

    // 3. Spawn detached foreground `papz-mobile ios start` child in its own process group.
    let exe = std::env::current_exe().map_err(|e| {
        anyhow::anyhow!("failed to resolve current papz-mobile executable path: {e}")
    })?;
    let effective_timeout = timeout_secs.clamp(5, 120);
    let mut cmd = std::process::Command::new(&exe);
    cmd.args([
        "ios",
        "start",
        "--udid",
        target_udid,
        "--port",
        &port.to_string(),
        "--timeout-secs",
        &effective_timeout.to_string(),
        "--json",
    ])
    .env(PAPZ_MOBILE_IOS_AUTO_START_ENV, "0")
    .stdin(Stdio::null())
    .stdout(Stdio::from(log_file))
    .stderr(Stdio::from(log_err));

    if let Some(ref bid) = bundle_id {
        cmd.args(["--bundle-id", bid]);
    }
    if let Some(ref dir) = ddi_dir {
        cmd.arg("--ddi-dir").arg(dir);
    }
    if let Some(usbmux) = sess
        .config
        .ios
        .usbmuxd_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.env(papz_mobile_ios::USBMUXD_ADDR_ENV, usbmux);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| {
        anyhow::anyhow!(
            "failed to spawn detached iOS runner daemon `{}`: {e}",
            exe.display()
        )
    })?;
    let child_pid = child.id();

    // 4. Wait up to bounded timeout for state file (matching child_pid) + green /health.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(effective_timeout);
    let (ready_state, health) = loop {
        if let Ok(Some(exit_status)) = child.try_wait() {
            let tail = read_log_tail(&log_path, 15);
            let detail = if tail.is_empty() {
                format!("exited with {exit_status}")
            } else {
                format!("exited with {exit_status}:\n{tail}")
            };
            bail!(
                "detached iOS runner daemon (pid={child_pid}) stopped before becoming ready (log: {}): {detail}",
                log_path.display()
            );
        }

        if let Some(st) = read_ios_runner_state(target_udid) {
            if st.pid == child_pid {
                let probe = PapzIosRunnerClient::new_tcp(&st.host, st.port)
                    .with_timeout(Duration::from_secs(2));
                if let Ok(h) = probe.health().await {
                    if h.ok {
                        break (st, h);
                    }
                }
            }
        }

        if tokio::time::Instant::now() >= deadline {
            let _ = terminate_managed_pid(child_pid);
            if read_ios_runner_state(target_udid).is_some_and(|s| s.pid == child_pid) {
                let _ = remove_ios_runner_state(target_udid);
            }
            let tail = read_log_tail(&log_path, 15);
            let detail = if tail.is_empty() {
                String::new()
            } else {
                format!("\nLog tail ({}):\n{tail}", log_path.display())
            };
            bail!(
                "timed out after {effective_timeout}s waiting for background PapzIosRunner daemon (pid={child_pid}) on {target_udid} to pass /health.{detail}"
            );
        }

        tokio::time::sleep(Duration::from_millis(250)).await;
    };

    let local_url = format!("http://{}:{}", ready_state.host, ready_state.port);
    let usb_target = format!("usb:{target_device_id}:{port}");
    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "daemon": true,
                "already_running": false,
                "pid": ready_state.pid,
                "udid": ready_state.udid,
                "device_id": target_device_id,
                "bundle_id": ready_state.bundle_id,
                "host": ready_state.host,
                "port": ready_state.port,
                "device_port": port,
                "local_url": local_url,
                "usb_target": usb_target,
                "state_path": state_path,
                "log_path": log_path,
                "health": health
            }))?
        ),
        OutputMode::Ai => println!(
            "@papz-mobile cmd=ios-start ok=true daemon=true already_running=false pid={} udid={} device_id={} bundle_id={} local_url={} usb_target={} state={} log={}",
            ready_state.pid,
            sanitize_field(&ready_state.udid),
            target_device_id,
            sanitize_field(&ready_state.bundle_id),
            sanitize_field(&local_url),
            sanitize_field(&usb_target),
            sanitize_field(&state_path.display().to_string()),
            sanitize_field(&log_path.display().to_string())
        ),
        OutputMode::Human => {
            println!(
                "PapzIosRunner daemon started on {} (pid={})",
                ready_state.udid, ready_state.pid
            );
            println!("  Bundle ID:  {}", ready_state.bundle_id);
            println!("  Local URL:  {local_url}");
            println!("  USB Target: {usb_target}");
            println!("  State File: {}", state_path.display());
            println!("  Log File:   {}", log_path.display());
            println!("Stop later with `papz-mobile ios stop --udid {}`.", ready_state.udid);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_ios_start(
    sess: &MobileSession,
    udid: Option<String>,
    bundle_id: Option<String>,
    ddi_dir: Option<PathBuf>,
    port: u16,
    timeout_secs: Option<u64>,
    daemon: bool,
    mode: OutputMode,
) -> Result<()> {
    use std::io::Write as _;
    use std::time::Duration;

    ensure_idevice_host_enabled("ios start")?;
    let host_cfg = resolve_ios_host_provider_config(sess)?;
    let requested_udid = udid.as_deref().or(sess.active_serial());
    let effective_timeout = timeout_secs.unwrap_or(if daemon { 20 } else { 45 });

    // 1. Resolve target USB device from usbmuxd.
    let usb_devices = list_usbmuxd_devices(&host_cfg).await?;
    let target_dev = match requested_udid {
        Some(want) => usb_devices
            .iter()
            .find(|d| d.udid == want && d.connection == HostConnectionKind::Usb)
            .or_else(|| usb_devices.iter().find(|d| d.udid == want))
            .cloned()
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "iOS device '{want}' not found on usbmuxd ({})",
                    host_cfg.usbmuxd
                )
            })?,
        None => usb_devices
            .into_iter()
            .find(|d| d.connection == HostConnectionKind::Usb)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no USB-attached iOS device found on usbmuxd ({})",
                    host_cfg.usbmuxd
                )
            })?,
    };

    if daemon {
        return Box::pin(run_ios_start_daemon(
            sess,
            &target_dev.udid,
            target_dev.device_id,
            bundle_id,
            ddi_dir,
            port,
            effective_timeout,
            mode,
        ))
        .await;
    }

    // 2. Resolve runner bundle ID (explicit --bundle-id or auto-discovered *.xctrunner*).
    let runner_bundle_id = match bundle_id {
        Some(id) => {
            if !is_valid_bundle_id(&id) {
                bail!("invalid --bundle-id '{id}': expected reverse-DNS bundle identifier");
            }
            id
        }
        None => {
            let user_apps =
                list_installed_apps(Some(&target_dev.udid), AppFilter::User, &host_cfg).await?;
            select_xctrunner_bundle_id(&user_apps).ok_or_else(|| {
                anyhow::anyhow!(
                    "no installed *.xctrunner* bundle found on device '{}' (checked {} user apps). \
                     Install PapzIosRunner or pass `--bundle-id <ID>`.",
                    target_dev.udid,
                    user_apps.len()
                )
            })?
        }
    };

    // 3. Check RSD for testmanagerd.remote; mount Personalized DDI over plain USB Lockdown if missing.
    let rsd = discover_rsd_over_usb(Some(&target_dev.udid), &host_cfg).await?;
    let mut ddi_mounted_now = false;
    if !rsd_has_testmanagerd(&rsd) {
        let resolved_ddi = resolve_ddi_dir_for_start(ddi_dir.as_deref())?;
        let report =
            mount_personalized_ddi_usb(Some(&target_dev.udid), &resolved_ddi, &host_cfg).await?;
        ddi_mounted_now = !report.already_mounted;
        if ddi_mounted_now {
            // Allow remoted a brief moment to register com.apple.dt.testmanagerd.remote after mount.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    // 4. Launch PapzIosRunner via pure-Rust XCUITestService + localhost usbmux port forward.
    let launch_opts = XctestLaunchOptions::new(runner_bundle_id.clone()).with_runner_port(port);
    let handle =
        launch_xctest_runner(Some(&target_dev.udid), launch_opts, true, &host_cfg).await?;
    let local_port = handle.local_port().ok_or_else(|| {
        anyhow::anyhow!("usbmux localhost port forward did not bind for port {port}")
    })?;
    let local_url = handle
        .local_http_url()
        .unwrap_or_else(|| format!("http://127.0.0.1:{local_port}"));
    let usb_target = format!("usb:{}:{port}", target_dev.device_id);

    // 5. Wait until GET /health responds OK via the forwarded port (abort fast if runner exits).
    let probe_client =
        PapzIosRunnerClient::new_local(local_port).with_timeout(Duration::from_secs(2));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(effective_timeout.max(5));
    let health = loop {
        if handle.is_finished() {
            handle.wait().await?;
            bail!("XCUITestService exited before PapzIosRunner became ready on {local_url}");
        }
        if let Ok(h) = probe_client.health().await {
            if h.ok {
                break h;
            }
        }
        if tokio::time::Instant::now() >= deadline {
            handle.abort();
            bail!(
                "timed out after {effective_timeout}s waiting for PapzIosRunner /health at {local_url} ({usb_target}). \
                 Ensure device is unlocked, Developer Mode + Settings -> Developer -> Enable UI Automation are ON, and '{runner_bundle_id}' is trusted."
            );
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    };

    // 6. Persist cross-process runner state (0600, atomic write) with RAII cleanup on shutdown.
    let runner_state = IosRunnerState {
        pid: std::process::id(),
        udid: target_dev.udid.clone(),
        bundle_id: runner_bundle_id.clone(),
        host: "127.0.0.1".to_string(),
        port: local_port,
        started_at_unix: now_unix_secs(),
        device_port: Some(port),
        device_id: Some(target_dev.device_id),
    };
    let (_state_guard, state_path) = IosRunnerStateGuard::write(&runner_state)?;

    // 7. Report ready status (Human / --ai / --json) and flush stdout before blocking until signal.
    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "daemon": false,
                "pid": runner_state.pid,
                "udid": target_dev.udid,
                "device_id": target_dev.device_id,
                "bundle_id": runner_bundle_id,
                "ddi_mounted_now": ddi_mounted_now,
                "device_port": port,
                "local_port": local_port,
                "local_url": local_url,
                "usb_target": usb_target,
                "state_path": state_path,
                "health": health
            }))?
        ),
        OutputMode::Ai => println!(
            "@papz-mobile cmd=ios-start ok=true pid={} udid={} device_id={} bundle_id={} local_url={} usb_target={} ddi_mounted_now={} os={} model={} version={}",
            runner_state.pid,
            sanitize_field(&target_dev.udid),
            target_dev.device_id,
            sanitize_field(&runner_bundle_id),
            sanitize_field(&local_url),
            sanitize_field(&usb_target),
            ddi_mounted_now,
            sanitize_field(health.os_version.as_deref().unwrap_or("-")),
            sanitize_field(health.device_model.as_deref().unwrap_or("-")),
            sanitize_field(&health.version)
        ),
        OutputMode::Human => {
            println!("PapzIosRunner ready on {} (pid={})", target_dev.udid, runner_state.pid);
            println!("  Bundle ID:  {runner_bundle_id}");
            println!("  Local URL:  {local_url}");
            println!("  USB Target: {usb_target}");
            println!("  State File: {}", state_path.display());
            println!(
                "  Device:     {} (iOS {}, scale={:.1}x, runner v{})",
                health.device_model.as_deref().unwrap_or("-"),
                health.os_version.as_deref().unwrap_or("-"),
                health.scale_factor.unwrap_or(2.0),
                health.version
            );
            println!(
                "  DDI:        {}",
                if ddi_mounted_now {
                    "mounted via plain USB Lockdown"
                } else {
                    "already mounted (testmanagerd.remote advertised)"
                }
            );
            println!("Running (press Ctrl-C or run `papz-mobile ios stop` to stop)...");
        }
    }
    let _ = std::io::stdout().flush();

    // 8. Keep XCTest session + port forward alive until SIGINT/SIGTERM or runner exit.
    let shutdown = wait_for_ios_runner_shutdown_signal();
    tokio::pin!(shutdown);
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                handle.abort();
                if mode == OutputMode::Human {
                    eprintln!("Stopped PapzIosRunner.");
                }
                return Ok(());
            }
            _ = tick.tick() => {
                if handle.is_finished() {
                    return handle.wait().await.map_err(anyhow::Error::from);
                }
            }
        }
    }
}

async fn run_ios_status(udid: Option<&str>, mode: OutputMode) -> Result<()> {
    let statuses = inspect_managed_ios_runners(udid).await;
    let alive_count = statuses.iter().filter(|s| s.alive).count();
    let healthy_count = statuses.iter().filter(|s| s.health_ok).count();

    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "total": statuses.len(),
                "alive": alive_count,
                "healthy": healthy_count,
                "runners": statuses
            }))?
        ),
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd=ios-status total={} alive={} healthy={}",
                statuses.len(),
                alive_count,
                healthy_count
            );
            println!(
                "#ios_runners[{}/{}]\tudid\tpid\talive\thealth\tendpoint\tbundle_id",
                statuses.len(),
                statuses.len()
            );
            for s in &statuses {
                let health_str = if s.health_ok {
                    "ok"
                } else if s.alive {
                    "unreachable"
                } else {
                    "stale"
                };
                println!(
                    "{}\t{}\t{}\t{}\t{}:{}\t{}",
                    sanitize_field(&s.udid),
                    s.pid,
                    s.alive,
                    health_str,
                    sanitize_field(&s.host),
                    s.port,
                    sanitize_field(&s.bundle_id)
                );
            }
            if statuses.is_empty() {
                println!("> hint=\"no managed iOS runner state found; start one with `papz-mobile ios start --daemon`\"");
            }
        }
        OutputMode::Human => {
            if statuses.is_empty() {
                println!("No managed iOS runner daemons found.");
                println!("  Start one with: papz-mobile ios start --daemon");
            } else {
                println!(
                    "Managed iOS runners: {} total ({} alive, {} healthy)",
                    statuses.len(),
                    alive_count,
                    healthy_count
                );
                for s in &statuses {
                    let status_label = if s.health_ok {
                        "healthy"
                    } else if s.alive {
                        "alive (health unreachable)"
                    } else {
                        "stale (process exited)"
                    };
                    println!(
                        "  {}  pid={}  {}  http://{}:{}  bundle={}",
                        s.udid, s.pid, status_label, s.host, s.port, s.bundle_id
                    );
                    if let Some(err) = s.health_error.as_deref() {
                        println!("    detail: {err}");
                    }
                    println!("    state:  {}", s.state_path.display());
                    println!("    log:    {}", s.log_path.display());
                }
            }
        }
    }
    Ok(())
}

fn run_ios_stop(udid: Option<&str>, stop_all: bool, mode: OutputMode) -> Result<()> {
    let outcomes = stop_managed_ios_runners(udid, stop_all)?;
    let stopped = outcomes.iter().filter(|o| o.terminated).count();
    let cleaned = outcomes.iter().filter(|o| o.state_removed).count();

    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "stopped": stopped,
                "cleaned": cleaned,
                "outcomes": outcomes
            }))?
        ),
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd=ios-stop ok=true stopped={} cleaned={}",
                stopped, cleaned
            );
            for o in &outcomes {
                println!(
                    "{}\t{}\twas_alive={}\tterminated={}\tstate_removed={}",
                    sanitize_field(&o.udid),
                    o.pid,
                    o.was_alive,
                    o.terminated,
                    o.state_removed
                );
            }
        }
        OutputMode::Human => {
            if outcomes.is_empty() {
                println!("No managed iOS runner found to stop.");
            } else {
                for o in &outcomes {
                    if o.terminated {
                        println!(
                            "Stopped managed iOS runner on {} (pid={}) and removed {}",
                            o.udid,
                            o.pid,
                            o.state_path.display()
                        );
                    } else {
                        println!(
                            "Removed stale iOS runner state for {} (pid={} was not running): {}",
                            o.udid,
                            o.pid,
                            o.state_path.display()
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

async fn run_ios_apps(
    sess: &MobileSession,
    udid: Option<String>,
    app_type: &str,
    mode: OutputMode,
) -> Result<()> {
    let filter = parse_ios_app_filter(app_type)?;
    ensure_idevice_host_enabled("ios apps")?;
    let host_cfg = resolve_ios_host_provider_config(sess)?;
    let effective_udid = udid.as_deref().or(sess.active_serial());
    let apps = list_installed_apps(effective_udid, filter, &host_cfg).await?;
    let filter_label = match filter {
        AppFilter::User => "user",
        AppFilter::System => "system",
        AppFilter::All => "all",
    };

    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "type": filter_label,
                "count": apps.len(),
                "apps": apps
            }))?
        ),
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd=ios-apps type={filter_label} count={}",
                apps.len()
            );
            println!(
                "#ios_apps[{}/{}]\tbundle_id\tname\tversion\tdev",
                apps.len(),
                apps.len()
            );
            for app in &apps {
                println!(
                    "{}\t{}\t{}\t{}",
                    sanitize_field(&app.bundle_id),
                    sanitize_field(&app.name),
                    sanitize_field(app.version.as_deref().unwrap_or("-")),
                    app.is_developer_app
                        .map(|b| b.to_string())
                        .unwrap_or_else(|| "-".to_string())
                );
            }
        }
        OutputMode::Human => {
            if apps.is_empty() {
                println!("No {filter_label} iOS apps found.");
            } else {
                println!("Installed iOS apps ({filter_label}): {}", apps.len());
                for app in &apps {
                    let ver = app.version.as_deref().unwrap_or("-");
                    let dev_tag = if app.is_developer_app == Some(true) {
                        " [dev]"
                    } else {
                        ""
                    };
                    println!("  {} — {} (v{}){}", app.bundle_id, app.name, ver, dev_tag);
                }
            }
        }
    }
    Ok(())
}

async fn run_ios_dvt_shot(
    sess: &MobileSession,
    out: PathBuf,
    udid: Option<String>,
    mode: OutputMode,
) -> Result<()> {
    ensure_idevice_host_enabled("ios dvt-shot")?;
    let host_cfg = resolve_ios_host_provider_config(sess)?;
    let effective_udid = udid.as_deref().or(sess.active_serial());
    // Uses DVT ScreenshotClient over RSD userspace tunnel (with pre-iOS 17 Lockdown fallback).
    let png = capture_dvt_screenshot_usb(effective_udid, &host_cfg).await?;
    if !is_png_signature(&png) {
        bail!(
            "DVT screenshot returned {} bytes without a valid PNG signature",
            png.len()
        );
    }
    save_output_bytes(&out, &png)?;

    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "backend": "dvt_screenshot_rsd",
                "udid": effective_udid,
                "out": out,
                "bytes": png.len()
            }))?
        ),
        OutputMode::Ai => println!(
            "@papz-mobile cmd=ios-dvt-shot ok=true backend=dvt_screenshot_rsd bytes={} out={}",
            png.len(),
            sanitize_field(&out.display().to_string())
        ),
        OutputMode::Human => println!(
            "Saved zero-runner-RAM DVT PNG screenshot -> {} ({} bytes)",
            out.display(),
            png.len()
        ),
    }
    Ok(())
}

fn print_ios_webviews(
    mode: OutputMode,
    cmd_tag: &str,
    udid: Option<&str>,
    targets: &[WebInspectorTarget],
    hint: Option<&str>,
) -> Result<()> {
    let effective_hint = hint.or_else(|| targets.is_empty().then_some(WEBINSPECTOR_ENABLE_HINT));
    match mode {
        OutputMode::Json => {
            let mut obj = serde_json::Map::new();
            obj.insert("ok".to_string(), json!(true));
            obj.insert("platform".to_string(), json!("ios"));
            if let Some(id) = udid {
                obj.insert("udid".to_string(), json!(id));
            }
            obj.insert("count".to_string(), json!(targets.len()));
            obj.insert("targets".to_string(), serde_json::to_value(targets)?);
            if let Some(h) = effective_hint {
                obj.insert("hint".to_string(), json!(h));
            }
            println!("{}", serde_json::to_string_pretty(&serde_json::Value::Object(obj))?);
        }
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd={cmd_tag} platform=ios udid={} total={}",
                sanitize_field(udid.unwrap_or("-")),
                targets.len()
            );
            println!(
                "#webviews[{}/{}]\ttarget_id\tapp\tbundle_id\ttype\ttitle\turl",
                targets.len(),
                targets.len()
            );
            for t in targets {
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    sanitize_field(&t.target_id()),
                    sanitize_field(&t.app.name),
                    sanitize_field(&t.app.bundle_id),
                    sanitize_field(t.page.page_type.as_cdp_type()),
                    sanitize_field(&t.page.title),
                    sanitize_field(&t.page.url)
                );
            }
            if let Some(h) = effective_hint {
                println!("@hint {}", sanitize_field(h));
            }
        }
        OutputMode::Human => {
            if targets.is_empty() {
                println!("No inspectable iOS WebKit WebView or Mobile Safari targets found.");
                if let Some(h) = effective_hint {
                    println!("Hint: {h}");
                }
            } else {
                println!("Inspectable iOS WebKit targets ({}):", targets.len());
                for t in targets {
                    let title = if t.page.title.is_empty() {
                        "(untitled)"
                    } else {
                        t.page.title.as_str()
                    };
                    let url = if t.page.url.is_empty() {
                        "-"
                    } else {
                        t.page.url.as_str()
                    };
                    println!(
                        "  [{}] {} ({}) — {} <{}> [{}]",
                        t.target_id(),
                        t.app.name,
                        t.app.bundle_id,
                        title,
                        url,
                        t.page.page_type.as_cdp_type()
                    );
                }
            }
        }
    }
    Ok(())
}

async fn run_ios_webviews(
    sess: &MobileSession,
    udid: Option<String>,
    mode: OutputMode,
) -> Result<()> {
    ensure_idevice_host_enabled("ios webviews")?;
    let host_cfg = resolve_ios_host_provider_config(sess)?;
    let effective_udid = udid.as_deref().or(sess.active_serial());
    let report = inspect_ios_webviews(effective_udid, &host_cfg).await?;
    print_ios_webviews(
        mode,
        "ios-webviews",
        report.udid.as_deref(),
        &report.targets,
        report.hint.as_deref(),
    )
}

async fn run_ios_webkit_bridge(
    sess: &MobileSession,
    udid: Option<String>,
    bind: &str,
    mode: OutputMode,
) -> Result<()> {
    use std::io::Write as _;

    let bind_addr: std::net::SocketAddr = bind.trim().parse().map_err(|e| {
        anyhow::anyhow!("invalid --bind socket address '{bind}' (expected host:port, e.g. 127.0.0.1:9222): {e}")
    })?;
    ensure_idevice_host_enabled("ios webkit-bridge")?;
    let host_cfg = resolve_ios_host_provider_config(sess)?;
    let effective_udid = udid.as_deref().or(sess.active_serial());

    let bridge = start_webinspector_cdp_bridge_usb(effective_udid, &host_cfg, bind_addr).await?;
    let local_addr = bridge.local_addr();
    let json_list_url = bridge.json_list_url();
    let json_version_url = bridge.json_version_url();

    match mode {
        OutputMode::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "udid": effective_udid,
                "bind": local_addr.to_string(),
                "json_list_url": json_list_url,
                "json_version_url": json_version_url,
                "hint": "Connect papz CDP to json_list_url or json_version_url; send SIGINT/SIGTERM to stop."
            }))?
        ),
        OutputMode::Ai => println!(
            "@papz-mobile cmd=ios-webkit-bridge ok=true udid={} bind={} json_list={} json_version={}",
            sanitize_field(effective_udid.unwrap_or("-")),
            local_addr,
            json_list_url,
            json_version_url
        ),
        OutputMode::Human => {
            println!("iOS WebKit Web Inspector -> CDP bridge listening on http://{local_addr}");
            println!("  /json/list:    {json_list_url}");
            println!("  /json/version: {json_version_url}");
            println!("  Handoff:       point `papz` CDP at http://{local_addr} (press Ctrl-C to stop)");
        }
    }
    let _ = std::io::stdout().flush();

    wait_shutdown_signal().await;
    bridge.shutdown().await;
    if mode == OutputMode::Human {
        eprintln!("Stopped iOS WebKit CDP bridge.");
    }
    Ok(())
}

fn run_ios_sign_check_cmd(
    ipa: Option<&std::path::Path>,
    profile: Option<&std::path::Path>,
    mode: OutputMode,
) -> Result<()> {
    let report = run_ios_sign_check(ipa, profile)?;
    let health_label = match report.guidance.profile_health {
        ProvisioningHealth::Unknown => "unknown",
        ProvisioningHealth::Valid => "valid",
        ProvisioningHealth::ExpiringSoon => "expiring_soon",
        ProvisioningHealth::Expired => "expired",
    };

    match mode {
        OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
        OutputMode::Ai => {
            let days_str = report
                .profile
                .as_ref()
                .map(|p| p.days_remaining.to_string())
                .unwrap_or_else(|| "-".to_string());
            println!(
                "@papz-mobile cmd=ios-sign-check ok={} health={health_label} days_remaining={days_str} free_apple_id={} has_signer={} host_os={}",
                report.ok,
                report.guidance.likely_free_apple_id_profile,
                report.tools.has_any_signer(),
                sanitize_field(&report.tools.host_os)
            );
            let tool_list = [
                &report.tools.plumesign,
                &report.tools.zsign,
                &report.tools.codesign,
                &report.tools.ideviceinstaller,
            ];
            println!("#tools[4/4]\tname\tavailable\tpath");
            for t in tool_list {
                let path = t
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "-".to_string());
                println!(
                    "{}\t{}\t{}",
                    sanitize_field(&t.name),
                    t.available,
                    sanitize_field(&path)
                );
            }
            if let Some(ref prof) = report.profile {
                println!(
                    "#profile[1/1]\tapp_id\tteam_id\tteam_name\tdays_remaining\texpired\texpiring_soon"
                );
                println!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    sanitize_field(prof.app_id_name.as_deref().unwrap_or("-")),
                    sanitize_field(prof.team_identifier.as_deref().unwrap_or("-")),
                    sanitize_field(prof.team_name.as_deref().unwrap_or("-")),
                    prof.days_remaining,
                    prof.is_expired,
                    prof.is_expiring_soon
                );
            }
            if !report.guidance.warnings.is_empty() {
                println!(
                    "#warnings[{}/{}]\tmessage",
                    report.guidance.warnings.len(),
                    report.guidance.warnings.len()
                );
                for w in &report.guidance.warnings {
                    println!("{}", sanitize_field(w));
                }
            }
            let total_steps = report.guidance.free_apple_id_workflow.len()
                + report.guidance.paid_developer_workflow.len();
            println!("#guidance[{total_steps}/{total_steps}]\tworkflow\tstep");
            for step in &report.guidance.free_apple_id_workflow {
                println!("free_apple_id\t{}", sanitize_field(step));
            }
            for step in &report.guidance.paid_developer_workflow {
                println!("paid_developer\t{}", sanitize_field(step));
            }
        }
        OutputMode::Human => {
            println!("iOS Signing & Provisioning Check ({})", report.tools.host_os);
            println!("  Signing tools:");
            for t in [
                &report.tools.plumesign,
                &report.tools.zsign,
                &report.tools.codesign,
                &report.tools.ideviceinstaller,
            ] {
                if t.available {
                    let path = t
                        .path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "found".to_string());
                    println!("    {:<18} OK ({path})", t.name);
                } else {
                    println!("    {:<18} missing", t.name);
                }
            }
            if let Some(ref prof) = report.profile {
                println!("  Provisioning profile ({health_label}):");
                if let Some(ref app) = prof.app_id_name {
                    println!("    App ID:          {app}");
                }
                if let Some(ref tid) = prof.team_identifier {
                    println!("    Team ID:         {tid}");
                }
                if let Some(ref tname) = prof.team_name {
                    println!("    Team Name:       {tname}");
                }
                println!("    Days remaining:  {}", prof.days_remaining);
            }
            println!();
            print!("{}", report.guidance);
        }
    }
    Ok(())
}

fn run_history_command(action: HistoryAction, mode: OutputMode) -> Result<()> {
    let store = RunHistoryStore::default_store();
    match action {
        HistoryAction::List {
            limit,
            device,
            kind,
        } => {
            let entries = store.list(limit, device.as_deref(), kind.as_deref())?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "store": store.path(),
                        "count": entries.len(),
                        "entries": entries,
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=history-list count={} store={}",
                        entries.len(),
                        sanitize_field(&store.path().display().to_string())
                    );
                    println!(
                        "#history[{}/{}]\trun_id\tts\tkind\tname\tdevice\tok\tpassed\tfailed\tms\tssim",
                        entries.len(),
                        entries.len()
                    );
                    for e in &entries {
                        let ssim = e
                            .mean_ssim
                            .map(|v| format!("{v:.5}"))
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&e.run_id),
                            e.timestamp_unix,
                            sanitize_field(&e.kind),
                            sanitize_field(e.name.as_deref().unwrap_or("-")),
                            sanitize_field(e.device.as_deref().unwrap_or("-")),
                            e.ok,
                            e.passed,
                            e.failed,
                            e.duration_ms,
                            ssim
                        );
                    }
                }
                OutputMode::Human => {
                    if entries.is_empty() {
                        println!("No recorded runs in {}.", store.path().display());
                    } else {
                        for e in &entries {
                            let status = if e.ok { "PASS" } else { "FAIL" };
                            let ssim = e
                                .mean_ssim
                                .map(|v| format!(" ssim={v:.5}"))
                                .unwrap_or_default();
                            println!(
                                "  [{}] {}  kind={}  name={}  device={}  pass/fail={}/{}  {}ms{}",
                                status,
                                e.run_id,
                                e.kind,
                                e.name.as_deref().unwrap_or("-"),
                                e.device.as_deref().unwrap_or("-"),
                                e.passed,
                                e.failed,
                                e.duration_ms,
                                ssim
                            );
                        }
                    }
                }
            }
        }
        HistoryAction::Show { run_id } => {
            let entry = store
                .get(&run_id)?
                .ok_or_else(|| anyhow::anyhow!("run '{run_id}' not found in history"))?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&entry)?),
                OutputMode::Ai => {
                    let ssim = entry
                        .mean_ssim
                        .map(|v| format!("{v:.5}"))
                        .unwrap_or_else(|| "-".to_string());
                    println!(
                        "@papz-mobile cmd=history-show run_id={} ts={} kind={} name={} device={} ok={} passed={} failed={} ms={} ssim={} artifacts={}",
                        sanitize_field(&entry.run_id),
                        entry.timestamp_unix,
                        sanitize_field(&entry.kind),
                        sanitize_field(entry.name.as_deref().unwrap_or("-")),
                        sanitize_field(entry.device.as_deref().unwrap_or("-")),
                        entry.ok,
                        entry.passed,
                        entry.failed,
                        entry.duration_ms,
                        ssim,
                        entry.artifacts.len()
                    );
                    for a in &entry.artifacts {
                        println!("  artifact={}", sanitize_field(a));
                    }
                }
                OutputMode::Human => {
                    println!("Run {} ({})", entry.run_id, entry.kind);
                    println!("  ok:       {}", entry.ok);
                    println!("  name:     {}", entry.name.as_deref().unwrap_or("-"));
                    println!("  device:   {}", entry.device.as_deref().unwrap_or("-"));
                    println!("  pass/fail:{}/{}", entry.passed, entry.failed);
                    println!("  elapsed:  {}ms", entry.duration_ms);
                    if let Some(s) = entry.mean_ssim {
                        println!("  ssim:     {s:.5}");
                    }
                    if !entry.artifacts.is_empty() {
                        println!("  artifacts:");
                        for a in &entry.artifacts {
                            println!("    - {a}");
                        }
                    }
                }
            }
        }
        HistoryAction::Clear => {
            let removed = store.clear()?;
            print_simple(
                mode,
                "history-clear",
                &format!("cleared {removed} history entry(ies)"),
                json!({ "cleared": true, "removed": removed, "store": store.path() }),
            )?;
        }
    }
    Ok(())
}

async fn run_baseline_command(
    sess: &mut MobileSession,
    action: BaselineAction,
    mode: OutputMode,
) -> Result<()> {
    let store = BaselineStore::default_store();
    match action {
        BaselineAction::Save { name } => {
            let png = sess.capture_raw_png(None, true).await?;
            let (device, platform, package, screen) = match sess.probe_details(None).await {
                Ok(d) => (
                    Some(d.info.serial),
                    Some(d.info.platform.to_string()),
                    d.foreground_package,
                    match (d.screen_width, d.screen_height) {
                        (Some(w), Some(h)) => Some(format!("{w}x{h}")),
                        _ => None,
                    },
                ),
                Err(_) => (sess.active_serial().map(ToString::to_string), None, None, None),
            };
            let meta = store.save(&name, &png, device, platform, package, screen)?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&meta)?),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=baseline-save name={} bytes={} sha256={} device={} screen={} path={}",
                    sanitize_field(&meta.name),
                    meta.bytes,
                    &meta.sha256[..12.min(meta.sha256.len())],
                    sanitize_field(meta.device.as_deref().unwrap_or("-")),
                    sanitize_field(meta.screen.as_deref().unwrap_or("-")),
                    sanitize_field(
                        &meta
                            .image_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| "-".to_string())
                    )
                ),
                OutputMode::Human => println!(
                    "Saved baseline '{}' ({} bytes, sha256={}) -> {}",
                    meta.name,
                    meta.bytes,
                    &meta.sha256[..12.min(meta.sha256.len())],
                    meta.image_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                ),
            }
        }
        BaselineAction::List => {
            let items = store.list()?;
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "dir": store.dir(),
                        "count": items.len(),
                        "baselines": items,
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=baseline-list count={} dir={}",
                        items.len(),
                        sanitize_field(&store.dir().display().to_string())
                    );
                    println!(
                        "#baselines[{}/{}]\tname\tbytes\tdevice\tplatform\tscreen\tupdated\tsha256",
                        items.len(),
                        items.len()
                    );
                    for b in &items {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&b.name),
                            b.bytes,
                            sanitize_field(b.device.as_deref().unwrap_or("-")),
                            sanitize_field(b.platform.as_deref().unwrap_or("-")),
                            sanitize_field(b.screen.as_deref().unwrap_or("-")),
                            b.updated_at_unix,
                            &b.sha256[..12.min(b.sha256.len())]
                        );
                    }
                }
                OutputMode::Human => {
                    if items.is_empty() {
                        println!("No saved baselines in {}.", store.dir().display());
                    } else {
                        for b in &items {
                            println!(
                                "  {}  {}B  device={}  screen={}  sha256={}",
                                b.name,
                                b.bytes,
                                b.device.as_deref().unwrap_or("-"),
                                b.screen.as_deref().unwrap_or("-"),
                                &b.sha256[..12.min(b.sha256.len())]
                            );
                        }
                    }
                }
            }
        }
        BaselineAction::Diff {
            name,
            min_ssim,
            update,
            heatmap,
            diff_strip,
            html_out,
        } => {
            let started = std::time::Instant::now();
            let baseline_path = store.image_path(&name)?;
            if !update && !baseline_path.exists() {
                bail!(
                    "baseline '{name}' not found (save it first with `papz-mobile baseline save {name}` or pass --update)"
                );
            }
            if let Some(parent) = baseline_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let outcome = sess
                .visual_regression_ex(
                    None,
                    &baseline_path,
                    update,
                    None,
                    heatmap.as_deref(),
                    diff_strip.as_deref(),
                    html_out.as_deref(),
                )
                .await?;
            if outcome.baseline_updated {
                if let Ok(png) = std::fs::read(&baseline_path) {
                    let _ = store.save(
                        &name,
                        &png,
                        sess.active_serial().map(ToString::to_string),
                        None,
                        None,
                        None,
                    );
                }
            }
            let pass = outcome.baseline_updated || outcome.mean_ssim >= min_ssim;
            let mut artifacts = Vec::new();
            if let Some(p) = &outcome.heatmap_path {
                artifacts.push(p.display().to_string());
            }
            if let Some(p) = &outcome.diff_strip_path {
                artifacts.push(p.display().to_string());
            }
            if let Some(p) = &outcome.html_report_path {
                artifacts.push(p.display().to_string());
            }
            let _ = RunHistoryStore::default_store().append(&RunHistoryEntry {
                run_id: String::new(),
                timestamp_unix: now_unix_secs(),
                kind: "baseline-diff".to_string(),
                name: Some(name.clone()),
                device: sess.active_serial().map(ToString::to_string),
                platform: None,
                passed: usize::from(pass),
                failed: usize::from(!pass),
                ok: pass,
                duration_ms: started.elapsed().as_millis() as u64,
                mean_ssim: Some(outcome.mean_ssim),
                artifacts,
            });
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "name": name,
                        "pass": pass,
                        "baseline_updated": outcome.baseline_updated,
                        "mean_ssim": outcome.mean_ssim,
                        "min_block_ssim": outcome.min_block_ssim,
                        "min_ssim": min_ssim,
                        "changed_blocks": outcome.changed_blocks,
                        "total_blocks": outcome.total_blocks,
                        "heatmap_path": outcome.heatmap_path,
                        "diff_strip_path": outcome.diff_strip_path,
                        "html_report_path": outcome.html_report_path,
                    }))?
                ),
                OutputMode::Ai => println!(
                    "@papz-mobile cmd=baseline-diff name={} pass={} updated={} mean_ssim={:.5} min_ssim={:.5} changed={}/{} heatmap={}",
                    sanitize_field(&name),
                    pass,
                    outcome.baseline_updated,
                    outcome.mean_ssim,
                    min_ssim,
                    outcome.changed_blocks,
                    outcome.total_blocks,
                    outcome
                        .heatmap_path
                        .as_ref()
                        .map(|p| sanitize_field(&p.display().to_string()))
                        .unwrap_or_else(|| "-".to_string())
                ),
                OutputMode::Human => println!(
                    "Baseline '{}' diff: pass={} updated={} mean_ssim={:.5} (min={:.5}) changed_blocks={}/{}",
                    name,
                    pass,
                    outcome.baseline_updated,
                    outcome.mean_ssim,
                    min_ssim,
                    outcome.changed_blocks,
                    outcome.total_blocks
                ),
            }
            if !pass {
                bail!(
                    "baseline '{}' visual regression failed: mean_ssim={:.5} < min_ssim={:.5}",
                    name,
                    outcome.mean_ssim,
                    min_ssim
                );
            }
        }
        BaselineAction::Delete { name } => {
            let removed = store.delete(&name)?;
            print_simple(
                mode,
                "baseline-delete",
                &format!("deleted={removed} name={name}"),
                json!({ "deleted": removed, "name": name }),
            )?;
        }
    }
    Ok(())
}

async fn run_fleet_command(
    sess: &MobileSession,
    action: FleetAction,
    mode: OutputMode,
) -> Result<()> {
    match action {
        FleetAction::Locks { reap } => {
            let lock_dir = default_fleet_lock_dir();
            let reaped = if reap { reap_stale_locks(&lock_dir) } else { 0 };
            let locks = list_active_locks(&lock_dir);
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "lock_dir": lock_dir,
                        "reaped": reaped,
                        "active_count": locks.len(),
                        "locks": locks
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=fleet-locks dir={} active={} reaped={}",
                        sanitize_field(&lock_dir.display().to_string()),
                        locks.len(),
                        reaped
                    );
                    println!(
                        "#fleet_locks[{}/{}]\tserial\towner\tpid\tacquired_at_ms\texpires_at_ms",
                        locks.len(),
                        locks.len()
                    );
                    for l in &locks {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&l.serial),
                            sanitize_field(&l.owner),
                            l.pid,
                            l.acquired_at_ms,
                            l.expires_at_ms
                        );
                    }
                }
                OutputMode::Human => {
                    if reap {
                        println!("Reaped {reaped} stale fleet lock(s) in {}.", lock_dir.display());
                    }
                    if locks.is_empty() {
                        println!("No active device fleet locks in {}.", lock_dir.display());
                    } else {
                        println!("Active device fleet locks ({}):", locks.len());
                        for l in &locks {
                            println!(
                                "  {:<28} owner={:<24} pid={:<8} expires_at_ms={}",
                                l.serial, l.owner, l.pid, l.expires_at_ms
                            );
                        }
                    }
                }
            }
        }
        FleetAction::Run {
            suites,
            devices,
            mode: fleet_mode_str,
            lock_ttl,
            continue_on_error,
        } => {
            let fleet_mode = FleetRunMode::from_str(&fleet_mode_str)?;
            let opts = FleetRunOptions {
                suites,
                devices,
                mode: fleet_mode,
                lock_ttl_secs: lock_ttl,
                continue_on_error,
                owner: format!("papz-mobile-cli:{}", std::process::id()),
            };
            let report = run_fleet_suites(&sess.config, &opts).await?;
            match mode {
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=fleet-run mode={} ok={} total={} passed={} failed={} elapsed_ms={}",
                        report.mode,
                        report.ok,
                        report.total_runs,
                        report.passed_runs,
                        report.failed_runs,
                        report.elapsed_ms
                    );
                    println!(
                        "#fleet_outcomes[{}/{}]\tserial\tplatform\tsuite\tok\tpassed\tfailed\tms\terror",
                        report.outcomes.len(),
                        report.outcomes.len()
                    );
                    for o in &report.outcomes {
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&o.serial),
                            o.platform,
                            sanitize_field(&o.suite_name),
                            o.ok,
                            o.passed,
                            o.failed,
                            o.elapsed_ms,
                            sanitize_field(o.error.as_deref().unwrap_or("-"))
                        );
                    }
                }
                OutputMode::Human => {
                    println!(
                        "Fleet run ({}): {} ({}/{} passed, {} failed, {} ms)",
                        report.mode,
                        if report.ok { "PASS" } else { "FAIL" },
                        report.passed_runs,
                        report.total_runs,
                        report.failed_runs,
                        report.elapsed_ms
                    );
                    for o in &report.outcomes {
                        let status = if o.ok { "OK" } else { "FAIL" };
                        let err_suffix = o
                            .error
                            .as_deref()
                            .map(|e| format!(" — {e}"))
                            .unwrap_or_default();
                        println!(
                            "  [{status}] {:<24} platform={:<7} suite={:<24} ({} passed, {} failed, {} ms){err_suffix}",
                            o.serial,
                            o.platform,
                            o.suite_name,
                            o.passed,
                            o.failed,
                            o.elapsed_ms
                        );
                    }
                }
            }
            if !report.ok {
                bail!(
                    "fleet run ({}) failed ({}/{} runs failed)",
                    report.mode,
                    report.failed_runs,
                    report.total_runs
                );
            }
        }
    }
    Ok(())
}

const fn ddi_train_label(train: DdiTrain) -> &'static str {
    match train {
        DdiTrain::Ios17To18 => "ios17_to_18(15A5160n)",
        DdiTrain::Ios26Plus => "ios26_plus(27A5194q)",
        DdiTrain::Unknown => "unknown",
    }
}

fn print_suite_report(mode: OutputMode, cmd: &str, report: &suite::SuiteReport) -> Result<()> {
    match mode {
        OutputMode::Json => println!("{}", serde_json::to_string_pretty(report)?),
        OutputMode::Ai => {
            println!(
                "@papz-mobile cmd={cmd} suite={} ok={} passed={} failed={} elapsed_ms={} deadline_exceeded={} crashes={} trace={} video={}",
                sanitize_field(&report.name),
                report.ok,
                report.passed,
                report.failed,
                report.elapsed_ms,
                report.deadline_exceeded,
                report.recent_crashes.len(),
                report
                    .trace_path
                    .as_ref()
                    .map(|p| sanitize_field(&p.display().to_string()))
                    .unwrap_or_else(|| "-".to_string()),
                report
                    .video_path
                    .as_ref()
                    .map(|p| sanitize_field(&p.display().to_string()))
                    .unwrap_or_else(|| "-".to_string())
            );
            println!(
                "#steps[{}/{}]\tidx\taction\tok\tms\tdetail",
                report.steps.len(),
                report.steps.len()
            );
            for s in &report.steps {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    s.index,
                    s.action,
                    s.ok,
                    s.elapsed_ms,
                    sanitize_field(&s.detail)
                );
            }
            if !report.recent_crashes.is_empty() {
                println!(
                    "#crashes[{}/{}]\tkind\tcrash_type\tsignal\tfaulting_lib\ttimestamp\tpackage\tsummary\tabort_message\tframes",
                    report.recent_crashes.len(),
                    report.recent_crashes.len()
                );
                for c in &report.recent_crashes {
                    println!("{}", format_crash_ai_row(c));
                }
            }
        }
        OutputMode::Human => {
            println!(
                "Suite {:?}: {} ({} passed, {} failed, {} ms{})",
                report.name,
                if report.ok { "PASS" } else { "FAIL" },
                report.passed,
                report.failed,
                report.elapsed_ms,
                if report.deadline_exceeded {
                    ", deadline reached"
                } else {
                    ""
                }
            );
            for s in &report.steps {
                println!(
                    "  [{}] #{:<2} {:<12} ({:>4} ms) {}",
                    if s.ok { "OK" } else { "FAIL" },
                    s.index,
                    s.action,
                    s.elapsed_ms,
                    s.detail
                );
            }
            if !report.recent_crashes.is_empty() {
                println!("Recent crashes ({}):", report.recent_crashes.len());
                for c in &report.recent_crashes {
                    print_crash_human_item(c);
                }
            }
            if let Some(trace) = &report.trace_path {
                println!("Failure trace bundle: {}", trace.display());
            }
            if let Some(video) = &report.video_path {
                println!(
                    "Recorded video: {} ({} bytes)",
                    video.display(),
                    report.video_bytes.unwrap_or(0)
                );
            } else if let Some(err) = &report.video_error {
                println!("Video recording error: {err}");
            }
        }
    }
    Ok(())
}

fn format_crash_ai_row(c: &DetailedCrashEntry) -> String {
    let frames_preview = if c.frames.is_empty() {
        "-".to_string()
    } else {
        c.frames
            .iter()
            .take(3)
            .map(|f| sanitize_field(f))
            .collect::<Vec<_>>()
            .join(" | ")
    };
    format!(
        "{:?}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        c.kind,
        sanitize_field(&c.crash_type),
        sanitize_field(c.signal.as_deref().unwrap_or("-")),
        sanitize_field(c.faulting_lib.as_deref().unwrap_or("-")),
        sanitize_field(&c.timestamp),
        sanitize_field(&c.package),
        sanitize_field(&c.summary),
        sanitize_field(c.abort_message.as_deref().unwrap_or("-")),
        frames_preview
    )
}

fn print_crash_human_item(c: &DetailedCrashEntry) {
    let mut meta = vec![c.crash_type.as_str()];
    if let Some(sig) = c.signal.as_deref() {
        meta.push(sig);
    }
    if let Some(lib) = c.faulting_lib.as_deref() {
        meta.push(lib);
    }
    println!(
        "  [{:?} | {}] {} ({}) — {}",
        c.kind,
        meta.join(", "),
        c.timestamp,
        c.package,
        c.summary
    );
    if let Some(abort) = c.abort_message.as_deref() {
        println!("    abort: {abort}");
    }
    for frame in c.frames.iter().take(5) {
        println!("    {frame}");
    }
}

fn format_crashes_ai(
    crashes: &[DetailedCrashEntry],
    package: Option<&str>,
    limit: usize,
    top: usize,
) -> String {
    let mut out = String::new();
    let total = crashes.len();
    let shown = total.min(top.max(1));
    out.push_str(&format!(
        "@papz-mobile cmd=crashes total={} pkg={}\n",
        total,
        sanitize_field(package.unwrap_or("*"))
    ));
    out.push_str(&format!(
        "#crashes[{shown}/{total}]\tkind\tcrash_type\tsignal\tfaulting_lib\ttimestamp\tpackage\tsummary\tabort_message\tframes\n"
    ));
    for c in crashes.iter().take(shown) {
        out.push_str(&format_crash_ai_row(c));
        out.push('\n');
    }
    if total > shown {
        out.push_str(&format!(
            "> omitted={} next=\"papz-mobile crashes --limit {} --top {} --ai\"\n",
            total - shown,
            limit,
            total
        ));
    }
    out
}

fn print_crashes_report(
    mode: OutputMode,
    crashes: &[DetailedCrashEntry],
    package: Option<&str>,
    limit: usize,
    top: usize,
) -> Result<()> {
    match mode {
        OutputMode::Json => println!("{}", serde_json::to_string_pretty(crashes)?),
        OutputMode::Ai => print!("{}", format_crashes_ai(crashes, package, limit, top)),
        OutputMode::Human => {
            if crashes.is_empty() {
                println!("No recent crashes or ANRs found.");
            } else {
                for c in crashes {
                    print_crash_human_item(c);
                }
            }
        }
    }
    Ok(())
}

fn artifact_kind_str(kind: ArtifactKind) -> &'static str {
    match kind {
        ArtifactKind::Apk => "apk",
        ArtifactKind::Aab => "aab",
        ArtifactKind::Elf => "elf",
    }
}

fn audit_severity_str(sev: AuditSeverity) -> &'static str {
    match sev {
        AuditSeverity::Error => "error",
        AuditSeverity::Warning => "warning",
        AuditSeverity::Info => "info",
    }
}

fn format_apk_audit_ai(report: &ApkAuditReport, top: usize) -> String {
    let mut out = String::new();
    let status = if report.compliant_16kb { "PASS" } else { "FAIL" };
    let cap = top.max(1);
    out.push_str(&format!(
        "@papz-mobile cmd=apk-audit status={} kind={} compliant_16kb={} total_libs={} checked_64bit={} failed_libs={} exempt_32bit={} findings={} path={}\n",
        status,
        artifact_kind_str(report.artifact_kind),
        report.compliant_16kb,
        report.total_native_libs,
        report.checked_64bit_libs,
        report.failed_libs,
        report.exempt_32bit_libs,
        report.findings.len(),
        sanitize_field(&report.path)
    ));

    // Surface failing libraries first when clipping so non-compliant targets are never omitted.
    let mut ordered_libs: Vec<_> = report.libs.iter().collect();
    if ordered_libs.len() > cap {
        ordered_libs.sort_by_key(|lib| lib.passed);
    }
    let libs_total = ordered_libs.len();
    let libs_shown = libs_total.min(cap);
    out.push_str(&format!(
        "#libs[{libs_shown}/{libs_total}]\tentry_path\tabi\t64bit\tmin_load_align\telf_16kb_ok\tzip_offset\tzip_16kb_aligned\tzip_4kb_only\tpassed\n"
    ));
    for lib in ordered_libs.into_iter().take(libs_shown) {
        let zip_aligned = lib
            .zip_16kb_aligned
            .map(|b| b.to_string())
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            sanitize_field(&lib.entry_path),
            sanitize_field(&lib.abi),
            lib.is_64bit,
            fmt_opt_u64(lib.min_load_align),
            lib.elf_16kb_ok,
            fmt_opt_u64(lib.zip_data_offset),
            zip_aligned,
            lib.zip_4kb_only,
            lib.passed
        ));
    }
    if libs_total > libs_shown {
        out.push_str(&format!(
            "> omitted_libs={} next=\"papz-mobile apk-audit {} --top {} --ai\"\n",
            libs_total - libs_shown,
            sanitize_field(&report.path),
            libs_total
        ));
    }

    let findings_total = report.findings.len();
    let findings_shown = findings_total.min(cap);
    if findings_total > 0 {
        out.push_str(&format!(
            "#findings[{findings_shown}/{findings_total}]\tseverity\tcode\tabi\tentry_path\tmessage\n"
        ));
        for f in report.findings.iter().take(findings_shown) {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                audit_severity_str(f.severity),
                sanitize_field(&f.code),
                sanitize_field(f.abi.as_deref().unwrap_or("-")),
                sanitize_field(f.entry_path.as_deref().unwrap_or("-")),
                sanitize_field(&f.message)
            ));
        }
        if findings_total > findings_shown {
            out.push_str(&format!(
                "> omitted_findings={} next=\"papz-mobile apk-audit {} --top {} --ai\"\n",
                findings_total - findings_shown,
                sanitize_field(&report.path),
                findings_total
            ));
        }
    }
    out
}

fn print_apk_audit_report(mode: OutputMode, report: &ApkAuditReport, top: usize) -> Result<()> {
    match mode {
        OutputMode::Json => println!("{}", serde_json::to_string_pretty(report)?),
        OutputMode::Ai => print!("{}", format_apk_audit_ai(report, top)),
        OutputMode::Human => {
            let status = if report.compliant_16kb { "PASS" } else { "FAIL" };
            println!(
                "16 KB Page-Size Audit: {} ({})",
                status,
                artifact_kind_str(report.artifact_kind)
            );
            println!("  Path:        {}", report.path);
            println!(
                "  Native libs: {} total, {} 64-bit checked, {} failed, {} 32-bit exempt",
                report.total_native_libs,
                report.checked_64bit_libs,
                report.failed_libs,
                report.exempt_32bit_libs
            );
            for lib in &report.libs {
                let badge = if lib.passed { "OK" } else { "FAIL" };
                let align_str = lib
                    .min_load_align
                    .map(|a| format!("{a}B"))
                    .unwrap_or_else(|| "none".to_string());
                let zip_str = match (lib.zip_data_offset, lib.zip_16kb_aligned) {
                    (Some(off), Some(ok)) => {
                        let extra = if lib.zip_4kb_only { ", 4KB-only" } else { "" };
                        format!(", zip_off={off} (16KB={ok}{extra})")
                    }
                    _ => String::new(),
                };
                println!(
                    "  [{badge:<4}] {} [{}] 64bit={} PT_LOAD_align={}{}",
                    lib.entry_path, lib.abi, lib.is_64bit, align_str, zip_str
                );
            }
            if !report.findings.is_empty() {
                println!("  Findings ({}):", report.findings.len());
                for f in &report.findings {
                    let sev = audit_severity_str(f.severity).to_ascii_uppercase();
                    let loc = f.entry_path.as_deref().unwrap_or("-");
                    println!("    [{sev}] {} ({loc}): {}", f.code, f.message);
                }
            }
        }
    }
    Ok(())
}

fn fmt_opt_f32(v: Option<f32>) -> String {
    v.map(|x| format!("{x:.2}"))
        .unwrap_or_else(|| "-".to_string())
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    v.map(|x| x.to_string())
        .unwrap_or_else(|| "-".to_string())
}

fn print_simple(mode: OutputMode, cmd: &str, text: &str, json_val: serde_json::Value) -> Result<()> {
    match mode {
        OutputMode::Json => println!("{}", serde_json::to_string_pretty(&json_val)?),
        OutputMode::Ai => println!("@papz-mobile cmd={cmd} ok=true msg={}", sanitize_field(text)),
        OutputMode::Human => println!("{text}"),
    }
    Ok(())
}

fn select_paired_companion(
    store: &PairedDeviceStore,
    filter: Option<&str>,
) -> Result<papz_mobile_proto::PairedDeviceRecord> {
    let devices: Vec<_> = store
        .list()?
        .into_iter()
        .filter(|d| d.client_token.is_some())
        .collect();
    if devices.is_empty() {
        bail!("no Host->Phone paired companion devices found (run `papz-mobile pair-app <code> --host <ip>` first)");
    }
    if let Some(q) = filter {
        let ql = q.trim().to_ascii_lowercase();
        devices
            .into_iter()
            .find(|d| {
                d.device_id.eq_ignore_ascii_case(&ql)
                    || d.last_ip.eq_ignore_ascii_case(&ql)
                    || d.device_name.to_ascii_lowercase().contains(&ql)
            })
            .ok_or_else(|| anyhow::anyhow!("no paired companion device matching '{q}'"))
    } else {
        Ok(devices.into_iter().next().expect("checked non-empty"))
    }
}

fn parse_clip_spec(raw: &str) -> Result<CropRegion> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 4 {
        bail!("invalid --clip {raw:?}: expected x,y,w,h (4 comma-separated non-negative integers)");
    }
    let x = parts[0]
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("invalid clip x {:?}", parts[0]))?;
    let y = parts[1]
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("invalid clip y {:?}", parts[1]))?;
    let width = parts[2]
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("invalid clip width {:?}", parts[2]))?;
    let height = parts[3]
        .parse::<u32>()
        .map_err(|_| anyhow::anyhow!("invalid clip height {:?}", parts[3]))?;
    if width == 0 || height == 0 {
        bail!("invalid --clip {raw:?}: width and height must be > 0");
    }
    Ok(CropRegion {
        x,
        y,
        width,
        height,
    })
}

fn parse_toggle_state(raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" | "enable" | "enabled" => Ok(true),
        "off" | "false" | "0" | "no" | "disable" | "disabled" => Ok(false),
        other => bail!("invalid toggle state '{other}' (expected on|off|true|false)"),
    }
}

fn sanitize_field(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '\t' | '\n' | '\r' => ' ',
            other => other,
        })
        .collect::<String>()
        .trim()
        .to_string()
}

#[derive(Debug, Clone)]
struct AndroidHwReportEntry {
    serial: String,
    transport: String,
    probe: Option<HwProbeReport>,
    encoders: Vec<HardwareEncoderInfo>,
    memory_limiter_status: Option<String>,
    error: Option<String>,
}

async fn collect_android_hw_reports(
    sess: &MobileSession,
    devices: &[papz_mobile_core::DeviceInfo],
) -> Vec<AndroidHwReportEntry> {
    let mut out = Vec::new();
    for d in devices {
        if d.platform != Platform::Android || d.state != DeviceState::Online {
            continue;
        }
        let dev = sess.adb.device(&d.serial);
        match dev.hw_probe().await {
            Ok(probe) => {
                let raw_enc = probe.encoders.join("\n");
                let encoders = parse_encoders_response(&raw_enc);
                // On Android 18+ (API 38+), also probe cgroup v2 background memory limiter status.
                let memory_limiter_status = if probe.api >= 38 {
                    dev.exec_text("am memory-limiter status")
                        .await
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                } else {
                    None
                };
                out.push(AndroidHwReportEntry {
                    serial: d.serial.clone(),
                    transport: d.transport.to_string(),
                    probe: Some(probe),
                    encoders,
                    memory_limiter_status,
                    error: None,
                });
            }
            Err(err) => {
                out.push(AndroidHwReportEntry {
                    serial: d.serial.clone(),
                    transport: d.transport.to_string(),
                    probe: None,
                    encoders: Vec::new(),
                    memory_limiter_status: None,
                    error: Some(err.to_string()),
                });
            }
        }
    }
    out
}

fn summarize_hw_codecs(encoders: &[HardwareEncoderInfo]) -> String {
    let has_hw = |mime: &str| {
        encoders
            .iter()
            .any(|e| e.hardware && e.mime.eq_ignore_ascii_case(mime))
    };
    let mut codecs = Vec::new();
    if has_hw("video/avc") {
        codecs.push("H.264");
    }
    if has_hw("video/hevc") {
        codecs.push("HEVC");
    }
    if has_hw("video/av01") {
        codecs.push("AV1");
    }
    if has_hw("video/vvc") {
        codecs.push("VVC");
    }
    if codecs.is_empty() {
        "SW only".to_string()
    } else {
        codecs.join(", ")
    }
}

/// Formats a privacy-safe Markdown row suitable for pasting directly into `COMPATIBILITY.md`
/// (contains zero serial numbers, LAN IPs, or personal identifiers).
fn format_android_compat_row(probe: &HwProbeReport, encoders: &[HardwareEncoderInfo]) -> String {
    let device_label = format!("{} {}", probe.brand.trim(), probe.model.trim())
        .trim()
        .to_string();
    let soc_label = if !probe.soc_model.is_empty() {
        if !probe.soc_manufacturer.is_empty() {
            format!("{} {}", probe.soc_manufacturer.trim(), probe.soc_model.trim())
        } else {
            probe.soc_model.trim().to_string()
        }
    } else if !probe.hardware.is_empty() {
        probe.hardware.trim().to_string()
    } else {
        probe.board.trim().to_string()
    };
    let os_label = format!("Android {} (API {})", probe.release.trim(), probe.api);
    let codecs = summarize_hw_codecs(encoders);
    let yn = |b: bool| if b { "Yes" } else { "No" };
    format!(
        "| {device_label} | {soc_label} | {os_label} | {codecs} | {} | {} | {} | {} |",
        yn(probe.uhid_available),
        yn(probe.display_power_available),
        yn(probe.display_window_listener_available),
        yn(probe.android18_lockfree_mq_safe)
    )
}

fn format_ios_compat_row(ios: &IosDoctorReport) -> Option<String> {
    let h = &ios.layer4_runner_health;
    if !h.reachable {
        return None;
    }
    let model = h.product_type.as_deref().unwrap_or("iOS Device");
    let os = h
        .os_version
        .as_deref()
        .map(|v| format!("iOS/iPadOS {v}"))
        .unwrap_or_else(|| "iOS/iPadOS".to_string());
    let mem_note = if h.memory_constrained {
        "Constrained (<3 GiB)"
    } else {
        "Standard"
    };
    Some(format!(
        "| Apple {model} | Apple Silicon / A-series | {os} | Hardware JPEG/HEIC | N/A | N/A | N/A | {mem_note} |"
    ))
}

fn build_doctor_hw_json(
    adb_addr: &str,
    adb_proto: Option<u32>,
    ios: &IosDoctorReport,
    cfg_src: &str,
    read_only: bool,
    devices: &[papz_mobile_core::DeviceInfo],
    hw_entries: &[AndroidHwReportEntry],
) -> serde_json::Value {
    let mut base = build_doctor_json(adb_addr, adb_proto, ios, cfg_src, read_only, devices);
    let mut compat_rows = Vec::new();
    let android_reports: Vec<serde_json::Value> = hw_entries
        .iter()
        .map(|e| {
            let row = e
                .probe
                .as_ref()
                .map(|p| format_android_compat_row(p, &e.encoders));
            if let Some(r) = row.clone() {
                compat_rows.push(r);
            }
            json!({
                "serial": e.serial,
                "transport": e.transport,
                "probe": e.probe,
                "encoders": e.encoders,
                "hw_codecs_summary": summarize_hw_codecs(&e.encoders),
                "memory_limiter_status": e.memory_limiter_status,
                "compatibility_markdown_row": row,
                "error": e.error
            })
        })
        .collect();
    if let Some(ios_row) = format_ios_compat_row(ios) {
        compat_rows.push(ios_row);
    }
    if let Some(map) = base.as_object_mut() {
        map.insert(
            "hw_report".to_string(),
            json!({
                "android": android_reports,
                "compatibility_markdown_header": "| Device | SoC | OS | HW Video Codecs | /dev/uhid | OLED Power | DisplayWinMon | API 38 Ready |",
                "compatibility_markdown_rows": compat_rows
            }),
        );
    }
    base
}

fn format_doctor_hw_ai(
    adb_addr: &str,
    adb_proto: Option<u32>,
    ios: &IosDoctorReport,
    read_only: bool,
    devices: &[papz_mobile_core::DeviceInfo],
    hw_entries: &[AndroidHwReportEntry],
) -> String {
    use std::fmt::Write as _;

    let mut out = format_doctor_ai(adb_addr, adb_proto, ios, read_only, devices);
    let _ = writeln!(
        out,
        "#hw_report[{}/{}]\tserial\tdevice\tsoc\tapi\thw_codecs\tuhid\toled_power\tdisp_mon\tdesktop_mode\tinproc_codecs",
        hw_entries.len(),
        hw_entries.len()
    );
    for e in hw_entries {
        if let Some(p) = e.probe.as_ref() {
            let dev_name = format!("{} {}", p.brand, p.model);
            let soc = if !p.soc_model.is_empty() {
                p.soc_model.as_str()
            } else {
                p.hardware.as_str()
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                sanitize_field(&e.serial),
                sanitize_field(&dev_name),
                sanitize_field(soc),
                p.api,
                sanitize_field(&summarize_hw_codecs(&e.encoders)),
                p.uhid_available,
                p.display_power_available,
                p.display_window_listener_available,
                p.desktop_mode_flag_supported,
                p.inproc_codecs.len()
            );
        } else {
            let _ = writeln!(
                out,
                "{}\tERROR\t{}\t-\t-\tfalse\tfalse\tfalse\tfalse\t0",
                sanitize_field(&e.serial),
                sanitize_field(e.error.as_deref().unwrap_or("probe_failed"))
            );
        }
    }
    out
}

fn format_doctor_hw_human(
    adb_addr: &str,
    adb_proto: Option<u32>,
    ios: &IosDoctorReport,
    cfg_src: &str,
    read_only: bool,
    devices: &[papz_mobile_core::DeviceInfo],
    hw_entries: &[AndroidHwReportEntry],
) -> String {
    use std::fmt::Write as _;

    let mut out = format_doctor_human(adb_addr, adb_proto, ios, cfg_src, read_only, devices);
    let _ = writeln!(out, "\n  hardware diagnostic report (--hw-report):");
    if hw_entries.is_empty() {
        let _ = writeln!(out, "    (no online Android devices probed)");
    }
    let mut rows = Vec::new();
    for e in hw_entries {
        if let Some(p) = e.probe.as_ref() {
            let soc = if !p.soc_model.is_empty() {
                format!("{} {}", p.soc_manufacturer, p.soc_model)
            } else {
                p.hardware.clone()
            };
            let _ = writeln!(
                out,
                "    - {} ({} {}, SoC={}, Android {} / API {}, ABI={}, uid={}, helper=v{})",
                e.serial, p.brand, p.model, soc.trim(), p.release, p.api, p.abi, p.uid, p.helper_version
            );
            let _ = writeln!(
                out,
                "      hooks: uhid={} oled_power={} display_control={} power_mgr={} display_win_mon={} desktop_mode={} voice_comm={}",
                p.uhid_available,
                p.display_power_available,
                p.display_control_available,
                p.power_manager_available,
                p.display_window_listener_available,
                p.desktop_mode_flag_supported,
                p.audio_voice_comm_supported
            );
            let _ = writeln!(
                out,
                "      codecs: {} (total encoders={}, android18_inproc={})",
                summarize_hw_codecs(&e.encoders),
                e.encoders.len(),
                p.inproc_codecs.len()
            );
            for enc in &e.encoders {
                if enc.hardware || enc.tier == "inproc_sw" {
                    let _ = writeln!(
                        out,
                        "        * [{}] {} ({}) align={}x{} max={}x{} low_latency={}",
                        enc.tier,
                        enc.name,
                        enc.mime,
                        enc.width_align,
                        enc.height_align,
                        enc.max_width,
                        enc.max_height,
                        enc.low_latency
                    );
                }
            }
            if let Some(ml) = e.memory_limiter_status.as_deref() {
                let _ = writeln!(out, "      android18_memory_limiter: {ml}");
            }
            rows.push(format_android_compat_row(p, &e.encoders));
        } else {
            let _ = writeln!(
                out,
                "    - {}: probe error: {}",
                e.serial,
                e.error.as_deref().unwrap_or("unknown")
            );
        }
    }
    if let Some(ios_row) = format_ios_compat_row(ios) {
        rows.push(ios_row);
    }
    if !rows.is_empty() {
        let _ = writeln!(out, "\n  COMPATIBILITY.md rows (privacy-safe, copy-paste ready):");
        let _ = writeln!(
            out,
            "    | Device | SoC | OS | HW Video Codecs | /dev/uhid | OLED Power | DisplayWinMon | API 38 Ready |"
        );
        let _ = writeln!(
            out,
            "    | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |"
        );
        for r in rows {
            let _ = writeln!(out, "    {r}");
        }
    }
    out
}

fn build_doctor_json(
    adb_addr: &str,
    adb_proto: Option<u32>,
    ios: &IosDoctorReport,
    cfg_src: &str,
    read_only: bool,
    devices: &[papz_mobile_core::DeviceInfo],
) -> serde_json::Value {
    let online = devices
        .iter()
        .filter(|d| d.state == DeviceState::Online)
        .count();
    let mut obj = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "adb_addr": adb_addr,
        "adb_protocol_version": adb_proto,
        "ios_usbmuxd": ios.layer1_usbmuxd.endpoint,
        "ios_usbmuxd_reachable": ios.layer1_usbmuxd.reachable,
        "ios_runner_override": ios.layer3_runner_transport.configured_runner,
        "ios": ios,
        "config_source": cfg_src,
        "read_only": read_only,
        "devices_total": devices.len(),
        "devices_online": online,
        "devices": devices
    });
    if devices.is_empty() {
        if let Some(map) = obj.as_object_mut() {
            map.insert("empty_devices_hint".to_string(), json!(empty_devices_hint()));
            map.insert(
                "empty_devices_next_steps".to_string(),
                json!(empty_devices_hints()),
            );
        }
    }
    obj
}

fn format_doctor_ai(
    adb_addr: &str,
    adb_proto: Option<u32>,
    ios: &IosDoctorReport,
    read_only: bool,
    devices: &[papz_mobile_core::DeviceInfo],
) -> String {
    use std::fmt::Write as _;

    let online = devices
        .iter()
        .filter(|d| d.state == DeviceState::Online)
        .count();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "@papz-mobile cmd=doctor ver={} adb={} adb_proto={} usbmuxd={} ios_runner={} ios_health={} devices={} online={} ro={}",
        env!("CARGO_PKG_VERSION"),
        adb_addr,
        adb_proto
            .map(|v| v.to_string())
            .unwrap_or_else(|| "down".to_string()),
        if ios.layer1_usbmuxd.reachable {
            "up"
        } else {
            "down"
        },
        sanitize_field(
            ios.layer3_runner_transport
                .configured_runner
                .as_deref()
                .unwrap_or("-")
        ),
        if ios.layer4_runner_health.ok {
            "ok"
        } else if ios.layer4_runner_health.probed {
            "down"
        } else {
            "skipped"
        },
        devices.len(),
        online,
        read_only
    );
    let _ = writeln!(
        out,
        "#devices[{}/{}]\tserial\tplatform\ttransport\tstate\tmodel",
        devices.len(),
        devices.len()
    );
    for d in devices {
        let _ = writeln!(
            out,
            "{}\t{}\t{}\t{}\t{}",
            sanitize_field(&d.serial),
            d.platform,
            d.transport,
            d.state,
            sanitize_field(d.model.as_deref().unwrap_or("-"))
        );
    }

    let _ = writeln!(out, "#ios_doctor[4/4]\tlayer\tstatus\tdetail");
    let _ = writeln!(
        out,
        "1_usbmuxd\t{}\tendpoint={} source={}",
        if ios.layer1_usbmuxd.reachable {
            "ok"
        } else {
            "down"
        },
        sanitize_field(&ios.layer1_usbmuxd.endpoint),
        sanitize_field(&ios.layer1_usbmuxd.source)
    );
    let _ = writeln!(
        out,
        "2_devices\t{}\tusb={} paired={} sims={} booted={}",
        if ios.layer2_devices.physical_usb_count > 0 || ios.layer2_devices.booted_simulator_count > 0
        {
            "ok"
        } else {
            "none"
        },
        ios.layer2_devices.physical_usb_count,
        ios.layer2_devices.paired_usb_count,
        ios.layer2_devices.simulator_count,
        ios.layer2_devices.booted_simulator_count
    );
    let _ = writeln!(
        out,
        "3_transport\t{}\tkind={} target={}",
        if ios.layer3_runner_transport.selected_target.is_some() {
            "ok"
        } else {
            "unconfigured"
        },
        ios.layer3_runner_transport.transport_kind,
        sanitize_field(
            ios.layer3_runner_transport
                .selected_target
                .as_deref()
                .unwrap_or("-")
        )
    );
    let runner_detail = if ios.layer4_runner_health.reachable {
        format!(
            "os={} model={} scale={}x caps={}",
            sanitize_field(
                ios.layer4_runner_health
                    .os_version
                    .as_deref()
                    .unwrap_or("-")
            ),
            sanitize_field(
                ios.layer4_runner_health
                    .product_type
                    .as_deref()
                    .unwrap_or("-")
            ),
            ios.layer4_runner_health
                .scale_factor
                .map(|s| format!("{s:.1}"))
                .unwrap_or_else(|| "-".to_string()),
            sanitize_field(
                ios.layer4_runner_health
                    .capability_summary
                    .as_deref()
                    .unwrap_or("-")
            )
        )
    } else if let Some(err) = ios.layer4_runner_health.error.as_deref() {
        format!("error={}", sanitize_field(err))
    } else {
        "no_target".to_string()
    };
    let _ = writeln!(
        out,
        "4_runner\t{}\t{}",
        if ios.layer4_runner_health.ok {
            "ok"
        } else if ios.layer4_runner_health.probed {
            "down"
        } else {
            "skipped"
        },
        runner_detail
    );

    if !ios.managed_runners.is_empty() {
        let _ = writeln!(
            out,
            "#ios_managed_runners[{}/{}]\tudid\tpid\talive\thealth\tendpoint\tbundle_id",
            ios.managed_runners.len(),
            ios.managed_runners.len()
        );
        for r in &ios.managed_runners {
            let health_str = if r.health_ok {
                "ok"
            } else if r.alive {
                "unreachable"
            } else {
                "stale"
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{}\t{}\t{}:{}\t{}",
                sanitize_field(&r.udid),
                r.pid,
                r.alive,
                health_str,
                sanitize_field(&r.host),
                r.port,
                sanitize_field(&r.bundle_id)
            );
        }
    }
    if let Some(prof) = ios.provisioning_profile.as_ref() {
        let expiry_state = match (prof.is_expired, prof.is_expiring_soon) {
            (Some(true), _) => "expired",
            (_, Some(true)) => "expiring_soon",
            (Some(false), Some(false)) => "ok",
            _ => "unknown",
        };
        let _ = writeln!(
            out,
            "> ios_provisioning={} source={} exists={} readable={} bytes={} team={} days_left={} status={}",
            sanitize_field(&prof.path.display().to_string()),
            sanitize_field(&prof.source),
            prof.exists,
            prof.readable,
            prof.size_bytes
                .map(|b| b.to_string())
                .unwrap_or_else(|| "-".to_string()),
            sanitize_field(prof.team_identifier.as_deref().unwrap_or("-")),
            prof.days_remaining
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".to_string()),
            expiry_state
        );
        if let Some(warn) = prof.warning.as_deref() {
            let _ = writeln!(out, "> warning={:?}", warn);
        }
    }

    if let Some(warn) = ios.layer4_runner_health.memory_warning.as_deref() {
        let _ = writeln!(out, "> warning={:?}", warn);
    }
    if devices.is_empty() {
        let _ = writeln!(out, "> hint={:?}", empty_devices_hint());
    }
    out
}

fn format_doctor_human(
    adb_addr: &str,
    adb_proto: Option<u32>,
    ios: &IosDoctorReport,
    cfg_src: &str,
    read_only: bool,
    devices: &[papz_mobile_core::DeviceInfo],
) -> String {
    use std::fmt::Write as _;

    let online = devices
        .iter()
        .filter(|d| d.state == DeviceState::Online)
        .count();
    let mut out = String::new();
    let _ = writeln!(out, "papz-mobile v{}", env!("CARGO_PKG_VERSION"));
    let _ = writeln!(out, "  config:  {}", cfg_src);
    let _ = writeln!(
        out,
        "  adb:     {} (protocol: {})",
        adb_addr,
        adb_proto
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unreachable".to_string())
    );
    let _ = writeln!(out, "  policy:  read_only={read_only}");
    let _ = writeln!(out, "  devices: {} total ({} online)", devices.len(), online);
    for d in devices {
        let _ = writeln!(
            out,
            "    - {} [{} / {} / {}] model={}",
            d.serial,
            d.platform,
            d.transport,
            d.state,
            d.model.as_deref().unwrap_or("-")
        );
    }
    if devices.is_empty() {
        let _ = writeln!(out, "  next steps (no devices detected):");
        for step in empty_devices_hints() {
            let _ = writeln!(out, "    - {step}");
        }
    }

    let _ = writeln!(out, "  ios diagnostics:");
    let _ = writeln!(
        out,
        "    [1/4] usbmuxd:   {} (source={}) -> {}",
        ios.layer1_usbmuxd.endpoint,
        ios.layer1_usbmuxd.source,
        if ios.layer1_usbmuxd.reachable {
            "reachable"
        } else {
            "unreachable"
        }
    );
    if let Some(hint) = ios.layer1_usbmuxd.hint.as_deref() {
        let _ = writeln!(out, "                     hint: {hint}");
    }
    let _ = writeln!(
        out,
        "    [2/4] devices:   {} physical USB ({} paired), {} simulator(s) ({} booted)",
        ios.layer2_devices.physical_usb_count,
        ios.layer2_devices.paired_usb_count,
        ios.layer2_devices.simulator_count,
        ios.layer2_devices.booted_simulator_count
    );
    if let Some(hint) = ios.layer2_devices.hint.as_deref() {
        let _ = writeln!(out, "                     hint: {hint}");
    }
    let _ = writeln!(
        out,
        "    [3/4] transport: kind={} target={}",
        ios.layer3_runner_transport.transport_kind,
        ios.layer3_runner_transport
            .selected_target
            .as_deref()
            .unwrap_or("-")
    );
    let _ = writeln!(
        out,
        "                     hint: {}",
        ios.layer3_runner_transport.hint
    );
    if ios.layer4_runner_health.reachable {
        let _ = writeln!(
            out,
            "    [4/4] runner:    {} target={} os={} model={} scale={:.1}x",
            if ios.layer4_runner_health.ok {
                "healthy"
            } else {
                "degraded"
            },
            ios.layer4_runner_health
                .target
                .as_deref()
                .unwrap_or("-"),
            ios.layer4_runner_health
                .os_version
                .as_deref()
                .unwrap_or("-"),
            ios.layer4_runner_health
                .product_type
                .as_deref()
                .unwrap_or("-"),
            ios.layer4_runner_health.scale_factor.unwrap_or(2.0)
        );
        if let Some(summary) = ios.layer4_runner_health.capability_summary.as_deref() {
            let _ = writeln!(out, "                     caps: {summary}");
        }
        if let Some(warn) = ios.layer4_runner_health.memory_warning.as_deref() {
            let _ = writeln!(out, "                     WARNING: {warn}");
        }
    } else if ios.layer4_runner_health.probed {
        let _ = writeln!(
            out,
            "    [4/4] runner:    unreachable at {} ({})",
            ios.layer4_runner_health
                .target
                .as_deref()
                .unwrap_or("-"),
            ios.layer4_runner_health
                .error
                .as_deref()
                .unwrap_or("probe failed")
        );
        if let Some(hint) = ios.layer4_runner_health.hint.as_deref() {
            let _ = writeln!(out, "                     hint: {hint}");
        }
    } else {
        let _ = writeln!(out, "    [4/4] runner:    skipped (no active iOS runner target)");
        if let Some(hint) = ios.layer4_runner_health.hint.as_deref() {
            let _ = writeln!(out, "                     hint: {hint}");
        }
    }
    if !ios.managed_runners.is_empty() {
        let _ = writeln!(out, "    managed runners:");
        for r in &ios.managed_runners {
            let state = if r.health_ok {
                "healthy"
            } else if r.alive {
                "alive (health unreachable)"
            } else {
                "stale (dead pid)"
            };
            let _ = writeln!(
                out,
                "      - {} pid={} {} http://{}:{} bundle={}",
                r.udid, r.pid, state, r.host, r.port, r.bundle_id
            );
        }
    }
    if let Some(prof) = ios.provisioning_profile.as_ref() {
        let mut extras = Vec::new();
        if let Some(team) = prof.team_identifier.as_deref() {
            extras.push(format!("team={team}"));
        }
        if let Some(days) = prof.days_remaining {
            let tag = if prof.is_expired == Some(true) {
                "EXPIRED"
            } else if prof.is_expiring_soon == Some(true) {
                "expiring soon"
            } else {
                "ok"
            };
            extras.push(format!("days_remaining={days} ({tag})"));
        }
        let extra_suffix = if extras.is_empty() {
            String::new()
        } else {
            format!(", {}", extras.join(", "))
        };
        let _ = writeln!(
            out,
            "    provisioning:    {} (source={}, exists={}, readable={}, bytes={}{})",
            prof.path.display(),
            prof.source,
            prof.exists,
            prof.readable,
            prof.size_bytes
                .map(|b| b.to_string())
                .unwrap_or_else(|| "-".to_string()),
            extra_suffix
        );
        if let Some(warn) = prof.warning.as_deref() {
            let _ = writeln!(out, "                     WARNING: {warn}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_cli_on_large_stack(args: &'static [&'static str]) -> Commands {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || Cli::try_parse_from(args).expect("parse cli").command)
            .expect("spawn test parser thread")
            .join()
            .expect("join test parser thread")
    }

    #[test]
    fn cli_parses_sprint_c_voice_camera_simulate_gpx_and_talkback_commands() {
        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "voice", "providers", "--ai"]),
            Commands::Voice {
                action: VoiceAction::Providers
            }
        ));

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "voice",
            "speak",
            "--text",
            "Hey app",
            "--provider",
            "espeak-ng",
            "--route",
            "android-policy",
            "--pad-ms",
            "150",
            "--snr-db",
            "-3.5",
            "--listen-reply",
            "--reply-ms",
            "4000",
            "--verify-tone-hz",
            "440",
            "--transcribe",
            "--save-wav",
            "reply.wav",
        ]) {
            Commands::Voice {
                action: VoiceAction::Speak(args),
            } => {
                assert_eq!(args.text.as_deref(), Some("Hey app"));
                assert_eq!(args.snr_db, Some(-3.5));
                assert!(args.listen_reply);
                assert_eq!(args.reply_ms, 4000);
                assert!(args.transcribe);
            }
            other => panic!("unexpected parsed command: {other:?}"),
        }

        assert!(matches!(
            parse_cli_on_large_stack(&[
                "papz-mobile",
                "voice",
                "capture",
                "--usage",
                "a11y",
                "--duration-ms",
                "2500",
                "--transcribe",
            ]),
            Commands::Voice {
                action: VoiceAction::Capture {
                    duration_ms: 2500,
                    transcribe: true,
                    ..
                }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "camera", "inject", "qr.png"]),
            Commands::Camera {
                action: CameraAction::Inject { .. }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&[
                "papz-mobile",
                "simulate",
                "sensor",
                "acceleration",
                "-9.81",
                "0.5",
                "-1.2",
            ]),
            Commands::Simulate {
                action: SimulateAction::Sensor { .. }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "simulate", "fingerprint", "1", "--remove"]),
            Commands::Simulate {
                action: SimulateAction::Fingerprint {
                    id: 1,
                    remove: true
                }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "simulate", "shake"]),
            Commands::Simulate {
                action: SimulateAction::Shake
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "simulate", "posture", "90"]),
            Commands::Simulate {
                action: SimulateAction::Posture { .. }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "simulate", "battery", "15", "--charging"]),
            Commands::Simulate {
                action: SimulateAction::Battery {
                    pct: 15,
                    charging: true
                }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&[
                "papz-mobile",
                "location",
                "play-gpx",
                "route.gpx",
                "--speed-mps",
                "12.0",
                "--step-ms",
                "250",
                "--max-points",
                "25",
            ]),
            Commands::Location {
                action: Some(LocationAction::PlayGpx {
                    step_ms: 250,
                    max_points: 25,
                    ..
                }),
                ..
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "location", "-33.8688", "151.2093"]),
            Commands::Location {
                action: None,
                lat: Some(_),
                lon: Some(_)
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&[
                "papz-mobile",
                "a11y",
                "talkback",
                "--duration-ms",
                "3000",
                "--capture-audio",
                "--transcribe",
                "--lang",
                "en-AU",
            ]),
            Commands::A11y {
                action: A11yAction::Talkback {
                    duration_ms: 3000,
                    capture_audio: true,
                    transcribe: true,
                    lang: Some(_),
                }
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "voice", "voices", "--lang", "en-US"]),
            Commands::Voice {
                action: VoiceAction::Voices { lang: Some(_) }
            }
        ));

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "voice",
            "synth",
            "Hello world",
            "--out",
            "out.wav",
            "--lang",
            "en-AU",
            "--voice",
            "en-au-x-aub-local",
            "--rate",
            "1.25",
            "--pitch",
            "0.9",
            "--provider",
            "android-native",
        ]) {
            Commands::Voice {
                action:
                    VoiceAction::Synth {
                        text,
                        out,
                        lang,
                        voice,
                        rate,
                        pitch,
                        provider,
                    },
            } => {
                assert_eq!(text, "Hello world");
                assert_eq!(out, PathBuf::from("out.wav"));
                assert_eq!(lang.as_deref(), Some("en-AU"));
                assert_eq!(voice.as_deref(), Some("en-au-x-aub-local"));
                assert!((rate - 1.25).abs() < f32::EPSILON);
                assert!((pitch - 0.9).abs() < f32::EPSILON);
                assert_eq!(provider.as_deref(), Some("android-native"));
            }
            other => panic!("unexpected voice synth parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "voice",
            "transcribe",
            "clip.wav",
            "--lang",
            "en-US",
            "--provider",
            "auto",
        ]) {
            Commands::Voice {
                action:
                    VoiceAction::Transcribe {
                        wav_path,
                        lang,
                        provider,
                    },
            } => {
                assert_eq!(wav_path, PathBuf::from("clip.wav"));
                assert_eq!(lang.as_deref(), Some("en-US"));
                assert_eq!(provider.as_deref(), Some("auto"));
            }
            other => panic!("unexpected voice transcribe parse: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_record_video_one_shot_start_stop_and_batch_test_flags() {
        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "record-video",
            "-d",
            "30",
            "-o",
            "demo.mp4",
            "--size",
            "720x1600",
        ]) {
            Commands::RecordVideo {
                action: None,
                out,
                duration: 30,
                bitrate: 4_000_000,
                size,
            } => {
                assert_eq!(out, Some(PathBuf::from("demo.mp4")));
                assert_eq!(size.as_deref(), Some("720x1600"));
            }
            other => panic!("unexpected one-shot record-video parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "record-video",
            "start",
            "--max-duration",
            "120",
            "--bitrate",
            "6000000",
            "--size",
            "720x1600",
            "--ai",
        ]) {
            Commands::RecordVideo {
                action:
                    Some(RecordVideoAction::Start {
                        max_duration: 120,
                        bitrate: 6_000_000,
                        size,
                    }),
                ..
            } => {
                assert_eq!(size.as_deref(), Some("720x1600"));
            }
            other => panic!("unexpected record-video start parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "record-video",
            "stop",
            "-o",
            "stopped.mp4",
            "--ai",
        ]) {
            Commands::RecordVideo {
                action: Some(RecordVideoAction::Stop { out }),
                ..
            } => {
                assert_eq!(out, PathBuf::from("stopped.mp4"));
            }
            other => panic!("unexpected record-video stop parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "batch",
            "[]",
            "--record-video",
            "batch.mp4",
            "--record-bitrate",
            "3000000",
            "--record-size",
            "720x1280",
        ]) {
            Commands::Batch {
                record_video,
                record_bitrate: 3_000_000,
                record_size,
                ..
            } => {
                assert_eq!(record_video, Some(PathBuf::from("batch.mp4")));
                assert_eq!(record_size.as_deref(), Some("720x1280"));
            }
            other => panic!("unexpected batch --record-video parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "test",
            "suite.toml",
            "--record-video",
            "suite.mp4",
        ]) {
            Commands::Test {
                file,
                record_video,
                record_bitrate: 4_000_000,
                record_size: None,
                ..
            } => {
                assert_eq!(file, PathBuf::from("suite.toml"));
                assert_eq!(record_video, Some(PathBuf::from("suite.mp4")));
            }
            other => panic!("unexpected test --record-video parse: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_ios_and_fleet_subcommands() {
        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "ios", "devices", "--ai"]),
            Commands::Ios {
                action: IosAction::Devices
            }
        ));

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "ios", "ddi-status", "--json"]),
            Commands::Ios {
                action: IosAction::DdiStatus
            }
        ));

        match parse_cli_on_large_stack(&["papz-mobile", "ios", "info", "00008140-UDID"]) {
            Commands::Ios {
                action: IosAction::Info { udid },
            } => assert_eq!(udid, "00008140-UDID"),
            other => panic!("unexpected ios info parse: {other:?}"),
        }

        assert!(matches!(
            parse_cli_on_large_stack(&[
                "papz-mobile",
                "ios",
                "simctl",
                "location",
                "SIM-UDID",
                "-33.8688",
                "151.2093",
            ]),
            Commands::Ios {
                action: IosAction::Simctl {
                    action: IosSimctlAction::Location { .. }
                }
            }
        ));

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "runner",
            "health",
            "--addr",
            "127.0.0.1:9001",
        ]) {
            Commands::Ios {
                action:
                    IosAction::Runner {
                        addr,
                        action: IosRunnerAction::Health,
                    },
            } => assert_eq!(addr, "127.0.0.1:9001"),
            other => panic!("unexpected ios runner health parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "runner",
            "tts",
            "Hello Apple",
            "-o",
            "out.wav",
            "--lang",
            "en-US",
            "--rate",
            "0.5",
        ]) {
            Commands::Ios {
                action:
                    IosAction::Runner {
                        addr,
                        action:
                            IosRunnerAction::Tts {
                                text,
                                out,
                                lang,
                                rate,
                            },
                    },
            } => {
                assert_eq!(addr, "127.0.0.1:8468");
                assert_eq!(text, "Hello Apple");
                assert_eq!(out, PathBuf::from("out.wav"));
                assert_eq!(lang.as_deref(), Some("en-US"));
                assert_eq!(rate, Some(0.5));
            }
            other => panic!("unexpected ios runner tts parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "start",
            "--udid",
            "UDID-123",
            "--bundle-id",
            "com.example.runner.xctrunner",
            "--ddi-dir",
            "/tmp/ddi",
            "--port",
            "8100",
            "--timeout-secs",
            "30",
        ]) {
            Commands::Ios {
                action:
                    IosAction::Start {
                        udid,
                        bundle_id,
                        ddi_dir,
                        port,
                        timeout_secs,
                        daemon,
                    },
            } => {
                assert_eq!(udid.as_deref(), Some("UDID-123"));
                assert_eq!(bundle_id.as_deref(), Some("com.example.runner.xctrunner"));
                assert_eq!(ddi_dir, Some(PathBuf::from("/tmp/ddi")));
                assert_eq!(port, 8100);
                assert_eq!(timeout_secs, Some(30));
                assert!(!daemon);
            }
            other => panic!("unexpected ios start parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "start",
            "--udid",
            "UDID-BG",
            "--daemon",
        ]) {
            Commands::Ios {
                action:
                    IosAction::Start {
                        udid,
                        timeout_secs,
                        daemon,
                        ..
                    },
            } => {
                assert_eq!(udid.as_deref(), Some("UDID-BG"));
                assert_eq!(timeout_secs, None);
                assert!(daemon);
            }
            other => panic!("unexpected ios start --daemon parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "ios", "start", "--background"]) {
            Commands::Ios {
                action: IosAction::Start { daemon, .. },
            } => assert!(daemon),
            other => panic!("unexpected ios start --background parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "status",
            "--udid",
            "UDID-STAT",
            "--ai",
        ]) {
            Commands::Ios {
                action: IosAction::Status { udid },
            } => assert_eq!(udid.as_deref(), Some("UDID-STAT")),
            other => panic!("unexpected ios status parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "ios", "stop", "--all", "--json"]) {
            Commands::Ios {
                action: IosAction::Stop { udid, all },
            } => {
                assert_eq!(udid, None);
                assert!(all);
            }
            other => panic!("unexpected ios stop parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "ios", "apps", "--type", "all", "--ai"]) {
            Commands::Ios {
                action: IosAction::Apps { udid, app_type },
            } => {
                assert_eq!(udid, None);
                assert_eq!(app_type, "all");
            }
            other => panic!("unexpected ios apps parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "dvt-shot",
            "--out",
            "ipad.png",
            "--udid",
            "UDID-456",
        ]) {
            Commands::Ios {
                action: IosAction::DvtShot { out, udid },
            } => {
                assert_eq!(out, PathBuf::from("ipad.png"));
                assert_eq!(udid.as_deref(), Some("UDID-456"));
            }
            other => panic!("unexpected ios dvt-shot parse: {other:?}"),
        }

        // Verify pure iOS host helpers work identically with and without --features idevice-host.
        assert_eq!(parse_ios_app_filter("user").unwrap(), AppFilter::User);
        assert_eq!(parse_ios_app_filter("SYSTEM").unwrap(), AppFilter::System);
        assert_eq!(parse_ios_app_filter("all").unwrap(), AppFilter::All);
        assert!(parse_ios_app_filter("bogus").is_err());

        let sample_apps = vec![
            InstalledAppInfo {
                bundle_id: "com.facebook.WebDriverAgentRunner.xctrunner".to_string(),
                name: "WDA".to_string(),
                version: None,
                bundle_version: None,
                path: None,
                is_removable: None,
                is_developer_app: Some(true),
            },
            InstalledAppInfo {
                bundle_id: "com.gtfostudios.papzmobile.runneruitests.xctrunner.6B93U739Y4"
                    .to_string(),
                name: "PapzIosRunner".to_string(),
                version: Some("0.2.1".to_string()),
                bundle_version: None,
                path: None,
                is_removable: None,
                is_developer_app: Some(true),
            },
        ];
        assert_eq!(
            select_xctrunner_bundle_id(&sample_apps).as_deref(),
            Some("com.gtfostudios.papzmobile.runneruitests.xctrunner.6B93U739Y4")
        );
        assert_eq!(
            select_xctrunner_bundle_id(&sample_apps[..1]).as_deref(),
            Some("com.facebook.WebDriverAgentRunner.xctrunner")
        );
        assert_eq!(select_xctrunner_bundle_id(&[]), None);

        assert!(matches!(
            parse_cli_on_large_stack(&["papz-mobile", "fleet", "locks", "--reap", "--ai"]),
            Commands::Fleet {
                action: FleetAction::Locks { reap: true }
            }
        ));

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "fleet",
            "run",
            "--suites",
            "s1.toml,s2.toml",
            "--devices",
            "dev1,dev2",
            "--mode",
            "shard",
            "--lock-ttl",
            "120",
            "--continue-on-error",
        ]) {
            Commands::Fleet {
                action:
                    FleetAction::Run {
                        suites,
                        devices,
                        mode,
                        lock_ttl: 120,
                        continue_on_error: true,
                    },
            } => {
                assert_eq!(
                    suites,
                    vec![PathBuf::from("s1.toml"), PathBuf::from("s2.toml")]
                );
                assert_eq!(devices, vec!["dev1".to_string(), "dev2".to_string()]);
                assert_eq!(mode, "shard");
            }
            other => panic!("unexpected fleet run parse: {other:?}"),
        }
    }

    #[test]
    fn cli_parses_compose_test_tag_and_apk_audit_subcommands() {
        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "scroll-to",
            "--test-tag",
            "settings_row",
            "--direction",
            "up",
            "--ai",
        ]) {
            Commands::ScrollTo {
                test_tag,
                direction,
                ..
            } => {
                assert_eq!(test_tag.as_deref(), Some("settings_row"));
                assert_eq!(direction, "up");
            }
            other => panic!("unexpected scroll-to parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "tap", "--test-tag", "login_submit"]) {
            Commands::Tap {
                target,
                y,
                test_tag,
                input_mode,
                ..
            } => {
                assert!(target.is_none());
                assert!(y.is_none());
                assert_eq!(test_tag.as_deref(), Some("login_submit"));
                assert_eq!(input_mode, "auto");
            }
            other => panic!("unexpected tap --test-tag parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "doctor", "--hw-report"]) {
            Commands::Doctor { hw_report } => assert!(hw_report),
            other => panic!("unexpected doctor --hw-report parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "vdisplay",
            "create",
            "1280x800@240",
            "--desktop-mode",
        ]) {
            Commands::Vdisplay {
                action: VdisplayAction::Create { desktop_mode, .. },
            } => assert!(desktop_mode),
            other => panic!("unexpected vdisplay create --desktop-mode parse: {other:?}"),
        }

        let probe = HwProbeReport {
            ok: true,
            helper_version: "0.6.0".to_string(),
            brand: "google".to_string(),
            model: "Pixel 8a".to_string(),
            soc_manufacturer: "Google".to_string(),
            soc_model: "Tensor G3".to_string(),
            api: 38,
            release: "18".to_string(),
            uhid_available: true,
            display_power_available: true,
            display_window_listener_available: true,
            android18_lockfree_mq_safe: true,
            encoders: vec![
                "video/avc|c2.exynos.h264.encoder|hw=1|align=16x16|max=3840x2160|low_latency=1|tier=hw".to_string(),
                "video/hevc|c2.exynos.hevc.encoder|hw=1|align=16x16|max=3840x2160|low_latency=1|tier=hw".to_string(),
            ],
            ..HwProbeReport::default()
        };
        let encs = parse_encoders_response(&probe.encoders.join("\n"));
        let row = format_android_compat_row(&probe, &encs);
        assert!(row.contains("google Pixel 8a"));
        assert!(row.contains("Google Tensor G3"));
        assert!(row.contains("Android 18 (API 38)"));
        assert!(row.contains("H.264, HEVC"));
        assert!(row.contains("| Yes | Yes | Yes | Yes |"));

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "double-tap",
            "--test-tag",
            "gallery_card",
        ]) {
            Commands::DoubleTap {
                target,
                y,
                test_tag,
            } => {
                assert!(target.is_none());
                assert!(y.is_none());
                assert_eq!(test_tag.as_deref(), Some("gallery_card"));
            }
            other => panic!("unexpected double-tap --test-tag parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "type",
            "--test-tag",
            "email_field",
            "--clear",
            "qa@example.com",
        ]) {
            Commands::Type {
                text,
                ref_id,
                test_tag,
                clear,
                ..
            } => {
                assert_eq!(text, "qa@example.com");
                assert!(ref_id.is_none());
                assert_eq!(test_tag.as_deref(), Some("email_field"));
                assert!(clear);
            }
            other => panic!("unexpected type --test-tag parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "wait-for",
            "--test-tag",
            "dashboard_ready",
            "--timeout-ms",
            "5000",
        ]) {
            Commands::WaitFor {
                query,
                test_tag,
                timeout_ms,
                ..
            } => {
                assert!(query.is_none());
                assert_eq!(test_tag.as_deref(), Some("dashboard_ready"));
                assert_eq!(timeout_ms, 5000);
            }
            other => panic!("unexpected wait-for --test-tag parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "apk-audit",
            "app-release.apk",
            "--top",
            "15",
            "--ai",
        ]) {
            Commands::ApkAudit { path, top } => {
                assert_eq!(path, PathBuf::from("app-release.apk"));
                assert_eq!(top, 15);
            }
            other => panic!("unexpected apk-audit parse: {other:?}"),
        }
    }

    #[test]
    fn ai_formatters_surface_jni_crash_details_and_16kb_apk_audit() {
        let crashes = vec![DetailedCrashEntry {
            kind: papz_mobile_core::CrashKind::NativeCrash,
            crash_type: "native_jni".to_string(),
            timestamp: "2026-01-01 12:00:00".to_string(),
            package: "com.example.jni".to_string(),
            summary: "SIGABRT in libapp_jni.so".to_string(),
            stack_excerpt: "#00 pc 0x1234 libapp_jni.so".to_string(),
            signal: Some("SIGABRT".to_string()),
            abort_message: Some("JNI DETECTED ERROR IN APPLICATION".to_string()),
            faulting_lib: Some("libapp_jni.so".to_string()),
            abi: Some("arm64".to_string()),
            build_fingerprint: None,
            pid: Some(4242),
            tid: Some(4242),
            thread_name: Some("main".to_string()),
            frames: vec![
                "#00 pc 00001234 libapp_jni.so (rust_entry+16)".to_string(),
                "#01 pc 00005678 libart.so".to_string(),
            ],
        }];
        let ai_crashes = format_crashes_ai(&crashes, Some("com.example.jni"), 10, 10);
        assert!(ai_crashes.contains("@papz-mobile cmd=crashes total=1 pkg=com.example.jni"));
        assert!(ai_crashes.contains("crash_type\tsignal\tfaulting_lib"));
        assert!(ai_crashes.contains("native_jni\tSIGABRT\tlibapp_jni.so"));
        assert!(ai_crashes.contains("JNI DETECTED ERROR IN APPLICATION"));
        assert!(ai_crashes.contains("#00 pc 00001234 libapp_jni.so"));

        let report = ApkAuditReport {
            path: "app-release.apk".to_string(),
            artifact_kind: ArtifactKind::Apk,
            compliant_16kb: false,
            total_native_libs: 1,
            checked_64bit_libs: 1,
            failed_libs: 1,
            exempt_32bit_libs: 0,
            libs: vec![papz_mobile_adb::NativeLibAudit {
                entry_path: "lib/arm64-v8a/libcore.so".to_string(),
                abi: "arm64-v8a".to_string(),
                elf_class: 2,
                e_machine: 183,
                is_64bit: true,
                requires_16kb: true,
                load_segment_count: 2,
                min_load_align: Some(4_096),
                elf_16kb_ok: false,
                compression_method: Some(0),
                zip_data_offset: Some(12_288),
                zip_16kb_aligned: Some(false),
                zip_4kb_only: true,
                passed: false,
            }],
            findings: vec![papz_mobile_adb::AuditFinding {
                severity: AuditSeverity::Error,
                code: "elf_pt_load_underaligned".to_string(),
                entry_path: Some("lib/arm64-v8a/libcore.so".to_string()),
                abi: Some("arm64-v8a".to_string()),
                message: "min PT_LOAD p_align is 4096 bytes (< 16384)".to_string(),
            }],
        };
        let ai_audit = format_apk_audit_ai(&report, 30);
        assert!(ai_audit.contains("@papz-mobile cmd=apk-audit status=FAIL kind=apk compliant_16kb=false"));
        assert!(ai_audit.contains("checked_64bit=1 failed_libs=1"));
        assert!(ai_audit.contains("lib/arm64-v8a/libcore.so\tarm64-v8a\ttrue\t4096\tfalse\t12288\tfalse\ttrue\tfalse"));
        assert!(ai_audit.contains("error\telf_pt_load_underaligned\tarm64-v8a"));
    }

    #[test]
    fn cli_parses_strict_density_flag_on_audit_assert_audit_and_qa_matrix() {
        // Large clap enum exceeds default 2 MiB test thread stack in unoptimized debug builds.
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let audit = Cli::try_parse_from(["papz-mobile", "audit", "--strict-density", "--ai"])
                    .expect("parse audit --strict-density");
                match audit.command {
                    Commands::Audit { strict_density, wcag, .. } => {
                        assert!(strict_density);
                        assert!(!wcag);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }

                let assert_audit = Cli::try_parse_from([
                    "papz-mobile",
                    "assert-audit",
                    "--strict-density",
                    "--max-errors",
                    "0",
                ])
                .expect("parse assert-audit --strict-density");
                match assert_audit.command {
                    Commands::AssertAudit { strict_density, max_errors, .. } => {
                        assert!(strict_density);
                        assert_eq!(max_errors, 0);
                    }
                    other => panic!("unexpected command: {other:?}"),
                }

                let matrix = Cli::try_parse_from([
                    "papz-mobile",
                    "qa-matrix",
                    "-o",
                    "/tmp/qa",
                    "--strict-density",
                ])
                .expect("parse qa-matrix --strict-density");
                match matrix.command {
                    Commands::QaMatrix { strict_density, .. } => assert!(strict_density),
                    other => panic!("unexpected command: {other:?}"),
                }
            })
            .expect("spawn parser thread")
            .join()
            .expect("parser thread panicked");
    }

    #[test]
    fn cli_clearinghouse_flags_subcommands_and_classification() {
        use clap::CommandFactory;
        use papz_mobile_core::classify_operation;

        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                // 1. Validate entire clap Command tree has zero flag/argument collisions.
                Cli::command().debug_assert();

                // 2. Global Clearing House flags + natural `--package` on interactive subcommands.
                let snap = Cli::try_parse_from([
                    "papz-mobile",
                    "--lease",
                    "lease_123",
                    "--no-broker",
                    "--broker",
                    "unix:///tmp/ch.sock",
                    "--broker-token",
                    "tok",
                    "--broker-pin",
                    &"a".repeat(64),
                    "--agent",
                    "qa-bot",
                    "--priority",
                    "high",
                    "--exclusive",
                    "--ch-package",
                    "com.example.global",
                    "--display",
                    "4",
                    "snap",
                    "--package",
                    "com.example.app",
                ])
                .expect("parse global clearinghouse flags");
                assert_eq!(snap.lease.as_deref(), Some("lease_123"));
                assert!(snap.no_broker);
                assert_eq!(snap.broker.as_deref(), Some("unix:///tmp/ch.sock"));
                assert_eq!(snap.broker_token.as_deref(), Some("tok"));
                assert_eq!(snap.agent.as_deref(), Some("qa-bot"));
                assert_eq!(snap.priority, QueuePriority::High);
                assert!(snap.exclusive);
                assert_eq!(snap.ch_package.as_deref(), Some("com.example.global"));
                assert_eq!(snap.display_id, Some(4));
                let (op, pkg) = classify_cli_command(&snap.command).expect("snap classifies");
                assert_eq!(op, "snapshot");
                assert_eq!(pkg.as_deref(), Some("com.example.app"));
                assert_eq!(
                    classify_operation(op, pkg.as_deref(), None, false),
                    SlotMode::VirtualDisplay {
                        package: "com.example.app".to_string()
                    }
                );

                // 3. All `ch` subcommands parse cleanly.
                let start = Cli::try_parse_from([
                    "papz-mobile",
                    "ch",
                    "start",
                    "--socket",
                    "/tmp/ch.sock",
                    "--lan-listen",
                    "127.0.0.1:9443",
                    "--lan-cidr",
                    "127.0.0.1/32",
                    "--lan-cidr",
                    "10.0.0.0/8",
                    "--max-vd",
                    "4",
                    "--foreground",
                ])
                .expect("parse ch start");
                assert!(classify_cli_command(&start.command).is_none());
                match start.command {
                    Commands::Ch {
                        action:
                            ClearingHouseCmd::Start {
                                lan_listen,
                                lan_cidr,
                                max_vd,
                                foreground,
                                ..
                            },
                    } => {
                        assert_eq!(lan_listen.as_deref(), Some("127.0.0.1:9443"));
                        assert_eq!(lan_cidr.len(), 2);
                        assert_eq!(max_vd, Some(4));
                        assert!(foreground);
                    }
                    other => panic!("unexpected ch start parse: {other:?}"),
                }

                let daemon = Cli::try_parse_from([
                    "papz-mobile",
                    "ch",
                    "daemon",
                    "--socket",
                    "/tmp/ch.sock",
                    "--idle-shutdown-secs",
                    "600",
                ])
                .expect("parse ch daemon");
                assert!(matches!(
                    daemon.command,
                    Commands::Ch {
                        action: ClearingHouseCmd::Daemon {
                            idle_shutdown_secs: Some(600),
                            ..
                        }
                    }
                ));

                let claim = Cli::try_parse_from([
                    "papz-mobile",
                    "ch",
                    "claim",
                    "--device",
                    "emulator-5554",
                    "--package",
                    "com.example.beta",
                    "--exclusive",
                    "--ttl",
                    "240",
                    "--wait",
                    "45",
                    "--priority",
                    "low",
                    "--label",
                    "nightly",
                ])
                .expect("parse ch claim");
                assert!(claim.exclusive);
                assert_eq!(claim.priority, QueuePriority::Low);
                match claim.command {
                    Commands::Ch {
                        action:
                            ClearingHouseCmd::Claim {
                                device,
                                package,
                                ttl,
                                wait,
                                label,
                            },
                    } => {
                        assert_eq!(device.as_deref(), Some("emulator-5554"));
                        assert_eq!(package.as_deref(), Some("com.example.beta"));
                        assert_eq!(ttl, Some(240));
                        assert_eq!(wait, Some(45));
                        assert_eq!(label.as_deref(), Some("nightly"));
                    }
                    other => panic!("unexpected ch claim parse: {other:?}"),
                }

                assert!(Cli::try_parse_from(["papz-mobile", "ch", "status", "--ai"]).is_ok());
                assert!(Cli::try_parse_from(["papz-mobile", "ch", "queue", "--json"]).is_ok());
                assert!(
                    Cli::try_parse_from(["papz-mobile", "ch", "heartbeat", "lease_1", "--ttl", "180"])
                        .is_ok()
                );
                assert!(
                    Cli::try_parse_from(["papz-mobile", "ch", "release", "lease_1", "--force"])
                        .is_ok()
                );
                assert!(Cli::try_parse_from(["papz-mobile", "ch", "stop"]).is_ok());

                // 3b. Warm named tab CLI subcommands (`ch tab open|list|close`), `--tab`, and `test --parallel-tabs`.
                let tab_open = Cli::try_parse_from([
                    "papz-mobile",
                    "ch",
                    "tab",
                    "open",
                    "--name",
                    "work-1",
                    "--package",
                    "com.example.work",
                    "--size",
                    "720x1600",
                    "--dpi",
                    "320",
                    "--ttl",
                    "600",
                    "--launch",
                ])
                .expect("parse ch tab open");
                assert!(classify_cli_command(&tab_open.command).is_none());
                match tab_open.command {
                    Commands::Ch {
                        action:
                            ClearingHouseCmd::Tab {
                                action:
                                    ClearingHouseTabCmd::Open {
                                        name,
                                        package,
                                        size,
                                        dpi,
                                        ttl,
                                        launch,
                                        ..
                                    },
                            },
                    } => {
                        assert_eq!(name, "work-1");
                        assert_eq!(package, "com.example.work");
                        assert_eq!(size.as_deref(), Some("720x1600"));
                        assert_eq!(dpi, Some(320));
                        assert_eq!(ttl, Some(600));
                        assert!(launch);
                    }
                    other => panic!("unexpected ch tab open parse: {other:?}"),
                }

                assert!(Cli::try_parse_from(["papz-mobile", "ch", "tab", "list", "--ai"]).is_ok());
                assert!(
                    Cli::try_parse_from(["papz-mobile", "ch", "tab", "close", "work-1", "--json"])
                        .is_ok()
                );

                let with_tab = Cli::try_parse_from(["papz-mobile", "--tab", "work-1", "snap"])
                    .expect("parse global --tab");
                assert_eq!(with_tab.tab.as_deref(), Some("work-1"));

                let watch_with_tab =
                    Cli::try_parse_from(["papz-mobile", "--tab", "work-1", "watch"])
                        .expect("parse --tab with watch");
                assert_eq!(watch_with_tab.tab.as_deref(), Some("work-1"));
                assert!(matches!(watch_with_tab.command, Commands::Watch { .. }));

                // `--tab` conflicts with `--lease`.
                assert!(Cli::try_parse_from([
                    "papz-mobile",
                    "--tab",
                    "work-1",
                    "--lease",
                    "lease_1",
                    "snap"
                ])
                .is_err());

                // Multi-suite `test --parallel-tabs` parses cleanly and bypasses top-level ExclusiveDevice check-in.
                let parallel_test = Cli::try_parse_from([
                    "papz-mobile",
                    "test",
                    "suite_a.toml",
                    "suite_b.toml",
                    "--parallel-tabs",
                ])
                .expect("parse test --parallel-tabs");
                assert!(classify_cli_command(&parallel_test.command).is_none());
                match parallel_test.command {
                    Commands::Test {
                        file,
                        extra_files,
                        parallel_tabs,
                        ..
                    } => {
                        assert_eq!(file, PathBuf::from("suite_a.toml"));
                        assert_eq!(extra_files, vec![PathBuf::from("suite_b.toml")]);
                        assert!(parallel_tabs);
                    }
                    other => panic!("unexpected parallel test parse: {other:?}"),
                }

                // 4. Offline/meta commands and `watch` bypass broker check-in.
                for argv in [
                    &["papz-mobile", "doctor"][..],
                    &["papz-mobile", "devices"][..],
                    &["papz-mobile", "apk-audit", "app.apk"][..],
                    &["papz-mobile", "watch"][..],
                    &["papz-mobile", "ios", "devices"][..],
                    &["papz-mobile", "fleet", "locks"][..],
                    &["papz-mobile", "mcp"][..],
                ] {
                    let parsed = Cli::try_parse_from(argv).expect("parse bypassed cmd");
                    assert!(
                        classify_cli_command(&parsed.command).is_none(),
                        "{argv:?} must bypass transparent broker check-in"
                    );
                }

                // 5. Read-only and global-mutation commands classify accurately.
                let logs = Cli::try_parse_from(["papz-mobile", "logcat", "--package", "com.a"])
                    .expect("parse logcat");
                let (logs_op, logs_pkg) = classify_cli_command(&logs.command).expect("logcat");
                assert_eq!(
                    classify_operation(logs_op, logs_pkg.as_deref(), None, false),
                    SlotMode::ReadOnlyShared
                );

                let install =
                    Cli::try_parse_from(["papz-mobile", "install", "app.apk"]).expect("install");
                let (inst_op, inst_pkg) = classify_cli_command(&install.command).expect("install");
                assert_eq!(
                    classify_operation(inst_op, inst_pkg.as_deref(), None, false),
                    SlotMode::ExclusiveDevice
                );
            })
            .expect("spawn parser thread")
            .join()
            .expect("parser thread panicked");
    }

    #[tokio::test]
    async fn doctor_formats_layered_ios_diagnostics_and_memory_warning() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock runner for doctor formatting");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = json!({
                    "ok": true,
                    "service": "papz-ios-runner",
                    "version": "0.2.0",
                    "bundle_id": "com.apple.mobilesafari",
                    "os_version": "17.7.11",
                    "device_model": "iPad7,5",
                    "screen_width": 768,
                    "screen_height": 1024,
                    "scale_factor": 2.0,
                    "capabilities": ["snapshot", "tap", "type"]
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            }
        });

        let mut cfg = MobileConfig::default();
        cfg.ios.usbmuxd_addr = Some("127.0.0.1:1".to_string());
        cfg.ios.runner_addr = Some(addr.to_string());
        let sess = MobileSession::new(cfg, None).expect("session");
        let ios_report = sess.diagnose_ios().await;

        // 1. Human mode includes all 4 layers, iPad7,5 memory warning, and empty-device hints.
        let human = format_doctor_human(
            "127.0.0.1:5037",
            None,
            &ios_report,
            "defaults",
            false,
            &[],
        );
        assert!(human.contains("[1/4] usbmuxd:"));
        assert!(human.contains("[2/4] devices:"));
        assert!(human.contains("[3/4] transport:"));
        assert!(human.contains("[4/4] runner:"));
        assert!(human.contains("17.7.11"));
        assert!(human.contains("iPad7,5"));
        assert!(human.contains("WARNING:"));
        assert!(human.contains("PAPZ_USBMUXD_ADDR=127.0.0.1:27015"));

        // 2. AI mode includes structured #ios_doctor layers + warning + empty-device hint.
        let ai = format_doctor_ai("127.0.0.1:5037", None, &ios_report, false, &[]);
        assert!(ai.contains("@papz-mobile cmd=doctor"));
        assert!(ai.contains("#ios_doctor[4/4]"));
        assert!(ai.contains("1_usbmuxd\t"));
        assert!(ai.contains("2_devices\t"));
        assert!(ai.contains("3_transport\t"));
        assert!(ai.contains("4_runner\t"));
        assert!(ai.contains("iPad7,5"));
        assert!(ai.contains("> warning="));
        assert!(ai.contains("> hint="));

        // 3. JSON mode preserves legacy top-level keys and adds structured 4-layer `ios` object.
        let doc_json = build_doctor_json(
            "127.0.0.1:5037",
            None,
            &ios_report,
            "defaults",
            false,
            &[],
        );
        assert_eq!(doc_json["ios_usbmuxd"], "127.0.0.1:1");
        assert_eq!(doc_json["ios_usbmuxd_reachable"], false);
        assert_eq!(doc_json["ios"]["layer4_runner_health"]["ok"], true);
        assert_eq!(doc_json["ios"]["layer4_runner_health"]["os_version"], "17.7.11");
        assert_eq!(doc_json["ios"]["layer4_runner_health"]["product_type"], "iPad7,5");
        assert_eq!(doc_json["ios"]["layer4_runner_health"]["memory_constrained"], true);
        assert!(doc_json["empty_devices_hint"].as_str().unwrap().contains("--ios-runner"));

        server.abort();
    }

    #[tokio::test]
    async fn auto_virtual_display_skips_ios_targets() {
        assert!(!should_attempt_auto_virtual_display(Some(Platform::Ios)));
        assert!(should_attempt_auto_virtual_display(Some(Platform::Android)));
        assert!(should_attempt_auto_virtual_display(None));

        let mut cfg = MobileConfig::default();
        cfg.ios.runner_addr = Some("127.0.0.1:8468".to_string());
        let sess = MobileSession::new(cfg, None).expect("session");
        let resolved = resolve_broker_target(&sess, None).await;
        assert_eq!(
            resolved,
            Some(("ios-runner:127.0.0.1:8468".to_string(), Some(Platform::Ios)))
        );
    }

    #[test]
    fn cli_parses_ios_webviews_webkit_bridge_and_sign_check() {
        match parse_cli_on_large_stack(&["papz-mobile", "ios", "webviews", "--ai"]) {
            Commands::Ios {
                action: IosAction::Webviews { udid },
            } => assert_eq!(udid, None),
            other => panic!("unexpected ios webviews parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "webviews",
            "--udid",
            "UDID-WEB-1",
            "--json",
        ]) {
            Commands::Ios {
                action: IosAction::Webviews { udid },
            } => assert_eq!(udid.as_deref(), Some("UDID-WEB-1")),
            other => panic!("unexpected ios webviews --udid parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "ios", "webkit-bridge"]) {
            Commands::Ios {
                action: IosAction::WebkitBridge { udid, bind },
            } => {
                assert_eq!(udid, None);
                assert_eq!(bind, "127.0.0.1:9222");
            }
            other => panic!("unexpected ios webkit-bridge default parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "webkit-bridge",
            "--udid",
            "UDID-BR-1",
            "--bind",
            "127.0.0.1:9333",
            "--json",
        ]) {
            Commands::Ios {
                action: IosAction::WebkitBridge { udid, bind },
            } => {
                assert_eq!(udid.as_deref(), Some("UDID-BR-1"));
                assert_eq!(bind, "127.0.0.1:9333");
            }
            other => panic!("unexpected ios webkit-bridge custom parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&["papz-mobile", "ios", "sign-check"]) {
            Commands::Ios {
                action: IosAction::SignCheck { ipa, profile },
            } => {
                assert_eq!(ipa, None);
                assert_eq!(profile, None);
            }
            other => panic!("unexpected ios sign-check default parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "sign-check",
            "--ipa",
            "/tmp/Runner.ipa",
            "--json",
        ]) {
            Commands::Ios {
                action: IosAction::SignCheck { ipa, profile },
            } => {
                assert_eq!(ipa, Some(PathBuf::from("/tmp/Runner.ipa")));
                assert_eq!(profile, None);
            }
            other => panic!("unexpected ios sign-check --ipa parse: {other:?}"),
        }

        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "ios",
            "sign-check",
            "--profile",
            "/tmp/dev.mobileprovision",
            "--ai",
        ]) {
            Commands::Ios {
                action: IosAction::SignCheck { ipa, profile },
            } => {
                assert_eq!(ipa, None);
                assert_eq!(profile, Some(PathBuf::from("/tmp/dev.mobileprovision")));
            }
            other => panic!("unexpected ios sign-check --profile parse: {other:?}"),
        }

        // `--ipa` and `--profile` are mutually exclusive.
        let conflict = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                Cli::try_parse_from([
                    "papz-mobile",
                    "ios",
                    "sign-check",
                    "--ipa",
                    "a.ipa",
                    "--profile",
                    "b.mobileprovision",
                ])
                .is_err()
            })
            .expect("spawn conflict parse")
            .join()
            .expect("join conflict parse");
        assert!(conflict, "--ipa and --profile must conflict");
    }

    #[test]
    fn cli_parses_serve_farm_status_and_remote_global_flags() {
        match parse_cli_on_large_stack(&[
            "papz-mobile",
            "serve",
            "--bind",
            "127.0.0.1:8469",
            "--allow-cidr",
            "127.0.0.1/32",
            "--allow-cidr",
            "10.0.0.0/8",
            "--no-mdns",
            "--host-name",
            "lab-mac",
            "--lease-ttl",
            "180",
            "--require-lease",
            "--idle-sleep-secs",
            "240",
            "--ready-file",
            "/tmp/farm-ready.json",
        ]) {
            Commands::Serve {
                bind,
                allow_cidr,
                no_mdns,
                host_name,
                lease_ttl,
                require_lease,
                idle_sleep_secs,
                ready_file,
                ..
            } => {
                assert_eq!(bind.as_deref(), Some("127.0.0.1:8469"));
                assert_eq!(allow_cidr, vec!["127.0.0.1/32", "10.0.0.0/8"]);
                assert!(no_mdns);
                assert_eq!(host_name.as_deref(), Some("lab-mac"));
                assert_eq!(lease_ttl, Some(180));
                assert!(require_lease);
                assert_eq!(idle_sleep_secs, Some(240));
                assert_eq!(ready_file, Some(PathBuf::from("/tmp/farm-ready.json")));
            }
            other => panic!("unexpected serve parse: {other:?}"),
        }

        let parsed = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                Cli::try_parse_from([
                    "papz-mobile",
                    "--remote",
                    "tls://10.0.0.5:8469",
                    "--remote-token",
                    "tok-123",
                    "--remote-pin",
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "farm",
                    "status",
                    "--json",
                ])
                .expect("parse farm status")
            })
            .expect("spawn parse thread")
            .join()
            .expect("join parse thread");
        assert_eq!(parsed.remote.as_deref(), Some("tls://10.0.0.5:8469"));
        assert_eq!(parsed.remote_token.as_deref(), Some("tok-123"));
        assert!(parsed.remote_pin.is_some());
        assert!(matches!(
            parsed.command,
            Commands::Farm {
                action: FarmAction::Status
            }
        ));
    }
}
