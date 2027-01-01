//! `papz-mobile` — Native Rust mobile automation MCP server & three-mode QA CLI
//! (Human / `--json` / `--ai` per `AGENT_CLI_OUTPUT_STANDARD`).

#![forbid(unsafe_code)]

mod mcp;
mod session;
mod suite;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use mcp::{run_stdio_server, McpCapabilities, McpMode};
use papz_mobile_adb::{
    audit_artifact, ApkAuditReport, ArtifactKind, AuditSeverity, AudioUsage, DetailedCrashEntry,
};
use papz_mobile_core::{
    default_fleet_lock_dir, default_lease_store_path, default_local_approver_key_path,
    list_active_locks, now_unix_secs, parse_duration_secs, reap_stale_locks, redact_secrets,
    scrub_untrusted_text, AdminCommandClaims, CidrSet, CropRegion, LeaseScope, LocalApproverKey,
    MobileConfig, Platform, SessionLeaseStore, SwipeDirection, VideoStreamConfig,
    DEFAULT_LOCK_TTL_SECS,
};
use papz_mobile_emu::EmulatorSensor;
use papz_mobile_ios::{
    discover_ios_devices, simctl as ios_simctl, DdiTrain, IosTarget, IosVoiceSttRequest,
    IosVoiceTtsRequest, PrivacyAction, SimAppearance,
};
use papz_mobile_media::{
    inspect_lmirec, run_watch_server_with_config, start_watch_server, Pmv1Packet, WatchOptions,
    WatchServerConfig, WatchVideoMode,
};
use papz_mobile_proto::{
    default_paired_store_path, discover_devices, fetch_companion_status,
    pair_approver_with_companion, pair_with_companion, request_and_wait_lease,
    request_companion_lease, run_pair_host_server, send_signed_admin_command, DiscoverOptions,
    LeaseRequestParams, PairHostOptions, PairedDeviceStore, COMPANION_DEFAULT_PORT,
};
use papz_mobile_ui::{format_snapshot, UiSelector};
use serde_json::json;
use session::{
    inspect_ios_ddi_status, inspect_ios_device_info, parse_ios_runner_client,
    parse_virtual_display_spec, run_fleet_suites, save_output_bytes, AudioCaptureRequest,
    AudioRouteKind, DeviceSimulateAction, FleetRunMode, FleetRunOptions, MobileSession,
    VoiceSpeakRequest,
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

    /// Target device serial (USB serial, Wireless IP:port, or emulator-5554)
    #[arg(long, short = 's', global = true)]
    serial: Option<String>,

    /// Target an existing Android display ID (e.g. a virtual display ID created via `vdisplay create`)
    #[arg(long, global = true)]
    display_id: Option<u32>,

    /// Provision an ephemeral focus-isolated virtual display (WxH@DPI or WxH) for this command and destroy it on exit
    #[arg(long, global = true, env = "PAPZ_VIRTUAL_DISPLAY")]
    virtual_display: Option<String>,

    /// Enforce read-only inspection mode (blocks all taps, typing, installs, and launches)
    #[arg(long, global = true)]
    read_only: bool,

    /// Require a cryptographically signed Approver Session Lease before mutating actions
    #[arg(long, global = true)]
    require_lease: bool,

    /// Require biometric/device-credential strength on Session Leases (rejects dev_unlocked)
    #[arg(long, global = true)]
    require_biometric_lease: bool,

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
    /// Verify ADB daemon connectivity, active config, and attached dev devices
    Doctor,
    /// List connected Android (USB, Wireless ADB, Emulator) and iOS (Simulator, USB) devices
    Devices,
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
    },
    /// Run a declarative TOML v1.1 / v2 AI test suite file
    Test {
        /// Path to a TOML test suite file
        file: PathBuf,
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
    },
    /// Swipe by direction (up|down|left|right)
    Swipe {
        direction: String,
        #[arg(long, default_value_t = 300)]
        duration_ms: u32,
    },
    /// Send a hardware/navigation key (back, home, recents, enter, del, power)
    Key { key: String },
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
    /// List debuggable Android WebView / Chrome DevTools sockets for papz CDP handoff
    Webviews,
    /// Forward an Android WebView DevTools socket to a local TCP port for papz CDP inspection
    WebviewForward {
        #[arg(long)]
        socket: Option<String>,
        #[arg(long, default_value_t = 0)]
        local_port: u16,
    },
    /// Inspect a running Flutter app's live Widget tree via Dart VM Service
    FlutterTree {
        #[arg(long)]
        ws_uri: Option<String>,
        #[arg(long, default_value_t = 16)]
        max_depth: u16,
        #[arg(long, default_value_t = 150)]
        max_nodes: usize,
    },
    /// Trigger Flutter Hot Reload (or --restart reassemble) via Dart VM Service
    FlutterReload {
        #[arg(long)]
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
        /// Video transport mode: `auto` (H.264 with WebP fallback), `h264`, or `webp`
        #[arg(long, default_value = "auto")]
        stream: String,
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
    /// Print active configuration as redacted TOML
    DumpConfig,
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

#[tokio::main]
async fn main() {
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

    if let Commands::DumpConfig = cli.command {
        println!("{}", loaded.config.dump_redacted_toml());
        return Ok(());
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
        return srv_res;
    }

    let mut sess = MobileSession::new(loaded.config, cli.serial)?;
    if let Some(did) = cli.display_id {
        sess.set_active_display(Some(did));
    }

    let skip_ephemeral_vd = matches!(
        cli.command,
        Commands::ReplayInfo { .. }
            | Commands::PairedDevices { .. }
            | Commands::Leases { .. }
            | Commands::PairHost { .. }
            | Commands::Vdisplay { .. }
            | Commands::Ios { .. }
            | Commands::Fleet { .. }
            | Commands::Voice {
                action: VoiceAction::Providers
            }
    );
    let ephemeral_vd = if !skip_ephemeral_vd {
        if let Some(spec_str) = cli.virtual_display.as_deref() {
            let spec = parse_virtual_display_spec(spec_str)?;
            Some(sess.create_virtual_display(None, &spec, true).await?)
        } else {
            None
        }
    } else {
        None
    };

    let cmd_res = run_cli_command(&mut sess, cli.command, mode, loaded.source_path.as_ref()).await;
    if let Some(vd_id) = ephemeral_vd {
        let _ = sess.destroy_virtual_display(None, vd_id).await;
    }
    cmd_res
}

async fn run_cli_command(
    sess: &mut MobileSession,
    command: Commands,
    mode: OutputMode,
    config_source_path: Option<&PathBuf>,
) -> Result<()> {
    match command {
        Commands::Doctor => {
            let ver = sess.adb.server_version().await.ok();
            let devices = sess.list_all_devices().await.unwrap_or_default();
            let online = devices
                .iter()
                .filter(|d| d.state == papz_mobile_core::DeviceState::Online)
                .count();
            let cfg_src = config_source_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "defaults".to_string());
            match mode {
                OutputMode::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "adb_addr": sess.adb.addr(),
                        "adb_protocol_version": ver,
                        "config_source": cfg_src,
                        "read_only": sess.policy.read_only,
                        "devices_total": devices.len(),
                        "devices_online": online,
                        "devices": devices
                    }))?
                ),
                OutputMode::Ai => {
                    println!(
                        "@papz-mobile cmd=doctor ver={} adb={} adb_proto={} devices={} online={} ro={}",
                        env!("CARGO_PKG_VERSION"),
                        sess.adb.addr(),
                        ver.map(|v| v.to_string()).unwrap_or_else(|| "down".to_string()),
                        devices.len(),
                        online,
                        sess.policy.read_only
                    );
                    println!("#devices[{}/{}]\tserial\tplatform\ttransport\tstate\tmodel", devices.len(), devices.len());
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
                }
                OutputMode::Human => {
                    println!("papz-mobile v{}", env!("CARGO_PKG_VERSION"));
                    println!("  config: {}", cfg_src);
                    println!(
                        "  adb:    {} (protocol: {})",
                        sess.adb.addr(),
                        ver.map(|v| v.to_string())
                            .unwrap_or_else(|| "unreachable".to_string())
                    );
                    println!("  policy: read_only={}", sess.policy.read_only);
                    println!("  devices: {} total ({} online)", devices.len(), online);
                    for d in &devices {
                        println!(
                            "    - {} [{} / {} / {}] model={}",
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
                OutputMode::Json => println!("{}", serde_json::to_string_pretty(&devices)?),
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
                }
                OutputMode::Human => {
                    if devices.is_empty() {
                        println!("No connected Android or iOS devices.");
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
        Commands::Snap { all, max_chars } => {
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
        } => {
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
                    anyhow::anyhow!("tap requires a target ref, (x, y) coordinates, or --test-tag")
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
                json!({ "target": target_label, "x": tx, "y": ty }),
            )?;
        }
        Commands::Type {
            text,
            ref_id,
            test_tag,
            clear,
            submit,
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
            continue_on_error,
            trace_out,
            record_video,
            record_bitrate,
            record_size,
        } => {
            let loaded_suite = suite::load_toml_suite(&file)?;
            if let Some(video_out) = &record_video {
                session::resolve_confined_output_path(video_out)?;
                sess.start_video_recording(None, 180, record_bitrate, record_size.as_deref())
                    .await?;
            }
            let run_res = suite::run_test_suite_with_base_dir(
                sess,
                &loaded_suite,
                file.parent(),
                Some(&file),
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
        Commands::Swipe {
            direction,
            duration_ms,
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
        Commands::Key { key } => {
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
        Commands::Webviews => {
            let sockets = sess.list_webview_sockets(None).await?;
            match mode {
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
            }
        }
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
        Commands::Vdisplay { action } => match action {
            VdisplayAction::Create { spec, name } => {
                let mut parsed = parse_virtual_display_spec(&spec)?;
                if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
                    parsed.name = n;
                }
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
                            "name": parsed.name
                        }))?
                    ),
                    OutputMode::Ai => println!(
                        "@papz-mobile cmd=vdisplay-create ok=true id={} w={} h={} dpi={} name={}",
                        id,
                        parsed.width,
                        parsed.height,
                        parsed.density_dpi,
                        sanitize_field(&parsed.name)
                    ),
                    OutputMode::Human => println!(
                        "Created virtual display id={} ({}x{}@{} dpi, name={})",
                        id, parsed.width, parsed.height, parsed.density_dpi, parsed.name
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
        } => {
            let (video_mode, prefer_h264) = match stream.trim().to_ascii_lowercase().as_str() {
                "auto" => (WatchVideoMode::Auto, true),
                "h264" => (WatchVideoMode::H264Preferred, true),
                "webp" => (WatchVideoMode::WebPOnly, false),
                other => bail!("invalid --stream '{other}' (expected auto, h264, or webp)"),
            };
            let dev = sess.active_device(None).await?;
            let opts = WatchOptions {
                bind_addr: bind,
                fps,
                max_dimension,
                quality,
                read_only: sess.policy.read_only,
                token,
                record_lmirec: record,
            };
            let config = WatchServerConfig {
                options: opts,
                prefer_h264,
                video_mode,
                ..WatchServerConfig::default()
            };

            if video_mode == WatchVideoMode::WebPOnly {
                run_watch_server_with_config(dev, config).await?;
            } else {
                let (handle, server_task) = start_watch_server(dev.clone(), config).await?;
                let h264_fps = if fps >= 10.0 {
                    (fps.round() as u32).clamp(10, 60)
                } else {
                    30
                };
                let stream_cfg = VideoStreamConfig {
                    display_id: sess.active_display_id(),
                    max_width: max_dimension.clamp(240, 1920),
                    max_fps: h264_fps,
                    bit_rate_bps: 4_000_000,
                };

                let mut video_started = false;
                let mut pump_stop_tx: Option<watch::Sender<bool>> = None;
                let mut pump_task: Option<tokio::task::JoinHandle<()>> = None;

                match dev.start_video_stream(&stream_cfg).await {
                    Ok(()) => {
                        video_started = true;
                        match dev.connect_video_stream().await {
                            Ok(mut vid_stream) => {
                                let (stop_tx, mut stop_rx) = watch::channel(false);
                                let pump_handle = handle.clone();
                                let task = tokio::spawn(async move {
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
                                                        pump_handle.push_video_packet(p).await;
                                                    }
                                                    Err(_) => break,
                                                }
                                            }
                                        }
                                    }
                                });
                                pump_stop_tx = Some(stop_tx);
                                pump_task = Some(task);
                            }
                            Err(e) => {
                                let _ = dev.stop_video_stream().await;
                                video_started = false;
                                if video_mode == WatchVideoMode::H264Preferred {
                                    handle.shutdown();
                                    let _ = server_task.await;
                                    bail!("failed to connect hardware H.264 stream: {e}");
                                }
                                eprintln!(
                                    "[papz-mobile] H.264 video stream connect failed ({e}); falling back to WebP watch mode"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        if video_mode == WatchVideoMode::H264Preferred {
                            handle.shutdown();
                            let _ = server_task.await;
                            bail!("failed to start hardware H.264 stream: {e}");
                        }
                        eprintln!(
                            "[papz-mobile] H.264 video stream unavailable ({e}); falling back to WebP watch mode"
                        );
                    }
                }

                let server_res = server_task.await;
                if let Some(tx) = pump_stop_tx {
                    let _ = tx.send(true);
                }
                if video_started {
                    let _ = dev.stop_video_stream().await;
                }
                if let Some(task) = pump_task {
                    let _ = tokio::time::timeout(std::time::Duration::from_millis(1500), task).await;
                }
                match server_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e.into()),
                    Err(e) => bail!("watch server task panicked: {e}"),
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
            let known_ips: Vec<String> = paired_records
                .iter()
                .filter(|d| !d.last_ip.is_empty())
                .map(|d| d.last_ip.clone())
                .collect();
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
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            ep.ip,
                            ep.port,
                            ep.source.as_str(),
                            sanitize_field(&ep.device_name),
                            ep.adb_connect_port
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "-".to_string())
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
                        let adb_hint = ep
                            .adb_connect_port
                            .map(|p| format!(" [adb:{p}]"))
                            .unwrap_or_default();
                        println!(
                            "  {}:{}  [{}]  {}{}",
                            ep.ip,
                            ep.port,
                            ep.source.as_str(),
                            ep.device_name,
                            adb_hint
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
                    known_ips: store
                        .list()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|d| d.last_ip)
                        .collect(),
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
                            println!(
                                "{}\t{}\ttrue\t{}\t{}\tok",
                                st["device_id"].as_str().unwrap_or("-"),
                                sanitize_field(st["device_name"].as_str().unwrap_or("-")),
                                st["paused"].as_bool().unwrap_or(false),
                                st["adb_connect_port"]
                                    .as_u64()
                                    .map(|p| p.to_string())
                                    .unwrap_or_else(|| "-".to_string())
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
                            println!(
                                "  {} ({})  ip={}  paused={}  adb_port={:?}",
                                st["device_name"].as_str().unwrap_or("-"),
                                st["device_id"].as_str().unwrap_or("-"),
                                st["wifi_ip"].as_str().unwrap_or("-"),
                                st["paused"].as_bool().unwrap_or(false),
                                st["adb_connect_port"].as_u64()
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
            run_ios_command(sess, action, mode).await?;
        }
        Commands::Fleet { action } => {
            run_fleet_command(sess, action, mode).await?;
        }
        Commands::Mcp { .. } | Commands::DumpConfig | Commands::ServeApk { .. } => unreachable!(),
    }

    Ok(())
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
                        "#ios_devices[{}/{}]\tudid\tkind\tstate\tmodel\tos\tddi_train",
                        devs.len(),
                        devs.len()
                    );
                    for d in &devs {
                        let kind = match d.target {
                            IosTarget::Simulator { .. } => "simulator",
                            IosTarget::PhysicalUsb { .. } => "usb",
                        };
                        let train = d
                            .ddi_train
                            .map(ddi_train_label)
                            .unwrap_or("-");
                        println!(
                            "{}\t{}\t{}\t{}\t{}\t{}",
                            sanitize_field(&d.info.serial),
                            kind,
                            d.info.state,
                            sanitize_field(d.info.model.as_deref().unwrap_or("-")),
                            sanitize_field(d.os_version.as_deref().unwrap_or("-")),
                            train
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
                            };
                            let train = d.ddi_train.map(ddi_train_label).unwrap_or("-");
                            println!(
                                "{:<38} platform=ios kind={:<9} {:<8} {:<20} os={:<6} ddi={}",
                                d.info.serial,
                                kind,
                                d.info.state,
                                d.info.model.as_deref().unwrap_or("-"),
                                d.os_version.as_deref().unwrap_or("-"),
                                train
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
            let report = inspect_ios_device_info(&udid).await?;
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
                    println!(
                        "@papz-mobile cmd=ios-info udid={} kind={} name={} model={} os={} ddi_train={}",
                        sanitize_field(&report.udid),
                        report.kind,
                        sanitize_field(name),
                        sanitize_field(model),
                        sanitize_field(report.os_version.as_deref().unwrap_or("-")),
                        train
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
                ..
            } => {
                assert!(target.is_none());
                assert!(y.is_none());
                assert_eq!(test_tag.as_deref(), Some("login_submit"));
            }
            other => panic!("unexpected tap --test-tag parse: {other:?}"),
        }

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
}
