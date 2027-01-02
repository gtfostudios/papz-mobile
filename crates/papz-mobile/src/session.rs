//! Stateful mobile automation session shared by both the MCP server and the QA CLI.
//!
//! Manages device selection, exclusive RAII `flock` leases, PolicyGuard checks, previous
//! `UiSnapshot` state (for `diff: true` and `tap(ref_id)`), and `dHash` settle waits.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use papz_mobile_adb::{
    AdbClient, AndroidDevice, AudioCapturePreset, AudioUsage, DetailedCrashEntry,
    DeviceNotification, HelperEvent, NativeSttInfo, NativeTtsCatalog, VirtualDisplayInfo,
};
use papz_mobile_core::{
    assign_broadcast, assign_shards_round_robin, atomic_write_file, default_fleet_lock_dir,
    default_lease_store_path, default_local_approver_key_path, ensure_confined_output_path,
    is_pid_alive, now_unix_secs, redact_secrets, scrub_untrusted_text, slugify,
    try_acquire_device_lock, CidrSet, CoordScaleHint, CoordUnit, CropRegion, DeviceDetails,
    DeviceDriver, DeviceFleetLock, DeviceInfo, DeviceInventory, DeviceLease, DeviceOrientation,
    DeviceState, FleetDeviceOutcome, FleetDeviceTarget, FleetRunReport, FleetShardAssignment,
    GfxStats, InventoryDevice, LaunchState, LeaseScope, LocalApproverKey, MemInfoMetrics,
    MobileConfig, MobileKey, Platform, PolicyGuard, RecordingState, Rect, SessionLeaseStore,
    StartupMetrics, SwipeDirection, SystemHealth, SystemStateExt, TelemetryExt, TelemetrySummary,
    Transport, TrustedApprover, UiNode, UiSnapshot, VideoStreamConfig, VirtualDisplaySpec,
    DEFAULT_LOCK_TTL_SECS,
};
use papz_mobile_emu::{v4l2_camera_hint, EmulatorClient, EmulatorSensor};
use papz_mobile_flutter::{
    connect_via_adb, discover_vm_service_from_logs, format_widget_tree, parse_vm_service_uri,
    FlutterVmClient, FlutterVmSummary, FlutterWidgetNode, HotReloadReport, DEFAULT_RPC_TIMEOUT,
};
use papz_mobile_ios::{
    build_signing_guidance, detect_ddi_train, detect_signing_tools, discover_ios_devices,
    extract_mobileprovision_from_ipa_file,
    host::{
        host_stack_enabled,
        installer::{list_installed_apps, AppFilter},
        parse_usbmuxd_target, HostProviderConfig,
    },
    inspect_local_ddi_cache, is_memory_constrained_product, list_webinspector_targets_usb,
    negotiate_ios_capabilities, parse_ios_ax_tree_json, parse_mobileprovision_expiry,
    parse_mobileprovision_expiry_at, product_type_default_scale, scale_rect_pt_to_px,
    simctl as ios_simctl,
    start_tcp_port_forward, usbmux as ios_usbmux, DdiCacheStatus, DdiTrain, IosCapabilities,
    IosDevice, IosDeviceDetails, IosDisplayBackend, IosError, IosInputBackend, IosOptimizedShot,
    IosSigningGuidance,
    IosSigningToolStatus, IosSimulator, IosTarget, IosVoiceSttBackend, LockdownClient,
    NativeUiStyle, OsTraceFilter, PapzIosRunnerClient, PrivacyAction, ProvisioningHealth,
    ProvisioningProfileInfo, RunnerHealth, SimAppearance, UsbmuxEndpoint, UsbmuxTcpForwardHandle,
    WebInspectorTarget, DDI_TRAIN_IOS17_18_BUILD, DDI_TRAIN_IOS26_PLUS_BUILD, DEFAULT_RUNNER_PORT,
    LOCKDOWN_PORT, PAPZ_IOS_DDI_DIR_ENV, USBMUXD_ADDR_ENV, WEBINSPECTOR_ENABLE_HINT,
};
use papz_mobile_media::watch::{
    default_takeover_state_path, read_takeover_state, request_takeover_file, resolve_takeover_file,
    TakeoverState,
};
use papz_mobile_media::{
    analyze_audio, decode_wav, discover_voice_providers, encode_wav, generate_sine_tone,
    interpolate_route, le_bytes_to_pcm_i16, mix_white_noise_snr_db, mux_h264_mp4,
    mux_h264_mp4_to_file, pad_silence, parse_route_file, pcm_i16_to_le_bytes, resample_mono,
    synthesize_speech, to_mono, transcribe_audio, write_papztrace, AudioVerificationReport,
    GeoFix, GopRingBuffer, PapzTraceBundle, Pcm16Buffer, Pma1Header, Pmv1Packet, VoiceProviderInfo,
    VoiceTranscript,
};
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use papz_mobile_proto::{
    default_paired_store_path, fetch_companion_status, FarmEndpoint, PairedDeviceRecord,
    PairedDeviceStore, RemoteDevice, RemoteFarmClient,
};
use papz_mobile_ui::{
    annotate_set_of_mark_for_snapshot, audit_mobile_ui_with_options, build_contact_sheet,
    build_observation_bundle, compare_and_build_diff_strip, compare_visual_regression,
    compute_coord_scale_hint, compute_dhash, crop_and_prepare_screenshot, crop_png_bytes,
    dhash_distance, encode_for_agent, find_by_selector, format_best_delta, format_snapshot,
    format_snapshot_diff, parse_android_ui_xml, render_qa_html_report, wrap_preencoded_webp,
    AnnotatedScreen, AuditOptions, CompactDelta, ContactTile, EncodedImage, MobileAuditReport,
    ObservationBundle, ObservationPreset, ParseUiOptions, QaCaseReport, QaCaseStatus,
    QaHtmlReportData, QaTelemetryMetrics, UiSelector,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Default tab name representing physical Display 0 when no named tab is selected.
pub const DEFAULT_TAB_NAME: &str = "main";

fn normalize_tab_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        DEFAULT_TAB_NAME
    } else {
        trimmed
    }
}

/// Per-display / per-tab state isolated within a [`MobileSession`].
///
/// Switching active tabs preserves each tab's bound `display_id`, cached UI snapshot
/// (for `diff: true` and `tap(ref_id)`), smart-diff virtual-display WebP frame cache,
/// and accessibility event cursor without cross-tab interference.
#[derive(Debug, Clone, Default)]
pub struct TabState {
    pub active_display_id: Option<u32>,
    pub last_snapshot: Option<UiSnapshot>,
    pub last_vd_frame_seq: u64,
    pub last_vd_webp: Option<EncodedImage>,
    pub last_vd_webp_key: Option<(u32, u32, u8)>,
    pub last_preset_seq: u64,
    pub last_ios_shot_hash: Option<String>,
    pub last_ios_shot_img: Option<EncodedImage>,
    pub last_ios_shot_key: Option<(u32, u8, String)>,
    pub last_ios_preset_hash: Option<String>,
    pub last_event_seq: u64,
}

impl TabState {
    pub fn invalidate_vd_frame_cache(&mut self) {
        self.last_vd_frame_seq = 0;
        self.last_vd_webp = None;
        self.last_vd_webp_key = None;
        self.last_preset_seq = 0;
        self.last_ios_shot_hash = None;
        self.last_ios_shot_img = None;
        self.last_ios_shot_key = None;
        self.last_ios_preset_hash = None;
    }

    pub fn clear_cached_state(&mut self) {
        self.last_snapshot = None;
        self.last_event_seq = 0;
        self.invalidate_vd_frame_cache();
    }
}

/// Active resolved mobile backend for cross-platform `MobileSession` dispatch.
#[derive(Debug, Clone)]
pub enum ActiveDriver {
    Android(AndroidDevice),
    Ios(IosDevice),
    Remote(RemoteDevice),
}

impl ActiveDriver {
    #[must_use]
    pub fn serial(&self) -> &str {
        match self {
            Self::Android(dev) => dev.serial(),
            Self::Ios(dev) => dev.serial(),
            Self::Remote(rem) => rem.serial(),
        }
    }

    #[must_use]
    pub fn platform(&self) -> Platform {
        match self {
            Self::Android(_) => Platform::Android,
            Self::Ios(_) => Platform::Ios,
            Self::Remote(rem) => rem.platform(),
        }
    }
}

pub struct MobileSession {
    pub config: MobileConfig,
    pub policy: PolicyGuard,
    pub adb: AdbClient,
    active_serial: Option<String>,
    active_ios: Option<IosDevice>,
    /// True once [`Self::select_device`] has resolved `active_serial` (and `active_ios` /
    /// `active_remote`), preventing broker-managed sessions from skipping initial resolution on an
    /// explicit `-s <serial>` hint while still avoiding redundant re-selection afterward.
    device_resolved: bool,
    ios_runner_override: Option<String>,
    ios_auto_start_runner: bool,
    ios_auto_start_attempted: HashSet<String>,
    ios_runner_verified: HashSet<String>,
    active_lease: Option<DeviceLease>,
    broker_managed: bool,
    remote_farm: Option<FarmEndpoint>,
    remote_client: Option<Arc<RemoteFarmClient>>,
    active_remote: Option<RemoteDevice>,
    last_density_dpi: Option<u32>,
    auto_wake: bool,
    last_awake_check: HashMap<String, Instant>,
    tabs: HashMap<String, TabState>,
    active_tab: String,
    /// Last captured upright RGBA frame `(w, h, rgba)` for `dirty_crop` / `dual` smart-diff.
    last_observation_frame: Option<(u32, u32, Vec<u8>)>,
}

impl MobileSession {
    pub fn new(config: MobileConfig, preferred_serial: Option<String>) -> Result<Self> {
        let policy = PolicyGuard::new(&config.policy, &config.network)
            .context("invalid security/network policy")?;
        let adb = AdbClient::from_config(&config.adb);
        let ios_runner_override = config.ios.runner_addr.clone();
        let auto_wake = config.adb.auto_wake;
        let mut tabs = HashMap::new();
        tabs.insert(DEFAULT_TAB_NAME.to_string(), TabState::default());
        Ok(Self {
            config,
            policy,
            adb,
            active_serial: preferred_serial,
            active_ios: None,
            device_resolved: false,
            ios_runner_override,
            ios_auto_start_runner: ios_auto_start_env_enabled(),
            ios_auto_start_attempted: HashSet::new(),
            ios_runner_verified: HashSet::new(),
            active_lease: None,
            broker_managed: false,
            remote_farm: None,
            remote_client: None,
            active_remote: None,
            last_density_dpi: None,
            auto_wake,
            last_awake_check: HashMap::new(),
            tabs,
            active_tab: DEFAULT_TAB_NAME.to_string(),
            last_observation_frame: None,
        })
    }

    /// Enables or disables automatic waking of sleeping Android displays before visual/interactive
    /// operations (`--no-auto-wake` / `PAPZ_MOBILE_NO_AUTO_WAKE` / `[adb].auto_wake`).
    pub fn set_auto_wake(&mut self, enabled: bool) {
        self.auto_wake = enabled;
    }

    /// Loads the optional local TOML device inventory (`[inventory].path` / `PAPZ_MOBILE_INVENTORY`
    /// / `~/.config/papz-mobile/devices.toml`) for alias resolution and discovery seeding.
    #[must_use]
    pub fn load_inventory(&self) -> DeviceInventory {
        DeviceInventory::load(self.config.inventory.path.as_deref())
    }

    /// Returns deduplicated known LAN IPs seeded from paired Companion devices and local inventory.
    #[must_use]
    pub fn seed_known_ips(&self) -> Vec<String> {
        let mut set = std::collections::BTreeSet::new();
        let store = PairedDeviceStore::open(default_paired_store_path());
        if let Ok(records) = store.list() {
            for rec in records {
                let ip = rec.last_ip.trim();
                if !ip.is_empty() {
                    set.insert(ip.to_string());
                }
            }
        }
        for ip in self.load_inventory().known_ips() {
            set.insert(ip);
        }
        set.into_iter().collect()
    }

    /// Ensures the physical Android display is awake before visual or interactive commands.
    ///
    /// Skips when `auto_wake` is disabled, when targeting a headless virtual display (`display_id > 0`),
    /// or when the same device was confirmed awake within the last 10 seconds.
    pub async fn ensure_android_screen_awake(&mut self, dev: &AndroidDevice) {
        if !self.auto_wake || self.active_display_id().is_some() {
            return;
        }
        let now = Instant::now();
        if let Some(&checked_at) = self.last_awake_check.get(dev.serial()) {
            if now.duration_since(checked_at) < Duration::from_secs(10) {
                return;
            }
        }
        let _ = dev.ensure_screen_awake().await;
        self.last_awake_check
            .insert(dev.serial().to_string(), Instant::now());
    }

    /// Configures or clears a remote LAN Device Farm endpoint (`--remote` / `[farm].remote_url`).
    pub fn set_remote_farm(&mut self, endpoint: Option<FarmEndpoint>) {
        if self.remote_farm != endpoint {
            self.remote_client = None;
            self.active_remote = None;
            self.active_ios = None;
            self.device_resolved = false;
        }
        self.remote_farm = endpoint;
    }

    /// Returns `true` when this session targets a remote LAN Device Farm host.
    #[must_use]
    pub fn is_remote_farm(&self) -> bool {
        self.remote_farm.is_some()
    }

    /// Releases any held exclusive remote LAN Device Farm lease cleanly on exit.
    pub async fn release_remote_lease(&mut self) {
        if let Some(rem) = self.active_remote.take() {
            let _ = rem.release_lease().await;
            self.device_resolved = false;
        }
    }

    async fn ensure_remote_client(&mut self) -> Result<Arc<RemoteFarmClient>> {
        if let Some(ref client) = self.remote_client {
            return Ok(Arc::clone(client));
        }
        let ep = self
            .remote_farm
            .as_ref()
            .ok_or_else(|| anyhow!("no remote LAN Device Farm endpoint configured"))?;
        let client_name = std::env::var("PAPZ_MOBILE_AGENT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("papz-cli-{}", std::process::id()));
        let client = Arc::new(
            RemoteFarmClient::connect(ep, &client_name)
                .await
                .with_context(|| {
                    format!("failed to connect to remote LAN Device Farm at {}", ep.addr)
                })?,
        );
        self.remote_client = Some(Arc::clone(&client));
        Ok(client)
    }

    /// Enables or disables transparent background `PapzIosRunner` auto-start for physical USB iOS
    /// devices (defaults to `PAPZ_MOBILE_IOS_AUTO_START != "0"`).
    #[allow(dead_code)]
    pub fn set_ios_auto_start_runner(&mut self, enabled: bool) {
        self.ios_auto_start_runner = enabled;
    }

    /// Returns whether transparent `PapzIosRunner` auto-start is currently enabled on this session.
    #[must_use]
    pub fn ios_auto_start_enabled(&self) -> bool {
        self.ios_auto_start_runner && ios_auto_start_env_enabled()
    }

    /// Configures an explicit `PapzIosRunner` endpoint (e.g., `127.0.0.1:8468`, `<desktop-ip>:8468`,
    /// or `usb:<device_id>[:<port>]`) so commands can target a forwarded or local iOS runner directly.
    pub fn set_ios_runner_override(&mut self, addr: Option<String>) {
        let next = addr.and_then(|s| {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        if next != self.ios_runner_override {
            self.active_ios = None;
            self.device_resolved = false;
        }
        self.ios_runner_override = next;
    }

    /// Returns the active explicit `PapzIosRunner` override, if any.
    #[must_use]
    pub fn ios_runner_override(&self) -> Option<&str> {
        self.ios_runner_override.as_deref()
    }

    /// Returns the name of the currently active tab (defaults to `"main"`).
    #[allow(dead_code)]
    #[must_use]
    pub fn active_tab(&self) -> &str {
        &self.active_tab
    }

    /// Returns a reference to the active tab's isolated display/snapshot/cache state.
    #[must_use]
    pub fn active_tab_state(&self) -> &TabState {
        self.tabs
            .get(&self.active_tab)
            .expect("active_tab invariant: active tab always exists in tabs map")
    }

    /// Returns a mutable reference to the active tab's isolated state.
    pub fn active_tab_state_mut(&mut self) -> &mut TabState {
        let key = self.active_tab.clone();
        self.tabs.entry(key).or_default()
    }

    /// Returns an immutable reference to a named tab's state, if present.
    #[allow(dead_code)]
    #[must_use]
    pub fn tab_state(&self, name: &str) -> Option<&TabState> {
        let normalized = normalize_tab_name(name);
        self.tabs.get(normalized)
    }

    /// Switches the active tab to `name`, creating a fresh [`TabState`] if it does not exist yet.
    ///
    /// Existing tabs retain their `active_display_id`, `last_snapshot`, WebP cache, and event cursor.
    pub fn select_tab(&mut self, name: &str) -> &mut TabState {
        let normalized = normalize_tab_name(name).to_string();
        self.tabs.entry(normalized.clone()).or_default();
        self.active_tab = normalized;
        self.active_tab_state_mut()
    }

    /// Removes a named tab (the default `"main"` tab is preserved and cannot be deleted).
    ///
    /// If the removed tab was active, switches back to `"main"`.
    pub fn remove_tab(&mut self, name: &str) -> Option<TabState> {
        let normalized = normalize_tab_name(name);
        if normalized == DEFAULT_TAB_NAME {
            return None;
        }
        let removed = self.tabs.remove(normalized);
        if self.active_tab == normalized {
            self.active_tab = DEFAULT_TAB_NAME.to_string();
            self.tabs
                .entry(DEFAULT_TAB_NAME.to_string())
                .or_default();
        }
        removed
    }

    /// Returns a sorted list of all tab names currently tracked in this session.
    #[allow(dead_code)]
    #[must_use]
    pub fn tab_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tabs.keys().cloned().collect();
        names.sort();
        names
    }

    /// Merges updated [`TabState`] back into `name` (used after forked concurrent tab execution).
    pub fn merge_tab_state(&mut self, name: &str, state: TabState) {
        let normalized = normalize_tab_name(name).to_string();
        self.tabs.insert(normalized, state);
    }

    /// Returns the currently selected device serial, if any.
    #[must_use]
    pub fn active_serial(&self) -> Option<&str> {
        self.active_serial.as_deref()
    }

    /// Sets the target device serial hint (used when binding a warm Clearing House tab).
    pub fn set_preferred_serial(&mut self, serial: String) {
        if self.active_serial.as_deref() != Some(serial.as_str()) {
            self.active_ios = None;
            self.active_remote = None;
            self.device_resolved = false;
        }
        self.active_serial = Some(serial);
    }

    /// Creates a lightweight, broker-managed [`MobileSession`] clone bound to `display_id`
    /// so concurrent Tokio tasks can operate on distinct virtual displays on the same device
    /// without contending on a shared `MobileSession` mutex.
    pub fn fork_for_tab(&self, display_id: Option<u32>) -> Result<Self> {
        let mut tabs = HashMap::new();
        tabs.insert(
            DEFAULT_TAB_NAME.to_string(),
            TabState {
                active_display_id: display_id,
                ..TabState::default()
            },
        );
        Ok(Self {
            config: self.config.clone(),
            policy: self.policy.clone(),
            adb: self.adb.clone(),
            active_serial: self.active_serial.clone(),
            active_ios: self.active_ios.clone(),
            device_resolved: self.device_resolved,
            ios_runner_override: self.ios_runner_override.clone(),
            ios_auto_start_runner: self.ios_auto_start_runner,
            ios_auto_start_attempted: self.ios_auto_start_attempted.clone(),
            ios_runner_verified: self.ios_runner_verified.clone(),
            active_lease: None,
            broker_managed: true,
            remote_farm: self.remote_farm.clone(),
            remote_client: self.remote_client.clone(),
            active_remote: self.active_remote.clone(),
            last_density_dpi: self.last_density_dpi,
            auto_wake: self.auto_wake,
            last_awake_check: self.last_awake_check.clone(),
            tabs,
            active_tab: DEFAULT_TAB_NAME.to_string(),
            last_observation_frame: None,
        })
    }

    /// Forks a broker-managed [`MobileSession`] for `tab_name`, inheriting its cached [`TabState`]
    /// when its bound display matches `display_id` (preserving cached snapshot refs for parallel batches).
    pub fn fork_named_tab(&self, tab_name: &str, display_id: Option<u32>) -> Result<Self> {
        let normalized = normalize_tab_name(tab_name).to_string();
        let tab_state = match self.tabs.get(&normalized) {
            Some(existing) if existing.active_display_id == display_id => existing.clone(),
            _ => TabState {
                active_display_id: display_id,
                ..TabState::default()
            },
        };
        let mut tabs = HashMap::new();
        tabs.insert(DEFAULT_TAB_NAME.to_string(), TabState::default());
        tabs.insert(normalized.clone(), tab_state);
        Ok(Self {
            config: self.config.clone(),
            policy: self.policy.clone(),
            adb: self.adb.clone(),
            active_serial: self.active_serial.clone(),
            active_ios: self.active_ios.clone(),
            device_resolved: self.device_resolved,
            ios_runner_override: self.ios_runner_override.clone(),
            ios_auto_start_runner: self.ios_auto_start_runner,
            ios_auto_start_attempted: self.ios_auto_start_attempted.clone(),
            ios_runner_verified: self.ios_runner_verified.clone(),
            active_lease: None,
            broker_managed: true,
            remote_farm: self.remote_farm.clone(),
            remote_client: self.remote_client.clone(),
            active_remote: self.active_remote.clone(),
            last_density_dpi: self.last_density_dpi,
            auto_wake: self.auto_wake,
            last_awake_check: self.last_awake_check.clone(),
            tabs,
            active_tab: normalized,
            last_observation_frame: None,
        })
    }

    #[must_use]
    pub fn last_snapshot(&self) -> Option<&UiSnapshot> {
        self.active_tab_state().last_snapshot.as_ref()
    }

    /// Returns the currently bound display ID (`None` = physical Display 0).
    #[must_use]
    pub fn active_display_id(&self) -> Option<u32> {
        self.active_tab_state().active_display_id
    }

    /// Marks whether cross-process device access is already coordinated by a Clearing House lease.
    ///
    /// When `true`, [`Self::select_device`] skips the legacy exclusive `dev-<serial>.lock` flock
    /// (and any currently held local flock is released immediately) so parallel `VirtualDisplay`
    /// and `ReadOnlyShared` sessions can run concurrently.
    pub fn set_broker_managed(&mut self, managed: bool) {
        self.broker_managed = managed;
        if managed {
            self.active_lease = None;
        }
    }

    /// Returns `true` when cross-process device access is coordinated by a Clearing House lease.
    #[must_use]
    pub const fn is_broker_managed(&self) -> bool {
        self.broker_managed
    }

    /// Binds or clears the active display target (`Some(id)` for a virtual display, `None` for Display 0).
    pub fn set_active_display(&mut self, display_id: Option<u32>) {
        let tab = self.active_tab_state_mut();
        if tab.active_display_id != display_id {
            tab.active_display_id = display_id;
            tab.last_snapshot = None;
            tab.invalidate_vd_frame_cache();
        }
    }

    /// Creates a focus-isolated virtual display on the active device (optionally binding it).
    pub async fn create_virtual_display(
        &mut self,
        serial_override: Option<&str>,
        spec: &VirtualDisplaySpec,
        bind: bool,
    ) -> Result<u32> {
        validate_virtual_display_spec(spec)?;
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("create_virtual_display", &dev)
            .await?;
        let id = dev.create_virtual_display(spec).await?;
        if bind {
            self.set_active_display(Some(id));
        }
        Ok(id)
    }

    /// Resizes a helper-managed virtual display and invalidates cached frames if bound.
    pub async fn resize_virtual_display(
        &mut self,
        serial_override: Option<&str>,
        display_id: u32,
        width: u32,
        height: u32,
        density_dpi: u32,
    ) -> Result<()> {
        validate_virtual_display_bounds(width, height, density_dpi)?;
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("resize_virtual_display", &dev)
            .await?;
        dev.resize_virtual_display(display_id, width, height, density_dpi)
            .await?;
        for tab in self.tabs.values_mut() {
            if tab.active_display_id == Some(display_id) {
                tab.last_snapshot = None;
                tab.invalidate_vd_frame_cache();
            }
        }
        Ok(())
    }

    /// Destroys a helper-managed virtual display and unbinds it if currently active.
    pub async fn destroy_virtual_display(
        &mut self,
        serial_override: Option<&str>,
        display_id: u32,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("destroy_virtual_display", &dev)
            .await?;
        dev.destroy_virtual_display(display_id).await?;
        for tab in self.tabs.values_mut() {
            if tab.active_display_id == Some(display_id) {
                tab.active_display_id = None;
                tab.last_snapshot = None;
                tab.invalidate_vd_frame_cache();
            }
        }
        Ok(())
    }

    /// Lists all active virtual displays managed by `papz-helper.dex`.
    pub async fn list_virtual_displays(
        &mut self,
        serial_override: Option<&str>,
    ) -> Result<Vec<VirtualDisplayInfo>> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("list_virtual_displays", &dev)
            .await?;
        Ok(dev.list_virtual_displays().await?)
    }

    /// Resolves `(width, height, optional_dpi)` for the active display (virtual display or Display 0).
    async fn resolve_display_geometry(&self, dev: &AndroidDevice) -> (u32, u32, Option<u32>) {
        if let Some(did) = self.active_display_id() {
            if let Ok(list) = dev.list_virtual_displays().await {
                if let Some(vd) = list.into_iter().find(|d| d.display_id == did) {
                    return (vd.width, vd.height, Some(vd.density_dpi));
                }
            }
        }
        let (w, h) = dev.screen_size().await.unwrap_or((0, 0));
        (w, h, None)
    }

    /// Smart-diff push `ImageReader` WebP capture for virtual displays (`<2ms` `UNCHANGED` fast path).
    async fn capture_virtual_display_webp(
        &mut self,
        dev: &AndroidDevice,
        display_id: u32,
        quality: u8,
        max_dim: u32,
    ) -> Result<EncodedImage> {
        let cache_key = (display_id, max_dim, quality);
        let if_newer = {
            let tab = self.active_tab_state();
            if tab.last_vd_webp_key == Some(cache_key) && tab.last_vd_webp.is_some() {
                tab.last_vd_frame_seq
            } else {
                0
            }
        };

        let frame = dev
            .screencap_webp_if_newer(Some(display_id), quality, max_dim, if_newer)
            .await?;
        if frame.unchanged {
            if let Some(cached) = self.active_tab_state().last_vd_webp.clone() {
                return Ok(cached);
            }
            // Cache miss despite UNCHANGED: re-fetch unconditionally with seq=0.
            let fresh = dev
                .screencap_webp_if_newer(Some(display_id), quality, max_dim, 0)
                .await?;
            let bytes = fresh
                .webp
                .ok_or_else(|| anyhow!("virtual display screencap returned no WebP bytes"))?;
            let (mut w, mut h) = parse_webp_dimensions(&bytes).unwrap_or((0, 0));
            if w == 0 || h == 0 {
                let (dw, dh, _) = self.resolve_display_geometry(dev).await;
                w = dw;
                h = dh;
            }
            let img = wrap_preencoded_webp(w, h, bytes);
            let tab = self.active_tab_state_mut();
            tab.last_vd_frame_seq = fresh.seq;
            tab.last_vd_webp = Some(img.clone());
            tab.last_vd_webp_key = Some(cache_key);
            return Ok(img);
        }

        let bytes = frame
            .webp
            .ok_or_else(|| anyhow!("virtual display screencap returned empty WebP payload"))?;
        let (mut w, mut h) = parse_webp_dimensions(&bytes).unwrap_or((0, 0));
        if w == 0 || h == 0 {
            let (dw, dh, _) = self.resolve_display_geometry(dev).await;
            w = dw;
            h = dh;
        }
        let img = wrap_preencoded_webp(w, h, bytes);
        let tab = self.active_tab_state_mut();
        tab.last_vd_frame_seq = frame.seq;
        tab.last_vd_webp = Some(img.clone());
        tab.last_vd_webp_key = Some(cache_key);
        Ok(img)
    }

    /// Smart-diff on-device WebP capture for physical Display 0 (`UNCHANGED <seq>` zero-encode
    /// and zero-wire skip via `papz-helper.dex` 64-bit FNV-1a pixel fingerprint).
    async fn capture_display0_smart_webp(
        &mut self,
        dev: &AndroidDevice,
        quality: u8,
        max_dim: u32,
    ) -> Result<EncodedImage> {
        let _ = dev.ensure_helper().await;
        let cache_key = (0u32, max_dim, quality);
        let if_newer = {
            let tab = self.active_tab_state();
            if tab.last_vd_webp_key == Some(cache_key) && tab.last_vd_webp.is_some() {
                tab.last_vd_frame_seq
            } else {
                0
            }
        };

        let frame = dev
            .screencap_webp_if_newer(None, quality, max_dim, if_newer)
            .await?;
        if frame.unchanged {
            if let Some(cached) = self.active_tab_state().last_vd_webp.clone() {
                return Ok(cached);
            }
            let fresh = dev
                .screencap_webp_if_newer(None, quality, max_dim, 0)
                .await?;
            let bytes = fresh
                .webp
                .ok_or_else(|| anyhow!("display 0 smart screencap returned no WebP bytes"))?;
            let (mut w, mut h) = parse_webp_dimensions(&bytes).unwrap_or((0, 0));
            if w == 0 || h == 0 {
                let (dw, dh, _) = self.resolve_display_geometry(dev).await;
                w = dw;
                h = dh;
            }
            let img = wrap_preencoded_webp(w, h, bytes);
            let tab = self.active_tab_state_mut();
            tab.last_vd_frame_seq = fresh.seq;
            tab.last_vd_webp = Some(img.clone());
            tab.last_vd_webp_key = Some(cache_key);
            return Ok(img);
        }

        let bytes = frame
            .webp
            .ok_or_else(|| anyhow!("display 0 smart screencap returned empty WebP payload"))?;
        let (mut w, mut h) = parse_webp_dimensions(&bytes).unwrap_or((0, 0));
        if w == 0 || h == 0 {
            let (dw, dh, _) = self.resolve_display_geometry(dev).await;
            w = dw;
            h = dh;
        }
        let img = wrap_preencoded_webp(w, h, bytes);
        let tab = self.active_tab_state_mut();
        tab.last_vd_frame_seq = frame.seq;
        tab.last_vd_webp = Some(img.clone());
        tab.last_vd_webp_key = Some(cache_key);
        Ok(img)
    }

    /// On-device downscaled/compressed iOS screenshot via `PapzIosRunner` with `304 Not Modified`
    /// short-circuiting (`vImageScale_ARGB8888` + hardware JPEG/PNG). Seamlessly handles legacy
    /// `.ipa` runners that ignore query parameters and return full Retina PNGs.
    async fn capture_ios_optimized_encoded(
        &mut self,
        ios: &IosDevice,
        fmt: &str,
        quality: u8,
        max_dim: u32,
    ) -> Result<EncodedImage> {
        let req_fmt = if fmt.eq_ignore_ascii_case("png") {
            "png"
        } else {
            "jpeg"
        };
        let cache_key = (max_dim, quality, fmt.to_ascii_lowercase());
        let if_hash = {
            let tab = self.active_tab_state();
            if tab.last_ios_shot_key.as_ref() == Some(&cache_key) && tab.last_ios_shot_img.is_some()
            {
                tab.last_ios_shot_hash.clone()
            } else {
                None
            }
        };

        match ios
            .capture_screenshot_optimized(max_dim, req_fmt, quality, if_hash.as_deref())
            .await?
        {
            IosOptimizedShot::Unchanged { .. } => {
                if let Some(cached) = self.active_tab_state().last_ios_shot_img.clone() {
                    return Ok(cached);
                }
                let fresh = ios
                    .capture_screenshot_optimized(max_dim, req_fmt, quality, None)
                    .await?;
                match fresh {
                    IosOptimizedShot::Image { bytes, hash, .. } => {
                        let enc = encode_for_agent(&bytes, fmt, quality, max_dim)?;
                        let tab = self.active_tab_state_mut();
                        tab.last_ios_shot_hash = hash;
                        tab.last_ios_shot_img = Some(enc.clone());
                        tab.last_ios_shot_key = Some(cache_key);
                        Ok(enc)
                    }
                    IosOptimizedShot::Unchanged { .. } => {
                        bail!("iOS runner returned 304 without if_hash")
                    }
                }
            }
            IosOptimizedShot::Image { bytes, hash, .. } => {
                let enc = encode_for_agent(&bytes, fmt, quality, max_dim)?;
                let tab = self.active_tab_state_mut();
                tab.last_ios_shot_hash = hash;
                tab.last_ios_shot_img = Some(enc.clone());
                tab.last_ios_shot_key = Some(cache_key);
                Ok(enc)
            }
        }
    }

    /// Lists devices from the configured remote LAN Device Farm (caching `RemoteFarmClient`),
    /// or enumerates local Android ADB + iOS devices when operating locally.
    pub async fn list_devices(&mut self) -> Result<Vec<DeviceInfo>> {
        if self.remote_farm.is_some() {
            let client = self.ensure_remote_client().await?;
            let entries = client.list_devices().await?;
            return Ok(entries.into_iter().map(|e| e.info).collect());
        }
        self.list_local_devices().await
    }

    /// Unified multi-platform local discovery combining Android ADB devices and iOS Simulators /
    /// `usbmuxd` USB devices without mutating session state (used by local broker target checks).
    ///
    /// Gracefully returns 0 iOS devices when `xcrun` or `usbmuxd` is absent (never breaking
    /// Android discovery). When ADB is unreachable on an iOS-only host (e.g. macOS without `adb`),
    /// returns discovered iOS devices instead of failing.
    pub async fn list_local_devices(&self) -> Result<Vec<DeviceInfo>> {
        let (adb_res, ios_discovered) =
            tokio::join!(self.adb.list_devices(), discover_ios_devices());
        let ios_infos: Vec<DeviceInfo> = ios_discovered.into_iter().map(|d| d.info).collect();
        match adb_res {
            Ok(mut devices) => {
                devices.extend(ios_infos);
                Ok(devices)
            }
            Err(adb_err) => {
                if !ios_infos.is_empty() {
                    Ok(ios_infos)
                } else {
                    Err(adb_err).with_context(|| {
                        format!("failed to query ADB device list; {}", empty_devices_hint())
                    })
                }
            }
        }
    }

    /// Unified multi-platform discovery (remote LAN Device Farm when configured, else local
    /// Android ADB + iOS devices).
    pub async fn list_all_devices(&mut self) -> Result<Vec<DeviceInfo>> {
        self.list_devices().await
    }

    /// Resolves `(width, height)` in the driver's native input coordinate space (Android physical
    /// pixels; iOS logical points such as `768x1024` on iPad 6th gen).
    async fn resolve_driver_geometry(&self, driver: &ActiveDriver) -> (u32, u32) {
        match driver {
            ActiveDriver::Android(dev) => {
                let (w, h, _) = self.resolve_display_geometry(dev).await;
                if w > 0 && h > 0 {
                    (w, h)
                } else {
                    (1080, 2400)
                }
            }
            ActiveDriver::Ios(ios) => {
                if let Some(snap) = self.last_snapshot() {
                    if snap.screen_width > 0 && snap.screen_height > 0 {
                        return (snap.screen_width, snap.screen_height);
                    }
                }
                if let Ok(h) = ios
                    .runner_client()
                    .with_timeout(Duration::from_secs(2))
                    .health()
                    .await
                {
                    if let (Some(w), Some(ht)) = (h.screen_width, h.screen_height) {
                        if w > 0 && ht > 0 {
                            return (w, ht);
                        }
                    }
                }
                (768, 1024)
            }
            ActiveDriver::Remote(rem) => {
                if let Some(snap) = self.last_snapshot() {
                    if snap.screen_width > 0 && snap.screen_height > 0 {
                        return (snap.screen_width, snap.screen_height);
                    }
                }
                if let Ok(details) = DeviceDriver::device_details(rem).await {
                    if let (Some(w), Some(ht)) = (details.screen_width, details.screen_height) {
                        if w > 0 && ht > 0 {
                            return (w, ht);
                        }
                    }
                }
                if rem.platform() == Platform::Ios {
                    (768, 1024)
                } else {
                    (1080, 2400)
                }
            }
        }
    }

    /// Resolves `(logical_width, logical_height, optional_device_info)` for starting the
    /// cross-platform `DeviceDriver` live watch server on a [`RemoteDevice`].
    pub async fn resolve_remote_watch_metadata(
        &self,
        rem: &RemoteDevice,
    ) -> (u32, u32, Option<DeviceInfo>) {
        let mut device_info = Some(rem.info().clone());
        let mut dims = None;
        if let Ok(details) = DeviceDriver::device_details(rem).await {
            if let (Some(w), Some(h)) = (details.screen_width, details.screen_height) {
                if w > 0 && h > 0 {
                    dims = Some((w, h));
                }
            }
            device_info = Some(details.info);
        }
        let (w, h) = match dims {
            Some(d) => d,
            None => {
                self.resolve_driver_geometry(&ActiveDriver::Remote(rem.clone()))
                    .await
            }
        };
        (w, h, device_info)
    }

    /// Resolves `(logical_width, logical_height, optional_device_info)` for starting the
    /// cross-platform `DeviceDriver` live watch server on an [`IosDevice`].
    pub async fn resolve_ios_watch_metadata(
        &self,
        ios: &IosDevice,
    ) -> (u32, u32, Option<DeviceInfo>) {
        let mut device_info = None;
        let mut dims = None;
        if let Ok(details) = DeviceDriver::device_details(ios).await {
            if let (Some(w), Some(h)) = (details.screen_width, details.screen_height) {
                if w > 0 && h > 0 {
                    dims = Some((w, h));
                }
            }
            device_info = Some(details.info);
        }
        let (w, h) = match dims {
            Some(d) => d,
            None => {
                self.resolve_driver_geometry(&ActiveDriver::Ios(ios.clone()))
                    .await
            }
        };
        (w, h, device_info)
    }

    /// Resolves a target device serial (or auto-selects when exactly one online Android or iOS
    /// Resolves a target device serial and platform (including friendly inventory/paired aliases
    /// and Companion `:8466` auto-reconnect) without acquiring any local advisory lock.
    pub async fn resolve_broker_target_online(
        &self,
        serial: Option<&str>,
    ) -> Option<(String, Option<Platform>)> {
        self.resolve_online_device(serial)
            .await
            .ok()
            .map(|(info, _)| (info.serial, Some(info.platform)))
    }

    /// Queries paired Companion App endpoints (`:8466/api/status`) and runs `adb connect` when
    /// Android devices are missing or their Wireless ADB port rotated. Returns `true` if at least
    /// one Wireless ADB endpoint was connected.
    async fn try_auto_reconnect_via_companion(
        &self,
        requested: Option<&str>,
        existing_devices: &[DeviceInfo],
        inventory: &DeviceInventory,
        paired: &[PairedDeviceRecord],
    ) -> bool {
        if !self.config.adb.auto_reconnect {
            return false;
        }
        // Never waste time querying Android Companion endpoints when the requested alias is iOS.
        let matched_inv: Option<&InventoryDevice> =
            requested.and_then(|target| inventory.find(target));
        if matched_inv.is_some_and(InventoryDevice::is_ios) {
            return false;
        }
        let Ok(allowed) = CidrSet::from_entries(&self.config.network.allowed_wireless_cidrs) else {
            return false;
        };
        let store = PairedDeviceStore::open(default_paired_store_path());

        let candidates: Vec<&PairedDeviceRecord> = paired
            .iter()
            .filter(|rec| rec.client_token.is_some() && !rec.last_ip.trim().is_empty())
            .filter(|rec| match requested {
                None => true,
                Some(q) => {
                    paired_record_matches_query(rec, q)
                        || matched_inv
                            .and_then(|inv| inv.ip.as_deref())
                            .is_some_and(|ip| ip == rec.last_ip)
                }
            })
            .collect();

        if candidates.is_empty() {
            return false;
        }

        let mut reconnected = false;
        for rec in candidates {
            let Ok(st) = fetch_companion_status(rec, &allowed, &store).await else {
                continue;
            };
            if st.paused {
                continue;
            }
            let Some(adb_port) = st.adb_connect_port else {
                continue;
            };
            let target_addr = format!("{}:{}", rec.last_ip, adb_port);
            let Ok(verified) = self.policy.validate_wireless_target(&target_addr) else {
                continue;
            };
            // Prune stale offline `ip:<old_port>` ADB entries before connecting the rotated port.
            for dev in existing_devices {
                if dev.platform == Platform::Android
                    && dev.state != DeviceState::Online
                    && dev.serial != verified
                    && serial_matches_ip(&dev.serial, &rec.last_ip)
                {
                    let _ = self.adb.disconnect_wireless(&dev.serial).await;
                }
            }
            if self.adb.connect_wireless(&verified).await.is_ok() {
                reconnected = true;
            }
        }
        reconnected
    }

    /// Resolves a target device (including friendly aliases from inventory / paired records, and
    /// transparent Companion `:8466` auto-reconnect when Wireless ADB rotated or disconnected)
    /// without acquiring any advisory lock.
    async fn resolve_online_device(
        &self,
        serial: Option<&str>,
    ) -> Result<(DeviceInfo, Option<IosDevice>)> {
        let requested = serial
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.active_serial.as_deref().map(str::trim).filter(|s| !s.is_empty()));

        // 1. Direct `--ios-runner` / `[ios].runner_addr` override (e.g., loopback or Desktop <-> WSL2).
        if let Some(runner_addr) = self.ios_runner_override.as_deref() {
            let synthetic_id = format!("ios-runner:{runner_addr}");
            if requested.is_none() || requested == Some(synthetic_id.as_str()) {
                let ios_dev = self.build_direct_ios_device(&synthetic_id, runner_addr)?;
                let info = DeviceInfo {
                    serial: synthetic_id,
                    platform: Platform::Ios,
                    transport: ios_dev.target().transport(),
                    state: DeviceState::Online,
                    model: None,
                    product: Some("PapzIosRunner".to_string()),
                    device_name: Some(runner_addr.to_string()),
                    transport_id: Some(runner_addr.to_string()),
                };
                return Ok((info, Some(ios_dev)));
            }
        }

        // 2. Discover Android ADB devices and iOS (Simulator + USB usbmuxd) devices concurrently.
        let (adb_res, ios_discovered) =
            tokio::join!(self.adb.list_devices(), discover_ios_devices());
        let mut all_devices: Vec<DeviceInfo> = match adb_res {
            Ok(devs) => devs,
            Err(adb_err) => {
                if !ios_discovered.is_empty() {
                    Vec::new()
                } else {
                    return Err(adb_err).context("failed to query ADB device list");
                }
            }
        };
        for d in &ios_discovered {
            all_devices.push(d.info.clone());
        }

        let inventory = self.load_inventory();
        let paired = PairedDeviceStore::open(default_paired_store_path())
            .list()
            .unwrap_or_default();

        // 3. Zero-touch Companion `:8466` auto-reconnect when the target is missing/offline or
        //    no online devices are attached at all.
        let needs_reconnect = match requested {
            Some(target) => find_device_by_target_or_alias(&all_devices, target, &inventory, &paired)
                .is_none_or(|d| d.state != DeviceState::Online),
            None => !all_devices.iter().any(|d| d.state == DeviceState::Online),
        };
        if needs_reconnect
            && self
                .try_auto_reconnect_via_companion(requested, &all_devices, &inventory, &paired)
                .await
        {
            if let Ok(refreshed_android) = self.adb.list_devices().await {
                all_devices = refreshed_android;
                for d in &ios_discovered {
                    all_devices.push(d.info.clone());
                }
            }
        }

        let chosen = if let Some(target) = requested {
            find_device_by_target_or_alias(&all_devices, target, &inventory, &paired)
                .cloned()
                .ok_or_else(|| anyhow!("device '{target}' not found in Android/iOS device list"))?
        } else {
            let online: Vec<DeviceInfo> = all_devices
                .into_iter()
                .filter(|d| d.state == DeviceState::Online)
                .collect();
            match online.len() {
                0 => bail!(
                    "no online Android or iOS devices connected. {}",
                    empty_devices_hint()
                ),
                1 => online.into_iter().next().expect("checked len == 1"),
                n => {
                    let list = online
                        .iter()
                        .map(|d| format!("{}({})", d.serial, d.platform))
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!("{n} online devices connected ({list}); specify --serial / serial")
                }
            }
        };

        if chosen.state != DeviceState::Online {
            bail!(
                "device '{}' ({}) is in state '{}' (unlock device and approve USB/Developer trust)",
                chosen.serial,
                chosen.platform,
                chosen.state
            );
        }

        let ios_dev = if chosen.platform == Platform::Ios {
            let matched = ios_discovered
                .into_iter()
                .find(|d| d.info.serial == chosen.serial);
            Some(self.build_ios_device_from_discovered(&chosen, matched))
        } else {
            None
        };

        Ok((chosen, ios_dev))
    }

    pub fn build_ios_runner_client_for_addr(&self, addr: &str) -> Result<PapzIosRunnerClient> {
        Ok(self.build_direct_ios_device("ios-runner", addr)?.runner_client())
    }

    /// Runs the 4-layer iOS health diagnostic used by `papz-mobile doctor`:
    /// 1. `usbmuxd` endpoint reachability (`[ios].usbmuxd_addr` / `PAPZ_USBMUXD_ADDR` / `USBMUXD_SOCKET_ADDRESS`)
    /// 2. Paired/connected physical USB iOS devices & macOS Simulators
    /// 3. Runner transport & port-forward resolution (`--ios-runner` / `[ios].runner_addr` / `[ios].runner_url`)
    /// 4. Live `PapzIosRunner` `/health` probe (OS version, product type, scale, memory warning, capabilities)
    pub fn diagnose_ios<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IosDoctorReport> + Send + 'a>> {
        Box::pin(async move {
            let mut next_steps: Vec<String> = Vec::new();

            // 1. Layer 1: `usbmuxd` reachability.
            let (usbmux_ep, usbmux_label, usbmux_source) =
                resolve_usbmuxd_endpoint(self.config.ios.usbmuxd_addr.as_deref());
            let usbmux_client = ios_usbmux::UsbmuxClient::with_endpoint(usbmux_ep.clone())
                .with_timeout(Duration::from_millis(600));
            let (usbmux_reachable, usbmux_err, usb_devices_raw) =
                match usbmux_client.list_usb_devices().await {
                    Ok(devs) => (true, None, devs),
                    Err(e) => (false, Some(e.to_string()), Vec::new()),
                };
            let usbmux_hint = if usbmux_reachable {
                None
            } else {
                let h = "Start usbmuxd on Linux, or set PAPZ_USBMUXD_ADDR=127.0.0.1:27015 (or USBMUXD_SOCKET_ADDRESS) for Windows/WSL2 iTunes/Apple Devices".to_string();
                next_steps.push(h.clone());
                Some(h)
            };

            // 2. Layer 2: Paired/connected physical iOS devices & macOS simulators.
            let mut physical_devices = Vec::with_capacity(usb_devices_raw.len());
            let mut paired_usb_count = 0usize;
            for dev in &usb_devices_raw {
                let paired = usbmux_client.read_pair_record(&dev.serial).await.is_ok();
                if paired {
                    paired_usb_count += 1;
                }
                // Query lockdownd ProductType (e.g. "iPad7,6") so Layer 4 memory-constraint caps
                // fire accurately even if an older runner returns generic "iPad" / "iPhone".
                let product_type = match usbmux_client
                    .connect_device_port(dev.device_id, LOCKDOWN_PORT)
                    .await
                {
                    Ok(stream) => LockdownClient::from_stream(stream)
                        .with_timeout(Duration::from_millis(600))
                        .get_device_values()
                        .await
                        .ok()
                        .map(|d| d.product_type.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    Err(_) => None,
                };
                physical_devices.push(IosDoctorUsbDevice {
                    device_id: dev.device_id,
                    udid: dev.serial.clone(),
                    connection_type: dev.connection_type.clone(),
                    paired,
                    product_type,
                });
            }

            let sims_raw = ios_simctl::list_simulators().await.unwrap_or_default();
            let booted_simulator_count = sims_raw.iter().filter(|s| s.is_booted()).count();
            let first_booted_sim_udid = sims_raw
                .iter()
                .find(|s| s.is_booted())
                .map(|s| s.udid.clone());
            let simulators: Vec<IosDoctorSimulator> = sims_raw
                .into_iter()
                .map(|s| IosDoctorSimulator {
                    runtime: s.runtime_version(),
                    udid: s.udid,
                    name: s.name,
                    state: s.state,
                })
                .collect();

            let devices_hint = if physical_devices.is_empty() && simulators.is_empty() {
                let h = "No physical USB iOS devices or macOS Simulators found (trust computer on device, or boot a simulator with `xcrun simctl boot <udid>`)".to_string();
                if self.ios_runner_override.is_none() {
                    next_steps.push(h.clone());
                }
                Some(h)
            } else if !physical_devices.is_empty() && paired_usb_count < physical_devices.len() {
                let h = "Unlock the USB-connected iOS device and tap 'Trust This Computer' (enable Developer Mode + UI Automation in Settings)".to_string();
                next_steps.push(h.clone());
                Some(h)
            } else {
                None
            };

            // 3. Layer 3: Runner transport / port-forward resolution.
            let runner_port = self.config.ios.runner_port;
            let configured_runner = self.ios_runner_override.clone();
            let (transport_kind, selected_target, transport_hint, runner_client_res) =
                if let Some(addr) = configured_runner.as_deref() {
                    let kind = if addr.trim().starts_with("usb:") {
                        "usbmux_forward"
                    } else {
                        "direct_tcp"
                    };
                    let hint = format!(
                        "Using configured runner '{addr}' (--ios-runner / [ios].runner_addr / [ios].runner_url)"
                    );
                    let client_res = self.build_ios_runner_client_for_addr(addr);
                    (kind, Some(addr.to_string()), hint, Some(client_res))
                } else if let Some(first_usb) = physical_devices.first() {
                    let target = format!("usb:{}:{runner_port}", first_usb.device_id);
                    let hint = format!(
                        "Forwarding over usbmuxd via '{target}' (or pass `--ios-runner <host:port>` / set `[ios].runner_url`)"
                    );
                    let client = PapzIosRunnerClient::new_usb(first_usb.device_id, runner_port);
                    ("usbmux_forward", Some(target), hint, Some(Ok(client)))
                } else if let Some(sim_udid) = first_booted_sim_udid {
                    let target = format!("127.0.0.1:{runner_port}");
                    let hint = format!(
                        "Probing booted simulator {sim_udid} on loopback '{target}' (override with `--ios-runner <host:port>` or `[ios].runner_url`)"
                    );
                    let client = PapzIosRunnerClient::new_local(runner_port);
                    ("simulator_loopback", Some(target), hint, Some(Ok(client)))
                } else {
                    let hint = format!(
                        "No active iOS runner target; pass `--ios-runner 127.0.0.1:{runner_port}` (or set `[ios].runner_addr` / `[ios].runner_url`) or connect a USB device / booted simulator"
                    );
                    ("unconfigured", None, hint, None)
                };

            // 4. Layer 4: Live `PapzIosRunner` `/health` probe.
            let lockdown_product_type = select_lockdown_product_type_for_target(
                selected_target.as_deref(),
                transport_kind,
                &physical_devices,
            );
            let layer4_runner_health = match runner_client_res {
                None => IosRunnerHealthLayer {
                    probed: false,
                    target: None,
                    reachable: false,
                    ok: false,
                    service: None,
                    version: None,
                    bundle_id: None,
                    os_version: None,
                    product_type: None,
                    scale_factor: None,
                    screen_width: None,
                    screen_height: None,
                    memory_constrained: false,
                    memory_warning: None,
                    capabilities: None,
                    capability_summary: None,
                    runner_capabilities: Vec::new(),
                    error: None,
                    hint: Some(format!(
                        "Pass `--ios-runner 127.0.0.1:{runner_port}` or start PapzIosRunner on a connected device/simulator to probe /health"
                    )),
                },
                Some(Err(cfg_err)) => {
                    let err_str = cfg_err.to_string();
                    let h = format!(
                        "Fix --ios-runner / [ios].runner_url format (expected host:port or usb:<device_id>[:<port>]): {err_str}"
                    );
                    next_steps.push(h.clone());
                    IosRunnerHealthLayer {
                        probed: false,
                        target: selected_target.clone(),
                        reachable: false,
                        ok: false,
                        service: None,
                        version: None,
                        bundle_id: None,
                        os_version: None,
                        product_type: None,
                        scale_factor: None,
                        screen_width: None,
                        screen_height: None,
                        memory_constrained: false,
                        memory_warning: None,
                        capabilities: None,
                        capability_summary: None,
                        runner_capabilities: Vec::new(),
                        error: Some(err_str),
                        hint: Some(h),
                    }
                }
                Some(Ok(client)) => match client
                    .with_timeout(Duration::from_millis(900))
                    .health()
                    .await
                {
                    Ok(health) => {
                        let effective_product = resolve_ios_product_type(
                            health.device_model.as_deref(),
                            lockdown_product_type.as_deref(),
                        )
                        .map(ToString::to_string);
                        let (
                            memory_constrained,
                            memory_warning,
                            caps,
                            capability_summary,
                        ) = summarize_ios_runner_health_with_lockdown(
                            &health,
                            lockdown_product_type.as_deref(),
                            self.config.ios.prefer_coredevice_native,
                        );
                        IosRunnerHealthLayer {
                            probed: true,
                            target: selected_target.clone(),
                            reachable: true,
                            ok: health.ok,
                            service: (!health.service.is_empty()).then_some(health.service),
                            version: (!health.version.is_empty()).then_some(health.version),
                            bundle_id: health.bundle_id,
                            os_version: health.os_version,
                            product_type: effective_product,
                            scale_factor: Some(caps.scale_factor),
                            screen_width: health.screen_width,
                            screen_height: health.screen_height,
                            memory_constrained,
                            memory_warning,
                            capabilities: Some(caps),
                            capability_summary: Some(capability_summary),
                            runner_capabilities: health.capabilities,
                            error: None,
                            hint: None,
                        }
                    }
                    Err(e) => {
                        let err_str = e.to_string();
                        let h = format!(
                            "PapzIosRunner /health unreachable at {}: start PapzIosRunner XCTest on device/simulator, verify port forward / --ios-runner, and enable Settings -> Developer -> Enable UI Automation",
                            selected_target.as_deref().unwrap_or("target")
                        );
                        next_steps.push(h.clone());
                        IosRunnerHealthLayer {
                            probed: true,
                            target: selected_target.clone(),
                            reachable: false,
                            ok: false,
                            service: None,
                            version: None,
                            bundle_id: None,
                            os_version: None,
                            product_type: None,
                            scale_factor: None,
                            screen_width: None,
                            screen_height: None,
                            memory_constrained: false,
                            memory_warning: None,
                            capabilities: None,
                            capability_summary: None,
                            runner_capabilities: Vec::new(),
                            error: Some(err_str),
                            hint: Some(h),
                        }
                    }
                },
            };

            let managed_runners = inspect_managed_ios_runners(None).await;
            let provisioning_profile = inspect_ios_provisioning_profile(None);
            if let Some(warn) = provisioning_profile
                .as_ref()
                .and_then(|p| p.warning.as_ref())
            {
                next_steps.push(warn.clone());
            }

            IosDoctorReport {
                layer1_usbmuxd: IosUsbmuxdLayer {
                    endpoint: usbmux_label,
                    source: usbmux_source.to_string(),
                    reachable: usbmux_reachable,
                    error: usbmux_err,
                    hint: usbmux_hint,
                },
                layer2_devices: IosDevicesLayer {
                    physical_usb_count: physical_devices.len(),
                    paired_usb_count,
                    simulator_count: simulators.len(),
                    booted_simulator_count,
                    physical_devices,
                    simulators,
                    hint: devices_hint,
                },
                layer3_runner_transport: IosRunnerTransportLayer {
                    configured_runner,
                    runner_port,
                    selected_target,
                    transport_kind,
                    hint: transport_hint,
                },
                layer4_runner_health,
                managed_runners,
                provisioning_profile,
                next_steps,
            }
        })
    }

    pub(crate) fn build_direct_ios_device_public(&self, id: &str, addr: &str) -> Result<IosDevice> {
        self.build_direct_ios_device(id, addr)
    }

    fn build_direct_ios_device(&self, id: &str, addr: &str) -> Result<IosDevice> {
        let trimmed = addr.trim();
        if let Some(rest) = trimmed.strip_prefix("usb:") {
            let mut parts = rest.split(':');
            let dev_id: u32 = parts
                .next()
                .unwrap_or("")
                .parse()
                .with_context(|| format!("invalid usbmux device_id in '{trimmed}'"))?;
            let port = match parts.next() {
                Some(p) if !p.is_empty() => p
                    .parse::<u16>()
                    .with_context(|| format!("invalid port in '{trimmed}'"))?,
                _ => self.config.ios.runner_port,
            };
            return Ok(IosDevice::physical_usb(id, dev_id)
                .with_runner_port(port)
                .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native));
        }

        // Bare port or `:port` -> loopback 127.0.0.1:<port>.
        if let Ok(port) = trimmed.parse::<u16>() {
            return Ok(IosDevice::direct_runner(id, "127.0.0.1", port)
                .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native));
        }
        if let Some(port_s) = trimmed.strip_prefix(':') {
            let port: u16 = port_s
                .parse()
                .with_context(|| format!("invalid runner port in '{trimmed}'"))?;
            return Ok(IosDevice::direct_runner(id, "127.0.0.1", port)
                .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native));
        }

        let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
            anyhow!("invalid iOS runner address '{trimmed}' (expected host:port or usb:<id>[:<port>])")
        })?;
        let host_clean = host.trim().trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port_str
            .trim()
            .parse()
            .with_context(|| format!("invalid port in iOS runner address '{trimmed}'"))?;

        let is_loopback = matches!(host_clean, "127.0.0.1" | "localhost" | "::1");
        if !is_loopback {
            // Non-loopback TCP runner endpoints (e.g., Desktop <-> WSL2 LAN) must satisfy LAN CIDR policy.
            let _ = self
                .policy
                .validate_wireless_target(&format!("{host_clean}:{port}"))
                .with_context(|| {
                    format!("iOS runner host '{host_clean}' blocked by allowed_wireless_cidrs")
                })?;
        }

        Ok(IosDevice::direct_runner(id, host_clean, port)
            .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native))
    }

    fn build_ios_device_from_discovered(
        &self,
        info: &DeviceInfo,
        discovered: Option<papz_mobile_ios::IosDiscoveredDevice>,
    ) -> IosDevice {
        let mut dev = if let Some(d) = discovered {
            let mut base = IosDevice::from_target(d.target)
                .with_runner_port(self.config.ios.runner_port)
                .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native);
            if let Some(model) = d.info.model {
                base = base.with_product_type(model);
            }
            if let Some(train) = d.ddi_train {
                base = base.with_ddi_train(train);
            }
            base
        } else {
            let mut base = match info.transport {
                Transport::Usb => {
                    let dev_id = info
                        .transport_id
                        .as_deref()
                        .and_then(|s| s.parse::<u32>().ok())
                        .unwrap_or(1);
                    IosDevice::physical_usb(info.serial.clone(), dev_id)
                }
                _ => IosDevice::simulator(info.serial.clone()),
            }
            .with_runner_port(self.config.ios.runner_port)
            .with_prefer_coredevice_native(self.config.ios.prefer_coredevice_native);
            if let Some(model) = info.model.clone() {
                base = base.with_product_type(model);
            }
            base
        };
        if let Some(ref addr) = self.ios_runner_override {
            if let Ok(direct) = self.build_direct_ios_device(&info.serial, addr) {
                dev = direct;
            }
        }
        dev
    }

    /// Selects a device serial (or auto-selects when online devices are attached) and acquires
    /// either a remote LAN Device Farm lease (when `remote_farm` is configured) or a local
    /// exclusive `"dev"` advisory `flock` lease unless coordinated by the Clearing House broker.
    pub async fn select_device(&mut self, serial: Option<&str>) -> Result<DeviceInfo> {
        // 1. Remote LAN Device Farm path: resolve remote inventory, acquire farm lease, skip local locks/ADB/usbmuxd.
        if self.remote_farm.is_some() {
            let requested = serial
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| self.active_serial.clone());

            if self.device_resolved {
                if let Some(ref existing) = self.active_remote {
                    if requested.as_deref().is_none_or(|r| r == existing.serial()) {
                        return Ok(existing.info().clone());
                    }
                }
            }

            if let Some(prev) = self.active_remote.take() {
                let _ = prev.release_lease().await;
            }

            let client = self.ensure_remote_client().await?;
            let entries = client.list_devices().await?;

            let chosen = if let Some(ref target) = requested {
                entries
                    .into_iter()
                    .find(|e| e.info.serial == *target)
                    .ok_or_else(|| {
                        anyhow!(
                            "device '{target}' not found on remote LAN Device Farm {}",
                            client.endpoint_addr()
                        )
                    })?
            } else {
                entries
                    .into_iter()
                    .find(|e| e.info.state == DeviceState::Online)
                    .ok_or_else(|| {
                        anyhow!(
                            "no online devices available on remote LAN Device Farm {}",
                            client.endpoint_addr()
                        )
                    })?
            };

            if chosen.info.state != DeviceState::Online {
                bail!(
                    "remote device '{}' ({}) on {} is in state '{}'",
                    chosen.info.serial,
                    chosen.info.platform,
                    client.endpoint_addr(),
                    chosen.info.state
                );
            }

            let agent_id = client.client_name().to_string();
            let ttl_secs = Some(self.config.farm.default_lease_ttl_secs);
            let grant = client
                .acquire_lease(&chosen.info.serial, &agent_id, ttl_secs)
                .await
                .with_context(|| {
                    format!(
                        "failed to acquire remote farm lease for '{}' on {}",
                        chosen.info.serial,
                        client.endpoint_addr()
                    )
                })?;

            if self.active_serial.as_deref() != Some(chosen.info.serial.as_str()) {
                self.last_density_dpi = None;
                for tab in self.tabs.values_mut() {
                    tab.clear_cached_state();
                }
            }

            let info = chosen.info.clone();
            let remote_dev =
                RemoteDevice::from_entry(Arc::clone(&client), chosen, Some(grant.lease_id));
            self.active_lease = None;
            self.active_ios = None;
            self.active_remote = Some(remote_dev);
            self.active_serial = Some(info.serial.clone());
            self.device_resolved = true;
            return Ok(info);
        }

        // 2. Local Android / iOS resolution path.
        // Box the discovery future to keep debug-mode async state machines lean across MCP dispatch.
        let (chosen, ios_dev) = Box::pin(self.resolve_online_device(serial)).await?;

        if self.broker_managed {
            // Clearing House broker already coordinates cross-process access; never contend on
            // the legacy exclusive `dev-<serial>.lock` flock.
            self.active_lease = None;
            if self.active_serial.as_deref() != Some(chosen.serial.as_str()) {
                self.last_density_dpi = None;
                for tab in self.tabs.values_mut() {
                    tab.clear_cached_state();
                }
            }
        } else if self.active_lease.as_ref().map(|l| l.serial()) != Some(chosen.serial.as_str()) {
            // Legacy exclusive `"dev"` flock fallback when running without Clearing House.
            self.active_lease = None;
            let lock_dir = self.config.resolved_lock_dir();
            let lease = DeviceLease::try_acquire_scoped(&lock_dir, &chosen.serial, "dev")?;
            self.active_lease = Some(lease);
            self.last_density_dpi = None;
            for tab in self.tabs.values_mut() {
                tab.clear_cached_state();
            }
        }
        self.active_serial = Some(chosen.serial.clone());
        self.active_ios = ios_dev;
        self.device_resolved = true;
        self.sync_active_session_lease(&chosen.serial);
        Ok(chosen)
    }

    /// Resolves the target online Android device and acquires ONLY the `"rec"` recording lock
    /// (`rec-<serial>.lock`) without touching `dev-<serial>.lock`, so UI automation
    /// commands (`tap`/`swipe`/`snap`/`batch`) can run concurrently while recording.
    pub async fn acquire_recording_device(
        &mut self,
        serial_override: Option<&str>,
    ) -> Result<(AndroidDevice, DeviceLease)> {
        let (chosen, ios_dev) = self.resolve_online_device(serial_override).await?;
        if ios_dev.is_some() || chosen.platform == Platform::Ios {
            bail!("hardware H.264 recording is not yet supported on iOS target '{}'", chosen.serial);
        }
        let lock_dir = self.config.resolved_lock_dir();
        let rec_lease = DeviceLease::try_acquire_scoped(&lock_dir, &chosen.serial, "rec")?;
        self.sync_active_session_lease(&chosen.serial);
        Ok((self.adb.device(&chosen.serial), rec_lease))
    }

    /// Loads any cryptographically verified, unexpired Approver-signed Session Lease for `serial`
    /// from `~/.config/papz-mobile/leases.toml` and attaches it to `self.policy`.
    fn sync_active_session_lease(&mut self, serial: &str) {
        let paired_store = PairedDeviceStore::open(default_paired_store_path());
        let paired = paired_store.list().unwrap_or_default();
        let serial_ip = serial.rsplit_once(':').map(|(ip, _)| ip);

        let matched = serial_ip
            .and_then(|ip| paired.iter().find(|d| d.last_ip == ip))
            .or_else(|| if paired.len() == 1 { paired.first() } else { None });

        let mut approvers: Vec<TrustedApprover> = Vec::new();
        let target_device_id = if let Some(rec) = matched {
            if rec.require_lease {
                self.policy.require_lease = true;
            }
            approvers.extend(rec.trusted_approvers.iter().cloned());
            Some(rec.device_id.as_str())
        } else {
            for rec in &paired {
                approvers.extend(rec.trusted_approvers.iter().cloned());
            }
            None
        };

        // Also include the local workstation approver key if already initialized.
        let local_key_path = default_local_approver_key_path();
        if local_key_path.exists() {
            if let Ok(key) = LocalApproverKey::load_or_create(&local_key_path, "workstation-local") {
                let rec = key.trusted_record();
                if !approvers.iter().any(|a| a.approver_id == rec.approver_id) {
                    approvers.push(rec);
                }
            }
        }

        let lease_store = SessionLeaseStore::open(default_lease_store_path());
        let active = lease_store
            .find_valid_lease(target_device_id, &approvers, now_unix_secs())
            .ok()
            .flatten();
        self.policy.set_active_lease(active);
    }

    /// Pure eligibility gate for transparent background `PapzIosRunner` auto-start.
    ///
    /// Returns `Some(udid)` only for `PhysicalUsb` iOS targets when `idevice-host` is compiled in,
    /// auto-start is enabled, and this session has not already verified or attempted auto-start
    /// for `udid`. Never triggers for `DirectRunner`, `Simulator`, or when disabled.
    #[must_use]
    pub fn auto_start_candidate_udid(&self, ios: &IosDevice) -> Option<String> {
        let IosTarget::PhysicalUsb { udid, .. } = ios.target() else {
            return None;
        };
        if !host_stack_enabled() || !self.ios_auto_start_enabled() {
            return None;
        }
        if self.ios_runner_verified.contains(udid) || self.ios_auto_start_attempted.contains(udid) {
            return None;
        }
        Some(udid.clone())
    }

    /// Ensures `PapzIosRunner` is reachable before executing an iOS runner operation against a
    /// `PhysicalUsb` device.
    ///
    /// If `/health` is unreachable and `idevice-host` + auto-start are enabled, checks whether a
    /// managed daemon is already alive or spawns `current_exe() ios start --udid <udid> --daemon`
    /// once per session, waiting up to a bounded timeout for `/health` to become green.
    /// Guarded against recursion (`PAPZ_MOBILE_IOS_AUTO_START=0` on child + per-UDID attempt set)
    /// and never auto-starts under `#[cfg(test)]` or on `DirectRunner`/`Simulator` targets.
    pub async fn ensure_ios_runner_ready(&mut self, ios: &IosDevice) -> Result<()> {
        // Never spawn host processes in unit tests or for non-USB targets.
        if cfg!(test) {
            return Ok(());
        }
        let Some(udid) = self.auto_start_candidate_udid(ios) else {
            return Ok(());
        };

        // 1. Fast path: probe /health over usbmuxd first.
        let usb_client = ios
            .runner_client()
            .with_timeout(Duration::from_millis(800));
        if let Ok(h) = usb_client.health().await {
            if h.ok {
                self.ios_runner_verified.insert(udid);
                return Ok(());
            }
        }

        // 2. Mark UDID as attempted upfront so a failed/concurrent call never recurses or loops.
        self.ios_auto_start_attempted.insert(udid.clone());

        // 3. If a managed daemon is already alive for this UDID (e.g. still finishing boot),
        // wait briefly for its /health endpoint before spawning another.
        if let Some(existing) = read_live_ios_runner_state(&udid) {
            let local_client = PapzIosRunnerClient::new_tcp(&existing.host, existing.port)
                .with_timeout(Duration::from_millis(900));
            let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while tokio::time::Instant::now() < wait_deadline {
                if !is_process_alive(existing.pid) {
                    let _ = remove_ios_runner_state(&udid);
                    break;
                }
                if usb_client.health().await.is_ok_and(|h| h.ok)
                    || local_client.health().await.is_ok_and(|h| h.ok)
                {
                    self.ios_runner_verified.insert(udid);
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }

        // 4. Spawn `current_exe() ios start --udid <udid> --port <port> --daemon --timeout-secs 20`.
        // Capture child stdout/stderr so MCP stdio JSON-RPC frames are never polluted.
        let exe = std::env::current_exe()
            .context("failed to determine current papz-mobile executable for iOS runner auto-start")?;
        let runner_port = self.config.ios.runner_port;
        eprintln!(
            "[papz-mobile ios] PapzIosRunner /health unreachable on USB device {udid}; auto-starting managed runner daemon..."
        );

        let mut cmd = std::process::Command::new(&exe);
        cmd.args([
            "ios",
            "start",
            "--udid",
            &udid,
            "--port",
            &runner_port.to_string(),
            "--daemon",
            "--timeout-secs",
            "20",
            "--json",
        ])
        .env(PAPZ_MOBILE_IOS_AUTO_START_ENV, "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

        if let Some(usbmux) = self
            .config
            .ios
            .usbmuxd_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cmd.env(USBMUXD_ADDR_ENV, usbmux);
        }
        if let Some(ddi) = self
            .config
            .ios
            .ddi_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cmd.env(PAPZ_IOS_DDI_DIR_ENV, ddi);
        }

        let spawn_handle = tokio::task::spawn_blocking(move || cmd.output());
        let output = tokio::time::timeout(Duration::from_secs(26), spawn_handle)
            .await
            .map_err(|_| {
                anyhow!(
                    "timed out waiting for auto-started `papz-mobile ios start --udid {udid} --daemon` (inspect {})",
                    ios_runner_log_path(&udid).display()
                )
            })?
            .map_err(|e| anyhow!("iOS runner auto-start worker task failed: {e}"))?
            .with_context(|| {
                format!(
                    "failed to spawn `{}` for iOS runner auto-start on {udid}",
                    exe.display()
                )
            })?;

        if !output.status.success() {
            let stderr_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr_msg.is_empty() {
                format!("exit status {}", output.status)
            } else {
                stderr_msg
            };
            bail!(
                "auto-start of PapzIosRunner failed for USB device '{udid}': {detail} (log: {}; disable with {PAPZ_MOBILE_IOS_AUTO_START_ENV}=0)",
                ios_runner_log_path(&udid).display()
            );
        }

        // 5. Confirm /health is reachable over usbmuxd before returning to caller.
        let verify_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        while tokio::time::Instant::now() < verify_deadline {
            if usb_client.health().await.is_ok_and(|h| h.ok) {
                self.ios_runner_verified.insert(udid);
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        self.ios_runner_verified.insert(udid);
        Ok(())
    }

    /// Returns the active cross-platform device driver (`Android`, `Ios`, or `Remote`), selecting
    /// one on demand and transparently auto-starting the managed iOS runner on local `PhysicalUsb`
    /// devices when needed.
    pub async fn active_driver(&mut self, serial_override: Option<&str>) -> Result<ActiveDriver> {
        if self.remote_farm.is_some() {
            if let Some(s) = serial_override {
                if !self.device_resolved
                    || self.active_remote.as_ref().is_none_or(|r| r.serial() != s)
                {
                    Box::pin(self.select_device(Some(s))).await?;
                }
            } else if self.active_remote.is_none() || !self.device_resolved {
                Box::pin(self.select_device(None)).await?;
            }
            let rem = self
                .active_remote
                .clone()
                .ok_or_else(|| anyhow!("no active remote farm device selected"))?;
            return Ok(ActiveDriver::Remote(rem));
        }

        if let Some(s) = serial_override {
            if !self.device_resolved
                || self.active_serial.as_deref() != Some(s)
                || (!self.broker_managed && self.active_lease.is_none())
            {
                Box::pin(self.select_device(Some(s))).await?;
            }
        } else if self.active_serial.is_none()
            || !self.device_resolved
            || (!self.broker_managed && self.active_lease.is_none())
        {
            Box::pin(self.select_device(None)).await?;
        }
        if let Some(ios) = self.active_ios.clone() {
            Box::pin(self.ensure_ios_runner_ready(&ios)).await?;
            return Ok(ActiveDriver::Ios(ios));
        }
        let serial = self
            .active_serial
            .as_deref()
            .ok_or_else(|| anyhow!("no active device selected"))?;
        Ok(ActiveDriver::Android(self.adb.device(serial)))
    }

    /// Returns the active Android ADB device, failing cleanly when an iOS or remote device is selected.
    pub async fn active_device(&mut self, serial_override: Option<&str>) -> Result<AndroidDevice> {
        self.android_only_device(
            serial_override,
            "this command",
            "use an Android device or an iOS-supported command",
        )
        .await
    }

    /// Returns the active Android ADB device or an actionable platform-specific error naming `feature`.
    async fn android_only_device(
        &mut self,
        serial_override: Option<&str>,
        feature: &str,
        ios_hint: &str,
    ) -> Result<AndroidDevice> {
        match self.active_driver(serial_override).await? {
            ActiveDriver::Android(dev) => Ok(dev),
            ActiveDriver::Ios(ios) => bail!(
                "{feature} is Android-only; active target '{}' is iOS ({ios_hint})",
                ios.serial()
            ),
            ActiveDriver::Remote(rem) => bail!(
                "{feature} requires direct local Android ADB access; active target '{}' ({}) is connected via remote LAN Device Farm at {}",
                rem.serial(),
                rem.platform(),
                rem.endpoint_addr()
            ),
        }
    }

    /// Validates a LAN target and connects Wireless ADB.
    pub async fn connect_wireless(&self, host_port: &str) -> Result<String> {
        let verified = self.policy.validate_wireless_target(host_port)?;
        self.adb
            .connect_wireless(&verified)
            .await
            .context("wireless ADB connect failed")
    }

    /// Validates a LAN target and pairs Android 11+ Wireless Debugging.
    pub async fn pair_wireless(&self, host_port: &str, code: &str) -> Result<String> {
        let verified = self.policy.validate_wireless_target(host_port)?;
        self.adb
            .pair_wireless(&verified, code)
            .await
            .context("wireless ADB pair failed")
    }

    pub async fn disconnect_wireless(&self, host_port: &str) -> Result<String> {
        self.adb
            .disconnect_wireless(host_port)
            .await
            .context("wireless ADB disconnect failed")
    }

    pub async fn probe_details(&mut self, serial_override: Option<&str>) -> Result<DeviceDetails> {
        let info = self.select_device(serial_override).await?;
        let details = if let Some(rem) = self.active_remote.clone() {
            DeviceDriver::device_details(&rem).await?
        } else if let Some(ios) = self.active_ios.clone() {
            // Best-effort auto-start so `info` can populate screen geometry & bundle_id when possible.
            let _ = Box::pin(self.ensure_ios_runner_ready(&ios)).await;
            ios.device_details().await?
        } else {
            let dev = self.adb.device(&info.serial);
            dev.probe_details(info).await?
        };
        if let Some(dpi) = details.density_dpi {
            self.last_density_dpi = Some(dpi);
        }
        Ok(details)
    }

    async fn enforce_mutation_policy_driver(
        &mut self,
        action: &str,
        driver: &ActiveDriver,
    ) -> Result<()> {
        match driver {
            ActiveDriver::Android(dev) => self.enforce_mutation_policy(action, dev).await,
            ActiveDriver::Ios(ios) => {
                let lease_has_pkgs = self
                    .policy
                    .active_lease
                    .as_ref()
                    .map(|l| !l.claims.allowed_packages.is_empty())
                    .unwrap_or(false);
                let fg = if self.policy.enforce_package_allowlist || lease_has_pkgs {
                    self.last_snapshot().and_then(|s| s.package.clone())
                } else {
                    None
                };
                let fg = match fg {
                    Some(pkg) => Some(pkg),
                    None if self.policy.enforce_package_allowlist || lease_has_pkgs => ios
                        .runner_client()
                        .with_timeout(Duration::from_secs(2))
                        .health()
                        .await
                        .ok()
                        .and_then(|h| h.bundle_id),
                    None => None,
                };
                self.policy
                    .check_scoped_action(action, LeaseScope::Control, fg.as_deref())
                    .map_err(|e| anyhow!("{e}"))
            }
            ActiveDriver::Remote(_) => {
                let lease_has_pkgs = self
                    .policy
                    .active_lease
                    .as_ref()
                    .map(|l| !l.claims.allowed_packages.is_empty())
                    .unwrap_or(false);
                let fg = if self.policy.enforce_package_allowlist || lease_has_pkgs {
                    self.last_snapshot().and_then(|s| s.package.clone())
                } else {
                    None
                };
                self.policy
                    .check_scoped_action(action, LeaseScope::Control, fg.as_deref())
                    .map_err(|e| anyhow!("{e}"))
            }
        }
    }

    async fn enforce_read_policy_driver(
        &mut self,
        action: &str,
        driver: &ActiveDriver,
    ) -> Result<()> {
        match driver {
            ActiveDriver::Android(dev) => self.enforce_read_policy(action, dev).await,
            ActiveDriver::Ios(ios) => {
                let lease_has_pkgs = self
                    .policy
                    .active_lease
                    .as_ref()
                    .map(|l| !l.claims.allowed_packages.is_empty())
                    .unwrap_or(false);
                if !self.policy.require_lease && !lease_has_pkgs {
                    return Ok(());
                }
                let fg = if lease_has_pkgs {
                    self.last_snapshot().and_then(|s| s.package.clone()).or(
                        ios.runner_client()
                            .with_timeout(Duration::from_secs(2))
                            .health()
                            .await
                            .ok()
                            .and_then(|h| h.bundle_id),
                    )
                } else {
                    None
                };
                self.policy
                    .check_scoped_action(action, LeaseScope::ReadOnly, fg.as_deref())
                    .map_err(|e| anyhow!("{e}"))
            }
            ActiveDriver::Remote(_) => {
                let lease_has_pkgs = self
                    .policy
                    .active_lease
                    .as_ref()
                    .map(|l| !l.claims.allowed_packages.is_empty())
                    .unwrap_or(false);
                if !self.policy.require_lease && !lease_has_pkgs {
                    return Ok(());
                }
                let fg = if lease_has_pkgs {
                    self.last_snapshot().and_then(|s| s.package.clone())
                } else {
                    None
                };
                self.policy
                    .check_scoped_action(action, LeaseScope::ReadOnly, fg.as_deref())
                    .map_err(|e| anyhow!("{e}"))
            }
        }
    }

    /// Enforces Read-Only, Foreground Package Allowlist, and any active/required Signed Session Lease.
    async fn enforce_mutation_policy(&mut self, action: &str, dev: &AndroidDevice) -> Result<()> {
        let lease_has_pkgs = self
            .policy
            .active_lease
            .as_ref()
            .map(|l| !l.claims.allowed_packages.is_empty())
            .unwrap_or(false);
        let fg = if self.policy.enforce_package_allowlist || lease_has_pkgs {
            dev.foreground_app()
                .await
                .ok()
                .flatten()
                .map(|(pkg, _)| pkg)
        } else {
            None
        };
        self.policy
            .check_scoped_action(action, LeaseScope::Control, fg.as_deref())
            .map_err(|e| anyhow!("{e}"))
    }

    /// Enforces ReadOnly Session Lease & App-Package Fence before capturing screenshots or UI trees
    /// (prevents capturing personal/banking/email apps when a self-signed lease is scoped to one app).
    async fn enforce_read_policy(&mut self, action: &str, dev: &AndroidDevice) -> Result<()> {
        let lease_has_pkgs = self
            .policy
            .active_lease
            .as_ref()
            .map(|l| !l.claims.allowed_packages.is_empty())
            .unwrap_or(false);
        if !self.policy.require_lease && !lease_has_pkgs {
            return Ok(());
        }
        let fg = if lease_has_pkgs {
            dev.foreground_app()
                .await
                .ok()
                .flatten()
                .map(|(pkg, _)| pkg)
        } else {
            None
        };
        self.policy
            .check_scoped_action(action, LeaseScope::ReadOnly, fg.as_deref())
            .map_err(|e| anyhow!("{e}"))
    }

    /// Captures raw platform UI hierarchy (Android UIAutomator XML or iOS AX tree JSON) while
    /// enforcing read policy and ensuring any managed iOS runner is started. Used by `LocalFarmBackend`.
    pub async fn dump_ui_hierarchy_raw(
        &mut self,
        serial_override: Option<&str>,
        display_id: Option<u32>,
    ) -> Result<String> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("snapshot", &driver).await?;
        let effective_did = display_id.or_else(|| self.active_display_id());
        match &driver {
            ActiveDriver::Android(dev) => match effective_did {
                Some(did) => Ok(dev.dump_ui_xml_on_display(did).await?),
                None => Ok(dev.dump_ui_xml().await?),
            },
            ActiveDriver::Ios(ios) => Ok(DeviceDriver::dump_ui_hierarchy(ios, None).await?),
            ActiveDriver::Remote(rem) => {
                let did = if rem.platform() == Platform::Android {
                    effective_did
                } else {
                    None
                };
                Ok(DeviceDriver::dump_ui_hierarchy(rem, did).await?)
            }
        }
    }

    async fn parse_remote_snapshot(
        &mut self,
        rem: &RemoteDevice,
        active_did: Option<u32>,
        include_all: bool,
    ) -> Result<UiSnapshot> {
        let did = if rem.platform() == Platform::Android {
            active_did
        } else {
            None
        };
        let raw = DeviceDriver::dump_ui_hierarchy(rem, did).await?;
        match rem.platform() {
            Platform::Ios => {
                let fallback_scale = remote_ios_scale_factor(rem, self.last_density_dpi);
                let snap = parse_ios_ax_tree_json(&raw, fallback_scale)?;
                if let Some(sf) = snap.scale_factor {
                    self.last_density_dpi = Some((sf * 160.0).round() as u32);
                }
                Ok(snap)
            }
            Platform::Android => {
                let (sw, sh) = self
                    .resolve_driver_geometry(&ActiveDriver::Remote(rem.clone()))
                    .await;
                Ok(parse_android_ui_xml(
                    &raw,
                    &self.policy,
                    ParseUiOptions {
                        screen_width: sw,
                        screen_height: sh,
                        include_all,
                    },
                )?)
            }
        }
    }

    /// Captures a semantic UI snapshot (Android XML via `roxmltree` or iOS AX JSON via `PapzIosRunner`)
    /// and returns `(snapshot, formatted)`.
    pub async fn snapshot(
        &mut self,
        serial_override: Option<&str>,
        diff: bool,
        include_all: bool,
        max_chars: Option<usize>,
    ) -> Result<(UiSnapshot, String)> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("snapshot", &driver).await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }
        let active_did = self.active_display_id();
        let serial = driver.serial().to_string();

        let mut snap = match &driver {
            ActiveDriver::Android(dev) => {
                let (sw, sh, _) = self.resolve_display_geometry(dev).await;
                let xml = match active_did {
                    Some(did) => dev.dump_ui_xml_on_display(did).await?,
                    None => dev.dump_ui_xml().await?,
                };
                parse_android_ui_xml(
                    &xml,
                    &self.policy,
                    ParseUiOptions {
                        screen_width: sw,
                        screen_height: sh,
                        include_all,
                    },
                )?
            }
            ActiveDriver::Ios(ios) => {
                let snap = ios.snapshot_with_options(None).await?;
                if let Some(sf) = snap.scale_factor {
                    self.last_density_dpi = Some((sf * 160.0).round() as u32);
                }
                snap
            }
            ActiveDriver::Remote(rem) => {
                self.parse_remote_snapshot(rem, active_did, include_all)
                    .await?
            }
        };
        if let Some(did) = active_did {
            if driver.platform() == Platform::Android {
                snap.display_id = Some(did);
            }
        }

        let limit = max_chars.unwrap_or(self.config.capture.max_snapshot_chars);
        let formatted = if diff {
            if let Some(prev) = self.last_snapshot() {
                format_snapshot_diff(prev, &snap, limit)
            } else {
                format_snapshot(&snap, limit)
            }
        } else {
            format_snapshot(&snap, limit)
        };
        self.active_tab_state_mut().last_snapshot = Some(snap.clone());
        save_cached_snapshot(&serial, active_did, &snap);
        Ok((snap, formatted))
    }

    /// Captures a post-action semantic delta with hardware frame-idle probing, empty-transition
    /// re-read protection, and ephemeral Toast/accessibility event piggybacking.
    pub async fn capture_action_delta(
        &mut self,
        serial_override: Option<&str>,
        prev: Option<&UiSnapshot>,
        max_chars: Option<usize>,
    ) -> Result<CompactDelta> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("snapshot", &driver).await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }
        let active_did = self.active_display_id();
        let serial = driver.serial().to_string();

        let mut snap = match &driver {
            ActiveDriver::Android(dev) => {
                // 1. Bounded (<=300ms) gfxinfo frame-idle settle probe when foreground package is known.
                let known_pkg = prev
                    .and_then(|s| s.package.as_deref())
                    .or_else(|| self.last_snapshot().and_then(|s| s.package.as_deref()))
                    .map(ToString::to_string);
                if let Some(pkg) = known_pkg.as_deref() {
                    let probe_deadline = Instant::now() + Duration::from_millis(300);
                    if let Ok(mut prev_frames) = dev.gfxinfo_frame_count(pkg).await {
                        while Instant::now() < probe_deadline {
                            let remaining =
                                probe_deadline.saturating_duration_since(Instant::now());
                            let step = remaining.min(Duration::from_millis(45));
                            if step.is_zero() {
                                break;
                            }
                            tokio::time::sleep(step).await;
                            match dev.gfxinfo_frame_count(pkg).await {
                                Ok(cur_frames) if cur_frames == prev_frames => break,
                                Ok(cur_frames) => prev_frames = cur_frames,
                                Err(_) => break,
                            }
                        }
                    }
                }

                // 2. Capture fresh accessibility snapshot; re-read once after 180ms if mid-transition.
                let (sw, sh, _) = self.resolve_display_geometry(dev).await;
                let xml = match active_did {
                    Some(did) => dev.dump_ui_xml_on_display(did).await?,
                    None => dev.dump_ui_xml().await?,
                };
                let mut snap = parse_android_ui_xml(
                    &xml,
                    &self.policy,
                    ParseUiOptions {
                        screen_width: sw,
                        screen_height: sh,
                        include_all: false,
                    },
                )?;
                if snap.nodes.len() <= 2 && snap.blocking_dialog.is_none() {
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    let retry_res = match active_did {
                        Some(did) => dev.dump_ui_xml_on_display(did).await,
                        None => dev.dump_ui_xml().await,
                    };
                    if let Ok(retry_xml) = retry_res {
                        if let Ok(retry_snap) = parse_android_ui_xml(
                            &retry_xml,
                            &self.policy,
                            ParseUiOptions {
                                screen_width: sw,
                                screen_height: sh,
                                include_all: false,
                            },
                        ) {
                            snap = retry_snap;
                        }
                    }
                }
                if let Some(did) = active_did {
                    snap.display_id = Some(did);
                }
                snap
            }
            ActiveDriver::Ios(ios) => {
                // Brief settle wait so UIKit/SwiftUI transitions finish before XCTest snapshot.
                tokio::time::sleep(Duration::from_millis(90)).await;
                let mut snap = ios.snapshot_with_options(None).await?;
                if snap.nodes.len() <= 1 && snap.blocking_dialog.is_none() {
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    if let Ok(retry) = ios.snapshot_with_options(None).await {
                        snap = retry;
                    }
                }
                snap
            }
            ActiveDriver::Remote(rem) => {
                tokio::time::sleep(Duration::from_millis(90)).await;
                let mut snap = self.parse_remote_snapshot(rem, active_did, false).await?;
                if snap.nodes.len() <= 1 && snap.blocking_dialog.is_none() {
                    tokio::time::sleep(Duration::from_millis(180)).await;
                    if let Ok(retry) = self.parse_remote_snapshot(rem, active_did, false).await {
                        snap = retry;
                    }
                }
                snap
            }
        };

        if let Some(did) = active_did {
            if driver.platform() == Platform::Android {
                snap.display_id = Some(did);
            }
        }
        self.active_tab_state_mut().last_snapshot = Some(snap.clone());
        save_cached_snapshot(&serial, active_did, &snap);

        // 3. Build UTF-8 byte-smallest delta (diff vs full) and merge up to 3 unique sanitized toasts.
        let limit = max_chars.unwrap_or(self.config.capture.max_snapshot_chars);
        let mut delta = format_best_delta(prev, &snap, limit);
        if matches!(driver, ActiveDriver::Android(_)) {
            if let Ok((_, events)) = self.recent_events(serial_override, None).await {
                for ev in events {
                    if delta.status_text.len() >= 3 {
                        break;
                    }
                    let clean = ev.text.trim();
                    if !clean.is_empty() && !delta.status_text.iter().any(|s| s == clean) {
                        delta.status_text.push(clean.to_string());
                    }
                }
            }
        }
        Ok(delta)
    }

    /// Resolves a semantic ref (`e12` / `12`) from memory or from the cross-process CLI ref cache.
    fn resolve_cached_ref_node(&mut self, serial: &str, ref_id: &str) -> Result<UiNode> {
        let active_did = self.active_display_id();
        if self.active_tab_state().last_snapshot.is_none() {
            if let Some(cached) = load_cached_snapshot(serial, active_did) {
                self.active_tab_state_mut().last_snapshot = Some(cached);
            }
        }
        let snap = self.active_tab_state().last_snapshot.as_ref().ok_or_else(|| {
            anyhow!("no cached snapshot; run `papz-mobile snap` or `annotate` before targeting ref '{ref_id}'")
        })?;
        let node = snap
            .find_ref(ref_id)
            .ok_or_else(|| anyhow!("ref '{ref_id}' not found in last snapshot (run `papz-mobile snap` to refresh)"))?;
        Ok(node.clone())
    }

    fn resolve_cached_ref(&mut self, serial: &str, ref_id: &str) -> Result<(i32, i32)> {
        Ok(self.resolve_cached_ref_node(serial, ref_id)?.bounds.center())
    }

    /// Resolves a stable `UiSelector` against a live accessibility snapshot.
    async fn resolve_selector_node(
        &mut self,
        serial_override: Option<&str>,
        selector: &UiSelector,
    ) -> Result<UiNode> {
        let (snap, _) = Box::pin(self.snapshot(serial_override, false, false, None)).await?;
        find_by_selector(&snap, selector).cloned().ok_or_else(|| {
            anyhow!(
                "selector did not match any visible UI node (text={:?}, resource_id={:?}, test_tag={:?}, role={:?}, index={})",
                selector.text,
                selector.resource_id,
                selector.test_tag,
                selector.role,
                selector.index
            )
        })
    }

    async fn resolve_target_coords(
        &mut self,
        serial_override: Option<&str>,
        serial: &str,
        ref_id: Option<&str>,
        selector: Option<&UiSelector>,
        coords: Option<(i32, i32)>,
        action: &str,
    ) -> Result<(i32, i32)> {
        if let Some(r) = ref_id {
            self.resolve_cached_ref(serial, r)
        } else if let Some(sel) = selector {
            Ok(self
                .resolve_selector_node(serial_override, sel)
                .await?
                .bounds
                .center())
        } else if let Some((x, y)) = coords {
            Ok((x, y))
        } else {
            bail!("{action} requires ref_id, selector, or (x, y) coordinates")
        }
    }

    /// Polls semantic snapshots until a node matching `query` appears (or timeout expires).
    pub async fn wait_for(
        &mut self,
        serial_override: Option<&str>,
        query: &str,
        timeout_ms: u64,
        poll_ms: u64,
    ) -> Result<WaitMatch> {
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            bail!("wait-for query cannot be empty");
        }
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_millis(timeout_ms.clamp(250, 120_000));
        let poll = Duration::from_millis(poll_ms.clamp(100, 5_000));
        let mut attempts = 0usize;

        loop {
            attempts += 1;
            let (snap, _) = self.snapshot(serial_override, false, true, None).await?;
            if let Some(node) = snap.nodes.iter().find(|n| {
                n.ref_id.eq_ignore_ascii_case(&needle)
                    || n.label.to_ascii_lowercase().contains(&needle)
                    || n.resource_id.to_ascii_lowercase().contains(&needle)
            }) {
                let (cx, cy) = node.bounds.center();
                return Ok(WaitMatch {
                    ref_id: node.ref_id.clone(),
                    role: node.role.clone(),
                    label: node.label.clone(),
                    center_x: cx,
                    center_y: cy,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    attempts,
                });
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out after {}ms ({attempts} polls) waiting for {query:?}",
                    t0.elapsed().as_millis()
                );
            }
            tokio::time::sleep(poll).await;
        }
    }

    /// Deterministic assertion that `text` is present (or absent when `absent == true`) on screen.
    pub async fn assert_text(
        &mut self,
        serial_override: Option<&str>,
        text: &str,
        absent: bool,
    ) -> Result<String> {
        let needle = text.trim().to_ascii_lowercase();
        if needle.is_empty() {
            bail!("assert-text target cannot be empty");
        }
        let (snap, _) = self.snapshot(serial_override, false, true, None).await?;
        let found = snap.nodes.iter().find(|n| {
            n.label.to_ascii_lowercase().contains(&needle)
                || n.resource_id.to_ascii_lowercase().contains(&needle)
        });

        match (absent, found) {
            (false, Some(node)) => Ok(format!(
                "found {} ({:?}) matching {:?}",
                node.ref_id, node.label, text
            )),
            (false, None) => bail!(
                "assertion failed: expected text {text:?} not found across {} UI nodes",
                snap.nodes.len()
            ),
            (true, None) => Ok(format!(
                "confirmed absent: {text:?} not in {} UI nodes",
                snap.nodes.len()
            )),
            (true, Some(node)) => bail!(
                "assertion failed: expected {text:?} to be absent, but found {} ({:?})",
                node.ref_id,
                node.label
            ),
        }
    }

    /// Polls semantic snapshots until a node matching `selector` appears (or timeout expires).
    pub async fn wait_for_selector(
        &mut self,
        serial_override: Option<&str>,
        selector: &UiSelector,
        timeout_ms: u64,
        poll_ms: u64,
    ) -> Result<WaitMatch> {
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_millis(timeout_ms.clamp(250, 120_000));
        let poll = Duration::from_millis(poll_ms.clamp(100, 5_000));
        let mut attempts = 0usize;

        loop {
            attempts += 1;
            let (snap, _) = self.snapshot(serial_override, false, true, None).await?;
            if let Some(node) = find_by_selector(&snap, selector) {
                let (cx, cy) = node.bounds.center();
                return Ok(WaitMatch {
                    ref_id: node.ref_id.clone(),
                    role: node.role.clone(),
                    label: node.label.clone(),
                    center_x: cx,
                    center_y: cy,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    attempts,
                });
            }
            if Instant::now() >= deadline {
                bail!(
                    "timed out after {}ms ({attempts} polls) waiting for selector (text={:?}, resource_id={:?}, test_tag={:?}, role={:?}, regex={:?})",
                    t0.elapsed().as_millis(),
                    selector.text,
                    selector.resource_id,
                    selector.test_tag,
                    selector.role,
                    selector.regex
                );
            }
            tokio::time::sleep(poll).await;
        }
    }

    /// Deterministic assertion that a node matching `selector` is present (or absent when `absent == true`).
    pub async fn assert_selector(
        &mut self,
        serial_override: Option<&str>,
        selector: &UiSelector,
        absent: bool,
    ) -> Result<String> {
        let (snap, _) = self.snapshot(serial_override, false, true, None).await?;
        let found = find_by_selector(&snap, selector);
        match (absent, found) {
            (false, Some(node)) => Ok(format!(
                "found {} ({} {:?}) matching selector",
                node.ref_id, node.role, node.label
            )),
            (false, None) => bail!(
                "assertion failed: selector (text={:?}, resource_id={:?}, test_tag={:?}, role={:?}, regex={:?}) not found across {} UI nodes",
                selector.text,
                selector.resource_id,
                selector.test_tag,
                selector.role,
                selector.regex,
                snap.nodes.len()
            ),
            (true, None) => Ok(format!(
                "confirmed selector absent across {} UI nodes",
                snap.nodes.len()
            )),
            (true, Some(node)) => bail!(
                "assertion failed: expected selector to be absent, but found {} ({} {:?})",
                node.ref_id,
                node.role,
                node.label
            ),
        }
    }

    /// Captures a raw PNG screenshot, optionally waiting until `dHash` settles across frames.
    pub async fn capture_raw_png(
        &mut self,
        serial_override: Option<&str>,
        wait_settle: bool,
    ) -> Result<Vec<u8>> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("screenshot", &driver)
            .await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }
        let display_id = self.active_display_id();
        if !wait_settle {
            return grab_driver_raw_png(&driver, display_id).await;
        }

        let quiet = Duration::from_millis(self.config.capture.settle_quiet_ms);
        let deadline = Instant::now() + Duration::from_millis(self.config.capture.settle_timeout_ms);
        let max_hamming = self.config.capture.settle_max_hamming;

        let mut latest = grab_driver_raw_png(&driver, display_id).await?;
        let mut prev_hash = compute_dhash(&latest).unwrap_or_default();
        while Instant::now() < deadline {
            tokio::time::sleep(quiet).await;
            let next = grab_driver_raw_png(&driver, display_id).await?;
            let next_hash = compute_dhash(&next).unwrap_or_default();
            let dist = dhash_distance(&prev_hash, &next_hash);
            latest = next;
            if dist <= max_hamming {
                break;
            }
            prev_hash = next_hash;
        }
        Ok(latest)
    }

    /// Captures and encodes a screenshot (Android virtual-display smart-diff WebP -> on-device
    /// `SCREENCAP_WEBP` fast-path -> `piccy` fallback; iOS runner PNG -> `piccy`), optionally
    /// writing safely to disk.
    pub async fn screenshot(
        &mut self,
        serial_override: Option<&str>,
        format: Option<&str>,
        quality: Option<u8>,
        max_dimension: Option<u32>,
        wait_settle: bool,
        save_path: Option<&Path>,
    ) -> Result<EncodedImage> {
        let fmt = format
            .unwrap_or(&self.config.capture.default_format)
            .to_string();
        let qual = quality.unwrap_or(self.config.capture.default_quality);
        let max_dim = max_dimension.unwrap_or(self.config.capture.default_max_dimension);

        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("screenshot", &driver)
            .await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }

        // Fast path for WebP on Android: virtual displays use push ImageReader smart-diff,
        // physical Display 0 uses 64-bit FNV-1a smart-diff `SCREENCAP_WEBP` (with legacy fallback).
        // iOS uses on-device `vImage` + `304 Not Modified` when available, falling back to `piccy`.
        let encoded = match &driver {
            ActiveDriver::Android(dev)
                if !wait_settle && !fmt.eq_ignore_ascii_case("png") =>
            {
                if let Some(did) = self.active_display_id() {
                    if let Ok(img) = self
                        .capture_virtual_display_webp(dev, did, qual, max_dim)
                        .await
                    {
                        img
                    } else {
                        let raw_png = self.capture_raw_png(serial_override, false).await?;
                        encode_for_agent(&raw_png, &fmt, qual, max_dim)?
                    }
                } else if let Ok(img) = self.capture_display0_smart_webp(dev, qual, max_dim).await {
                    img
                } else {
                    let _ = dev.ensure_helper().await;
                    if let Ok((w, h, webp)) = dev.helper_screencap_webp(max_dim, qual).await {
                        wrap_preencoded_webp(w, h, webp)
                    } else {
                        let raw_png = self.capture_raw_png(serial_override, false).await?;
                        encode_for_agent(&raw_png, &fmt, qual, max_dim)?
                    }
                }
            }
            ActiveDriver::Ios(ios) if !wait_settle => {
                if let Ok(img) = self
                    .capture_ios_optimized_encoded(ios, &fmt, qual, max_dim)
                    .await
                {
                    img
                } else {
                    let raw_png = self.capture_raw_png(serial_override, false).await?;
                    encode_for_agent(&raw_png, &fmt, qual, max_dim)?
                }
            }
            _ => {
                let raw_png = self.capture_raw_png(serial_override, wait_settle).await?;
                encode_for_agent(&raw_png, &fmt, qual, max_dim)?
            }
        };
        if let Some(path) = save_path {
            save_output_bytes(path, &encoded.bytes)?;
        }
        Ok(encoded)
    }

    /// Captures a screenshot with optional ref-bounds or explicit pixel-region cropping,
    /// returning both the encoded image and its exact `CoordScaleHint` for tap-coordinate mapping.
    #[allow(clippy::too_many_arguments)]
    pub async fn screenshot_cropped(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        clip: Option<CropRegion>,
        format: Option<&str>,
        quality: Option<u8>,
        max_dimension: Option<u32>,
        wait_settle: bool,
        save_path: Option<&Path>,
    ) -> Result<(EncodedImage, CoordScaleHint)> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("screenshot", &driver)
            .await?;
        let serial = driver.serial().to_string();

        let crop_rect: Option<Rect> = if let Some(r) = ref_id {
            let node = self.resolve_cached_ref_node(&serial, r)?;
            // iOS snapshots store bounds in logical points (`pt`), whereas PNG screenshots are
            // captured in physical Retina pixels (`pt * scale_factor`, e.g. 2.0x on iPad 6th gen).
            let rect = match self.last_snapshot() {
                Some(snap) if snap.coord_unit == Some(CoordUnit::LogicalPt) => {
                    let sf = snap.scale_factor.unwrap_or_else(|| match &driver {
                        ActiveDriver::Ios(ios) => ios.scale_factor(),
                        ActiveDriver::Remote(rem) if rem.platform() == Platform::Ios => {
                            remote_ios_scale_factor(rem, self.last_density_dpi)
                        }
                        ActiveDriver::Android(_) | ActiveDriver::Remote(_) => 1.0,
                    });
                    scale_rect_pt_to_px(node.bounds, sf)
                }
                _ => node.bounds,
            };
            Some(rect)
        } else {
            clip.map(|reg| {
                let x1 = reg.x.saturating_add(reg.width).min(i32::MAX as u32) as i32;
                let y1 = reg.y.saturating_add(reg.height).min(i32::MAX as u32) as i32;
                Rect::new(
                    reg.x.min(i32::MAX as u32) as i32,
                    reg.y.min(i32::MAX as u32) as i32,
                    x1,
                    y1,
                )
            })
        };

        let fmt = format
            .unwrap_or(&self.config.capture.default_format)
            .to_string();
        let qual = quality.unwrap_or(self.config.capture.default_quality);
        let max_dim = max_dimension.unwrap_or(self.config.capture.default_max_dimension);

        // Fast path for uncropped WebP on Android when screen dimensions are available on-device.
        let (encoded, hint) = match &driver {
            ActiveDriver::Android(dev)
                if crop_rect.is_none() && !wait_settle && !fmt.eq_ignore_ascii_case("png") =>
            {
                if let Some(did) = self.active_display_id() {
                    let (mut orig_w, mut orig_h, _) = self.resolve_display_geometry(dev).await;
                    if let Ok(img) = self
                        .capture_virtual_display_webp(dev, did, qual, max_dim)
                        .await
                    {
                        if orig_w == 0 || orig_h == 0 {
                            orig_w = img.width;
                            orig_h = img.height;
                        }
                        let hint =
                            compute_coord_scale_hint(orig_w, orig_h, img.width, img.height, None);
                        (img, hint)
                    } else {
                        let raw_png = self.capture_raw_png(serial_override, false).await?;
                        crop_and_prepare_screenshot(&raw_png, None, &fmt, qual, max_dim)?
                    }
                } else {
                    let _ = dev.ensure_helper().await;
                    if let (Ok((mut orig_w, mut orig_h)), Ok(img)) = (
                        dev.screen_size().await,
                        self.capture_display0_smart_webp(dev, qual, max_dim).await,
                    ) {
                        if orig_w > 0 && orig_h > 0 {
                            if (orig_w > orig_h) != (img.width > img.height) {
                                std::mem::swap(&mut orig_w, &mut orig_h);
                            }
                            let hint = compute_coord_scale_hint(
                                orig_w, orig_h, img.width, img.height, None,
                            );
                            (img, hint)
                        } else {
                            let raw_png = self.capture_raw_png(serial_override, false).await?;
                            crop_and_prepare_screenshot(&raw_png, None, &fmt, qual, max_dim)?
                        }
                    } else {
                        let raw_png = self.capture_raw_png(serial_override, false).await?;
                        crop_and_prepare_screenshot(&raw_png, None, &fmt, qual, max_dim)?
                    }
                }
            }
            _ => {
                let raw_png = self.capture_raw_png(serial_override, wait_settle).await?;
                crop_and_prepare_screenshot(&raw_png, crop_rect, &fmt, qual, max_dim)?
            }
        };

        if let Some(path) = save_path {
            save_output_bytes(path, &encoded.bytes)?;
        }
        Ok((encoded, hint))
    }

    /// Captures a token-budgeted lossless WebP observation bundle (`overview`, `agent`,
    /// `dirty_crop`, GUI-Geass `dual`, or `native`) with automatic 64×64 tile smart-diff
    /// against the prior frame and zero-token `UNCHANGED` short-circuiting.
    pub async fn screenshot_preset(
        &mut self,
        serial_override: Option<&str>,
        preset: ObservationPreset,
        wait_settle: bool,
        save_path: Option<&Path>,
    ) -> Result<ObservationBundle> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("screenshot", &driver)
            .await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }

        // Fast path: on-device hash/sequence UNCHANGED skip (zero encode, zero bytes over Wi-Fi/USB,
        // zero Gemini tokens) and compact lossless WebP / on-device JPEG transfer when changed.
        let raw_frame: Vec<u8> = match &driver {
            ActiveDriver::Android(dev) if !wait_settle => {
                let did = self.active_display_id();
                let _ = dev.ensure_helper().await;
                let if_newer = if self.last_observation_frame.is_some() {
                    self.active_tab_state().last_preset_seq
                } else {
                    0
                };
                match dev.screencap_webp_if_newer(did, 100, 0, if_newer).await {
                    Ok(papz_mobile_adb::SmartFrame { unchanged: true, .. })
                        if self.last_observation_frame.is_some() =>
                    {
                        let (w, h, rgba) = self
                            .last_observation_frame
                            .as_ref()
                            .map(|(w, h, r)| (*w, *h, r.clone()))
                            .unwrap_or_default();
                        return Ok(ObservationBundle {
                            preset,
                            unchanged: true,
                            surface_width: w,
                            surface_height: h,
                            total_est_gemini_tokens: 0,
                            images: Vec::new(),
                            upright_rgba: rgba,
                        });
                    }
                    Ok(papz_mobile_adb::SmartFrame {
                        seq,
                        unchanged: false,
                        webp: Some(bytes),
                    }) => {
                        self.active_tab_state_mut().last_preset_seq = seq;
                        bytes
                    }
                    _ => self.capture_raw_png(serial_override, false).await?,
                }
            }
            ActiveDriver::Ios(ios) if !wait_settle => {
                let if_hash = if self.last_observation_frame.is_some() {
                    self.active_tab_state().last_ios_preset_hash.clone()
                } else {
                    None
                };
                let (req_max, req_fmt, req_q) = match preset {
                    ObservationPreset::Overview => (768, "jpeg", 90),
                    ObservationPreset::Agent => (1280, "jpeg", 90),
                    ObservationPreset::DirtyCrop
                    | ObservationPreset::Dual
                    | ObservationPreset::Native => (0, "png", 100),
                };
                match ios
                    .capture_screenshot_optimized(req_max, req_fmt, req_q, if_hash.as_deref())
                    .await
                {
                    Ok(IosOptimizedShot::Unchanged { .. })
                        if self.last_observation_frame.is_some() =>
                    {
                        let (w, h, rgba) = self
                            .last_observation_frame
                            .as_ref()
                            .map(|(w, h, r)| (*w, *h, r.clone()))
                            .unwrap_or_default();
                        return Ok(ObservationBundle {
                            preset,
                            unchanged: true,
                            surface_width: w,
                            surface_height: h,
                            total_est_gemini_tokens: 0,
                            images: Vec::new(),
                            upright_rgba: rgba,
                        });
                    }
                    Ok(IosOptimizedShot::Image { bytes, hash, .. }) => {
                        self.active_tab_state_mut().last_ios_preset_hash = hash;
                        bytes
                    }
                    _ => self.capture_raw_png(serial_override, false).await?,
                }
            }
            _ => self.capture_raw_png(serial_override, wait_settle).await?,
        };

        let prev = self
            .last_observation_frame
            .as_ref()
            .map(|(w, h, rgba)| (*w, *h, rgba.as_slice()));
        let bundle = build_observation_bundle(&raw_frame, prev, preset)?;
        self.last_observation_frame = Some((
            bundle.surface_width,
            bundle.surface_height,
            bundle.upright_rgba.clone(),
        ));
        if let Some(path) = save_path {
            if let Some(first) = bundle.images.first() {
                save_output_bytes(path, &first.image.bytes)?;
            }
        }
        Ok(bundle)
    }

    /// Captures both screenshot and UI hierarchy, drawing Set-of-Mark `[1]..[N]` badges.
    pub async fn annotate(
        &mut self,
        serial_override: Option<&str>,
        format: Option<&str>,
        quality: Option<u8>,
        max_dimension: Option<u32>,
        max_marks: usize,
        save_path: Option<&Path>,
    ) -> Result<(UiSnapshot, AnnotatedScreen)> {
        let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
        let raw_png = self.capture_raw_png(serial_override, false).await?;
        let fmt = format.unwrap_or(&self.config.capture.default_format);
        let qual = quality.unwrap_or(self.config.capture.default_quality);
        let max_dim = max_dimension.unwrap_or(self.config.capture.default_max_dimension);

        // Render boxes at physical Retina pixel coordinates while preserving tap-ready
        // logical-point `(x, y)` centers on iOS (and 1:1 physical pixels on Android).
        let annotated =
            annotate_set_of_mark_for_snapshot(&raw_png, &snap, fmt, qual, max_dim, max_marks)?;
        if let Some(path) = save_path {
            save_output_bytes(path, &annotated.image.bytes)?;
        }
        Ok((snap, annotated))
    }

    /// Taps by snapshot ref (`e5` / `5`) OR raw `(x, y)` coordinates, optionally as a long-press.
    pub async fn tap(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        coords: Option<(i32, i32)>,
        long_press_ms: Option<u32>,
    ) -> Result<(i32, i32)> {
        self.tap_ex(serial_override, ref_id, None, coords, false, long_press_ms)
            .await
    }

    /// Taps, double-taps, or long-presses a target specified by snapshot ref, `UiSelector`, or `(x, y)`.
    pub async fn tap_ex(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        selector: Option<&UiSelector>,
        coords: Option<(i32, i32)>,
        double_tap: bool,
        long_press_ms: Option<u32>,
    ) -> Result<(i32, i32)> {
        let driver = self.active_driver(serial_override).await?;
        let action_name = if double_tap { "double_tap" } else { "tap" };
        self.enforce_mutation_policy_driver(action_name, &driver)
            .await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }
        let serial = driver.serial().to_string();

        let (x, y) = self
            .resolve_target_coords(serial_override, &serial, ref_id, selector, coords, action_name)
            .await?;

        match &driver {
            ActiveDriver::Android(dev) => {
                if let Some(did) = self.active_display_id() {
                    if double_tap {
                        dev.double_tap_on_display(x, y, did).await?;
                    } else if let Some(ms) = long_press_ms {
                        let hold = ms.clamp(250, 5_000);
                        if dev.ensure_helper().await.is_err()
                            || dev.helper_tap_on_display(x, y, hold, did).await.is_err()
                        {
                            dev.swipe_on_display(x, y, x, y, hold, did).await?;
                        }
                    } else {
                        dev.tap_on_display(x, y, did).await?;
                    }
                } else if double_tap {
                    dev.double_tap(x, y).await?;
                } else if let Some(ms) = long_press_ms {
                    dev.long_press(x, y, ms).await?;
                } else {
                    dev.tap(x, y).await?;
                }
            }
            ActiveDriver::Ios(ios) => {
                if double_tap {
                    ios.double_tap(x, y).await?;
                } else if let Some(ms) = long_press_ms {
                    ios.long_press(x, y, ms).await?;
                } else {
                    DeviceDriver::tap(ios, x, y, None).await?;
                }
            }
            ActiveDriver::Remote(rem) => {
                let did = if rem.platform() == Platform::Android {
                    self.active_display_id()
                } else {
                    None
                };
                if double_tap {
                    DeviceDriver::tap(rem, x, y, did).await?;
                    tokio::time::sleep(Duration::from_millis(70)).await;
                    DeviceDriver::tap(rem, x, y, did).await?;
                } else if let Some(ms) = long_press_ms {
                    let hold = ms.clamp(250, 5_000);
                    DeviceDriver::swipe(rem, x, y, x, y, hold, did).await?;
                } else {
                    DeviceDriver::tap(rem, x, y, did).await?;
                }
            }
        }
        Ok((x, y))
    }

    /// Double-taps a target specified by snapshot ref, `UiSelector`, or raw `(x, y)` coordinates.
    pub async fn double_tap(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        selector: Option<&UiSelector>,
        coords: Option<(i32, i32)>,
    ) -> Result<(i32, i32)> {
        self.tap_ex(serial_override, ref_id, selector, coords, true, None)
            .await
    }

    /// Performs a long-press drag between two refs OR explicit `(x1, y1, x2, y2)` coordinates.
    pub async fn drag(
        &mut self,
        serial_override: Option<&str>,
        from_ref: Option<&str>,
        to_ref: Option<&str>,
        coords: Option<(i32, i32, i32, i32)>,
        duration_ms: u32,
    ) -> Result<(i32, i32, i32, i32)> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("drag", &driver).await?;
        let serial = driver.serial().to_string();

        let (x1, y1, x2, y2) = if let (Some(from_r), Some(to_r)) = (from_ref, to_ref) {
            let (sx, sy) = self.resolve_cached_ref(&serial, from_r)?;
            let (ex, ey) = self.resolve_cached_ref(&serial, to_r)?;
            (sx, sy, ex, ey)
        } else if let Some(c) = coords {
            c
        } else {
            bail!("drag requires either (from_ref, to_ref) or explicit (x1, y1, x2, y2) coordinates");
        };

        match &driver {
            ActiveDriver::Android(dev) => dev.drag(x1, y1, x2, y2, duration_ms).await?,
            ActiveDriver::Ios(ios) => ios.drag(x1, y1, x2, y2, duration_ms).await?,
            ActiveDriver::Remote(rem) => {
                let did = if rem.platform() == Platform::Android {
                    self.active_display_id()
                } else {
                    None
                };
                DeviceDriver::swipe(rem, x1, y1, x2, y2, duration_ms, did).await?;
            }
        }
        Ok((x1, y1, x2, y2))
    }

    /// Performs a 2-finger pinch/zoom centered on a snapshot ref, explicit `(cx, cy)`, or screen center.
    pub async fn pinch(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        center: Option<(i32, i32)>,
        start_dist: u32,
        end_dist: u32,
        duration_ms: u32,
    ) -> Result<(i32, i32)> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("pinch", &driver)
            .await?;
        let serial = driver.serial().to_string();

        let (cx, cy) = if let Some(r) = ref_id {
            self.resolve_cached_ref(&serial, r)?
        } else if let Some(pt) = center {
            pt
        } else {
            let (w, h) = self.resolve_driver_geometry(&driver).await;
            ((w / 2) as i32, (h / 2) as i32)
        };

        match &driver {
            ActiveDriver::Android(dev) => {
                dev.pinch(cx, cy, start_dist, end_dist, duration_ms).await?
            }
            ActiveDriver::Ios(ios) => {
                ios.pinch(cx, cy, start_dist, end_dist, duration_ms).await?
            }
            ActiveDriver::Remote(rem) => bail!(
                "2-finger pinch gesture is not supported over remote LAN Device Farm (device '{}')",
                rem.serial()
            ),
        }
        Ok((cx, cy))
    }

    /// Scrolls in `direction` up to `max_scrolls` until `selector` matches, then waits 120ms and
    /// re-fetches once after scrolling so scroll-momentum bounds settle before callers tap.
    pub async fn scroll_to(
        &mut self,
        serial_override: Option<&str>,
        selector: &UiSelector,
        direction: SwipeDirection,
        max_scrolls: usize,
        duration_ms: u32,
    ) -> Result<ScrollMatch> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("scroll_to", &driver)
            .await?;

        let limit = max_scrolls.min(30);
        for attempt in 0..=limit {
            let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
            if let Some(mut node) = find_by_selector(&snap, selector).cloned() {
                let mut restabilized = false;
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    if let Ok((settled_snap, _)) =
                        self.snapshot(serial_override, false, false, None).await
                    {
                        if let Some(settled) = find_by_selector(&settled_snap, selector) {
                            if settled.bounds != node.bounds {
                                restabilized = true;
                            }
                            node = settled.clone();
                        }
                    }
                }
                let (cx, cy) = node.bounds.center();
                return Ok(ScrollMatch {
                    ref_id: node.ref_id,
                    role: node.role,
                    label: node.label,
                    bounds: node.bounds,
                    center_x: cx,
                    center_y: cy,
                    scrolls: attempt,
                    restabilized,
                });
            }

            if attempt == limit {
                bail!(
                    "scroll_to did not find matching UI node after {limit} scrolls (text={:?}, resource_id={:?}, test_tag={:?}, role={:?})",
                    selector.text,
                    selector.resource_id,
                    selector.test_tag,
                    selector.role
                );
            }

            let (w, h) = self.resolve_driver_geometry(&driver).await;
            let (x1, y1, x2, y2) = direction.endpoints(w, h);
            match &driver {
                ActiveDriver::Android(dev) => {
                    if let Some(did) = self.active_display_id() {
                        dev.swipe_on_display(x1, y1, x2, y2, duration_ms, did)
                            .await?;
                    } else {
                        dev.swipe(x1, y1, x2, y2, duration_ms).await?;
                    }
                }
                ActiveDriver::Ios(ios) => {
                    DeviceDriver::swipe(ios, x1, y1, x2, y2, duration_ms, None).await?;
                }
                ActiveDriver::Remote(rem) => {
                    let did = if rem.platform() == Platform::Android {
                        self.active_display_id()
                    } else {
                        None
                    };
                    DeviceDriver::swipe(rem, x1, y1, x2, y2, duration_ms, did).await?;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }

        unreachable!("loop returns or bails on attempt == limit")
    }

    /// Types Unicode/emoji text into a focused or ref/selector-targeted input with optional clear + submit.
    pub async fn type_text_ex(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        selector: Option<&UiSelector>,
        text: &str,
        clear: bool,
        submit: bool,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("type", &driver).await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }
        let serial = driver.serial().to_string();

        match &driver {
            ActiveDriver::Android(dev) => {
                if let Some(did) = self.active_display_id() {
                    if ref_id.is_some() || selector.is_some() {
                        let (x, y) = self
                            .resolve_target_coords(
                                serial_override,
                                &serial,
                                ref_id,
                                selector,
                                None,
                                "type",
                            )
                            .await?;
                        dev.tap_on_display(x, y, did).await?;
                        tokio::time::sleep(Duration::from_millis(120)).await;
                    }
                    if dev.ensure_helper().await.is_err()
                        || dev
                            .helper_type_utf8_on_display(text, clear, did)
                            .await
                            .is_err()
                    {
                        DeviceDriver::input_text(dev, text, Some(did)).await?;
                    }
                    if submit {
                        dev.key_on_display(MobileKey::Enter, did).await?;
                    }
                    return Ok(());
                }

                if ref_id.is_some() || selector.is_some() {
                    let (x, y) = self
                        .resolve_target_coords(
                            serial_override,
                            &serial,
                            ref_id,
                            selector,
                            None,
                            "type",
                        )
                        .await?;
                    dev.tap(x, y).await?;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                dev.type_text_ex(text, clear).await?;
                if submit {
                    dev.key_event(MobileKey::Enter).await?;
                }
            }
            ActiveDriver::Ios(ios) => {
                if ref_id.is_some() || selector.is_some() {
                    let (x, y) = self
                        .resolve_target_coords(
                            serial_override,
                            &serial,
                            ref_id,
                            selector,
                            None,
                            "type",
                        )
                        .await?;
                    DeviceDriver::tap(ios, x, y, None).await?;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                ios.type_text_ex(text, clear).await?;
                if submit {
                    DeviceDriver::press_key(ios, MobileKey::Enter, None).await?;
                }
            }
            ActiveDriver::Remote(rem) => {
                let did = if rem.platform() == Platform::Android {
                    self.active_display_id()
                } else {
                    None
                };
                if ref_id.is_some() || selector.is_some() {
                    let (x, y) = self
                        .resolve_target_coords(
                            serial_override,
                            &serial,
                            ref_id,
                            selector,
                            None,
                            "type",
                        )
                        .await?;
                    DeviceDriver::tap(rem, x, y, did).await?;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                }
                DeviceDriver::input_text(rem, text, did).await?;
                if submit {
                    DeviceDriver::press_key(rem, MobileKey::Enter, did).await?;
                }
            }
        }
        Ok(())
    }

    /// Dismisses the on-screen IME keyboard only when currently visible.
    pub async fn hide_keyboard(&mut self, serial_override: Option<&str>) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("hide_keyboard", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => dev.hide_keyboard().await?,
            ActiveDriver::Ios(ios) => ios.hide_keyboard().await?,
            ActiveDriver::Remote(rem) => {
                if self
                    .last_snapshot()
                    .is_some_and(|snap| snap.keyboard_visible)
                    && rem.platform() == Platform::Android
                {
                    DeviceDriver::press_key(rem, MobileKey::Back, self.active_display_id())
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// Writes UTF-8 text to the device clipboard (Android `papz-helper.dex`, iOS, or remote farm).
    pub async fn clipboard_set(
        &mut self,
        serial_override: Option<&str>,
        text: &str,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("clipboard_set", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => dev.clipboard_set(text).await?,
            ActiveDriver::Ios(ios) => SystemStateExt::set_clipboard(ios, text).await?,
            ActiveDriver::Remote(rem) => SystemStateExt::set_clipboard(rem, text).await?,
        }
        Ok(())
    }

    /// Reads and sanitizes the device clipboard.
    pub async fn clipboard_get(&mut self, serial_override: Option<&str>) -> Result<String> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("clipboard_get", &driver)
            .await?;
        let raw = match &driver {
            ActiveDriver::Android(dev) => dev.clipboard_get().await?,
            ActiveDriver::Ios(ios) => SystemStateExt::get_clipboard(ios).await?,
            ActiveDriver::Remote(rem) => SystemStateExt::get_clipboard(rem).await?,
        };
        Ok(self.policy.sanitize_untrusted(&raw))
    }

    /// Reads and sanitizes recent ephemeral accessibility events (Toasts, window changes) from `papz-helper.dex`.
    pub async fn recent_events(
        &mut self,
        serial_override: Option<&str>,
        since_seq: Option<u64>,
    ) -> Result<(u64, Vec<HelperEvent>)> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("recent_events", &dev).await?;
        let cursor = since_seq.unwrap_or(self.active_tab_state().last_event_seq);
        let active_did = self.active_display_id();
        let (latest_seq, mut events) = dev.recent_events_for_display(cursor, active_did).await?;
        self.active_tab_state_mut().last_event_seq = latest_seq;
        for ev in &mut events {
            ev.text = self.policy.sanitize_untrusted(&ev.text);
            ev.package = self.policy.sanitize_untrusted(&ev.package);
        }
        Ok((latest_seq, events))
    }

    pub async fn swipe(
        &mut self,
        serial_override: Option<&str>,
        direction: Option<SwipeDirection>,
        coords: Option<(i32, i32, i32, i32)>,
        duration_ms: u32,
    ) -> Result<(i32, i32, i32, i32)> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("swipe", &driver)
            .await?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }

        let (x1, y1, x2, y2) = if let Some(c) = coords {
            c
        } else if let Some(dir) = direction {
            let (w, h) = self.resolve_driver_geometry(&driver).await;
            dir.endpoints(w, h)
        } else {
            bail!("swipe requires either direction (up|down|left|right) or explicit x1,y1,x2,y2");
        };
        match &driver {
            ActiveDriver::Android(dev) => {
                if let Some(did) = self.active_display_id() {
                    dev.swipe_on_display(x1, y1, x2, y2, duration_ms, did)
                        .await?;
                } else {
                    dev.swipe(x1, y1, x2, y2, duration_ms).await?;
                }
            }
            ActiveDriver::Ios(ios) => {
                DeviceDriver::swipe(ios, x1, y1, x2, y2, duration_ms, None).await?;
            }
            ActiveDriver::Remote(rem) => {
                let did = if rem.platform() == Platform::Android {
                    self.active_display_id()
                } else {
                    None
                };
                DeviceDriver::swipe(rem, x1, y1, x2, y2, duration_ms, did).await?;
            }
        }
        Ok((x1, y1, x2, y2))
    }

    pub async fn press_mobile_key(
        &mut self,
        serial_override: Option<&str>,
        key: MobileKey,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("key", &driver).await?;
        match &driver {
            ActiveDriver::Android(dev) => {
                if let Some(did) = self.active_display_id() {
                    dev.key_on_display(key, did).await?;
                } else {
                    dev.key_event(key).await?;
                }
            }
            ActiveDriver::Ios(ios) => {
                DeviceDriver::press_key(ios, key, None).await?;
            }
            ActiveDriver::Remote(rem) => {
                let did = if rem.platform() == Platform::Android {
                    self.active_display_id()
                } else {
                    None
                };
                DeviceDriver::press_key(rem, key, did).await?;
            }
        }
        Ok(())
    }

    pub async fn press_key(
        &mut self,
        serial_override: Option<&str>,
        key_name: &str,
    ) -> Result<MobileKey> {
        let key = MobileKey::parse(key_name)
            .ok_or_else(|| anyhow!("unknown key '{key_name}' (try back, home, recents, enter, del, power, or numeric keycode)"))?;
        self.press_mobile_key(serial_override, key).await?;
        Ok(key)
    }

    pub async fn launch(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
        activity: Option<&str>,
        uri: Option<&str>,
    ) -> Result<String> {
        let driver = self.active_driver(serial_override).await?;
        self.policy
            .check_scoped_action("launch", LeaseScope::Control, package)
            .map_err(|e| anyhow!("{e}"))?;
        if let ActiveDriver::Android(ref dev) = driver {
            self.ensure_android_screen_awake(dev).await;
        }
        match &driver {
            ActiveDriver::Android(dev) => {
                if let Some(pkg) = package {
                    if let Some(did) = self.active_display_id() {
                        return Ok(dev
                            .launch_on_display(pkg, activity, did)
                            .await?
                            .trim()
                            .to_string());
                    }
                    return Ok(dev.launch_app(pkg, activity).await?.trim().to_string());
                }
                if let Some(link) = uri {
                    return Ok(dev.open_uri(link).await?.trim().to_string());
                }
                bail!("launch requires either package or uri")
            }
            ActiveDriver::Ios(ios) => {
                if let Some(bundle_id) = package {
                    ios.launch_app(bundle_id).await?;
                    return Ok(format!("launched {bundle_id}"));
                }
                if let Some(link) = uri {
                    ios.open_url(link).await?;
                    return Ok(format!("opened {link}"));
                }
                bail!("launch requires either package (bundle_id) or uri")
            }
            ActiveDriver::Remote(rem) => {
                if let Some(pkg) = package {
                    return Ok(rem.launch_app(pkg).await?);
                }
                if let Some(link) = uri {
                    rem.open_url(link).await?;
                    return Ok(format!("opened {link}"));
                }
                bail!("launch requires either package or uri")
            }
        }
    }

    pub async fn stop_app(&mut self, serial_override: Option<&str>, package: &str) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.policy
            .check_scoped_action("stop", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        match &driver {
            ActiveDriver::Android(dev) => dev.stop_app(package).await?,
            ActiveDriver::Ios(ios) => ios.terminate_app(package).await?,
            ActiveDriver::Remote(rem) => rem.force_stop_app(package).await?,
        }
        Ok(())
    }

    pub async fn install_apk(
        &mut self,
        serial_override: Option<&str>,
        apk_path: &Path,
        grant_permissions: bool,
    ) -> Result<String> {
        let dev = self
            .android_only_device(
                serial_override,
                "APK installation via ADB",
                "install signed iOS .ipa/.xctrunner bundles via Xcode, Apple Configurator, or sideloading tools",
            )
            .await?;
        self.policy
            .check_scoped_action("install", LeaseScope::Install, None)
            .map_err(|e| anyhow!("{e}"))?;
        let res = dev.install_apk(apk_path, grant_permissions).await?;
        Ok(res)
    }

    /// Pushes a local file to `remote_path` on the device over pure-Rust ADB sync.
    pub async fn push_file(
        &mut self,
        serial_override: Option<&str>,
        local_path: &Path,
        remote_path: &str,
    ) -> Result<u64> {
        let dev = self
            .android_only_device(
                serial_override,
                "ADB file push",
                "iOS sandbox file push is not supported over ADB sync",
            )
            .await?;
        self.enforce_mutation_policy("push_file", &dev).await?;
        Ok(dev.push_file(local_path, remote_path).await?)
    }

    /// Pulls a remote device file over pure-Rust ADB sync and saves it safely via atomic writer.
    pub async fn pull_file(
        &mut self,
        serial_override: Option<&str>,
        remote_path: &str,
        local_path: &Path,
    ) -> Result<u64> {
        let dev = self
            .android_only_device(
                serial_override,
                "ADB file pull",
                "iOS sandbox file pull is not supported over ADB sync",
            )
            .await?;
        self.enforce_read_policy("pull_file", &dev).await?;
        let bytes = dev.pull_file_bytes(remote_path, 128 * 1024 * 1024).await?;
        save_output_bytes(local_path, &bytes)?;
        Ok(bytes.len() as u64)
    }

    /// Broadcasts `MEDIA_SCANNER_SCAN_FILE` so newly pushed media shows up in gallery/pickers.
    pub async fn media_scan(
        &mut self,
        serial_override: Option<&str>,
        remote_path: &str,
    ) -> Result<String> {
        let dev = self
            .android_only_device(
                serial_override,
                "Android MediaScanner broadcast",
                "not applicable on iOS",
            )
            .await?;
        self.enforce_mutation_policy("media_scan", &dev).await?;
        Ok(dev.media_scan(remote_path).await?.trim().to_string())
    }

    /// Clears app data & cache for `package` (enforcing read-only, package allowlist, and lease).
    pub async fn clear_app_data(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
    ) -> Result<String> {
        let dev = self
            .android_only_device(
                serial_override,
                "pm clear (app_clear)",
                "iOS does not expose a generic clear-app-data command; reinstall or reset app state in-app",
            )
            .await?;
        self.policy
            .check_scoped_action("clear_app_data", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.clear_app_data(package).await?)
    }

    /// Lists installed Android packages (`pm list packages`) or iOS USB apps (`installation_proxy`).
    pub async fn list_packages(
        &mut self,
        serial_override: Option<&str>,
        third_party_only: bool,
    ) -> Result<Vec<String>> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("list_packages", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => {
                let pkgs = dev.list_packages(third_party_only).await?;
                Ok(pkgs
                    .into_iter()
                    .map(|p| self.policy.sanitize_untrusted(&p))
                    .collect())
            }
            ActiveDriver::Ios(ios) => match ios.target() {
                IosTarget::PhysicalUsb { udid, .. } => {
                    if !host_stack_enabled() {
                        bail!(
                            "listing installed apps on physical USB iOS device '{udid}' requires the `idevice-host` feature (`cargo build -p papz-mobile --features idevice-host`)"
                        );
                    }
                    let host_cfg = self.ios_host_provider_config()?;
                    let filter = if third_party_only {
                        AppFilter::User
                    } else {
                        AppFilter::All
                    };
                    let apps = list_installed_apps(Some(udid), filter, &host_cfg).await?;
                    Ok(apps
                        .into_iter()
                        .map(|a| self.policy.sanitize_untrusted(&a.bundle_id))
                        .collect())
                }
                IosTarget::Simulator { udid } => bail!(
                    "listing installed apps is not yet wired for iOS Simulator '{udid}' (use `xcrun simctl listapps {udid}` on macOS)"
                ),
                IosTarget::DirectRunner { id, .. } => bail!(
                    "listing installed apps is not supported over direct PapzIosRunner '{id}'; attach the physical iOS device over USB and use `papz-mobile ios apps` (with `--features idevice-host`)"
                ),
            },
            ActiveDriver::Remote(rem) => {
                let pkgs = rem.list_packages(third_party_only).await?;
                Ok(pkgs
                    .into_iter()
                    .map(|p| self.policy.sanitize_untrusted(&p))
                    .collect())
            }
        }
    }

    /// Uninstalls an Android package (enforcing read-only, package allowlist, and Install+package lease).
    pub async fn uninstall_package(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
    ) -> Result<String> {
        let dev = self
            .android_only_device(
                serial_override,
                "pm uninstall",
                "iOS app uninstall is not yet wired in mobile_device_ctl",
            )
            .await?;
        // Enforce target-package allowlist + lease package fence AND Install scope.
        self.policy
            .check_scoped_action("uninstall_package", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        self.policy
            .check_scoped_action("uninstall_package", LeaseScope::Install, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.uninstall_package(package).await?)
    }

    /// Grants a runtime permission (Android `pm grant` or macOS iOS Simulator `simctl privacy grant`).
    pub async fn grant_permission(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
        perm: &str,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.policy
            .check_scoped_action("grant_permission", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        match &driver {
            ActiveDriver::Android(dev) => {
                dev.grant_permission(package, perm).await?;
                Ok(())
            }
            ActiveDriver::Ios(ios) => match ios.target() {
                IosTarget::Simulator { udid } => {
                    ios_simctl::set_privacy(udid, PrivacyAction::Grant, perm, Some(package))
                        .await?;
                    Ok(())
                }
                _ => bail!(
                    "grant_permission on iOS is only supported on macOS iOS Simulators via `simctl privacy` (target '{}' is not a Simulator)",
                    ios.serial()
                ),
            },
            ActiveDriver::Remote(rem) => bail!(
                "grant_permission is not supported over remote LAN Device Farm (device '{}')",
                rem.serial()
            ),
        }
    }

    /// Revokes a runtime permission (Android `pm revoke` or macOS iOS Simulator `simctl privacy revoke`).
    pub async fn revoke_permission(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
        perm: &str,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.policy
            .check_scoped_action("revoke_permission", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        match &driver {
            ActiveDriver::Android(dev) => {
                dev.revoke_permission(package, perm).await?;
                Ok(())
            }
            ActiveDriver::Ios(ios) => match ios.target() {
                IosTarget::Simulator { udid } => {
                    ios_simctl::set_privacy(udid, PrivacyAction::Revoke, perm, Some(package))
                        .await?;
                    Ok(())
                }
                _ => bail!(
                    "revoke_permission on iOS is only supported on macOS iOS Simulators via `simctl privacy` (target '{}' is not a Simulator)",
                    ios.serial()
                ),
            },
            ActiveDriver::Remote(rem) => bail!(
                "revoke_permission is not supported over remote LAN Device Farm (device '{}')",
                rem.serial()
            ),
        }
    }

    /// Sets device screen orientation (`portrait`, `landscape`, `reverse-portrait`, `reverse-landscape`, `auto`).
    pub async fn set_orientation(
        &mut self,
        serial_override: Option<&str>,
        mode: &str,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("set_orientation", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => dev.set_orientation(mode).await?,
            ActiveDriver::Ios(ios) => {
                let orient = parse_ios_orientation(mode)?;
                SystemStateExt::set_orientation(ios, orient).await?;
            }
            ActiveDriver::Remote(rem) => {
                let orient = parse_ios_orientation(mode)?;
                SystemStateExt::set_orientation(rem, orient).await?;
            }
        }
        Ok(())
    }

    /// Enables or exits status-bar Demo Mode (Android SystemUI Demo Mode, iOS Simulator, or remote farm).
    pub async fn set_demo_mode(
        &mut self,
        serial_override: Option<&str>,
        enabled: bool,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("set_demo_mode", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => dev.set_demo_mode(enabled).await?,
            ActiveDriver::Ios(ios) => SystemStateExt::set_demo_mode(ios, enabled).await?,
            ActiveDriver::Remote(rem) => SystemStateExt::set_demo_mode(rem, enabled).await?,
        }
        Ok(())
    }

    /// Enables (`1.0`) or disables (`0.0`) Android global animation scales.
    pub async fn set_animations_enabled(
        &mut self,
        serial_override: Option<&str>,
        enabled: bool,
    ) -> Result<()> {
        let dev = self
            .android_only_device(
                serial_override,
                "global animation scale toggle",
                "not supported on iOS (configure Reduce Motion in iOS Accessibility settings)",
            )
            .await?;
        self.enforce_mutation_policy("set_animations_enabled", &dev)
            .await?;
        dev.set_animations_enabled(enabled).await?;
        Ok(())
    }

    /// Reads and sanitizes active posted notifications (`dumpsys notification --noredact`).
    pub async fn read_notifications(
        &mut self,
        serial_override: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DeviceNotification>> {
        let dev = self
            .android_only_device(
                serial_override,
                "dumpsys notification inspection",
                "not supported on iOS (inspect notifications via Notification Center UI snapshots)",
            )
            .await?;
        self.enforce_read_policy("read_notifications", &dev).await?;
        let mut items = dev.read_notifications(limit).await?;
        for n in &mut items {
            n.package = self.policy.sanitize_untrusted(&n.package);
            n.title = self.policy.sanitize_untrusted(&n.title);
            n.text = self.policy.sanitize_untrusted(&n.text);
        }
        Ok(items)
    }

    /// Sets a mock GPS location fix (Android 12+ `cmd location providers` or macOS iOS Simulator `simctl location`).
    pub async fn set_mock_location(
        &mut self,
        serial_override: Option<&str>,
        lat: f64,
        lon: f64,
    ) -> Result<()> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("set_mock_location", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => {
                dev.set_mock_location(lat, lon).await?;
                Ok(())
            }
            ActiveDriver::Ios(ios) => match ios.target() {
                IosTarget::Simulator { udid } => {
                    ios_simctl::set_location(udid, lat, lon).await?;
                    Ok(())
                }
                _ => bail!(
                    "mock GPS location on iOS is only supported on macOS iOS Simulators via `simctl location` (target '{}' is not a Simulator)",
                    ios.serial()
                ),
            },
            ActiveDriver::Remote(rem) => bail!(
                "mock GPS location is not supported over remote LAN Device Farm (device '{}')",
                rem.serial()
            ),
        }
    }

    /// Sets per-app locale tag (Android 13+ `cmd locale set-app-locales`).
    pub async fn set_app_locale(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
        locale_tag: &str,
    ) -> Result<()> {
        let dev = self
            .android_only_device(
                serial_override,
                "per-app locale override",
                "not supported on iOS (configure language in iOS Settings)",
            )
            .await?;
        self.policy
            .check_scoped_action("set_app_locale", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        dev.set_app_locale(package, locale_tag).await?;
        Ok(())
    }

    pub async fn logcat(
        &mut self,
        serial_override: Option<&str>,
        lines: usize,
        package: Option<&str>,
        level: Option<&str>,
    ) -> Result<String> {
        let dev = self
            .android_only_device(
                serial_override,
                "ADB logcat",
                "use Console.app or idevicesyslog for iOS device logs",
            )
            .await?;
        self.enforce_read_policy("logcat", &dev).await?;
        if let Some(pkg) = package {
            self.policy
                .check_scoped_action("logcat", LeaseScope::ReadOnly, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }
        let raw = dev.logcat(lines, package, level).await?;
        Ok(self.policy.sanitize_untrusted(&raw))
    }

    /// Resolves `HostProviderConfig` for `papz-mobile-ios` USB host operations.
    pub fn ios_host_provider_config(&self) -> Result<HostProviderConfig> {
        if let Some(raw) = self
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

    /// Collects cross-platform telemetry summary (`TelemetrySummary`) across Android, iOS, and
    /// remote LAN Device Farm targets. Used by `LocalFarmBackend::collect_telemetry`.
    pub async fn collect_telemetry_summary(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<TelemetrySummary> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("collect_telemetry", &driver)
            .await?;
        if let Some(pkg) = package {
            self.policy
                .check_scoped_action("collect_telemetry", LeaseScope::ReadOnly, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }
        match &driver {
            ActiveDriver::Ios(ios) => Ok(TelemetryExt::collect_telemetry(ios, package).await?),
            ActiveDriver::Remote(rem) => Ok(TelemetryExt::collect_telemetry(rem, package).await?),
            ActiveDriver::Android(dev) => {
                let pkg = self.resolve_target_package(dev, package).await.ok();
                if let Some(ref p) = pkg {
                    self.policy
                        .check_scoped_action("collect_telemetry", LeaseScope::ReadOnly, Some(p))
                        .map_err(|e| anyhow!("{e}"))?;
                }
                let gfx = match pkg.as_deref() {
                    Some(p) => dev.collect_gfxinfo(p).await.ok(),
                    None => None,
                };
                let mem = match pkg.as_deref() {
                    Some(p) => dev.collect_meminfo(p).await.ok(),
                    None => None,
                };
                let crashes = dev
                    .collect_crashes_detailed(pkg.as_deref(), Some(10))
                    .await
                    .map(|v| v.len())
                    .unwrap_or(0);
                Ok(TelemetrySummary {
                    package: pkg,
                    janky_frame_pct: gfx.as_ref().map(|g| g.janky_pct),
                    p50_ms: gfx.as_ref().and_then(|g| g.p50_ms),
                    p90_ms: gfx.as_ref().and_then(|g| g.p90_ms),
                    p95_ms: gfx.as_ref().and_then(|g| g.p95_ms),
                    p99_ms: gfx.as_ref().and_then(|g| g.p99_ms),
                    total_pss_kb: mem.as_ref().map(|m| m.total_pss_kb),
                    recent_crashes: crashes,
                })
            }
        }
    }

    /// Collects iOS telemetry via `TelemetryExt::collect_telemetry` (`PapzIosRunner` `/telemetry`,
    /// falling back gracefully to `/health` on older runners).
    #[allow(dead_code)]
    pub async fn collect_ios_telemetry(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<TelemetrySummary> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("collect_telemetry", &driver)
            .await?;
        match &driver {
            ActiveDriver::Ios(ios) => Ok(TelemetryExt::collect_telemetry(ios, package).await?),
            ActiveDriver::Remote(rem) => Ok(TelemetryExt::collect_telemetry(rem, package).await?),
            ActiveDriver::Android(dev) => bail!(
                "collect_ios_telemetry targets iOS devices; active target '{}' is Android (use mobile_perf_jank / mobile_perf_meminfo)",
                dev.serial()
            ),
        }
    }

    /// Resolves an explicit package or falls back to the live foreground app / cached snapshot.
    async fn resolve_target_package(
        &self,
        dev: &AndroidDevice,
        explicit: Option<&str>,
    ) -> Result<String> {
        if let Some(pkg) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(pkg.to_string());
        }
        if let Ok(Some((fg_pkg, _))) = dev.foreground_app().await {
            if !fg_pkg.trim().is_empty() {
                return Ok(fg_pkg);
            }
        }
        if let Some(pkg) = self
            .last_snapshot()
            .and_then(|s| s.package.as_deref())
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(pkg.to_string());
        }
        bail!("no package specified and unable to determine foreground app package")
    }

    /// Collects recent redacted application crashes, ANRs, native JNI tombstones, and Rust panics.
    pub async fn collect_crashes_detailed(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<DetailedCrashEntry>> {
        let dev = self
            .android_only_device(
                serial_override,
                "Android crash/ANR logcat & tombstone collection",
                "for iOS crash counts use mobile_ios_control(action='runner_telemetry') or inspect crash reports via Console.app",
            )
            .await?;
        self.enforce_read_policy("collect_crashes", &dev).await?;
        if let Some(pkg) = package {
            self.policy
                .check_scoped_action("collect_crashes", LeaseScope::ReadOnly, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }
        Ok(dev.collect_crashes_detailed(package, limit).await?)
    }

    /// Resets `dumpsys gfxinfo` frame statistics for `package` (or active foreground app).
    pub async fn reset_gfxinfo(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<String> {
        let dev = self
            .android_only_device(
                serial_override,
                "dumpsys gfxinfo reset",
                "iOS runner telemetry is sampled on demand via action='measure'",
            )
            .await?;
        self.enforce_mutation_policy("reset_gfxinfo", &dev).await?;
        let pkg = self.resolve_target_package(&dev, package).await?;
        self.policy
            .check_scoped_action("reset_gfxinfo", LeaseScope::Control, Some(&pkg))
            .map_err(|e| anyhow!("{e}"))?;
        dev.reset_gfxinfo(&pkg).await?;
        Ok(pkg)
    }

    /// Collects frame jank/percentile metrics (`dumpsys gfxinfo` on Android, or `PapzIosRunner` `/telemetry` on iOS).
    pub async fn collect_gfxinfo(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<GfxStats> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("collect_gfxinfo", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => {
                let pkg = self.resolve_target_package(dev, package).await?;
                self.policy
                    .check_scoped_action("collect_gfxinfo", LeaseScope::ReadOnly, Some(&pkg))
                    .map_err(|e| anyhow!("{e}"))?;
                Ok(dev.collect_gfxinfo(&pkg).await?)
            }
            ActiveDriver::Ios(ios) => {
                if let Some(pkg) = package {
                    self.policy
                        .check_scoped_action("collect_gfxinfo", LeaseScope::ReadOnly, Some(pkg))
                        .map_err(|e| anyhow!("{e}"))?;
                }
                let summary = TelemetryExt::collect_telemetry(ios, package).await?;
                Ok(GfxStats {
                    package: summary
                        .package
                        .or_else(|| package.map(ToString::to_string))
                        .unwrap_or_else(|| ios.serial().to_string()),
                    total_frames: 0,
                    janky_frames: 0,
                    janky_pct: summary.janky_frame_pct.unwrap_or(0.0),
                    p50_ms: summary.p50_ms,
                    p90_ms: summary.p90_ms,
                    p95_ms: summary.p95_ms,
                    p99_ms: summary.p99_ms,
                })
            }
            ActiveDriver::Remote(rem) => {
                if let Some(pkg) = package {
                    self.policy
                        .check_scoped_action("collect_gfxinfo", LeaseScope::ReadOnly, Some(pkg))
                        .map_err(|e| anyhow!("{e}"))?;
                }
                let summary = TelemetryExt::collect_telemetry(rem, package).await?;
                Ok(GfxStats {
                    package: summary
                        .package
                        .or_else(|| package.map(ToString::to_string))
                        .unwrap_or_else(|| rem.serial().to_string()),
                    total_frames: 0,
                    janky_frames: 0,
                    janky_pct: summary.janky_frame_pct.unwrap_or(0.0),
                    p50_ms: summary.p50_ms,
                    p90_ms: summary.p90_ms,
                    p95_ms: summary.p95_ms,
                    p99_ms: summary.p99_ms,
                })
            }
        }
    }

    /// Measures app launch latency (`am start -W [-S]` on Android, timed runner launch on iOS/remote).
    pub async fn measure_startup(
        &mut self,
        serial_override: Option<&str>,
        component_or_pkg: &str,
        cold_stop: bool,
    ) -> Result<StartupMetrics> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("measure_startup", &driver)
            .await?;
        let pkg = component_or_pkg
            .split('/')
            .next()
            .unwrap_or(component_or_pkg);
        self.policy
            .check_scoped_action("measure_startup", LeaseScope::Control, Some(pkg))
            .map_err(|e| anyhow!("{e}"))?;
        match &driver {
            ActiveDriver::Android(dev) => Ok(dev.measure_startup(component_or_pkg, cold_stop).await?),
            ActiveDriver::Ios(ios) => {
                if cold_stop {
                    let _ = ios.terminate_app(pkg).await;
                }
                let started = Instant::now();
                ios.launch_app(pkg).await?;
                let elapsed_ms = started.elapsed().as_millis() as u64;
                Ok(StartupMetrics {
                    component: pkg.to_string(),
                    launch_state: if cold_stop {
                        LaunchState::Cold
                    } else {
                        LaunchState::Warm
                    },
                    total_time_ms: elapsed_ms,
                    wait_time_ms: Some(elapsed_ms),
                    this_time_ms: Some(elapsed_ms),
                })
            }
            ActiveDriver::Remote(rem) => {
                if cold_stop {
                    let _ = rem.force_stop_app(pkg).await;
                }
                let started = Instant::now();
                rem.launch_app(pkg).await?;
                let elapsed_ms = started.elapsed().as_millis() as u64;
                Ok(StartupMetrics {
                    component: pkg.to_string(),
                    launch_state: if cold_stop {
                        LaunchState::Cold
                    } else {
                        LaunchState::Warm
                    },
                    total_time_ms: elapsed_ms,
                    wait_time_ms: Some(elapsed_ms),
                    this_time_ms: Some(elapsed_ms),
                })
            }
        }
    }

    /// Collects memory footprint metrics (`dumpsys meminfo` on Android, `/telemetry` on iOS/remote).
    pub async fn collect_meminfo(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<MemInfoMetrics> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("collect_meminfo", &driver)
            .await?;
        match &driver {
            ActiveDriver::Android(dev) => {
                let pkg = self.resolve_target_package(dev, package).await?;
                self.policy
                    .check_scoped_action("collect_meminfo", LeaseScope::ReadOnly, Some(&pkg))
                    .map_err(|e| anyhow!("{e}"))?;
                Ok(dev.collect_meminfo(&pkg).await?)
            }
            ActiveDriver::Ios(ios) => {
                if let Some(pkg) = package {
                    self.policy
                        .check_scoped_action("collect_meminfo", LeaseScope::ReadOnly, Some(pkg))
                        .map_err(|e| anyhow!("{e}"))?;
                }
                let summary = TelemetryExt::collect_telemetry(ios, package).await?;
                Ok(MemInfoMetrics {
                    package: summary
                        .package
                        .or_else(|| package.map(ToString::to_string))
                        .unwrap_or_else(|| ios.serial().to_string()),
                    total_pss_kb: summary.total_pss_kb.unwrap_or(0),
                    ..MemInfoMetrics::default()
                })
            }
            ActiveDriver::Remote(rem) => {
                if let Some(pkg) = package {
                    self.policy
                        .check_scoped_action("collect_meminfo", LeaseScope::ReadOnly, Some(pkg))
                        .map_err(|e| anyhow!("{e}"))?;
                }
                let summary = TelemetryExt::collect_telemetry(rem, package).await?;
                Ok(MemInfoMetrics {
                    package: summary
                        .package
                        .or_else(|| package.map(ToString::to_string))
                        .unwrap_or_else(|| rem.serial().to_string()),
                    total_pss_kb: summary.total_pss_kb.unwrap_or(0),
                    ..MemInfoMetrics::default()
                })
            }
        }
    }

    /// Collects device battery, charging, and thermal throttling status.
    pub async fn collect_system_health(
        &mut self,
        serial_override: Option<&str>,
    ) -> Result<SystemHealth> {
        let dev = self
            .android_only_device(
                serial_override,
                "dumpsys battery/thermal health",
                "for iOS device/runner health use mobile_ios_control(action='runner_health') or mobile_ios_control(action='runner_telemetry')",
            )
            .await?;
        self.enforce_read_policy("collect_system_health", &dev)
            .await?;
        Ok(dev.collect_system_health().await?)
    }

    /// Toggles Wi-Fi, mobile data, or airplane mode (Wireless ADB safety guard blocks self-disconnect unless `force=true`).
    pub async fn set_network_state(
        &mut self,
        serial_override: Option<&str>,
        wifi: Option<bool>,
        mobile_data: Option<bool>,
        airplane_mode: Option<bool>,
        force: bool,
    ) -> Result<()> {
        let dev = self
            .android_only_device(
                serial_override,
                "ADB network state toggles",
                "iOS does not expose programmatic Wi-Fi/cellular/airplane toggles over usbmuxd/XCTest",
            )
            .await?;
        self.enforce_mutation_policy("set_network_state", &dev)
            .await?;
        dev.set_network_state(wifi, mobile_data, airplane_mode, force)
            .await?;
        Ok(())
    }

    /// Requests human intervention (e.g. CAPTCHA, 2FA, biometric prompt) by updating the shared
    /// cross-process takeover state file used by `papz-mobile watch` and `papz-mobile takeover resolve`,
    /// waiting cleanly until resolved or `timeout_secs` expires.
    pub async fn request_human_takeover(
        &mut self,
        serial_override: Option<&str>,
        reason: &str,
        timeout_secs: u64,
    ) -> Result<HumanTakeoverOutcome> {
        let clean_reason = reason.trim();
        if clean_reason.is_empty() {
            bail!("human_takeover requires a non-empty reason");
        }
        let effective_timeout = timeout_secs.clamp(1, 3600);
        let serial = serial_override
            .map(ToString::to_string)
            .or_else(|| self.active_serial.clone());
        let state_path = default_takeover_state_path();

        // 1. Write cross-process takeover state for `papz-mobile watch` banner and CLI resolution.
        request_takeover_file(
            &state_path,
            clean_reason,
            serial.as_deref(),
            effective_timeout,
        )
        .with_context(|| format!("failed to write takeover state at {}", state_path.display()))?;

        // 2. Emit clear operator instructions on stderr (stdout stays clean for MCP/JSON/--ai).
        eprintln!("[papz-mobile] HUMAN TAKEOVER REQUESTED: {clean_reason}");
        eprintln!(
            "[papz-mobile] Resume via `papz-mobile takeover resolve` or click 'Resume Agent' in `papz-mobile watch` (timeout: {effective_timeout}s)."
        );

        // 3. Best-effort reachability ping to any paired Companion App (never fails takeover if unreachable).
        if let Ok(allowed) = CidrSet::from_entries(&self.config.network.allowed_wireless_cidrs) {
            let store = PairedDeviceStore::open(default_paired_store_path());
            if let Ok(records) = store.list() {
                if let Some(rec) = records.into_iter().find(|r| r.client_token.is_some()) {
                    let ping = tokio::time::timeout(
                        Duration::from_secs(2),
                        fetch_companion_status(&rec, &allowed, &store),
                    )
                    .await;
                    if let Ok(Ok(st)) = ping {
                        eprintln!(
                            "[papz-mobile] Paired Companion '{}' ({}) online during takeover.",
                            st.device_name, rec.last_ip
                        );
                    }
                }
            }
        }

        // 4. Wait cleanly until resolved or timeout expires.
        let t0 = Instant::now();
        let deadline = t0 + Duration::from_secs(effective_timeout);
        let mut resolved = false;

        loop {
            match read_takeover_state(&state_path) {
                Some(st) if !st.active || st.resolved_at_unix.is_some() => {
                    resolved = true;
                    break;
                }
                None => {
                    resolved = true;
                    break;
                }
                Some(_) => {}
            }
            if Instant::now() >= deadline {
                // Clear stale active flag so the watch banner disappears on expiry.
                let _ = resolve_takeover_file(&state_path);
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::time::sleep(remaining.min(Duration::from_millis(250))).await;
        }

        Ok(HumanTakeoverOutcome {
            resolved,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            reason: clean_reason.to_string(),
            state_path,
        })
    }

    /// Resolves any active human takeover request via the shared state file.
    pub fn resolve_human_takeover() -> Result<Option<TakeoverState>> {
        let state_path = default_takeover_state_path();
        resolve_takeover_file(&state_path)
            .with_context(|| format!("failed to resolve takeover state at {}", state_path.display()))
    }

    pub async fn audit_with_options(
        &mut self,
        serial_override: Option<&str>,
        options: AuditOptions,
    ) -> Result<MobileAuditReport> {
        let driver = self.active_driver(serial_override).await?;
        let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
        // Capture screenshot pixels so both optional WCAG checks and pixel-backed density/blank-media
        // rules run deterministically. Tolerate capture failure when WCAG was not explicitly requested.
        let raw_png = if options.include_wcag {
            Some(self.capture_raw_png(serial_override, false).await?)
        } else {
            self.capture_raw_png(serial_override, false).await.ok()
        };

        match &driver {
            ActiveDriver::Android(dev) => {
                let (mut sw, mut sh, vd_dpi) = self.resolve_display_geometry(dev).await;
                if snap.screen_width > 0 && snap.screen_height > 0 {
                    sw = snap.screen_width;
                    sh = snap.screen_height;
                }
                let dpi = if let Some(d) = vd_dpi {
                    d
                } else if let Some(cached) = self.last_density_dpi {
                    cached
                } else {
                    let d = dev.screen_density().await.unwrap_or(420);
                    self.last_density_dpi = Some(d);
                    d
                };
                Ok(audit_mobile_ui_with_options(
                    &snap,
                    dpi,
                    raw_png.as_deref(),
                    sw,
                    sh,
                    options,
                ))
            }
            ActiveDriver::Ios(ios) => {
                let (pt_w, pt_h) = if snap.screen_width > 0 && snap.screen_height > 0 {
                    (snap.screen_width, snap.screen_height)
                } else {
                    self.resolve_driver_geometry(&driver).await
                };
                // Pass true Retina DPI (`scale * 160`); `audit_mobile_ui_with_options` honors
                // `CoordUnit::LogicalPt` internally (`bounds_dpi = 160`) while using `dpi` for
                // report metadata and physical-to-logical fallback scaling.
                let sf = snap.scale_factor.unwrap_or_else(|| ios.scale_factor());
                let dpi = (sf * 160.0).round().max(160.0) as u32;
                Ok(audit_mobile_ui_with_options(
                    &snap,
                    dpi,
                    raw_png.as_deref(),
                    pt_w,
                    pt_h,
                    options,
                ))
            }
            ActiveDriver::Remote(rem) => match rem.platform() {
                Platform::Ios => {
                    let (pt_w, pt_h) = if snap.screen_width > 0 && snap.screen_height > 0 {
                        (snap.screen_width, snap.screen_height)
                    } else {
                        self.resolve_driver_geometry(&driver).await
                    };
                    let sf = snap
                        .scale_factor
                        .unwrap_or_else(|| remote_ios_scale_factor(rem, self.last_density_dpi));
                    let dpi = (sf * 160.0).round().max(160.0) as u32;
                    Ok(audit_mobile_ui_with_options(
                        &snap,
                        dpi,
                        raw_png.as_deref(),
                        pt_w,
                        pt_h,
                        options,
                    ))
                }
                Platform::Android => {
                    let (sw, sh) = if snap.screen_width > 0 && snap.screen_height > 0 {
                        (snap.screen_width, snap.screen_height)
                    } else {
                        self.resolve_driver_geometry(&driver).await
                    };
                    let dpi = if let Some(cached) = self.last_density_dpi {
                        cached
                    } else {
                        let d = DeviceDriver::device_details(rem)
                            .await
                            .ok()
                            .and_then(|det| det.density_dpi)
                            .unwrap_or(420);
                        self.last_density_dpi = Some(d);
                        d
                    };
                    Ok(audit_mobile_ui_with_options(
                        &snap,
                        dpi,
                        raw_png.as_deref(),
                        sw,
                        sh,
                        options,
                    ))
                }
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn visual_regression_ex(
        &mut self,
        serial_override: Option<&str>,
        baseline_path: &Path,
        update_baseline: bool,
        region: Option<CropRegion>,
        heatmap_out: Option<&Path>,
        diff_strip_out: Option<&Path>,
        html_out: Option<&Path>,
    ) -> Result<VisualRegressionOutcome> {
        let mut current_png = self.capture_raw_png(serial_override, true).await?;
        if let Some(reg) = region {
            let x1 = reg.x.saturating_add(reg.width).min(i32::MAX as u32) as i32;
            let y1 = reg.y.saturating_add(reg.height).min(i32::MAX as u32) as i32;
            let rect = Rect::new(
                reg.x.min(i32::MAX as u32) as i32,
                reg.y.min(i32::MAX as u32) as i32,
                x1,
                y1,
            );
            let (cropped, _) = crop_png_bytes(&current_png, rect)?;
            current_png = cropped;
        }

        if update_baseline || !baseline_path.exists() {
            save_output_bytes(baseline_path, &current_png)?;
            return Ok(VisualRegressionOutcome {
                baseline_updated: true,
                mean_ssim: 1.0,
                min_block_ssim: 1.0,
                changed_blocks: 0,
                total_blocks: 0,
                heatmap_path: None,
                heatmap_png: None,
                diff_strip_path: None,
                diff_strip_png: None,
                html_report_path: None,
            });
        }

        let baseline_png = tokio::fs::read(baseline_path)
            .await
            .with_context(|| format!("failed to read baseline {}", baseline_path.display()))?;

        let (diff, strip_png) = if diff_strip_out.is_some() || html_out.is_some() {
            let (d, strip) = compare_and_build_diff_strip(&baseline_png, &current_png)?;
            (d, Some(strip))
        } else {
            (compare_visual_regression(&baseline_png, &current_png)?, None)
        };

        let saved_heatmap = if let Some(path) = heatmap_out {
            save_output_bytes(path, &diff.heatmap_png)?;
            Some(path.to_path_buf())
        } else {
            None
        };
        let saved_strip = if let (Some(path), Some(strip)) = (diff_strip_out, strip_png.as_ref()) {
            save_output_bytes(path, strip)?;
            Some(path.to_path_buf())
        } else {
            None
        };
        let saved_html = if let Some(path) = html_out {
            let status = if diff.mean_ssim >= 0.98 {
                QaCaseStatus::Pass
            } else if diff.mean_ssim >= 0.95 {
                QaCaseStatus::Warn
            } else {
                QaCaseStatus::Fail
            };
            let report_data = QaHtmlReportData {
                title: format!(
                    "Visual Regression — {}",
                    baseline_path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("baseline")
                ),
                generated_at: Some(format!("unix:{}", now_unix_secs())),
                device_serial: self.active_serial.clone(),
                cases: vec![QaCaseReport {
                    id: "visual-diff".to_string(),
                    title: format!("Baseline vs Current (SSIM {:.5})", diff.mean_ssim),
                    status,
                    summary: Some(format!(
                        "mean_ssim={:.5}, min_block_ssim={:.5}, changed_blocks={}/{}",
                        diff.mean_ssim,
                        diff.min_block_ssim,
                        diff.changed_blocks,
                        diff.total_blocks
                    )),
                    ssim: Some(diff.mean_ssim),
                    diff_strip_bytes: strip_png.clone(),
                    ..QaCaseReport::default()
                }],
                ..QaHtmlReportData::default()
            };
            let html = render_qa_html_report(&report_data);
            save_output_bytes(path, html.as_bytes())?;
            Some(path.to_path_buf())
        } else {
            None
        };

        Ok(VisualRegressionOutcome {
            baseline_updated: false,
            mean_ssim: diff.mean_ssim,
            min_block_ssim: diff.min_block_ssim,
            changed_blocks: diff.changed_blocks,
            total_blocks: diff.total_blocks,
            heatmap_path: saved_heatmap,
            heatmap_png: Some(diff.heatmap_png),
            diff_strip_path: saved_strip,
            diff_strip_png: strip_png,
            html_report_path: saved_html,
        })
    }

    pub async fn set_display(
        &mut self,
        serial_override: Option<&str>,
        dark_mode: Option<bool>,
        font_scale: Option<f32>,
    ) -> Result<Vec<String>> {
        let driver = self.active_driver(serial_override).await?;
        if dark_mode.is_some() || font_scale.is_some() {
            self.enforce_mutation_policy_driver("display", &driver)
                .await?;
        }
        match &driver {
            ActiveDriver::Android(dev) => {
                let mut applied = Vec::new();
                if let Some(dark) = dark_mode {
                    dev.set_dark_mode(dark).await?;
                    applied.push(format!("dark_mode={dark}"));
                }
                if let Some(scale) = font_scale {
                    dev.set_font_scale(scale).await?;
                    applied.push(format!("font_scale={scale:.2}"));
                }
                Ok(applied)
            }
            ActiveDriver::Ios(ios) => {
                if font_scale.is_some() {
                    bail!(
                        "font_scale override is Android-only; active target '{}' is iOS",
                        ios.serial()
                    );
                }
                let mut applied = Vec::new();
                if let Some(dark) = dark_mode {
                    match ios.target() {
                        IosTarget::Simulator { udid } => {
                            let appearance = if dark {
                                SimAppearance::Dark
                            } else {
                                SimAppearance::Light
                            };
                            ios_simctl::set_appearance(udid, appearance).await?;
                            applied.push(format!("dark_mode={dark}"));
                        }
                        _ => bail!(
                            "dark_mode toggle on iOS is only supported on macOS iOS Simulators via `simctl ui appearance` (target '{}' is not a Simulator)",
                            ios.serial()
                        ),
                    }
                }
                Ok(applied)
            }
            ActiveDriver::Remote(rem) => bail!(
                "display theme/font_scale overrides are not yet supported over remote LAN Device Farm (device '{}')",
                rem.serial()
            ),
        }
    }

    #[allow(dead_code)]
    pub async fn list_webview_sockets(&mut self, serial_override: Option<&str>) -> Result<Vec<String>> {
        let dev = self
            .android_only_device(
                serial_override,
                "Android WebView DevTools socket discovery",
                "use `papz-mobile webviews` or `papz-mobile ios webviews` for iOS Web Inspector targets",
            )
            .await?;
        self.enforce_read_policy("webviews", &dev).await?;
        Ok(dev.list_webview_sockets().await?)
    }

    /// Lists inspectable WebView targets across both Android (abstract DevTools Unix sockets)
    /// and iOS (USB `com.apple.webinspector` Mobile Safari tabs & `WKWebView` pages).
    pub async fn list_webviews(&mut self, serial_override: Option<&str>) -> Result<WebviewsReport> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("webviews", &driver).await?;
        match &driver {
            ActiveDriver::Android(dev) => {
                let sockets = dev.list_webview_sockets().await?;
                Ok(WebviewsReport::Android {
                    serial: dev.serial().to_string(),
                    sockets,
                })
            }
            ActiveDriver::Ios(ios) => match ios.target() {
                IosTarget::PhysicalUsb { udid, .. } => {
                    let host_cfg = self.ios_host_provider_config()?;
                    let report = inspect_ios_webviews(Some(udid), &host_cfg).await?;
                    Ok(WebviewsReport::Ios {
                        udid: udid.clone(),
                        targets: report.targets,
                        hint: report.hint,
                    })
                }
                IosTarget::Simulator { udid } | IosTarget::DirectRunner { id: udid, .. } => {
                    bail!(
                        "iOS Web Inspector discovery via `com.apple.webinspector` requires a physical USB iOS device (active target '{udid}' is not physical USB; use `papz-mobile ios webviews --udid <usb-udid>` for USB targets or Safari Develop menu on macOS Simulators)"
                    )
                }
            },
            ActiveDriver::Remote(rem) => bail!(
                "WebView socket/Web Inspector discovery requires direct host USB/ADB access (device '{}' is connected via remote LAN Device Farm)",
                rem.serial()
            ),
        }
    }

    /// Forwards an Android WebView / Chrome DevTools abstract Unix socket to a local TCP port
    /// ready for `papz` CDP inspection.
    pub async fn forward_webview_cdp(
        &mut self,
        serial_override: Option<&str>,
        socket_override: Option<&str>,
        local_port: u16,
    ) -> Result<WebviewForwardInfo> {
        let dev = self
            .android_only_device(
                serial_override,
                "Android WebView CDP port forwarding",
                "use `papz-mobile ios webkit-bridge` (or `mobile_ios_control action=webviews`) for iOS Safari/WKWebView CDP bridging",
            )
            .await?;
        // CDP exposes DOM/JS evaluation, so enforce mutation policy & package fence.
        self.enforce_mutation_policy("webview_forward", &dev)
            .await?;
        let serial = dev.serial().to_string();
        let socket = if let Some(s) = socket_override {
            s.trim_start_matches("localabstract:").to_string()
        } else {
            let sockets = dev.list_webview_sockets().await?;
            sockets.into_iter().next().ok_or_else(|| {
                anyhow!("no debuggable WebView DevTools sockets found on '{serial}' (open a debuggable WebView or Chrome tab first)")
            })?
        };
        let remote = format!("localabstract:{socket}");
        let bound_port = self.adb.forward_port(&serial, local_port, &remote).await?;
        Ok(WebviewForwardInfo {
            serial,
            socket,
            local_port: bound_port,
            cdp_http_url: format!("http://127.0.0.1:{bound_port}"),
        })
    }

    /// Connects to a Dart VM Service across both Android (ADB port forward + logcat discovery)
    /// and iOS (direct WS on Simulator/DirectRunner or `os_trace_relay` + `usbmuxd` TCP forward
    /// on physical USB devices).
    async fn connect_flutter_vm_for_driver(
        &self,
        driver: &ActiveDriver,
        explicit_ws_uri: Option<&str>,
    ) -> Result<(FlutterVmClient, FlutterConnectionGuard)> {
        match driver {
            ActiveDriver::Android(dev) => {
                let serial = dev.serial().to_string();
                let (vm, forwarded_port) =
                    connect_via_adb(&self.adb, &serial, explicit_ws_uri).await?;
                let guard = match forwarded_port {
                    Some(local_port) => FlutterConnectionGuard::Adb { serial, local_port },
                    None => FlutterConnectionGuard::None,
                };
                Ok((vm, guard))
            }
            ActiveDriver::Ios(ios) => connect_flutter_vm_ios(ios, explicit_ws_uri).await,
            ActiveDriver::Remote(rem) => bail!(
                "Flutter VM Service inspection requires direct local USB/ADB forwarding or an explicit --ws-uri (device '{}' is connected via remote LAN Device Farm)",
                rem.serial()
            ),
        }
    }

    async fn cleanup_flutter_guard(&self, guard: FlutterConnectionGuard) {
        match guard {
            FlutterConnectionGuard::None => {}
            FlutterConnectionGuard::Adb { serial, local_port } => {
                let _ = self.adb.remove_forward(&serial, local_port).await;
            }
            FlutterConnectionGuard::IosUsb(handle) => {
                handle.shutdown().await;
            }
        }
    }

    /// Inspects the live Flutter Widget summary tree via Dart VM Service (Android ADB or iOS).
    pub async fn flutter_tree(
        &mut self,
        serial_override: Option<&str>,
        explicit_ws_uri: Option<&str>,
        max_depth: u16,
        max_nodes: usize,
    ) -> Result<(FlutterVmSummary, Vec<FlutterWidgetNode>, String)> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_read_policy_driver("flutter_tree", &driver)
            .await?;
        let (mut vm, guard) = self
            .connect_flutter_vm_for_driver(&driver, explicit_ws_uri)
            .await?;
        let res = vm.widget_tree(&self.policy, max_depth, max_nodes).await;
        self.cleanup_flutter_guard(guard).await;
        let (summary, nodes) = res?;
        let formatted = format_widget_tree(&summary, &nodes);
        Ok((summary, nodes, formatted))
    }

    /// Triggers Flutter `reloadSources` hot reload or `ext.flutter.reassemble` rebuild
    /// (Android ADB or iOS).
    pub async fn flutter_reload(
        &mut self,
        serial_override: Option<&str>,
        explicit_ws_uri: Option<&str>,
        restart: bool,
        force: bool,
    ) -> Result<HotReloadReport> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("flutter_reload", &driver)
            .await?;
        let (mut vm, guard) = self
            .connect_flutter_vm_for_driver(&driver, explicit_ws_uri)
            .await?;
        let res = vm.reload(restart, force).await;
        self.cleanup_flutter_guard(guard).await;
        Ok(res?)
    }

    /// Records a hardware-encoded H.264 `.mp4` screen capture using the scoped `"rec"` lock
    /// (allowing concurrent `papz-mobile` UI automation) and saves it atomically to disk.
    pub async fn record_video(
        &mut self,
        serial_override: Option<&str>,
        duration_secs: u32,
        bit_rate_bps: u32,
        max_size: Option<&str>,
        out_path: &Path,
    ) -> Result<VideoCaptureOutcome> {
        let (dev, _rec_lease) = self.acquire_recording_device(serial_override).await?;
        self.enforce_read_policy("record_video", &dev).await?;
        self.ensure_no_live_detached_recording(&dev).await?;
        let mp4 = dev
            .record_screen_mp4(duration_secs, bit_rate_bps, max_size)
            .await?;
        save_output_bytes(out_path, &mp4)?;
        Ok(VideoCaptureOutcome {
            path: out_path.to_path_buf(),
            bytes: mp4.len(),
            duration_secs: duration_secs.clamp(1, 180),
        })
    }

    /// Starts a non-blocking detached on-device `screenrecord` session under the `"rec"` lock,
    /// persisting `rec-<safe>.json` so a subsequent `stop_video_recording` can finalize and pull it.
    pub async fn start_video_recording(
        &mut self,
        serial_override: Option<&str>,
        max_duration_secs: u32,
        bit_rate_bps: u32,
        max_size: Option<&str>,
    ) -> Result<RecordingState> {
        // 1. Acquire `"rec"` lock only (never blocks `"dev"` UI automation) and check read policy.
        let (dev, _rec_lease) = self.acquire_recording_device(serial_override).await?;
        self.enforce_read_policy("record_video", &dev).await?;

        // 2. Reject if a live recording PID exists; otherwise clean up stale state automatically.
        self.ensure_no_live_detached_recording(&dev).await?;

        // 3. Launch detached `screenrecord` and atomically persist `rec-<safe>.json`.
        let started = dev
            .start_screen_recording(max_duration_secs, bit_rate_bps, max_size)
            .await?;
        let state = RecordingState {
            serial: dev.serial().to_string(),
            pid: started.pid,
            remote_path: started.remote_path,
            started_at_unix: now_unix_secs(),
            max_duration_secs: started.max_duration_secs,
            bit_rate_bps: started.bit_rate_bps,
        };
        let lock_dir = self.config.resolved_lock_dir();
        if let Err(e) = state.write(&lock_dir) {
            let _ = dev.cleanup_recording_file(&state.remote_path).await;
            return Err(anyhow!("failed to persist recording state: {e}"));
        }
        Ok(state)
    }

    /// Stops the active detached `screenrecord` session for the target device (`SIGINT` + flush
    /// wait), pulls the finalized `.mp4` atomically to `out_path`, cleans up device + state files,
    /// and returns `VideoCaptureOutcome`.
    pub async fn stop_video_recording(
        &mut self,
        serial_override: Option<&str>,
        out_path: &Path,
    ) -> Result<VideoCaptureOutcome> {
        // 1. Acquire `"rec"` lock only, enforce read policy, and confine output path upfront.
        let (dev, _rec_lease) = self.acquire_recording_device(serial_override).await?;
        self.enforce_read_policy("record_video", &dev).await?;
        let resolved_out = resolve_confined_output_path(out_path)?;

        // 2. Load persisted recording metadata.
        let lock_dir = self.config.resolved_lock_dir();
        let state = RecordingState::read(&lock_dir, dev.serial())
            .context("read recording state")?
            .ok_or_else(|| {
                anyhow!(
                    "no active screen recording found for device '{}' (start one with `papz-mobile record-video start`)",
                    dev.serial()
                )
            })?;

        // 3. Stop, flush, pull atomically, and ALWAYS remove local state + remote temp file.
        let pull_res = dev
            .stop_screen_recording(state.pid, &state.remote_path, &resolved_out)
            .await;
        let _ = RecordingState::remove(&lock_dir, dev.serial());
        let bytes = pull_res?;
        let elapsed_secs = now_unix_secs()
            .saturating_sub(state.started_at_unix)
            .max(1)
            .min(u64::from(state.max_duration_secs)) as u32;
        Ok(VideoCaptureOutcome {
            path: out_path.to_path_buf(),
            bytes,
            duration_secs: elapsed_secs,
        })
    }

    /// Ensures no live detached recording is active on `dev`, cleaning up any stale `rec-*.json`
    /// whose PID has already exited.
    async fn ensure_no_live_detached_recording(&self, dev: &AndroidDevice) -> Result<()> {
        let lock_dir = self.config.resolved_lock_dir();
        let existing = match RecordingState::read(&lock_dir, dev.serial()) {
            Ok(Some(st)) => st,
            Ok(None) => return Ok(()),
            Err(_) => {
                // Corrupt state file: remove so recordings are not permanently wedged.
                let _ = RecordingState::remove(&lock_dir, dev.serial());
                return Ok(());
            }
        };
        if dev.is_process_alive(existing.pid).await.unwrap_or(false) {
            bail!(
                "screen recording is already active on '{}' (pid={}, remote={}); stop it first with `papz-mobile record-video stop -o <out.mp4>`",
                dev.serial(),
                existing.pid,
                existing.remote_path
            );
        }
        // Stale state from an expired/crashed recording: clean up remote + local state files.
        let _ = dev.cleanup_recording_file(&existing.remote_path).await;
        let _ = RecordingState::remove(&lock_dir, dev.serial());
        Ok(())
    }

    /// Captures hardware MediaCodec H.264 video via `papz-helper.dex` into a `GopRingBuffer` for
    /// `duration_secs` and writes either a playable `.mp4` or a redacted `.papztrace` bundle.
    pub async fn save_replay(
        &mut self,
        serial_override: Option<&str>,
        out_path: &Path,
        duration_secs: u64,
        max_width: u32,
        fps: u32,
        as_trace: bool,
    ) -> Result<ReplaySaveOutcome> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("replay", &dev).await?;
        let serial = dev.serial().to_string();

        let dur = duration_secs.clamp(1, 60);
        let mw = max_width.clamp(240, 1920);
        let max_fps = fps.clamp(5, 60);
        let resolved_out = resolve_confined_output_path(out_path)?;

        let cfg = VideoStreamConfig {
            display_id: self.active_display_id(),
            max_width: mw,
            max_fps,
            bit_rate_bps: 4_000_000,
            codec: papz_mobile_core::VideoCodec::H264,
        };

        // 1. Start on-device hardware MediaCodec H.264 stream and guarantee stop on all paths.
        dev.start_video_stream(&cfg)
            .await
            .context("failed to start hardware MediaCodec H.264 stream")?;

        let mut ring = GopRingBuffer::new(dur.saturating_add(5), 32 * 1024 * 1024);
        let capture_res: Result<()> = async {
            let mut stream = dev
                .connect_video_stream()
                .await
                .context("failed to connect to localabstract:papz_mobile_video")?;
            let deadline = Instant::now() + Duration::from_secs(dur);
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, Pmv1Packet::read_async(&mut stream)).await {
                    Ok(Ok(pkt)) => ring.push(pkt),
                    Ok(Err(_)) | Err(_) => break,
                }
            }
            Ok(())
        }
        .await;

        let _ = dev.stop_video_stream().await;
        capture_res?;

        // 2. Snapshot IDR-aligned GOPs and emit `.mp4` or `.papztrace`.
        let gop_snap = ring.snapshot();
        if gop_snap.frames.is_empty() {
            bail!(
                "hardware H.264 replay captured 0 frames in {dur}s (ensure screen is unlocked or active)"
            );
        }

        let (format_label, bytes_written) = if as_trace {
            let replay_mp4 = mux_h264_mp4(&gop_snap)
                .context("failed to mux H.264 replay MP4 for .papztrace")?;
            let screenshot_webp = self
                .screenshot(None, Some("webp"), None, Some(mw), false, None)
                .await
                .ok()
                .map(|img| img.bytes);
            let ui_tree = self
                .snapshot(None, false, false, None)
                .await
                .ok()
                .map(|(_, txt)| txt);
            let fg_pkg = self
                .last_snapshot()
                .and_then(|s| s.package.clone());
            let crashes = self
                .collect_crashes_detailed(None, fg_pkg.as_deref(), Some(5))
                .await
                .unwrap_or_default();
            let crashes_json = if crashes.is_empty() {
                None
            } else {
                serde_json::to_string_pretty(&crashes).ok()
            };
            let bundle = PapzTraceBundle {
                device_serial: serial,
                package: fg_pkg,
                reason: format!("manual replay capture ({dur}s)"),
                created_at_ms: None,
                crash_count: crashes.len(),
                replay_mp4: Some(replay_mp4),
                screenshot_webp,
                ui_tree,
                crashes_json,
                report_json: None,
            };
            let n = write_papztrace(&resolved_out, &bundle)
                .context("failed to write .papztrace bundle")?;
            ("papztrace", n as usize)
        } else {
            let n = mux_h264_mp4_to_file(&gop_snap, &resolved_out)
                .context("failed to mux H.264 replay .mp4")?;
            ("mp4", n)
        };

        Ok(ReplaySaveOutcome {
            path: resolved_out,
            format: format_label.to_string(),
            bytes: bytes_written,
            duration_secs: dur,
            frames: gop_snap.frames.len(),
            width: gop_snap.width,
            height: gop_snap.height,
        })
    }

    /// Runs an automated mobile QA sweep across (light/dark) × font_scales (and optional isolated
    /// virtual displays on Android), emitting a `piccy` contact sheet PNG + standalone zero-CDN
    /// HTML5 QA report. On Android, disables global animations during the sweep and always restores
    /// display + animation scales and tears down virtual displays afterward. On iOS, attempts native
    /// appearance toggling (`simctl` / iOS 26+ CoreDevice) with non-fatal notes on unsupported
    /// physical targets, deduplicates unsupported font scales, captures settled Retina screenshots,
    /// and runs Apple HIG 44pt / VoiceOver audits without touching ADB.
    #[allow(clippy::too_many_arguments)]
    pub async fn qa_matrix(
        &mut self,
        serial_override: Option<&str>,
        out_dir: &Path,
        font_scales: &[f32],
        html_out: Option<&Path>,
        include_wcag: bool,
        strict_density: bool,
        virtual_displays: &[VirtualDisplaySpec],
    ) -> Result<QaMatrixReport> {
        let driver = self.active_driver(serial_override).await?;
        self.enforce_mutation_policy_driver("qa_matrix", &driver)
            .await?;
        std::fs::create_dir_all(out_dir)?;

        match driver {
            ActiveDriver::Ios(ios) => {
                self.qa_matrix_ios(
                    &ios,
                    out_dir,
                    font_scales,
                    html_out,
                    include_wcag,
                    strict_density,
                    virtual_displays,
                )
                .await
            }
            ActiveDriver::Remote(rem) => {
                self.qa_matrix_remote(
                    &rem,
                    out_dir,
                    font_scales,
                    html_out,
                    include_wcag,
                    strict_density,
                    virtual_displays,
                )
                .await
            }
            ActiveDriver::Android(dev) => {
                // 1. Save current animation scales, active display, and foreground app before sweeping.
                let saved_scales = dev.get_animation_scales().await.ok();
                let prev_display_id = self.active_display_id();
                let fg_before = dev
                    .foreground_app()
                    .await
                    .ok()
                    .flatten()
                    .map(|(pkg, _)| pkg);
                let _ = dev.set_animations_enabled(false).await;

                // 2. Sweep across either isolated virtual displays or the current active display.
                let sweep_res: Result<(Vec<QaMatrixEntry>, Vec<ContactTile>, Vec<QaCaseReport>)> =
                    async {
                        let mut entries = Vec::new();
                        let mut tiles = Vec::new();
                        let mut cases = Vec::new();

                        if virtual_displays.is_empty() {
                            for &dark in &[false, true] {
                                let _ = dev.set_dark_mode(dark).await;
                                for &scale in font_scales {
                                    self.run_qa_matrix_cell(
                                        &dev,
                                        out_dir,
                                        dark,
                                        scale,
                                        include_wcag,
                                        strict_density,
                                        None,
                                        &mut entries,
                                        &mut tiles,
                                        &mut cases,
                                    )
                                    .await?;
                                }
                            }
                        } else {
                            for spec in virtual_displays {
                                let vp_label =
                                    format!("{}x{}@{}", spec.width, spec.height, spec.density_dpi);
                                let vd_id =
                                    self.create_virtual_display(None, spec, true).await?;
                                let vd_res: Result<()> = async {
                                    if let Some(pkg) = fg_before.as_deref() {
                                        let _ = dev.launch_on_display(pkg, None, vd_id).await;
                                        tokio::time::sleep(Duration::from_millis(500)).await;
                                    }
                                    for &dark in &[false, true] {
                                        let _ = dev.set_dark_mode(dark).await;
                                        for &scale in font_scales {
                                            self.run_qa_matrix_cell(
                                                &dev,
                                                out_dir,
                                                dark,
                                                scale,
                                                include_wcag,
                                                strict_density,
                                                Some(vp_label.as_str()),
                                                &mut entries,
                                                &mut tiles,
                                                &mut cases,
                                            )
                                            .await?;
                                        }
                                    }
                                    Ok(())
                                }
                                .await;
                                // Guarantee virtual display teardown on both success and error paths.
                                let _ = self.destroy_virtual_display(None, vd_id).await;
                                vd_res?;
                            }
                        }
                        Ok((entries, tiles, cases))
                    }
                    .await;

                // 3. Always restore active display binding, display defaults, and saved animation scales.
                self.set_active_display(prev_display_id);
                let _ = dev.set_font_scale(1.0).await;
                let _ = dev.set_dark_mode(false).await;
                if let Some(scales) = saved_scales {
                    let _ = dev.set_animation_scales(scales).await;
                }
                let (entries, tiles, cases) = sweep_res?;

                // 4. Emit piccy contact sheet PNG and standalone zero-CDN HTML5 report.
                let mut contact_sheet_bytes = None;
                let mut contact_sheet_path = None;
                if !tiles.is_empty() {
                    if let Ok(sheet_png) = build_contact_sheet(&tiles, 2, 540) {
                        let sheet_path = out_dir.join("contact_sheet.png");
                        save_output_bytes(&sheet_path, &sheet_png)?;
                        contact_sheet_bytes = Some(sheet_png);
                        contact_sheet_path = Some(sheet_path);
                    }
                }

                let health = dev.collect_system_health().await.ok();
                let telemetry = health.map(|h| QaTelemetryMetrics {
                    battery_percent: h.battery_level_pct,
                    ..QaTelemetryMetrics::default()
                });
                let fg_pkg = self
                    .last_snapshot()
                    .and_then(|s| s.package.clone())
                    .or(fg_before);
                let target_html_path = html_out
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| out_dir.join("qa_report.html"));
                let html_data = QaHtmlReportData {
                    title: "papz-mobile QA Matrix Report".to_string(),
                    generated_at: Some(format!("unix:{}", now_unix_secs())),
                    device_serial: Some(dev.serial().to_string()),
                    device_model: None,
                    app_package: fg_pkg,
                    os_version: None,
                    contact_sheet_bytes,
                    telemetry,
                    cases,
                };
                let html = render_qa_html_report(&html_data);
                save_output_bytes(&target_html_path, html.as_bytes())?;

                Ok(QaMatrixReport {
                    entries,
                    contact_sheet_path,
                    html_report_path: Some(target_html_path),
                    notes: Vec::new(),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn qa_matrix_ios(
        &mut self,
        ios: &IosDevice,
        out_dir: &Path,
        font_scales: &[f32],
        html_out: Option<&Path>,
        include_wcag: bool,
        strict_density: bool,
        virtual_displays: &[VirtualDisplaySpec],
    ) -> Result<QaMatrixReport> {
        let mut report_notes: Vec<String> = Vec::new();

        // 1. Record non-fatal notes for Android-only options (virtual displays, font_scale).
        if !virtual_displays.is_empty() {
            report_notes.push(
                "iOS does not support Android virtual displays; running QA matrix against active iOS display."
                    .to_string(),
            );
        }

        let has_non_default_scale = font_scales.iter().any(|s| (*s - 1.0).abs() > 0.01);
        let font_scale_note = if has_non_default_scale || font_scales.len() > 1 {
            let requested: Vec<String> = font_scales.iter().map(|s| format!("{s:.2}x")).collect();
            let note = format!(
                "iOS Dynamic Type font scaling cannot be toggled programmatically (requested: {}); deduplicated to 1.00x.",
                requested.join(", ")
            );
            report_notes.push(note.clone());
            Some(note)
        } else {
            None
        };

        // 2. Capture initial UI appearance (best-effort; only available on iOS 26/27+ CoreDevice).
        let saved_style = ios.get_ui_style().await.ok();
        let mut any_style_toggled = false;
        let mut style_unsupported_recorded = false;

        let mut entries = Vec::new();
        let mut tiles = Vec::new();
        let mut cases = Vec::new();

        // 3. Sweep light/dark appearance cells at deduplicated 1.00x scale.
        let sweep_res: Result<()> = async {
            for &dark in &[false, true] {
                let style = if dark {
                    NativeUiStyle::Dark
                } else {
                    NativeUiStyle::Light
                };
                let mut cell_notes: Vec<String> = Vec::new();
                match ios.set_ui_style(style).await {
                    Ok(()) => {
                        any_style_toggled = true;
                        tokio::time::sleep(Duration::from_millis(350)).await;
                    }
                    Err(err) => {
                        let note = format!(
                            "system appearance toggle to {} unsupported on this iOS target ({err}); captured current appearance",
                            if dark { "dark" } else { "light" }
                        );
                        cell_notes.push(note);
                        if !style_unsupported_recorded {
                            style_unsupported_recorded = true;
                            report_notes.push(format!(
                                "iOS system light/dark theme toggle unsupported on this target ({err}); cells captured with current system appearance."
                            ));
                        }
                    }
                }
                if let Some(fs_note) = font_scale_note.as_deref() {
                    cell_notes.push(fs_note.to_string());
                }

                let cell_note = if cell_notes.is_empty() {
                    None
                } else {
                    Some(cell_notes.join("; "))
                };

                self.run_qa_matrix_cell_ios(
                    out_dir,
                    dark,
                    1.0,
                    include_wcag,
                    strict_density,
                    cell_note,
                    &mut entries,
                    &mut tiles,
                    &mut cases,
                )
                .await?;
            }
            Ok(())
        }
        .await;

        // 4. Restore prior iOS appearance only if we successfully toggled it during the sweep.
        if any_style_toggled {
            let restore = saved_style.unwrap_or(NativeUiStyle::Light);
            let _ = ios.set_ui_style(restore).await;
        }
        sweep_res?;

        // 5. Emit piccy contact sheet PNG and standalone zero-CDN HTML5 report without touching ADB.
        let mut contact_sheet_bytes = None;
        let mut contact_sheet_path = None;
        if !tiles.is_empty() {
            if let Ok(sheet_png) = build_contact_sheet(&tiles, 2, 540) {
                let sheet_path = out_dir.join("contact_sheet.png");
                save_output_bytes(&sheet_path, &sheet_png)?;
                contact_sheet_bytes = Some(sheet_png);
                contact_sheet_path = Some(sheet_path);
            }
        }

        let runner_health = ios
            .runner_client()
            .with_timeout(Duration::from_secs(2))
            .health()
            .await
            .ok();
        let fg_pkg = self
            .last_snapshot()
            .and_then(|s| s.package.clone())
            .or_else(|| runner_health.as_ref().and_then(|h| h.bundle_id.clone()));
        let telemetry = TelemetryExt::collect_telemetry(ios, fg_pkg.as_deref())
            .await
            .ok()
            .map(|t| QaTelemetryMetrics {
                memory_used_mb: t.total_pss_kb.map(|kb| kb / 1024),
                frame_jank_percent: t.janky_frame_pct.map(f64::from),
                ..QaTelemetryMetrics::default()
            });

        let target_html_path = html_out
            .map(Path::to_path_buf)
            .unwrap_or_else(|| out_dir.join("qa_report.html"));
        let html_data = QaHtmlReportData {
            title: "papz-mobile QA Matrix Report (iOS)".to_string(),
            generated_at: Some(format!("unix:{}", now_unix_secs())),
            device_serial: Some(ios.serial().to_string()),
            device_model: runner_health.as_ref().and_then(|h| h.device_model.clone()),
            app_package: fg_pkg,
            os_version: runner_health.as_ref().and_then(|h| h.os_version.clone()),
            contact_sheet_bytes,
            telemetry,
            cases,
        };
        let html = render_qa_html_report(&html_data);
        save_output_bytes(&target_html_path, html.as_bytes())?;

        Ok(QaMatrixReport {
            entries,
            contact_sheet_path,
            html_report_path: Some(target_html_path),
            notes: report_notes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn qa_matrix_remote(
        &mut self,
        rem: &RemoteDevice,
        out_dir: &Path,
        font_scales: &[f32],
        html_out: Option<&Path>,
        include_wcag: bool,
        strict_density: bool,
        virtual_displays: &[VirtualDisplaySpec],
    ) -> Result<QaMatrixReport> {
        let mut report_notes: Vec<String> = Vec::new();
        if !virtual_displays.is_empty() {
            report_notes.push(
                "Remote LAN Device Farm QA matrix does not provision virtual displays; running against the remote device's active display."
                    .to_string(),
            );
        }
        if font_scales.len() > 1 || font_scales.iter().any(|s| (*s - 1.0).abs() > 0.01) {
            report_notes.push(
                "Remote LAN Device Farm QA matrix captures current display theme & font scale (1.00x)."
                    .to_string(),
            );
        }

        let mut entries = Vec::new();
        let mut tiles = Vec::new();
        let mut cases = Vec::new();
        let note = (!report_notes.is_empty()).then(|| report_notes.join("; "));
        self.run_qa_matrix_cell_ios(
            out_dir,
            false,
            1.0,
            include_wcag,
            strict_density,
            note,
            &mut entries,
            &mut tiles,
            &mut cases,
        )
        .await?;

        let mut contact_sheet_bytes = None;
        let mut contact_sheet_path = None;
        if !tiles.is_empty() {
            if let Ok(sheet_png) = build_contact_sheet(&tiles, 2, 540) {
                let sheet_path = out_dir.join("contact_sheet.png");
                save_output_bytes(&sheet_path, &sheet_png)?;
                contact_sheet_bytes = Some(sheet_png);
                contact_sheet_path = Some(sheet_path);
            }
        }

        let details = DeviceDriver::device_details(rem).await.ok();
        let fg_pkg = self.last_snapshot().and_then(|s| s.package.clone());
        let telemetry = TelemetryExt::collect_telemetry(rem, fg_pkg.as_deref())
            .await
            .ok()
            .map(|t| QaTelemetryMetrics {
                memory_used_mb: t.total_pss_kb.map(|kb| kb / 1024),
                frame_jank_percent: t.janky_frame_pct.map(f64::from),
                ..QaTelemetryMetrics::default()
            });

        let target_html_path = html_out
            .map(Path::to_path_buf)
            .unwrap_or_else(|| out_dir.join("qa_report.html"));
        let html_data = QaHtmlReportData {
            title: format!(
                "papz-mobile QA Matrix Report (Remote {})",
                rem.platform()
            ),
            generated_at: Some(format!("unix:{}", now_unix_secs())),
            device_serial: Some(rem.serial().to_string()),
            device_model: details.as_ref().and_then(|d| d.info.model.clone()),
            app_package: fg_pkg,
            os_version: details.as_ref().and_then(|d| d.os_version.clone()),
            contact_sheet_bytes,
            telemetry,
            cases,
        };
        let html = render_qa_html_report(&html_data);
        save_output_bytes(&target_html_path, html.as_bytes())?;

        Ok(QaMatrixReport {
            entries,
            contact_sheet_path,
            html_report_path: Some(target_html_path),
            notes: report_notes,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_qa_matrix_cell_ios(
        &mut self,
        out_dir: &Path,
        dark: bool,
        scale: f32,
        include_wcag: bool,
        strict_density: bool,
        cell_note: Option<String>,
        entries: &mut Vec<QaMatrixEntry>,
        tiles: &mut Vec<ContactTile>,
        cases: &mut Vec<QaCaseReport>,
    ) -> Result<()> {
        let case_t0 = Instant::now();
        let theme = if dark { "dark" } else { "light" };
        let scale_slug = format!("{scale:.2}").replace('.', "_");
        let file_name = format!("{theme}_scale_{scale_slug}.webp");
        let case_id = format!("ios-{theme}-{scale_slug}");
        let case_title = format!("iOS {theme} theme @ {scale:.2}x");

        let shot_path = out_dir.join(file_name);
        // Uses `capture_raw_png(_, true)` -> `DeviceDriver::capture_screenshot_png(ios, None)` with dHash settling.
        let img = self
            .screenshot(None, Some("webp"), None, None, true, Some(&shot_path))
            .await?;
        let report = self
            .audit_with_options(
                None,
                AuditOptions {
                    include_wcag,
                    strict_density,
                },
            )
            .await?;
        let status = if report.errors > 0 {
            QaCaseStatus::Fail
        } else if report.warnings > 0 {
            QaCaseStatus::Warn
        } else {
            QaCaseStatus::Pass
        };
        let tile_label = format!(
            "iOS {theme} {scale:.2}x ({}E/{}W)",
            report.errors, report.warnings
        );
        tiles.push(ContactTile::new(tile_label, img.bytes.clone()));
        cases.push(QaCaseReport {
            id: case_id,
            title: case_title,
            status,
            summary: Some(format!(
                "{}x{}, {} errors, {} warnings, {} WCAG checks",
                img.width,
                img.height,
                report.errors,
                report.warnings,
                report.wcag_checks.len()
            )),
            duration_ms: Some(case_t0.elapsed().as_millis() as u64),
            ssim: None,
            screenshot_bytes: Some(img.bytes.clone()),
            screenshot_mime: Some(img.mime_type.to_string()),
            diff_strip_bytes: None,
            findings: report.findings,
            wcag_checks: report.wcag_checks,
            notes: cell_note.clone(),
        });
        entries.push(QaMatrixEntry {
            theme: theme.to_string(),
            font_scale: scale,
            viewport: None,
            screenshot_path: shot_path,
            width: img.width,
            height: img.height,
            errors: report.errors,
            warnings: report.warnings,
            note: cell_note,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_qa_matrix_cell(
        &mut self,
        dev: &AndroidDevice,
        out_dir: &Path,
        dark: bool,
        scale: f32,
        include_wcag: bool,
        strict_density: bool,
        viewport: Option<&str>,
        entries: &mut Vec<QaMatrixEntry>,
        tiles: &mut Vec<ContactTile>,
        cases: &mut Vec<QaCaseReport>,
    ) -> Result<()> {
        let case_t0 = Instant::now();
        let _ = dev.set_font_scale(scale).await;
        tokio::time::sleep(Duration::from_millis(450)).await;

        let theme = if dark { "dark" } else { "light" };
        let scale_slug = format!("{scale:.2}").replace('.', "_");
        let (file_name, case_id, case_title, tile_prefix) = match viewport {
            Some(vp) => {
                let vp_slug = vp.replace('@', "_");
                (
                    format!("vd_{vp_slug}_{theme}_scale_{scale_slug}.webp"),
                    format!("vd-{vp_slug}-{theme}-{scale_slug}"),
                    format!("{vp} {theme} theme @ {scale:.2}x font scale"),
                    format!("{vp} "),
                )
            }
            None => (
                format!("{theme}_scale_{scale_slug}.webp"),
                format!("{theme}-{scale_slug}"),
                format!("{theme} theme @ {scale:.2}x font scale"),
                String::new(),
            ),
        };

        let shot_path = out_dir.join(file_name);
        let img = self
            .screenshot(None, Some("webp"), None, None, true, Some(&shot_path))
            .await?;
        let report = self
            .audit_with_options(
                None,
                AuditOptions {
                    include_wcag,
                    strict_density,
                },
            )
            .await?;
        let status = if report.errors > 0 {
            QaCaseStatus::Fail
        } else if report.warnings > 0 {
            QaCaseStatus::Warn
        } else {
            QaCaseStatus::Pass
        };
        let tile_label = format!(
            "{tile_prefix}{theme} {scale:.2}x ({}E/{}W)",
            report.errors, report.warnings
        );
        tiles.push(ContactTile::new(tile_label, img.bytes.clone()));
        cases.push(QaCaseReport {
            id: case_id,
            title: case_title,
            status,
            summary: Some(format!(
                "{}x{}, {} errors, {} warnings, {} WCAG checks",
                img.width,
                img.height,
                report.errors,
                report.warnings,
                report.wcag_checks.len()
            )),
            duration_ms: Some(case_t0.elapsed().as_millis() as u64),
            ssim: None,
            screenshot_bytes: Some(img.bytes.clone()),
            screenshot_mime: Some(img.mime_type.to_string()),
            diff_strip_bytes: None,
            findings: report.findings,
            wcag_checks: report.wcag_checks,
            notes: None,
        });
        entries.push(QaMatrixEntry {
            theme: theme.to_string(),
            font_scale: scale,
            viewport: viewport.map(ToString::to_string),
            screenshot_path: shot_path,
            width: img.width,
            height: img.height,
            errors: report.errors,
            warnings: report.warnings,
            note: None,
        });
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Sprint C: 4-Tier Voice/AudioPolicy, Camera Injection, Emulation, GPX & TalkBack
    // -------------------------------------------------------------------------

    /// Lists locally discovered TTS and STT providers without requiring a connected device.
    #[must_use]
    pub fn voice_providers() -> Vec<VoiceProviderInfo> {
        discover_voice_providers()
    }

    /// Lists Tier-1 Android on-device TTS & STT engines (when a device is reachable) followed by
    /// local host fallback providers. Gracefully skips the device probe if no device is connected.
    pub async fn voice_providers_with_device(&mut self) -> Vec<VoiceProviderInfo> {
        let host = Self::voice_providers();
        let Ok(dev) = self.active_device(None).await else {
            return host;
        };
        if self.enforce_read_policy("voice_providers", &dev).await.is_err() {
            return host;
        }
        let tts = dev
            .list_native_tts_voices(None)
            .await
            .map_err(|e| e.to_string());
        let stt = dev.native_stt_info().await.map_err(|e| e.to_string());
        merge_native_voice_providers(Some(tts), Some(stt), host)
    }

    /// Lists offline Android on-device TTS voices from the connected device's built-in TTS engine.
    pub async fn voice_list_voices(&mut self, lang: Option<&str>) -> Result<NativeTtsCatalog> {
        let dev = self.active_device(None).await?;
        self.enforce_read_policy("voice_list_voices", &dev).await?;
        let filter = lang.map(str::trim).filter(|s| !s.is_empty());
        dev.list_native_tts_voices(filter)
            .await
            .context("failed to list Android on-device TTS voices")
    }

    /// Synthesizes UTF-8 `text` to a local RIFF/WAV file using Tier-1 Android on-device TTS
    /// by default (`auto` / `android-native`), with automatic fallback to host TTS CLIs.
    #[allow(clippy::too_many_arguments)]
    pub async fn voice_synth_to_wav(
        &mut self,
        text: &str,
        out_path: &Path,
        lang: Option<&str>,
        voice: Option<&str>,
        rate: f32,
        pitch: f32,
        provider: Option<&str>,
    ) -> Result<VoiceSynthFileOutcome> {
        if text.trim().is_empty() {
            bail!("cannot synthesize empty speech text");
        }
        let lang_tag = normalized_voice_lang(lang);
        let route = classify_voice_provider(provider, "android-native-tts");

        let dev = match route {
            VoiceProviderRoute::HostExplicit(_) => None,
            VoiceProviderRoute::AndroidNativeOnly => {
                let d = self.active_device(None).await?;
                self.enforce_read_policy("voice_synth_to_wav", &d).await?;
                Some(d)
            }
            VoiceProviderRoute::Auto => match self.active_device(None).await {
                Ok(d) if self.enforce_read_policy("voice_synth_to_wav", &d).await.is_ok() => {
                    Some(d)
                }
                _ => None,
            },
        };

        let mut native_err: Option<String> = None;
        if matches!(
            route,
            VoiceProviderRoute::Auto | VoiceProviderRoute::AndroidNativeOnly
        ) {
            if let Some(dev) = dev.as_ref() {
                match dev
                    .native_tts_synthesize_wav(text, Some(lang_tag), voice, rate, pitch)
                    .await
                {
                    Ok(native) => match decode_wav(&native.wav_bytes) {
                        Ok(decoded) => {
                            save_output_bytes(out_path, &native.wav_bytes)?;
                            return Ok(VoiceSynthFileOutcome {
                                path: out_path.to_path_buf(),
                                engine: format!("android-native:{}", native.engine),
                                sample_rate: native.sample_rate,
                                duration_ms: decoded.duration_ms(),
                                elapsed_ms: native.elapsed_ms,
                                bytes: native.wav_bytes.len(),
                            });
                        }
                        Err(e) => {
                            if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
                                return Err(anyhow!(
                                    "android-native TTS returned invalid WAV payload: {e}"
                                ));
                            }
                            native_err = Some(format!("invalid WAV payload: {e}"));
                        }
                    },
                    Err(e) => {
                        if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
                            return Err(anyhow!("android-native TTS failed: {e}"));
                        }
                        native_err = Some(e.to_string());
                    }
                }
            } else if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
                bail!("android-native TTS requested but no Android device is connected");
            }
        }

        let host_provider = match route {
            VoiceProviderRoute::HostExplicit(p) => Some(p.to_string()),
            VoiceProviderRoute::Auto | VoiceProviderRoute::AndroidNativeOnly => None,
        };
        let text_owned = text.to_string();
        let voice_owned = voice.map(ToString::to_string);
        let synth = tokio::task::spawn_blocking(move || {
            synthesize_speech(
                &text_owned,
                host_provider.as_deref(),
                voice_owned.as_deref(),
                16_000,
            )
        })
        .await
        .map_err(|e| anyhow!("TTS task panicked: {e}"))?
        .map_err(|host_err| match native_err {
            Some(ne) => anyhow!("android-native TTS failed ({ne}); host fallback failed: {host_err}"),
            None => anyhow!("{host_err}"),
        })?;

        let wav_bytes = encode_wav(&synth.audio);
        save_output_bytes(out_path, &wav_bytes)?;
        Ok(VoiceSynthFileOutcome {
            path: out_path.to_path_buf(),
            engine: synth.provider,
            sample_rate: synth.audio.sample_rate,
            duration_ms: synth.audio.duration_ms(),
            elapsed_ms: synth.elapsed_ms,
            bytes: wav_bytes.len(),
        })
    }

    /// Decodes a local RIFF/WAV file, normalizes to 16 kHz mono PCM16, and transcribes via
    /// Tier-1 Android on-device STT (`auto` / `android-native`) with automatic host CLI fallback.
    pub async fn voice_transcribe_wav(
        &mut self,
        wav_path: &Path,
        lang: Option<&str>,
        provider: Option<&str>,
    ) -> Result<VoiceTranscript> {
        let wav_bytes = tokio::fs::read(wav_path)
            .await
            .with_context(|| format!("failed to read WAV file {}", wav_path.display()))?;
        let decoded = decode_wav(&wav_bytes)
            .with_context(|| format!("failed to decode WAV file {}", wav_path.display()))?;
        let mono16k = normalize_pcm_16k_mono(&decoded);

        let route = classify_voice_provider(provider, "android-native-stt");
        let dev = match route {
            VoiceProviderRoute::HostExplicit(_) => None,
            VoiceProviderRoute::AndroidNativeOnly => {
                let d = self.active_device(None).await?;
                self.enforce_read_policy("voice_transcribe_wav", &d).await?;
                Some(d)
            }
            VoiceProviderRoute::Auto => match self.active_device(None).await {
                Ok(d) if self.enforce_read_policy("voice_transcribe_wav", &d).await.is_ok() => {
                    Some(d)
                }
                _ => None,
            },
        };

        transcribe_pcm_with_tier1(dev.as_ref(), &mono16k, lang, provider).await
    }

    /// Speaks/injects 16 kHz mono PCM16 audio via the 4-tier route resolver
    /// (`AppBridge` -> `AndroidPolicy` -> `EmuGrpc` -> `HostAudio`) with optional duplex reply
    /// capture, acoustic verification, WAV export, and Tier-1 Android on-device STT transcription.
    pub async fn voice_speak(
        &mut self,
        serial_override: Option<&str>,
        req: VoiceSpeakRequest,
    ) -> Result<VoiceSpeakReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("voice_speak", &dev).await?;
        if let Some(pkg) = req.package.as_deref() {
            self.policy
                .check_scoped_action("voice_speak", LeaseScope::Control, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }
        let serial = dev.serial().to_string();

        // 1. Prepare and normalize input audio to 16 kHz mono PCM16 (Tier-1 Android TTS first).
        let (pcm, source_label) = prepare_voice_input(&dev, &req).await?;
        let injected_duration_ms = pcm.duration_ms();
        let injected_samples = pcm.samples.len();
        let reply_ms = req.reply_ms.clamp(250, 45_000);

        let mut tier_notes: Vec<String> = Vec::new();

        // 2. Tier 1: First-party Flutter VM Service `ext.papz.audio.inject` (and optional capture).
        if matches!(req.route, AudioRouteKind::Auto | AudioRouteKind::AppBridge) {
            match self
                .try_voice_speak_app_bridge(&serial, &pcm, &req, reply_ms)
                .await
            {
                Ok(Some((detail, reply_pcm))) => {
                    let (reply_report, reply_wav_path, transcript, transcript_error) =
                        if let Some(cap) = reply_pcm {
                            finalize_captured_audio(
                                Some(&dev),
                                &cap,
                                req.verify_tone_hz,
                                req.save_wav.as_deref(),
                                req.transcribe,
                                req.stt_provider.as_deref(),
                                req.lang.as_deref(),
                            )
                            .await?
                        } else {
                            (None, None, None, None)
                        };
                    return Ok(VoiceSpeakReport {
                        route_used: AudioRouteKind::AppBridge,
                        source: source_label,
                        injected_duration_ms,
                        injected_samples,
                        sample_rate: pcm.sample_rate,
                        detail,
                        emu_packets: None,
                        emu_grpc_endpoint: None,
                        reply_report,
                        reply_wav_path,
                        transcript,
                        transcript_error,
                    });
                }
                Ok(None) => {
                    let msg = "Flutter ext.papz.audio.inject extension not registered on active device";
                    if req.route == AudioRouteKind::AppBridge {
                        bail!("{msg}");
                    }
                    tier_notes.push(format!("app-bridge: {msg}"));
                }
                Err(e) => {
                    if req.route == AudioRouteKind::AppBridge {
                        return Err(e);
                    }
                    tier_notes.push(format!("app-bridge: {e}"));
                }
            }
        }

        // 3. Tier 2: Android AudioPolicy full-duplex / injector via `papz-helper.dex` v0.5.0.
        if matches!(
            req.route,
            AudioRouteKind::Auto | AudioRouteKind::AndroidPolicy
        ) {
            match run_android_policy_speak(&dev, &pcm, &req, reply_ms).await {
                Ok((detail, reply_pcm)) => {
                    let (reply_report, reply_wav_path, transcript, transcript_error) =
                        if let Some(cap) = reply_pcm {
                            finalize_captured_audio(
                                Some(&dev),
                                &cap,
                                req.verify_tone_hz,
                                req.save_wav.as_deref(),
                                req.transcribe,
                                req.stt_provider.as_deref(),
                                req.lang.as_deref(),
                            )
                            .await?
                        } else {
                            (None, None, None, None)
                        };
                    return Ok(VoiceSpeakReport {
                        route_used: AudioRouteKind::AndroidPolicy,
                        source: source_label,
                        injected_duration_ms,
                        injected_samples,
                        sample_rate: pcm.sample_rate,
                        detail,
                        emu_packets: None,
                        emu_grpc_endpoint: None,
                        reply_report,
                        reply_wav_path,
                        transcript,
                        transcript_error,
                    });
                }
                Err(e) => {
                    if req.route == AudioRouteKind::AndroidPolicy {
                        return Err(e);
                    }
                    tier_notes.push(format!("android-policy: {e}"));
                }
            }
        }

        // 4. Tier 3: Android Emulator gRPC audio packet staging (`EmulatorClient::for_serial`).
        if matches!(req.route, AudioRouteKind::Auto | AudioRouteKind::EmuGrpc) {
            match EmulatorClient::for_serial(&serial) {
                Ok(emu) => {
                    let packets = EmulatorClient::build_inject_audio_packets(&pcm.samples, 30);
                    let endpoint = emu.grpc_endpoint();
                    let detail = match endpoint.as_deref() {
                        Some(ep) => format!(
                            "staged {} 30ms AudioPacket protobuf frames for emulator '{}' gRPC endpoint {} (has_grpc={}, auth_token={})",
                            packets.len(),
                            serial,
                            ep,
                            emu.has_grpc(),
                            emu.grpc_token().is_some()
                        ),
                        None => format!(
                            "staged {} 30ms AudioPacket protobuf frames for emulator '{}' (emulator started without -grpc port; relaunch with -grpc to stream directly)",
                            packets.len(),
                            serial
                        ),
                    };
                    return Ok(VoiceSpeakReport {
                        route_used: AudioRouteKind::EmuGrpc,
                        source: source_label,
                        injected_duration_ms,
                        injected_samples,
                        sample_rate: pcm.sample_rate,
                        detail,
                        emu_packets: Some(packets.len()),
                        emu_grpc_endpoint: endpoint,
                        reply_report: None,
                        reply_wav_path: None,
                        transcript: None,
                        transcript_error: None,
                    });
                }
                Err(e) => {
                    if req.route == AudioRouteKind::EmuGrpc {
                        return Err(anyhow!(e));
                    }
                    tier_notes.push(format!("emu-grpc: {e}"));
                }
            }
        }

        // 5. Tier 4: HostAudio USB-C UAC2 hardware loopback guidance.
        let hint = build_host_audio_hint(&serial, &tier_notes);
        Ok(VoiceSpeakReport {
            route_used: AudioRouteKind::HostAudio,
            source: source_label,
            injected_duration_ms,
            injected_samples,
            sample_rate: pcm.sample_rate,
            detail: hint,
            emu_packets: None,
            emu_grpc_endpoint: None,
            reply_report: None,
            reply_wav_path: None,
            transcript: None,
            transcript_error: None,
        })
    }

    async fn try_voice_speak_app_bridge(
        &self,
        serial: &str,
        pcm: &Pcm16Buffer,
        req: &VoiceSpeakRequest,
        reply_ms: u32,
    ) -> Result<Option<(String, Option<Pcm16Buffer>)>> {
        let Ok((mut vm, forwarded_port)) = connect_via_adb(&self.adb, serial, None).await else {
            return Ok(None);
        };
        let res: Result<Option<(String, Option<Pcm16Buffer>)>> = async {
            let exts = vm.detect_papz_extensions().await?;
            if !exts.audio_inject {
                return Ok(None);
            }
            let raw_bytes = pcm_i16_to_le_bytes(&pcm.samples);
            let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_bytes);
            let inject_reply = vm
                .inject_audio_pcm_base64(&b64, pcm.sample_rate, pcm.channels)
                .await?;
            let mut detail = format!("injected via ext.papz.audio.inject ({inject_reply})");
            let mut captured = None;
            if req.listen_reply && exts.audio_capture {
                let cap_val = vm.capture_audio_base64(reply_ms, pcm.sample_rate).await?;
                if let Some(cap_b64) = extract_base64_field(&cap_val) {
                    if let Ok(decoded_bytes) =
                        base64::engine::general_purpose::STANDARD.decode(cap_b64)
                    {
                        captured = Some(Pcm16Buffer {
                            sample_rate: pcm.sample_rate,
                            channels: 1,
                            samples: le_bytes_to_pcm_i16(&decoded_bytes),
                        });
                        detail.push_str("; captured reply via ext.papz.audio.capture");
                    }
                }
            }
            Ok(Some((detail, captured)))
        }
        .await;
        if let Some(port) = forwarded_port {
            let _ = self.adb.remove_forward(serial, port).await;
        }
        res
    }

    /// Captures device playback audio (`Media`, `Accessibility`, `Voice`, or `All`) via
    /// `papz-helper.dex` `AudioPolicy`, ALWAYS stopping the audio policy on every exit path,
    /// and returns acoustic metrics + optional WAV file + best-effort STT transcript.
    pub async fn audio_capture(
        &mut self,
        serial_override: Option<&str>,
        req: AudioCaptureRequest,
    ) -> Result<AudioCaptureReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("audio_capture", &dev).await?;
        if let Some(pkg) = req.package.as_deref() {
            self.policy
                .check_scoped_action("audio_capture", LeaseScope::ReadOnly, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }

        let duration_ms = req.duration_ms.clamp(100, 60_000);
        let sample_rate = req.sample_rate.clamp(8_000, 48_000);
        let uid = match req.package.as_deref() {
            Some(pkg) => dev.resolve_package_uid(pkg).await?,
            None => None,
        };
        let max_secs = ((u64::from(duration_ms) / 1000) + 10).clamp(5, 60) as u32;

        // 1. Start AudioPolicy capture and guarantee `stop_audio()` on every exit path.
        dev.start_audio_capture(req.usage, sample_rate, 1, uid, max_secs)
            .await
            .context("failed to start Android AudioPolicy capture")?;

        let stream_res: Result<Pcm16Buffer> = async {
            let mut stream = dev
                .connect_audio_stream()
                .await
                .context("failed to connect to localabstract:papz_mobile_audio")?;
            let hdr = tokio::time::timeout(
                Duration::from_secs(5),
                Pma1Header::read_async(&mut stream),
            )
            .await
            .map_err(|_| anyhow!("timed out waiting for PMA1 header from audio bridge"))??;

            let raw_bytes =
                read_pcm_for_duration(&mut stream, Duration::from_millis(u64::from(duration_ms)))
                    .await?;
            Ok(Pcm16Buffer {
                sample_rate: hdr.sample_rate,
                channels: hdr.channels,
                samples: le_bytes_to_pcm_i16(&raw_bytes),
            })
        }
        .await;

        let _ = dev.stop_audio().await;
        let pcm = stream_res?;

        // 2. Analyze captured PCM, optionally export `.wav`, and optionally run Tier-1 STT.
        let (report_opt, wav_path, transcript, transcript_error) = finalize_captured_audio(
            Some(&dev),
            &pcm,
            req.verify_tone_hz,
            req.save_wav.as_deref(),
            req.transcribe,
            req.stt_provider.as_deref(),
            req.lang.as_deref(),
        )
        .await?;
        let report = report_opt.expect("finalize_captured_audio always produces a report");

        Ok(AudioCaptureReport {
            usage: req.usage,
            package: req.package,
            uid,
            report,
            wav_path,
            transcript,
            transcript_error,
        })
    }

    /// Reads a local image, base64-encodes it, and injects it into a running first-party Flutter
    /// app exposing `ext.papz.camera.inject`, or returns an emulator `v4l2loopback` hint /
    /// actionable error when unavailable.
    pub async fn camera_inject(
        &mut self,
        serial_override: Option<&str>,
        image_path: &Path,
    ) -> Result<CameraInjectReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("camera_inject", &dev).await?;
        let serial = dev.serial().to_string();

        let bytes = tokio::fs::read(image_path)
            .await
            .with_context(|| format!("failed to read camera image {}", image_path.display()))?;
        if bytes.is_empty() {
            bail!("camera image {} is empty", image_path.display());
        }
        if bytes.len() > 16 * 1024 * 1024 {
            bail!(
                "camera image {} exceeds 16 MiB limit ({} bytes)",
                image_path.display(),
                bytes.len()
            );
        }
        let mime_type = detect_image_mime(image_path, &bytes);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);

        // 1. Try first-party Flutter Dart VM Service `ext.papz.camera.inject`.
        if let Ok((mut vm, forwarded_port)) = connect_via_adb(&self.adb, &serial, None).await {
            let ext_res: Result<Option<serde_json::Value>> = async {
                let exts = vm.detect_papz_extensions().await?;
                if exts.camera_inject {
                    let reply = vm.inject_camera_frame_base64(&b64, mime_type).await?;
                    Ok(Some(reply))
                } else {
                    Ok(None)
                }
            }
            .await;
            if let Some(port) = forwarded_port {
                let _ = self.adb.remove_forward(&serial, port).await;
            }
            if let Ok(Some(reply)) = ext_res {
                return Ok(CameraInjectReport {
                    injected: true,
                    route: "app-bridge".to_string(),
                    mime_type: mime_type.to_string(),
                    bytes: bytes.len(),
                    detail: format!("injected frame via ext.papz.camera.inject ({reply})"),
                    hint: None,
                });
            }
        }

        // 2. Fallback: return emulator v4l2loopback hint or actionable error.
        let hint = v4l2_camera_hint(image_path);
        if EmulatorClient::for_serial(&serial).is_ok() {
            return Ok(CameraInjectReport {
                injected: false,
                route: "emulator-v4l2-hint".to_string(),
                mime_type: mime_type.to_string(),
                bytes: bytes.len(),
                detail: format!(
                    "Flutter ext.papz.camera.inject not active on emulator '{serial}'; use v4l2loopback webcam injection"
                ),
                hint: Some(hint),
            });
        }

        bail!(
            "camera_inject unavailable on '{serial}': no Flutter app with ext.papz.camera.inject is active and device is not an Android Emulator. Register ext.papz.camera.inject in debug builds, or on an emulator: {hint}"
        )
    }

    /// Simulates device hardware events (`fingerprint`, `sensor`, `shake`, `posture`, `battery`)
    /// via `EmulatorClient::for_serial` on Android Emulators (and supports `battery` on physical
    /// Android devices via `dumpsys battery`).
    pub async fn device_simulate(
        &mut self,
        serial_override: Option<&str>,
        action: DeviceSimulateAction,
    ) -> Result<DeviceSimulateReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("device_simulate", &dev)
            .await?;
        let serial = dev.serial().to_string();

        if let Ok(emu) = EmulatorClient::for_serial(&serial) {
            let (action_name, detail) = match action {
                DeviceSimulateAction::Fingerprint { finger_id, remove } => {
                    emu.send_fingerprint(finger_id, !remove).await?;
                    if remove {
                        ("fingerprint", "removed simulated fingerprint".to_string())
                    } else {
                        ("fingerprint", format!("touched fingerprint id={finger_id}"))
                    }
                }
                DeviceSimulateAction::Sensor { sensor, values } => {
                    emu.set_sensor(sensor, values).await?;
                    (
                        "sensor",
                        format!(
                            "set {} = [{:.4}, {:.4}, {:.4}]",
                            sensor.console_name(),
                            values[0],
                            values[1],
                            values[2]
                        ),
                    )
                }
                DeviceSimulateAction::Shake => {
                    emu.shake_device().await?;
                    (
                        "shake",
                        "executed 7-sample accelerometer shake gesture".to_string(),
                    )
                }
                DeviceSimulateAction::Posture { hinge_angle_deg } => {
                    emu.set_foldable_posture(hinge_angle_deg).await?;
                    (
                        "posture",
                        format!("set foldable hinge-angle0 = {hinge_angle_deg:.1} deg"),
                    )
                }
                DeviceSimulateAction::Battery {
                    level_pct,
                    charging,
                } => {
                    emu.set_battery(level_pct, charging).await?;
                    (
                        "battery",
                        format!("set battery level={level_pct}% charging={charging}"),
                    )
                }
            };
            return Ok(DeviceSimulateReport {
                serial,
                backend: "emulator-console".to_string(),
                action: action_name.to_string(),
                detail,
            });
        }

        // Physical Android fallback: `battery` is supported via `dumpsys battery`; hardware sensors require an emulator.
        match action {
            DeviceSimulateAction::Battery {
                level_pct,
                charging,
            } => {
                if level_pct > 100 {
                    bail!("battery level_pct must be in 0..=100 (got {level_pct})");
                }
                dev.exec_text(&format!("dumpsys battery set level {level_pct}"))
                    .await?;
                let ac = if charging { 1 } else { 0 };
                dev.exec_text(&format!("dumpsys battery set ac {ac}"))
                    .await?;
                dev.exec_text("dumpsys battery set usb 0").await?;
                Ok(DeviceSimulateReport {
                    serial,
                    backend: "android-dumpsys".to_string(),
                    action: "battery".to_string(),
                    detail: format!(
                        "simulated physical battery level={level_pct}% charging={charging} (run `adb shell dumpsys battery reset` to restore)"
                    ),
                })
            }
            DeviceSimulateAction::Fingerprint { .. }
            | DeviceSimulateAction::Sensor { .. }
            | DeviceSimulateAction::Shake
            | DeviceSimulateAction::Posture { .. } => {
                bail!(
                    "device simulation for this hardware sensor requires an Android Emulator (serial '{serial}' is not a discovered emulator); on physical devices only `battery` simulation is supported"
                )
            }
        }
    }

    /// Parses a GPX 1.1 or KML route file, interpolates great-circle fixes at `speed_mps`/`step_ms`,
    /// caps at `max_points` (default 50), and plays them to `EmulatorClient::set_gps` or
    /// `AndroidDevice::set_mock_location`.
    pub async fn location_play_gpx(
        &mut self,
        serial_override: Option<&str>,
        path: &Path,
        speed_mps: f64,
        step_ms: u64,
        max_points: usize,
    ) -> Result<GpxPlayReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("location_play_gpx", &dev)
            .await?;
        let serial = dev.serial().to_string();

        let waypoints = parse_route_file(path)
            .with_context(|| format!("failed to parse route file {}", path.display()))?;
        let eff_step_ms = step_ms.clamp(50, 10_000);
        let eff_max_points = max_points.clamp(1, 5_000);
        let fixes = interpolate_route(&waypoints, speed_mps, eff_step_ms);
        let total_interpolated = fixes.len();
        let capped = total_interpolated > eff_max_points;

        let emu = EmulatorClient::for_serial(&serial).ok();
        let backend = if emu.is_some() {
            "emulator-console"
        } else {
            "android-mock-location"
        };

        let t0 = Instant::now();
        let mut played = 0usize;
        let mut first_fix: Option<GeoFix> = None;
        let mut last_fix: Option<GeoFix> = None;
        let mut prev_offset_ms = 0u64;

        for fix in fixes.into_iter().take(eff_max_points) {
            if played > 0 {
                let delta_ms = fix.offset_ms.saturating_sub(prev_offset_ms).min(5_000);
                if delta_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delta_ms)).await;
                }
            }
            if let Some(client) = &emu {
                client
                    .set_gps(fix.lat, fix.lon, fix.altitude_m, fix.speed_mps)
                    .await?;
            } else {
                dev.set_mock_location(fix.lat, fix.lon).await?;
            }
            prev_offset_ms = fix.offset_ms;
            if first_fix.is_none() {
                first_fix = Some(fix.clone());
            }
            last_fix = Some(fix);
            played += 1;
        }

        Ok(GpxPlayReport {
            path: path.to_path_buf(),
            serial,
            backend: backend.to_string(),
            waypoints_parsed: waypoints.len(),
            fixes_interpolated: total_interpolated,
            fixes_played: played,
            capped,
            first_fix,
            last_fix,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    /// Collects TalkBack `AccessibilityEvent.TYPE_ANNOUNCEMENT` events (`event_type == "announcement"`)
    /// over `duration_ms`, optionally capturing `AudioUsage::Accessibility` audio and transcribing it.
    pub async fn a11y_talkback_sweep(
        &mut self,
        serial_override: Option<&str>,
        duration_ms: u64,
        capture_audio: bool,
        transcribe: bool,
        lang: Option<&str>,
    ) -> Result<TalkBackSweepReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("a11y_talkback_sweep", &dev)
            .await?;

        let dur = duration_ms.clamp(200, 30_000);
        let start_cursor = self.active_tab_state().last_event_seq;
        let mut announcements: Vec<HelperEvent> = Vec::new();
        let mut seen_seqs: std::collections::HashSet<u64> = std::collections::HashSet::new();

        // 1. Drain any announcements already buffered since the session's last event cursor.
        if let Ok((_, initial_events)) = self.recent_events(serial_override, Some(start_cursor)).await {
            for ev in initial_events {
                if ev.event_type == "announcement" && seen_seqs.insert(ev.seq) {
                    announcements.push(ev);
                }
            }
        }

        // 2. Span `dur` ms while optionally capturing Accessibility audio (+ optional STT).
        let (audio_report, transcript, transcript_error) = if capture_audio {
            let cap = self
                .audio_capture(
                    serial_override,
                    AudioCaptureRequest {
                        usage: AudioUsage::Accessibility,
                        duration_ms: dur as u32,
                        sample_rate: 16_000,
                        package: None,
                        verify_tone_hz: None,
                        transcribe,
                        stt_provider: None,
                        lang: lang.map(ToString::to_string),
                        save_wav: None,
                    },
                )
                .await?;
            (Some(cap.report), cap.transcript, cap.transcript_error)
        } else {
            tokio::time::sleep(Duration::from_millis(dur)).await;
            (None, None, None)
        };

        // 3. Collect all announcements emitted during the sweep window.
        if let Ok((_, window_events)) = self.recent_events(serial_override, None).await {
            for ev in window_events {
                if ev.event_type == "announcement" && seen_seqs.insert(ev.seq) {
                    announcements.push(ev);
                }
            }
        }

        Ok(TalkBackSweepReport {
            duration_ms: dur,
            announcements,
            audio_report,
            transcript,
            transcript_error,
        })
    }
}

/// 4-tier audio injection route selector for `voice_speak`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AudioRouteKind {
    #[default]
    Auto,
    EmuGrpc,
    AppBridge,
    AndroidPolicy,
    HostAudio,
}

impl AudioRouteKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::EmuGrpc => "emu-grpc",
            Self::AppBridge => "app-bridge",
            Self::AndroidPolicy => "android-policy",
            Self::HostAudio => "host-audio",
        }
    }
}

impl fmt::Display for AudioRouteKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AudioRouteKind {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "auto" => Ok(Self::Auto),
            "emu-grpc" | "emu" | "emulator" => Ok(Self::EmuGrpc),
            "app-bridge" | "flutter" => Ok(Self::AppBridge),
            "android-policy" | "policy" | "audio-policy" => Ok(Self::AndroidPolicy),
            "host-audio" | "host" | "uac2" => Ok(Self::HostAudio),
            other => bail!(
                "invalid audio route '{other}' (expected auto, emu-grpc, app-bridge, android-policy, or host-audio)"
            ),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VoiceSpeakRequest {
    pub text: Option<String>,
    pub wav_path: Option<PathBuf>,
    pub tone_hz: Option<f64>,
    pub duration_ms: Option<u32>,
    pub provider: Option<String>,
    pub voice: Option<String>,
    pub lang: Option<String>,
    pub rate: Option<f32>,
    pub pitch: Option<f32>,
    pub package: Option<String>,
    pub pad_ms: Option<u32>,
    pub snr_db: Option<f32>,
    pub route: AudioRouteKind,
    pub listen_reply: bool,
    pub reply_ms: u32,
    pub verify_tone_hz: Option<f64>,
    pub transcribe: bool,
    pub stt_provider: Option<String>,
    pub save_wav: Option<PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VoiceSynthFileOutcome {
    pub path: PathBuf,
    pub engine: String,
    pub sample_rate: u32,
    pub duration_ms: u64,
    pub elapsed_ms: u64,
    pub bytes: usize,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VoiceSpeakReport {
    pub route_used: AudioRouteKind,
    pub source: String,
    pub injected_duration_ms: u64,
    pub injected_samples: usize,
    pub sample_rate: u32,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emu_packets: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emu_grpc_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_report: Option<AudioVerificationReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_wav_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript: Option<VoiceTranscript>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AudioCaptureRequest {
    pub usage: AudioUsage,
    pub duration_ms: u32,
    pub sample_rate: u32,
    pub package: Option<String>,
    pub verify_tone_hz: Option<f64>,
    pub transcribe: bool,
    pub stt_provider: Option<String>,
    pub lang: Option<String>,
    pub save_wav: Option<PathBuf>,
}

impl Default for AudioCaptureRequest {
    fn default() -> Self {
        Self {
            usage: AudioUsage::All,
            duration_ms: 3_000,
            sample_rate: 16_000,
            package: None,
            verify_tone_hz: None,
            transcribe: false,
            stt_provider: None,
            lang: None,
            save_wav: None,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AudioCaptureReport {
    pub usage: AudioUsage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub report: AudioVerificationReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wav_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript: Option<VoiceTranscript>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_error: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CameraInjectReport {
    pub injected: bool,
    pub route: String,
    pub mime_type: String,
    pub bytes: usize,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone)]
pub enum DeviceSimulateAction {
    Fingerprint { finger_id: i32, remove: bool },
    Sensor { sensor: EmulatorSensor, values: [f32; 3] },
    Shake,
    Posture { hinge_angle_deg: f32 },
    Battery { level_pct: u8, charging: bool },
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DeviceSimulateReport {
    pub serial: String,
    pub backend: String,
    pub action: String,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct GpxPlayReport {
    pub path: PathBuf,
    pub serial: String,
    pub backend: String,
    pub waypoints_parsed: usize,
    pub fixes_interpolated: usize,
    pub fixes_played: usize,
    pub capped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_fix: Option<GeoFix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fix: Option<GeoFix>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TalkBackSweepReport {
    pub duration_ms: u64,
    pub announcements: Vec<HelperEvent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_report: Option<AudioVerificationReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript: Option<VoiceTranscript>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_error: Option<String>,
}

const DEFAULT_VOICE_LANG: &str = "en-US";

fn normalized_voice_lang(lang: Option<&str>) -> &str {
    lang.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_VOICE_LANG)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VoiceProviderRoute<'a> {
    Auto,
    AndroidNativeOnly,
    HostExplicit(&'a str),
}

fn classify_voice_provider<'a>(
    provider: Option<&'a str>,
    native_alias: &str,
) -> VoiceProviderRoute<'a> {
    match provider.map(str::trim).filter(|s| !s.is_empty()) {
        None => VoiceProviderRoute::Auto,
        Some(p) if p.eq_ignore_ascii_case("auto") => VoiceProviderRoute::Auto,
        Some(p)
            if p.eq_ignore_ascii_case("android-native")
                || p.eq_ignore_ascii_case(native_alias) =>
        {
            VoiceProviderRoute::AndroidNativeOnly
        }
        Some(p) => VoiceProviderRoute::HostExplicit(p),
    }
}

fn normalize_pcm_16k_mono(pcm: &Pcm16Buffer) -> Pcm16Buffer {
    if pcm.channels == 1 && pcm.sample_rate == 16_000 {
        pcm.clone()
    } else {
        let mono = to_mono(pcm);
        resample_mono(&mono, 16_000)
    }
}

fn merge_native_voice_providers(
    tts: Option<std::result::Result<NativeTtsCatalog, String>>,
    stt: Option<std::result::Result<NativeSttInfo, String>>,
    host: Vec<VoiceProviderInfo>,
) -> Vec<VoiceProviderInfo> {
    let mut out = Vec::with_capacity(host.len() + 2);
    if let Some(tts_res) = tts {
        match tts_res {
            Ok(cat) => {
                let count = cat.voices.len();
                out.push(VoiceProviderInfo {
                    name: "android-native-tts".to_owned(),
                    kind: "tts".to_owned(),
                    license: "android-on-device".to_owned(),
                    available: true,
                    binary_path: Some(format!(
                        "{} ({count} offline voice{})",
                        cat.engine,
                        if count == 1 { "" } else { "s" }
                    )),
                });
            }
            Err(err) => {
                out.push(VoiceProviderInfo {
                    name: "android-native-tts".to_owned(),
                    kind: "tts".to_owned(),
                    license: "android-on-device".to_owned(),
                    available: false,
                    binary_path: Some(format!("unavailable: {err}")),
                });
            }
        }
    }
    if let Some(stt_res) = stt {
        match stt_res {
            Ok(info) => {
                let langs_summary = if info.installed_languages.is_empty() {
                    format!("0 installed, {} supported", info.supported_count)
                } else {
                    let preview: Vec<&str> = info
                        .installed_languages
                        .iter()
                        .take(6)
                        .map(String::as_str)
                        .collect();
                    let extra = info.installed_languages.len().saturating_sub(preview.len());
                    if extra > 0 {
                        format!("installed=[{}, +{extra} more]", preview.join(","))
                    } else {
                        format!("installed=[{}]", preview.join(","))
                    }
                };
                out.push(VoiceProviderInfo {
                    name: "android-native-stt".to_owned(),
                    kind: "stt".to_owned(),
                    license: "android-on-device".to_owned(),
                    available: true,
                    binary_path: Some(format!("{} ({langs_summary})", info.engine)),
                });
            }
            Err(err) => {
                out.push(VoiceProviderInfo {
                    name: "android-native-stt".to_owned(),
                    kind: "stt".to_owned(),
                    license: "android-on-device".to_owned(),
                    available: false,
                    binary_path: Some(format!("unavailable: {err}")),
                });
            }
        }
    }
    out.extend(host);
    out
}

async fn prepare_voice_input(
    dev: &AndroidDevice,
    req: &VoiceSpeakRequest,
) -> Result<(Pcm16Buffer, String)> {
    const TARGET_RATE: u32 = 16_000;
    let sources_set = usize::from(req.text.is_some())
        + usize::from(req.wav_path.is_some())
        + usize::from(req.tone_hz.is_some());
    if sources_set == 0 {
        bail!("voice_speak requires one of text, wav_path, or tone_hz");
    }
    if sources_set > 1 {
        bail!("voice_speak accepts only one input source at a time (text, wav_path, or tone_hz)");
    }

    let (raw, label) = if let Some(text) = req.text.clone() {
        let lang = normalized_voice_lang(req.lang.as_deref());
        let rate = req.rate.unwrap_or(1.0);
        let pitch = req.pitch.unwrap_or(1.0);
        let route = classify_voice_provider(req.provider.as_deref(), "android-native-tts");

        let mut native_audio: Option<(Pcm16Buffer, String)> = None;
        let mut native_err: Option<String> = None;

        // 1. Tier-1: Built-in Android on-device TTS (`papz-helper.dex` v0.5.0).
        if matches!(
            route,
            VoiceProviderRoute::Auto | VoiceProviderRoute::AndroidNativeOnly
        ) {
            match dev
                .native_tts_synthesize_wav(&text, Some(lang), req.voice.as_deref(), rate, pitch)
                .await
            {
                Ok(native) => match decode_wav(&native.wav_bytes) {
                    Ok(decoded) => {
                        let mono = to_mono(&decoded);
                        let resampled = resample_mono(&mono, TARGET_RATE);
                        let provider_label = format!("android-native:{}", native.engine);
                        native_audio = Some((resampled, format!("tts:{provider_label}")));
                    }
                    Err(e) => {
                        if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
                            return Err(anyhow!(
                                "android-native TTS returned invalid WAV payload: {e}"
                            ));
                        }
                        native_err = Some(format!("invalid WAV payload: {e}"));
                    }
                },
                Err(e) => {
                    if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
                        return Err(anyhow!("android-native TTS failed: {e}"));
                    }
                    native_err = Some(e.to_string());
                }
            }
        }

        // 2. Fallback or explicit host TTS CLI provider.
        if let Some(pair) = native_audio {
            pair
        } else {
            let host_provider = match route {
                VoiceProviderRoute::HostExplicit(p) => Some(p.to_string()),
                VoiceProviderRoute::Auto | VoiceProviderRoute::AndroidNativeOnly => None,
            };
            let voice = req.voice.clone();
            let synth = tokio::task::spawn_blocking(move || {
                synthesize_speech(
                    &text,
                    host_provider.as_deref(),
                    voice.as_deref(),
                    TARGET_RATE,
                )
            })
            .await
            .map_err(|e| anyhow!("TTS task panicked: {e}"))?
            .map_err(|host_err| match native_err {
                Some(ne) => {
                    anyhow!("android-native TTS failed ({ne}); host fallback failed: {host_err}")
                }
                None => anyhow!("{host_err}"),
            })?;
            (synth.audio, format!("tts:{}", synth.provider))
        }
    } else if let Some(path) = req.wav_path.as_deref() {
        let wav_bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("failed to read WAV file {}", path.display()))?;
        let decoded = decode_wav(&wav_bytes)?;
        (decoded, format!("wav:{}", path.display()))
    } else {
        let hz = req.tone_hz.expect("checked sources_set == 1");
        let dur_ms = req.duration_ms.unwrap_or(1_000).clamp(50, 30_000);
        let tone = generate_sine_tone(hz, dur_ms, TARGET_RATE, 0.5);
        (tone, format!("tone:{hz:.1}Hz/{dur_ms}ms"))
    };

    let mono = to_mono(&raw);
    let mut normalized = resample_mono(&mono, TARGET_RATE);
    if let Some(pad) = req.pad_ms.filter(|&ms| ms > 0) {
        normalized = pad_silence(&normalized, pad, pad);
    }
    if let Some(snr_db) = req.snr_db {
        normalized = mix_white_noise_snr_db(&normalized, snr_db, 0x5041_505A_0001);
    }
    if normalized.is_empty() {
        bail!("prepared audio input is empty");
    }
    Ok((normalized, label))
}

async fn run_android_policy_speak(
    dev: &AndroidDevice,
    pcm: &Pcm16Buffer,
    req: &VoiceSpeakRequest,
    reply_ms: u32,
) -> Result<(String, Option<Pcm16Buffer>)> {
    let uid = match req.package.as_deref() {
        Some(pkg) => dev.resolve_package_uid(pkg).await?,
        None => None,
    };
    let inject_dur_ms = pcm.duration_ms();
    let total_expected_ms = inject_dur_ms
        .saturating_add(if req.listen_reply {
            u64::from(reply_ms)
        } else {
            0
        })
        .saturating_add(10_000);
    let max_secs = (total_expected_ms / 1000).clamp(10, 60) as u32;

    if req.listen_reply {
        dev.start_audio_duplex(
            AudioUsage::All,
            AudioCapturePreset::All,
            pcm.sample_rate,
            uid,
            max_secs,
        )
        .await
        .context("failed to start Android AudioPolicy duplex session")?;
    } else {
        dev.start_audio_inject(
            AudioCapturePreset::All,
            pcm.sample_rate,
            pcm.channels,
            uid,
            max_secs,
        )
        .await
        .context("failed to start Android AudioPolicy inject session")?;
    }

    // ALWAYS call `dev.stop_audio()` on every exit path (success or error) so mic/speaker routing restores.
    let stream_res: Result<(String, Option<Pcm16Buffer>)> = async {
        let stream = dev
            .connect_audio_stream()
            .await
            .context("failed to connect to localabstract:papz_mobile_audio")?;
        // Append 60ms trailing silence so on-device AudioTrack drains cleanly before teardown.
        // Do NOT call TCP `shutdown()` on ADB `localabstract:` streams: ADB's A_CLSE tears down
        // both directions immediately instead of supporting TCP half-close.
        let mut pcm_bytes = pcm_i16_to_le_bytes(&pcm.samples);
        let trailing_silence_bytes =
            (u64::from(pcm.sample_rate) * u64::from(pcm.channels) * 60 / 1000 * 2) as usize;
        pcm_bytes.resize(pcm_bytes.len() + trailing_silence_bytes, 0u8);
        let hdr = Pma1Header::new(pcm.sample_rate, pcm.channels);

        if req.listen_reply {
            let (mut read_half, mut write_half) = stream.into_split();
            let write_done = Arc::new(Notify::new());
            let write_done_rx = Arc::clone(&write_done);

            let writer = async move {
                hdr.write_async(&mut write_half).await?;
                write_half.write_all(&pcm_bytes).await?;
                write_half.flush().await?;
                // Wait for paced on-device playback + trailing silence before starting reply window,
                // and keep `write_half` open until `reader` completes.
                let play_wait =
                    Duration::from_millis(inject_dur_ms.saturating_add(60).min(60_000));
                tokio::time::sleep(play_wait).await;
                write_done.notify_one();
                Ok::<tokio::net::tcp::OwnedWriteHalf, anyhow::Error>(write_half)
            };

            let max_total_ms = inject_dur_ms
                .saturating_add(u64::from(reply_ms))
                .saturating_add(3_000);
            let reader = async move {
                let server_hdr = tokio::time::timeout(
                    Duration::from_secs(5),
                    Pma1Header::read_async(&mut read_half),
                )
                .await
                .map_err(|_| anyhow!("timed out waiting for duplex server PMA1 header"))??;

                let mut captured = Vec::new();
                let mut chunk = [0u8; 4096];
                let hard_deadline = Instant::now() + Duration::from_millis(max_total_ms);
                let mut reply_deadline: Option<Instant> = None;
                let mut notified = std::pin::pin!(write_done_rx.notified());

                loop {
                    let active_deadline = match reply_deadline {
                        Some(d) => d.min(hard_deadline),
                        None => hard_deadline,
                    };
                    let remaining = active_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    if reply_deadline.is_none() {
                        tokio::select! {
                            _ = &mut notified => {
                                reply_deadline = Some(Instant::now() + Duration::from_millis(u64::from(reply_ms)));
                            }
                            res = tokio::time::timeout(remaining, read_half.read(&mut chunk)) => {
                                match res {
                                    Ok(Ok(0)) | Err(_) => break,
                                    Ok(Ok(n)) => captured.extend_from_slice(&chunk[..n]),
                                    Ok(Err(e)) => return Err(anyhow!(e)),
                                }
                            }
                        }
                    } else {
                        match tokio::time::timeout(remaining, read_half.read(&mut chunk)).await {
                            Ok(Ok(0)) | Err(_) => break,
                            Ok(Ok(n)) => captured.extend_from_slice(&chunk[..n]),
                            Ok(Err(e)) => return Err(anyhow!(e)),
                        }
                    }
                }

                Ok::<Pcm16Buffer, anyhow::Error>(Pcm16Buffer {
                    sample_rate: server_hdr.sample_rate,
                    channels: server_hdr.channels,
                    samples: le_bytes_to_pcm_i16(&captured),
                })
            };

            let (write_res, read_res) = tokio::join!(writer, reader);
            let _keep_write_open = write_res?;
            let reply_pcm = read_res?;
            let detail = format!(
                "duplex injected {}ms ({} samples) and captured {}ms reply via Android AudioPolicy",
                inject_dur_ms,
                pcm.samples.len(),
                reply_pcm.duration_ms()
            );
            Ok((detail, Some(reply_pcm)))
        } else {
            let mut stream = stream;
            hdr.write_async(&mut stream).await?;
            stream.write_all(&pcm_bytes).await?;
            stream.flush().await?;
            // Keep tunnel open while paced AudioBridge playback + trailing silence completes.
            let play_wait = Duration::from_millis(inject_dur_ms.saturating_add(120).min(60_000));
            tokio::time::sleep(play_wait).await;
            drop(stream);
            let detail = format!(
                "injected {}ms ({} samples) via Android AudioPolicy",
                inject_dur_ms,
                pcm.samples.len()
            );
            Ok((detail, None))
        }
    }
    .await;

    let _ = dev.stop_audio().await;
    stream_res
}

async fn read_pcm_for_duration<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    duration: Duration,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + duration;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, reader.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(anyhow!(e)),
        }
    }
    Ok(out)
}

async fn transcribe_pcm_with_tier1(
    dev: Option<&AndroidDevice>,
    pcm: &Pcm16Buffer,
    lang: Option<&str>,
    stt_provider: Option<&str>,
) -> Result<VoiceTranscript> {
    if pcm.samples.is_empty() {
        bail!("cannot transcribe empty audio buffer");
    }
    let lang_tag = normalized_voice_lang(lang);
    let route = classify_voice_provider(stt_provider, "android-native-stt");

    let mut native_err: Option<String> = None;

    // 1. Tier-1: Built-in Android on-device SpeechRecognizer (`papz-helper.dex` v0.5.0).
    if matches!(
        route,
        VoiceProviderRoute::Auto | VoiceProviderRoute::AndroidNativeOnly
    ) {
        if let Some(dev) = dev {
            let mono16k = normalize_pcm_16k_mono(pcm);
            let pcm_bytes = pcm_i16_to_le_bytes(&mono16k.samples);
            match dev
                .native_stt_transcribe_pcm(&pcm_bytes, 16_000, Some(lang_tag))
                .await
            {
                Ok(res) => {
                    let cleaned = redact_secrets(&scrub_untrusted_text(res.transcript.trim()));
                    return Ok(VoiceTranscript {
                        text: cleaned,
                        provider: format!("android-native:{}", res.engine),
                        elapsed_ms: res.elapsed_ms,
                    });
                }
                Err(e) => {
                    if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
                        return Err(anyhow!("android-native STT failed: {e}"));
                    }
                    native_err = Some(e.to_string());
                }
            }
        } else if matches!(route, VoiceProviderRoute::AndroidNativeOnly) {
            bail!("android-native STT requested but no Android device is connected");
        }
    }

    // 2. Automatic fallback or explicit host STT CLI provider.
    let buf_clone = pcm.clone();
    let host_prov = match route {
        VoiceProviderRoute::HostExplicit(p) => Some(p.to_string()),
        VoiceProviderRoute::Auto | VoiceProviderRoute::AndroidNativeOnly => None,
    };
    tokio::task::spawn_blocking(move || transcribe_audio(&buf_clone, host_prov.as_deref()))
        .await
        .map_err(|e| anyhow!("STT task panicked: {e}"))?
        .map_err(|host_err| match native_err {
            Some(ne) => anyhow!("android-native STT failed ({ne}); host fallback failed: {host_err}"),
            None => anyhow!("{host_err}"),
        })
}

async fn finalize_captured_audio(
    dev: Option<&AndroidDevice>,
    pcm: &Pcm16Buffer,
    verify_tone_hz: Option<f64>,
    save_wav: Option<&Path>,
    transcribe: bool,
    stt_provider: Option<&str>,
    lang: Option<&str>,
) -> Result<(
    Option<AudioVerificationReport>,
    Option<PathBuf>,
    Option<VoiceTranscript>,
    Option<String>,
)> {
    let report = analyze_audio(pcm, verify_tone_hz);
    let wav_path = if let Some(path) = save_wav {
        let wav_bytes = encode_wav(pcm);
        save_output_bytes(path, &wav_bytes)?;
        Some(path.to_path_buf())
    } else {
        None
    };

    let (transcript, transcript_error) = if transcribe {
        match transcribe_pcm_with_tier1(dev, pcm, lang, stt_provider).await {
            Ok(t) => (Some(t), None),
            Err(e) => (None, Some(e.to_string())),
        }
    } else {
        (None, None)
    };

    Ok((Some(report), wav_path, transcript, transcript_error))
}

fn extract_base64_field(val: &serde_json::Value) -> Option<&str> {
    for key in ["pcm_base64", "audio_base64", "data", "pcm"] {
        if let Some(s) = val.get(key).and_then(serde_json::Value::as_str) {
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
    }
    if let Some(res) = val.get("result") {
        for key in ["pcm_base64", "audio_base64", "data", "pcm"] {
            if let Some(s) = res.get(key).and_then(serde_json::Value::as_str) {
                if !s.trim().is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn detect_image_mime(path: &Path, bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return "image/png";
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "image/jpeg";
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return "image/webp";
    }
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        _ => "application/octet-stream",
    }
}

fn build_host_audio_hint(serial: &str, tier_notes: &[String]) -> String {
    let notes = if tier_notes.is_empty() {
        String::new()
    } else {
        format!(" Prior tiers: [{}].", tier_notes.join("; "))
    };
    format!(
        "HostAudio fallback for '{serial}': attach a USB-C UAC2 audio dongle/loopback cable (or Linux/macOS PipeWire/BlackHole bridge to an Android USB-C mic adapter) and route 16 kHz mono WAV output to the device microphone input.{notes}"
    )
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReplaySaveOutcome {
    pub path: PathBuf,
    pub format: String,
    pub bytes: usize,
    pub duration_secs: u64,
    pub frames: usize,
    pub width: u16,
    pub height: u16,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct HumanTakeoverOutcome {
    pub resolved: bool,
    pub elapsed_ms: u64,
    pub reason: String,
    pub state_path: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QaMatrixReport {
    pub entries: Vec<QaMatrixEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_sheet_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_report_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScrollMatch {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub bounds: Rect,
    pub center_x: i32,
    pub center_y: i32,
    pub scrolls: usize,
    pub restabilized: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WebviewForwardInfo {
    pub serial: String,
    pub socket: String,
    pub local_port: u16,
    pub cdp_http_url: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VideoCaptureOutcome {
    pub path: PathBuf,
    pub bytes: usize,
    pub duration_secs: u32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QaMatrixEntry {
    pub theme: String,
    pub font_scale: f32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<String>,
    pub screenshot_path: PathBuf,
    pub width: u32,
    pub height: u32,
    pub errors: usize,
    pub warnings: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct VisualRegressionOutcome {
    pub baseline_updated: bool,
    pub mean_ssim: f64,
    pub min_block_ssim: f64,
    pub changed_blocks: u32,
    pub total_blocks: u32,
    pub heatmap_path: Option<PathBuf>,
    pub heatmap_png: Option<Vec<u8>>,
    pub diff_strip_path: Option<PathBuf>,
    pub diff_strip_png: Option<Vec<u8>>,
    pub html_report_path: Option<PathBuf>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WaitMatch {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub center_x: i32,
    pub center_y: i32,
    pub elapsed_ms: u64,
    pub attempts: usize,
}

async fn grab_raw_png(dev: &AndroidDevice, display_id: Option<u32>) -> Result<Vec<u8>> {
    match display_id {
        Some(did) => DeviceDriver::capture_screenshot_png(dev, Some(did))
            .await
            .context("virtual display screencap failed"),
        None => dev.screencap_png().await.context("screencap failed"),
    }
}

async fn grab_driver_raw_png(driver: &ActiveDriver, display_id: Option<u32>) -> Result<Vec<u8>> {
    match driver {
        ActiveDriver::Android(dev) => grab_raw_png(dev, display_id).await,
        ActiveDriver::Ios(ios) => DeviceDriver::capture_screenshot_png(ios, None)
            .await
            .context("iOS screenshot capture failed"),
        ActiveDriver::Remote(rem) => {
            let did = if rem.platform() == Platform::Android {
                display_id
            } else {
                None
            };
            DeviceDriver::capture_screenshot_png(rem, did)
                .await
                .context("remote LAN Device Farm screenshot capture failed")
        }
    }
}

fn remote_ios_scale_factor(rem: &RemoteDevice, last_density_dpi: Option<u32>) -> f32 {
    if let Some(dpi) = last_density_dpi {
        if dpi >= 160 {
            return (dpi as f32 / 160.0).clamp(1.0, 4.0);
        }
    }
    if let Some(prod) = rem
        .info()
        .product
        .as_deref()
        .or(rem.info().model.as_deref())
    {
        return product_type_default_scale(prod);
    }
    2.0
}

fn parse_ios_orientation(mode: &str) -> Result<DeviceOrientation> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "portrait" => Ok(DeviceOrientation::Portrait),
        "landscape" | "landscape_left" | "landscape-left" => Ok(DeviceOrientation::LandscapeLeft),
        "reverse-landscape" | "reverse_landscape" | "landscape_right" | "landscape-right" => {
            Ok(DeviceOrientation::LandscapeRight)
        }
        "reverse-portrait"
        | "reverse_portrait"
        | "portrait_upside_down"
        | "portrait-upside-down" => Ok(DeviceOrientation::PortraitUpsideDown),
        other => bail!(
            "unsupported iOS orientation '{other}' (expected portrait, landscape, reverse-landscape, or reverse-portrait)"
        ),
    }
}

/// Parses a virtual display geometry string `WxH@DPI` or `WxH` (default DPI 420) with bounds validation.
pub fn parse_virtual_display_spec(s: &str) -> Result<VirtualDisplaySpec> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        bail!("virtual display spec cannot be empty (expected WxH or WxH@DPI, e.g. 1080x2400@420)");
    }

    let (dims_part, density_dpi) = if let Some((dims, dpi_raw)) = trimmed.split_once('@') {
        if dpi_raw.contains('@') {
            bail!("invalid virtual display spec {trimmed:?}: unexpected extra '@'");
        }
        let dpi = dpi_raw.trim().parse::<u32>().map_err(|_| {
            anyhow!(
                "invalid density DPI {:?} in virtual display spec {trimmed:?}",
                dpi_raw.trim()
            )
        })?;
        (dims.trim(), dpi)
    } else {
        (trimmed, 420)
    };

    let (w_raw, h_raw) = dims_part
        .split_once('x')
        .or_else(|| dims_part.split_once('X'))
        .ok_or_else(|| {
            anyhow!("invalid virtual display spec {trimmed:?}: expected WxH or WxH@DPI")
        })?;

    let width = w_raw
        .trim()
        .parse::<u32>()
        .map_err(|_| anyhow!("invalid width {:?} in virtual display spec {trimmed:?}", w_raw.trim()))?;
    let height = h_raw
        .trim()
        .parse::<u32>()
        .map_err(|_| anyhow!("invalid height {:?} in virtual display spec {trimmed:?}", h_raw.trim()))?;

    validate_virtual_display_bounds(width, height, density_dpi)?;

    Ok(VirtualDisplaySpec {
        width,
        height,
        density_dpi,
        name: format!("papz-vd-{width}x{height}"),
        desktop_mode: false,
    })
}

pub fn validate_virtual_display_bounds(width: u32, height: u32, density_dpi: u32) -> Result<()> {
    if !(128..=4096).contains(&width) {
        bail!("virtual display width {width} out of allowed range 128..=4096");
    }
    if !(128..=4096).contains(&height) {
        bail!("virtual display height {height} out of allowed range 128..=4096");
    }
    if !(72..=640).contains(&density_dpi) {
        bail!("virtual display density_dpi {density_dpi} out of allowed range 72..=640");
    }
    Ok(())
}

fn validate_virtual_display_spec(spec: &VirtualDisplaySpec) -> Result<()> {
    validate_virtual_display_bounds(spec.width, spec.height, spec.density_dpi)
}

/// Parses `(width, height)` directly from a WebP (`VP8X`, `VP8 `, or `VP8L`) container header.
fn parse_webp_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 25 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    match &bytes[12..16] {
        b"VP8X" if bytes.len() >= 30 => {
            let w_minus_1 = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
            let h_minus_1 = u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
            Some((w_minus_1 + 1, h_minus_1 + 1))
        }
        b"VP8 " if bytes.len() >= 30 => {
            if bytes[23] != 0x9d || bytes[24] != 0x01 || bytes[25] != 0x2a {
                return None;
            }
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF);
            Some((w, h))
        }
        b"VP8L" if bytes.len() >= 25 => {
            if bytes[20] != 0x2f {
                return None;
            }
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            Some((w, h))
        }
        _ => None,
    }
}

/// Environment variable toggling automatic background `PapzIosRunner` startup (`"0"` disables).
pub const PAPZ_MOBILE_IOS_AUTO_START_ENV: &str = "PAPZ_MOBILE_IOS_AUTO_START";
/// Environment variable pointing to an optional Apple `.mobileprovision` profile for `doctor`.
pub const PAPZ_IOS_MOBILEPROVISION_ENV: &str = "PAPZ_IOS_MOBILEPROVISION";
/// Environment variable supplying an explicit Dart VM Service URI (`ws://` or `http://`)
/// for Flutter inspection on iOS or pre-forwarded endpoints (outside `PAPZ_MOBILE_*` strict config).
pub const PAPZ_FLUTTER_URI_ENV: &str = "PAPZ_FLUTTER_URI";

/// Resolves the per-user `papz-mobile` cache directory (`$XDG_CACHE_HOME/papz-mobile`,
/// `$HOME/.cache/papz-mobile`, or `<temp_dir>/papz-mobile`).
#[must_use]
pub fn papz_cache_dir() -> PathBuf {
    let base = std::env::var("XDG_CACHE_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(|h| PathBuf::from(h).join(".cache"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("papz-mobile")
}

/// Returns `true` unless `PAPZ_MOBILE_IOS_AUTO_START` is explicitly set to `"0"`, `"false"`, `"off"`, or `"no"`.
#[must_use]
pub fn ios_auto_start_env_enabled() -> bool {
    match std::env::var(PAPZ_MOBILE_IOS_AUTO_START_ENV) {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

/// Sanitizes an iOS UDID for safe filename interpolation (prevents path traversal).
#[must_use]
pub fn sanitize_ios_udid_for_filename(udid: &str) -> String {
    let safe: String = udid
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        "default".to_string()
    } else {
        safe
    }
}

/// Cross-process state file path for a managed iOS runner daemon (`ios-runner-<udid>.json`).
#[must_use]
pub fn ios_runner_state_path_in(cache_dir: &Path, udid: &str) -> PathBuf {
    let safe = sanitize_ios_udid_for_filename(udid);
    cache_dir.join(format!("ios-runner-{safe}.json"))
}

/// Cross-process state file path under `$XDG_CACHE_HOME/papz-mobile/ios-runner-<udid>.json`.
#[must_use]
pub fn ios_runner_state_path(udid: &str) -> PathBuf {
    ios_runner_state_path_in(&papz_cache_dir(), udid)
}

/// Log file path for a managed background iOS runner daemon (`ios-runner-<udid>.log`).
#[must_use]
pub fn ios_runner_log_path_in(cache_dir: &Path, udid: &str) -> PathBuf {
    let safe = sanitize_ios_udid_for_filename(udid);
    cache_dir.join(format!("ios-runner-{safe}.log"))
}

/// Log file path under `$XDG_CACHE_HOME/papz-mobile/ios-runner-<udid>.log`.
#[must_use]
pub fn ios_runner_log_path(udid: &str) -> PathBuf {
    ios_runner_log_path_in(&papz_cache_dir(), udid)
}

/// Cross-process runner metadata persisted atomically (`0600`) for managed `papz-mobile ios start` processes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IosRunnerState {
    pub pid: u32,
    pub udid: String,
    pub bundle_id: String,
    pub host: String,
    pub port: u16,
    pub started_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u32>,
}

/// Atomically writes `ios-runner-<udid>.json` with mode `0600` inside `cache_dir`.
pub fn write_ios_runner_state_in(cache_dir: &Path, state: &IosRunnerState) -> Result<PathBuf> {
    let path = ios_runner_state_path_in(cache_dir, &state.udid);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("failed to create iOS runner cache dir {}", parent.display())
        })?;
    }
    let bytes = serde_json::to_vec_pretty(state)?;
    atomic_write_file(&path, &bytes, 0o600).with_context(|| {
        format!(
            "failed to atomically write iOS runner state {}",
            path.display()
        )
    })?;
    Ok(path)
}

/// Atomically writes `$XDG_CACHE_HOME/papz-mobile/ios-runner-<udid>.json` with mode `0600`.
#[allow(dead_code)]
pub fn write_ios_runner_state(state: &IosRunnerState) -> Result<PathBuf> {
    write_ios_runner_state_in(&papz_cache_dir(), state)
}

/// Reads `ios-runner-<udid>.json` from `cache_dir` if present and valid JSON.
#[must_use]
pub fn read_ios_runner_state_in(cache_dir: &Path, udid: &str) -> Option<IosRunnerState> {
    let path = ios_runner_state_path_in(cache_dir, udid);
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Reads `$XDG_CACHE_HOME/papz-mobile/ios-runner-<udid>.json` if present and valid JSON.
#[must_use]
pub fn read_ios_runner_state(udid: &str) -> Option<IosRunnerState> {
    read_ios_runner_state_in(&papz_cache_dir(), udid)
}

/// Removes `ios-runner-<udid>.json` inside `cache_dir`, returning `Ok(true)` if a file was removed.
pub fn remove_ios_runner_state_in(cache_dir: &Path, udid: &str) -> Result<bool> {
    let path = ios_runner_state_path_in(cache_dir, udid);
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(anyhow!(
            "failed to remove iOS runner state {}: {err}",
            path.display()
        )),
    }
}

/// Removes `$XDG_CACHE_HOME/papz-mobile/ios-runner-<udid>.json` if present.
pub fn remove_ios_runner_state(udid: &str) -> Result<bool> {
    remove_ios_runner_state_in(&papz_cache_dir(), udid)
}

/// Lists all valid `ios-runner-*.json` state entries in `cache_dir`, sorted by UDID.
#[must_use]
pub fn list_ios_runner_states_in(cache_dir: &Path) -> Vec<(PathBuf, IosRunnerState)> {
    let Ok(entries) = std::fs::read_dir(cache_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("ios-runner-") || !name.ends_with(".json") {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(state) = serde_json::from_slice::<IosRunnerState>(&bytes) {
                out.push((path, state));
            }
        }
    }
    out.sort_by(|a, b| a.1.udid.cmp(&b.1.udid));
    out
}

/// Lists all valid `ios-runner-*.json` state entries under `$XDG_CACHE_HOME/papz-mobile/`.
#[allow(dead_code)]
#[must_use]
pub fn list_ios_runner_states() -> Vec<(PathBuf, IosRunnerState)> {
    list_ios_runner_states_in(&papz_cache_dir())
}

/// Checks whether a host process PID is alive (excluding Linux zombies) without `unsafe` syscalls.
#[must_use]
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        if !is_pid_alive(pid) {
            return false;
        }
        // Exclude zombie (`Z`) / dead (`X`) entries lingering in /proc before parent reap.
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(after_comm) = stat.rsplit_once(')') {
                if let Some(state_ch) = after_comm.1.trim_start().chars().next() {
                    if matches!(state_ch, 'Z' | 'X' | 'x') {
                        return false;
                    }
                }
            }
        }
        true
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or_else(|_| is_pid_alive(pid))
    }
    #[cfg(not(unix))]
    {
        is_pid_alive(pid)
    }
}

/// Reads `ios-runner-<udid>.json` inside `cache_dir`; if its PID is no longer alive, removes the
/// stale state file and returns `None`.
#[must_use]
pub fn read_live_ios_runner_state_in(cache_dir: &Path, udid: &str) -> Option<IosRunnerState> {
    let state = read_ios_runner_state_in(cache_dir, udid)?;
    if is_process_alive(state.pid) {
        Some(state)
    } else {
        let _ = remove_ios_runner_state_in(cache_dir, &state.udid);
        None
    }
}

/// Reads `$XDG_CACHE_HOME/papz-mobile/ios-runner-<udid>.json`, pruning it if its PID is dead.
#[must_use]
pub fn read_live_ios_runner_state(udid: &str) -> Option<IosRunnerState> {
    read_live_ios_runner_state_in(&papz_cache_dir(), udid)
}

/// Cleanly terminates a managed runner process via `SIGTERM` (with bounded grace + `SIGKILL` fallback)
/// without `unsafe` syscalls. Returns `Ok(true)` if a running process was signaled, `Ok(false)` if already dead.
pub fn terminate_managed_pid(pid: u32) -> Result<bool> {
    if pid == 0 {
        return Ok(false);
    }
    if pid == std::process::id() {
        bail!("refusing to terminate current papz-mobile process (pid={pid})");
    }
    if !is_process_alive(pid) {
        return Ok(false);
    }

    #[cfg(unix)]
    {
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .with_context(|| format!("failed to send SIGTERM to managed iOS runner pid {pid}"))?;
        if !status.success() && !is_process_alive(pid) {
            return Ok(false);
        }

        // Wait up to 2.5s for graceful XCTest/port-forward shutdown before escalating to SIGKILL.
        let deadline = Instant::now() + Duration::from_millis(2_500);
        while Instant::now() < deadline {
            if !is_process_alive(pid) {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let _ = std::process::Command::new("kill")
            .args(["-KILL", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        let kill_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < kill_deadline {
            if !is_process_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(true)
    }

    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .with_context(|| format!("failed to terminate managed iOS runner pid {pid}"))?;
        Ok(true)
    }
}

/// RAII guard that removes its `ios-runner-<udid>.json` state file on drop iff the file still
/// belongs to this process's PID (so a restarting runner never loses its state file).
pub struct IosRunnerStateGuard {
    cache_dir: PathBuf,
    udid: String,
    pid: u32,
}

impl IosRunnerStateGuard {
    pub fn write(state: &IosRunnerState) -> Result<(Self, PathBuf)> {
        Self::write_in(papz_cache_dir(), state)
    }

    pub fn write_in(cache_dir: PathBuf, state: &IosRunnerState) -> Result<(Self, PathBuf)> {
        let path = write_ios_runner_state_in(&cache_dir, state)?;
        Ok((
            Self {
                cache_dir,
                udid: state.udid.clone(),
                pid: state.pid,
            },
            path,
        ))
    }
}

impl Drop for IosRunnerStateGuard {
    fn drop(&mut self) {
        if let Some(current) = read_ios_runner_state_in(&self.cache_dir, &self.udid) {
            if current.pid == self.pid {
                let _ = remove_ios_runner_state_in(&self.cache_dir, &self.udid);
            }
        }
    }
}

/// Live liveness + `/health` status for a managed `papz-mobile ios start` runner process.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosManagedRunnerStatus {
    pub udid: String,
    pub pid: u32,
    pub alive: bool,
    pub bundle_id: String,
    pub host: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_port: Option<u16>,
    pub started_at_unix: u64,
    pub state_path: PathBuf,
    pub log_path: PathBuf,
    pub health_reachable: bool,
    pub health_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health: Option<RunnerHealth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub health_error: Option<String>,
}

/// Inspects managed iOS runner state files inside `cache_dir` and probes `/health` on live PIDs.
pub async fn inspect_managed_ios_runners_in(
    cache_dir: &Path,
    udid_filter: Option<&str>,
) -> Vec<IosManagedRunnerStatus> {
    let entries: Vec<(PathBuf, IosRunnerState)> =
        if let Some(udid) = udid_filter.map(str::trim).filter(|s| !s.is_empty()) {
            match read_ios_runner_state_in(cache_dir, udid) {
                Some(st) => vec![(ios_runner_state_path_in(cache_dir, udid), st)],
                None => Vec::new(),
            }
        } else {
            list_ios_runner_states_in(cache_dir)
        };

    let mut out = Vec::with_capacity(entries.len());
    for (state_path, st) in entries {
        let alive = is_process_alive(st.pid);
        let log_path = ios_runner_log_path_in(cache_dir, &st.udid);
        let (health_reachable, health_ok, health, health_error) = if alive {
            let client = PapzIosRunnerClient::new_tcp(&st.host, st.port)
                .with_timeout(Duration::from_millis(900));
            match client.health().await {
                Ok(h) => {
                    let ok = h.ok;
                    (true, ok, Some(h), None)
                }
                Err(err) => (false, false, None, Some(err.to_string())),
            }
        } else {
            (
                false,
                false,
                None,
                Some(format!(
                    "runner process pid={} is not running (stale state file)",
                    st.pid
                )),
            )
        };
        out.push(IosManagedRunnerStatus {
            udid: st.udid,
            pid: st.pid,
            alive,
            bundle_id: st.bundle_id,
            host: st.host,
            port: st.port,
            device_port: st.device_port,
            started_at_unix: st.started_at_unix,
            state_path,
            log_path,
            health_reachable,
            health_ok,
            health,
            health_error,
        });
    }
    out
}

/// Inspects managed iOS runner state files under `$XDG_CACHE_HOME/papz-mobile/`.
pub async fn inspect_managed_ios_runners(
    udid_filter: Option<&str>,
) -> Vec<IosManagedRunnerStatus> {
    inspect_managed_ios_runners_in(&papz_cache_dir(), udid_filter).await
}

/// Outcome of stopping one managed iOS runner process (or cleaning up its stale state file).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct IosRunnerStopOutcome {
    pub udid: String,
    pub pid: u32,
    pub was_alive: bool,
    pub terminated: bool,
    pub state_removed: bool,
    pub state_path: PathBuf,
}

/// Stops managed iOS runner daemon(s) inside `cache_dir` and removes their state files.
pub fn stop_managed_ios_runners_in(
    cache_dir: &Path,
    udid_filter: Option<&str>,
    stop_all: bool,
) -> Result<Vec<IosRunnerStopOutcome>> {
    let targets: Vec<(PathBuf, IosRunnerState)> =
        if let Some(udid) = udid_filter.map(str::trim).filter(|s| !s.is_empty()) {
            match read_ios_runner_state_in(cache_dir, udid) {
                Some(st) => vec![(ios_runner_state_path_in(cache_dir, udid), st)],
                None => Vec::new(),
            }
        } else {
            let all = list_ios_runner_states_in(cache_dir);
            if all.len() > 1 && !stop_all {
                let udids = all
                    .iter()
                    .map(|(_, s)| format!("{} (pid={})", s.udid, s.pid))
                    .collect::<Vec<_>>()
                    .join(", ");
                bail!(
                    "multiple managed iOS runners found ({udids}); pass `--udid <UDID>` or `--all`"
                );
            }
            all
        };

    let mut outcomes = Vec::with_capacity(targets.len());
    for (state_path, st) in targets {
        let was_alive = is_process_alive(st.pid);
        let terminated = if was_alive {
            terminate_managed_pid(st.pid)?
        } else {
            false
        };
        let state_removed = remove_ios_runner_state_in(cache_dir, &st.udid)?;
        outcomes.push(IosRunnerStopOutcome {
            udid: st.udid,
            pid: st.pid,
            was_alive,
            terminated,
            state_removed,
            state_path,
        });
    }
    Ok(outcomes)
}

/// Stops managed iOS runner daemon(s) under `$XDG_CACHE_HOME/papz-mobile/`.
pub fn stop_managed_ios_runners(
    udid_filter: Option<&str>,
    stop_all: bool,
) -> Result<Vec<IosRunnerStopOutcome>> {
    stop_managed_ios_runners_in(&papz_cache_dir(), udid_filter, stop_all)
}

/// Diagnostic status of a configured `.mobileprovision` profile path surfaced in `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct IosProvisioningProfileStatus {
    pub source: String,
    pub path: PathBuf,
    pub exists: bool,
    pub readable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiration_date_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_expiring_soon: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_expired: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Inspects an explicit profile path (or `PAPZ_IOS_MOBILEPROVISION` env var if set),
/// parsing the embedded CMS XML plist via [`parse_mobileprovision_expiry`] when readable.
///
/// Returns `None` when neither a configured path nor `PAPZ_IOS_MOBILEPROVISION` is set.
#[must_use]
pub fn inspect_ios_provisioning_profile(
    configured_path: Option<&Path>,
) -> Option<IosProvisioningProfileStatus> {
    inspect_ios_provisioning_profile_at(configured_path, None)
}

#[must_use]
fn inspect_ios_provisioning_profile_at(
    configured_path: Option<&Path>,
    now_unix: Option<i64>,
) -> Option<IosProvisioningProfileStatus> {
    let (source, path) = if let Some(p) = configured_path.filter(|p| !p.as_os_str().is_empty()) {
        ("config".to_string(), p.to_path_buf())
    } else {
        let raw = std::env::var(PAPZ_IOS_MOBILEPROVISION_ENV).ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        (PAPZ_IOS_MOBILEPROVISION_ENV.to_string(), PathBuf::from(trimmed))
    };

    let meta = std::fs::metadata(&path).ok();
    let exists = meta.is_some();
    let is_file = meta.as_ref().is_some_and(std::fs::Metadata::is_file);
    let size_bytes = meta
        .as_ref()
        .filter(|m| m.is_file())
        .map(std::fs::Metadata::len);
    let bytes_res = if is_file {
        std::fs::read(&path).ok()
    } else {
        None
    };
    let readable = bytes_res.is_some();

    let mut app_id_name = None;
    let mut team_identifier = None;
    let mut team_name = None;
    let mut expiration_date_unix = None;
    let mut days_remaining = None;
    let mut is_expiring_soon = None;
    let mut is_expired = None;

    let warning = if !exists {
        Some(format!(
            "{source} points to missing provisioning profile '{}'",
            path.display()
        ))
    } else if !is_file {
        Some(format!(
            "{source} path '{}' is not a regular file",
            path.display()
        ))
    } else if !readable {
        Some(format!(
            "{source} provisioning profile '{}' is not readable (check file permissions)",
            path.display()
        ))
    } else if size_bytes == Some(0) {
        Some(format!(
            "{source} provisioning profile '{}' is empty (0 bytes)",
            path.display()
        ))
    } else if let Some(bytes) = bytes_res.as_deref() {
        let parsed = match now_unix {
            Some(ts) => parse_mobileprovision_expiry_at(bytes, ts),
            None => parse_mobileprovision_expiry(bytes),
        };
        match parsed {
            Ok(info) => {
                let team_ctx = info
                    .team_identifier
                    .as_deref()
                    .map(|t| format!(" (team {t})"))
                    .unwrap_or_default();
                let expiry_warning = if info.is_expired {
                    Some(format!(
                        "iOS provisioning profile '{}'{} has EXPIRED ({} day(s) overdue): re-sign and reinstall PapzIosRunner before launching XCTest (7-day personal-team profiles require weekly renewal)",
                        path.display(),
                        team_ctx,
                        info.days_remaining.unsigned_abs()
                    ))
                } else if info.is_expiring_soon {
                    Some(format!(
                        "iOS provisioning profile '{}'{} expires in {} day(s) (<= 2 days remaining): re-sign and reinstall PapzIosRunner soon to avoid 7-day personal-team signing interruption",
                        path.display(),
                        team_ctx,
                        info.days_remaining.max(0)
                    ))
                } else {
                    None
                };
                app_id_name = info.app_id_name;
                team_identifier = info.team_identifier;
                team_name = info.team_name;
                expiration_date_unix = Some(info.expiration_date_unix);
                days_remaining = Some(info.days_remaining);
                is_expiring_soon = Some(info.is_expiring_soon);
                is_expired = Some(info.is_expired);
                expiry_warning
            }
            Err(parse_err) => Some(format!(
                "{source} provisioning profile '{}' could not be parsed for expiry ({parse_err})",
                path.display()
            )),
        }
    } else {
        None
    };

    Some(IosProvisioningProfileStatus {
        source,
        path,
        exists,
        readable,
        size_bytes,
        app_id_name,
        team_identifier,
        team_name,
        expiration_date_unix,
        days_remaining,
        is_expiring_soon,
        is_expired,
        warning,
    })
}

fn snapshot_cache_path(serial: &str, display_id: Option<u32>) -> PathBuf {
    let safe: String = serial
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let suffix = match display_id {
        Some(did) => format!("_d{did}"),
        None => String::new(),
    };
    papz_cache_dir().join(format!("snap_{safe}{suffix}.json"))
}

fn save_cached_snapshot(serial: &str, display_id: Option<u32>, snap: &UiSnapshot) {
    let path = snapshot_cache_path(serial, display_id);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(snap) {
        let _ = atomic_write_file(&path, &bytes, 0o600);
    }
}

fn load_cached_snapshot(serial: &str, display_id: Option<u32>) -> Option<UiSnapshot> {
    let path = snapshot_cache_path(serial, display_id);
    let meta = std::fs::metadata(&path).ok()?;
    let modified = meta.modified().ok()?;
    // Expire stale ref caches after 10 minutes so agents never tap stale UI positions.
    if modified.elapsed().ok()? > Duration::from_secs(600) {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Validates relative paths against cwd confinement, creates parent dirs, and returns the resolved path.
pub fn resolve_confined_output_path(path: &Path) -> Result<PathBuf> {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        let cwd = std::env::current_dir().context("resolve cwd")?;
        ensure_confined_output_path(&cwd, path)
            .map_err(|e| anyhow!("unsafe output path {}: {e}", path.display()))?
    };
    if let Some(parent) = resolved.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(resolved)
}

/// Safely writes output artifacts using the symlink-refusing atomic writer.
pub fn save_output_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let resolved = resolve_confined_output_path(path)?;
    atomic_write_file(&resolved, bytes, 0o644)
        .map_err(|e| anyhow!("failed to write {}: {e}", resolved.display()))
}

// ============================================================================
// iOS DDI Cache, Device Info & PapzIosRunner Helpers
// ============================================================================

/// Reference Personalized Developer Disk Image (`DDI`) capability train summary.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDdiTrainRef {
    pub train: DdiTrain,
    pub reference_build: &'static str,
    pub ios_range: &'static str,
    pub supports_native_hid: bool,
    pub supports_display_service: bool,
    pub supports_pasteboard_pull: bool,
}

/// Actionable next-step hints surfaced whenever Android + iOS device discovery returns zero targets.
#[must_use]
pub fn empty_devices_hints() -> Vec<&'static str> {
    vec![
        "Android USB/Wireless: enable USB Debugging (approve RSA prompt) or run `papz-mobile connect <lan-ip>:<port>`",
        "iOS physical USB (Windows/WSL2): set `PAPZ_USBMUXD_ADDR=127.0.0.1:27015` (or `USBMUXD_SOCKET_ADDRESS`) for Windows iTunes/Apple Devices, or start `usbmuxd` on Linux",
        "iOS direct runner: pass `--ios-runner <host:port>` (or configure `[ios].runner_addr` / `[ios].runner_url`) to connect directly to `PapzIosRunner`",
        "macOS Simulator: boot a simulator with `xcrun simctl boot <udid>` or `papz-mobile ios sim-boot <udid>`",
    ]
}

/// Single concise string summarizing next-step hints when no Android or iOS devices are found.
#[must_use]
pub fn empty_devices_hint() -> String {
    format!("Next steps: {}", empty_devices_hints().join(" | "))
}

/// Standard `libusbmuxd` / `pymobiledevice3` / `go-ios` socket address environment variable.
pub const USBMUXD_SOCKET_ADDRESS_ENV: &str = "USBMUXD_SOCKET_ADDRESS";

fn parse_usbmuxd_spec(raw: &str) -> UsbmuxEndpoint {
    let trimmed = raw.trim();
    if let Some(p) = trimmed.strip_prefix("unix://") {
        UsbmuxEndpoint::Unix(PathBuf::from(p))
    } else if let Some(p) = trimmed
        .strip_prefix("UNIX:")
        .or_else(|| trimmed.strip_prefix("unix:"))
    {
        UsbmuxEndpoint::Unix(PathBuf::from(p.trim()))
    } else if let Some(addr) = trimmed
        .strip_prefix("TCP:")
        .or_else(|| trimmed.strip_prefix("tcp:"))
    {
        UsbmuxEndpoint::Tcp(addr.trim().to_string())
    } else if trimmed.starts_with('/') {
        UsbmuxEndpoint::Unix(PathBuf::from(trimmed))
    } else {
        UsbmuxEndpoint::Tcp(trimmed.to_string())
    }
}

/// Resolves the effective `usbmuxd` endpoint with precedence:
/// `[ios].usbmuxd_addr` config > `PAPZ_USBMUXD_ADDR` > `USBMUXD_SOCKET_ADDRESS` > `Auto`.
///
/// Returns `(endpoint, human_label, source_name)`.
#[must_use]
pub fn resolve_usbmuxd_endpoint(config_addr: Option<&str>) -> (UsbmuxEndpoint, String, &'static str) {
    let (ep, source) = if let Some(addr) = config_addr.map(str::trim).filter(|s| !s.is_empty()) {
        (parse_usbmuxd_spec(addr), "config")
    } else if let Ok(raw) = std::env::var(USBMUXD_ADDR_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            (parse_usbmuxd_spec(trimmed), USBMUXD_ADDR_ENV)
        } else {
            resolve_usbmuxd_from_socket_env()
        }
    } else {
        resolve_usbmuxd_from_socket_env()
    };

    let label = match &ep {
        UsbmuxEndpoint::Auto => "auto (/var/run/usbmuxd | 127.0.0.1:27015)".to_string(),
        UsbmuxEndpoint::Unix(p) => p.display().to_string(),
        UsbmuxEndpoint::Tcp(addr) => addr.clone(),
    };
    (ep, label, source)
}

fn resolve_usbmuxd_from_socket_env() -> (UsbmuxEndpoint, &'static str) {
    if let Ok(raw) = std::env::var(USBMUXD_SOCKET_ADDRESS_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return (parse_usbmuxd_spec(trimmed), USBMUXD_SOCKET_ADDRESS_ENV);
        }
    }
    (UsbmuxEndpoint::Auto, "auto")
}

/// Layer 1 of `doctor` iOS diagnostics: `usbmuxd` socket/TCP reachability.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosUsbmuxdLayer {
    pub endpoint: String,
    pub source: String,
    pub reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Physical USB iOS device entry reported in Layer 2 of `doctor`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDoctorUsbDevice {
    pub device_id: u32,
    pub udid: String,
    pub connection_type: String,
    pub paired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
}

/// macOS iOS Simulator entry reported in Layer 2 of `doctor`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDoctorSimulator {
    pub udid: String,
    pub name: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
}

/// Layer 2 of `doctor` iOS diagnostics: paired/connected physical devices & macOS simulators.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDevicesLayer {
    pub physical_usb_count: usize,
    pub paired_usb_count: usize,
    pub simulator_count: usize,
    pub booted_simulator_count: usize,
    pub physical_devices: Vec<IosDoctorUsbDevice>,
    pub simulators: Vec<IosDoctorSimulator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Layer 3 of `doctor` iOS diagnostics: runner transport & port-forward resolution.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosRunnerTransportLayer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configured_runner: Option<String>,
    pub runner_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_target: Option<String>,
    pub transport_kind: &'static str,
    pub hint: String,
}

/// Layer 4 of `doctor` iOS diagnostics: live `PapzIosRunner` `/health` probe & capability summary.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosRunnerHealthLayer {
    pub probed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub reachable: bool,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_factor: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen_width: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen_height: Option<u32>,
    pub memory_constrained: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<IosCapabilities>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability_summary: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub runner_capabilities: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Complete 4-layer iOS diagnostic report for `papz-mobile doctor`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDoctorReport {
    pub layer1_usbmuxd: IosUsbmuxdLayer,
    pub layer2_devices: IosDevicesLayer,
    pub layer3_runner_transport: IosRunnerTransportLayer,
    pub layer4_runner_health: IosRunnerHealthLayer,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub managed_runners: Vec<IosManagedRunnerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provisioning_profile: Option<IosProvisioningProfileStatus>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
}

/// Returns `true` when `model` looks like a specific Apple hardware `ProductType`
/// identifier (e.g. `"iPad7,6"`, `"iPhone15,2"`) rather than a generic marketing class
/// (`"iPad"`, `"iPhone"`, `"iPod touch"`).
#[must_use]
pub fn is_specific_ios_product_type(model: &str) -> bool {
    let trimmed = model.trim();
    !trimmed.is_empty() && trimmed.contains(',')
}

/// Resolves the most specific hardware product identifier between a live `PapzIosRunner`
/// `/health` `device_model` and a `lockdownd` `ProductType` discovered over USB in Layer 2.
///
/// When `runner_model` is generic (no comma, e.g. `"iPad"` / `"iPhone"`) or absent, prefers
/// `lockdown_product_type` (e.g. `"iPad7,6"`) so memory-constraint caps fire accurately even
/// against older runner builds.
#[must_use]
pub fn resolve_ios_product_type<'a>(
    runner_model: Option<&'a str>,
    lockdown_product_type: Option<&'a str>,
) -> Option<&'a str> {
    let runner_clean = runner_model.map(str::trim).filter(|s| !s.is_empty());
    let lockdown_clean = lockdown_product_type
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match runner_clean {
        Some(m) if is_specific_ios_product_type(m) => Some(m),
        Some(m) => lockdown_clean.or(Some(m)),
        None => lockdown_clean,
    }
}

fn select_lockdown_product_type_for_target(
    selected_target: Option<&str>,
    transport_kind: &str,
    physical_devices: &[IosDoctorUsbDevice],
) -> Option<String> {
    if let Some(target) = selected_target {
        if let Some(rest) = target.trim().strip_prefix("usb:") {
            let dev_id = rest.split(':').next()?.parse::<u32>().ok()?;
            return physical_devices
                .iter()
                .find(|d| d.device_id == dev_id)
                .and_then(|d| d.product_type.clone());
        }
    }
    if transport_kind == "direct_tcp" && physical_devices.len() == 1 {
        return physical_devices[0].product_type.clone();
    }
    None
}

/// Computes memory-constraint warning, negotiated [`IosCapabilities`], and concise summary
/// from a live `PapzIosRunner` [`RunnerHealth`] response.
#[must_use]
pub fn summarize_ios_runner_health(
    health: &RunnerHealth,
    prefer_coredevice_native: bool,
) -> (bool, Option<String>, IosCapabilities, String) {
    summarize_ios_runner_health_with_lockdown(health, None, prefer_coredevice_native)
}

/// Same as [`summarize_ios_runner_health`], falling back to `lockdown_product_type` (e.g.
/// `"iPad7,6"` from Layer 2 USB discovery) when `health.device_model` is generic (e.g. `"iPad"`).
#[must_use]
pub fn summarize_ios_runner_health_with_lockdown(
    health: &RunnerHealth,
    lockdown_product_type: Option<&str>,
    prefer_coredevice_native: bool,
) -> (bool, Option<String>, IosCapabilities, String) {
    let train = health
        .os_version
        .as_deref()
        .map(detect_ddi_train)
        .unwrap_or(DdiTrain::Unknown);
    let product = resolve_ios_product_type(health.device_model.as_deref(), lockdown_product_type);
    let effective_scale = health
        .scale_factor
        .filter(|s| s.is_finite() && *s > 0.0)
        .or_else(|| product.map(product_type_default_scale));
    let caps = negotiate_ios_capabilities(
        train,
        product,
        effective_scale,
        None,
        prefer_coredevice_native,
    );
    let memory_constrained = caps.memory_constrained
        || product.is_some_and(is_memory_constrained_product);
    let memory_warning = if memory_constrained {
        Some(format!(
            "Memory-constrained iOS device ({}, <=2-3 GiB RAM): snapshot depth capped at {} and nodes capped at {} to avoid XCTest Jetsam stalls",
            product.unwrap_or("unknown"),
            caps.recommended_max_depth,
            caps.recommended_max_nodes
        ))
    } else {
        None
    };

    let train_label = match caps.ddi_train {
        DdiTrain::Ios17To18 => "ios17_18",
        DdiTrain::Ios26Plus => "ios26_plus",
        DdiTrain::Unknown => "unknown",
    };
    let input_label = match caps.input_backend {
        IosInputBackend::XctestRunner => "xctest",
        IosInputBackend::CoreDeviceNativeHid => "coredevice_hid",
    };
    let display_label = match caps.display_backend {
        IosDisplayBackend::XctestScreenshot => "xctest_png",
        IosDisplayBackend::CoreDeviceDisplayService => "coredevice_display",
    };
    let stt_label = match caps.voice_stt_backend {
        IosVoiceSttBackend::SfSpeechRecognizerOnDevice => "sfspeech",
        IosVoiceSttBackend::SpeechAnalyzer => "speechanalyzer",
    };
    let mut summary = format!(
        "train={train_label} input={input_label} display={display_label} stt={stt_label} scale={:.1}x max_depth={} max_nodes={}",
        caps.scale_factor, caps.recommended_max_depth, caps.recommended_max_nodes
    );
    if !health.capabilities.is_empty() {
        summary.push_str(&format!(" runner_caps={}", health.capabilities.join(",")));
    }

    (memory_constrained, memory_warning, caps, summary)
}

/// Structured report returned by `ios ddi-status` and `mobile_ios_control action=ddi_status`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDdiStatusReport {
    pub env_var: &'static str,
    pub env_override: Option<String>,
    pub status: DdiCacheStatus,
    pub ready: bool,
    pub reference_trains: Vec<IosDdiTrainRef>,
    pub guidance: Vec<String>,
}

/// Inspects the local Personalized Developer Disk Image cache (`PAPZ_IOS_DDI_DIR` or
/// `~/.local/share/papz-mobile/ddi`) and returns structured status + setup guidance.
#[must_use]
pub fn inspect_ios_ddi_status() -> IosDdiStatusReport {
    let env_override = std::env::var(PAPZ_IOS_DDI_DIR_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let status = inspect_local_ddi_cache();
    let ready =
        status.exists && status.has_image_dmg && status.has_build_manifest && status.has_trustcache;

    let mut guidance = Vec::new();
    if !status.exists {
        guidance.push(format!(
            "Create {} (or set {PAPZ_IOS_DDI_DIR_ENV}) and place Personalized DDI files for train {DDI_TRAIN_IOS17_18_BUILD} (iOS 17-18) or {DDI_TRAIN_IOS26_PLUS_BUILD} (iOS 26+).",
            status.cache_dir.display()
        ));
    } else {
        if !status.has_image_dmg {
            guidance.push("Missing Image.dmg in DDI cache directory.".to_string());
        }
        if !status.has_build_manifest {
            guidance.push("Missing BuildManifest.plist in DDI cache directory.".to_string());
        }
        if !status.has_trustcache {
            guidance.push("Missing *.trustcache file in DDI cache directory.".to_string());
        }
        if ready {
            guidance.push(format!(
                "Local Personalized DDI cache is ready at {}.",
                status.cache_dir.display()
            ));
        }
    }

    let reference_trains = vec![
        IosDdiTrainRef {
            train: DdiTrain::Ios17To18,
            reference_build: DDI_TRAIN_IOS17_18_BUILD,
            ios_range: "iOS 17-18",
            supports_native_hid: DdiTrain::Ios17To18.supports_native_hid(),
            supports_display_service: DdiTrain::Ios17To18.supports_display_service(),
            supports_pasteboard_pull: DdiTrain::Ios17To18.supports_pasteboard_pull(),
        },
        IosDdiTrainRef {
            train: DdiTrain::Ios26Plus,
            reference_build: DDI_TRAIN_IOS26_PLUS_BUILD,
            ios_range: "iOS 26+",
            supports_native_hid: DdiTrain::Ios26Plus.supports_native_hid(),
            supports_display_service: DdiTrain::Ios26Plus.supports_display_service(),
            supports_pasteboard_pull: DdiTrain::Ios26Plus.supports_pasteboard_pull(),
        },
    ];

    IosDdiStatusReport {
        env_var: PAPZ_IOS_DDI_DIR_ENV,
        env_override,
        status,
        ready,
        reference_trains,
        guidance,
    }
}

/// Device metadata returned by `ios info <udid>` and `mobile_ios_control action=info`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosDeviceInfoReport {
    pub udid: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ddi_train: Option<DdiTrain>,
    pub capabilities: IosCapabilities,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<IosDeviceDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simulator: Option<IosSimulator>,
}

/// Resolves metadata for an iOS physical USB device (`usbmuxd` + `lockdownd`) or macOS Simulator.
pub async fn inspect_ios_device_info(udid: &str) -> Result<IosDeviceInfoReport> {
    let trimmed = udid.trim();
    if trimmed.is_empty() {
        bail!("iOS UDID must not be empty");
    }

    // 1. Check physical USB devices via `usbmuxd` + `lockdownd`.
    if let Ok(usb_devs) = ios_usbmux::list_usb_devices().await {
        if let Some(dev) = usb_devs.into_iter().find(|d| d.serial == trimmed) {
            let lockdown = match LockdownClient::connect_usb(dev.device_id).await {
                Ok(lc) => lc
                    .with_timeout(Duration::from_secs(3))
                    .get_device_values()
                    .await
                    .ok(),
                Err(_) => None,
            };
            let os_version = lockdown
                .as_ref()
                .map(|d| d.product_version.trim().to_string())
                .filter(|s| !s.is_empty());
            let ddi_train = lockdown.as_ref().and_then(|d| {
                let by_build = detect_ddi_train(&d.build_version);
                if by_build != DdiTrain::Unknown {
                    Some(by_build)
                } else {
                    let by_ver = detect_ddi_train(&d.product_version);
                    (by_ver != DdiTrain::Unknown).then_some(by_ver)
                }
            });
            let capabilities = negotiate_ios_capabilities(
                ddi_train.unwrap_or(DdiTrain::Unknown),
                lockdown.as_ref().map(|d| d.product_type.as_str()),
                None,
                None,
                true,
            );
            return Ok(IosDeviceInfoReport {
                udid: dev.serial,
                kind: "physical_usb",
                device_id: Some(dev.device_id),
                os_version,
                ddi_train,
                capabilities,
                lockdown,
                simulator: None,
            });
        }
    }

    // 2. Fallback to macOS `xcrun simctl` Simulators.
    if let Ok(sims) = ios_simctl::list_simulators().await {
        if let Some(sim) = sims.into_iter().find(|s| s.udid == trimmed) {
            let os_version = sim.runtime_version();
            let ddi_train = os_version.as_deref().map(detect_ddi_train);
            let capabilities = negotiate_ios_capabilities(
                ddi_train.unwrap_or(DdiTrain::Unknown),
                Some(sim.name.as_str()),
                None,
                None,
                true,
            );
            return Ok(IosDeviceInfoReport {
                udid: sim.udid.clone(),
                kind: "simulator",
                device_id: None,
                os_version,
                ddi_train,
                capabilities,
                lockdown: None,
                simulator: Some(sim),
            });
        }
    }

    bail!("iOS device or simulator '{trimmed}' not found (checked usbmuxd USB devices and macOS simctl)")
}

/// Optional cleanup handle for an active Dart VM Service transport tunnel.
enum FlutterConnectionGuard {
    None,
    Adb { serial: String, local_port: u16 },
    IosUsb(UsbmuxTcpForwardHandle),
}

/// Connects to a Dart VM Service on an iOS target:
/// 1. Explicit `ws_uri` argument or `PAPZ_FLUTTER_URI` environment variable:
///    - On `Simulator` / `DirectRunner`, connects directly via [`FlutterVmClient::connect_discovered`].
///    - On `PhysicalUsb`, tries direct connection first (for already-forwarded host endpoints) and
///      falls back to `usbmuxd` TCP port forwarding via [`start_tcp_port_forward`].
/// 2. Auto-discovery on `PhysicalUsb`: captures bounded iOS syslog via `com.apple.os_trace_relay`,
///    extracts the latest Dart VM Service URI with [`discover_vm_service_from_logs`], forwards the
///    on-device port over USB via [`start_tcp_port_forward`], and connects via
///    [`FlutterVmClient::connect_direct`].
async fn connect_flutter_vm_ios(
    ios: &IosDevice,
    explicit_ws_uri: Option<&str>,
) -> Result<(FlutterVmClient, FlutterConnectionGuard)> {
    let resolved_uri = explicit_ws_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var(PAPZ_FLUTTER_URI_ENV)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Some(raw_uri) = resolved_uri {
        let discovered = parse_vm_service_uri(&raw_uri)
            .with_context(|| format!("invalid Dart VM Service URI '{raw_uri}'"))?;
        match ios.target() {
            IosTarget::Simulator { .. } | IosTarget::DirectRunner { .. } => {
                let vm =
                    FlutterVmClient::connect_discovered(&discovered, None, DEFAULT_RPC_TIMEOUT)
                        .await?;
                return Ok((vm, FlutterConnectionGuard::None));
            }
            IosTarget::PhysicalUsb { device_id, .. } => {
                if let Ok(vm) =
                    FlutterVmClient::connect_discovered(&discovered, None, DEFAULT_RPC_TIMEOUT)
                        .await
                {
                    return Ok((vm, FlutterConnectionGuard::None));
                }
                let fwd = start_tcp_port_forward(*device_id, discovered.device_port, 0).await?;
                let local_port = fwd.local_addr().port();
                return match FlutterVmClient::connect_direct(
                    "127.0.0.1",
                    local_port,
                    &discovered.path_token,
                )
                .await
                {
                    Ok(vm) => Ok((vm, FlutterConnectionGuard::IosUsb(fwd))),
                    Err(err) => {
                        fwd.shutdown().await;
                        Err(err.into())
                    }
                };
            }
        }
    }

    match ios.target() {
        IosTarget::PhysicalUsb { udid, device_id } => {
            let filter = OsTraceFilter {
                pid: None,
                subsystem_prefix: None,
                message_contains: None,
                max_entries: 500,
            };
            let entries = ios
                .capture_syslog(&filter, Duration::from_secs(3))
                .await
                .with_context(|| {
                    format!(
                        "failed to capture iOS syslog on USB device '{udid}' for Dart VM Service discovery (pass --ws-uri <uri>, set {PAPZ_FLUTTER_URI_ENV}, or rebuild with `--features idevice-host`)"
                    )
                })?;
            let lines: Vec<String> = entries
                .iter()
                .map(|e| format!("{} {}", e.image_name, e.message))
                .collect();
            let discovered = discover_vm_service_from_logs(lines.iter().map(String::as_str))
                .ok_or_else(|| {
                    anyhow!(
                        "no Dart VM Service URI found in recent iOS syslog for '{udid}' (ensure the Flutter app is running in debug/profile mode, or pass --ws-uri <uri> / set {PAPZ_FLUTTER_URI_ENV})"
                    )
                })?;
            let fwd = start_tcp_port_forward(*device_id, discovered.device_port, 0).await?;
            let local_port = fwd.local_addr().port();
            match FlutterVmClient::connect_direct("127.0.0.1", local_port, &discovered.path_token)
                .await
            {
                Ok(vm) => Ok((vm, FlutterConnectionGuard::IosUsb(fwd))),
                Err(err) => {
                    fwd.shutdown().await;
                    Err(err.into())
                }
            }
        }
        IosTarget::Simulator { udid } | IosTarget::DirectRunner { id: udid, .. } => {
            bail!(
                "no Dart VM Service URI provided for iOS target '{udid}'; pass --ws-uri <ws://127.0.0.1:PORT/TOKEN/ws> (or set {PAPZ_FLUTTER_URI_ENV}) from `flutter run` or Xcode console"
            )
        }
    }
}

/// Inspectable iOS WebKit Web Inspector target report (`ios webviews` and
/// `mobile_ios_control action=webviews`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosWebviewsReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
    pub count: usize,
    pub targets: Vec<WebInspectorTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Cross-platform WebView discovery report returned by [`MobileSession::list_webviews`].
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "platform", rename_all = "snake_case")]
pub enum WebviewsReport {
    Android {
        serial: String,
        sockets: Vec<String>,
    },
    Ios {
        udid: String,
        targets: Vec<WebInspectorTarget>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hint: Option<String>,
    },
}

/// Queries inspectable Mobile Safari tabs and `WKWebView` pages over USB `com.apple.webinspector`.
///
/// Requires `--features idevice-host`; returns an empty target list with [`WEBINSPECTOR_ENABLE_HINT`]
/// when no inspectable apps or pages respond before timeout.
pub async fn inspect_ios_webviews(
    udid: Option<&str>,
    host_cfg: &HostProviderConfig,
) -> Result<IosWebviewsReport> {
    if !host_stack_enabled() {
        bail!(
            "iOS Web Inspector target discovery requires the `idevice-host` Cargo feature (`cargo build -p papz-mobile --features idevice-host`)"
        );
    }

    match list_webinspector_targets_usb(udid, host_cfg).await {
        Ok(targets) => {
            let hint = targets
                .is_empty()
                .then(|| WEBINSPECTOR_ENABLE_HINT.to_string());
            Ok(IosWebviewsReport {
                ok: true,
                udid: udid.map(ToString::to_string),
                count: targets.len(),
                targets,
                hint,
            })
        }
        Err(IosError::Timeout(msg)) if msg.contains("Web Inspector") => Ok(IosWebviewsReport {
            ok: true,
            udid: udid.map(ToString::to_string),
            count: 0,
            targets: Vec::new(),
            hint: Some(WEBINSPECTOR_ENABLE_HINT.to_string()),
        }),
        Err(err) => Err(err.into()),
    }
}

/// Structured report returned by `ios sign-check` and `mobile_ios_control action=sign_check`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct IosSignCheckReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
    pub tools: IosSigningToolStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProvisioningProfileInfo>,
    pub guidance: IosSigningGuidance,
}

/// Inspects local iOS signing tools (`plumesign`, `zsign`, `codesign`, `ideviceinstaller`) and
/// an optional signed `.ipa` or raw `.mobileprovision` file for 7-day / paid certificate expiry
/// and actionable renewal commands.
pub fn run_ios_sign_check(
    ipa_path: Option<&Path>,
    profile_path: Option<&Path>,
) -> Result<IosSignCheckReport> {
    if ipa_path.is_some() && profile_path.is_some() {
        bail!("specify either --ipa or --profile, not both");
    }

    let tools = detect_signing_tools();
    let (source, source_path, profile) = if let Some(ipa) = ipa_path {
        let info = extract_mobileprovision_from_ipa_file(ipa).with_context(|| {
            format!(
                "failed to extract embedded.mobileprovision from '{}'",
                ipa.display()
            )
        })?;
        (Some("ipa"), Some(ipa.to_path_buf()), Some(info))
    } else if let Some(prof) = profile_path {
        let bytes = std::fs::read(prof).with_context(|| {
            format!("failed to read provisioning profile '{}'", prof.display())
        })?;
        let info = parse_mobileprovision_expiry(&bytes).with_context(|| {
            format!("failed to parse provisioning profile '{}'", prof.display())
        })?;
        (Some("profile"), Some(prof.to_path_buf()), Some(info))
    } else {
        (None, None, None)
    };

    let guidance = build_signing_guidance(&tools, profile.as_ref());
    let ok = !matches!(guidance.profile_health, ProvisioningHealth::Expired);

    Ok(IosSignCheckReport {
        ok,
        source,
        source_path,
        tools,
        profile,
        guidance,
    })
}

/// Parses an `--addr` specification for `PapzIosRunnerClient`.
///
/// Accepts loopback TCP (`127.0.0.1:8468`, `localhost:8468`, `[::1]:8468`, `:8468`, or `8468`)
/// or direct `usbmuxd` port forwarding (`usb:<device_id>` or `usb:<device_id>:<port>`).
pub fn parse_ios_runner_client(addr: &str) -> Result<PapzIosRunnerClient> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Ok(PapzIosRunnerClient::default_local());
    }

    if let Some(rest) = trimmed.strip_prefix("usb:") {
        let mut parts = rest.split(':');
        let dev_str = parts.next().unwrap_or("");
        let device_id: u32 = dev_str
            .parse()
            .with_context(|| format!("invalid usbmux device_id in '{trimmed}' (expected usb:<device_id>[:<port>])"))?;
        let port = match parts.next() {
            Some(p) if !p.is_empty() => p.parse::<u16>().with_context(|| {
                format!("invalid port in '{trimmed}' (expected usb:<device_id>[:<port>])")
            })?,
            _ => DEFAULT_RUNNER_PORT,
        };
        if parts.next().is_some() {
            bail!("invalid usbmux runner address '{trimmed}' (expected usb:<device_id>[:<port>])");
        }
        return Ok(PapzIosRunnerClient::new_usb(device_id, port));
    }

    // Bare port number or `:port` shorthand -> loopback `127.0.0.1:<port>`.
    if let Ok(port) = trimmed.parse::<u16>() {
        return Ok(PapzIosRunnerClient::new_local(port));
    }
    if let Some(port_str) = trimmed.strip_prefix(':') {
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid runner port in '{trimmed}'"))?;
        return Ok(PapzIosRunnerClient::new_local(port));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid runner --addr '{trimmed}' (expected 127.0.0.1:<port> or usb:<device_id>[:<port>])"))?;
    let host_clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port_str
        .trim()
        .parse()
        .with_context(|| format!("invalid port in runner --addr '{trimmed}'"))?;

    if !matches!(host_clean, "127.0.0.1" | "localhost" | "::1") {
        bail!(
            "PapzIosRunnerClient only supports loopback TCP (127.0.0.1:<port>) or usbmux forwarding (usb:<device_id>[:<port>]); got '{trimmed}'"
        );
    }

    Ok(PapzIosRunnerClient::new_local(port))
}

// ============================================================================
// Multi-Device Fleet Pool Runner (Parallel Sharding + Broadcast + RAII Locks)
// ============================================================================

/// Execution distribution strategy for `papz-mobile fleet run` and `mobile_fleet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetRunMode {
    Shard,
    Broadcast,
}

impl FleetRunMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shard => "shard",
            Self::Broadcast => "broadcast",
        }
    }
}

impl FromStr for FleetRunMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "shard" => Ok(Self::Shard),
            "broadcast" => Ok(Self::Broadcast),
            other => bail!("invalid fleet mode '{other}' (expected 'shard' or 'broadcast')"),
        }
    }
}

/// Parameters for executing declarative TOML suites across a multi-device fleet.
#[derive(Debug, Clone)]
pub struct FleetRunOptions {
    pub suites: Vec<PathBuf>,
    pub devices: Vec<String>,
    pub mode: FleetRunMode,
    pub lock_ttl_secs: u64,
    pub continue_on_error: bool,
    pub owner: String,
}

/// Executes one or more TOML test suites concurrently across multiple devices using
/// cross-process RAII [`DeviceFleetLock`] guards and one isolated [`MobileSession`] per device.
pub async fn run_fleet_suites(
    base_config: &MobileConfig,
    opts: &FleetRunOptions,
) -> Result<FleetRunReport> {
    let started = Instant::now();

    // 1. Validate & pre-load all TOML suites before acquiring any device locks.
    if opts.suites.is_empty() {
        bail!("fleet run requires at least one suite path (--suites)");
    }
    let mut loaded_suites = Vec::with_capacity(opts.suites.len());
    for path in &opts.suites {
        let parsed = crate::suite::load_toml_suite(path)
            .with_context(|| format!("failed to load suite '{}'", path.display()))?;
        loaded_suites.push((path.clone(), parsed));
    }

    // 2. Resolve target devices (explicit `--devices` or auto-discovered online Android devices).
    let adb = AdbClient::from_config(&base_config.adb);
    let targets: Vec<FleetDeviceTarget> = if !opts.devices.is_empty() {
        let known = adb.list_devices().await.unwrap_or_default();
        let mut out = Vec::new();
        for raw in &opts.devices {
            let serial = raw.trim();
            if serial.is_empty() || out.iter().any(|t: &FleetDeviceTarget| t.serial == serial) {
                continue;
            }
            if let Some(found) = known.iter().find(|d| d.serial == serial) {
                out.push(FleetDeviceTarget::new(
                    found.serial.clone(),
                    found.platform,
                    found.model.clone(),
                ));
            } else {
                out.push(FleetDeviceTarget::new(
                    serial.to_string(),
                    Platform::Android,
                    None,
                ));
            }
        }
        if out.is_empty() {
            bail!("--devices contained no valid non-empty serials");
        }
        out
    } else {
        let discovered = adb
            .list_devices()
            .await
            .context("failed to query ADB devices for fleet auto-discovery")?;
        let online: Vec<FleetDeviceTarget> = discovered
            .into_iter()
            .filter(|d| d.state == DeviceState::Online)
            .map(|d| FleetDeviceTarget::new(d.serial, d.platform, d.model))
            .collect();
        if online.is_empty() {
            bail!("no online Android devices available for fleet run (connect devices or pass --devices)");
        }
        online
    };

    // 3. Build deterministic shard or broadcast assignments.
    let assignments: Vec<FleetShardAssignment> = match opts.mode {
        FleetRunMode::Shard => assign_shards_round_robin(&targets, &opts.suites),
        FleetRunMode::Broadcast => {
            let mut base = assign_broadcast(&targets, &opts.suites[0]);
            if opts.suites.len() > 1 {
                for assignment in &mut base {
                    assignment.suite_paths.extend(opts.suites[1..].iter().cloned());
                }
            }
            base
        }
    };
    if assignments.is_empty() {
        bail!("fleet assignment produced no runnable device/suite pairs");
    }

    // 4. Acquire cross-process RAII `DeviceFleetLock` per assigned device before spawning workers.
    let lock_dir = default_fleet_lock_dir();
    let lock_ttl = if opts.lock_ttl_secs == 0 {
        DEFAULT_LOCK_TTL_SECS
    } else {
        opts.lock_ttl_secs
    };
    let owner = if opts.owner.trim().is_empty() {
        format!("papz-mobile-fleet:{}", std::process::id())
    } else {
        opts.owner.clone()
    };

    let mut locked_assignments: Vec<(FleetShardAssignment, DeviceFleetLock)> =
        Vec::with_capacity(assignments.len());
    let mut outcomes: Vec<FleetDeviceOutcome> = Vec::new();

    for assignment in assignments {
        match try_acquire_device_lock(&lock_dir, &assignment.device.serial, &owner, lock_ttl) {
            Ok(lock) => locked_assignments.push((assignment, lock)),
            Err(err) => {
                if opts.continue_on_error {
                    for suite_path in &assignment.suite_paths {
                        let suite_name = loaded_suites
                            .iter()
                            .find(|(p, _)| p == suite_path)
                            .map(|(_, s)| s.suite.name.clone())
                            .unwrap_or_else(|| suite_path.display().to_string());
                        outcomes.push(FleetDeviceOutcome {
                            serial: assignment.device.serial.clone(),
                            platform: assignment.device.platform,
                            suite_name,
                            ok: false,
                            passed: 0,
                            failed: 1,
                            elapsed_ms: 0,
                            error: Some(err.to_string()),
                        });
                    }
                } else {
                    // Dropping `locked_assignments` immediately releases any previously acquired locks.
                    bail!(
                        "failed to acquire fleet lock for device '{}': {err}",
                        assignment.device.serial
                    );
                }
            }
        }
    }

    // 5. Execute suites concurrently across devices (`JoinSet`, one isolated `MobileSession` per device).
    // Uses `spawn_blocking` + per-device `current_thread` runtime because `suite::execute_step_list`
    // boxes recursive steps as `!Send`, keeping `run_fleet_suites` itself `Send` for MCP callers.
    let suite_map = Arc::new(loaded_suites);
    let continue_on_error = opts.continue_on_error;
    let mut join_set: tokio::task::JoinSet<(String, Platform, Vec<FleetDeviceOutcome>)> =
        tokio::task::JoinSet::new();

    for (assignment, fleet_lock) in locked_assignments {
        let cfg = base_config.clone();
        let suite_map = Arc::clone(&suite_map);
        let serial = assignment.device.serial.clone();
        let platform = assignment.device.platform;
        let suite_paths = assignment.suite_paths;

        join_set.spawn_blocking(move || {
            // Hold RAII lock for the full lifetime of this device worker; automatically dropped on return/panic.
            let _fleet_lock = fleet_lock;
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let dev_outcomes = suite_paths
                        .iter()
                        .map(|sp| {
                            let suite_name = suite_map
                                .iter()
                                .find(|(p, _)| p == sp)
                                .map(|(_, s)| s.suite.name.clone())
                                .unwrap_or_else(|| sp.display().to_string());
                            FleetDeviceOutcome {
                                serial: serial.clone(),
                                platform,
                                suite_name,
                                ok: false,
                                passed: 0,
                                failed: 1,
                                elapsed_ms: 0,
                                error: Some(format!("failed to create device worker runtime: {err}")),
                            }
                        })
                        .collect();
                    return (serial, platform, dev_outcomes);
                }
            };

            rt.block_on(async move {
                let mut dev_outcomes = Vec::with_capacity(suite_paths.len());

                let mut dev_sess = match MobileSession::new(cfg, Some(serial.clone())) {
                    Ok(s) => s,
                    Err(err) => {
                        for sp in &suite_paths {
                            let suite_name = suite_map
                                .iter()
                                .find(|(p, _)| p == sp)
                                .map(|(_, s)| s.suite.name.clone())
                                .unwrap_or_else(|| sp.display().to_string());
                            dev_outcomes.push(FleetDeviceOutcome {
                                serial: serial.clone(),
                                platform,
                                suite_name,
                                ok: false,
                                passed: 0,
                                failed: 1,
                                elapsed_ms: 0,
                                error: Some(format!("failed to create device session: {err}")),
                            });
                        }
                        return (serial, platform, dev_outcomes);
                    }
                };

                for sp in suite_paths {
                    let s0 = Instant::now();
                    let loaded = suite_map
                        .iter()
                        .find(|(p, _)| *p == sp)
                        .map(|(_, s)| s.clone());
                    let Some(suite_file) = loaded else {
                        dev_outcomes.push(FleetDeviceOutcome {
                            serial: serial.clone(),
                            platform,
                            suite_name: sp.display().to_string(),
                            ok: false,
                            passed: 0,
                            failed: 1,
                            elapsed_ms: 0,
                            error: Some(format!("preloaded suite missing for {}", sp.display())),
                        });
                        if !continue_on_error {
                            break;
                        }
                        continue;
                    };

                    let suite_name = suite_file.suite.name.clone();
                    match crate::suite::run_test_suite_with_base_dir(
                        &mut dev_sess,
                        &suite_file,
                        sp.parent(),
                        Some(&sp),
                        continue_on_error,
                        None,
                    )
                    .await
                    {
                        Ok(rep) => {
                            let err_msg = if rep.ok {
                                None
                            } else {
                                rep.steps
                                    .iter()
                                    .find(|st| !st.ok)
                                    .map(|st| {
                                        format!(
                                            "step {} ({}) failed: {}",
                                            st.index, st.name, st.detail
                                        )
                                    })
                                    .or_else(|| Some("suite reported failure".to_string()))
                            };
                            let ok = rep.ok;
                            dev_outcomes.push(FleetDeviceOutcome {
                                serial: serial.clone(),
                                platform,
                                suite_name: rep.name,
                                ok,
                                passed: rep.passed,
                                failed: rep.failed,
                                elapsed_ms: rep.elapsed_ms,
                                error: err_msg,
                            });
                            if !ok && !continue_on_error {
                                break;
                            }
                        }
                        Err(err) => {
                            dev_outcomes.push(FleetDeviceOutcome {
                                serial: serial.clone(),
                                platform,
                                suite_name,
                                ok: false,
                                passed: 0,
                                failed: 1,
                                elapsed_ms: s0.elapsed().as_millis() as u64,
                                error: Some(err.to_string()),
                            });
                            if !continue_on_error {
                                break;
                            }
                        }
                    }
                }

                (serial, platform, dev_outcomes)
            })
        });
    }

    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((_serial, _platform, dev_outcomes)) => outcomes.extend(dev_outcomes),
            Err(join_err) => outcomes.push(FleetDeviceOutcome {
                serial: "unknown".to_string(),
                platform: Platform::Android,
                suite_name: "fleet-worker".to_string(),
                ok: false,
                passed: 0,
                failed: 1,
                elapsed_ms: 0,
                error: Some(format!("fleet worker task failed: {join_err}")),
            }),
        }
    }

    outcomes.sort_by(|a, b| {
        a.serial
            .cmp(&b.serial)
            .then_with(|| a.suite_name.cmp(&b.suite_name))
    });

    Ok(FleetRunReport::from_outcomes(
        opts.mode.as_str(),
        started.elapsed().as_millis() as u64,
        outcomes,
    ))
}

/// Returns `true` if `serial` equals `ip` or is a Wireless ADB endpoint `ip:<port>`.
fn serial_matches_ip(serial: &str, ip: &str) -> bool {
    let s = serial.trim();
    let ip = ip.trim();
    !ip.is_empty()
        && (s == ip || s.strip_prefix(ip).is_some_and(|rest| rest.starts_with(':')))
}

/// Returns `true` if a paired Companion App record matches a user target query (device ID,
/// IP / `IP:port`, exact name, slugified name, or trailing slug segment like `"pixel-8a"`).
fn paired_record_matches_query(rec: &PairedDeviceRecord, query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return false;
    }
    if rec.device_id.eq_ignore_ascii_case(q) || serial_matches_ip(q, &rec.last_ip) {
        return true;
    }
    if rec.device_name.eq_ignore_ascii_case(q) {
        return true;
    }
    let name_slug = slugify(&rec.device_name);
    let q_slug = slugify(q);
    !q_slug.is_empty()
        && (name_slug == q_slug
            || name_slug
                .strip_suffix(&format!("-{q_slug}"))
                .is_some())
}

/// Resolves a user-supplied target (`-s <serial|alias|ip|device_id>`) against discovered
/// Android/iOS devices, preferring `Online` entries when an old rotated Wireless ADB port is
/// still listed as `Offline`.
fn find_device_by_target_or_alias<'a>(
    devices: &'a [DeviceInfo],
    target: &str,
    inventory: &DeviceInventory,
    paired: &[PairedDeviceRecord],
) -> Option<&'a DeviceInfo> {
    let q = target.trim();
    if q.is_empty() {
        return None;
    }

    // 1. Exact online serial match wins immediately.
    if let Some(exact_online) = devices
        .iter()
        .find(|d| d.serial == q && d.state == DeviceState::Online)
    {
        return Some(exact_online);
    }

    // 2. Inventory alias / name / IP / hardware serial / UDID match (prefer Online).
    if let Some(inv_dev) = inventory.find(q) {
        if let Some(online) = devices
            .iter()
            .find(|d| d.state == DeviceState::Online && inv_dev.matches_live_serial(&d.serial))
        {
            return Some(online);
        }
        if let Some(any) = devices
            .iter()
            .find(|d| inv_dev.matches_live_serial(&d.serial))
        {
            return Some(any);
        }
    }

    // 3. Paired Companion device match (`device_id`, `device_name`, slug, `last_ip`).
    if let Some(rec) = paired.iter().find(|r| paired_record_matches_query(r, q)) {
        if let Some(online) = devices
            .iter()
            .find(|d| d.state == DeviceState::Online && serial_matches_ip(&d.serial, &rec.last_ip))
        {
            return Some(online);
        }
        if let Some(any) = devices
            .iter()
            .find(|d| serial_matches_ip(&d.serial, &rec.last_ip))
        {
            return Some(any);
        }
    }

    // 4. Bare IP or rotated `ip:<old_port>` fallback to any online Wireless ADB port on that IP.
    let target_ip = q.rsplit_once(':').map(|(ip, _)| ip).unwrap_or(q);
    if target_ip.parse::<std::net::IpAddr>().is_ok() {
        if let Some(online) = devices
            .iter()
            .find(|d| d.state == DeviceState::Online && serial_matches_ip(&d.serial, target_ip))
        {
            return Some(online);
        }
    }

    // 5. Fallback to exact non-online serial so callers receive the real state error (e.g. unauthorized).
    devices.iter().find(|d| d.serial == q)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_virtual_display_spec_valid_and_bounds() {
        let full = parse_virtual_display_spec("1080x2400@420").expect("full spec");
        assert_eq!(full.width, 1080);
        assert_eq!(full.height, 2400);
        assert_eq!(full.density_dpi, 420);
        assert_eq!(full.name, "papz-vd-1080x2400");

        let default_dpi = parse_virtual_display_spec(" 720X1280 ").expect("default dpi");
        assert_eq!(default_dpi.width, 720);
        assert_eq!(default_dpi.height, 1280);
        assert_eq!(default_dpi.density_dpi, 420);

        let tablet = parse_virtual_display_spec("1600x2560@320").expect("tablet spec");
        assert_eq!(tablet.width, 1600);
        assert_eq!(tablet.height, 2560);
        assert_eq!(tablet.density_dpi, 320);

        // Out-of-bounds and malformed specs must fail cleanly.
        for bad in [
            "",
            "1080",
            "0x2400@420",
            "64x2400@420",
            "5000x2400@420",
            "1080x50@420",
            "1080x8192@420",
            "1080x2400@50",
            "1080x2400@999",
            "1080x2400@420@1",
            "abcx2400@420",
            "1080xdef@420",
            "1080x2400@dpi",
        ] {
            assert!(
                parse_virtual_display_spec(bad).is_err(),
                "expected error for invalid spec {bad:?}"
            );
        }
    }

    #[test]
    fn parse_webp_dimensions_decodes_vp8x_vp8_and_vp8l() {
        // VP8X: 720x1280 -> (719, 1279) as 24-bit LE
        let mut vp8x = vec![0u8; 30];
        vp8x[0..4].copy_from_slice(b"RIFF");
        vp8x[8..12].copy_from_slice(b"WEBP");
        vp8x[12..16].copy_from_slice(b"VP8X");
        vp8x[24..27].copy_from_slice(&719u32.to_le_bytes()[0..3]);
        vp8x[27..30].copy_from_slice(&1279u32.to_le_bytes()[0..3]);
        assert_eq!(parse_webp_dimensions(&vp8x), Some((720, 1280)));

        // VP8 lossy: 1080x2400
        let mut vp8 = vec![0u8; 30];
        vp8[0..4].copy_from_slice(b"RIFF");
        vp8[8..12].copy_from_slice(b"WEBP");
        vp8[12..16].copy_from_slice(b"VP8 ");
        vp8[23..26].copy_from_slice(&[0x9d, 0x01, 0x2a]);
        vp8[26..28].copy_from_slice(&1080u16.to_le_bytes());
        vp8[28..30].copy_from_slice(&2400u16.to_le_bytes());
        assert_eq!(parse_webp_dimensions(&vp8), Some((1080, 2400)));

        // VP8L lossless: 640x480
        let mut vp8l = vec![0u8; 25];
        vp8l[0..4].copy_from_slice(b"RIFF");
        vp8l[8..12].copy_from_slice(b"WEBP");
        vp8l[12..16].copy_from_slice(b"VP8L");
        vp8l[20] = 0x2f;
        let packed: u32 = (640 - 1) | ((480 - 1) << 14);
        vp8l[21..25].copy_from_slice(&packed.to_le_bytes());
        assert_eq!(parse_webp_dimensions(&vp8l), Some((640, 480)));

        assert_eq!(parse_webp_dimensions(b"not-webp"), None);
    }

    #[test]
    fn classify_voice_provider_and_lang_defaults_match_tier1_policy() {
        assert_eq!(normalized_voice_lang(None), "en-US");
        assert_eq!(normalized_voice_lang(Some("   ")), "en-US");
        assert_eq!(normalized_voice_lang(Some(" en-AU ")), "en-AU");

        assert_eq!(
            classify_voice_provider(None, "android-native-tts"),
            VoiceProviderRoute::Auto
        );
        assert_eq!(
            classify_voice_provider(Some("auto"), "android-native-tts"),
            VoiceProviderRoute::Auto
        );
        assert_eq!(
            classify_voice_provider(Some("AUTO"), "android-native-stt"),
            VoiceProviderRoute::Auto
        );
        assert_eq!(
            classify_voice_provider(Some("android-native"), "android-native-tts"),
            VoiceProviderRoute::AndroidNativeOnly
        );
        assert_eq!(
            classify_voice_provider(Some("android-native-tts"), "android-native-tts"),
            VoiceProviderRoute::AndroidNativeOnly
        );
        assert_eq!(
            classify_voice_provider(Some("android-native-stt"), "android-native-stt"),
            VoiceProviderRoute::AndroidNativeOnly
        );
        assert_eq!(
            classify_voice_provider(Some("espeak-ng"), "android-native-tts"),
            VoiceProviderRoute::HostExplicit("espeak-ng")
        );
        assert_eq!(
            classify_voice_provider(Some("whisper-cli"), "android-native-stt"),
            VoiceProviderRoute::HostExplicit("whisper-cli")
        );
    }

    #[test]
    fn merge_native_voice_providers_places_tier1_android_entries_first() {
        use papz_mobile_adb::NativeTtsVoice;
        let host = MobileSession::voice_providers();
        let host_len = host.len();

        let tts_cat = NativeTtsCatalog {
            engine: "com.google.android.tts".to_string(),
            voices: vec![
                NativeTtsVoice {
                    name: "en-us-x-sfg-local".to_string(),
                    locale: "en-US".to_string(),
                    quality: 400,
                    latency: 200,
                },
                NativeTtsVoice {
                    name: "en-au-x-aub-local".to_string(),
                    locale: "en-AU".to_string(),
                    quality: 400,
                    latency: 200,
                },
            ],
        };
        let stt_info = NativeSttInfo {
            engine: "com.google.android.as/OnDeviceRecognitionService".to_string(),
            installed_languages: vec!["en-US".to_string(), "en-AU".to_string()],
            supported_count: 14,
        };

        let merged = merge_native_voice_providers(Some(Ok(tts_cat)), Some(Ok(stt_info)), host);
        assert_eq!(merged.len(), host_len + 2);
        assert_eq!(merged[0].name, "android-native-tts");
        assert_eq!(merged[0].kind, "tts");
        assert!(merged[0].available);
        assert_eq!(
            merged[0].binary_path.as_deref(),
            Some("com.google.android.tts (2 offline voices)")
        );
        assert_eq!(merged[1].name, "android-native-stt");
        assert_eq!(merged[1].kind, "stt");
        assert!(merged[1].available);
        assert!(merged[1]
            .binary_path
            .as_deref()
            .unwrap_or_default()
            .contains("en-US,en-AU"));
    }

    #[tokio::test]
    async fn voice_synth_to_wav_tone_provider_works_without_device() {
        let mut sess = MobileSession::new(MobileConfig::default(), None).expect("session");
        let tmp = std::env::temp_dir().join(format!(
            "papz-voice-synth-test-{}.wav",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);

        let out = sess
            .voice_synth_to_wav(
                "Hello native voice",
                &tmp,
                Some("en-US"),
                None,
                1.0,
                1.0,
                Some("tone"),
            )
            .await
            .expect("tone synth");
        assert_eq!(out.engine, "tone");
        assert_eq!(out.sample_rate, 16_000);
        assert!(out.duration_ms >= 300);
        assert!(out.bytes > 44);
        let decoded = decode_wav(&std::fs::read(&tmp).expect("read wav")).expect("decode wav");
        assert_eq!(decoded.sample_rate, 16_000);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn parse_ios_runner_client_accepts_loopback_and_usb_and_rejects_remote_host() {
        let def = parse_ios_runner_client("127.0.0.1:8468").expect("default loopback");
        assert_eq!(
            def.transport(),
            &papz_mobile_ios::RunnerTransport::Tcp {
                host: "127.0.0.1".to_string(),
                port: 8468,
            }
        );

        let local = parse_ios_runner_client("localhost:9100").expect("localhost port");
        assert_eq!(
            local.transport(),
            &papz_mobile_ios::RunnerTransport::Tcp {
                host: "127.0.0.1".to_string(),
                port: 9100,
            }
        );

        let usb = parse_ios_runner_client("usb:7:8470").expect("usb transport");
        assert_eq!(
            usb.transport(),
            &papz_mobile_ios::RunnerTransport::Usbmux {
                device_id: 7,
                port: 8470,
            }
        );

        assert!(parse_ios_runner_client("192.168.1.50:8468").is_err());
    }

    #[test]
    fn inspect_ios_ddi_status_reports_reference_trains_and_env_var() {
        let rep = inspect_ios_ddi_status();
        assert_eq!(rep.env_var, PAPZ_IOS_DDI_DIR_ENV);
        assert_eq!(rep.reference_trains.len(), 2);
        assert_eq!(rep.reference_trains[0].reference_build, DDI_TRAIN_IOS17_18_BUILD);
        assert_eq!(rep.reference_trains[1].reference_build, DDI_TRAIN_IOS26_PLUS_BUILD);
        assert!(!rep.guidance.is_empty());
    }

    #[test]
    fn generic_runner_model_falls_back_to_lockdown_product_type_for_memory_caps() {
        assert_eq!(
            resolve_ios_product_type(Some("iPad"), Some("iPad7,6")),
            Some("iPad7,6")
        );
        assert_eq!(
            resolve_ios_product_type(Some("iPhone"), Some("iPhone15,2")),
            Some("iPhone15,2")
        );
        assert_eq!(
            resolve_ios_product_type(Some("iPad13,4"), Some("iPad7,6")),
            Some("iPad13,4")
        );
        assert_eq!(resolve_ios_product_type(Some("iPad"), None), Some("iPad"));
        assert_eq!(
            resolve_ios_product_type(None, Some("iPad7,6")),
            Some("iPad7,6")
        );

        let health = RunnerHealth {
            ok: true,
            service: "papz-ios-runner".to_string(),
            version: "0.2.1".to_string(),
            os_version: Some("17.7.12".to_string()),
            device_model: Some("iPad".to_string()),
            scale_factor: Some(2.0),
            screen_width: Some(768),
            screen_height: Some(1024),
            ..RunnerHealth::default()
        };

        let (mem_constrained, warning, caps, summary) =
            summarize_ios_runner_health_with_lockdown(&health, Some("iPad7,6"), true);
        assert!(mem_constrained);
        assert_eq!(caps.recommended_max_depth, 24);
        assert_eq!(caps.recommended_max_nodes, 350);
        assert!(
            warning
                .as_deref()
                .is_some_and(|w| w.contains("iPad7,6") && w.contains("24") && w.contains("350"))
        );
        assert!(summary.contains("max_depth=24"));
        assert!(summary.contains("max_nodes=350"));
    }

    #[test]
    fn fleet_run_mode_parses_shard_and_broadcast() {
        assert_eq!(FleetRunMode::from_str("shard").unwrap(), FleetRunMode::Shard);
        assert_eq!(
            FleetRunMode::from_str("BROADCAST").unwrap(),
            FleetRunMode::Broadcast
        );
        assert!(FleetRunMode::from_str("invalid").is_err());
    }

    #[tokio::test]
    async fn broker_managed_skips_legacy_dev_flock_and_avoids_reselect() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // 1. Start a minimal loopback mock ADB server answering `host:devices-l`.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock adb");
        let addr = listener.local_addr().expect("local addr");
        let query_count = Arc::new(AtomicUsize::new(0));
        let query_count_srv = Arc::clone(&query_count);
        let mock_srv = tokio::spawn(async move {
            let body = "mock-serial-42         device usb:1-1 model:Pixel_8a\n";
            let resp = format!("OKAY{:04x}{body}", body.len());
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let req_len = usize::from_str_radix(
                    std::str::from_utf8(&len_buf).unwrap_or("0"),
                    16,
                )
                .unwrap_or(0);
                let mut payload = vec![0u8; req_len];
                if sock.read_exact(&mut payload).await.is_err() {
                    continue;
                }
                query_count_srv.fetch_add(1, Ordering::SeqCst);
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let lock_dir = std::env::temp_dir().join(format!(
            "papz-broker-managed-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        std::fs::create_dir_all(&lock_dir).expect("mkdir lock_dir");

        let mut cfg = MobileConfig::default();
        cfg.adb.host = addr.ip().to_string();
        cfg.adb.port = addr.port();
        cfg.policy.lock_dir = lock_dir.display().to_string();

        // 2. Hold an external legacy exclusive `dev` flock simulating a parallel process.
        let external_lock =
            DeviceLease::try_acquire_scoped(&lock_dir, "mock-serial-42", "dev")
                .expect("acquire external dev lock");

        // 3. Unmanaged session (`broker_managed == false`) must still respect the legacy flock.
        // Pin preferred_serial so the test remains deterministic even when a real USB iOS device
        // is attached to the host running `cargo test`.
        let mut sess =
            MobileSession::new(cfg, Some("mock-serial-42".to_string())).expect("new session");
        assert!(!sess.is_broker_managed());
        let blocked = sess.select_device(None).await;
        assert!(
            blocked.is_err(),
            "legacy non-broker session must fail when dev flock is held"
        );

        // 4. Broker-managed session skips the legacy flock and does not re-trigger select_device.
        sess.set_broker_managed(true);
        assert!(sess.is_broker_managed());
        let info = sess
            .select_device(None)
            .await
            .expect("broker-managed select_device must bypass legacy dev flock");
        assert_eq!(info.serial, "mock-serial-42");
        assert!(sess.active_lease.is_none());
        assert_eq!(sess.active_serial.as_deref(), Some("mock-serial-42"));

        let queries_after_select = query_count.load(Ordering::SeqCst);
        let dev = sess
            .active_device(None)
            .await
            .expect("broker-managed active_device must reuse active_serial");
        assert_eq!(dev.serial(), "mock-serial-42");
        assert_eq!(
            query_count.load(Ordering::SeqCst),
            queries_after_select,
            "active_device must not re-trigger select_device when broker_managed is true"
        );

        // 5. Releasing external lock and switching back to unmanaged acquires the legacy flock,
        //    and switching back to broker-managed releases it cleanly.
        drop(external_lock);
        sess.set_broker_managed(false);
        assert!(!sess.is_broker_managed());
        let _dev_legacy = sess
            .active_device(None)
            .await
            .expect("unmanaged fallback acquires legacy dev flock");
        assert!(sess.active_lease.is_some());

        sess.set_broker_managed(true);
        assert!(sess.active_lease.is_none());
        let _reacquired =
            DeviceLease::try_acquire_scoped(&lock_dir, "mock-serial-42", "dev")
                .expect("legacy dev flock must be released when set_broker_managed(true)");

        mock_srv.abort();
        let _ = std::fs::remove_dir_all(&lock_dir);
    }

    #[tokio::test]
    async fn broker_managed_explicit_ios_serial_dispatches_to_ios_and_blocks_android_only() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // 1. Mock ADB server advertising an online Android device to mirror multi-device hosts
        //    (Android + iOS simultaneously attached, requiring `-s <ios-serial>`).
        let adb_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock adb");
        let adb_addr = adb_listener.local_addr().expect("adb local addr");
        let adb_queries = Arc::new(AtomicUsize::new(0));
        let adb_queries_srv = Arc::clone(&adb_queries);
        let mock_adb = tokio::spawn(async move {
            let body = "mock-android-1         device usb:1-2 model:Pixel_8a\n";
            let resp = format!("OKAY{:04x}{body}", body.len());
            while let Ok((mut sock, _)) = adb_listener.accept().await {
                let mut len_buf = [0u8; 4];
                if sock.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let req_len = usize::from_str_radix(
                    std::str::from_utf8(&len_buf).unwrap_or("0"),
                    16,
                )
                .unwrap_or(0);
                let mut payload = vec![0u8; req_len];
                if sock.read_exact(&mut payload).await.is_err() {
                    continue;
                }
                adb_queries_srv.fetch_add(1, Ordering::SeqCst);
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // 2. Minimal mock PapzIosRunner answering /health and /app/launch so we verify
        //    an end-to-end broker-managed command (`launch`) hits iOS, not ADB.
        let ios_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock ios");
        let ios_addr = ios_listener.local_addr().expect("ios local addr");
        let ios_hits = Arc::new(AtomicUsize::new(0));
        let ios_hits_srv = Arc::clone(&ios_hits);
        let mock_ios = tokio::spawn(async move {
            while let Ok((mut sock, _)) = ios_listener.accept().await {
                let hits = Arc::clone(&ios_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = if first_line.starts_with("GET /health") {
                        r#"{"ok":true,"service":"PapzIosRunner","version":"0.2.0","screen_width":768,"screen_height":1024,"scale_factor":2.0}"#
                    } else {
                        r#"{"ok":true}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let lock_dir = std::env::temp_dir().join(format!(
            "papz-broker-ios-select-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        std::fs::create_dir_all(&lock_dir).expect("mkdir lock_dir");
        let ios_serial = format!("ios-runner:{ios_addr}");

        // Hold an external legacy dev flock on the Android serial to prove broker-managed
        // resolution never touches legacy flocks either.
        let _external_android_lock =
            DeviceLease::try_acquire_scoped(&lock_dir, "mock-android-1", "dev")
                .expect("acquire external android dev lock");

        // 3. Mirror `main.rs`: MobileSession::new(cfg, Some(ios_serial)) followed immediately
        //    by `set_broker_managed(true)` WITHOUT an explicit prior `select_device` call.
        let mut cfg = MobileConfig::default();
        cfg.adb.host = adb_addr.ip().to_string();
        cfg.adb.port = adb_addr.port();
        cfg.policy.lock_dir = lock_dir.display().to_string();
        cfg.ios.runner_addr = Some(ios_addr.to_string());

        let mut sess = MobileSession::new(cfg, Some(ios_serial.clone())).expect("new session");
        sess.set_broker_managed(true);
        assert!(!sess.device_resolved);

        // 4. First `active_driver(None)` MUST resolve `active_ios` and return `ActiveDriver::Ios`.
        let driver = sess
            .active_driver(None)
            .await
            .expect("broker-managed explicit iOS serial must resolve to iOS driver");
        match driver {
            ActiveDriver::Ios(ios) => assert_eq!(ios.serial(), ios_serial),
            ActiveDriver::Android(dev) => panic!(
                "explicit iOS serial mistakenly routed to Android ADB: {}",
                dev.serial()
            ),
            ActiveDriver::Remote(rem) => panic!(
                "explicit iOS serial mistakenly routed to Remote driver: {}",
                rem.serial()
            ),
        }
        assert!(sess.device_resolved);
        assert!(sess.active_lease.is_none());

        // End-to-end iOS command (`launch`) must hit the mock iOS runner, not ADB.
        let launched = sess
            .launch(None, Some("com.apple.Preferences"), None, None)
            .await
            .expect("broker-managed iOS launch");
        assert!(launched.contains("com.apple.Preferences"));
        assert!(ios_hits.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            adb_queries.load(Ordering::SeqCst),
            0,
            "DirectRunner iOS target must never query ADB"
        );

        // 5. Android-only `active_device(None)` must reject the iOS target cleanly instead of
        //    falling through to `adb.device(ios_serial)`.
        let android_err = sess
            .active_device(None)
            .await
            .expect_err("active_device must fail cleanly on iOS target");
        let msg = android_err.to_string();
        assert!(
            msg.contains("Android-only") && msg.contains("iOS"),
            "unexpected active_device error for iOS target: {msg}"
        );

        // 6. Switching `set_preferred_serial` to an Android serial invalidates `active_ios` and
        //    `device_resolved`, resolving once to `ActiveDriver::Android` without re-querying.
        sess.set_preferred_serial("mock-android-1".to_string());
        assert!(!sess.device_resolved);
        assert!(sess.active_ios.is_none());

        let android_driver = sess
            .active_driver(None)
            .await
            .expect("switching preferred serial to Android resolves via ADB without legacy flock");
        match android_driver {
            ActiveDriver::Android(dev) => assert_eq!(dev.serial(), "mock-android-1"),
            ActiveDriver::Ios(ios) => {
                panic!("expected Android driver after switch, got iOS {}", ios.serial())
            }
            ActiveDriver::Remote(rem) => {
                panic!(
                    "expected Android driver after switch, got Remote {}",
                    rem.serial()
                )
            }
        }
        let queries_after_android = adb_queries.load(Ordering::SeqCst);
        assert_eq!(queries_after_android, 1);

        // Subsequent `active_device(None)` reuses the resolved Android driver with zero extra queries.
        let reused = sess
            .active_device(None)
            .await
            .expect("reused Android device");
        assert_eq!(reused.serial(), "mock-android-1");
        assert_eq!(adb_queries.load(Ordering::SeqCst), queries_after_android);

        mock_adb.abort();
        mock_ios.abort();
        let _ = std::fs::remove_dir_all(&lock_dir);
    }

    #[test]
    fn tab_state_isolation_select_remove_and_fork_for_tab() {
        let mut cfg = MobileConfig::default();
        cfg.adb.port = 5037;
        let mut sess =
            MobileSession::new(cfg, Some("dev-123".to_string())).expect("new MobileSession");

        // 1. Default tab is "main" on Display 0 (None).
        assert_eq!(sess.active_tab(), DEFAULT_TAB_NAME);
        assert_eq!(sess.active_display_id(), None);
        assert_eq!(sess.tab_names(), vec!["main".to_string()]);
        assert_eq!(sess.active_serial(), Some("dev-123"));

        // 2. Populate distinct per-tab state across "main", "alpha", and "beta".
        let make_snap = |pkg: &str, did: Option<u32>| UiSnapshot {
            platform: Platform::Android,
            package: Some(pkg.to_string()),
            screen_width: 720,
            screen_height: 1600,
            total_raw_nodes: 0,
            nodes: Vec::new(),
            display_id: did,
            scale_factor: None,
            coord_unit: None,
            blocking_dialog: None,
            keyboard_visible: false,
        };
        sess.active_tab_state_mut().last_snapshot = Some(make_snap("com.example.main", None));
        sess.active_tab_state_mut().last_event_seq = 10;

        sess.select_tab("alpha");
        sess.set_active_display(Some(7));
        sess.active_tab_state_mut().last_snapshot = Some(make_snap("com.example.alpha", Some(7)));
        sess.active_tab_state_mut().last_vd_frame_seq = 42;
        sess.active_tab_state_mut().last_event_seq = 100;

        sess.select_tab("beta");
        sess.set_active_display(Some(8));
        sess.active_tab_state_mut().last_snapshot = Some(make_snap("com.example.beta", Some(8)));
        sess.active_tab_state_mut().last_vd_frame_seq = 99;
        sess.active_tab_state_mut().last_event_seq = 200;

        assert_eq!(
            sess.tab_names(),
            vec!["alpha".to_string(), "beta".to_string(), "main".to_string()]
        );

        // 3. Switching back to "alpha" preserves its display, snapshot, vd seq, and event cursor.
        sess.select_tab("alpha");
        assert_eq!(sess.active_tab(), "alpha");
        assert_eq!(sess.active_display_id(), Some(7));
        assert_eq!(
            sess.last_snapshot().and_then(|s| s.package.as_deref()),
            Some("com.example.alpha")
        );
        assert_eq!(sess.active_tab_state().last_vd_frame_seq, 42);
        assert_eq!(sess.active_tab_state().last_event_seq, 100);

        // Switching back to "main" still sees Display 0 and its snapshot.
        sess.select_tab("main");
        assert_eq!(sess.active_display_id(), None);
        assert_eq!(
            sess.last_snapshot().and_then(|s| s.package.as_deref()),
            Some("com.example.main")
        );
        assert_eq!(sess.active_tab_state().last_event_seq, 10);

        // 4. `fork_for_tab` creates a broker-managed isolated session sharing serial/config/adb.
        let forked = sess.fork_for_tab(Some(9)).expect("fork_for_tab");
        assert!(forked.is_broker_managed());
        assert_eq!(forked.active_display_id(), Some(9));
        assert_eq!(forked.active_serial(), Some("dev-123"));
        assert!(forked.last_snapshot().is_none());
        assert!(forked.active_lease.is_none());

        // `fork_named_tab` inherits cached snapshot when display_id matches.
        let mut forked_alpha = sess
            .fork_named_tab("alpha", Some(7))
            .expect("fork_named_tab alpha");
        assert!(forked_alpha.is_broker_managed());
        assert_eq!(forked_alpha.active_tab(), "alpha");
        assert_eq!(forked_alpha.active_display_id(), Some(7));
        assert_eq!(
            forked_alpha
                .last_snapshot()
                .and_then(|s| s.package.as_deref()),
            Some("com.example.alpha")
        );
        forked_alpha.active_tab_state_mut().last_event_seq = 105;
        sess.merge_tab_state("alpha", forked_alpha.active_tab_state().clone());
        assert_eq!(sess.tab_state("alpha").unwrap().last_event_seq, 105);

        // 5. Removing active non-main tab falls back to "main"; removing "main" is a no-op.
        sess.select_tab("beta");
        let removed = sess.remove_tab("beta").expect("remove beta");
        assert_eq!(removed.active_display_id, Some(8));
        assert_eq!(sess.active_tab(), DEFAULT_TAB_NAME);
        assert!(sess.remove_tab("main").is_none());
        assert_eq!(
            sess.tab_names(),
            vec!["alpha".to_string(), "main".to_string()]
        );
    }

    #[tokio::test]
    async fn mobile_session_drives_mock_ipad_6th_gen_17_7_11_end_to_end() {
        use std::io::Cursor;
        use std::sync::Mutex as StdMutex;
        use tokio::net::TcpListener;

        // 1. Synthesize a 384x512 px PNG (192x256 pt @ 2.0x Retina scale — same 2.0x math as iPad 6th gen).
        let img = image::RgbaImage::from_pixel(384, 512, image::Rgba([24, 24, 27, 255]));
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), image::ImageFormat::Png)
            .expect("encode mock iPad PNG");
        let png_bytes = Arc::new(png_bytes);

        let recorded_calls: Arc<StdMutex<Vec<(String, String)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let clipboard_state: Arc<StdMutex<String>> =
            Arc::new(StdMutex::new("initial-clip".to_string()));
        let active_bundle: Arc<StdMutex<String>> =
            Arc::new(StdMutex::new("com.apple.mobilesafari".to_string()));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock PapzIosRunner");
        let addr = listener.local_addr().expect("local_addr");

        let calls_srv = Arc::clone(&recorded_calls);
        let clip_srv = Arc::clone(&clipboard_state);
        let bundle_srv = Arc::clone(&active_bundle);
        let png_srv = Arc::clone(&png_bytes);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let calls = Arc::clone(&calls_srv);
                let clip = Arc::clone(&clip_srv);
                let bundle = Arc::clone(&bundle_srv);
                let png = Arc::clone(&png_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = vec![0u8; 4096];
                    let header_end;
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos;
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let req_line = head.lines().next().unwrap_or("");
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    let content_len: usize = head
                        .lines()
                        .skip(1)
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + 4 + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = &buf[header_end + 4..buf.len().min(header_end + 4 + content_len)];
                    let body_str = String::from_utf8_lossy(body).to_string();
                    calls
                        .lock()
                        .unwrap()
                        .push((format!("{method} {target}"), body_str.clone()));

                    let path = target.split('?').next().unwrap_or(&target);
                    let (content_type, resp_body): (&str, Vec<u8>) = match (method.as_str(), path) {
                        ("GET", "/health") => {
                            let cur_bundle = bundle.lock().unwrap().clone();
                            (
                                "application/json",
                                serde_json::json!({
                                    "ok": true,
                                    "service": "papz-ios-runner",
                                    "version": "0.2.0",
                                    "bundle_id": cur_bundle,
                                    "os_version": "17.7.11",
                                    "device_model": "iPad7,5",
                                    "orientation": "portrait",
                                    "screen_width": 192,
                                    "screen_height": 256,
                                    "scale_factor": 2.0
                                })
                                .to_string()
                                .into_bytes(),
                            )
                        }
                        ("GET", "/snapshot") => {
                            let cur_bundle = bundle.lock().unwrap().clone();
                            (
                                "application/json",
                                serde_json::json!({
                                    "bundle_id": cur_bundle,
                                    "screen_width": 192,
                                    "screen_height": 256,
                                    "scale_factor": 2.0,
                                    "root": {
                                        "element_type": "XCUIElementTypeApplication",
                                        "frame": { "x": 0, "y": 0, "width": 192, "height": 256 },
                                        "children": [
                                            {
                                                "element_type": "XCUIElementTypeButton",
                                                "identifier": "go_btn",
                                                "label": "Go",
                                                "enabled": true,
                                                "hittable": true,
                                                "frame": { "x": 20, "y": 40, "width": 80, "height": 30 },
                                                "children": []
                                            },
                                            {
                                                "element_type": "XCUIElementTypeTextField",
                                                "identifier": "url_bar",
                                                "label": "Address",
                                                "enabled": true,
                                                "hittable": true,
                                                "frame": { "x": 10, "y": 10, "width": 170, "height": 24 },
                                                "children": []
                                            }
                                        ]
                                    }
                                })
                                .to_string()
                                .into_bytes(),
                            )
                        }
                        ("GET", "/screenshot") => ("image/png", (*png).clone()),
                        ("GET", "/clipboard") => {
                            let cur = clip.lock().unwrap().clone();
                            (
                                "application/json",
                                serde_json::json!({ "text": cur }).to_string().into_bytes(),
                            )
                        }
                        ("POST", "/clipboard") => {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body_str) {
                                if let Some(t) = v.get("text").and_then(|x| x.as_str()) {
                                    *clip.lock().unwrap() = t.to_string();
                                }
                            }
                            ("application/json", b"{\"ok\":true}".to_vec())
                        }
                        ("POST", "/app/launch") => {
                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body_str) {
                                if let Some(b) = v.get("bundle_id").and_then(|x| x.as_str()) {
                                    *bundle.lock().unwrap() = b.to_string();
                                }
                            }
                            ("application/json", b"{\"ok\":true}".to_vec())
                        }
                        _ => ("application/json", b"{\"ok\":true}".to_vec()),
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                    let _ = sock.flush().await;
                });
            }
        });

        // 2. Drive MobileSession against the mock iPad via `--ios-runner` config.
        let mut cfg = MobileConfig::default();
        cfg.ios.runner_addr = Some(addr.to_string());
        let mut sess = MobileSession::new(cfg, None).expect("session");
        sess.set_broker_managed(true);

        let details = sess.probe_details(None).await.expect("probe_details");
        assert_eq!(details.info.platform, Platform::Ios);
        assert_eq!(details.os_version.as_deref(), Some("17.7.11"));
        assert_eq!(details.info.model.as_deref(), Some("iPad7,5"));
        assert_eq!(details.screen_width, Some(192));
        assert_eq!(details.screen_height, Some(256));
        assert_eq!(details.density_dpi, Some(320)); // 2.0x * 160

        let (snap, formatted) = sess
            .snapshot(None, false, false, None)
            .await
            .expect("iOS snapshot");
        assert_eq!(snap.platform, Platform::Ios);
        assert_eq!(snap.coord_unit, Some(CoordUnit::LogicalPt));
        assert_eq!(snap.scale_factor, Some(2.0));
        assert!(formatted.contains("Go"));
        assert_eq!(snap.nodes.len(), 2);

        // Tap by ref `e1` -> center of [20, 40, 100, 70] pt == (60, 55) pt.
        let (tx, ty) = sess
            .tap(None, Some("e1"), None, None)
            .await
            .expect("iOS tap e1");
        assert_eq!((tx, ty), (60, 55));

        sess.double_tap(None, Some("e1"), None, None)
            .await
            .expect("iOS double_tap");
        sess.drag(None, Some("e1"), Some("e2"), None, 300)
            .await
            .expect("iOS drag");
        sess.pinch(None, Some("e1"), None, 100, 200, 250)
            .await
            .expect("iOS pinch");
        sess.swipe(None, Some(SwipeDirection::Up), None, 250)
            .await
            .expect("iOS swipe");
        sess.type_text_ex(None, Some("e2"), None, "https://example.com", true, true)
            .await
            .expect("iOS type_text_ex");
        sess.hide_keyboard(None).await.expect("iOS hide_keyboard");
        sess.press_key(None, "home").await.expect("iOS home key");

        sess.clipboard_set(None, "ipad-6th-gen")
            .await
            .expect("iOS clipboard_set");
        let clip_val = sess.clipboard_get(None).await.expect("iOS clipboard_get");
        assert_eq!(clip_val, "ipad-6th-gen");

        sess.set_orientation(None, "landscape")
            .await
            .expect("iOS orientation");
        sess.launch(None, Some("com.apple.Preferences"), None, None)
            .await
            .expect("iOS launch");
        sess.stop_app(None, "com.apple.Preferences")
            .await
            .expect("iOS stop_app");

        // Ref crop MUST scale logical pt [20, 40, 100, 70] by 2.0x -> [40, 80, 200, 140] px (160x60 px)!
        let (cropped, hint) = sess
            .screenshot_cropped(None, Some("e1"), None, Some("png"), None, Some(0), false, None)
            .await
            .expect("iOS ref crop");
        assert_eq!(cropped.width, 160);
        assert_eq!(cropped.height, 60);
        assert_eq!(
            (hint.crop_x, hint.crop_y, hint.out_width, hint.out_height),
            (40, 80, 160, 60)
        );

        // Set-of-Mark annotate renders boxes at 2.0x Retina physical pixels while preserving
        // tap-ready logical-point `(x, y)` centers (`e1` [20,40..100,70] -> (60, 55) pt).
        let (_, annotated) = sess
            .annotate(None, Some("png"), None, Some(0), 10, None)
            .await
            .expect("iOS annotate");
        assert_eq!(annotated.marks.len(), 2);
        assert_eq!(annotated.coord_unit, CoordUnit::LogicalPt);
        assert!((annotated.scale_factor - 2.0).abs() < 0.01);
        assert_eq!(
            (annotated.marks[0].center_x, annotated.marks[0].center_y),
            (60, 55)
        );

        // Audit on 2.0x Retina iOS reports true 320 DPI while checking 44pt HIG targets cleanly.
        let audit_report = sess
            .audit_with_options(None, AuditOptions::default())
            .await
            .expect("iOS audit");
        assert_eq!(audit_report.density_dpi, 320);
        // `e1` is 80x30 pt (< 32pt critical Apple HIG minimum), so it MUST trigger tap-target-too-small.
        assert!(
            audit_report
                .findings
                .iter()
                .any(|f| f.ref_id == "e1" && f.rule == "tap-target-too-small"),
            "expected HIG tap-target-too-small finding on 80x30pt button, got {:?}",
            audit_report.findings
        );

        // Watch metadata resolves logical dimensions (192x256) and Platform::Ios DeviceInfo.
        let active = sess.active_driver(None).await.expect("active_driver");
        let ActiveDriver::Ios(ios_dev) = active else {
            panic!("expected ActiveDriver::Ios");
        };
        let (watch_w, watch_h, watch_info) = sess.resolve_ios_watch_metadata(&ios_dev).await;
        assert_eq!((watch_w, watch_h), (192, 256));
        assert_eq!(
            watch_info.as_ref().map(|i| i.platform),
            Some(Platform::Ios)
        );

        // Read-only policy must block mutating actions on iOS just like Android.
        sess.policy.read_only = true;
        assert!(sess.tap(None, Some("e1"), None, None).await.is_err());

        // Verify mock runner received expected endpoints.
        let seen = recorded_calls.lock().unwrap();
        assert!(seen.iter().any(|(req, _)| req.starts_with("GET /snapshot?")));
        assert!(seen.iter().any(|(req, _)| req == "POST /tap"));
        assert!(seen.iter().any(|(req, _)| req == "POST /double_tap"));
        assert!(seen.iter().any(|(req, _)| req == "POST /drag"));
        assert!(seen.iter().any(|(req, _)| req == "POST /pinch"));
        assert!(seen.iter().any(|(req, _)| req == "POST /hide_keyboard"));
        assert!(seen.iter().any(|(req, _)| req == "POST /app/launch"));
        assert!(seen.iter().any(|(req, _)| req == "POST /app/terminate"));

        server_task.abort();
    }

    #[test]
    fn empty_devices_hint_covers_adb_usbmuxd_runner_and_simulator() {
        let hint = empty_devices_hint();
        assert!(hint.contains("USB Debugging"));
        assert!(hint.contains("PAPZ_USBMUXD_ADDR=127.0.0.1:27015"));
        assert!(hint.contains("USBMUXD_SOCKET_ADDRESS"));
        assert!(hint.contains("--ios-runner"));
        assert!(hint.contains("xcrun simctl boot"));
    }

    #[test]
    fn resolve_usbmuxd_endpoint_parses_config_unix_and_tcp_specs() {
        let (ep_tcp, label_tcp, src_tcp) = resolve_usbmuxd_endpoint(Some("127.0.0.1:27015"));
        assert_eq!(ep_tcp, UsbmuxEndpoint::Tcp("127.0.0.1:27015".to_string()));
        assert_eq!(label_tcp, "127.0.0.1:27015");
        assert_eq!(src_tcp, "config");

        let (ep_unix, label_unix, src_unix) =
            resolve_usbmuxd_endpoint(Some("UNIX:/tmp/usbmuxd-test.sock"));
        assert_eq!(
            ep_unix,
            UsbmuxEndpoint::Unix(PathBuf::from("/tmp/usbmuxd-test.sock"))
        );
        assert_eq!(label_unix, "/tmp/usbmuxd-test.sock");
        assert_eq!(src_unix, "config");
    }

    #[tokio::test]
    async fn diagnose_ios_reports_all_four_layers_and_ipad7_5_memory_warning() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ios doctor runner");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = serde_json::json!({
                    "ok": true,
                    "service": "papz-ios-runner",
                    "version": "0.2.0",
                    "bundle_id": "com.apple.mobilesafari",
                    "os_version": "17.7.11",
                    "device_model": "iPad7,5",
                    "orientation": "portrait",
                    "screen_width": 768,
                    "screen_height": 1024,
                    "scale_factor": 2.0,
                    "capabilities": ["snapshot", "tap", "type", "screenshot"]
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
        cfg.ios.usbmuxd_addr = Some("127.0.0.1:1".to_string()); // closed port -> deterministic Layer 1 failure
        cfg.ios.runner_addr = Some(addr.to_string());
        let sess = MobileSession::new(cfg, None).expect("session");

        let report = sess.diagnose_ios().await;
        assert_eq!(report.layer1_usbmuxd.endpoint, "127.0.0.1:1");
        assert_eq!(report.layer1_usbmuxd.source, "config");
        assert!(!report.layer1_usbmuxd.reachable);
        assert!(report.layer1_usbmuxd.hint.is_some());

        assert_eq!(report.layer3_runner_transport.transport_kind, "direct_tcp");
        assert_eq!(
            report.layer3_runner_transport.selected_target.as_deref(),
            Some(addr.to_string().as_str())
        );

        assert!(report.layer4_runner_health.probed);
        assert!(report.layer4_runner_health.reachable);
        assert!(report.layer4_runner_health.ok);
        assert_eq!(
            report.layer4_runner_health.os_version.as_deref(),
            Some("17.7.11")
        );
        assert_eq!(
            report.layer4_runner_health.product_type.as_deref(),
            Some("iPad7,5")
        );
        assert_eq!(report.layer4_runner_health.scale_factor, Some(2.0));
        assert!(report.layer4_runner_health.memory_constrained);
        let warn = report
            .layer4_runner_health
            .memory_warning
            .as_deref()
            .expect("iPad7,5 memory warning");
        assert!(warn.contains("iPad7,5"));
        assert!(warn.contains("24"));
        assert!(warn.contains("350"));
        let summary = report
            .layer4_runner_health
            .capability_summary
            .as_deref()
            .expect("capability summary");
        assert!(summary.contains("train=ios17_18"));
        assert!(summary.contains("scale=2.0x"));
        assert!(summary.contains("runner_caps=snapshot,tap,type,screenshot"));

        server.abort();
    }

    fn temp_ios_cache_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "papz-ios-runner-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp ios cache dir");
        dir
    }

    #[test]
    fn ios_runner_state_atomic_write_read_permissions_and_stale_pid_cleanup() {
        let dir = temp_ios_cache_dir("state");

        // Sanitizer must prevent path traversal in UDID filenames.
        let safe_name = sanitize_ios_udid_for_filename("../bad/udid:123");
        assert!(!safe_name.contains('/'));
        assert!(!safe_name.contains(".."));

        let state = IosRunnerState {
            pid: std::process::id(),
            udid: "00008130-TESTUDID01".to_string(),
            bundle_id: "com.example.runner.xctrunner".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8468,
            started_at_unix: 1_700_000_000,
            device_port: Some(8468),
            device_id: Some(7),
        };

        let written_path = write_ios_runner_state_in(&dir, &state).expect("write runner state");
        assert_eq!(
            written_path.file_name().and_then(|s| s.to_str()),
            Some("ios-runner-00008130-TESTUDID01.json")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&written_path)
                .expect("stat state")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "state file must be 0600");
        }

        let loaded = read_ios_runner_state_in(&dir, &state.udid).expect("read state");
        assert_eq!(loaded, state);
        assert_eq!(
            read_live_ios_runner_state_in(&dir, &state.udid),
            Some(state.clone())
        );

        // RAII guard deletes the state file on drop when PID still matches.
        {
            let (_guard, gpath) = IosRunnerStateGuard::write_in(dir.clone(), &state).expect("guard");
            assert!(gpath.exists());
        }
        assert!(read_ios_runner_state_in(&dir, &state.udid).is_none());

        // RAII guard does NOT delete if a newer PID overwrote the state file.
        {
            let (_guard, _gpath) =
                IosRunnerStateGuard::write_in(dir.clone(), &state).expect("guard 2");
            let mut newer = state.clone();
            newer.pid = std::process::id().saturating_add(1);
            write_ios_runner_state_in(&dir, &newer).expect("overwrite newer pid");
        }
        assert!(read_ios_runner_state_in(&dir, &state.udid).is_some());

        // Stale dead PID must be detected and pruned by read_live_ios_runner_state_in.
        let dead_pid = {
            #[cfg(unix)]
            {
                let mut child = std::process::Command::new("true")
                    .spawn()
                    .expect("spawn short-lived true process");
                let pid = child.id();
                let _ = child.wait();
                pid
            }
            #[cfg(not(unix))]
            {
                0u32
            }
        };
        let stale = IosRunnerState {
            pid: dead_pid,
            udid: "00008130-STALEUDID".to_string(),
            bundle_id: "com.example.runner.xctrunner".to_string(),
            host: "127.0.0.1".to_string(),
            port: 8469,
            started_at_unix: 1_700_000_001,
            device_port: Some(8468),
            device_id: Some(8),
        };
        let stale_path = write_ios_runner_state_in(&dir, &stale).expect("write stale");
        assert!(stale_path.exists());
        assert!(
            read_live_ios_runner_state_in(&dir, &stale.udid).is_none(),
            "dead PID must not be reported live"
        );
        assert!(
            !stale_path.exists(),
            "stale runner state file must be cleaned up automatically"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ios_managed_runner_status_and_stop_helpers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = temp_ios_cache_dir("status-stop");

        // 1. Spin up mock /health HTTP server for the live runner entry.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock runner health");
        let addr = listener.local_addr().expect("local addr");
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let body = serde_json::json!({
                        "ok": true,
                        "service": "papz-ios-runner",
                        "version": "0.2.1",
                        "bundle_id": "com.example.app",
                        "os_version": "18.1",
                        "device_model": "iPhone15,2",
                        "scale_factor": 3.0
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let live_state = IosRunnerState {
            pid: std::process::id(),
            udid: "UDID-LIVE-1".to_string(),
            bundle_id: "com.example.runner.xctrunner".to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            started_at_unix: 1_700_000_010,
            device_port: Some(8468),
            device_id: Some(1),
        };
        write_ios_runner_state_in(&dir, &live_state).expect("write live state");

        let stale_state = IosRunnerState {
            pid: 0,
            udid: "UDID-STALE-2".to_string(),
            bundle_id: "com.example.stale.xctrunner".to_string(),
            host: "127.0.0.1".to_string(),
            port: 1,
            started_at_unix: 1_700_000_011,
            device_port: Some(8468),
            device_id: Some(2),
        };
        write_ios_runner_state_in(&dir, &stale_state).expect("write stale state");

        // 2. Inspect both entries via inspect_managed_ios_runners_in.
        let statuses = inspect_managed_ios_runners_in(&dir, None).await;
        assert_eq!(statuses.len(), 2);
        let live_st = statuses
            .iter()
            .find(|s| s.udid == "UDID-LIVE-1")
            .expect("live entry");
        assert!(live_st.alive);
        assert!(live_st.health_reachable);
        assert!(live_st.health_ok);
        assert_eq!(live_st.port, addr.port());
        assert_eq!(live_st.bundle_id, "com.example.runner.xctrunner");

        let stale_st = statuses
            .iter()
            .find(|s| s.udid == "UDID-STALE-2")
            .expect("stale entry");
        assert!(!stale_st.alive);
        assert!(!stale_st.health_ok);

        // 3. Multiple runners without --udid or --all must ask caller to disambiguate.
        assert!(stop_managed_ios_runners_in(&dir, None, false).is_err());

        // 4. Stopping the stale entry removes its state file cleanly.
        let stale_stop =
            stop_managed_ios_runners_in(&dir, Some("UDID-STALE-2"), false).expect("stop stale");
        assert_eq!(stale_stop.len(), 1);
        assert!(!stale_stop[0].was_alive);
        assert!(!stale_stop[0].terminated);
        assert!(stale_stop[0].state_removed);
        assert!(read_ios_runner_state_in(&dir, "UDID-STALE-2").is_none());

        // 5. Stopping an actually running child process terminates it via SIGTERM & removes state.
        #[cfg(unix)]
        {
            let mut child = std::process::Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("spawn sleep child");
            let child_pid = child.id();
            let child_state = IosRunnerState {
                pid: child_pid,
                udid: "UDID-CHILD-3".to_string(),
                bundle_id: "com.example.child.xctrunner".to_string(),
                host: "127.0.0.1".to_string(),
                port: 8470,
                started_at_unix: 1_700_000_012,
                device_port: Some(8468),
                device_id: Some(3),
            };
            write_ios_runner_state_in(&dir, &child_state).expect("write child state");
            let child_stop = stop_managed_ios_runners_in(&dir, Some("UDID-CHILD-3"), false)
                .expect("stop live child");
            let _ = child.wait();
            assert_eq!(child_stop.len(), 1);
            assert!(child_stop[0].was_alive);
            assert!(child_stop[0].terminated);
            assert!(child_stop[0].state_removed);
            assert!(!is_process_alive(child_pid));
            assert!(read_ios_runner_state_in(&dir, "UDID-CHILD-3").is_none());
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_start_candidate_gate_and_provisioning_profile_doctor_check() {
        let mut sess = MobileSession::new(MobileConfig::default(), None).expect("session");
        let direct = IosDevice::direct_runner("ios-runner:127.0.0.1:8468", "127.0.0.1", 8468);
        let sim = IosDevice::simulator("SIM-UDID-1");
        let usb = IosDevice::physical_usb("USB-UDID-1", 4);

        assert_eq!(sess.auto_start_candidate_udid(&direct), None);
        assert_eq!(sess.auto_start_candidate_udid(&sim), None);

        sess.set_ios_auto_start_runner(false);
        assert_eq!(sess.auto_start_candidate_udid(&usb), None);

        sess.set_ios_auto_start_runner(true);
        if host_stack_enabled() && ios_auto_start_env_enabled() {
            assert_eq!(
                sess.auto_start_candidate_udid(&usb).as_deref(),
                Some("USB-UDID-1")
            );
            // Once marked attempted, the loop guard prevents a second spawn.
            sess.ios_auto_start_attempted.insert("USB-UDID-1".to_string());
            assert_eq!(sess.auto_start_candidate_udid(&usb), None);
        } else {
            assert_eq!(sess.auto_start_candidate_udid(&usb), None);
        }

        // Provisioning profile doctor check: fresh, expiring-soon (<=2d), expired, corrupt, empty, missing.
        let dir = temp_ios_cache_dir("profile");
        let make_cms_profile = |created: &str, expires: &str| -> Vec<u8> {
            let mut bytes = vec![0x30, 0x82, 0x01, 0x00]; // mock CMS DER prefix
            bytes.extend_from_slice(
                format!(
                    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>AppIDName</key><string>PapzIosRunner</string>
  <key>CreationDate</key><date>{created}</date>
  <key>ExpirationDate</key><date>{expires}</date>
  <key>TeamIdentifier</key><array><string>ABC1234DEF</string></array>
  <key>TeamName</key><string>Example Personal Team</string>
</dict>
</plist>"#
                )
                .as_bytes(),
            );
            bytes.extend_from_slice(&[0x31, 0x00]); // mock CMS trailer
            bytes
        };

        let valid_path = dir.join("dev.mobileprovision");
        let cms_bytes = make_cms_profile("2026-04-10T12:00:00Z", "2026-04-17T12:00:00Z");
        std::fs::write(&valid_path, &cms_bytes).expect("write profile");
        // 2026-04-11T12:00:00Z -> 6 days remaining (healthy, no warning).
        let fresh_ts = 1_775_908_800i64;
        let ok_status = inspect_ios_provisioning_profile_at(Some(&valid_path), Some(fresh_ts))
            .expect("valid profile status");
        assert!(ok_status.exists);
        assert!(ok_status.readable);
        assert_eq!(ok_status.size_bytes, Some(cms_bytes.len() as u64));
        assert_eq!(ok_status.team_identifier.as_deref(), Some("ABC1234DEF"));
        assert_eq!(ok_status.app_id_name.as_deref(), Some("PapzIosRunner"));
        assert_eq!(ok_status.days_remaining, Some(6));
        assert_eq!(ok_status.is_expiring_soon, Some(false));
        assert_eq!(ok_status.is_expired, Some(false));
        assert!(ok_status.warning.is_none());

        // 2026-04-15T12:00:00Z -> 2 days remaining (<=2 days triggers actionable warning).
        let soon_ts = 1_776_254_400i64;
        let soon_status = inspect_ios_provisioning_profile_at(Some(&valid_path), Some(soon_ts))
            .expect("expiring-soon status");
        assert_eq!(soon_status.days_remaining, Some(2));
        assert_eq!(soon_status.is_expiring_soon, Some(true));
        assert_eq!(soon_status.is_expired, Some(false));
        assert!(soon_status
            .warning
            .as_deref()
            .unwrap_or("")
            .contains("expires in 2 day(s)"));

        // 2026-04-18T12:00:00Z -> 1 day overdue (expired warning).
        let expired_ts = 1_776_513_600i64;
        let expired_status =
            inspect_ios_provisioning_profile_at(Some(&valid_path), Some(expired_ts))
                .expect("expired status");
        assert_eq!(expired_status.days_remaining, Some(-1));
        assert_eq!(expired_status.is_expiring_soon, Some(false));
        assert_eq!(expired_status.is_expired, Some(true));
        assert!(expired_status
            .warning
            .as_deref()
            .unwrap_or("")
            .contains("EXPIRED"));

        let corrupt_path = dir.join("corrupt.mobileprovision");
        std::fs::write(&corrupt_path, b"not-a-valid-cms-plist").expect("write corrupt");
        let corrupt_status =
            inspect_ios_provisioning_profile(Some(&corrupt_path)).expect("corrupt status");
        assert!(corrupt_status.exists);
        assert!(corrupt_status.readable);
        assert!(corrupt_status.days_remaining.is_none());
        assert!(corrupt_status
            .warning
            .as_deref()
            .unwrap_or("")
            .contains("could not be parsed"));

        let empty_path = dir.join("empty.mobileprovision");
        std::fs::write(&empty_path, b"").expect("write empty profile");
        let empty_status =
            inspect_ios_provisioning_profile(Some(&empty_path)).expect("empty profile status");
        assert!(empty_status.exists);
        assert!(empty_status.warning.as_deref().unwrap_or("").contains("empty"));

        let missing_path = dir.join("missing.mobileprovision");
        let missing_status =
            inspect_ios_provisioning_profile(Some(&missing_path)).expect("missing profile status");
        assert!(!missing_status.exists);
        assert!(!missing_status.readable);
        assert!(missing_status
            .warning
            .as_deref()
            .unwrap_or("")
            .contains("missing"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn qa_matrix_runs_cleanly_on_mock_ios_without_touching_adb() {
        use std::io::Cursor;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // 1. Mock ADB listener that MUST receive zero connections during the entire iOS QA matrix.
        let adb_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock adb");
        let adb_addr = adb_listener.local_addr().expect("adb addr");
        let adb_hits = Arc::new(AtomicUsize::new(0));
        let adb_hits_srv = Arc::clone(&adb_hits);
        let mock_adb = tokio::spawn(async move {
            while let Ok((mut sock, _)) = adb_listener.accept().await {
                adb_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 64];
                let _ = sock.read(&mut buf).await;
            }
        });

        // 2. Synthesize a 384x512 px Retina PNG (192x256 pt @ 2.0x scale).
        let img = image::RgbaImage::from_pixel(384, 512, image::Rgba([24, 24, 27, 255]));
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), image::ImageFormat::Png)
            .expect("encode mock iOS PNG");
        let png_bytes = Arc::new(png_bytes);

        let ios_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock ios runner");
        let ios_addr = ios_listener.local_addr().expect("ios addr");
        let ios_hits = Arc::new(AtomicUsize::new(0));
        let ios_hits_srv = Arc::clone(&ios_hits);
        let png_srv = Arc::clone(&png_bytes);

        let mock_ios = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = ios_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&ios_hits_srv);
                let png = Arc::clone(&png_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let target = parts.next().unwrap_or("/");
                    let path = target.split('?').next().unwrap_or(target);
                    hits.fetch_add(1, Ordering::SeqCst);

                    let (content_type, resp_body): (&str, Vec<u8>) = match (method, path) {
                        ("GET", "/health") => (
                            "application/json",
                            serde_json::json!({
                                "ok": true,
                                "service": "papz-ios-runner",
                                "version": "0.2.0",
                                "bundle_id": "com.example.iosapp",
                                "os_version": "17.7.11",
                                "device_model": "iPad7,5",
                                "orientation": "portrait",
                                "screen_width": 192,
                                "screen_height": 256,
                                "scale_factor": 2.0
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        ("GET", "/snapshot") => (
                            "application/json",
                            serde_json::json!({
                                "bundle_id": "com.example.iosapp",
                                "screen_width": 192,
                                "screen_height": 256,
                                "scale_factor": 2.0,
                                "root": {
                                    "element_type": "XCUIElementTypeApplication",
                                    "frame": { "x": 0, "y": 0, "width": 192, "height": 256 },
                                    "children": [
                                        {
                                            "element_type": "XCUIElementTypeButton",
                                            "identifier": "tiny_btn",
                                            "label": "Tiny",
                                            "enabled": true,
                                            "hittable": true,
                                            "frame": { "x": 20, "y": 40, "width": 80, "height": 28 },
                                            "children": []
                                        }
                                    ]
                                }
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        ("GET", "/screenshot") => ("image/png", (*png).clone()),
                        ("GET", "/telemetry") => (
                            "application/json",
                            serde_json::json!({
                                "package": "com.example.iosapp",
                                "janky_frame_pct": 1.2,
                                "total_pss_kb": 65536,
                                "recent_crashes": 0
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        _ => ("application/json", b"{\"ok\":true}".to_vec()),
                    };

                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                    let _ = sock.flush().await;
                });
            }
        });

        let out_dir = std::env::temp_dir().join(format!(
            "papz-ios-qa-matrix-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        let mut cfg = MobileConfig::default();
        cfg.adb.host = adb_addr.ip().to_string();
        cfg.adb.port = adb_addr.port();
        cfg.ios.runner_addr = Some(ios_addr.to_string());
        cfg.capture.settle_quiet_ms = 20;
        cfg.capture.settle_timeout_ms = 100;

        let mut sess = MobileSession::new(cfg, None).expect("new session");
        sess.set_broker_managed(true);

        // 3. Read-only policy must block qa_matrix cleanly on iOS without calling ADB.
        sess.policy.read_only = true;
        assert!(sess
            .qa_matrix(None, &out_dir, &[1.0, 1.3], None, false, false, &[])
            .await
            .is_err());
        sess.policy.read_only = false;

        // 4. Full iOS qa_matrix run with non-1.0 font scales (must deduplicate to 1.00x with notes).
        let report = sess
            .qa_matrix(None, &out_dir, &[1.0, 1.3], None, false, false, &[])
            .await
            .expect("iOS qa_matrix must succeed cleanly");

        // Light + Dark cells captured at deduplicated 1.00x font scale.
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].theme, "light");
        assert_eq!(report.entries[1].theme, "dark");
        for entry in &report.entries {
            assert!((entry.font_scale - 1.0).abs() < 0.01);
            assert!(entry.screenshot_path.exists());
            // 80x28pt button violates Apple HIG minimum target size -> audit flags error.
            assert!(
                entry.errors >= 1,
                "expected Apple HIG tap-target audit error on 80x28pt button, got {entry:?}"
            );
            let cell_note = entry
                .note
                .as_deref()
                .expect("expected non-fatal note on DirectRunner cell");
            assert!(cell_note.contains("unsupported"));
            assert!(cell_note.contains("Dynamic Type"));
        }

        // Report-level non-fatal notes explain both theme toggle and font-scale deduplication.
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("Dynamic Type") && n.contains("1.30x")),
            "expected Dynamic Type note in {:?}",
            report.notes
        );
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("light/dark theme toggle unsupported")),
            "expected theme toggle note in {:?}",
            report.notes
        );

        let sheet_path = report
            .contact_sheet_path
            .as_deref()
            .expect("contact sheet PNG must be generated");
        assert!(sheet_path.exists());

        let html_path = report
            .html_report_path
            .as_deref()
            .expect("HTML QA report must be generated");
        assert!(html_path.exists());
        let html = std::fs::read_to_string(html_path).expect("read qa_report.html");
        assert!(html.contains("iPad7,5"));
        assert!(html.contains("17.7.11"));
        assert!(html.contains("com.example.iosapp"));

        assert!(ios_hits.load(Ordering::SeqCst) >= 4);
        assert_eq!(
            adb_hits.load(Ordering::SeqCst),
            0,
            "iOS qa_matrix must never touch ADB"
        );

        mock_adb.abort();
        mock_ios.abort();
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    fn build_test_mobileprovision_blob(creation: &str, expiration: &str) -> Vec<u8> {
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>AppIDName</key>
  <string>Papz Runner Test</string>
  <key>TeamIdentifier</key>
  <array><string>TEAM987654</string></array>
  <key>TeamName</key>
  <string>Example QA Team</string>
  <key>CreationDate</key>
  <date>{creation}</date>
  <key>ExpirationDate</key>
  <date>{expiration}</date>
</dict>
</plist>"#
        );
        let mut blob = vec![0x30, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2a, 0x86];
        blob.extend_from_slice(xml.as_bytes());
        blob.extend_from_slice(&[0x31, 0x82, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef]);
        blob
    }

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut archive = Vec::new();
        let mut cd: Vec<(Vec<u8>, u32, u32)> = Vec::new();
        for &(name, data) in entries {
            let local_offset = archive.len() as u32;
            let nb = name.as_bytes();
            let len = data.len() as u32;
            archive.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes()); // Stored
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u32.to_le_bytes());
            archive.extend_from_slice(&len.to_le_bytes());
            archive.extend_from_slice(&len.to_le_bytes());
            archive.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(nb);
            archive.extend_from_slice(data);
            cd.push((nb.to_vec(), len, local_offset));
        }
        let cd_offset = archive.len() as u32;
        for (nb, len, local_offset) in &cd {
            archive.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&20u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u32.to_le_bytes());
            archive.extend_from_slice(&len.to_le_bytes());
            archive.extend_from_slice(&len.to_le_bytes());
            archive.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u16.to_le_bytes());
            archive.extend_from_slice(&0u32.to_le_bytes());
            archive.extend_from_slice(&local_offset.to_le_bytes());
            archive.extend_from_slice(nb);
        }
        let cd_size = (archive.len() as u32) - cd_offset;
        archive.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive.extend_from_slice(&(cd.len() as u16).to_le_bytes());
        archive.extend_from_slice(&(cd.len() as u16).to_le_bytes());
        archive.extend_from_slice(&cd_size.to_le_bytes());
        archive.extend_from_slice(&cd_offset.to_le_bytes());
        archive.extend_from_slice(&0u16.to_le_bytes());
        archive
    }

    #[test]
    fn ios_sign_check_handles_host_only_synthetic_profile_and_synthetic_ipa() {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-sign-check-test-{}-{}",
            std::process::id(),
            now_unix_secs()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");

        // 1. Host-only check without profile or .ipa.
        let host_only = run_ios_sign_check(None, None).expect("host-only sign check");
        assert!(host_only.ok);
        assert!(host_only.profile.is_none());
        assert_eq!(host_only.guidance.profile_health, ProvisioningHealth::Unknown);
        assert!(!host_only.guidance.free_apple_id_workflow.is_empty());
        assert!(!host_only.guidance.paid_developer_workflow.is_empty());

        // 2. Valid synthetic 7-day free Apple ID .mobileprovision (expires well in the future).
        let valid_blob =
            build_test_mobileprovision_blob("2036-06-01T00:00:00Z", "2036-06-08T00:00:00Z");
        let valid_path = dir.join("valid.mobileprovision");
        std::fs::write(&valid_path, &valid_blob).expect("write valid profile");
        let valid_rep =
            run_ios_sign_check(None, Some(&valid_path)).expect("valid profile sign check");
        assert!(valid_rep.ok);
        assert_eq!(valid_rep.source, Some("profile"));
        assert_eq!(valid_rep.guidance.profile_health, ProvisioningHealth::Valid);
        assert!(valid_rep.guidance.likely_free_apple_id_profile);
        let prof = valid_rep.profile.as_ref().expect("parsed profile");
        assert_eq!(prof.app_id_name.as_deref(), Some("Papz Runner Test"));
        assert_eq!(prof.team_identifier.as_deref(), Some("TEAM987654"));
        assert!(prof.days_remaining > 0);

        // 3. Expired synthetic .mobileprovision flags ok=false and ProvisioningHealth::Expired.
        let expired_blob =
            build_test_mobileprovision_blob("2020-01-01T00:00:00Z", "2020-01-08T00:00:00Z");
        let expired_path = dir.join("expired.mobileprovision");
        std::fs::write(&expired_path, &expired_blob).expect("write expired profile");
        let expired_rep =
            run_ios_sign_check(None, Some(&expired_path)).expect("expired profile sign check");
        assert!(!expired_rep.ok);
        assert_eq!(
            expired_rep.guidance.profile_health,
            ProvisioningHealth::Expired
        );
        assert!(expired_rep.profile.as_ref().unwrap().is_expired);
        assert!(!expired_rep.guidance.warnings.is_empty());

        // 4. Synthetic .ipa archive containing Payload/PapzIosRunner.app/embedded.mobileprovision.
        let ipa_bytes = build_stored_zip(&[(
            "Payload/PapzIosRunner.app/embedded.mobileprovision",
            &valid_blob,
        )]);
        let ipa_path = dir.join("PapzIosRunner.ipa");
        std::fs::write(&ipa_path, &ipa_bytes).expect("write synthetic ipa");
        let ipa_rep = run_ios_sign_check(Some(&ipa_path), None).expect("ipa sign check");
        assert!(ipa_rep.ok);
        assert_eq!(ipa_rep.source, Some("ipa"));
        assert_eq!(ipa_rep.guidance.profile_health, ProvisioningHealth::Valid);
        assert_eq!(
            ipa_rep
                .profile
                .as_ref()
                .and_then(|p| p.team_identifier.as_deref()),
            Some("TEAM987654")
        );

        // 5. Reject specifying both --ipa and --profile.
        let both_err = run_ios_sign_check(Some(&ipa_path), Some(&valid_path)).unwrap_err();
        assert!(both_err.to_string().contains("not both"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sha1_digest(input: &[u8]) -> [u8; 20] {
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64).wrapping_mul(8);
        msg.push(0x80);
        while (msg.len() % 64) != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_be_bytes());

        let mut h: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        for chunk in msg.as_chunks::<64>().0 {
            let mut w = [0u32; 80];
            for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
                w[i] = u32::from_be_bytes(word);
            }
            for i in 16..80 {
                w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = h;
            for (i, &wi) in w.iter().enumerate() {
                let (f, k) = match i {
                    0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                    _ => (b ^ c ^ d, 0xCA62_C1D6u32),
                };
                let temp = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(wi);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = temp;
            }
            h[0] = h[0].wrapping_add(a);
            h[1] = h[1].wrapping_add(b);
            h[2] = h[2].wrapping_add(c);
            h[3] = h[3].wrapping_add(d);
            h[4] = h[4].wrapping_add(e);
        }
        let mut out = [0u8; 20];
        for (i, word) in h.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    async fn read_ws_client_text_frame(
        sock: &mut tokio::net::TcpStream,
    ) -> Option<String> {
        let mut hdr = [0u8; 2];
        sock.read_exact(&mut hdr).await.ok()?;
        let opcode = hdr[0] & 0x0f;
        if opcode == 0x8 {
            return None;
        }
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7f;
        let payload_len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                sock.read_exact(&mut ext).await.ok()?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                sock.read_exact(&mut ext).await.ok()?;
                usize::try_from(u64::from_be_bytes(ext)).ok()?
            }
            _ => return None,
        };
        let mut mask = [0u8; 4];
        if masked {
            sock.read_exact(&mut mask).await.ok()?;
        }
        let mut payload = vec![0u8; payload_len];
        sock.read_exact(&mut payload).await.ok()?;
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
        }
        String::from_utf8(payload).ok()
    }

    async fn write_ws_server_text_frame(
        sock: &mut tokio::net::TcpStream,
        text: &str,
    ) -> std::io::Result<()> {
        let payload = text.as_bytes();
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x81);
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else if payload.len() <= u16::MAX as usize {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        sock.write_all(&frame).await?;
        sock.flush().await
    }

    #[tokio::test]
    async fn ios_flutter_tree_and_reload_connect_directly_without_touching_adb() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        // 1. Mock ADB listener that MUST receive zero hits for iOS Flutter and webview ops.
        let adb_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock adb");
        let adb_addr = adb_listener.local_addr().expect("adb addr");
        let adb_hits = Arc::new(AtomicUsize::new(0));
        let adb_hits_srv = Arc::clone(&adb_hits);
        let mock_adb = tokio::spawn(async move {
            while let Ok((mut sock, _)) = adb_listener.accept().await {
                adb_hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 32];
                let _ = sock.read(&mut buf).await;
            }
        });

        // 2. Minimal pure-Rust RFC 6455 mock Dart VM Service WebSocket server.
        let vm_listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock dart vm");
        let vm_port = vm_listener.local_addr().expect("vm addr").port();
        let mock_vm = tokio::spawn(async move {
            while let Ok((mut sock, _)) = vm_listener.accept().await {
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_str = String::from_utf8_lossy(&req_buf);
                    let ws_key = req_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_string())
                        })
                        .expect("sec-websocket-key header");
                    let accept_input =
                        format!("{ws_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                    let accept = base64::engine::general_purpose::STANDARD
                        .encode(sha1_digest(accept_input.as_bytes()));
                    let handshake = format!(
                        "HTTP/1.1 101 Switching Protocols\r\n\
                         Upgrade: websocket\r\n\
                         Connection: Upgrade\r\n\
                         Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    if sock.write_all(handshake.as_bytes()).await.is_err() {
                        return;
                    }

                    while let Some(txt) = read_ws_client_text_frame(&mut sock).await {
                        let req: serde_json::Value = serde_json::from_str(&txt).unwrap();
                        let id = req["id"].clone();
                        let method = req["method"].as_str().unwrap_or("");
                        let result = match method {
                            "getVM" => serde_json::json!({
                                "version": "3.27.0 (ios-mock)",
                                "pid": 4242,
                                "isolates": [{ "id": "isolates/1", "name": "main" }]
                            }),
                            "getIsolate" => serde_json::json!({
                                "extensionRPCs": [
                                    "ext.flutter.reassemble",
                                    "ext.flutter.inspector.getRootWidgetTree"
                                ]
                            }),
                            "ext.flutter.inspector.getRootWidgetTree"
                            | "ext.flutter.inspector.getRootWidgetSummaryTreeWithPreviews" => {
                                serde_json::json!({
                                    "result": {
                                        "widgetRuntimeType": "MaterialApp",
                                        "description": "DemoApp",
                                        "children": [
                                            {
                                                "widgetRuntimeType": "Scaffold",
                                                "description": "HomeScreen",
                                                "children": []
                                            }
                                        ]
                                    }
                                })
                            }
                            "reloadSources" => serde_json::json!({
                                "success": true,
                                "details": {
                                    "loadedLibraryCount": 3,
                                    "finalLibraryCount": 42
                                }
                            }),
                            "ext.flutter.reassemble" => serde_json::json!({ "type": "Success" }),
                            other => panic!("unexpected mock Dart VM RPC: {other}"),
                        };
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": result
                        });
                        if write_ws_server_text_frame(&mut sock, &resp.to_string())
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let mut cfg = MobileConfig::default();
        cfg.adb.host = "127.0.0.1".to_string();
        cfg.adb.port = adb_addr.port();
        cfg.ios.runner_addr = Some("127.0.0.1:18468".to_string());
        cfg.ios.usbmuxd_addr = Some("127.0.0.1:1".to_string());
        let mut sess = MobileSession::new(cfg, None).expect("ios session");

        let ws_uri = format!("http://127.0.0.1:{vm_port}/MockTok=/");

        // 3. flutter_tree connects directly to mock Dart VM Service over WS without touching ADB.
        let (summary, nodes, formatted) = sess
            .flutter_tree(None, Some(&ws_uri), 12, 50)
            .await
            .expect("ios flutter_tree");
        assert_eq!(summary.vm_version, "3.27.0 (ios-mock)");
        assert!(nodes.iter().any(|n| n.widget == "MaterialApp"));
        assert!(formatted.contains("Scaffold"));

        // 4. flutter_reload (both hot reload and reassemble) runs cleanly on iOS.
        let reload = sess
            .flutter_reload(None, Some(&ws_uri), false, false)
            .await
            .expect("ios flutter_reload");
        assert!(reload.success);
        assert_eq!(reload.reloaded_libraries, 3);

        let reassemble = sess
            .flutter_reload(None, Some(&ws_uri), true, false)
            .await
            .expect("ios flutter_reload restart");
        assert!(reassemble.success);
        assert_eq!(reassemble.mode, "reassemble");

        // 5. list_webviews on DirectRunner iOS gives an iOS-specific Web Inspector message (never ADB).
        let wv_err = sess
            .list_webviews(None)
            .await
            .expect_err("DirectRunner iOS webviews requires USB device");
        let wv_msg = wv_err.to_string();
        assert!(wv_msg.contains("com.apple.webinspector"));
        assert!(!wv_msg.contains("Android-only"));

        assert_eq!(
            adb_hits.load(Ordering::SeqCst),
            0,
            "iOS flutter and webviews must never touch ADB"
        );

        mock_adb.abort();
        mock_vm.abort();
    }

    #[test]
    fn alias_resolution_matches_inventory_paired_and_rotated_ports() {
        let inv = DeviceInventory::parse_toml(
            r#"
[test_hardware.pixel-8a]
name = "Google Pixel 8a"
ip = "192.0.2.6"
platform = "android"
serial = "44271JEKB12629"

[test_hardware.ipad]
name = "Test iPad"
platform = "ios"
udid = "00008020-0011223344556677"
"#,
        )
        .expect("parse");

        let paired = vec![PairedDeviceRecord {
            device_id: "mob-112233445566".to_string(),
            device_name: "Google Pixel 8a".to_string(),
            platform: "android".to_string(),
            token_sha256: "0".repeat(64),
            client_token: Some("tok".to_string()),
            companion_port: 8466,
            pinned_cert_sha256: "a".repeat(64),
            last_ip: "192.0.2.6".to_string(),
            allowed_cidrs: vec!["192.0.2.0/24".to_string()],
            adb_connect_port: Some(41999),
            adb_pair_port: None,
            require_lease: false,
            trusted_approvers: Vec::new(),
            paired_at_unix: 0,
            last_seen_unix: 0,
        }];

        let devices = vec![
            DeviceInfo {
                serial: "192.0.2.6:38888".to_string(),
                platform: Platform::Android,
                transport: Transport::WirelessTcp,
                state: DeviceState::Offline,
                model: Some("Pixel_8a".to_string()),
                product: None,
                device_name: None,
                transport_id: None,
            },
            DeviceInfo {
                serial: "192.0.2.6:41999".to_string(),
                platform: Platform::Android,
                transport: Transport::WirelessTcp,
                state: DeviceState::Online,
                model: Some("Pixel_8a".to_string()),
                product: None,
                device_name: None,
                transport_id: None,
            },
            DeviceInfo {
                serial: "00008020-0011223344556677".to_string(),
                platform: Platform::Ios,
                transport: Transport::Usb,
                state: DeviceState::Online,
                model: Some("iPad7,6".to_string()),
                product: None,
                device_name: Some("Test iPad".to_string()),
                transport_id: Some("1".to_string()),
            },
        ];

        // Friendly inventory alias prefers Online over stale Offline entry on the same IP.
        assert_eq!(
            find_device_by_target_or_alias(&devices, "pixel-8a", &inv, &paired)
                .map(|d| d.serial.as_str()),
            Some("192.0.2.6:41999")
        );
        // iOS inventory alias resolves to the full UDID.
        assert_eq!(
            find_device_by_target_or_alias(&devices, "ipad", &inv, &paired)
                .map(|d| d.serial.as_str()),
            Some("00008020-0011223344556677")
        );
        // Paired Companion device_id and bare IP resolve to the online Wireless ADB port.
        assert_eq!(
            find_device_by_target_or_alias(&devices, "mob-112233445566", &inv, &paired)
                .map(|d| d.serial.as_str()),
            Some("192.0.2.6:41999")
        );
        assert_eq!(
            find_device_by_target_or_alias(&devices, "192.0.2.6", &inv, &paired)
                .map(|d| d.serial.as_str()),
            Some("192.0.2.6:41999")
        );
        // Stale rotated port transparently resolves to the new online port on the same IP.
        assert_eq!(
            find_device_by_target_or_alias(&devices, "192.0.2.6:38888", &inv, &paired)
                .map(|d| d.serial.as_str()),
            Some("192.0.2.6:41999")
        );
    }
}
