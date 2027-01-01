//! Stateful mobile automation session shared by both the MCP server and the QA CLI.
//!
//! Manages device selection, exclusive RAII `flock` leases, PolicyGuard checks, previous
//! `UiSnapshot` state (for `diff: true` and `tap(ref_id)`), and `dHash` settle waits.

use anyhow::{anyhow, bail, Context, Result};
use papz_mobile_adb::{AdbClient, AndroidDevice, DeviceNotification, HelperEvent};
use papz_mobile_core::{
    atomic_write_file, default_lease_store_path, default_local_approver_key_path,
    ensure_confined_output_path, now_unix_secs, CidrSet, CoordScaleHint, CrashEntry, CropRegion,
    DeviceDetails, DeviceInfo, DeviceLease, DeviceState, GfxStats, LeaseScope, LocalApproverKey,
    MemInfoMetrics, MobileConfig, MobileKey, PolicyGuard, Rect, SessionLeaseStore, StartupMetrics,
    SwipeDirection, SystemHealth, TrustedApprover, UiNode, UiSnapshot,
};
use papz_mobile_flutter::{
    connect_via_adb, format_widget_tree, FlutterVmSummary, FlutterWidgetNode, HotReloadReport,
};
use papz_mobile_media::watch::{
    default_takeover_state_path, read_takeover_state, request_takeover_file, resolve_takeover_file,
    TakeoverState,
};
use papz_mobile_proto::{
    default_paired_store_path, fetch_companion_status, PairedDeviceStore,
};
use papz_mobile_ui::{
    annotate_set_of_mark, audit_mobile_ui_with_screenshot, build_contact_sheet,
    compare_and_build_diff_strip, compare_visual_regression, compute_coord_scale_hint,
    compute_dhash, crop_and_prepare_screenshot, crop_png_bytes, dhash_distance, encode_for_agent,
    find_by_selector, format_best_delta, format_snapshot, format_snapshot_diff,
    parse_android_ui_xml, render_qa_html_report, wrap_preencoded_webp, AnnotatedScreen,
    CompactDelta, ContactTile, EncodedImage, MobileAuditReport, ParseUiOptions, QaCaseReport,
    QaCaseStatus, QaHtmlReportData, QaTelemetryMetrics, UiSelector,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub struct MobileSession {
    pub config: MobileConfig,
    pub policy: PolicyGuard,
    pub adb: AdbClient,
    active_serial: Option<String>,
    active_lease: Option<DeviceLease>,
    last_snapshot: Option<UiSnapshot>,
    last_density_dpi: Option<u32>,
    last_event_seq: u64,
}

impl MobileSession {
    pub fn new(config: MobileConfig, preferred_serial: Option<String>) -> Result<Self> {
        let policy = PolicyGuard::new(&config.policy, &config.network)
            .context("invalid security/network policy")?;
        let adb = AdbClient::from_config(&config.adb);
        Ok(Self {
            config,
            policy,
            adb,
            active_serial: preferred_serial,
            active_lease: None,
            last_snapshot: None,
            last_density_dpi: None,
            last_event_seq: 0,
        })
    }

    #[must_use]
    pub fn last_snapshot(&self) -> Option<&UiSnapshot> {
        self.last_snapshot.as_ref()
    }

    pub async fn list_devices(&self) -> Result<Vec<DeviceInfo>> {
        self.adb
            .list_devices()
            .await
            .context("failed to query ADB device list")
    }

    /// Selects a device serial (or auto-selects when exactly one online device is attached)
    /// and acquires its exclusive advisory `flock` lease.
    pub async fn select_device(&mut self, serial: Option<&str>) -> Result<DeviceInfo> {
        let devices = self.list_devices().await?;
        let chosen = if let Some(target) = serial.or(self.active_serial.as_deref()) {
            devices
                .into_iter()
                .find(|d| d.serial == target)
                .ok_or_else(|| anyhow!("device '{target}' not found in ADB device list"))?
        } else {
            let online: Vec<DeviceInfo> = devices
                .into_iter()
                .filter(|d| d.state == DeviceState::Online)
                .collect();
            match online.len() {
                0 => bail!(
                    "no online Android devices connected (connect USB or run `papz-mobile connect <lan-ip>:<port>`)"
                ),
                1 => online.into_iter().next().expect("checked len == 1"),
                n => {
                    let list = online
                        .iter()
                        .map(|d| d.serial.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    bail!("{n} online devices connected ({list}); specify --serial / serial")
                }
            }
        };

        if chosen.state != DeviceState::Online {
            bail!(
                "device '{}' is in state '{}' (unlock phone and approve USB/Wireless debugging)",
                chosen.serial,
                chosen.state
            );
        }

        // Acquire exclusive lease only when switching to a different serial.
        if self.active_lease.as_ref().map(|l| l.serial()) != Some(chosen.serial.as_str()) {
            self.active_lease = None;
            let lock_dir = self.config.resolved_lock_dir();
            let lease = DeviceLease::try_acquire(&lock_dir, &chosen.serial)?;
            self.active_lease = Some(lease);
            self.last_snapshot = None;
            self.last_density_dpi = None;
            self.last_event_seq = 0;
        }
        self.active_serial = Some(chosen.serial.clone());
        self.sync_active_session_lease(&chosen.serial);
        Ok(chosen)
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

    pub async fn active_device(&mut self, serial_override: Option<&str>) -> Result<AndroidDevice> {
        if let Some(s) = serial_override {
            self.select_device(Some(s)).await?;
        } else if self.active_lease.is_none() {
            self.select_device(None).await?;
        }
        let serial = self
            .active_serial
            .as_deref()
            .ok_or_else(|| anyhow!("no active device selected"))?;
        Ok(self.adb.device(serial))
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
        let dev = self.adb.device(&info.serial);
        let details = dev.probe_details(info).await?;
        if let Some(dpi) = details.density_dpi {
            self.last_density_dpi = Some(dpi);
        }
        Ok(details)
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

    /// Captures a semantic UI snapshot (parsed via `roxmltree`) and returns `(snapshot, formatted)`.
    pub async fn snapshot(
        &mut self,
        serial_override: Option<&str>,
        diff: bool,
        include_all: bool,
        max_chars: Option<usize>,
    ) -> Result<(UiSnapshot, String)> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("snapshot", &dev).await?;
        let (sw, sh) = dev.screen_size().await.unwrap_or((0, 0));
        let xml = dev.dump_ui_xml().await?;
        let snap = parse_android_ui_xml(
            &xml,
            &self.policy,
            ParseUiOptions {
                screen_width: sw,
                screen_height: sh,
                include_all,
            },
        )?;

        let limit = max_chars.unwrap_or(self.config.capture.max_snapshot_chars);
        let formatted = if diff {
            if let Some(prev) = &self.last_snapshot {
                format_snapshot_diff(prev, &snap, limit)
            } else {
                format_snapshot(&snap, limit)
            }
        } else {
            format_snapshot(&snap, limit)
        };
        self.last_snapshot = Some(snap.clone());
        save_cached_snapshot(dev.serial(), &snap);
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("snapshot", &dev).await?;

        // 1. Bounded (<=300ms) gfxinfo frame-idle settle probe when foreground package is known.
        let known_pkg = prev
            .and_then(|s| s.package.as_deref())
            .or_else(|| self.last_snapshot.as_ref().and_then(|s| s.package.as_deref()))
            .map(ToString::to_string);
        if let Some(pkg) = known_pkg.as_deref() {
            let probe_deadline = Instant::now() + Duration::from_millis(300);
            if let Ok(mut prev_frames) = dev.gfxinfo_frame_count(pkg).await {
                while Instant::now() < probe_deadline {
                    let remaining = probe_deadline.saturating_duration_since(Instant::now());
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
        let (sw, sh) = dev.screen_size().await.unwrap_or((0, 0));
        let xml = dev.dump_ui_xml().await?;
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
            if let Ok(retry_xml) = dev.dump_ui_xml().await {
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

        self.last_snapshot = Some(snap.clone());
        save_cached_snapshot(dev.serial(), &snap);

        // 3. Build UTF-8 byte-smallest delta (diff vs full) and merge up to 3 unique sanitized toasts.
        let limit = max_chars.unwrap_or(self.config.capture.max_snapshot_chars);
        let mut delta = format_best_delta(prev, &snap, limit);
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
        Ok(delta)
    }

    /// Resolves a semantic ref (`e12` / `12`) from memory or from the cross-process CLI ref cache.
    fn resolve_cached_ref_node(&mut self, serial: &str, ref_id: &str) -> Result<UiNode> {
        if self.last_snapshot.is_none() {
            if let Some(cached) = load_cached_snapshot(serial) {
                self.last_snapshot = Some(cached);
            }
        }
        let snap = self.last_snapshot.as_ref().ok_or_else(|| {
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
        let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
        find_by_selector(&snap, selector).cloned().ok_or_else(|| {
            anyhow!(
                "selector did not match any visible UI node (text={:?}, resource_id={:?}, role={:?}, index={})",
                selector.text,
                selector.resource_id,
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
                    "timed out after {}ms ({attempts} polls) waiting for selector (text={:?}, resource_id={:?}, role={:?}, regex={:?})",
                    t0.elapsed().as_millis(),
                    selector.text,
                    selector.resource_id,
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
                "assertion failed: selector (text={:?}, resource_id={:?}, role={:?}, regex={:?}) not found across {} UI nodes",
                selector.text,
                selector.resource_id,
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("screenshot", &dev).await?;
        if !wait_settle {
            return dev.screencap_png().await.context("screencap failed");
        }

        let quiet = Duration::from_millis(self.config.capture.settle_quiet_ms);
        let deadline = Instant::now() + Duration::from_millis(self.config.capture.settle_timeout_ms);
        let max_hamming = self.config.capture.settle_max_hamming;

        let mut latest = dev.screencap_png().await.context("screencap failed")?;
        let mut prev_hash = compute_dhash(&latest).unwrap_or_default();
        while Instant::now() < deadline {
            tokio::time::sleep(quiet).await;
            let next = dev.screencap_png().await.context("screencap failed")?;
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

    /// Captures and encodes a screenshot (on-device `SCREENCAP_WEBP` fast-path -> `piccy` fallback),
    /// optionally writing safely to disk.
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

        // Fast path for WebP: downscale + compress directly on-device via `papz-helper.dex`
        // (~25 KB over Wireless ADB vs ~2 MB raw PNG).
        let encoded = if !wait_settle && !fmt.eq_ignore_ascii_case("png") {
            let dev = self.active_device(serial_override).await?;
            self.enforce_read_policy("screenshot", &dev).await?;
            let _ = dev.ensure_helper().await;
            if let Ok((w, h, webp)) = dev.helper_screencap_webp(max_dim, qual).await {
                wrap_preencoded_webp(w, h, webp)
            } else {
                let raw_png = self.capture_raw_png(serial_override, false).await?;
                encode_for_agent(&raw_png, &fmt, qual, max_dim)?
            }
        } else {
            let raw_png = self.capture_raw_png(serial_override, wait_settle).await?;
            encode_for_agent(&raw_png, &fmt, qual, max_dim)?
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("screenshot", &dev).await?;
        let serial = dev.serial().to_string();

        let crop_rect: Option<Rect> = if let Some(r) = ref_id {
            Some(self.resolve_cached_ref_node(&serial, r)?.bounds)
        } else {
            clip.map(|reg| {
                let x1 = reg.x.saturating_add(reg.width).min(i32::MAX as u32) as i32;
                let y1 = reg.y.saturating_add(reg.height).min(i32::MAX as u32) as i32;
                Rect::new(reg.x.min(i32::MAX as u32) as i32, reg.y.min(i32::MAX as u32) as i32, x1, y1)
            })
        };

        let fmt = format
            .unwrap_or(&self.config.capture.default_format)
            .to_string();
        let qual = quality.unwrap_or(self.config.capture.default_quality);
        let max_dim = max_dimension.unwrap_or(self.config.capture.default_max_dimension);

        // Fast path for uncropped WebP when screen dimensions are available on-device.
        let (encoded, hint) =
            if crop_rect.is_none() && !wait_settle && !fmt.eq_ignore_ascii_case("png") {
                let _ = dev.ensure_helper().await;
                if let (Ok((mut orig_w, mut orig_h)), Ok((w, h, webp))) = (
                    dev.screen_size().await,
                    dev.helper_screencap_webp(max_dim, qual).await,
                ) {
                    if orig_w > 0 && orig_h > 0 {
                        // Account for landscape rotation where captured image swaps orientation vs wm size.
                        if (orig_w > orig_h) != (w > h) {
                            std::mem::swap(&mut orig_w, &mut orig_h);
                        }
                        let img = wrap_preencoded_webp(w, h, webp);
                        let hint = compute_coord_scale_hint(orig_w, orig_h, img.width, img.height, None);
                        (img, hint)
                    } else {
                        let raw_png = self.capture_raw_png(serial_override, false).await?;
                        crop_and_prepare_screenshot(&raw_png, None, &fmt, qual, max_dim)?
                    }
                } else {
                    let raw_png = self.capture_raw_png(serial_override, false).await?;
                    crop_and_prepare_screenshot(&raw_png, None, &fmt, qual, max_dim)?
                }
            } else {
                let raw_png = self.capture_raw_png(serial_override, wait_settle).await?;
                crop_and_prepare_screenshot(&raw_png, crop_rect, &fmt, qual, max_dim)?
            };

        if let Some(path) = save_path {
            save_output_bytes(path, &encoded.bytes)?;
        }
        Ok((encoded, hint))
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
        let annotated = annotate_set_of_mark(&raw_png, &snap.nodes, fmt, qual, max_dim, max_marks)?;
        if let Some(path) = save_path {
            save_output_bytes(path, &annotated.image.bytes)?;
        }
        Ok((snap, annotated))
    }

    /// Taps by snapshot ref (`e5` / `5`) OR raw `(x, y)` pixels, optionally as a long-press.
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
        let dev = self.active_device(serial_override).await?;
        let action_name = if double_tap { "double_tap" } else { "tap" };
        self.enforce_mutation_policy(action_name, &dev).await?;
        let serial = dev.serial().to_string();

        let (x, y) = self
            .resolve_target_coords(serial_override, &serial, ref_id, selector, coords, action_name)
            .await?;

        if double_tap {
            dev.double_tap(x, y).await?;
        } else if let Some(ms) = long_press_ms {
            dev.long_press(x, y, ms).await?;
        } else {
            dev.tap(x, y).await?;
        }
        Ok((x, y))
    }

    /// Double-taps a target specified by snapshot ref, `UiSelector`, or raw `(x, y)` pixels.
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

    /// Performs a long-press drag between two refs OR explicit `(x1, y1, x2, y2)` pixel coordinates.
    pub async fn drag(
        &mut self,
        serial_override: Option<&str>,
        from_ref: Option<&str>,
        to_ref: Option<&str>,
        coords: Option<(i32, i32, i32, i32)>,
        duration_ms: u32,
    ) -> Result<(i32, i32, i32, i32)> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("drag", &dev).await?;
        let serial = dev.serial().to_string();

        let (x1, y1, x2, y2) = if let (Some(from_r), Some(to_r)) = (from_ref, to_ref) {
            let (sx, sy) = self.resolve_cached_ref(&serial, from_r)?;
            let (ex, ey) = self.resolve_cached_ref(&serial, to_r)?;
            (sx, sy, ex, ey)
        } else if let Some(c) = coords {
            c
        } else {
            bail!("drag requires either (from_ref, to_ref) or explicit (x1, y1, x2, y2) coordinates");
        };

        dev.drag(x1, y1, x2, y2, duration_ms).await?;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("pinch", &dev).await?;
        let serial = dev.serial().to_string();

        let (cx, cy) = if let Some(r) = ref_id {
            self.resolve_cached_ref(&serial, r)?
        } else if let Some(pt) = center {
            pt
        } else {
            let (w, h) = dev.screen_size().await.unwrap_or((1080, 2400));
            ((w / 2) as i32, (h / 2) as i32)
        };

        dev.pinch(cx, cy, start_dist, end_dist, duration_ms).await?;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("scroll_to", &dev).await?;

        let limit = max_scrolls.min(30);
        for attempt in 0..=limit {
            let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
            if let Some(mut node) = find_by_selector(&snap, selector).cloned() {
                let mut restabilized = false;
                // Wait 120ms after a scroll and re-read once so moving-list momentum finishes.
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
                    "scroll_to did not find matching UI node after {limit} scrolls (text={:?}, resource_id={:?}, role={:?})",
                    selector.text,
                    selector.resource_id,
                    selector.role
                );
            }

            let (w, h) = dev.screen_size().await.unwrap_or((1080, 2400));
            let (x1, y1, x2, y2) = direction.endpoints(w, h);
            dev.swipe(x1, y1, x2, y2, duration_ms).await?;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("type", &dev).await?;
        let serial = dev.serial().to_string();

        if ref_id.is_some() || selector.is_some() {
            let (x, y) = self
                .resolve_target_coords(serial_override, &serial, ref_id, selector, None, "type")
                .await?;
            dev.tap(x, y).await?;
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        dev.type_text_ex(text, clear).await?;
        if submit {
            dev.key_event(MobileKey::Enter).await?;
        }
        Ok(())
    }

    /// Dismisses the on-screen IME keyboard only when currently visible.
    pub async fn hide_keyboard(&mut self, serial_override: Option<&str>) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("hide_keyboard", &dev).await?;
        dev.hide_keyboard().await?;
        Ok(())
    }

    /// Writes UTF-8 text to the device clipboard via `papz-helper.dex`.
    pub async fn clipboard_set(
        &mut self,
        serial_override: Option<&str>,
        text: &str,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("clipboard_set", &dev).await?;
        dev.clipboard_set(text).await?;
        Ok(())
    }

    /// Reads and sanitizes the device clipboard via `papz-helper.dex`.
    pub async fn clipboard_get(&mut self, serial_override: Option<&str>) -> Result<String> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("clipboard_get", &dev).await?;
        let raw = dev.clipboard_get().await?;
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
        let cursor = since_seq.unwrap_or(self.last_event_seq);
        let (latest_seq, mut events) = dev.recent_events(cursor).await?;
        self.last_event_seq = latest_seq;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("swipe", &dev).await?;

        let (x1, y1, x2, y2) = if let Some(c) = coords {
            c
        } else if let Some(dir) = direction {
            let (w, h) = dev.screen_size().await.unwrap_or((1080, 2400));
            dir.endpoints(w, h)
        } else {
            bail!("swipe requires either direction (up|down|left|right) or explicit x1,y1,x2,y2");
        };
        dev.swipe(x1, y1, x2, y2, duration_ms).await?;
        Ok((x1, y1, x2, y2))
    }

    pub async fn press_key(
        &mut self,
        serial_override: Option<&str>,
        key_name: &str,
    ) -> Result<MobileKey> {
        let key = MobileKey::parse(key_name)
            .ok_or_else(|| anyhow!("unknown key '{key_name}' (try back, home, recents, enter, del, power, or numeric keycode)"))?;
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("key", &dev).await?;
        dev.key_event(key).await?;
        Ok(key)
    }

    pub async fn launch(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
        activity: Option<&str>,
        uri: Option<&str>,
    ) -> Result<String> {
        let dev = self.active_device(serial_override).await?;
        self.policy
            .check_scoped_action("launch", LeaseScope::Control, package)
            .map_err(|e| anyhow!("{e}"))?;
        if let Some(pkg) = package {
            return Ok(dev.launch_app(pkg, activity).await?.trim().to_string());
        }
        if let Some(link) = uri {
            return Ok(dev.open_uri(link).await?.trim().to_string());
        }
        bail!("launch requires either package or uri")
    }

    pub async fn stop_app(&mut self, serial_override: Option<&str>, package: &str) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.policy
            .check_scoped_action("stop", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        dev.stop_app(package).await?;
        Ok(())
    }

    pub async fn install_apk(
        &mut self,
        serial_override: Option<&str>,
        apk_path: &Path,
        grant_permissions: bool,
    ) -> Result<String> {
        let dev = self.active_device(serial_override).await?;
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
        let dev = self.active_device(serial_override).await?;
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
        let dev = self.active_device(serial_override).await?;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("media_scan", &dev).await?;
        Ok(dev.media_scan(remote_path).await?.trim().to_string())
    }

    /// Clears app data & cache for `package` (enforcing read-only, package allowlist, and lease).
    pub async fn clear_app_data(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
    ) -> Result<String> {
        let dev = self.active_device(serial_override).await?;
        self.policy
            .check_scoped_action("clear_app_data", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.clear_app_data(package).await?)
    }

    /// Lists installed Android packages (all or third-party only).
    pub async fn list_packages(
        &mut self,
        serial_override: Option<&str>,
        third_party_only: bool,
    ) -> Result<Vec<String>> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("list_packages", &dev).await?;
        let pkgs = dev.list_packages(third_party_only).await?;
        Ok(pkgs
            .into_iter()
            .map(|p| self.policy.sanitize_untrusted(&p))
            .collect())
    }

    /// Uninstalls an Android package (enforcing read-only, package allowlist, and Install+package lease).
    pub async fn uninstall_package(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
    ) -> Result<String> {
        let dev = self.active_device(serial_override).await?;
        // Enforce target-package allowlist + lease package fence AND Install scope.
        self.policy
            .check_scoped_action("uninstall_package", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        self.policy
            .check_scoped_action("uninstall_package", LeaseScope::Install, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.uninstall_package(package).await?)
    }

    /// Grants a runtime Android permission to `package`.
    pub async fn grant_permission(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
        perm: &str,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.policy
            .check_scoped_action("grant_permission", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        dev.grant_permission(package, perm).await?;
        Ok(())
    }

    /// Revokes a runtime Android permission from `package`.
    pub async fn revoke_permission(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
        perm: &str,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.policy
            .check_scoped_action("revoke_permission", LeaseScope::Control, Some(package))
            .map_err(|e| anyhow!("{e}"))?;
        dev.revoke_permission(package, perm).await?;
        Ok(())
    }

    /// Sets device screen orientation (`portrait`, `landscape`, `reverse-portrait`, `reverse-landscape`, `auto`).
    pub async fn set_orientation(
        &mut self,
        serial_override: Option<&str>,
        mode: &str,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("set_orientation", &dev).await?;
        dev.set_orientation(mode).await?;
        Ok(())
    }

    /// Enables or exits Android SystemUI Demo Mode for deterministic status-bar baselines.
    pub async fn set_demo_mode(
        &mut self,
        serial_override: Option<&str>,
        enabled: bool,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("set_demo_mode", &dev).await?;
        dev.set_demo_mode(enabled).await?;
        Ok(())
    }

    /// Enables (`1.0`) or disables (`0.0`) Android global animation scales.
    pub async fn set_animations_enabled(
        &mut self,
        serial_override: Option<&str>,
        enabled: bool,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("read_notifications", &dev).await?;
        let mut items = dev.read_notifications(limit).await?;
        for n in &mut items {
            n.package = self.policy.sanitize_untrusted(&n.package);
            n.title = self.policy.sanitize_untrusted(&n.title);
            n.text = self.policy.sanitize_untrusted(&n.text);
        }
        Ok(items)
    }

    /// Sets a mock GPS location fix (Android 12+ `cmd location providers`).
    pub async fn set_mock_location(
        &mut self,
        serial_override: Option<&str>,
        lat: f64,
        lon: f64,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("set_mock_location", &dev)
            .await?;
        dev.set_mock_location(lat, lon).await?;
        Ok(())
    }

    /// Sets per-app locale tag (Android 13+ `cmd locale set-app-locales`).
    pub async fn set_app_locale(
        &mut self,
        serial_override: Option<&str>,
        package: &str,
        locale_tag: &str,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("logcat", &dev).await?;
        if let Some(pkg) = package {
            self.policy
                .check_scoped_action("logcat", LeaseScope::ReadOnly, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }
        let raw = dev.logcat(lines, package, level).await?;
        Ok(self.policy.sanitize_untrusted(&raw))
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
            .last_snapshot
            .as_ref()
            .and_then(|s| s.package.as_deref())
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(pkg.to_string());
        }
        bail!("no package specified and unable to determine foreground app package")
    }

    /// Collects recent redacted application crashes, ANRs, and native tombstones.
    pub async fn collect_crashes(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Vec<CrashEntry>> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("collect_crashes", &dev).await?;
        if let Some(pkg) = package {
            self.policy
                .check_scoped_action("collect_crashes", LeaseScope::ReadOnly, Some(pkg))
                .map_err(|e| anyhow!("{e}"))?;
        }
        Ok(dev.collect_crashes(package, limit).await?)
    }

    /// Resets `dumpsys gfxinfo` frame statistics for `package` (or active foreground app).
    pub async fn reset_gfxinfo(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<String> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("reset_gfxinfo", &dev).await?;
        let pkg = self.resolve_target_package(&dev, package).await?;
        self.policy
            .check_scoped_action("reset_gfxinfo", LeaseScope::Control, Some(&pkg))
            .map_err(|e| anyhow!("{e}"))?;
        dev.reset_gfxinfo(&pkg).await?;
        Ok(pkg)
    }

    /// Collects `dumpsys gfxinfo <pkg> framestats` jank and frame percentile metrics.
    pub async fn collect_gfxinfo(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<GfxStats> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("collect_gfxinfo", &dev).await?;
        let pkg = self.resolve_target_package(&dev, package).await?;
        self.policy
            .check_scoped_action("collect_gfxinfo", LeaseScope::ReadOnly, Some(&pkg))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.collect_gfxinfo(&pkg).await?)
    }

    /// Measures app launch latency (`am start -W [-S]`) for a package or `pkg/activity` component.
    pub async fn measure_startup(
        &mut self,
        serial_override: Option<&str>,
        component_or_pkg: &str,
        cold_stop: bool,
    ) -> Result<StartupMetrics> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("measure_startup", &dev)
            .await?;
        let pkg = component_or_pkg
            .split('/')
            .next()
            .unwrap_or(component_or_pkg);
        self.policy
            .check_scoped_action("measure_startup", LeaseScope::Control, Some(pkg))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.measure_startup(component_or_pkg, cold_stop).await?)
    }

    /// Collects `dumpsys meminfo <pkg>` PSS/RSS/heap/view metrics.
    pub async fn collect_meminfo(
        &mut self,
        serial_override: Option<&str>,
        package: Option<&str>,
    ) -> Result<MemInfoMetrics> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("collect_meminfo", &dev).await?;
        let pkg = self.resolve_target_package(&dev, package).await?;
        self.policy
            .check_scoped_action("collect_meminfo", LeaseScope::ReadOnly, Some(&pkg))
            .map_err(|e| anyhow!("{e}"))?;
        Ok(dev.collect_meminfo(&pkg).await?)
    }

    /// Collects device battery, charging, and thermal throttling status.
    pub async fn collect_system_health(
        &mut self,
        serial_override: Option<&str>,
    ) -> Result<SystemHealth> {
        let dev = self.active_device(serial_override).await?;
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
        let dev = self.active_device(serial_override).await?;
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

    pub async fn audit(
        &mut self,
        serial_override: Option<&str>,
        include_wcag: bool,
    ) -> Result<MobileAuditReport> {
        let dev = self.active_device(serial_override).await?;
        let dpi = if let Some(cached) = self.last_density_dpi {
            cached
        } else {
            let d = dev.screen_density().await.unwrap_or(420);
            self.last_density_dpi = Some(d);
            d
        };
        let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
        if include_wcag {
            let (sw, sh) = dev.screen_size().await.unwrap_or((0, 0));
            let raw_png = self.capture_raw_png(serial_override, false).await?;
            Ok(audit_mobile_ui_with_screenshot(
                &snap,
                dpi,
                Some(&raw_png),
                sw,
                sh,
                true,
            ))
        } else {
            Ok(audit_mobile_ui_with_screenshot(&snap, dpi, None, 0, 0, false))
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
        let dev = self.active_device(serial_override).await?;
        if dark_mode.is_some() || font_scale.is_some() {
            self.enforce_mutation_policy("display", &dev).await?;
        }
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

    pub async fn list_webview_sockets(&mut self, serial_override: Option<&str>) -> Result<Vec<String>> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("webviews", &dev).await?;
        Ok(dev.list_webview_sockets().await?)
    }

    /// Forwards an Android WebView / Chrome DevTools abstract Unix socket to a local TCP port
    /// ready for `papz` CDP inspection.
    pub async fn forward_webview_cdp(
        &mut self,
        serial_override: Option<&str>,
        socket_override: Option<&str>,
        local_port: u16,
    ) -> Result<WebviewForwardInfo> {
        let dev = self.active_device(serial_override).await?;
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

    /// Inspects the live Flutter Widget summary tree via Dart VM Service over ADB port forwarding.
    pub async fn flutter_tree(
        &mut self,
        serial_override: Option<&str>,
        explicit_ws_uri: Option<&str>,
        max_depth: u16,
        max_nodes: usize,
    ) -> Result<(FlutterVmSummary, Vec<FlutterWidgetNode>, String)> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("flutter_tree", &dev).await?;
        let serial = dev.serial().to_string();
        let (mut vm, forwarded_port) =
            connect_via_adb(&self.adb, &serial, explicit_ws_uri).await?;
        let res = vm.widget_tree(&self.policy, max_depth, max_nodes).await;
        if let Some(port) = forwarded_port {
            let _ = self.adb.remove_forward(&serial, port).await;
        }
        let (summary, nodes) = res?;
        let formatted = format_widget_tree(&summary, &nodes);
        Ok((summary, nodes, formatted))
    }

    /// Triggers Flutter `reloadSources` hot reload or `ext.flutter.reassemble` rebuild.
    pub async fn flutter_reload(
        &mut self,
        serial_override: Option<&str>,
        explicit_ws_uri: Option<&str>,
        restart: bool,
        force: bool,
    ) -> Result<HotReloadReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("flutter_reload", &dev).await?;
        let serial = dev.serial().to_string();
        let (mut vm, forwarded_port) =
            connect_via_adb(&self.adb, &serial, explicit_ws_uri).await?;
        let res = vm.reload(restart, force).await;
        if let Some(port) = forwarded_port {
            let _ = self.adb.remove_forward(&serial, port).await;
        }
        Ok(res?)
    }

    /// Records a hardware-encoded H.264 `.mp4` screen capture and saves it atomically to disk.
    pub async fn record_video(
        &mut self,
        serial_override: Option<&str>,
        duration_secs: u32,
        bit_rate_bps: u32,
        max_size: Option<&str>,
        out_path: &Path,
    ) -> Result<VideoCaptureOutcome> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_read_policy("record_video", &dev).await?;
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

    /// Runs an automated mobile QA sweep across (light/dark) × font_scales, disabling global
    /// animations during the sweep, emitting a `piccy` contact sheet PNG + standalone zero-CDN
    /// HTML5 QA report, and always restoring display + animation scales afterward.
    pub async fn qa_matrix(
        &mut self,
        serial_override: Option<&str>,
        out_dir: &Path,
        font_scales: &[f32],
        html_out: Option<&Path>,
        include_wcag: bool,
    ) -> Result<QaMatrixReport> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("qa_matrix", &dev).await?;
        std::fs::create_dir_all(out_dir)?;

        // 1. Save current animation scales and disable animations for fast, deterministic captures.
        let saved_scales = dev.get_animation_scales().await.ok();
        let _ = dev.set_animations_enabled(false).await;

        // 2. Sweep (light, dark) x font_scales, capturing result so restore always executes.
        let sweep_res: Result<(Vec<QaMatrixEntry>, Vec<ContactTile>, Vec<QaCaseReport>)> = async {
            let mut entries = Vec::new();
            let mut tiles = Vec::new();
            let mut cases = Vec::new();
            for &dark in &[false, true] {
                let _ = dev.set_dark_mode(dark).await;
                for &scale in font_scales {
                    let case_t0 = Instant::now();
                    let _ = dev.set_font_scale(scale).await;
                    tokio::time::sleep(Duration::from_millis(450)).await;

                    let theme = if dark { "dark" } else { "light" };
                    let scale_slug = format!("{scale:.2}").replace('.', "_");
                    let shot_path = out_dir.join(format!("{theme}_scale_{scale_slug}.webp"));
                    let img = self
                        .screenshot(None, Some("webp"), None, None, true, Some(&shot_path))
                        .await?;
                    let report = self.audit(None, include_wcag).await?;
                    let status = if report.errors > 0 {
                        QaCaseStatus::Fail
                    } else if report.warnings > 0 {
                        QaCaseStatus::Warn
                    } else {
                        QaCaseStatus::Pass
                    };
                    let tile_label = format!(
                        "{theme} {scale:.2}x ({}E/{}W)",
                        report.errors, report.warnings
                    );
                    tiles.push(ContactTile::new(tile_label, img.bytes.clone()));
                    cases.push(QaCaseReport {
                        id: format!("{theme}-{scale_slug}"),
                        title: format!("{theme} theme @ {scale:.2}x font scale"),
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
                        screenshot_path: shot_path,
                        width: img.width,
                        height: img.height,
                        errors: report.errors,
                        warnings: report.warnings,
                    });
                }
            }
            Ok((entries, tiles, cases))
        }
        .await;

        // 3. Always restore display defaults and saved animation scales (RAII cleanup semantics).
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
            .last_snapshot
            .as_ref()
            .and_then(|s| s.package.clone());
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
        })
    }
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
    pub screenshot_path: PathBuf,
    pub width: u32,
    pub height: u32,
    pub errors: usize,
    pub warnings: usize,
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

fn snapshot_cache_path(serial: &str) -> PathBuf {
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
    let safe: String = serial
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    base.join("papz-mobile").join(format!("snap_{safe}.json"))
}

fn save_cached_snapshot(serial: &str, snap: &UiSnapshot) {
    let path = snapshot_cache_path(serial);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(bytes) = serde_json::to_vec(snap) {
        let _ = atomic_write_file(&path, &bytes, 0o600);
    }
}

fn load_cached_snapshot(serial: &str) -> Option<UiSnapshot> {
    let path = snapshot_cache_path(serial);
    let meta = std::fs::metadata(&path).ok()?;
    let modified = meta.modified().ok()?;
    // Expire stale ref caches after 10 minutes so agents never tap stale UI positions.
    if modified.elapsed().ok()? > Duration::from_secs(600) {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Safely writes output artifacts using the symlink-refusing atomic writer.
pub fn save_output_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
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
    atomic_write_file(&resolved, bytes, 0o644)
        .map_err(|e| anyhow!("failed to write {}: {e}", resolved.display()))
}
