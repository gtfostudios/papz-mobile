//! Stateful mobile automation session shared by both the MCP server and the QA CLI.
//!
//! Manages device selection, exclusive RAII `flock` leases, PolicyGuard checks, previous
//! `UiSnapshot` state (for `diff: true` and `tap(ref_id)`), and `dHash` settle waits.

use anyhow::{anyhow, bail, Context, Result};
use papz_mobile_core::{atomic_write_file, ensure_confined_output_path};
use papz_mobile_adb::{AdbClient, AndroidDevice};
use papz_mobile_core::{
    default_lease_store_path, default_local_approver_key_path, now_unix_secs, DeviceDetails,
    DeviceInfo, DeviceLease, DeviceState, LeaseScope, LocalApproverKey, MobileConfig, MobileKey,
    PolicyGuard, SessionLeaseStore, SwipeDirection, TrustedApprover, UiSnapshot,
};
use papz_mobile_proto::{default_paired_store_path, PairedDeviceStore};
use papz_mobile_flutter::{
    connect_via_adb, format_widget_tree, FlutterVmSummary, FlutterWidgetNode, HotReloadReport,
};
use papz_mobile_ui::{
    annotate_set_of_mark, audit_mobile_ui, compare_visual_regression, compute_dhash,
    dhash_distance, encode_for_agent, format_snapshot, format_snapshot_diff, parse_android_ui_xml,
    wrap_preencoded_webp, AnnotatedScreen, EncodedImage, MobileAuditReport, ParseUiOptions,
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
        })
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

    /// Resolves a semantic ref (`e12` / `12`) from memory or from the cross-process CLI ref cache.
    fn resolve_cached_ref(&mut self, serial: &str, ref_id: &str) -> Result<(i32, i32)> {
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
        Ok(node.bounds.center())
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
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("tap", &dev).await?;

        let (x, y) = if let Some(r) = ref_id {
            self.resolve_cached_ref(dev.serial(), r)?
        } else if let Some((x, y)) = coords {
            (x, y)
        } else {
            bail!("tap requires either ref_id or (x, y) coordinates");
        };

        if let Some(ms) = long_press_ms {
            dev.long_press(x, y, ms).await?;
        } else {
            dev.tap(x, y).await?;
        }
        Ok((x, y))
    }

    /// Types text into the focused input (optionally tapping `ref_id` first and pressing Enter).
    pub async fn type_text(
        &mut self,
        serial_override: Option<&str>,
        ref_id: Option<&str>,
        text: &str,
        submit: bool,
    ) -> Result<()> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("type", &dev).await?;

        if let Some(r) = ref_id {
            let (x, y) = self.resolve_cached_ref(dev.serial(), r)?;
            dev.tap(x, y).await?;
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        dev.input_text(text).await?;
        if submit {
            dev.key_event(MobileKey::Enter).await?;
        }
        Ok(())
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

    pub async fn audit(&mut self, serial_override: Option<&str>) -> Result<MobileAuditReport> {
        let dev = self.active_device(serial_override).await?;
        let dpi = if let Some(cached) = self.last_density_dpi {
            cached
        } else {
            let d = dev.screen_density().await.unwrap_or(420);
            self.last_density_dpi = Some(d);
            d
        };
        let (snap, _) = self.snapshot(serial_override, false, false, None).await?;
        Ok(audit_mobile_ui(&snap, dpi))
    }

    pub async fn visual_regression(
        &mut self,
        serial_override: Option<&str>,
        baseline_path: &Path,
        update_baseline: bool,
        heatmap_out: Option<&Path>,
    ) -> Result<VisualRegressionOutcome> {
        let current_png = self.capture_raw_png(serial_override, true).await?;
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
            });
        }

        let baseline_png = tokio::fs::read(baseline_path)
            .await
            .with_context(|| format!("failed to read baseline {}", baseline_path.display()))?;
        let diff = compare_visual_regression(&baseline_png, &current_png)?;
        let saved_heatmap = if let Some(path) = heatmap_out {
            save_output_bytes(path, &diff.heatmap_png)?;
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

    /// Runs an automated mobile QA sweep across (light/dark) × font_scales, capturing settled
    /// WebP screenshots and UI audit reports, then restores default light/1.0x settings.
    pub async fn qa_matrix(
        &mut self,
        serial_override: Option<&str>,
        out_dir: &Path,
        font_scales: &[f32],
    ) -> Result<Vec<QaMatrixEntry>> {
        let dev = self.active_device(serial_override).await?;
        self.enforce_mutation_policy("qa_matrix", &dev).await?;
        std::fs::create_dir_all(out_dir)?;

        let mut entries = Vec::new();
        for &dark in &[false, true] {
            let _ = dev.set_dark_mode(dark).await;
            for &scale in font_scales {
                let _ = dev.set_font_scale(scale).await;
                tokio::time::sleep(Duration::from_millis(450)).await;

                let theme = if dark { "dark" } else { "light" };
                let scale_slug = format!("{scale:.2}").replace('.', "_");
                let shot_path = out_dir.join(format!("{theme}_scale_{scale_slug}.webp"));
                let img = self
                    .screenshot(None, Some("webp"), None, None, true, Some(&shot_path))
                    .await?;
                let report = self.audit(None).await?;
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

        // Restore neutral display defaults so the dev phone isn't left in huge font / inverted theme.
        let _ = dev.set_font_scale(1.0).await;
        let _ = dev.set_dark_mode(false).await;
        Ok(entries)
    }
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
