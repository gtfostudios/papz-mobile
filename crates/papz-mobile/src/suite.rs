//! Declarative TOML v1.1 / v2 test suite runner (`papz-mobile test`) and single-call CLI batch
//! runner (`papz-mobile batch`), sharing `MobileSession` with the MCP server.
//!
//! Supports v1 backwards-compatible `[[step]]` files plus v2 relational/regex `selector`,
//! cycle-guarded `include` subflows (max depth 8), `when` guards, `retry`/`repeat`,
//! event-driven `[[watcher]]` popup dismissal, `$SECRET:ENV_VAR` zero-echo substitution,
//! `deadline_ms` with 3s transport headroom, performance/visual/takeover assertions, and
//! automatic crash-log attachment on failure.

use crate::session::{
    resolve_confined_output_path, ActiveDriver, AudioCaptureRequest, AudioRouteKind,
    DeviceSimulateAction, MobileSession, VoiceSpeakRequest,
};
use anyhow::{anyhow, bail, Context, Result};
use papz_mobile_adb::{AndroidDevice, AudioUsage, DetailedCrashEntry};
use papz_mobile_core::{
    CropRegion, DeviceDriver, Platform, SwipeDirection, TelemetryExt, UiSnapshot,
    VideoStreamConfig,
};
use papz_mobile_emu::EmulatorSensor;
use papz_mobile_media::{
    mux_h264_mp4, write_papztrace, GopRingBuffer, GopSnapshot, PapzTraceBundle, Pmv1Packet,
};
use papz_mobile_ui::{find_by_selector, UiSelector};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{watch, Mutex};

/// Maximum nested `include` depth for TOML v2 subflows.
pub const MAX_INCLUDE_DEPTH: usize = 8;

/// Transport headroom reserved when enforcing suite-level `deadline_ms` so the caller receives a
/// structured partial `SuiteReport` instead of a hard timeout kill.
pub const DEADLINE_HEADROOM_MS: u64 = 3_000;

fn default_watcher_action() -> String {
    "tap".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub struct TestSuiteFile {
    pub suite: SuiteMeta,
    #[serde(default)]
    pub watcher: Vec<PopupWatcher>,
    #[serde(default)]
    pub step: Vec<BatchStep>,
}

/// Included subflow file — allows either a full `[suite]` file or headerless `[[step]]` snippet.
#[derive(Debug, Clone, Deserialize)]
pub struct SubflowFile {
    #[serde(default)]
    pub suite: Option<SuiteMeta>,
    #[serde(default)]
    pub watcher: Vec<PopupWatcher>,
    #[serde(default)]
    pub step: Vec<BatchStep>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SuiteMeta {
    pub name: String,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub ios_package: Option<String>,
    #[serde(default)]
    pub stop_after: bool,
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    #[serde(default)]
    pub trace_on_failure: bool,
}

impl SuiteMeta {
    /// Returns the effective package / bundle identifier for `platform`.
    /// Picks `ios_package` on `Platform::Ios` falling back to `package`, and `package` on `Platform::Android`.
    #[must_use]
    pub fn effective_package(&self, platform: Platform) -> Option<&str> {
        let ios = self
            .ios_package
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let android = self
            .package
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match platform {
            Platform::Ios => ios.or(android),
            Platform::Android => android,
        }
    }
}

/// Event-driven popup/dialog watcher evaluated only on accessibility event/snapshot change or
/// before a step retries/fails (never blind periodic polling).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PopupWatcher {
    pub name: String,
    pub selector: UiSelector,
    #[serde(default = "default_watcher_action")]
    pub action: String,
    #[serde(default)]
    pub platform: Option<String>,
}

/// Conditional guard evaluated against the live UI tree before running a step.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct StepCondition {
    #[serde(default)]
    pub if_present: Option<UiSelector>,
    #[serde(default)]
    pub if_absent: Option<UiSelector>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BatchStep {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(rename = "ref", default)]
    pub ref_id: Option<String>,
    #[serde(default)]
    pub selector: Option<UiSelector>,
    #[serde(default)]
    pub include: Option<PathBuf>,
    #[serde(default)]
    pub retry: Option<u32>,
    #[serde(default)]
    pub retry_delay_ms: Option<u64>,
    #[serde(default)]
    pub repeat: Option<u32>,
    #[serde(default)]
    pub when: Option<StepCondition>,
    #[serde(default)]
    pub x: Option<i32>,
    #[serde(default)]
    pub y: Option<i32>,
    #[serde(default)]
    pub long_press_ms: Option<u32>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub clear: bool,
    #[serde(default)]
    pub submit: bool,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u32>,
    #[serde(default)]
    pub max_scrolls: Option<usize>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub package: Option<String>,
    #[serde(default)]
    pub ios_package: Option<String>,
    #[serde(default)]
    pub activity: Option<String>,
    #[serde(default)]
    pub orientation: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub poll_ms: Option<u64>,
    #[serde(default)]
    pub absent: bool,
    #[serde(default)]
    pub max_errors: Option<usize>,
    #[serde(default)]
    pub max_warnings: Option<usize>,
    #[serde(default)]
    pub include_wcag: bool,
    #[serde(default)]
    pub strict_density: bool,
    #[serde(default)]
    pub baseline: Option<PathBuf>,
    #[serde(default)]
    pub min_ssim: Option<f64>,
    #[serde(default)]
    pub region: Option<CropRegion>,
    #[serde(default)]
    pub diff_out: Option<PathBuf>,
    #[serde(default)]
    pub html_out: Option<PathBuf>,
    #[serde(default)]
    pub max_jank_pct: Option<f32>,
    #[serde(default)]
    pub max_ms: Option<u64>,
    #[serde(default)]
    pub cold: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub out: Option<PathBuf>,
    #[serde(default)]
    pub settle: bool,
    #[serde(default)]
    pub ms: Option<u64>,
    #[serde(default)]
    pub all: bool,
    // Sprint C: voice_speak, audio_capture, gpx_play, simulate, camera_inject
    #[serde(default)]
    pub wav_path: Option<PathBuf>,
    #[serde(default)]
    pub tone_hz: Option<f64>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub voice: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub rate: Option<f32>,
    #[serde(default)]
    pub pitch: Option<f32>,
    #[serde(default)]
    pub stt_provider: Option<String>,
    #[serde(default)]
    pub pad_ms: Option<u32>,
    #[serde(default)]
    pub snr_db: Option<f32>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub listen_reply: bool,
    #[serde(default)]
    pub reply_ms: Option<u32>,
    #[serde(default)]
    pub verify_tone_hz: Option<f64>,
    #[serde(default)]
    pub transcribe: bool,
    #[serde(default)]
    pub save_wav: Option<PathBuf>,
    #[serde(default)]
    pub usage: Option<String>,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub gpx_path: Option<PathBuf>,
    #[serde(default)]
    pub speed_mps: Option<f64>,
    #[serde(default)]
    pub step_ms: Option<u64>,
    #[serde(default)]
    pub max_points: Option<usize>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub finger_id: Option<i32>,
    #[serde(default)]
    pub remove: bool,
    #[serde(default)]
    pub sensor: Option<String>,
    #[serde(default)]
    pub values: Option<[f32; 3]>,
    #[serde(default)]
    pub hinge_angle_deg: Option<f32>,
    #[serde(default)]
    pub level_pct: Option<u8>,
    #[serde(default)]
    pub charging: bool,
    #[serde(default)]
    pub image_path: Option<PathBuf>,
}

impl BatchStep {
    /// Returns the effective package / bundle identifier for this step on `platform`.
    #[must_use]
    pub fn effective_package(&self, platform: Platform) -> Option<&str> {
        let ios = self
            .ios_package
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let android = self
            .package
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match platform {
            Platform::Ios => ios.or(android),
            Platform::Android => android,
        }
    }
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize)]
pub struct StepOutcome {
    pub index: usize,
    pub name: String,
    pub action: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SuiteReport {
    pub name: String,
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped: usize,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deadline_exceeded: bool,
    pub steps: Vec<StepOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_crashes: Vec<DetailedCrashEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_error: Option<String>,
}

/// Resolution result for `$SECRET:ENV_VAR` placeholders inside `text` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretResolution {
    /// Actual secret-substituted text sent strictly to the target device input.
    pub resolved: String,
    /// Safe display representation where every `$SECRET:VAR` is replaced with `[REDACTED:$SECRET:VAR]`.
    pub redacted_display: String,
    /// Raw resolved secret values used to guarantee zero accidental leakage in logs/errors.
    pub secret_values: Vec<String>,
    /// True when at least one `$SECRET:ENV_VAR` token was expanded.
    pub had_secret: bool,
}

impl SecretResolution {
    /// Scrubs any expanded secret value from `text` (defense-in-depth for error messages).
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        if !self.had_secret {
            return text.to_string();
        }
        let mut out = text.to_string();
        for secret in &self.secret_values {
            if !secret.is_empty() {
                out = out.replace(secret, "[REDACTED:$SECRET]");
            }
        }
        out
    }
}

/// Expands `$SECRET:ENV_VAR` tokens in `raw` using host `std::env::var`.
pub fn resolve_secret_text(raw: &str) -> Result<SecretResolution> {
    resolve_secret_text_with(raw, |var| std::env::var(var).ok())
}

/// Pure, testable `$SECRET:ENV_VAR` expander parameterized by a lookup function.
pub fn resolve_secret_text_with<F>(raw: &str, mut lookup: F) -> Result<SecretResolution>
where
    F: FnMut(&str) -> Option<String>,
{
    const PREFIX: &str = "$SECRET:";
    if !raw.contains(PREFIX) {
        return Ok(SecretResolution {
            resolved: raw.to_string(),
            redacted_display: raw.to_string(),
            secret_values: Vec::new(),
            had_secret: false,
        });
    }

    let mut resolved = String::with_capacity(raw.len());
    let mut redacted_display = String::with_capacity(raw.len());
    let mut secret_values = Vec::new();
    let mut rest = raw;

    while let Some(pos) = rest.find(PREFIX) {
        let (head, after_head) = rest.split_at(pos);
        resolved.push_str(head);
        redacted_display.push_str(head);

        let after_prefix = &after_head[PREFIX.len()..];
        let var_len = after_prefix
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if var_len == 0 {
            bail!("invalid $SECRET: placeholder (expected $SECRET:ENV_VAR_NAME)");
        }
        let var_name = &after_prefix[..var_len];
        let first_byte = var_name.as_bytes()[0];
        if !(first_byte.is_ascii_alphabetic() || first_byte == b'_') {
            bail!("invalid environment variable name in $SECRET:{var_name}");
        }

        let value = lookup(var_name).ok_or_else(|| {
            anyhow!("missing environment variable '{var_name}' referenced by $SECRET:{var_name}")
        })?;
        resolved.push_str(&value);
        redacted_display.push_str(&format!("[REDACTED:$SECRET:{var_name}]"));
        secret_values.push(value);
        rest = &after_prefix[var_len..];
    }

    resolved.push_str(rest);
    redacted_display.push_str(rest);

    Ok(SecretResolution {
        resolved,
        redacted_display,
        secret_values,
        had_secret: true,
    })
}

/// Evaluates a `StepCondition` against a snapshot. Returns `Ok(None)` when the step should run,
/// or `Ok(Some(reason))` when the step should be skipped.
#[must_use]
pub fn evaluate_when_condition(cond: &StepCondition, snap: &UiSnapshot) -> Option<String> {
    if let Some(sel) = &cond.if_present {
        if find_by_selector(snap, sel).is_none() {
            return Some("skipped (when.if_present not matched)".to_string());
        }
    }
    if let Some(sel) = &cond.if_absent {
        if find_by_selector(snap, sel).is_some() {
            return Some("skipped (when.if_absent matched)".to_string());
        }
    }
    None
}

/// Computes the effective step-dispatch deadline after reserving `DEADLINE_HEADROOM_MS`.
#[must_use]
pub fn compute_effective_deadline(started: Instant, deadline_ms: Option<u64>) -> Option<Instant> {
    deadline_ms.map(|ms| started + Duration::from_millis(ms.saturating_sub(DEADLINE_HEADROOM_MS)))
}

/// Parses an optional step or watcher `platform` filter (`"android"`, `"ios"`, or `"any"`,
/// case-insensitive). Returns `Ok(None)` when the step/watcher applies to all platforms.
pub fn parse_platform_filter(raw: Option<&str>) -> Result<Option<Platform>> {
    let Some(value) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match value.to_ascii_lowercase().as_str() {
        "android" => Ok(Some(Platform::Android)),
        "ios" => Ok(Some(Platform::Ios)),
        "any" => Ok(None),
        other => bail!(
            "invalid platform filter {other:?} (expected \"android\", \"ios\", or \"any\")"
        ),
    }
}

/// Validates static step configuration (`platform`, `retry`, `repeat`, `when`, `include` action consistency).
pub fn validate_step(step: &BatchStep) -> Result<()> {
    parse_platform_filter(step.platform.as_deref())?;
    if let Some(r) = step.repeat {
        if r == 0 || r > 100 {
            bail!("step `repeat` must be between 1 and 100 (got {r})");
        }
    }
    if let Some(retries) = step.retry {
        if retries > 20 {
            bail!("step `retry` must be <= 20 (got {retries})");
        }
    }
    if let Some(when) = &step.when {
        if when.if_present.is_none() && when.if_absent.is_none() {
            bail!("step `when` condition requires `if_present` and/or `if_absent`");
        }
    }
    let eff_action = effective_step_action(step);
    if eff_action.is_empty() {
        bail!("step requires `action` (or `include` path)");
    }
    Ok(())
}

fn effective_step_action(step: &BatchStep) -> &str {
    let trimmed = step.action.trim();
    if trimmed.is_empty() && step.include.is_some() {
        "include"
    } else {
        trimmed
    }
}

/// Normalizes and checks an `include` target against `active_includes` and `MAX_INCLUDE_DEPTH`.
pub fn load_included_subflow(
    include_path: &Path,
    base_dir: Option<&Path>,
    depth: usize,
    active_includes: &HashSet<PathBuf>,
) -> Result<(PathBuf, SubflowFile)> {
    if depth >= MAX_INCLUDE_DEPTH {
        bail!(
            "include max depth ({MAX_INCLUDE_DEPTH}) exceeded while loading {}",
            include_path.display()
        );
    }
    let joined = if include_path.is_absolute() {
        include_path.to_path_buf()
    } else if let Some(dir) = base_dir {
        dir.join(include_path)
    } else {
        include_path.to_path_buf()
    };
    let canonical = std::fs::canonicalize(&joined)
        .with_context(|| format!("failed to locate included subflow {}", joined.display()))?;
    if active_includes.contains(&canonical) {
        bail!(
            "include cycle detected for subflow {}",
            canonical.display()
        );
    }
    let raw = std::fs::read_to_string(&canonical)
        .with_context(|| format!("failed to read included subflow {}", canonical.display()))?;
    let parsed: SubflowFile = toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML subflow {}", canonical.display()))?;
    Ok((canonical, parsed))
}

pub fn load_toml_suite(path: &Path) -> Result<TestSuiteFile> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read test suite {}", path.display()))?;
    toml::from_str(&raw)
        .with_context(|| format!("failed to parse TOML test suite {}", path.display()))
}

pub fn parse_batch_steps(spec: &str) -> Result<Vec<BatchStep>> {
    let trimmed = spec.trim();
    let json_text = if let Some(file_path) = trimmed.strip_prefix('@') {
        std::fs::read_to_string(file_path)
            .with_context(|| format!("failed to read batch file {file_path}"))?
    } else {
        trimmed.to_string()
    };
    serde_json::from_str::<Vec<BatchStep>>(&json_text)
        .context("batch input must be a JSON array of step objects (or @path/to/steps.json)")
}

struct SuiteTraceRecorder {
    dev: AndroidDevice,
    ring: Arc<Mutex<GopRingBuffer>>,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl SuiteTraceRecorder {
    /// Best-effort background hardware H.264 `GopRingBuffer` recorder during Android suite runs.
    /// Skips cleanly on iOS and never fails the suite if the device or MediaCodec video stream is unavailable.
    async fn try_start(sess: &mut MobileSession, active_platform: Platform) -> Option<Self> {
        if active_platform != Platform::Android {
            return None;
        }
        let dev = sess.active_device(None).await.ok()?;
        let cfg = VideoStreamConfig {
            display_id: sess.active_display_id(),
            max_width: 720,
            max_fps: 30,
            bit_rate_bps: 2_500_000,
            codec: papz_mobile_core::VideoCodec::H264,
        };
        if dev.start_video_stream(&cfg).await.is_err() {
            return None;
        }
        let Ok(mut stream) = dev.connect_video_stream().await else {
            let _ = dev.stop_video_stream().await;
            return None;
        };

        let ring = Arc::new(Mutex::new(GopRingBuffer::default()));
        let ring_bg = Arc::clone(&ring);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    pkt = Pmv1Packet::read_async(&mut stream) => {
                        match pkt {
                            Ok(p) => {
                                ring_bg.lock().await.push(p);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Some(Self {
            dev,
            ring,
            stop_tx,
            task,
        })
    }

    async fn stop_and_snapshot(self) -> (String, GopSnapshot) {
        let serial = self.dev.serial().to_string();
        let _ = self.stop_tx.send(true);
        let _ = self.dev.stop_video_stream().await;
        if tokio::time::timeout(Duration::from_millis(1500), self.task)
            .await
            .is_err()
        {
            // Stream closed or stalled; video stream already stopped above.
        }
        let snap = self.ring.lock().await.snapshot();
        (serial, snap)
    }
}

fn default_failure_trace_path(suite_name: &str, base_dir: Option<&Path>) -> PathBuf {
    let slug: String = suite_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let stem = if slug.is_empty() {
        "suite_failure".to_string()
    } else {
        slug
    };
    let filename = format!("{stem}.papztrace");
    match base_dir {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(filename),
        _ => PathBuf::from(filename),
    }
}

async fn write_failure_trace_bundle(
    sess: &mut MobileSession,
    report: &mut SuiteReport,
    suite_package: Option<&str>,
    target_path: &Path,
    recorded: Option<(String, GopSnapshot)>,
) {
    let Ok(resolved_path) = resolve_confined_output_path(target_path) else {
        return;
    };

    let (device_serial, replay_mp4) = match recorded {
        Some((serial, gop)) => {
            let mp4 = if gop.frames.is_empty() {
                None
            } else {
                mux_h264_mp4(&gop).ok()
            };
            (serial, mp4)
        }
        None => {
            let serial = sess
                .active_driver(None)
                .await
                .map(|d| d.serial().to_string())
                .unwrap_or_else(|_| "unknown".to_string());
            (serial, None)
        }
    };

    let screenshot_webp = sess
        .screenshot(None, Some("webp"), None, Some(720), false, None)
        .await
        .ok()
        .map(|img| img.bytes);
    let ui_tree = sess
        .snapshot(None, false, false, None)
        .await
        .ok()
        .map(|(_, txt)| txt);
    let crashes_json = if !report.recent_crashes.is_empty() {
        serde_json::to_string_pretty(&report.recent_crashes).ok()
    } else if let Some(note) = report.diagnostic_note.as_deref() {
        serde_json::to_string_pretty(&serde_json::json!({
            "platform": "ios",
            "note": note,
        }))
        .ok()
    } else {
        None
    };

    let first_fail = report
        .steps
        .iter()
        .find(|s| !s.ok)
        .map(|s| format!("step #{} ({}): {}", s.index, s.name, s.detail))
        .unwrap_or_else(|| format!("suite {:?} failed", report.name));

    report.trace_path = Some(resolved_path.clone());
    let report_json = serde_json::to_string_pretty(report).ok();

    let bundle = PapzTraceBundle {
        device_serial,
        package: suite_package.map(ToString::to_string),
        reason: first_fail,
        created_at_ms: None,
        crash_count: report.recent_crashes.len(),
        replay_mp4,
        screenshot_webp,
        ui_tree,
        crashes_json,
        report_json,
    };

    if write_papztrace(&resolved_path, &bundle).is_err() {
        report.trace_path = None;
    }
}

pub async fn run_test_suite_with_base_dir(
    sess: &mut MobileSession,
    suite: &TestSuiteFile,
    base_dir: Option<&Path>,
    suite_file_path: Option<&Path>,
    continue_on_error: bool,
    trace_out: Option<&Path>,
) -> Result<SuiteReport> {
    let t0 = Instant::now();
    let active_platform = sess
        .active_driver(None)
        .await
        .map(|d| d.platform())
        .unwrap_or(Platform::Android);
    let effective_suite_pkg = suite
        .suite
        .effective_package(active_platform)
        .map(ToString::to_string);
    let effective_deadline = compute_effective_deadline(t0, suite.suite.deadline_ms);
    let mut active_includes = HashSet::new();
    if let Some(root_path) = suite_file_path {
        if let Ok(canon) = std::fs::canonicalize(root_path) {
            active_includes.insert(canon);
        }
    }

    let trace_target = trace_out.map(Path::to_path_buf).or_else(|| {
        if suite.suite.trace_on_failure {
            Some(default_failure_trace_path(&suite.suite.name, base_dir))
        } else {
            None
        }
    });

    // Best-effort background hardware H.264 GOP ring buffer recorder (Android-only; never fails the suite).
    let recorder = if trace_target.is_some() {
        SuiteTraceRecorder::try_start(sess, active_platform).await
    } else {
        None
    };

    let mut ctx = RunCtx {
        active_platform,
        suite_package: effective_suite_pkg.clone(),
        effective_deadline,
        deadline_ms: suite.suite.deadline_ms,
        deadline_exceeded: false,
        continue_on_error,
        steps: Vec::new(),
        next_idx: 1,
        watchers: suite.watcher.clone(),
        active_includes,
    };

    // 1. Optional suite-level package launch using the platform-resolved package / bundle ID.
    let mut abort_early = false;
    if let Some(pkg) = effective_suite_pkg.as_deref() {
        let s0 = Instant::now();
        match sess.launch(None, Some(pkg), None, None).await {
            Ok(_) => {
                let idx = ctx.alloc_idx();
                ctx.push(StepOutcome {
                    index: idx,
                    name: format!("launch:{pkg}"),
                    action: "launch".to_string(),
                    ok: true,
                    skipped: false,
                    skip_reason: None,
                    elapsed_ms: s0.elapsed().as_millis() as u64,
                    detail: format!("launched {pkg}"),
                });
            }
            Err(e) => {
                let idx = ctx.alloc_idx();
                ctx.push(StepOutcome {
                    index: idx,
                    name: format!("launch:{pkg}"),
                    action: "launch".to_string(),
                    ok: false,
                    skipped: false,
                    skip_reason: None,
                    elapsed_ms: s0.elapsed().as_millis() as u64,
                    detail: format!("{e:#}"),
                });
                if !continue_on_error {
                    abort_early = true;
                }
            }
        }
    }

    // 2. Execute top-level steps (supporting platform filters, include, repeat, retry, when, watchers, deadline).
    if !abort_early {
        execute_step_list(sess, &suite.step, base_dir, 0, &mut ctx).await;

        // 3. Optional stop_after teardown.
        if suite.suite.stop_after {
            if let Some(pkg) = effective_suite_pkg.as_deref() {
                let _ = sess.stop_app(None, pkg).await;
            }
        }
    }

    // 4. Stop background GOP recorder cleanly on all exit paths.
    let recorded = match recorder {
        Some(rec) => Some(rec.stop_and_snapshot().await),
        None => None,
    };

    // 5. Auto-attach failure diagnostics (Android crashes via ADB or iOS runner health/snapshot/syslog note).
    let any_failed = ctx.steps.iter().any(|s| !s.ok);
    let (recent_crashes, diagnostic_note) = if any_failed {
        collect_failure_diagnostics(sess, active_platform, effective_suite_pkg.as_deref()).await
    } else {
        (Vec::new(), None)
    };

    let mut report = finish_report(
        &suite.suite.name,
        t0,
        ctx.steps,
        ctx.deadline_exceeded,
        recent_crashes,
        diagnostic_note,
    );

    // 6. On failure with tracing enabled, write a redacted `.papztrace` bundle.
    if !report.ok {
        if let Some(target) = trace_target.as_deref() {
            write_failure_trace_bundle(
                sess,
                &mut report,
                effective_suite_pkg.as_deref(),
                target,
                recorded,
            )
            .await;
        }
    }

    Ok(report)
}

pub async fn run_batch_steps(
    sess: &mut MobileSession,
    batch_name: &str,
    items: &[BatchStep],
    continue_on_error: bool,
) -> Result<SuiteReport> {
    let t0 = Instant::now();
    let active_platform = sess
        .active_driver(None)
        .await
        .map(|d| d.platform())
        .unwrap_or(Platform::Android);
    let mut ctx = RunCtx {
        active_platform,
        suite_package: None,
        effective_deadline: None,
        deadline_ms: None,
        deadline_exceeded: false,
        continue_on_error,
        steps: Vec::with_capacity(items.len()),
        next_idx: 1,
        watchers: Vec::new(),
        active_includes: HashSet::new(),
    };
    execute_step_list(sess, items, None, 0, &mut ctx).await;

    let any_failed = ctx.steps.iter().any(|s| !s.ok);
    let (recent_crashes, diagnostic_note) = if any_failed {
        collect_failure_diagnostics(sess, active_platform, None).await
    } else {
        (Vec::new(), None)
    };
    Ok(finish_report(
        batch_name,
        t0,
        ctx.steps,
        ctx.deadline_exceeded,
        recent_crashes,
        diagnostic_note,
    ))
}

struct RunCtx {
    active_platform: Platform,
    suite_package: Option<String>,
    effective_deadline: Option<Instant>,
    deadline_ms: Option<u64>,
    deadline_exceeded: bool,
    continue_on_error: bool,
    steps: Vec<StepOutcome>,
    next_idx: usize,
    watchers: Vec<PopupWatcher>,
    active_includes: HashSet<PathBuf>,
}

impl RunCtx {
    fn alloc_idx(&mut self) -> usize {
        let i = self.next_idx;
        self.next_idx += 1;
        i
    }

    fn push(&mut self, outcome: StepOutcome) {
        self.steps.push(outcome);
    }

    fn check_deadline(&mut self) -> bool {
        if let Some(limit) = self.effective_deadline {
            if Instant::now() >= limit {
                if !self.deadline_exceeded {
                    self.deadline_exceeded = true;
                    let idx = self.alloc_idx();
                    self.push(StepOutcome {
                        index: idx,
                        name: "suite_deadline".to_string(),
                        action: "deadline".to_string(),
                        ok: false,
                        skipped: false,
                        skip_reason: None,
                        elapsed_ms: 0,
                        detail: format!(
                            "stopped cleanly before suite deadline ({}ms with {}ms transport headroom)",
                            self.deadline_ms.unwrap_or(0),
                            DEADLINE_HEADROOM_MS
                        ),
                    });
                }
                return true;
            }
        }
        false
    }
}

async fn collect_failure_diagnostics(
    sess: &mut MobileSession,
    active_platform: Platform,
    package: Option<&str>,
) -> (Vec<DetailedCrashEntry>, Option<String>) {
    match active_platform {
        Platform::Android => {
            let crashes = sess
                .collect_crashes_detailed(None, package, Some(5))
                .await
                .unwrap_or_default();
            (crashes, None)
        }
        Platform::Ios => {
            let note = collect_ios_failure_note(sess, package).await;
            (Vec::new(), Some(note))
        }
    }
}

async fn collect_ios_failure_note(sess: &mut MobileSession, package: Option<&str>) -> String {
    let driver = match sess.active_driver(None).await {
        Ok(d) => d,
        Err(_) => {
            return "iOS failure diagnostics unavailable (no active iOS driver); syslog/crash collection does not use Android ADB".to_string();
        }
    };
    let (serial, health_summary) = match driver {
        ActiveDriver::Ios(ios) => {
            let serial = ios.serial().to_string();
            let health = match ios
                .runner_client()
                .with_timeout(Duration::from_secs(2))
                .health()
                .await
            {
                Ok(h) => format!(
                    "ok={} model={} os={} bundle={}",
                    h.ok,
                    h.device_model.as_deref().unwrap_or("-"),
                    h.os_version.as_deref().unwrap_or("-"),
                    h.bundle_id.as_deref().or(package).unwrap_or("-"),
                ),
                Err(e) => format!("unreachable ({e})"),
            };
            (serial, health)
        }
        ActiveDriver::Remote(rem) if rem.platform() == Platform::Ios => {
            let serial = rem.serial().to_string();
            let health = format!(
                "remote={} model={} bundle={}",
                rem.endpoint_addr(),
                rem.info().model.as_deref().unwrap_or("-"),
                package.unwrap_or("-"),
            );
            (serial, health)
        }
        _ => {
            return "iOS failure diagnostics unavailable (active driver is not iOS); syslog/crash collection does not use Android ADB".to_string();
        }
    };
    let snap_summary = if let Some(s) = sess.last_snapshot() {
        format!(
            "pkg={} nodes={}",
            s.package.as_deref().unwrap_or("-"),
            s.nodes.len()
        )
    } else if let Ok((s, _)) = sess.snapshot(None, false, false, None).await {
        format!(
            "pkg={} nodes={}",
            s.package.as_deref().unwrap_or("-"),
            s.nodes.len()
        )
    } else {
        "unavailable".to_string()
    };
    format!(
        "iOS diagnostics (serial={serial}): runner_health=[{health_summary}]; snapshot=[{snap_summary}]; syslog/crash logs are not collected via Android ADB on iOS (inspect via `papz-mobile ios syslog` or Console.app)"
    )
}

fn watcher_matches_platform(watcher: &PopupWatcher, active_platform: Platform) -> bool {
    match parse_platform_filter(watcher.platform.as_deref()) {
        Ok(Some(target)) => target == active_platform,
        Ok(None) => true,
        Err(_) => false,
    }
}

/// Evaluates `[[watcher]]` entries applicable to `active_platform` once against a live snapshot.
/// Returns true if any watcher fired.
async fn evaluate_watchers_once(
    sess: &mut MobileSession,
    watchers: &[PopupWatcher],
    active_platform: Platform,
) -> bool {
    if !watchers
        .iter()
        .any(|w| watcher_matches_platform(w, active_platform))
    {
        return false;
    }
    let Ok((snap, _)) = sess.snapshot(None, false, false, None).await else {
        return false;
    };
    let mut fired = false;
    for w in watchers {
        if !watcher_matches_platform(w, active_platform) {
            continue;
        }
        if let Some(node) = find_by_selector(&snap, &w.selector) {
            let act = w.action.trim().to_ascii_lowercase();
            let res = if act == "back" {
                sess.press_key(None, "back").await.map(|_| ())
            } else {
                let (cx, cy) = node.bounds.center();
                sess.tap(None, None, Some((cx, cy)), None)
                    .await
                    .map(|_| ())
            };
            if res.is_ok() {
                fired = true;
                tokio::time::sleep(Duration::from_millis(120)).await;
                break;
            }
        }
    }
    fired
}

/// Event-driven watcher check: on Android, inspects the screen only if `EVENTS_GET` delivered new
/// window/toast events since the previous cursor (zero blind periodic polling). Skips cleanly on
/// iOS where Android `papz-helper.dex` events do not exist (watchers still evaluate on retry/failure).
async fn maybe_run_event_driven_watchers(
    sess: &mut MobileSession,
    watchers: &[PopupWatcher],
    active_platform: Platform,
) {
    if active_platform != Platform::Android
        || !watchers
            .iter()
            .any(|w| watcher_matches_platform(w, active_platform))
    {
        return;
    }
    if let Ok((_, events)) = sess.recent_events(None, None).await {
        if !events.is_empty() {
            let _ = evaluate_watchers_once(sess, watchers, active_platform).await;
        }
    }
}

fn execute_step_list<'a>(
    sess: &'a mut MobileSession,
    items: &'a [BatchStep],
    base_dir: Option<&'a Path>,
    depth: usize,
    ctx: &'a mut RunCtx,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
    Box::pin(async move {
        for step in items {
            if ctx.check_deadline() {
                return false;
            }
            if let Err(e) = validate_step(step) {
                let idx = ctx.alloc_idx();
                ctx.push(StepOutcome {
                    index: idx,
                    name: step
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("step_{idx}_invalid")),
                    action: effective_step_action(step).to_string(),
                    ok: false,
                    skipped: false,
                    skip_reason: None,
                    elapsed_ms: 0,
                    detail: format!("{e:#}"),
                });
                if !ctx.continue_on_error {
                    return false;
                }
                continue;
            }

            let eff_action = effective_step_action(step).to_ascii_lowercase();

            // Platform filter guard: cleanly skip steps targeting another OS before running
            // watchers, `when` snapshots, includes, or repeats.
            if let Ok(Some(target_plat)) = parse_platform_filter(step.platform.as_deref()) {
                if target_plat != ctx.active_platform {
                    let idx = ctx.alloc_idx();
                    let reason = format!(
                        "platform mismatch: step targets {}, device is {}",
                        target_plat, ctx.active_platform
                    );
                    ctx.push(StepOutcome {
                        index: idx,
                        name: step
                            .name
                            .clone()
                            .unwrap_or_else(|| format!("step_{idx}_{eff_action}")),
                        action: eff_action,
                        ok: true,
                        skipped: true,
                        skip_reason: Some(reason.clone()),
                        elapsed_ms: 0,
                        detail: reason,
                    });
                    continue;
                }
            }

            // Event-driven watcher check before running step (fires only when new events arrived).
            maybe_run_event_driven_watchers(sess, &ctx.watchers, ctx.active_platform).await;

            // Optional `when` conditional guard.
            if let Some(cond) = &step.when {
                let t0 = Instant::now();
                match sess.snapshot(None, false, true, None).await {
                    Ok((snap, _)) => {
                        if let Some(skip_reason) = evaluate_when_condition(cond, &snap) {
                            let idx = ctx.alloc_idx();
                            ctx.push(StepOutcome {
                                index: idx,
                                name: step
                                    .name
                                    .clone()
                                    .unwrap_or_else(|| format!("step_{idx}_{eff_action}")),
                                action: eff_action,
                                ok: true,
                                skipped: true,
                                skip_reason: Some(skip_reason.clone()),
                                elapsed_ms: t0.elapsed().as_millis() as u64,
                                detail: skip_reason,
                            });
                            continue;
                        }
                    }
                    Err(e) => {
                        let idx = ctx.alloc_idx();
                        ctx.push(StepOutcome {
                            index: idx,
                            name: step
                                .name
                                .clone()
                                .unwrap_or_else(|| format!("step_{idx}_{eff_action}")),
                            action: eff_action,
                            ok: false,
                            skipped: false,
                            skip_reason: None,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                            detail: format!("failed to evaluate `when` guard: {e:#}"),
                        });
                        if !ctx.continue_on_error {
                            return false;
                        }
                        continue;
                    }
                }
            }

            let repeat_count = step.repeat.unwrap_or(1).max(1);
            for rep in 0..repeat_count {
                if ctx.check_deadline() {
                    return false;
                }

                // `include` subflow expansion with cycle detection & max depth guard.
                if eff_action == "include" {
                    let t0 = Instant::now();
                    let Some(inc_path) = step.include.as_deref() else {
                        let idx = ctx.alloc_idx();
                        ctx.push(StepOutcome {
                            index: idx,
                            name: step
                                .name
                                .clone()
                                .unwrap_or_else(|| format!("step_{idx}_include")),
                            action: "include".to_string(),
                            ok: false,
                            skipped: false,
                            skip_reason: None,
                            elapsed_ms: 0,
                            detail: "include step requires `include` path".to_string(),
                        });
                        if !ctx.continue_on_error {
                            return false;
                        }
                        continue;
                    };

                    match load_included_subflow(inc_path, base_dir, depth, &ctx.active_includes) {
                        Ok((canon_path, subflow)) => {
                            let idx = ctx.alloc_idx();
                            let sub_label = subflow
                                .suite
                                .as_ref()
                                .map(|m| format!("{} ({})", m.name, inc_path.display()))
                                .unwrap_or_else(|| inc_path.display().to_string());
                            ctx.push(StepOutcome {
                                index: idx,
                                name: step
                                    .name
                                    .clone()
                                    .unwrap_or_else(|| format!("include:{}", inc_path.display())),
                                action: "include".to_string(),
                                ok: true,
                                skipped: false,
                                skip_reason: None,
                                elapsed_ms: t0.elapsed().as_millis() as u64,
                                detail: format!(
                                    "loaded subflow {sub_label} ({} steps)",
                                    subflow.step.len()
                                ),
                            });
                            let prev_watcher_len = ctx.watchers.len();
                            ctx.watchers.extend(subflow.watcher);
                            ctx.active_includes.insert(canon_path.clone());
                            let sub_base = canon_path.parent();
                            let keep_going =
                                execute_step_list(sess, &subflow.step, sub_base, depth + 1, ctx)
                                    .await;
                            ctx.active_includes.remove(&canon_path);
                            ctx.watchers.truncate(prev_watcher_len);
                            if !keep_going {
                                return false;
                            }
                        }
                        Err(e) => {
                            let idx = ctx.alloc_idx();
                            ctx.push(StepOutcome {
                                index: idx,
                                name: step
                                    .name
                                    .clone()
                                    .unwrap_or_else(|| format!("include:{}", inc_path.display())),
                                action: "include".to_string(),
                                ok: false,
                                skipped: false,
                                skip_reason: None,
                                elapsed_ms: t0.elapsed().as_millis() as u64,
                                detail: format!("{e:#}"),
                            });
                            if !ctx.continue_on_error {
                                return false;
                            }
                        }
                    }
                    continue;
                }

                // Normal step execution with retry + watcher recovery on failure.
                let idx = ctx.alloc_idx();
                let mut label = step
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("step_{idx}_{eff_action}"));
                if repeat_count > 1 {
                    label = format!("{label}[{}/{}]", rep + 1, repeat_count);
                }

                let max_retries = step.retry.unwrap_or(0);
                let retry_delay = Duration::from_millis(step.retry_delay_ms.unwrap_or(350));
                let step_t0 = Instant::now();
                let mut attempt = 0u32;
                let mut watcher_recovered = false;

                let final_res = loop {
                    let res = execute_step_inner(
                        sess,
                        step,
                        &eff_action,
                        ctx.active_platform,
                        ctx.suite_package.as_deref(),
                        base_dir,
                    )
                    .await;
                    match res {
                        Ok(detail) => break Ok((detail, attempt)),
                        Err(e) => {
                            // Evaluate [[watcher]] before retrying or failing.
                            let dismissed =
                                evaluate_watchers_once(sess, &ctx.watchers, ctx.active_platform)
                                    .await;
                            let can_retry = attempt < max_retries || (dismissed && !watcher_recovered);
                            if can_retry && !ctx.check_deadline() {
                                if dismissed && attempt >= max_retries {
                                    watcher_recovered = true;
                                } else {
                                    attempt += 1;
                                }
                                if !retry_delay.is_zero() {
                                    tokio::time::sleep(retry_delay).await;
                                }
                                continue;
                            }
                            break Err(e);
                        }
                    }
                };

                let outcome = match final_res {
                    Ok((detail, retries_used)) => {
                        let annotated = if retries_used > 0 {
                            format!("{detail} (after {retries_used} retries)")
                        } else {
                            detail
                        };
                        StepOutcome {
                            index: idx,
                            name: label,
                            action: eff_action.clone(),
                            ok: true,
                            skipped: false,
                            skip_reason: None,
                            elapsed_ms: step_t0.elapsed().as_millis() as u64,
                            detail: annotated,
                        }
                    }
                    Err(e) => StepOutcome {
                        index: idx,
                        name: label,
                        action: eff_action.clone(),
                        ok: false,
                        skipped: false,
                        skip_reason: None,
                        elapsed_ms: step_t0.elapsed().as_millis() as u64,
                        detail: format!("{e:#}"),
                    },
                };
                let failed = !outcome.ok;
                ctx.push(outcome);
                if failed && !ctx.continue_on_error {
                    return false;
                }
            }
        }
        true
    })
}

fn resolve_suite_relative_path(path: &Path, base_dir: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(dir) = base_dir {
        dir.join(path)
    } else {
        path.to_path_buf()
    }
}

async fn execute_step_inner(
    sess: &mut MobileSession,
    step: &BatchStep,
    action: &str,
    active_platform: Platform,
    suite_package: Option<&str>,
    base_dir: Option<&Path>,
) -> Result<String> {
    match action {
        "snap" | "snapshot" => {
            let (snap, _) = sess.snapshot(None, false, step.all, None).await?;
            Ok(format!(
                "pkg={} nodes={}",
                snap.package.as_deref().unwrap_or("-"),
                snap.nodes.len()
            ))
        }
        "wait_for" | "wait-for" => {
            let timeout = step.timeout_ms.unwrap_or(10_000);
            let poll = step.poll_ms.unwrap_or(350);
            let m = if let Some(sel) = &step.selector {
                sess.wait_for_selector(None, sel, timeout, poll).await?
            } else {
                let query = step
                    .query
                    .as_deref()
                    .or(step.text.as_deref())
                    .ok_or_else(|| anyhow!("wait_for step requires `selector` or `query`"))?;
                sess.wait_for(None, query, timeout, poll).await?
            };
            Ok(format!(
                "matched {} ({:?}) @({},{}) in {}ms",
                m.ref_id, m.label, m.center_x, m.center_y, m.elapsed_ms
            ))
        }
        "tap" | "click" => {
            let coords = match (step.x, step.y) {
                (Some(x), Some(y)) => Some((x, y)),
                _ => None,
            };
            let (tx, ty) = sess
                .tap_ex(
                    None,
                    step.ref_id.as_deref(),
                    step.selector.as_ref(),
                    coords,
                    false,
                    step.long_press_ms,
                )
                .await?;
            Ok(format!("tapped ({tx},{ty})"))
        }
        "type" | "input" => {
            let raw_text = step
                .text
                .as_deref()
                .ok_or_else(|| anyhow!("type step requires `text`"))?;
            let secret = resolve_secret_text(raw_text)?;
            let res = sess
                .type_text_ex(
                    None,
                    step.ref_id.as_deref(),
                    step.selector.as_ref(),
                    &secret.resolved,
                    step.clear,
                    step.submit,
                )
                .await;
            if let Err(e) = res {
                bail!("{}", secret.scrub(&format!("{e:#}")));
            }
            if secret.had_secret {
                Ok(format!("typed {}", secret.redacted_display))
            } else {
                Ok(format!("typed {} chars", secret.resolved.chars().count()))
            }
        }
        "scroll_to" | "scroll-to" => {
            let sel = if let Some(s) = step.selector.clone() {
                s
            } else {
                let text = step.text.clone().or_else(|| step.query.clone());
                if text.is_none() {
                    bail!("scroll_to step requires `selector` (or `text`/`query`)");
                }
                UiSelector {
                    text,
                    ..UiSelector::default()
                }
            };
            let dir = step
                .direction
                .as_deref()
                .and_then(SwipeDirection::parse)
                .unwrap_or(SwipeDirection::Up);
            let max_scrolls = step.max_scrolls.unwrap_or(6);
            let dur = step.duration_ms.unwrap_or(300);
            let m = sess.scroll_to(None, &sel, dir, max_scrolls, dur).await?;
            Ok(format!(
                "scrolled to {} ({:?}) @({},{}) in {} scrolls",
                m.ref_id, m.label, m.center_x, m.center_y, m.scrolls
            ))
        }
        "swipe" => {
            let dir = step
                .direction
                .as_deref()
                .and_then(SwipeDirection::parse)
                .ok_or_else(|| anyhow!("swipe step requires `direction` (up|down|left|right)"))?;
            let dur = step.duration_ms.unwrap_or(300);
            let (x1, y1, x2, y2) = sess.swipe(None, Some(dir), None, dur).await?;
            Ok(format!("swiped ({x1},{y1})->({x2},{y2})"))
        }
        "key" => {
            let k = step
                .key
                .as_deref()
                .ok_or_else(|| anyhow!("key step requires `key`"))?;
            let parsed = sess.press_key(None, k).await?;
            Ok(format!("key {parsed:?}"))
        }
        "back" => {
            let parsed = sess.press_key(None, "back").await?;
            Ok(format!("key {parsed:?}"))
        }
        "home" => {
            let parsed = sess.press_key(None, "home").await?;
            Ok(format!("key {parsed:?}"))
        }
        "clipboard" | "clipboard_set" | "clipboard-set" | "clipboard_get" | "clipboard-get" => {
            let wants_set = matches!(action, "clipboard_set" | "clipboard-set")
                || (action == "clipboard" && step.text.is_some());
            if wants_set {
                let raw_text = step
                    .text
                    .as_deref()
                    .ok_or_else(|| anyhow!("{action} step requires `text`"))?;
                let secret = resolve_secret_text(raw_text)?;
                if let Err(e) = sess.clipboard_set(None, &secret.resolved).await {
                    bail!("{}", secret.scrub(&format!("{e:#}")));
                }
                if secret.had_secret {
                    Ok(format!("clipboard set {}", secret.redacted_display))
                } else {
                    Ok(format!(
                        "clipboard set ({} chars)",
                        secret.resolved.chars().count()
                    ))
                }
            } else {
                let actual = sess.clipboard_get(None).await?;
                if let Some(expected) = step.query.as_deref() {
                    if !actual.contains(expected) {
                        bail!(
                            "clipboard assertion failed: expected {expected:?} in clipboard {actual:?}"
                        );
                    }
                    Ok(format!("clipboard matched {expected:?}"))
                } else {
                    Ok(format!("clipboard={actual:?}"))
                }
            }
        }
        "orientation" | "set_orientation" | "set-orientation" => {
            let mode = step
                .orientation
                .as_deref()
                .or(step.direction.as_deref())
                .or(step.text.as_deref())
                .ok_or_else(|| {
                    anyhow!(
                        "orientation step requires `orientation` (portrait|landscape|reverse-portrait|reverse-landscape|auto)"
                    )
                })?;
            sess.set_orientation(None, mode).await?;
            Ok(format!("orientation set to {mode}"))
        }
        "launch" => {
            let step_pkg = step.effective_package(active_platform);
            let pkg = if step_pkg.is_some() || step.uri.is_some() {
                step_pkg
            } else {
                suite_package
            };
            sess.launch(None, pkg, step.activity.as_deref(), step.uri.as_deref())
                .await?;
            Ok(format!(
                "launched {}",
                pkg.or(step.uri.as_deref()).unwrap_or("-")
            ))
        }
        "stop" => {
            let pkg = step
                .effective_package(active_platform)
                .or(suite_package)
                .ok_or_else(|| anyhow!("stop step requires `package`"))?;
            sess.stop_app(None, pkg).await?;
            Ok(format!("stopped {pkg}"))
        }
        "shot" | "screenshot" => {
            let out = step
                .out
                .as_deref()
                .ok_or_else(|| anyhow!("shot step requires `out` path"))?;
            let resolved_out = resolve_suite_relative_path(out, base_dir);
            let img = sess
                .screenshot(None, None, None, None, step.settle, Some(&resolved_out))
                .await?;
            Ok(format!(
                "saved {} ({}x{})",
                resolved_out.display(),
                img.width,
                img.height
            ))
        }
        "assert_text" | "assert-text" => {
            if let Some(sel) = &step.selector {
                return sess.assert_selector(None, sel, step.absent).await;
            }
            let text = step
                .text
                .as_deref()
                .or(step.query.as_deref())
                .ok_or_else(|| anyhow!("assert_text step requires `text` or `selector`"))?;
            sess.assert_text(None, text, step.absent).await
        }
        "assert_present" | "assert-present" => {
            if let Some(sel) = &step.selector {
                sess.assert_selector(None, sel, false).await
            } else {
                let text = step
                    .text
                    .as_deref()
                    .or(step.query.as_deref())
                    .ok_or_else(|| anyhow!("assert_present step requires `selector` or `text`"))?;
                sess.assert_text(None, text, false).await
            }
        }
        "assert_absent" | "assert-absent" => {
            if let Some(sel) = &step.selector {
                sess.assert_selector(None, sel, true).await
            } else {
                let text = step
                    .text
                    .as_deref()
                    .or(step.query.as_deref())
                    .ok_or_else(|| anyhow!("assert_absent step requires `selector` or `text`"))?;
                sess.assert_text(None, text, true).await
            }
        }
        "assert_audit" | "assert-audit" => {
            let report = sess
                .audit_with_options(
                    None,
                    papz_mobile_ui::AuditOptions {
                        include_wcag: step.include_wcag,
                        strict_density: step.strict_density,
                    },
                )
                .await?;
            let max_e = step.max_errors.unwrap_or(0);
            if report.errors > max_e {
                bail!(
                    "UI audit errors {} exceeded max_errors {}",
                    report.errors,
                    max_e
                );
            }
            if let Some(max_w) = step.max_warnings {
                if report.warnings > max_w {
                    bail!(
                        "UI audit warnings {} exceeded max_warnings {}",
                        report.warnings,
                        max_w
                    );
                }
            }
            Ok(format!(
                "audit ok (errors={} warnings={} wcag={})",
                report.errors,
                report.warnings,
                report.wcag_checks.len()
            ))
        }
        "assert_screenshot" | "assert-screenshot" | "assert_visual" | "assert-visual" => {
            let baseline = step
                .baseline
                .as_deref()
                .ok_or_else(|| anyhow!("{action} step requires `baseline` path"))?;
            let resolved_baseline = resolve_suite_relative_path(baseline, base_dir);
            let resolved_diff = step
                .diff_out
                .as_deref()
                .map(|p| resolve_suite_relative_path(p, base_dir));
            let resolved_html = step
                .html_out
                .as_deref()
                .map(|p| resolve_suite_relative_path(p, base_dir));
            let min_ssim = step.min_ssim.unwrap_or(0.95);
            let outcome = sess
                .visual_regression_ex(
                    None,
                    &resolved_baseline,
                    false,
                    step.region,
                    None,
                    resolved_diff.as_deref(),
                    resolved_html.as_deref(),
                )
                .await?;
            if !outcome.baseline_updated && outcome.mean_ssim < min_ssim {
                bail!(
                    "visual regression failed: mean_ssim={:.5} < min_ssim={:.5} (changed_blocks={}/{})",
                    outcome.mean_ssim,
                    min_ssim,
                    outcome.changed_blocks,
                    outcome.total_blocks
                );
            }
            Ok(format!(
                "screenshot ok (updated={} mean_ssim={:.5} min_ssim={:.5})",
                outcome.baseline_updated, outcome.mean_ssim, min_ssim
            ))
        }
        "reset_jank" | "reset-jank" => {
            let pkg = step.effective_package(active_platform).or(suite_package);
            let resolved_pkg = sess.reset_gfxinfo(None, pkg).await?;
            Ok(format!("reset gfxinfo for {resolved_pkg}"))
        }
        "assert_jank_pct_max" | "assert-jank-pct-max" => {
            let max_jank = step
                .max_jank_pct
                .ok_or_else(|| anyhow!("assert_jank_pct_max step requires `max_jank_pct`"))?;
            let pkg = step.effective_package(active_platform).or(suite_package);
            let stats = sess.collect_gfxinfo(None, pkg).await?;
            if stats.janky_pct > max_jank {
                bail!(
                    "jank assertion failed for {}: {:.2}% > max {:.2}% ({}/{} frames)",
                    stats.package,
                    stats.janky_pct,
                    max_jank,
                    stats.janky_frames,
                    stats.total_frames
                );
            }
            Ok(format!(
                "jank ok for {} ({:.2}% <= {:.2}%, {}/{} frames)",
                stats.package, stats.janky_pct, max_jank, stats.janky_frames, stats.total_frames
            ))
        }
        "assert_startup_ms_max" | "assert-startup-ms-max" => {
            let max_ms = step
                .max_ms
                .ok_or_else(|| anyhow!("assert_startup_ms_max step requires `max_ms`"))?;
            let target = match (
                step.effective_package(active_platform).or(suite_package),
                step.activity.as_deref(),
            ) {
                (Some(pkg), Some(act)) if active_platform == Platform::Android => {
                    format!("{pkg}/{act}")
                }
                (Some(pkg), _) => pkg.to_string(),
                (None, _) => bail!("assert_startup_ms_max requires `package` (or suite.package)"),
            };
            let metrics = sess.measure_startup(None, &target, step.cold).await?;
            if metrics.total_time_ms > max_ms {
                bail!(
                    "startup assertion failed for {}: {}ms > max {}ms (state={:?})",
                    metrics.component,
                    metrics.total_time_ms,
                    max_ms,
                    metrics.launch_state
                );
            }
            Ok(format!(
                "startup ok for {} ({}ms <= {}ms, state={:?})",
                metrics.component, metrics.total_time_ms, max_ms, metrics.launch_state
            ))
        }
        "assert_no_crashes" | "assert-no-crashes" => {
            let pkg = step.effective_package(active_platform).or(suite_package);
            if let Ok(ActiveDriver::Remote(rem)) = sess.active_driver(None).await {
                if let Ok(summary) = TelemetryExt::collect_telemetry(&rem, pkg).await {
                    if summary.recent_crashes > 0 {
                        bail!(
                            "remote crash assertion failed on {} ({}): telemetry reported {} recent crash(es) (pkg={})",
                            rem.serial(),
                            rem.platform(),
                            summary.recent_crashes,
                            summary.package.as_deref().or(pkg).unwrap_or("*")
                        );
                    }
                    return Ok(format!(
                        "confirmed 0 crashes via remote farm telemetry on {} (pkg={})",
                        rem.serial(),
                        summary.package.as_deref().or(pkg).unwrap_or("*")
                    ));
                }
                return Ok(format!(
                    "remote farm telemetry unavailable; no local ADB crash check applicable (pkg={})",
                    pkg.unwrap_or("*")
                ));
            }
            if active_platform == Platform::Ios {
                if let Ok(ActiveDriver::Ios(ios)) = sess.active_driver(None).await {
                    if let Ok(summary) = TelemetryExt::collect_telemetry(&ios, pkg).await {
                        if summary.recent_crashes > 0 {
                            bail!(
                                "iOS crash assertion failed: runner telemetry reported {} recent crash(es) (pkg={})",
                                summary.recent_crashes,
                                summary.package.as_deref().or(pkg).unwrap_or("*")
                            );
                        }
                        return Ok(format!(
                            "confirmed 0 iOS crashes via runner telemetry (pkg={})",
                            summary.package.as_deref().or(pkg).unwrap_or("*")
                        ));
                    }
                }
                return Ok(format!(
                    "iOS runner telemetry unavailable; no Android ADB crash check applicable (pkg={})",
                    pkg.unwrap_or("*")
                ));
            }
            let crashes = sess.collect_crashes_detailed(None, pkg, Some(10)).await?;
            if !crashes.is_empty() {
                let first = &crashes[0];
                let mut detail = first.crash_type.clone();
                if let Some(sig) = first.signal.as_deref() {
                    detail.push_str(&format!(", {sig}"));
                }
                if let Some(lib) = first.faulting_lib.as_deref() {
                    detail.push_str(&format!(", {lib}"));
                }
                bail!(
                    "crash assertion failed: found {} recent crash(es), latest [{:?} | {detail}] {} — {}",
                    crashes.len(),
                    first.kind,
                    first.package,
                    first.summary
                );
            }
            Ok(format!(
                "confirmed 0 crashes (pkg={})",
                pkg.unwrap_or("*")
            ))
        }
        "human_takeover" | "human-takeover" => {
            let reason = step
                .reason
                .as_deref()
                .or(step.text.as_deref())
                .unwrap_or("Human intervention requested by test suite");
            let timeout_secs = step.timeout_secs.unwrap_or(300);
            let outcome = sess
                .request_human_takeover(None, reason, timeout_secs)
                .await?;
            if !outcome.resolved {
                bail!(
                    "human_takeover timed out after {}ms (reason={:?})",
                    outcome.elapsed_ms,
                    outcome.reason
                );
            }
            Ok(format!(
                "human_takeover resolved in {}ms ({})",
                outcome.elapsed_ms, outcome.reason
            ))
        }
        "voice_speak" | "voice-speak" => {
            let route = match step.route.as_deref() {
                Some(r) => AudioRouteKind::from_str(r)?,
                None => AudioRouteKind::Auto,
            };
            let wav_path = step
                .wav_path
                .as_deref()
                .map(|p| resolve_suite_relative_path(p, base_dir));
            let save_wav = step
                .save_wav
                .as_deref()
                .map(|p| resolve_suite_relative_path(p, base_dir));
            let req = VoiceSpeakRequest {
                text: step.text.clone(),
                wav_path,
                tone_hz: step.tone_hz,
                duration_ms: step.duration_ms,
                provider: step.provider.clone(),
                voice: step.voice.clone(),
                lang: step.lang.clone(),
                rate: step.rate,
                pitch: step.pitch,
                package: step.package.clone().or_else(|| suite_package.map(ToString::to_string)),
                pad_ms: step.pad_ms,
                snr_db: step.snr_db,
                route,
                listen_reply: step.listen_reply,
                reply_ms: step.reply_ms.unwrap_or(3_000),
                verify_tone_hz: step.verify_tone_hz,
                transcribe: step.transcribe,
                stt_provider: step.stt_provider.clone(),
                save_wav,
            };
            let rep = sess.voice_speak(None, req).await?;
            let reply_info = rep
                .reply_report
                .as_ref()
                .map(|r| format!(" reply_rms={:.1}dBFS speech={}", r.rms_dbfs, r.has_speech))
                .unwrap_or_default();
            Ok(format!(
                "voice_speak route={} source={} injected={}ms{}",
                rep.route_used, rep.source, rep.injected_duration_ms, reply_info
            ))
        }
        "audio_capture" | "audio-capture" => {
            let usage = match step.usage.as_deref() {
                Some(u) => AudioUsage::from_str(u).map_err(|e| anyhow!("{e}"))?,
                None => AudioUsage::All,
            };
            let save_wav = step
                .save_wav
                .as_deref()
                .map(|p| resolve_suite_relative_path(p, base_dir));
            let req = AudioCaptureRequest {
                usage,
                duration_ms: step.duration_ms.unwrap_or(3_000),
                sample_rate: 16_000,
                package: step.package.clone().or_else(|| suite_package.map(ToString::to_string)),
                verify_tone_hz: step.verify_tone_hz,
                transcribe: step.transcribe,
                stt_provider: step.stt_provider.clone(),
                lang: step.lang.clone(),
                save_wav,
            };
            let cap = sess.audio_capture(None, req).await?;
            Ok(format!(
                "audio_capture usage={} dur={}ms rms={:.1}dBFS speech={}",
                cap.usage, cap.report.duration_ms, cap.report.rms_dbfs, cap.report.has_speech
            ))
        }
        "gpx_play" | "gpx-play" | "play_gpx" | "play-gpx" => {
            let raw_path = step
                .gpx_path
                .as_deref()
                .or(step.path.as_deref())
                .ok_or_else(|| anyhow!("gpx_play step requires `gpx_path` or `path`"))?;
            let resolved = resolve_suite_relative_path(raw_path, base_dir);
            let speed_mps = step.speed_mps.unwrap_or(10.0);
            let step_ms = step.step_ms.unwrap_or(500);
            let max_points = step.max_points.unwrap_or(50);
            let rep = sess
                .location_play_gpx(None, &resolved, speed_mps, step_ms, max_points)
                .await?;
            Ok(format!(
                "gpx_play backend={} played={}/{} fixes in {}ms",
                rep.backend, rep.fixes_played, rep.fixes_interpolated, rep.elapsed_ms
            ))
        }
        "simulate" | "device_simulate" | "device-simulate" => {
            let kind = step
                .kind
                .as_deref()
                .ok_or_else(|| {
                    anyhow!(
                        "simulate step requires `kind` (fingerprint|sensor|shake|posture|battery)"
                    )
                })?
                .trim()
                .to_ascii_lowercase();
            let sim_action = match kind.as_str() {
                "fingerprint" => DeviceSimulateAction::Fingerprint {
                    finger_id: step.finger_id.unwrap_or(1),
                    remove: step.remove,
                },
                "sensor" => {
                    let s_name = step
                        .sensor
                        .as_deref()
                        .ok_or_else(|| anyhow!("simulate sensor requires `sensor` name"))?;
                    let sensor = EmulatorSensor::from_str(s_name).map_err(|e| anyhow!("{e}"))?;
                    let values = step
                        .values
                        .ok_or_else(|| anyhow!("simulate sensor requires `values = [x, y, z]`"))?;
                    DeviceSimulateAction::Sensor { sensor, values }
                }
                "shake" => DeviceSimulateAction::Shake,
                "posture" => DeviceSimulateAction::Posture {
                    hinge_angle_deg: step.hinge_angle_deg.ok_or_else(|| {
                        anyhow!("simulate posture requires `hinge_angle_deg`")
                    })?,
                },
                "battery" => DeviceSimulateAction::Battery {
                    level_pct: step
                        .level_pct
                        .ok_or_else(|| anyhow!("simulate battery requires `level_pct`"))?,
                    charging: step.charging,
                },
                other => bail!(
                    "unsupported simulate kind {other:?} (expected fingerprint|sensor|shake|posture|battery)"
                ),
            };
            let rep = sess.device_simulate(None, sim_action).await?;
            Ok(format!(
                "simulate {} ({}): {}",
                rep.action, rep.backend, rep.detail
            ))
        }
        "camera_inject" | "camera-inject" => {
            let raw_path = step
                .image_path
                .as_deref()
                .or(step.path.as_deref())
                .ok_or_else(|| anyhow!("camera_inject step requires `image_path` or `path`"))?;
            let resolved = resolve_suite_relative_path(raw_path, base_dir);
            let rep = sess.camera_inject(None, &resolved).await?;
            Ok(format!(
                "camera_inject route={} injected={} bytes={} ({})",
                rep.route, rep.injected, rep.bytes, rep.detail
            ))
        }
        "sleep" | "wait" => {
            let ms = step.ms.or(step.duration_ms.map(u64::from)).unwrap_or(500);
            tokio::time::sleep(Duration::from_millis(ms.min(30_000))).await;
            Ok(format!("slept {ms}ms"))
        }
        other => bail!("unsupported step action {other:?}"),
    }
}

fn finish_report(
    name: &str,
    t0: Instant,
    steps: Vec<StepOutcome>,
    deadline_exceeded: bool,
    recent_crashes: Vec<DetailedCrashEntry>,
    diagnostic_note: Option<String>,
) -> SuiteReport {
    let skipped = steps.iter().filter(|s| s.skipped).count();
    let failed = steps.iter().filter(|s| !s.ok).count();
    let passed = steps.iter().filter(|s| s.ok && !s.skipped).count();
    SuiteReport {
        name: name.to_string(),
        ok: failed == 0 && !deadline_exceeded,
        passed,
        failed,
        skipped,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        deadline_exceeded,
        steps,
        recent_crashes,
        diagnostic_note,
        trace_path: None,
        video_path: None,
        video_bytes: None,
        video_error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use papz_mobile_core::{Platform, Rect, UiNode};

    #[test]
    fn parses_v1_toml_suite_and_json_batch() {
        let toml_src = r#"
[suite]
name = "companion-smoke"
package = "com.gtfostudios.papzmobile"

[[step]]
action = "wait_for"
query = "Listening on"
timeout_ms = 5000

[[step]]
action = "tap"
ref = "e11"

[[step]]
action = "assert_text"
text = "Expires in"
"#;
        let parsed: TestSuiteFile = toml::from_str(toml_src).expect("parse v1 toml");
        assert_eq!(parsed.suite.name, "companion-smoke");
        assert_eq!(parsed.step.len(), 3);
        assert_eq!(parsed.step[1].ref_id.as_deref(), Some("e11"));

        let batch = parse_batch_steps(r#"[{"action":"snap"},{"action":"tap","ref":"e5"}]"#)
            .expect("parse batch");
        assert_eq!(batch.len(), 2);
        assert_eq!(batch[1].ref_id.as_deref(), Some("e5"));
    }

    #[test]
    fn parses_v2_toml_suite_with_relational_selectors_watchers_and_perf_assertions() {
        let toml_src = r#"
[suite]
name = "checkout-v2"
package = "com.example.shop"
deadline_ms = 60000

[[watcher]]
name = "dismiss-cookies"
action = "tap"
[watcher.selector]
text = "Accept All"
role = "button"

[[step]]
name = "login-subflow"
include = "subflows/login.toml"

[[step]]
name = "type-password"
action = "type"
text = "$SECRET:SHOP_TEST_PASS"
retry = 2
retry_delay_ms = 250
[step.selector]
role = "input"
below = { text = "Password" }
[step.when]
if_present = { text = "Sign In" }

[[step]]
action = "reset_jank"

[[step]]
action = "scroll_to"
repeat = 2
[step.selector]
regex = "(?i)order #\\d+"

[[step]]
action = "assert_screenshot"
baseline = "baselines/cart.png"
min_ssim = 0.96
diff_out = "out/cart_diff.png"
[step.region]
x = 0
y = 100
width = 1080
height = 1800

[[step]]
action = "assert_jank_pct_max"
max_jank_pct = 5.0

[[step]]
action = "assert_startup_ms_max"
max_ms = 1200
cold = true

[[step]]
action = "assert_no_crashes"

[[step]]
action = "human_takeover"
reason = "Complete 2FA challenge"
timeout_secs = 180
"#;
        let parsed: TestSuiteFile = toml::from_str(toml_src).expect("parse v2 toml");
        assert_eq!(parsed.suite.name, "checkout-v2");
        assert_eq!(parsed.suite.deadline_ms, Some(60_000));
        assert_eq!(parsed.watcher.len(), 1);
        assert_eq!(parsed.watcher[0].name, "dismiss-cookies");
        assert_eq!(parsed.watcher[0].action, "tap");
        assert_eq!(parsed.step.len(), 9);

        assert_eq!(
            parsed.step[0].include.as_deref(),
            Some(Path::new("subflows/login.toml"))
        );
        assert_eq!(effective_step_action(&parsed.step[0]), "include");

        let s1 = &parsed.step[1];
        assert_eq!(s1.retry, Some(2));
        assert_eq!(s1.retry_delay_ms, Some(250));
        assert!(s1.selector.as_ref().unwrap().below.is_some());
        assert!(s1.when.as_ref().unwrap().if_present.is_some());

        let s3 = &parsed.step[3];
        assert_eq!(s3.repeat, Some(2));
        assert_eq!(
            s3.selector.as_ref().unwrap().regex.as_deref(),
            Some("(?i)order #\\d+")
        );

        let s4 = &parsed.step[4];
        assert_eq!(s4.min_ssim, Some(0.96));
        assert_eq!(s4.region.unwrap().height, 1800);

        assert_eq!(parsed.step[5].max_jank_pct, Some(5.0));
        assert_eq!(parsed.step[6].max_ms, Some(1200));
        assert!(parsed.step[6].cold);
        assert_eq!(parsed.step[8].timeout_secs, Some(180));

        for st in &parsed.step {
            validate_step(st).expect("step valid");
        }
    }

    #[test]
    fn secret_env_resolution_redacts_display_and_scrubs_errors() {
        let secret_val = "s3cr3t_P@ss_999";
        let res = resolve_secret_text_with("user:$SECRET:DEMO_PASS!", |k| {
            if k == "DEMO_PASS" {
                Some(secret_val.to_string())
            } else {
                None
            }
        })
        .expect("resolve secret");

        assert!(res.had_secret);
        assert_eq!(res.resolved, format!("user:{secret_val}!"));
        assert_eq!(res.redacted_display, "user:[REDACTED:$SECRET:DEMO_PASS]!");
        assert!(!res.redacted_display.contains(secret_val));

        let err_msg = format!("ADB failed while typing {secret_val}");
        let scrubbed = res.scrub(&err_msg);
        assert!(!scrubbed.contains(secret_val));
        assert!(scrubbed.contains("[REDACTED:$SECRET]"));

        // Missing variable returns clear error mentioning variable name.
        let missing = resolve_secret_text_with("$SECRET:MISSING_VAR_XYZ", |_| None)
            .expect_err("missing env var must fail");
        assert!(missing.to_string().contains("MISSING_VAR_XYZ"));

        // Plain text passes through unchanged with had_secret = false.
        let plain = resolve_secret_text_with("hello world", |_| None).expect("plain");
        assert!(!plain.had_secret);
        assert_eq!(plain.resolved, "hello world");
    }

    #[test]
    fn include_loader_detects_cycles_and_enforces_max_depth() {
        let dir = std::env::temp_dir().join(format!(
            "papz-mobile-suite-include-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let a_path = dir.join("a.toml");
        let b_path = dir.join("b.toml");
        std::fs::write(&a_path, "[[step]]\ninclude = \"b.toml\"\n").expect("write a");
        std::fs::write(&b_path, "[[step]]\naction = \"snap\"\n").expect("write b");

        let canon_a = std::fs::canonicalize(&a_path).expect("canon a");
        let mut active = HashSet::new();
        active.insert(canon_a.clone());

        // Self-cycle is rejected.
        let cyc = load_included_subflow(Path::new("a.toml"), Some(&dir), 0, &active)
            .expect_err("cycle must fail");
        assert!(cyc.to_string().contains("cycle"));

        // Valid include loads cleanly.
        let (canon_b, sub) = load_included_subflow(Path::new("b.toml"), Some(&dir), 0, &active)
            .expect("load b");
        assert_eq!(sub.step.len(), 1);
        assert_eq!(canon_b, std::fs::canonicalize(&b_path).unwrap());

        // Max depth guard rejects depth >= MAX_INCLUDE_DEPTH.
        let deep = load_included_subflow(
            Path::new("b.toml"),
            Some(&dir),
            MAX_INCLUDE_DEPTH,
            &active,
        )
        .expect_err("max depth must fail");
        assert!(deep.to_string().contains("max depth"));

        let _ = std::fs::remove_file(&a_path);
        let _ = std::fs::remove_file(&b_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn validates_when_retry_repeat_and_evaluates_conditions() {
        let bad_repeat = BatchStep {
            action: "snap".to_string(),
            repeat: Some(0),
            ..BatchStep::default()
        };
        assert!(validate_step(&bad_repeat).is_err());

        let bad_retry = BatchStep {
            action: "snap".to_string(),
            retry: Some(99),
            ..BatchStep::default()
        };
        assert!(validate_step(&bad_retry).is_err());

        let empty_when = BatchStep {
            action: "snap".to_string(),
            when: Some(StepCondition::default()),
            ..BatchStep::default()
        };
        assert!(validate_step(&empty_when).is_err());

        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example".to_string()),
            display_id: None,
            screen_width: 1080,
            screen_height: 2400,
            coord_unit: Some(papz_mobile_core::CoordUnit::PhysicalPx),
            scale_factor: Some(2.625),
            keyboard_visible: false,
            blocking_dialog: None,
            total_raw_nodes: 1,
            nodes: vec![UiNode {
                ref_id: "e1".to_string(),
                role: "button".to_string(),
                label: "Continue".to_string(),
                resource_id: "btn_continue".to_string(),
                content_desc: String::new(),
                class_name: "android.widget.Button".to_string(),
                package: "com.example".to_string(),
                bounds: Rect::new(100, 100, 400, 220),
                clickable: true,
                editable: false,
                scrollable: false,
                checkable: false,
                checked: false,
                focused: false,
                selected: false,
                enabled: true,
                password: false,
                depth: 1,
            }],
        };

        let run_cond = StepCondition {
            if_present: Some(UiSelector {
                text: Some("Continue".to_string()),
                ..UiSelector::default()
            }),
            if_absent: Some(UiSelector {
                text: Some("Error".to_string()),
                ..UiSelector::default()
            }),
        };
        assert!(evaluate_when_condition(&run_cond, &snap).is_none());

        let skip_cond = StepCondition {
            if_present: Some(UiSelector {
                text: Some("Missing".to_string()),
                ..UiSelector::default()
            }),
            if_absent: None,
        };
        assert!(evaluate_when_condition(&skip_cond, &snap).is_some());

        let skip_absent = StepCondition {
            if_present: None,
            if_absent: Some(UiSelector {
                text: Some("Continue".to_string()),
                ..UiSelector::default()
            }),
        };
        assert!(evaluate_when_condition(&skip_absent, &snap).is_some());
    }

    #[test]
    fn suite_trace_metadata_parses_and_serializes_cleanly() {
        let toml_src = r#"
[suite]
name = "checkout-trace"
package = "com.example.shop"
trace_on_failure = true

[[step]]
action = "snap"
"#;
        let parsed: TestSuiteFile = toml::from_str(toml_src).expect("parse trace suite");
        assert!(parsed.suite.trace_on_failure);
        assert_eq!(
            default_failure_trace_path(&parsed.suite.name, Some(Path::new("/tmp/out"))),
            PathBuf::from("/tmp/out/checkout-trace.papztrace")
        );

        let mut report = finish_report(
            "checkout-trace",
            Instant::now(),
            Vec::new(),
            false,
            Vec::new(),
            None,
        );
        let json_none = serde_json::to_value(&report).expect("serialize without trace");
        assert!(json_none.get("trace_path").is_none());

        report.trace_path = Some(PathBuf::from("/tmp/out/checkout-trace.papztrace"));
        let json_some = serde_json::to_value(&report).expect("serialize with trace");
        assert_eq!(
            json_some["trace_path"].as_str(),
            Some("/tmp/out/checkout-trace.papztrace")
        );
    }

    #[test]
    fn parses_v2_toml_suite_with_voice_speak_gpx_play_simulate_and_camera_inject() {
        let toml_src = r#"
[suite]
name = "voice-and-sensors-e2e"
package = "com.example.assistant"

[[step]]
name = "ask-weather"
action = "voice_speak"
text = "What is the weather in Sydney?"
provider = "android-native"
lang = "en-AU"
rate = 1.1
pitch = 0.95
stt_provider = "android-native"
route = "android-policy"
pad_ms = 150
snr_db = 20.0
listen_reply = true
reply_ms = 3500
verify_tone_hz = 440.0
transcribe = true
save_wav = "out/reply.wav"

[[step]]
name = "capture-talkback"
action = "audio_capture"
usage = "a11y"
duration_ms = 2500
lang = "en-US"
transcribe = true

[[step]]
name = "drive-route"
action = "gpx_play"
gpx_path = "routes/sydney.gpx"
speed_mps = 12.5
step_ms = 400
max_points = 30

[[step]]
name = "fold-half"
action = "simulate"
kind = "posture"
hinge_angle_deg = 90.0

[[step]]
name = "scan-qr"
action = "camera_inject"
image_path = "fixtures/qr.png"
"#;
        let parsed: TestSuiteFile = toml::from_str(toml_src).expect("parse sprint c suite");
        assert_eq!(parsed.suite.name, "voice-and-sensors-e2e");
        assert_eq!(parsed.step.len(), 5);

        let s0 = &parsed.step[0];
        assert_eq!(s0.action, "voice_speak");
        assert_eq!(s0.text.as_deref(), Some("What is the weather in Sydney?"));
        assert_eq!(s0.provider.as_deref(), Some("android-native"));
        assert_eq!(s0.lang.as_deref(), Some("en-AU"));
        assert_eq!(s0.rate, Some(1.1));
        assert_eq!(s0.pitch, Some(0.95));
        assert_eq!(s0.stt_provider.as_deref(), Some("android-native"));
        assert_eq!(s0.route.as_deref(), Some("android-policy"));
        assert_eq!(s0.pad_ms, Some(150));
        assert_eq!(s0.snr_db, Some(20.0));
        assert!(s0.listen_reply);
        assert_eq!(s0.reply_ms, Some(3500));
        assert_eq!(s0.verify_tone_hz, Some(440.0));
        assert!(s0.transcribe);
        assert_eq!(s0.save_wav.as_deref(), Some(Path::new("out/reply.wav")));

        let s1 = &parsed.step[1];
        assert_eq!(s1.action, "audio_capture");
        assert_eq!(s1.usage.as_deref(), Some("a11y"));
        assert_eq!(s1.duration_ms, Some(2500));
        assert_eq!(s1.lang.as_deref(), Some("en-US"));
        assert!(s1.transcribe);

        let s2 = &parsed.step[2];
        assert_eq!(s2.action, "gpx_play");
        assert_eq!(s2.gpx_path.as_deref(), Some(Path::new("routes/sydney.gpx")));
        assert_eq!(s2.speed_mps, Some(12.5));
        assert_eq!(s2.step_ms, Some(400));
        assert_eq!(s2.max_points, Some(30));

        let s3 = &parsed.step[3];
        assert_eq!(s3.action, "simulate");
        assert_eq!(s3.kind.as_deref(), Some("posture"));
        assert_eq!(s3.hinge_angle_deg, Some(90.0));

        let s4 = &parsed.step[4];
        assert_eq!(s4.action, "camera_inject");
        assert_eq!(s4.image_path.as_deref(), Some(Path::new("fixtures/qr.png")));

        for st in &parsed.step {
            validate_step(st).expect("step valid");
        }
    }

    #[test]
    fn compose_test_tag_deserializes_and_matches_in_suite_and_watchers() {
        let toml_src = r#"
[suite]
name = "compose-test-tag-suite"
package = "com.example.composeapp"

[[watcher]]
name = "dismiss-consent"
action = "tap"
selector = { test_tag = "consent_accept_btn" }

[[step]]
action = "wait_for"
[step.selector]
test_tag = "checkout_submit"

[[step]]
action = "tap"
[step.selector]
test_tag = "checkout_submit"
[step.when.if_present]
test_tag = "checkout_submit"
[step.when.if_absent]
test_tag = "error_banner"
"#;
        let parsed: TestSuiteFile = toml::from_str(toml_src).expect("parse compose test_tag suite");
        assert_eq!(parsed.watcher.len(), 1);
        assert_eq!(
            parsed.watcher[0].selector.test_tag.as_deref(),
            Some("consent_accept_btn")
        );
        assert_eq!(parsed.step.len(), 2);
        assert_eq!(
            parsed.step[0]
                .selector
                .as_ref()
                .and_then(|s| s.test_tag.as_deref()),
            Some("checkout_submit")
        );
        let when = parsed.step[1].when.as_ref().expect("when condition");
        assert_eq!(
            when.if_present
                .as_ref()
                .and_then(|s| s.test_tag.as_deref()),
            Some("checkout_submit")
        );
        assert_eq!(
            when.if_absent.as_ref().and_then(|s| s.test_tag.as_deref()),
            Some("error_banner")
        );

        for st in &parsed.step {
            validate_step(st).expect("step valid");
        }

        let snap = UiSnapshot {
            platform: Platform::Android,
            package: Some("com.example.composeapp".to_string()),
            display_id: None,
            screen_width: 1080,
            screen_height: 2400,
            coord_unit: Some(papz_mobile_core::CoordUnit::PhysicalPx),
            scale_factor: Some(2.625),
            keyboard_visible: false,
            blocking_dialog: None,
            total_raw_nodes: 2,
            nodes: vec![
                UiNode {
                    ref_id: "e1".to_string(),
                    role: "button".to_string(),
                    label: "Pay Now".to_string(),
                    resource_id: "checkout_submit".to_string(),
                    content_desc: String::new(),
                    class_name: "android.view.View".to_string(),
                    package: "com.example.composeapp".to_string(),
                    bounds: Rect::new(80, 1800, 1000, 1940),
                    clickable: true,
                    editable: false,
                    scrollable: false,
                    checkable: false,
                    checked: false,
                    focused: false,
                    selected: false,
                    enabled: true,
                    password: false,
                    depth: 2,
                },
                UiNode {
                    ref_id: "e2".to_string(),
                    role: "button".to_string(),
                    label: "Accept".to_string(),
                    resource_id: "com.example.composeapp:id/consent_accept_btn".to_string(),
                    content_desc: String::new(),
                    class_name: "android.view.View".to_string(),
                    package: "com.example.composeapp".to_string(),
                    bounds: Rect::new(80, 1500, 1000, 1620),
                    clickable: true,
                    editable: false,
                    scrollable: false,
                    checkable: false,
                    checked: false,
                    focused: false,
                    selected: false,
                    enabled: true,
                    password: false,
                    depth: 2,
                },
            ],
        };

        let matched = find_by_selector(
            &snap,
            parsed.step[0].selector.as_ref().expect("step selector"),
        )
        .expect("should match Compose bare test_tag");
        assert_eq!(matched.ref_id, "e1");

        let watcher_match = find_by_selector(&snap, &parsed.watcher[0].selector)
            .expect("should match package-qualified Compose test_tag");
        assert_eq!(watcher_match.ref_id, "e2");

        assert!(evaluate_when_condition(when, &snap).is_none());
    }

    #[test]
    fn suite_meta_effective_package_and_platform_filters_work_cleanly() {
        let meta = SuiteMeta {
            name: "cross-platform".to_string(),
            package: Some("com.example.android".to_string()),
            ios_package: Some("com.example.ios".to_string()),
            stop_after: false,
            deadline_ms: None,
            trace_on_failure: false,
        };
        assert_eq!(
            meta.effective_package(Platform::Android),
            Some("com.example.android")
        );
        assert_eq!(meta.effective_package(Platform::Ios), Some("com.example.ios"));

        let fallback_meta = SuiteMeta {
            name: "fallback".to_string(),
            package: Some("com.example.shared".to_string()),
            ios_package: None,
            stop_after: false,
            deadline_ms: None,
            trace_on_failure: false,
        };
        assert_eq!(
            fallback_meta.effective_package(Platform::Ios),
            Some("com.example.shared")
        );

        assert_eq!(parse_platform_filter(None).unwrap(), None);
        assert_eq!(parse_platform_filter(Some("any")).unwrap(), None);
        assert_eq!(parse_platform_filter(Some("ANY")).unwrap(), None);
        assert_eq!(
            parse_platform_filter(Some("Android")).unwrap(),
            Some(Platform::Android)
        );
        assert_eq!(
            parse_platform_filter(Some("iOS")).unwrap(),
            Some(Platform::Ios)
        );
        assert!(parse_platform_filter(Some("windows")).is_err());

        let bad_step = BatchStep {
            action: "snap".to_string(),
            platform: Some("symbian".to_string()),
            ..BatchStep::default()
        };
        assert!(validate_step(&bad_step).is_err());
    }

    async fn spawn_mock_ios_runner_for_suite(
        button_h: u32,
    ) -> (
        std::net::SocketAddr,
        Arc<std::sync::Mutex<Vec<(String, String)>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::io::Cursor;
        use std::sync::Mutex as StdMutex;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let img = image::RgbaImage::from_pixel(384, 512, image::Rgba([24, 24, 27, 255]));
        let mut png_bytes = Vec::new();
        img.write_to(&mut Cursor::new(&mut png_bytes), image::ImageFormat::Png)
            .expect("encode mock PNG");
        let png_bytes = Arc::new(png_bytes);

        let recorded_calls: Arc<StdMutex<Vec<(String, String)>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let clipboard_state: Arc<StdMutex<String>> =
            Arc::new(StdMutex::new("initial-clip".to_string()));
        let active_bundle: Arc<StdMutex<String>> =
            Arc::new(StdMutex::new("com.example.initial".to_string()));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock PapzIosRunner");
        let addr = listener.local_addr().expect("local_addr");

        let calls_srv = Arc::clone(&recorded_calls);
        let clip_srv = Arc::clone(&clipboard_state);
        let bundle_srv = Arc::clone(&active_bundle);
        let png_srv = Arc::clone(&png_bytes);

        let handle = tokio::spawn(async move {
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
                                                "label": "Continue",
                                                "enabled": true,
                                                "hittable": true,
                                                "frame": { "x": 20, "y": 80, "width": 120, "height": button_h },
                                                "children": []
                                            },
                                            {
                                                "element_type": "XCUIElementTypeTextField",
                                                "identifier": "email_field",
                                                "label": "Email",
                                                "enabled": true,
                                                "hittable": true,
                                                "frame": { "x": 16, "y": 20, "width": 160, "height": 48 },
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

        (addr, recorded_calls, handle)
    }

    #[tokio::test]
    async fn cross_platform_toml_suite_runs_on_mock_ios_and_skips_android_steps() {
        use papz_mobile_core::MobileConfig;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        // 1. Mock ADB listener that MUST receive zero connections during the entire iOS suite run.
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

        // 2. Mock iOS DirectRunner with HIG-compliant 48pt controls so assert_audit passes.
        let (ios_addr, recorded_calls, mock_ios) = spawn_mock_ios_runner_for_suite(48).await;

        let dir = std::env::temp_dir().join(format!(
            "papz-suite-ios-e2e-{}-{}",
            std::process::id(),
            papz_mobile_core::now_unix_secs()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir suite test dir");

        let mut cfg = MobileConfig::default();
        cfg.adb.host = adb_addr.ip().to_string();
        cfg.adb.port = adb_addr.port();
        cfg.ios.runner_addr = Some(ios_addr.to_string());
        cfg.capture.settle_quiet_ms = 20;
        cfg.capture.settle_timeout_ms = 100;

        let mut sess = MobileSession::new(cfg, None).expect("new session");
        sess.set_broker_managed(true);

        let toml_src = r#"
[suite]
name = "cross-platform-smoke"
package = "com.example.androidapp"
ios_package = "com.example.iosapp"
stop_after = true

[[watcher]]
name = "android-only-watcher"
platform = "android"
action = "tap"
[watcher.selector]
text = "Allow"

[[watcher]]
name = "ios-watcher"
platform = "ios"
action = "tap"
[watcher.selector]
text = "Not Now"

[[step]]
name = "android-only-settings"
platform = "android"
action = "tap"
ref = "e99"

[[step]]
name = "shared-snap"
platform = "any"
action = "snap"

[[step]]
name = "ios-wait"
platform = "ios"
action = "wait_for"
query = "Continue"
timeout_ms = 2000

[[step]]
name = "shared-tap"
action = "tap"
[step.selector]
text = "Continue"

[[step]]
name = "shared-type"
action = "type"
text = "tester@example.com"
clear = true
submit = false
[step.selector]
resource_id = "email_field"

[[step]]
name = "shared-swipe"
action = "swipe"
direction = "up"

[[step]]
name = "ios-clipboard-set"
platform = "ios"
action = "clipboard"
text = "cross-platform-clip"

[[step]]
name = "ios-clipboard-get"
platform = "ios"
action = "clipboard"
query = "cross-platform-clip"

[[step]]
name = "ios-orientation"
platform = "ios"
action = "orientation"
orientation = "landscape"

[[step]]
name = "shared-back"
action = "back"

[[step]]
name = "shared-key"
action = "key"
key = "enter"

[[step]]
name = "shared-home"
action = "home"

[[step]]
name = "shared-screenshot"
action = "screenshot"
out = "out/ios_shot.webp"

[[step]]
name = "shared-assert-visual"
action = "assert_visual"
baseline = "baselines/ios_screen.png"
min_ssim = 0.99

[[step]]
name = "shared-assert-text"
action = "assert_text"
text = "Continue"

[[step]]
name = "shared-assert-audit"
action = "assert_audit"
max_errors = 0
"#;
        let suite: TestSuiteFile = toml::from_str(toml_src).expect("parse cross-platform toml");
        let report = run_test_suite_with_base_dir(&mut sess, &suite, Some(&dir), None, false, None)
            .await
            .expect("run cross-platform suite on iOS");

        assert!(report.ok, "suite failed: {:?}", report.steps);
        assert_eq!(report.failed, 0);
        assert_eq!(report.skipped, 1);
        assert!(report.recent_crashes.is_empty());
        assert!(report.diagnostic_note.is_none());

        // Suite-level launch MUST select `ios_package`, not Android `package`.
        assert_eq!(report.steps[0].name, "launch:com.example.iosapp");
        assert!(report.steps[0].ok);
        assert!(!report.steps[0].skipped);

        // Android-only step MUST be skipped cleanly with the exact platform mismatch reason.
        let skipped_step = report
            .steps
            .iter()
            .find(|s| s.name == "android-only-settings")
            .expect("android-only step outcome");
        assert!(skipped_step.ok);
        assert!(skipped_step.skipped);
        assert_eq!(
            skipped_step.skip_reason.as_deref(),
            Some("platform mismatch: step targets android, device is ios")
        );

        // Verify mock iOS runner received `com.example.iosapp` launch & terminate, never Android pkg.
        {
            let calls = recorded_calls.lock().unwrap();
            assert!(
                calls
                    .iter()
                    .any(|(req, body)| req == "POST /app/launch" && body.contains("com.example.iosapp")),
                "expected POST /app/launch for com.example.iosapp, got {calls:?}"
            );
            assert!(
                !calls
                    .iter()
                    .any(|(_, body)| body.contains("com.example.androidapp")),
                "Android package must never be sent to iOS runner"
            );
            assert!(
                calls
                    .iter()
                    .any(|(req, body)| req == "POST /app/terminate" && body.contains("com.example.iosapp")),
                "expected stop_after to terminate com.example.iosapp"
            );
        }
        assert!(dir.join("out/ios_shot.webp").exists());
        assert!(dir.join("baselines/ios_screen.png").exists());

        // Failure diagnostics & `trace_on_failure` on iOS must never fail with an Android ADB error.
        let failing_toml = r#"
[suite]
name = "ios-failure-trace"
package = "com.example.androidapp"
ios_package = "com.example.iosapp"
trace_on_failure = true

[[step]]
name = "missing-text"
action = "assert_text"
text = "DefinitelyNotOnScreen"
"#;
        let failing_suite: TestSuiteFile = toml::from_str(failing_toml).expect("parse failing toml");
        let fail_report =
            run_test_suite_with_base_dir(&mut sess, &failing_suite, Some(&dir), None, false, None)
                .await
                .expect("failing suite on iOS must return clean SuiteReport");

        assert!(!fail_report.ok);
        assert_eq!(fail_report.failed, 1);
        assert!(fail_report.recent_crashes.is_empty());
        let note = fail_report
            .diagnostic_note
            .as_deref()
            .expect("iOS failure diagnostic_note must be attached");
        assert!(note.contains("runner_health=[ok=true"));
        assert!(note.contains("iPad7,5"));
        assert!(note.contains("17.7.11"));
        assert!(note.contains("syslog"));
        let trace_path = fail_report
            .trace_path
            .as_deref()
            .expect("iOS trace_on_failure must write .papztrace bundle cleanly");
        assert!(trace_path.exists());

        // Zero ADB connections across both passing and failing iOS suite runs.
        assert_eq!(
            adb_hits.load(Ordering::SeqCst),
            0,
            "iOS suite execution and failure diagnostics must never touch ADB"
        );

        mock_adb.abort();
        mock_ios.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
