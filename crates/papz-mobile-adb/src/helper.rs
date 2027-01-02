//! Fast on-device `app_process` DEX helper bridge over `localabstract:papz_mobile_helper`.
//!
//! Pushes the tiny (~33 KB) embedded `papz-helper.dex` to `/data/local/tmp/papz-helper.dex`
//! (`shell` UID, zero APK install, zero network sockets) for:
//! - `<10 ms` `InputManager.injectInputEvent` taps, double-taps, swipes, drags, and 2-finger pinches
//! - 3-tier Unicode/emoji text injection (`ACTION_SET_TEXT` / `KeyCharacterMap` / atomic clipboard paste)
//! - Multi-window `UiAutomation.getWindowsOnAllDisplays()` XML dumps (overlays, dialogs, IME)
//! - Fast on-device `UiAutomation.takeScreenshot()` PNG and WebP captures
//! - Zero-polling `OnAccessibilityEventListener` ring buffer for ephemeral Toasts & window transitions
//!
//! Every operation falls back cleanly to stock ADB commands where possible if the helper is unavailable.

use crate::client::AndroidDevice;
use crate::wire::{AdbError, MAX_BINARY_PAYLOAD_BYTES, MAX_TEXT_PAYLOAD_BYTES};
use base64::Engine;
use papz_mobile_core::{MobileKey, VideoCodec, VideoStreamConfig, VirtualDisplaySpec};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const HELPER_SOCKET_NAME: &str = "papz_mobile_helper";
pub const VIDEO_SOCKET_NAME: &str = "papz_mobile_video";
pub const AUDIO_SOCKET_NAME: &str = "papz_mobile_audio";
pub const HELPER_REMOTE_PATH: &str = "/data/local/tmp/papz-helper.dex";
pub const HELPER_EXPECTED_VERSION: &str = "0.8.0";
pub const HELPER_VERSION: &str = HELPER_EXPECTED_VERSION;
pub const HELPER_PROTOCOL_BANNER: &str = "PONG papz-helper v0.8.0";

const MAX_NATIVE_TTS_TEXT_CHARS: usize = 4_000;
const MAX_NATIVE_STT_PCM_BYTES: usize = 8 * 1024 * 1024;
/// TTL for skipping redundant `PING` checks in `ensure_helper()` on warm devices.
const HELPER_VERIFY_TTL: Duration = Duration::from_secs(15);
/// Idle TTL for pooled keep-alive sockets (kept strictly below the 30s Java `SO_TIMEOUT`).
const HELPER_POOL_IDLE_TTL: Duration = Duration::from_secs(22);
const HELPER_POOL_MAX_PER_DEVICE: usize = 4;

type HelperPoolKey = (String, u16, String);

fn helper_conn_pool() -> &'static Mutex<HashMap<HelperPoolKey, Vec<(TcpStream, Instant)>>> {
    static POOL: OnceLock<Mutex<HashMap<HelperPoolKey, Vec<(TcpStream, Instant)>>>> =
        OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn helper_verified_cache() -> &'static Mutex<HashMap<HelperPoolKey, (HelperStatus, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<HelperPoolKey, (HelperStatus, Instant)>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pool_pop_stream(key: &HelperPoolKey) -> Option<TcpStream> {
    let mut map = helper_conn_pool().lock().ok()?;
    let list = map.get_mut(key)?;
    let now = Instant::now();
    while let Some((stream, last_used)) = list.pop() {
        if now.duration_since(last_used) < HELPER_POOL_IDLE_TTL {
            return Some(stream);
        }
    }
    None
}

fn pool_push_stream(key: HelperPoolKey, stream: TcpStream) {
    if let Ok(mut map) = helper_conn_pool().lock() {
        let list = map.entry(key).or_default();
        let now = Instant::now();
        list.retain(|(_, ts)| now.duration_since(*ts) < HELPER_POOL_IDLE_TTL);
        if list.len() < HELPER_POOL_MAX_PER_DEVICE {
            list.push((stream, now));
        }
    }
}

fn invalidate_helper_caches(key: &HelperPoolKey) {
    if let Ok(mut map) = helper_conn_pool().lock() {
        map.remove(key);
    }
    if let Ok(mut cache) = helper_verified_cache().lock() {
        cache.remove(key);
    }
}

const HELPER_DEX_BYTES: &[u8] = include_bytes!("../assets/papz-helper.dex");

/// Computes the deterministic 64-bit FNV-1a hex digest of the embedded `papz-helper.dex`.
/// Matches `Main.computeFileFnv1a64Hex()` on-device so stale DEX builds refresh automatically.
#[must_use]
pub fn helper_dex_hash() -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in HELPER_DEX_BYTES {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// Returns the byte length of the embedded `papz-helper.dex` payload.
#[must_use]
pub const fn helper_dex_size() -> usize {
    HELPER_DEX_BYTES.len()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStatus {
    pub ok: bool,
    pub version: String,
    pub api: u32,
    pub input: bool,
    pub uiauto: bool,
    #[serde(default)]
    pub uiauto_err: String,
    #[serde(default)]
    pub banner: String,
    #[serde(default)]
    pub dex_hash: String,
    #[serde(default)]
    pub shell_ctx: bool,
    #[serde(default)]
    pub clipboard: bool,
    #[serde(default)]
    pub events: bool,
    #[serde(default)]
    pub vdisplays: usize,
    #[serde(default)]
    pub video_streaming: bool,
    #[serde(default)]
    pub audio_active: String,
    #[serde(default)]
    pub uhid: bool,
    #[serde(default)]
    pub uhid_devices: usize,
    #[serde(default)]
    pub display_power: bool,
    #[serde(default)]
    pub screen_powered_off: bool,
    #[serde(default)]
    pub inject_events_denied: bool,
}

/// Input injection backend mode for Android touch/keyboard events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputMode {
    /// Prefer `InputManager.injectInputEvent`, automatically falling back to kernel `/dev/uhid`
    /// when an OEM ROM (Xiaomi/Oppo/Vivo) rejects `INJECT_EVENTS`.
    #[default]
    Auto,
    /// Strictly use Android `InputManager.injectInputEvent`.
    Sdk,
    /// Strictly inject through kernel `/dev/uhid` virtual USB HID devices.
    Uhid,
}

impl fmt::Display for InputMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Sdk => f.write_str("sdk"),
            Self::Uhid => f.write_str("uhid"),
        }
    }
}

impl FromStr for InputMode {
    type Err = AdbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sdk" | "inject" => Ok(Self::Sdk),
            "uhid" | "hid" => Ok(Self::Uhid),
            other => Err(AdbError::ProtocolFail(format!(
                "invalid input mode {other:?}; expected auto, sdk, or uhid"
            ))),
        }
    }
}

/// Kernel `/dev/uhid` virtual USB HID device profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UhidKind {
    Touch,
    Keyboard,
    Mouse,
    Gamepad,
}

impl UhidKind {
    #[must_use]
    pub const fn as_helper_arg(self) -> &'static str {
        match self {
            Self::Touch => "touch",
            Self::Keyboard => "keyboard",
            Self::Mouse => "mouse",
            Self::Gamepad => "gamepad",
        }
    }
}

impl fmt::Display for UhidKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_helper_arg())
    }
}

/// Structured hardware, SoC, reflection-hook, and Android 18 readiness probe from `HW_PROBE`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwProbeReport {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub helper_version: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub manufacturer: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub device: String,
    #[serde(default)]
    pub hardware: String,
    #[serde(default)]
    pub board: String,
    #[serde(default)]
    pub soc_manufacturer: String,
    #[serde(default)]
    pub soc_model: String,
    #[serde(default)]
    pub abi: String,
    #[serde(default)]
    pub api: u32,
    #[serde(default)]
    pub release: String,
    #[serde(default)]
    pub codename: String,
    #[serde(default)]
    pub security_patch: String,
    #[serde(default)]
    pub uid: i32,
    #[serde(default)]
    pub shell_ctx: bool,
    #[serde(default)]
    pub input: bool,
    #[serde(default)]
    pub uiauto: bool,
    #[serde(default)]
    pub uhid_available: bool,
    #[serde(default)]
    pub display_power_available: bool,
    #[serde(default)]
    pub display_control_available: bool,
    #[serde(default)]
    pub power_manager_available: bool,
    #[serde(default)]
    pub display_window_listener_available: bool,
    #[serde(default)]
    pub desktop_mode_flag_supported: bool,
    #[serde(default)]
    pub audio_voice_comm_supported: bool,
    #[serde(default)]
    pub android18_lockfree_mq_safe: bool,
    #[serde(default)]
    pub inproc_codecs: Vec<String>,
    #[serde(default)]
    pub encoders: Vec<String>,
}

/// Android `AudioPolicy` playback capture usage selector (`MIX_ROLE_PLAYERS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioUsage {
    Media,
    Accessibility,
    Voice,
    #[default]
    All,
}

impl AudioUsage {
    /// Returns the exact `usage=<val>` argument accepted by `papz-helper.dex` `AudioBridge`.
    #[must_use]
    pub const fn as_helper_arg(self) -> &'static str {
        match self {
            Self::Media => "media",
            Self::Accessibility => "a11y",
            Self::Voice => "voice",
            Self::All => "all",
        }
    }
}

impl fmt::Display for AudioUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_helper_arg())
    }
}

impl FromStr for AudioUsage {
    type Err = AdbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "media" => Ok(Self::Media),
            "a11y" | "accessibility" | "talkback" => Ok(Self::Accessibility),
            "voice" | "voice_comm" | "voice_communication" => Ok(Self::Voice),
            "all" => Ok(Self::All),
            other => Err(AdbError::ProtocolFail(format!(
                "invalid audio usage {other:?}; expected media, a11y, voice, or all"
            ))),
        }
    }
}

/// Android `AudioPolicy` microphone injection capture preset selector (`MIX_ROLE_INJECTOR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioCapturePreset {
    Mic,
    VoiceRecognition,
    VoiceCommunication,
    #[default]
    All,
}

impl AudioCapturePreset {
    /// Returns the exact `preset=<val>` argument accepted by `papz-helper.dex` `AudioBridge`.
    #[must_use]
    pub const fn as_helper_arg(self) -> &'static str {
        match self {
            Self::Mic => "mic",
            Self::VoiceRecognition => "voice_rec",
            Self::VoiceCommunication => "voice_comm",
            Self::All => "all",
        }
    }
}

impl fmt::Display for AudioCapturePreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_helper_arg())
    }
}

impl FromStr for AudioCapturePreset {
    type Err = AdbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mic" => Ok(Self::Mic),
            "voice_rec" | "voice_recognition" => Ok(Self::VoiceRecognition),
            "voice_comm" | "voice_communication" => Ok(Self::VoiceCommunication),
            "all" => Ok(Self::All),
            other => Err(AdbError::ProtocolFail(format!(
                "invalid audio capture preset {other:?}; expected mic, voice_rec, voice_comm, or all"
            ))),
        }
    }
}

/// Configuration for `papz-helper.dex` `AudioPolicy` capture, injection, or duplex sessions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioPolicyConfig {
    pub usage: AudioUsage,
    pub preset: AudioCapturePreset,
    pub sample_rate: u32,
    pub channels: u16,
    pub uid: Option<u32>,
    pub max_secs: u32,
    /// When `true`, uses `ROUTE_FLAG_LOOP_BACK_RENDER` so device speakers keep playing audio
    /// while `papz-mobile` captures it simultaneously.
    #[serde(default)]
    pub render: bool,
}

impl Default for AudioPolicyConfig {
    fn default() -> Self {
        Self {
            usage: AudioUsage::All,
            preset: AudioCapturePreset::All,
            sample_rate: 16_000,
            channels: 1,
            uid: None,
            max_secs: 30,
            render: false,
        }
    }
}

/// Active helper-managed focus-isolated virtual display reported by `DISPLAY_LIST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDisplayInfo {
    pub display_id: u32,
    pub width: u32,
    pub height: u32,
    pub density_dpi: u32,
    pub frame_seq: u64,
}

/// Smart-diff WebP frame reply from the push `ImageReader` `SCREENCAP_WEBP` fast path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartFrame {
    pub seq: u64,
    pub unchanged: bool,
    pub webp: Option<Vec<u8>>,
}

/// Hardware or software `MediaCodec` video encoder entry reported by `ENCODERS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareEncoderInfo {
    pub mime: String,
    pub name: String,
    pub hardware: bool,
    pub width_align: u32,
    pub height_align: u32,
    pub max_width: u32,
    pub max_height: u32,
    pub low_latency: bool,
    /// 3-tier codec classification: `"hw"`, `"inproc_sw"` (Android 18 `c2.android.inproc.*`), or `"ipc_sw"`.
    #[serde(default)]
    pub tier: String,
}

/// Ephemeral accessibility event captured by `papz-helper.dex` (Toasts, notifications, windows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_opt_display_id"
    )]
    pub display_id: Option<u32>,
    pub event_type: String,
    pub package: String,
    pub text: String,
}

fn deserialize_opt_display_id<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<i64>::deserialize(deserializer)?;
    match raw {
        None => Ok(None),
        Some(v) if v < 0 => Ok(None),
        Some(v) => u32::try_from(v)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

/// Offline Android on-device TTS voice metadata reported by `TTS_VOICES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeTtsVoice {
    pub name: String,
    pub locale: String,
    pub quality: u32,
    pub latency: u32,
}

/// On-device Android TTS engine and offline voice catalog returned by `TTS_VOICES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeTtsCatalog {
    pub engine: String,
    pub voices: Vec<NativeTtsVoice>,
}

/// On-device Android TTS synthesized WAV audio returned by `TTS_SYNTH`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeTtsAudio {
    pub engine: String,
    pub sample_rate: u32,
    pub channels: u16,
    pub elapsed_ms: u64,
    pub wav_bytes: Vec<u8>,
}

/// On-device Android speech recognition engine and installed language summary returned by `STT_LANGUAGES`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSttInfo {
    pub engine: String,
    pub installed_languages: Vec<String>,
    pub supported_count: usize,
}

/// On-device Android speech recognition transcript returned by `STT_TRANSCRIBE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeSttResult {
    pub engine: String,
    pub elapsed_ms: u64,
    pub transcript: String,
}

/// Typed client wrapper speaking the `papz-helper.dex` v0.2 protocol over `localabstract:papz_mobile_helper`.
#[derive(Debug, Clone)]
pub struct HelperClient {
    device: AndroidDevice,
}

impl HelperClient {
    #[must_use]
    pub fn new(device: AndroidDevice) -> Self {
        Self { device }
    }

    #[must_use]
    pub fn device(&self) -> &AndroidDevice {
        &self.device
    }

    pub async fn ping(&self) -> Result<HelperStatus, AdbError> {
        self.device.helper_ping().await
    }

    pub async fn ensure_running(&self) -> Result<HelperStatus, AdbError> {
        self.device.ensure_helper().await
    }

    pub async fn quit(&self) -> Result<(), AdbError> {
        self.device.helper_quit().await
    }

    pub async fn tap(&self, x: i32, y: i32, duration_ms: u32) -> Result<(), AdbError> {
        self.device.helper_tap(x, y, duration_ms).await
    }

    pub async fn double_tap(&self, x: i32, y: i32) -> Result<(), AdbError> {
        self.device.helper_double_tap(x, y).await
    }

    pub async fn swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        self.device
            .helper_swipe(x1, y1, x2, y2, duration_ms)
            .await
    }

    pub async fn drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        self.device.helper_drag(x1, y1, x2, y2, duration_ms).await
    }

    pub async fn pinch(
        &self,
        cx: i32,
        cy: i32,
        start_dist: u32,
        end_dist: u32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        self.device
            .helper_pinch(cx, cy, start_dist, end_dist, duration_ms)
            .await
    }

    pub async fn type_text(&self, text: &str) -> Result<(), AdbError> {
        self.device.helper_type_utf8(text).await
    }

    pub async fn type_text_ex(&self, text: &str, clear: bool) -> Result<(), AdbError> {
        self.device.helper_type_utf8_ex(text, clear).await
    }

    pub async fn clipboard_get(&self) -> Result<String, AdbError> {
        self.device.helper_clipboard_get().await
    }

    pub async fn clipboard_set(&self, text: &str) -> Result<(), AdbError> {
        self.device.helper_clipboard_set(text).await
    }

    pub async fn hide_keyboard(&self) -> Result<(), AdbError> {
        self.device.helper_hide_keyboard().await
    }

    pub async fn recent_events(&self, since_seq: u64) -> Result<(u64, Vec<HelperEvent>), AdbError> {
        self.device.helper_recent_events(since_seq).await
    }

    pub async fn recent_events_for_display(
        &self,
        since_seq: u64,
        display_id: Option<u32>,
    ) -> Result<(u64, Vec<HelperEvent>), AdbError> {
        self.device
            .helper_recent_events_for_display(since_seq, display_id)
            .await
    }

    pub async fn screencap_png(&self) -> Result<Vec<u8>, AdbError> {
        self.device.helper_screencap_png().await
    }

    pub async fn screencap_webp(
        &self,
        max_dim: u32,
        quality: u8,
    ) -> Result<(u32, u32, Vec<u8>), AdbError> {
        self.device.helper_screencap_webp(max_dim, quality).await
    }

    pub async fn ui_xml(&self, display_id: Option<u32>) -> Result<String, AdbError> {
        self.device.helper_ui_xml_for_display(display_id).await
    }

    pub async fn create_virtual_display(
        &self,
        spec: &VirtualDisplaySpec,
    ) -> Result<u32, AdbError> {
        self.device.create_virtual_display(spec).await
    }

    pub async fn resize_virtual_display(
        &self,
        display_id: u32,
        width: u32,
        height: u32,
        dpi: u32,
    ) -> Result<(), AdbError> {
        self.device
            .resize_virtual_display(display_id, width, height, dpi)
            .await
    }

    pub async fn destroy_virtual_display(&self, display_id: u32) -> Result<(), AdbError> {
        self.device.destroy_virtual_display(display_id).await
    }

    pub async fn list_virtual_displays(&self) -> Result<Vec<VirtualDisplayInfo>, AdbError> {
        self.device.list_virtual_displays().await
    }

    pub async fn screencap_webp_if_newer(
        &self,
        display_id: Option<u32>,
        quality: u8,
        max_width: u32,
        if_newer_than_seq: u64,
    ) -> Result<SmartFrame, AdbError> {
        self.device
            .screencap_webp_if_newer(display_id, quality, max_width, if_newer_than_seq)
            .await
    }

    pub async fn dump_ui_xml_on_display(&self, display_id: u32) -> Result<String, AdbError> {
        self.device.dump_ui_xml_on_display(display_id).await
    }

    pub async fn tap_on_display(&self, x: i32, y: i32, display_id: u32) -> Result<(), AdbError> {
        self.device.tap_on_display(x, y, display_id).await
    }

    pub async fn double_tap_on_display(
        &self,
        x: i32,
        y: i32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        self.device.double_tap_on_display(x, y, display_id).await
    }

    pub async fn swipe_on_display(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        self.device
            .swipe_on_display(x1, y1, x2, y2, duration_ms, display_id)
            .await
    }

    pub async fn key_on_display(&self, key: MobileKey, display_id: u32) -> Result<(), AdbError> {
        self.device.key_on_display(key, display_id).await
    }

    pub async fn launch_on_display(
        &self,
        package: &str,
        activity: Option<&str>,
        display_id: u32,
    ) -> Result<String, AdbError> {
        self.device
            .launch_on_display(package, activity, display_id)
            .await
    }

    pub async fn start_video_stream(&self, config: &VideoStreamConfig) -> Result<(), AdbError> {
        self.device.start_video_stream(config).await
    }

    pub async fn set_video_bitrate(&self, bitrate_bps: u32) -> Result<(), AdbError> {
        self.device.set_video_bitrate(bitrate_bps).await
    }

    pub async fn list_hardware_encoders(&self) -> Result<Vec<HardwareEncoderInfo>, AdbError> {
        self.device.list_hardware_encoders().await
    }

    pub async fn hw_probe(&self) -> Result<HwProbeReport, AdbError> {
        self.device.hw_probe().await
    }

    pub async fn set_display_power(&self, on: bool) -> Result<(), AdbError> {
        self.device.set_display_power(on).await
    }

    pub async fn keep_active(&self, display_id: Option<u32>) -> Result<(), AdbError> {
        self.device.keep_active(display_id).await
    }

    pub async fn uhid_probe(&self) -> Result<(bool, usize), AdbError> {
        self.device.uhid_probe().await
    }

    pub async fn uhid_open(
        &self,
        id: u32,
        kind: UhidKind,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        self.device.uhid_open(id, kind, display_id).await
    }

    pub async fn uhid_touch_tap(
        &self,
        id: u32,
        norm_x: u16,
        norm_y: u16,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        self.device
            .uhid_touch_tap(id, norm_x, norm_y, duration_ms)
            .await
    }

    pub async fn uhid_key(
        &self,
        id: u32,
        hid_usage: u8,
        modifiers: u8,
    ) -> Result<(), AdbError> {
        self.device.uhid_key(id, hid_usage, modifiers).await
    }

    pub async fn uhid_leds(&self, id: u32) -> Result<u8, AdbError> {
        self.device.uhid_leds(id).await
    }

    pub async fn uhid_close(&self, id: u32) -> Result<(), AdbError> {
        self.device.uhid_close(id).await
    }

    pub async fn mouse_click(
        &self,
        x: i32,
        y: i32,
        button: u32,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        self.device.mouse_click(x, y, button, display_id).await
    }

    pub async fn start_app_fast(
        &self,
        package: &str,
        activity: Option<&str>,
        display_id: Option<u32>,
    ) -> Result<i32, AdbError> {
        self.device
            .start_app_fast(package, activity, display_id)
            .await
    }

    pub async fn stop_video_stream(&self) -> Result<(), AdbError> {
        self.device.stop_video_stream().await
    }

    pub async fn connect_video_stream(&self) -> Result<TcpStream, AdbError> {
        self.device.connect_video_stream().await
    }

    pub async fn start_audio_capture(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.device
            .start_audio_capture(usage, sample_rate, channels, uid, max_secs)
            .await
    }

    pub async fn start_audio_inject(
        &self,
        preset: AudioCapturePreset,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.device
            .start_audio_inject(preset, sample_rate, channels, uid, max_secs)
            .await
    }

    pub async fn start_audio_duplex(
        &self,
        usage: AudioUsage,
        preset: AudioCapturePreset,
        sample_rate: u32,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.device
            .start_audio_duplex(usage, preset, sample_rate, uid, max_secs)
            .await
    }

    pub async fn stop_audio(&self) -> Result<(), AdbError> {
        self.device.stop_audio().await
    }

    pub async fn audio_status(&self) -> Result<String, AdbError> {
        self.device.audio_status().await
    }

    pub async fn connect_audio_stream(&self) -> Result<TcpStream, AdbError> {
        self.device.connect_audio_stream().await
    }

    pub async fn resolve_package_uid(&self, package: &str) -> Result<Option<u32>, AdbError> {
        self.device.resolve_package_uid(package).await
    }

    pub async fn list_native_tts_voices(
        &self,
        lang: Option<&str>,
    ) -> Result<NativeTtsCatalog, AdbError> {
        self.device.list_native_tts_voices(lang).await
    }

    pub async fn native_tts_synthesize_wav(
        &self,
        text: &str,
        lang: Option<&str>,
        voice: Option<&str>,
        rate: f32,
        pitch: f32,
    ) -> Result<NativeTtsAudio, AdbError> {
        self.device
            .native_tts_synthesize_wav(text, lang, voice, rate, pitch)
            .await
    }

    pub async fn native_stt_info(&self) -> Result<NativeSttInfo, AdbError> {
        self.device.native_stt_info().await
    }

    pub async fn native_stt_transcribe_pcm(
        &self,
        pcm_s16le_mono: &[u8],
        sample_rate: u32,
        lang: Option<&str>,
    ) -> Result<NativeSttResult, AdbError> {
        self.device
            .native_stt_transcribe_pcm(pcm_s16le_mono, sample_rate, lang)
            .await
    }
}

/// Parses a `DISPLAY_CREATE` reply (`"OK <display_id>"`).
pub fn parse_display_create_response(raw: &str) -> Result<u32, AdbError> {
    let trimmed = raw.trim();
    let id_str = trimmed.strip_prefix("OK ").ok_or_else(|| {
        AdbError::MalformedResponse(format!("unexpected DISPLAY_CREATE reply: {trimmed:?}"))
    })?;
    id_str.trim().parse::<u32>().map_err(|e| {
        AdbError::MalformedResponse(format!(
            "invalid DISPLAY_CREATE display_id {id_str:?}: {e}"
        ))
    })
}

/// Wire audio codec for `AudioBridge` playback capture (`PMA1` raw PCM vs `PMA2` compressed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AudioStreamCodec {
    #[default]
    Pcm,
    Opus,
    Aac,
}

impl AudioStreamCodec {
    #[must_use]
    pub const fn as_helper_arg(self) -> &'static str {
        match self {
            Self::Pcm => "pcm",
            Self::Opus => "opus",
            Self::Aac => "aac",
        }
    }
}

/// Hardware Camera2 device entry reported by `CAMERA_LIST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraInfo {
    pub id: String,
    pub facing: String,
    pub max_width: u32,
    pub max_height: u32,
    pub flash: bool,
    pub zoom_range: String,
}

/// Parses a `CAMERA_LIST` reply (`"id|facing|max_size=WxH|flash=1/0|zoom=min..max"` per line).
pub fn parse_camera_list_response(raw: &str) -> Vec<CameraInfo> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "OK" {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        if cols.len() < 2 {
            continue;
        }
        let id = cols[0].trim().to_string();
        let facing = cols[1].trim().to_string();
        let mut max_width = 0u32;
        let mut max_height = 0u32;
        let mut flash = false;
        let mut zoom_range = "1.0..1.0".to_string();
        for field in cols.iter().skip(2) {
            if let Some(v) = field.strip_prefix("max_size=") {
                if let Some((w, h)) = v.split_once('x') {
                    max_width = w.parse().unwrap_or(0);
                    max_height = h.parse().unwrap_or(0);
                }
            } else if let Some(v) = field.strip_prefix("flash=") {
                flash = v == "1" || v.eq_ignore_ascii_case("true");
            } else if let Some(v) = field.strip_prefix("zoom=") {
                zoom_range = v.trim().to_string();
            }
        }
        out.push(CameraInfo {
            id,
            facing,
            max_width,
            max_height,
            flash,
            zoom_range,
        });
    }
    out
}

/// Parses an `ENCODERS` reply (`"mime|name|hw=1|align=16x16|max=3840x2160|low_latency=1"` per line).
pub fn parse_encoders_response(raw: &str) -> Vec<HardwareEncoderInfo> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "OK" {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        if cols.len() < 2 {
            continue;
        }
        let mime = cols[0].trim().to_string();
        let name = cols[1].trim().to_string();
        let mut hardware = false;
        let mut width_align = 16u32;
        let mut height_align = 16u32;
        let mut max_width = 1920u32;
        let mut max_height = 1920u32;
        let mut low_latency = false;
        let mut tier = String::new();
        for field in cols.iter().skip(2) {
            if let Some(v) = field.strip_prefix("hw=") {
                hardware = v == "1" || v.eq_ignore_ascii_case("true");
            } else if let Some(v) = field.strip_prefix("align=") {
                if let Some((w, h)) = v.split_once('x') {
                    if let (Ok(aw), Ok(ah)) = (w.parse::<u32>(), h.parse::<u32>()) {
                        width_align = aw.max(2);
                        height_align = ah.max(2);
                    }
                }
            } else if let Some(v) = field.strip_prefix("max=") {
                if let Some((w, h)) = v.split_once('x') {
                    if let (Ok(mw), Ok(mh)) = (w.parse::<u32>(), h.parse::<u32>()) {
                        max_width = mw;
                        max_height = mh;
                    }
                }
            } else if let Some(v) = field.strip_prefix("low_latency=") {
                low_latency = v == "1" || v.eq_ignore_ascii_case("true");
            } else if let Some(v) = field.strip_prefix("tier=") {
                tier = v.trim().to_string();
            }
        }
        if tier.is_empty() {
            tier = if hardware {
                "hw".to_string()
            } else if name.to_ascii_lowercase().starts_with("c2.android.inproc.") {
                "inproc_sw".to_string()
            } else {
                "ipc_sw".to_string()
            };
        }
        out.push(HardwareEncoderInfo {
            mime,
            name,
            hardware,
            width_align,
            height_align,
            max_width,
            max_height,
            low_latency,
            tier,
        });
    }
    out
}

/// Parses a `DISPLAY_LIST` reply (`"<id> <width> <height> <dpi> <frame_seq>"` per line).
pub fn parse_display_list_response(raw: &str) -> Result<Vec<VirtualDisplayInfo>, AdbError> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "OK" {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 5 {
            return Err(AdbError::MalformedResponse(format!(
                "invalid DISPLAY_LIST row (expected 5 fields): {trimmed:?}"
            )));
        }
        let display_id = cols[0].parse::<u32>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid DISPLAY_LIST display_id: {e}"))
        })?;
        let width = cols[1].parse::<u32>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid DISPLAY_LIST width: {e}"))
        })?;
        let height = cols[2].parse::<u32>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid DISPLAY_LIST height: {e}"))
        })?;
        let density_dpi = cols[3].parse::<u32>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid DISPLAY_LIST density_dpi: {e}"))
        })?;
        let frame_seq = cols[4].parse::<u64>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid DISPLAY_LIST frame_seq: {e}"))
        })?;
        out.push(VirtualDisplayInfo {
            display_id,
            width,
            height,
            density_dpi,
            frame_seq,
        });
    }
    Ok(out)
}

/// Parses a smart-diff `SCREENCAP_WEBP` reply:
/// - `"UNCHANGED <seq>"` -> `SmartFrame { seq, unchanged: true, webp: None }`
/// - `"OK <seq> <len>\n<webp_bytes>"` (or `"OK <seq> <w> <h> <len>\n<webp_bytes>"`)
///   -> `SmartFrame { seq, unchanged: false, webp: Some(bytes) }`.
pub fn parse_smart_screencap_response(body: &[u8]) -> Result<SmartFrame, AdbError> {
    if body.starts_with(b"UNCHANGED") {
        let text = String::from_utf8_lossy(body);
        let trimmed = text.trim();
        let seq_str = trimmed.strip_prefix("UNCHANGED ").ok_or_else(|| {
            AdbError::MalformedResponse(format!("unexpected UNCHANGED reply: {trimmed:?}"))
        })?;
        let seq = seq_str.trim().parse::<u64>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid UNCHANGED seq {seq_str:?}: {e}"))
        })?;
        return Ok(SmartFrame {
            seq,
            unchanged: true,
            webp: None,
        });
    }

    if body.starts_with(b"OK ") {
        let Some(nl_pos) = body.iter().position(|&b| b == b'\n') else {
            return Err(AdbError::MalformedResponse(
                "smart SCREENCAP_WEBP OK response missing header newline".to_string(),
            ));
        };
        let header = std::str::from_utf8(&body[..nl_pos])
            .map_err(|e| AdbError::MalformedResponse(format!("non-UTF8 smart frame header: {e}")))?
            .trim();
        let cols: Vec<&str> = header.split_whitespace().collect();
        let (seq_str, len_str) = match cols.as_slice() {
            ["OK", seq, len] => (*seq, *len),
            ["OK", seq, _w, _h, len] => (*seq, *len),
            _ => {
                return Err(AdbError::MalformedResponse(format!(
                    "unexpected smart SCREENCAP_WEBP header: {header:?}"
                )));
            }
        };
        let seq = seq_str.parse::<u64>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid smart frame seq {seq_str:?}: {e}"))
        })?;
        let expected_len = len_str.parse::<usize>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid smart frame len {len_str:?}: {e}"))
        })?;
        let payload = &body[nl_pos + 1..];
        if payload.len() != expected_len {
            return Err(AdbError::MalformedResponse(format!(
                "smart SCREENCAP_WEBP length mismatch: header={expected_len}, actual={}",
                payload.len()
            )));
        }
        if payload.len() < 12 || &payload[0..4] != b"RIFF" || &payload[8..12] != b"WEBP" {
            return Err(AdbError::MalformedResponse(
                "smart SCREENCAP_WEBP payload is not valid WebP bytes".to_string(),
            ));
        }
        return Ok(SmartFrame {
            seq,
            unchanged: false,
            webp: Some(payload.to_vec()),
        });
    }

    let preview = String::from_utf8_lossy(&body[..body.len().min(64)]);
    Err(AdbError::MalformedResponse(format!(
        "unexpected smart SCREENCAP_WEBP reply: {preview:?}"
    )))
}

/// Parses a `CLIPBOARD_GET` reply payload (`"OK <base64_utf8>"` or `"OK "`).
pub fn parse_clipboard_get_response(raw: &str) -> Result<String, AdbError> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let rest = if let Some(after) = trimmed.strip_prefix("OK ") {
        after.trim()
    } else if trimmed == "OK" {
        ""
    } else {
        return Err(AdbError::MalformedResponse(format!(
            "unexpected CLIPBOARD_GET reply: {trimmed:?}"
        )));
    };
    if rest.is_empty() {
        return Ok(String::new());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(rest)
        .map_err(|e| AdbError::MalformedResponse(format!("clipboard base64 decode: {e}")))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parses an `EVENTS_GET` reply payload (`"OK <latest_seq> <base64_json_array>"`).
pub fn parse_helper_events_response(raw: &str) -> Result<(u64, Vec<HelperEvent>), AdbError> {
    let trimmed = raw.trim();
    let rest = trimmed.strip_prefix("OK ").ok_or_else(|| {
        AdbError::MalformedResponse(format!("unexpected EVENTS_GET reply: {trimmed:?}"))
    })?;
    let mut parts = rest.splitn(2, ' ');
    let seq_str = parts.next().unwrap_or("");
    let b64 = parts.next().unwrap_or("").trim();
    let latest_seq = seq_str.parse::<u64>().map_err(|e| {
        AdbError::MalformedResponse(format!("invalid EVENTS_GET latest_seq {seq_str:?}: {e}"))
    })?;
    if b64.is_empty() {
        return Ok((latest_seq, Vec::new()));
    }
    let json_bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| AdbError::MalformedResponse(format!("events base64 decode: {e}")))?;
    let events: Vec<HelperEvent> = serde_json::from_slice(&json_bytes)
        .map_err(|e| AdbError::MalformedResponse(format!("events JSON decode: {e}")))?;
    Ok((latest_seq, events))
}

/// Parses a `TTS_VOICES` reply (`"OK <engine_pkg>\nname|locale|quality|latency\n..."`).
pub fn parse_native_tts_voices_response(raw: &str) -> Result<NativeTtsCatalog, AdbError> {
    let mut lines = raw.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next().ok_or_else(|| {
        AdbError::MalformedResponse("empty TTS_VOICES reply".to_string())
    })?;
    if let Some(err) = first.strip_prefix("ERR ") {
        return Err(AdbError::ProtocolFail(err.trim().to_string()));
    }
    let engine = first
        .strip_prefix("OK ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AdbError::MalformedResponse(format!("unexpected TTS_VOICES header: {first:?}"))
        })?
        .to_string();

    let mut voices = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        if cols.len() != 4 {
            return Err(AdbError::MalformedResponse(format!(
                "invalid TTS_VOICES row (expected 4 pipe-separated fields): {line:?}"
            )));
        }
        let quality = cols[2].parse::<u32>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid TTS_VOICES quality {:?}: {e}", cols[2]))
        })?;
        let latency = cols[3].parse::<u32>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid TTS_VOICES latency {:?}: {e}", cols[3]))
        })?;
        voices.push(NativeTtsVoice {
            name: cols[0].to_string(),
            locale: cols[1].to_string(),
            quality,
            latency,
        });
    }

    Ok(NativeTtsCatalog { engine, voices })
}

/// Parses a `TTS_SYNTH` reply (`"OK <engine_pkg> <sample_rate> <channels> <elapsed_ms> <byte_len>\n<wav_bytes>"`).
pub fn parse_native_tts_synth_response(body: &[u8]) -> Result<NativeTtsAudio, AdbError> {
    if body.starts_with(b"ERR ") {
        let msg = String::from_utf8_lossy(body);
        return Err(AdbError::ProtocolFail(
            msg.trim().strip_prefix("ERR ").unwrap_or(msg.trim()).to_string(),
        ));
    }
    let Some(nl_pos) = body.iter().position(|&b| b == b'\n') else {
        return Err(AdbError::MalformedResponse(
            "TTS_SYNTH response missing header newline".to_string(),
        ));
    };
    let header = std::str::from_utf8(&body[..nl_pos])
        .map_err(|e| AdbError::MalformedResponse(format!("non-UTF8 TTS_SYNTH header: {e}")))?
        .trim();
    let cols: Vec<&str> = header.split_whitespace().collect();
    let ["OK", engine, sr_str, ch_str, elapsed_str, len_str] = cols.as_slice() else {
        return Err(AdbError::MalformedResponse(format!(
            "unexpected TTS_SYNTH header: {header:?}"
        )));
    };
    let sample_rate = sr_str.parse::<u32>().map_err(|e| {
        AdbError::MalformedResponse(format!("invalid TTS_SYNTH sample_rate {sr_str:?}: {e}"))
    })?;
    let channels = ch_str.parse::<u16>().map_err(|e| {
        AdbError::MalformedResponse(format!("invalid TTS_SYNTH channels {ch_str:?}: {e}"))
    })?;
    let elapsed_ms = elapsed_str.parse::<u64>().map_err(|e| {
        AdbError::MalformedResponse(format!("invalid TTS_SYNTH elapsed_ms {elapsed_str:?}: {e}"))
    })?;
    let expected_len = len_str.parse::<usize>().map_err(|e| {
        AdbError::MalformedResponse(format!("invalid TTS_SYNTH byte_len {len_str:?}: {e}"))
    })?;
    let payload = &body[nl_pos + 1..];
    if payload.len() != expected_len {
        return Err(AdbError::MalformedResponse(format!(
            "TTS_SYNTH WAV length mismatch: header={expected_len}, actual={}",
            payload.len()
        )));
    }
    if payload.len() < 12 || &payload[0..4] != b"RIFF" || &payload[8..12] != b"WAVE" {
        return Err(AdbError::MalformedResponse(
            "TTS_SYNTH payload is not valid RIFF/WAVE bytes".to_string(),
        ));
    }
    Ok(NativeTtsAudio {
        engine: (*engine).to_string(),
        sample_rate,
        channels,
        elapsed_ms,
        wav_bytes: payload.to_vec(),
    })
}

/// Parses an `STT_LANGUAGES` reply (`"OK engine=<pkg>/<cls> installed=<langs> supported_count=<n>"`).
pub fn parse_native_stt_languages_response(raw: &str) -> Result<NativeSttInfo, AdbError> {
    let trimmed = raw.trim();
    if let Some(err) = trimmed.strip_prefix("ERR ") {
        return Err(AdbError::ProtocolFail(err.trim().to_string()));
    }
    let rest = trimmed.strip_prefix("OK ").ok_or_else(|| {
        AdbError::MalformedResponse(format!("unexpected STT_LANGUAGES reply: {trimmed:?}"))
    })?;

    let mut engine: Option<String> = None;
    let mut installed_languages: Option<Vec<String>> = None;
    let mut supported_count: Option<usize> = None;

    for token in rest.split_whitespace() {
        if let Some(val) = token.strip_prefix("engine=") {
            if !val.is_empty() {
                engine = Some(val.to_string());
            }
        } else if let Some(val) = token.strip_prefix("installed=") {
            let langs = val
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            installed_languages = Some(langs);
        } else if let Some(val) = token.strip_prefix("supported_count=") {
            let n = val.parse::<usize>().map_err(|e| {
                AdbError::MalformedResponse(format!(
                    "invalid STT_LANGUAGES supported_count {val:?}: {e}"
                ))
            })?;
            supported_count = Some(n);
        }
    }

    let engine = engine.ok_or_else(|| {
        AdbError::MalformedResponse(format!("STT_LANGUAGES missing engine=: {trimmed:?}"))
    })?;
    let installed_languages = installed_languages.ok_or_else(|| {
        AdbError::MalformedResponse(format!("STT_LANGUAGES missing installed=: {trimmed:?}"))
    })?;
    let supported_count = supported_count.ok_or_else(|| {
        AdbError::MalformedResponse(format!(
            "STT_LANGUAGES missing supported_count=: {trimmed:?}"
        ))
    })?;

    Ok(NativeSttInfo {
        engine,
        installed_languages,
        supported_count,
    })
}

/// Parses an `STT_TRANSCRIBE` reply (`"OK <pkg> <elapsed_ms> <base64_utf8_transcript>"`).
pub fn parse_native_stt_transcribe_response(raw: &str) -> Result<NativeSttResult, AdbError> {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if let Some(err) = trimmed.strip_prefix("ERR ") {
        return Err(AdbError::ProtocolFail(err.trim().to_string()));
    }
    let rest = trimmed.strip_prefix("OK ").ok_or_else(|| {
        AdbError::MalformedResponse(format!("unexpected STT_TRANSCRIBE reply: {trimmed:?}"))
    })?;
    let mut parts = rest.splitn(3, ' ');
    let engine = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AdbError::MalformedResponse(format!("STT_TRANSCRIBE missing engine: {trimmed:?}"))
        })?
        .to_string();
    let elapsed_str = parts.next().map(str::trim).unwrap_or("");
    let elapsed_ms = elapsed_str.parse::<u64>().map_err(|e| {
        AdbError::MalformedResponse(format!(
            "invalid STT_TRANSCRIBE elapsed_ms {elapsed_str:?}: {e}"
        ))
    })?;
    let b64 = parts.next().map(str::trim).unwrap_or("");
    let transcript = if b64.is_empty() {
        String::new()
    } else {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| {
                AdbError::MalformedResponse(format!("STT_TRANSCRIBE base64 decode: {e}"))
            })?;
        String::from_utf8(bytes).map_err(|e| {
            AdbError::MalformedResponse(format!("STT_TRANSCRIBE UTF-8 decode: {e}"))
        })?
    };

    Ok(NativeSttResult {
        engine,
        elapsed_ms,
        transcript,
    })
}

impl AndroidDevice {
    /// Returns a typed `HelperClient` view bound to this device.
    #[must_use]
    pub fn helper(&self) -> HelperClient {
        HelperClient::new(self.clone())
    }

    fn helper_pool_key(&self) -> HelperPoolKey {
        (
            self.wire().host.clone(),
            self.wire().port,
            self.serial().to_string(),
        )
    }

    /// Exchanges one request/reply over a pooled keep-alive `localabstract:papz_mobile_helper`
    /// stream (eliminating TCP + `host:transport` + `localabstract:` setup per call).
    /// Transparently reconnects once if a pooled socket went stale or hit EOF.
    async fn helper_exchange_pooled(
        &self,
        request: &[u8],
        max_bytes: usize,
    ) -> Result<(bool, Vec<u8>), AdbError> {
        let key = self.helper_pool_key();
        let timeout_dur = self.wire().command_timeout;

        for attempt in 0..2 {
            let (mut stream, reused) = if attempt == 0 {
                if let Some(s) = pool_pop_stream(&key) {
                    (s, true)
                } else {
                    (
                        self.wire()
                            .device_abstract_connect(self.serial(), HELPER_SOCKET_NAME)
                            .await?,
                        false,
                    )
                }
            } else {
                (
                    self.wire()
                        .device_abstract_connect(self.serial(), HELPER_SOCKET_NAME)
                        .await?,
                    false,
                )
            };

            let res: Result<(bool, Vec<u8>), AdbError> = tokio::time::timeout(timeout_dur, async {
                stream.write_all(request).await?;
                stream.flush().await?;

                let mut hdr = [0u8; 5];
                stream.read_exact(&mut hdr).await?;
                let ok = hdr[0] == 0;
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                if len > max_bytes {
                    return Err(AdbError::PayloadTooLarge { limit: max_bytes });
                }
                let mut body = vec![0u8; len];
                if len > 0 {
                    stream.read_exact(&mut body).await?;
                }
                Ok((ok, body))
            })
            .await
            .map_err(|_| AdbError::Timeout {
                timeout_ms: timeout_dur.as_millis() as u64,
            })?;

            match res {
                Ok(pair) => {
                    pool_push_stream(key, stream);
                    return Ok(pair);
                }
                Err(_) if reused && attempt == 0 => {
                    // Pooled socket went stale (idle timeout or helper restart); retry fresh once.
                    continue;
                }
                Err(e) => {
                    invalidate_helper_caches(&key);
                    return Err(e);
                }
            }
        }
        unreachable!("pooled helper loop returns within 2 attempts")
    }

    /// Pings a running `papz_mobile_helper` daemon on `localabstract:papz_mobile_helper`.
    pub async fn helper_ping(&self) -> Result<HelperStatus, AdbError> {
        let (ok, body) = self
            .helper_exchange_pooled(b"PING\n", MAX_TEXT_PAYLOAD_BYTES)
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|e| AdbError::MalformedResponse(format!("helper ping JSON: {e}")))
    }

    /// Gracefully shuts down any running `papz-helper.dex` daemon and clears pooled sockets.
    pub async fn helper_quit(&self) -> Result<(), AdbError> {
        invalidate_helper_caches(&self.helper_pool_key());
        let _ = self
            .wire()
            .device_abstract_exchange(self.serial(), HELPER_SOCKET_NAME, b"QUIT\n", 1024)
            .await;
        Ok(())
    }

    /// Ensures the matching `papz-helper.dex` daemon is running on the device (pushes via `sync:SEND`
    /// and starts `app_process` on cold boot or version/hash mismatch; `<1 µs` cached hit within
    /// 15s TTL on warm devices).
    pub async fn ensure_helper(&self) -> Result<HelperStatus, AdbError> {
        let expected_hash = helper_dex_hash();
        let key = self.helper_pool_key();
        if let Ok(cache) = helper_verified_cache().lock() {
            if let Some((st, verified_at)) = cache.get(&key) {
                if verified_at.elapsed() < HELPER_VERIFY_TTL
                    && st.ok
                    && st.version == HELPER_EXPECTED_VERSION
                    && (st.dex_hash.is_empty() || st.dex_hash == expected_hash)
                {
                    return Ok(st.clone());
                }
            }
        }

        if let Ok(st) = self.helper_ping().await {
            let hash_matches = st.dex_hash.is_empty() || st.dex_hash == expected_hash;
            if st.ok && st.version == HELPER_EXPECTED_VERSION && hash_matches {
                if let Ok(mut cache) = helper_verified_cache().lock() {
                    cache.insert(key, (st.clone(), Instant::now()));
                }
                return Ok(st);
            }
            // Shut down stale helper version/build cleanly before pushing the new DEX.
            let _ = self.helper_quit().await;
            tokio::time::sleep(Duration::from_millis(140)).await;
        }

        // 1. Push embedded DEX over native ADB sync:SEND (0o644).
        self.wire()
            .sync_push_bytes(self.serial(), HELPER_DEX_BYTES, HELPER_REMOTE_PATH, 0o100644)
            .await?;

        // 2. Spawn detached `app_process` under `shell` UID (no network ports opened).
        // Detach with `nohup setsid` and hold 300ms before returning so Android `adbd` does not
        // tear down the `exec:` process group before `app_process` reparents to init (PPID=1).
        let _ = self
            .exec_text(
                "if command -v setsid >/dev/null 2>&1; then \
                 nohup setsid sh -c 'CLASSPATH=/data/local/tmp/papz-helper.dex exec app_process /system/bin com.gtfostudios.papzhelper.Main' </dev/null >/data/local/tmp/papz-helper.log 2>&1 & \
                 else \
                 nohup sh -c 'CLASSPATH=/data/local/tmp/papz-helper.dex exec app_process /system/bin com.gtfostudios.papzhelper.Main' </dev/null >/data/local/tmp/papz-helper.log 2>&1 & \
                 fi; sleep 0.3",
            )
            .await;

        // 3. Poll `PING` up to ~2.5 seconds until the new abstract socket is ready.
        for attempt in 0..20 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(125)).await;
            }
            if let Ok(st) = self.helper_ping().await {
                if st.ok && st.version == HELPER_EXPECTED_VERSION {
                    if let Ok(mut cache) = helper_verified_cache().lock() {
                        cache.insert(key, (st.clone(), Instant::now()));
                    }
                    return Ok(st);
                }
            }
        }
        Err(AdbError::ProtocolFail(
            "papz-helper did not become ready on localabstract:papz_mobile_helper".to_string(),
        ))
    }

    async fn helper_simple_cmd(&self, req: &str) -> Result<Vec<u8>, AdbError> {
        let (ok, body) = self
            .helper_exchange_pooled(req.as_bytes(), MAX_TEXT_PAYLOAD_BYTES)
            .await?;
        if ok {
            Ok(body)
        } else {
            Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ))
        }
    }

    /// Queries whether the screen is awake via warm helper `IS_SCREEN_ON` (zero `dumpsys` fork).
    pub async fn helper_is_screen_on(&self, display_id: Option<u32>) -> Result<bool, AdbError> {
        let req = match display_id {
            Some(d) => format!("IS_SCREEN_ON {d}\n"),
            None => "IS_SCREEN_ON\n".to_string(),
        };
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        match text.trim().strip_prefix("OK ") {
            Some("1") | Some("true") => Ok(true),
            Some("0") | Some("false") => Ok(false),
            _ => Err(AdbError::MalformedResponse(format!(
                "unexpected IS_SCREEN_ON reply: {:?}",
                text.trim()
            ))),
        }
    }

    /// Queries `(width, height, density_dpi, rotation)` via warm helper `DISPLAY_INFO` (zero `wm` fork).
    pub async fn helper_display_info(
        &self,
        display_id: Option<u32>,
    ) -> Result<(u32, u32, u32, u32), AdbError> {
        let req = match display_id {
            Some(d) => format!("DISPLAY_INFO {d}\n"),
            None => "DISPLAY_INFO\n".to_string(),
        };
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        let cols: Vec<&str> = text.split_whitespace().collect();
        if cols.len() >= 5 && cols[0] == "OK" {
            let w = cols[1].parse::<u32>().map_err(|e| {
                AdbError::MalformedResponse(format!("bad DISPLAY_INFO width: {e}"))
            })?;
            let h = cols[2].parse::<u32>().map_err(|e| {
                AdbError::MalformedResponse(format!("bad DISPLAY_INFO height: {e}"))
            })?;
            let dpi = cols[3].parse::<u32>().map_err(|e| {
                AdbError::MalformedResponse(format!("bad DISPLAY_INFO dpi: {e}"))
            })?;
            let rot = cols[4].parse::<u32>().map_err(|e| {
                AdbError::MalformedResponse(format!("bad DISPLAY_INFO rotation: {e}"))
            })?;
            return Ok((w, h, dpi, rot));
        }
        Err(AdbError::MalformedResponse(format!(
            "unexpected DISPLAY_INFO reply: {:?}",
            text.trim()
        )))
    }

    /// Force-stops an Android package in-process via `IActivityManager.forceStopPackage` (`FORCE_STOP`).
    pub async fn helper_force_stop(&self, package: &str) -> Result<(), AdbError> {
        validate_wire_token(package, "package")?;
        let req = format!("FORCE_STOP {package}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Resolves numeric package UID in-process via `PackageManager.getPackageUid` (`PKG_UID`).
    pub async fn helper_pkg_uid(&self, package: &str) -> Result<u32, AdbError> {
        validate_wire_token(package, "package")?;
        let req = format!("PKG_UID {package}\n");
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        text.trim()
            .strip_prefix("OK ")
            .and_then(|v| v.trim().parse::<u32>().ok())
            .ok_or_else(|| {
                AdbError::MalformedResponse(format!(
                    "unexpected PKG_UID reply: {:?}",
                    text.trim()
                ))
            })
    }

    /// Streams a real-time touch pointer event (`down`, `move`, or `up`) over keep-alive `TOUCH_EVENT`.
    pub async fn helper_touch_event(
        &self,
        action: &str,
        x: f32,
        y: f32,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        let act = match action.trim().to_ascii_lowercase().as_str() {
            "down" => "down",
            "move" => "move",
            "up" | "cancel" => "up",
            other => {
                return Err(AdbError::ProtocolFail(format!(
                    "invalid TOUCH_EVENT action {other:?}; expected down, move, or up"
                )));
            }
        };
        let req = match display_id {
            Some(d) => format!("TOUCH_EVENT {act} {x:.1} {y:.1} {d}\n"),
            None => format!("TOUCH_EVENT {act} {x:.1} {y:.1}\n"),
        };
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_tap(&self, x: i32, y: i32, duration_ms: u32) -> Result<(), AdbError> {
        let req = format!("TAP {x} {y} {duration_ms}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_double_tap(&self, x: i32, y: i32) -> Result<(), AdbError> {
        let req = format!("DOUBLE_TAP {x} {y}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_swipe(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let req = format!("SWIPE {x1} {y1} {x2} {y2} {duration_ms}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_drag(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let dur = duration_ms.clamp(100, 10_000);
        let req = format!("DRAG {x1} {y1} {x2} {y2} {dur}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_pinch(
        &self,
        cx: i32,
        cy: i32,
        start_dist: u32,
        end_dist: u32,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let dur = duration_ms.clamp(80, 5_000);
        let req = format!("PINCH {cx} {cy} {start_dist} {end_dist} {dur}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_type_utf8(&self, text: &str) -> Result<(), AdbError> {
        self.helper_type_utf8_ex(text, false).await
    }

    pub async fn helper_type_utf8_ex(&self, text: &str, clear: bool) -> Result<(), AdbError> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let clear_flag = if clear { 1 } else { 0 };
        let req = format!("TYPE {b64} {clear_flag}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_clipboard_get(&self) -> Result<String, AdbError> {
        let body = self.helper_simple_cmd("CLIPBOARD_GET\n").await?;
        let text = String::from_utf8_lossy(&body);
        parse_clipboard_get_response(&text)
    }

    pub async fn helper_clipboard_set(&self, text: &str) -> Result<(), AdbError> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let req = format!("CLIPBOARD_SET {b64}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_hide_keyboard(&self) -> Result<(), AdbError> {
        self.helper_simple_cmd("HIDE_KEYBOARD\n").await?;
        Ok(())
    }

    pub async fn helper_recent_events(
        &self,
        since_seq: u64,
    ) -> Result<(u64, Vec<HelperEvent>), AdbError> {
        self.helper_recent_events_for_display(since_seq, None).await
    }

    /// Fetches ephemeral accessibility events with `seq > since_seq`, optionally filtered to a
    /// single Android `display_id` (`None` returns events across all displays).
    pub async fn helper_recent_events_for_display(
        &self,
        since_seq: u64,
        display_id: Option<u32>,
    ) -> Result<(u64, Vec<HelperEvent>), AdbError> {
        let req = match display_id {
            Some(id) => format!("EVENTS_GET {since_seq} {id}\n"),
            None => format!("EVENTS_GET {since_seq}\n"),
        };
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        parse_helper_events_response(&text)
    }

    /// Ensures `papz-helper.dex` is running and fetches ephemeral accessibility events with
    /// `seq > since_seq`, optionally filtered to a single Android `display_id`.
    pub async fn recent_events_for_display(
        &self,
        since_seq: u64,
        display_id: Option<u32>,
    ) -> Result<(u64, Vec<HelperEvent>), AdbError> {
        self.ensure_helper().await?;
        self.helper_recent_events_for_display(since_seq, display_id)
            .await
    }

    pub async fn helper_screencap_png(&self) -> Result<Vec<u8>, AdbError> {
        let (ok, body) = self
            .helper_exchange_pooled(b"SCREENCAP\n", MAX_BINARY_PAYLOAD_BYTES)
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        if !body.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(AdbError::MalformedResponse(
                "helper SCREENCAP did not return valid PNG bytes".to_string(),
            ));
        }
        Ok(body)
    }

    /// Captures, downscales, and WebP-encodes directly on-device before transmitting over ADB
    /// (typically 20-35 KB instead of 1.5-3.0 MB raw PNG — 60-100x less Wireless ADB traffic).
    pub async fn helper_screencap_webp(
        &self,
        max_dim: u32,
        quality: u8,
    ) -> Result<(u32, u32, Vec<u8>), AdbError> {
        let req = format!("SCREENCAP_WEBP {} {}\n", max_dim, quality.clamp(40, 100));
        let (ok, body) = self
            .helper_exchange_pooled(req.as_bytes(), MAX_BINARY_PAYLOAD_BYTES)
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        if body.len() < 20 || &body[8..12] != b"RIFF" || &body[16..20] != b"WEBP" {
            return Err(AdbError::MalformedResponse(
                "helper SCREENCAP_WEBP did not return valid WebP payload".to_string(),
            ));
        }
        let width = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let height = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
        Ok((width, height, body[8..].to_vec()))
    }

    pub async fn helper_ui_xml(&self) -> Result<String, AdbError> {
        self.helper_ui_xml_for_display(None).await
    }

    pub async fn helper_ui_xml_for_display(
        &self,
        display_id: Option<u32>,
    ) -> Result<String, AdbError> {
        let req = match display_id {
            Some(id) => format!("UI_XML {id}\n"),
            None => "UI_XML\n".to_string(),
        };
        let (ok, body) = self
            .helper_exchange_pooled(req.as_bytes(), MAX_TEXT_PAYLOAD_BYTES)
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&body).into_owned();
        if !text.contains("<hierarchy") {
            return Err(AdbError::MalformedResponse(
                "helper UI_XML did not contain <hierarchy>".to_string(),
            ));
        }
        Ok(text)
    }

    pub async fn helper_display_create(&self, spec: &VirtualDisplaySpec) -> Result<u32, AdbError> {
        let clean_name: String = spec
            .name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let label = if clean_name.is_empty() {
            "papz-vd"
        } else {
            &clean_name
        };
        let req = if spec.desktop_mode {
            format!(
                "DISPLAY_CREATE {} {} {} {label} 1\n",
                spec.width, spec.height, spec.density_dpi
            )
        } else {
            format!(
                "DISPLAY_CREATE {} {} {} {label}\n",
                spec.width, spec.height, spec.density_dpi
            )
        };
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        parse_display_create_response(&text)
    }

    pub async fn helper_display_resize(
        &self,
        display_id: u32,
        width: u32,
        height: u32,
        dpi: u32,
    ) -> Result<(), AdbError> {
        let req = format!("DISPLAY_RESIZE {display_id} {width} {height} {dpi}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_display_destroy(&self, display_id: u32) -> Result<(), AdbError> {
        let req = format!("DISPLAY_DESTROY {display_id}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_display_list(&self) -> Result<Vec<VirtualDisplayInfo>, AdbError> {
        let body = self.helper_simple_cmd("DISPLAY_LIST\n").await?;
        let text = String::from_utf8_lossy(&body);
        parse_display_list_response(&text)
    }

    pub async fn helper_screencap_png_for_display(
        &self,
        display_id: Option<u32>,
    ) -> Result<Vec<u8>, AdbError> {
        let req = match display_id {
            Some(id) => format!("SCREENCAP {id}\n"),
            None => "SCREENCAP\n".to_string(),
        };
        let (ok, body) = self
            .helper_exchange_pooled(req.as_bytes(), MAX_BINARY_PAYLOAD_BYTES)
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        if !body.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err(AdbError::MalformedResponse(
                "helper SCREENCAP did not return valid PNG bytes".to_string(),
            ));
        }
        Ok(body)
    }

    /// Push `ImageReader` smart-diff WebP capture (`<2 ms` `UNCHANGED` skip when frame sequence
    /// has not advanced since `if_newer_than_seq`).
    pub async fn helper_screencap_webp_if_newer(
        &self,
        display_id: Option<u32>,
        quality: u8,
        max_width: u32,
        if_newer_than_seq: u64,
    ) -> Result<SmartFrame, AdbError> {
        let disp_arg: i64 = display_id.map_or(-1, i64::from);
        let req = format!(
            "SCREENCAP_WEBP {} {} {} {}\n",
            max_width,
            quality.clamp(40, 100),
            disp_arg,
            if_newer_than_seq
        );
        let (ok, body) = self
            .helper_exchange_pooled(req.as_bytes(), MAX_BINARY_PAYLOAD_BYTES)
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        parse_smart_screencap_response(&body)
    }

    pub async fn helper_tap_on_display(
        &self,
        x: i32,
        y: i32,
        duration_ms: u32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        let req = format!("TAP {x} {y} {duration_ms} {display_id}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_double_tap_on_display(
        &self,
        x: i32,
        y: i32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        let req = format!("DOUBLE_TAP {x} {y} {display_id}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_swipe_on_display(
        &self,
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        duration_ms: u32,
        display_id: u32,
    ) -> Result<(), AdbError> {
        let req = format!("SWIPE {x1} {y1} {x2} {y2} {duration_ms} {display_id}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_key_on_display(
        &self,
        keycode: u32,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        let req = match display_id {
            Some(id) => format!("KEY {keycode} {id}\n"),
            None => format!("KEY {keycode}\n"),
        };
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_type_utf8_on_display(
        &self,
        text: &str,
        clear: bool,
        display_id: u32,
    ) -> Result<(), AdbError> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let clear_flag = if clear { 1 } else { 0 };
        let req = format!("TYPE {b64} {clear_flag} {display_id}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_video_start(&self, config: &VideoStreamConfig) -> Result<(), AdbError> {
        let disp_arg: i64 = config.display_id.map_or(-1, i64::from);
        let req = format!(
            "VIDEO_START {} {} {} {} {}\n",
            disp_arg,
            config.max_width,
            config.max_fps,
            config.bit_rate_bps,
            config.codec.as_helper_arg()
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Dynamically updates the active hardware encoder bitrate in-flight (`VIDEO_BITRATE <bps>`).
    pub async fn helper_video_set_bitrate(&self, bitrate_bps: u32) -> Result<(), AdbError> {
        let clamped = bitrate_bps.clamp(300_000, 20_000_000);
        let req = format!("VIDEO_BITRATE {clamped}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Lists available on-device hardware & software video encoders (`ENCODERS`).
    pub async fn helper_list_encoders(&self) -> Result<Vec<HardwareEncoderInfo>, AdbError> {
        let body = self.helper_simple_cmd("ENCODERS\n").await?;
        let text = String::from_utf8_lossy(&body);
        Ok(parse_encoders_response(&text))
    }

    /// Queries structured hardware, SoC, reflection-hook, and Android 18 readiness info (`HW_PROBE`).
    pub async fn helper_hw_probe(&self) -> Result<HwProbeReport, AdbError> {
        let body = self.helper_simple_cmd("HW_PROBE\n").await?;
        serde_json::from_slice::<HwProbeReport>(&body).map_err(|e| {
            AdbError::MalformedResponse(format!("invalid HW_PROBE JSON payload: {e}"))
        })
    }

    /// Toggles physical display panel power (`SET_DISPLAY_POWER 0|1`) with crash-proof `CleanUp` restore.
    pub async fn helper_set_display_power(&self, on: bool) -> Result<(), AdbError> {
        let req = format!("SET_DISPLAY_POWER {}\n", if on { 1 } else { 0 });
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Resets Android display sleep timer via `IPowerManager.userActivity` (`KEEP_ACTIVE`).
    pub async fn helper_keep_active(&self, display_id: Option<u32>) -> Result<(), AdbError> {
        let req = match display_id {
            Some(id) => format!("KEEP_ACTIVE {id}\n"),
            None => "KEEP_ACTIVE\n".to_string(),
        };
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Probes `/dev/uhid` availability and active virtual HID device count (`UHID_PROBE`).
    pub async fn helper_uhid_probe(&self) -> Result<(bool, usize), AdbError> {
        let body = self.helper_simple_cmd("UHID_PROBE\n").await?;
        let text = String::from_utf8_lossy(&body);
        let mut avail = false;
        let mut count = 0usize;
        for tok in text.split_whitespace() {
            if let Some(v) = tok.strip_prefix("available=") {
                avail = v == "1" || v.eq_ignore_ascii_case("true");
            } else if let Some(v) = tok.strip_prefix("devices=") {
                if let Ok(n) = v.parse::<usize>() {
                    count = n;
                }
            }
        }
        Ok((avail, count))
    }

    /// Opens a kernel `/dev/uhid` virtual USB HID device (`UHID_OPEN`).
    pub async fn helper_uhid_open(
        &self,
        id: u32,
        kind: UhidKind,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        let req = match display_id {
            Some(d) => format!("UHID_OPEN {id} {} {d}\n", kind.as_helper_arg()),
            None => format!("UHID_OPEN {id} {}\n", kind.as_helper_arg()),
        };
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Emits a normalized (`0..=32767`) multi-touch tap via an open `/dev/uhid` digitizer.
    pub async fn helper_uhid_touch_tap(
        &self,
        id: u32,
        norm_x: u16,
        norm_y: u16,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let nx = norm_x.min(32_767);
        let ny = norm_y.min(32_767);
        let req = format!("UHID_TOUCH {id} tap {nx} {ny} {duration_ms}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Emits a normalized (`0..=32767`) multi-touch swipe via an open `/dev/uhid` digitizer.
    pub async fn helper_uhid_touch_swipe(
        &self,
        id: u32,
        x1: u16,
        y1: u16,
        x2: u16,
        y2: u16,
        duration_ms: u32,
    ) -> Result<(), AdbError> {
        let req = format!(
            "UHID_TOUCH {id} swipe {} {} {} {} {duration_ms}\n",
            x1.min(32_767),
            y1.min(32_767),
            x2.min(32_767),
            y2.min(32_767)
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Emits a raw USB HID input report (`UHID_INPUT <id> <base64>`).
    pub async fn helper_uhid_input_raw(&self, id: u32, report: &[u8]) -> Result<(), AdbError> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(report);
        let req = format!("UHID_INPUT {id} {b64}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Sends a USB Boot Keyboard press+release pair via `/dev/uhid` (`UHID_KEY`).
    pub async fn helper_uhid_key(
        &self,
        id: u32,
        hid_usage: u8,
        modifiers: u8,
    ) -> Result<(), AdbError> {
        let req = format!("UHID_KEY {id} {hid_usage} {modifiers}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Sends a relative USB Mouse HID report via `/dev/uhid` (`UHID_MOUSE`).
    pub async fn helper_uhid_mouse(
        &self,
        id: u32,
        buttons: u8,
        dx: i8,
        dy: i8,
        wheel: i8,
    ) -> Result<(), AdbError> {
        let req = format!("UHID_MOUSE {id} {buttons} {dx} {dy} {wheel}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Reads the latest keyboard LED bitmask (`UHID_OUTPUT`: bit0=Num, bit1=Caps, bit2=Scroll).
    pub async fn helper_uhid_leds(&self, id: u32) -> Result<u8, AdbError> {
        let body = self.helper_simple_cmd(&format!("UHID_LEDS {id}\n")).await?;
        let text = String::from_utf8_lossy(&body);
        let mask_str = text.trim().strip_prefix("OK ").ok_or_else(|| {
            AdbError::MalformedResponse(format!("unexpected UHID_LEDS reply: {text:?}"))
        })?;
        mask_str.trim().parse::<u8>().map_err(|e| {
            AdbError::MalformedResponse(format!("invalid UHID_LEDS mask {mask_str:?}: {e}"))
        })
    }

    /// Closes an open `/dev/uhid` virtual device (`UHID_CLOSE`).
    pub async fn helper_uhid_close(&self, id: u32) -> Result<(), AdbError> {
        self.helper_simple_cmd(&format!("UHID_CLOSE {id}\n")).await?;
        Ok(())
    }

    /// Injects a Chrome API 23+ `ACTION_BUTTON_PRESS`/`RELEASE` mouse click (`MOUSE_CLICK`).
    pub async fn helper_mouse_click(
        &self,
        x: i32,
        y: i32,
        button: u32,
        display_id: Option<u32>,
    ) -> Result<(), AdbError> {
        let req = match display_id {
            Some(d) => format!("MOUSE_CLICK {x} {y} {button} {d}\n"),
            None => format!("MOUSE_CLICK {x} {y} {button}\n"),
        };
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Triggers Android `MediaScannerConnection.scanFile` so pushed files appear in Gallery/Files.
    pub async fn helper_scan_file(&self, remote_path: &str) -> Result<(), AdbError> {
        let clean = remote_path.trim();
        if clean.is_empty() || clean.contains('\n') || clean.contains('\r') {
            return Err(AdbError::ProtocolFail("invalid remote path for SCAN_FILE".to_string()));
        }
        let req = format!("SCAN_FILE {clean}\n");
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Lists Camera2 devices (`CAMERA_LIST`).
    pub async fn helper_camera_list(&self) -> Result<Vec<CameraInfo>, AdbError> {
        let body = self.helper_simple_cmd("CAMERA_LIST\n").await?;
        Ok(parse_camera_list_response(&String::from_utf8_lossy(&body)))
    }

    /// Starts zero-copy Camera2 -> OpenGLRunner (VFLIP) -> MediaCodec hardware video streaming (`PMV1`).
    #[allow(clippy::too_many_arguments)]
    pub async fn helper_camera_start(
        &self,
        selector: &str,
        max_width: u32,
        max_fps: u32,
        bitrate_bps: u32,
        codec: VideoCodec,
        torch: bool,
        zoom: f32,
    ) -> Result<(), AdbError> {
        validate_wire_token(selector, "camera")?;
        let req = format!(
            "CAMERA_START {selector} {max_width} {max_fps} {bitrate_bps} {} {} {:.2}\n",
            codec.as_helper_arg(),
            if torch { 1 } else { 0 },
            zoom.clamp(0.5, 20.0)
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Toggles camera flash torch (`CAMERA_TORCH 1|0`).
    pub async fn helper_camera_torch(&self, on: bool) -> Result<(), AdbError> {
        let req = format!("CAMERA_TORCH {}\n", if on { 1 } else { 0 });
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Adjusts Camera2 zoom ratio in-flight (`CAMERA_ZOOM <factor>`).
    pub async fn helper_camera_zoom(&self, zoom: f32) -> Result<(), AdbError> {
        let req = format!("CAMERA_ZOOM {:.2}\n", zoom.clamp(0.5, 20.0));
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Stops Camera2 streaming (`CAMERA_STOP`).
    pub async fn helper_camera_stop(&self) -> Result<(), AdbError> {
        self.helper_simple_cmd("CAMERA_STOP\n").await?;
        Ok(())
    }

    /// Starts compressed (`opus`/`aac` -> `PMA2`) or raw (`pcm` -> `PMA1`) audio capture.
    #[allow(clippy::too_many_arguments)]
    pub async fn helper_audio_capture_encoded(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
        render: bool,
        codec: AudioStreamCodec,
        bitrate_bps: u32,
    ) -> Result<(), AdbError> {
        let sr = sample_rate.clamp(8_000, 48_000);
        let ch = channels.clamp(1, 2);
        let uid_val = uid.unwrap_or(0);
        let ttl = max_secs.clamp(1, 60);
        let render_flag = if render { 1 } else { 0 };
        let br = bitrate_bps.clamp(16_000, 512_000);
        let req = format!(
            "AUDIO_CAPTURE_START usage={} sample_rate={sr} channels={ch} uid={uid_val} max_secs={ttl} render={render_flag} codec={} bitrate={br}\n",
            usage.as_helper_arg(),
            codec.as_helper_arg()
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    /// Launches an app in-process via `IActivityManager.startActivityAsUser` (`START_APP`).
    pub async fn helper_start_app(
        &self,
        package: &str,
        activity: Option<&str>,
        display_id: Option<u32>,
    ) -> Result<i32, AdbError> {
        validate_wire_token(package, "package")?;
        let act = match activity.map(str::trim).filter(|s| !s.is_empty()) {
            Some(a) => {
                validate_wire_token(a, "activity")?;
                a
            }
            None => "-",
        };
        let req = match display_id {
            Some(d) => format!("START_APP {package} {act} {d}\n"),
            None => format!("START_APP {package} {act}\n"),
        };
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        if let Some(rc_str) = text.trim().strip_prefix("OK rc=") {
            if let Ok(rc) = rc_str.trim().parse::<i32>() {
                return Ok(rc);
            }
        }
        Ok(0)
    }

    pub async fn helper_video_stop(&self) -> Result<(), AdbError> {
        self.helper_simple_cmd("VIDEO_STOP\n").await?;
        Ok(())
    }

    /// Opens a persistent raw ADB smart-socket stream to `localabstract:papz_mobile_video`
    /// emitting `PMV1` framed H.264 Annex-B packets.
    pub async fn helper_connect_video_stream(&self) -> Result<TcpStream, AdbError> {
        self.helper_connect_abstract_stream(VIDEO_SOCKET_NAME).await
    }

    pub async fn helper_audio_capture_start(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        self.helper_audio_capture_start_ex(usage, sample_rate, channels, uid, max_secs, false)
            .await
    }

    pub async fn helper_audio_capture_start_ex(
        &self,
        usage: AudioUsage,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
        render: bool,
    ) -> Result<(), AdbError> {
        let sr = sample_rate.clamp(8_000, 48_000);
        let ch = channels.clamp(1, 2);
        let uid_val = uid.unwrap_or(0);
        let ttl = max_secs.clamp(1, 60);
        let render_flag = if render { 1 } else { 0 };
        let req = format!(
            "AUDIO_CAPTURE_START usage={} sample_rate={sr} channels={ch} uid={uid_val} max_secs={ttl} render={render_flag}\n",
            usage.as_helper_arg()
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_audio_inject_start(
        &self,
        preset: AudioCapturePreset,
        sample_rate: u32,
        channels: u16,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        let sr = sample_rate.clamp(8_000, 48_000);
        let ch = channels.clamp(1, 2);
        let uid_val = uid.unwrap_or(0);
        let ttl = max_secs.clamp(1, 60);
        let req = format!(
            "AUDIO_INJECT_START preset={} sample_rate={sr} channels={ch} uid={uid_val} max_secs={ttl}\n",
            preset.as_helper_arg()
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_audio_duplex_start(
        &self,
        usage: AudioUsage,
        preset: AudioCapturePreset,
        sample_rate: u32,
        uid: Option<u32>,
        max_secs: u32,
    ) -> Result<(), AdbError> {
        let sr = sample_rate.clamp(8_000, 48_000);
        let uid_val = uid.unwrap_or(0);
        let ttl = max_secs.clamp(1, 60);
        let req = format!(
            "AUDIO_DUPLEX_START usage={} preset={} sample_rate={sr} uid={uid_val} max_secs={ttl}\n",
            usage.as_helper_arg(),
            preset.as_helper_arg()
        );
        self.helper_simple_cmd(&req).await?;
        Ok(())
    }

    pub async fn helper_audio_stop(&self) -> Result<(), AdbError> {
        self.helper_simple_cmd("AUDIO_STOP\n").await?;
        Ok(())
    }

    pub async fn helper_audio_status(&self) -> Result<String, AdbError> {
        let body = self.helper_simple_cmd("AUDIO_STATUS\n").await?;
        Ok(String::from_utf8_lossy(&body).trim().to_string())
    }

    /// Opens a persistent raw ADB smart-socket stream to `localabstract:papz_mobile_audio`
    /// speaking the 16-byte `PMA1` header + raw signed 16-bit LE PCM wire protocol.
    pub async fn helper_connect_audio_stream(&self) -> Result<TcpStream, AdbError> {
        self.helper_connect_abstract_stream(AUDIO_SOCKET_NAME).await
    }

    /// Queries offline on-device Android TTS voices via `papz-helper.dex` `TTS_VOICES`.
    pub async fn helper_tts_voices(
        &self,
        lang: Option<&str>,
    ) -> Result<NativeTtsCatalog, AdbError> {
        let req = match lang.map(str::trim).filter(|s| !s.is_empty()) {
            Some(prefix) => {
                validate_wire_token(prefix, "lang")?;
                format!("TTS_VOICES {prefix}\n")
            }
            None => "TTS_VOICES\n".to_string(),
        };
        let (ok, body) = self
            .helper_speech_exchange(
                req.as_bytes(),
                None,
                MAX_TEXT_PAYLOAD_BYTES,
                Duration::from_secs(15),
            )
            .await?;
        let text = String::from_utf8_lossy(&body);
        if !ok {
            return Err(AdbError::ProtocolFail(text.trim().to_string()));
        }
        parse_native_tts_voices_response(&text)
    }

    /// Synthesizes UTF-8 text to WAV on-device via `papz-helper.dex` `TTS_SYNTH`.
    pub async fn helper_tts_synth_wav(
        &self,
        text: &str,
        lang: Option<&str>,
        voice: Option<&str>,
        rate: f32,
        pitch: f32,
    ) -> Result<NativeTtsAudio, AdbError> {
        if text.trim().is_empty() {
            return Err(AdbError::ProtocolFail(
                "TTS_SYNTH text must not be empty".to_string(),
            ));
        }
        if text.chars().count() > MAX_NATIVE_TTS_TEXT_CHARS {
            return Err(AdbError::ProtocolFail(format!(
                "TTS_SYNTH text exceeds max length of {MAX_NATIVE_TTS_TEXT_CHARS} chars"
            )));
        }
        let lang_tok = lang
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("en-US");
        validate_wire_token(lang_tok, "lang")?;
        let voice_tok = voice.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("-");
        validate_wire_token(voice_tok, "voice")?;

        let clamped_rate = if rate.is_finite() {
            rate.clamp(0.25, 4.0)
        } else {
            1.0
        };
        let clamped_pitch = if pitch.is_finite() {
            pitch.clamp(0.25, 4.0)
        } else {
            1.0
        };
        let rate_x100 = (clamped_rate * 100.0).round() as u32;
        let pitch_x100 = (clamped_pitch * 100.0).round() as u32;
        let text_b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let req = format!("TTS_SYNTH {lang_tok} {voice_tok} {rate_x100} {pitch_x100} {text_b64}\n");

        let (ok, body) = self
            .helper_speech_exchange(
                req.as_bytes(),
                None,
                MAX_BINARY_PAYLOAD_BYTES,
                Duration::from_secs(25),
            )
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).trim().to_string(),
            ));
        }
        parse_native_tts_synth_response(&body)
    }

    /// Queries on-device Android speech recognition engine and installed languages via `STT_LANGUAGES`.
    pub async fn helper_stt_languages(&self) -> Result<NativeSttInfo, AdbError> {
        let (ok, body) = self
            .helper_speech_exchange(
                b"STT_LANGUAGES\n",
                None,
                MAX_TEXT_PAYLOAD_BYTES,
                Duration::from_secs(15),
            )
            .await?;
        let text = String::from_utf8_lossy(&body);
        if !ok {
            return Err(AdbError::ProtocolFail(text.trim().to_string()));
        }
        parse_native_stt_languages_response(&text)
    }

    /// Transcribes 16-bit LE mono PCM audio on-device via `papz-helper.dex` `STT_TRANSCRIBE`.
    pub async fn helper_stt_transcribe_pcm(
        &self,
        pcm_s16le_mono: &[u8],
        sample_rate: u32,
        lang: Option<&str>,
    ) -> Result<NativeSttResult, AdbError> {
        if pcm_s16le_mono.is_empty() {
            return Err(AdbError::ProtocolFail(
                "STT_TRANSCRIBE PCM payload must not be empty".to_string(),
            ));
        }
        if pcm_s16le_mono.len() > MAX_NATIVE_STT_PCM_BYTES {
            return Err(AdbError::PayloadTooLarge {
                limit: MAX_NATIVE_STT_PCM_BYTES,
            });
        }
        if !(8_000..=48_000).contains(&sample_rate) {
            return Err(AdbError::ProtocolFail(format!(
                "STT_TRANSCRIBE sample_rate {sample_rate} out of supported range 8000..=48000"
            )));
        }
        let lang_tok = lang
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("en-US");
        validate_wire_token(lang_tok, "lang")?;

        let header = format!(
            "STT_TRANSCRIBE {lang_tok} {sample_rate} {}\n",
            pcm_s16le_mono.len()
        );
        let (ok, body) = self
            .helper_speech_exchange(
                header.as_bytes(),
                Some(pcm_s16le_mono),
                MAX_TEXT_PAYLOAD_BYTES,
                Duration::from_secs(25),
            )
            .await?;
        let text = String::from_utf8_lossy(&body);
        if !ok {
            let trimmed = text.trim();
            let clean = trimmed.strip_prefix("ERR ").unwrap_or(trimmed);
            return Err(AdbError::ProtocolFail(clean.to_string()));
        }
        parse_native_stt_transcribe_response(&text)
    }

    async fn helper_speech_exchange(
        &self,
        header: &[u8],
        binary_body: Option<&[u8]>,
        max_bytes: usize,
        min_timeout: Duration,
    ) -> Result<(bool, Vec<u8>), AdbError> {
        let mut stream = self.helper_connect_abstract_stream(HELPER_SOCKET_NAME).await?;
        let timeout_dur = self.wire().command_timeout.max(min_timeout);
        tokio::time::timeout(timeout_dur, async {
            stream.write_all(header).await?;
            if let Some(payload) = binary_body {
                stream.write_all(payload).await?;
            }
            stream.flush().await?;

            let mut hdr = [0u8; 5];
            stream.read_exact(&mut hdr).await?;
            let ok = hdr[0] == 0;
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if len > max_bytes {
                return Err(AdbError::PayloadTooLarge { limit: max_bytes });
            }
            let mut body = vec![0u8; len];
            if len > 0 {
                stream.read_exact(&mut body).await?;
            }
            Ok((ok, body))
        })
        .await
        .map_err(|_| AdbError::Timeout {
            timeout_ms: timeout_dur.as_millis() as u64,
        })?
    }

    async fn helper_connect_abstract_stream(&self, socket_name: &str) -> Result<TcpStream, AdbError> {
        let mut stream = self.wire().connect_stream().await?;
        let timeout_dur = self.wire().command_timeout;
        let serial = self.serial();
        tokio::time::timeout(timeout_dur, async {
            send_adb_frame(&mut stream, &format!("host:transport:{serial}")).await?;
            read_adb_status(&mut stream).await?;
            send_adb_frame(&mut stream, &format!("localabstract:{socket_name}")).await?;
            read_adb_status(&mut stream).await?;
            Ok::<(), AdbError>(())
        })
        .await
        .map_err(|_| AdbError::Timeout {
            timeout_ms: timeout_dur.as_millis() as u64,
        })??;
        Ok(stream)
    }
}

fn validate_wire_token(token: &str, field: &str) -> Result<(), AdbError> {
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AdbError::ProtocolFail(format!(
            "invalid {field} token {token:?}: must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

async fn send_adb_frame(stream: &mut TcpStream, cmd: &str) -> Result<(), AdbError> {
    let len = cmd.len();
    if len > 0xFFFF {
        return Err(AdbError::MalformedResponse(
            "ADB command exceeds 65535-byte smart-socket frame limit".to_string(),
        ));
    }
    let framed = format!("{len:04x}{cmd}");
    stream.write_all(framed.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_adb_status(stream: &mut TcpStream) -> Result<(), AdbError> {
    let mut status = [0u8; 4];
    stream.read_exact(&mut status).await?;
    match &status {
        b"OKAY" => Ok(()),
        b"FAIL" => {
            let mut len_hex = [0u8; 4];
            stream.read_exact(&mut len_hex).await?;
            let hex_str = std::str::from_utf8(&len_hex)
                .map_err(|_| AdbError::MalformedResponse("non-UTF8 FAIL hex length".to_string()))?;
            let len = usize::from_str_radix(hex_str, 16)
                .map_err(|_| {
                    AdbError::MalformedResponse(format!("invalid FAIL hex length: {hex_str:?}"))
                })?
                .min(16 * 1024);
            let mut msg = vec![0u8; len];
            stream.read_exact(&mut msg).await?;
            Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&msg).into_owned(),
            ))
        }
        other => Err(AdbError::MalformedResponse(format!(
            "expected OKAY/FAIL, got {:?}",
            String::from_utf8_lossy(other)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_dex_hash_is_16_hex_chars_and_stable() {
        let h1 = helper_dex_hash();
        let h2 = helper_dex_hash();
        assert_eq!(h1.len(), 16);
        assert_eq!(h1, h2);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(helper_dex_size() > 10_000);
    }

    #[test]
    fn helper_version_is_0_8_0() {
        assert_eq!(HELPER_VERSION, "0.8.0");
        assert_eq!(HELPER_EXPECTED_VERSION, "0.8.0");
        assert_eq!(HELPER_PROTOCOL_BANNER, "PONG papz-helper v0.8.0");
        assert_eq!(VIDEO_SOCKET_NAME, "papz_mobile_video");
        assert_eq!(AUDIO_SOCKET_NAME, "papz_mobile_audio");

        let cams = parse_camera_list_response(
            "0|back|max_size=3840x2160|flash=1|zoom=0.5..8.0\n1|front|max_size=1920x1080|flash=0|zoom=1.0..4.0\n",
        );
        assert_eq!(cams.len(), 2);
        assert_eq!(cams[0].id, "0");
        assert_eq!(cams[0].facing, "back");
        assert_eq!((cams[0].max_width, cams[0].max_height), (3840, 2160));
        assert!(cams[0].flash);
        assert_eq!(cams[1].facing, "front");
        assert!(!cams[1].flash);
    }

    #[test]
    fn audio_usage_and_preset_formatting_and_parsing() {
        assert_eq!(AudioUsage::Media.as_helper_arg(), "media");
        assert_eq!(AudioUsage::Accessibility.as_helper_arg(), "a11y");
        assert_eq!(AudioUsage::Voice.as_helper_arg(), "voice");
        assert_eq!(AudioUsage::All.as_helper_arg(), "all");
        assert_eq!(AudioUsage::Accessibility.to_string(), "a11y");
        assert_eq!("media".parse::<AudioUsage>().unwrap(), AudioUsage::Media);
        assert_eq!(
            "accessibility".parse::<AudioUsage>().unwrap(),
            AudioUsage::Accessibility
        );
        assert_eq!("a11y".parse::<AudioUsage>().unwrap(), AudioUsage::Accessibility);
        assert_eq!("voice".parse::<AudioUsage>().unwrap(), AudioUsage::Voice);
        assert_eq!("all".parse::<AudioUsage>().unwrap(), AudioUsage::All);
        assert!("bogus".parse::<AudioUsage>().is_err());

        assert_eq!(AudioCapturePreset::Mic.as_helper_arg(), "mic");
        assert_eq!(AudioCapturePreset::VoiceRecognition.as_helper_arg(), "voice_rec");
        assert_eq!(AudioCapturePreset::VoiceCommunication.as_helper_arg(), "voice_comm");
        assert_eq!(AudioCapturePreset::All.as_helper_arg(), "all");
        assert_eq!(AudioCapturePreset::VoiceRecognition.to_string(), "voice_rec");
        assert_eq!("mic".parse::<AudioCapturePreset>().unwrap(), AudioCapturePreset::Mic);
        assert_eq!(
            "voice_rec".parse::<AudioCapturePreset>().unwrap(),
            AudioCapturePreset::VoiceRecognition
        );
        assert_eq!(
            "voice_communication".parse::<AudioCapturePreset>().unwrap(),
            AudioCapturePreset::VoiceCommunication
        );
        assert_eq!("all".parse::<AudioCapturePreset>().unwrap(), AudioCapturePreset::All);
        assert!("nope".parse::<AudioCapturePreset>().is_err());

        let cfg = AudioPolicyConfig::default();
        assert_eq!(cfg.usage, AudioUsage::All);
        assert_eq!(cfg.preset, AudioCapturePreset::All);
        assert_eq!(cfg.sample_rate, 16_000);
        assert_eq!(cfg.channels, 1);
        assert_eq!(cfg.uid, None);
        assert_eq!(cfg.max_secs, 30);
        assert!(!cfg.render);
        assert_eq!("auto".parse::<InputMode>().unwrap(), InputMode::Auto);
        assert_eq!("uhid".parse::<InputMode>().unwrap(), InputMode::Uhid);
        assert_eq!("sdk".parse::<InputMode>().unwrap(), InputMode::Sdk);
    }

    #[test]
    fn helper_status_deserializes_v01_v03_and_v04_payloads() {
        let v01 = r#"{"ok":true,"version":"0.1.7","api":34,"input":true,"uiauto":true,"uiauto_err":""}"#;
        let st1: HelperStatus = serde_json::from_str(v01).expect("parse v0.1");
        assert_eq!(st1.version, "0.1.7");
        assert!(!st1.shell_ctx);
        assert!(st1.dex_hash.is_empty());
        assert_eq!(st1.vdisplays, 0);
        assert!(!st1.video_streaming);
        assert!(st1.audio_active.is_empty());

        let v08 = r#"{"ok":true,"banner":"PONG papz-helper v0.8.0","version":"0.8.0","api":38,"input":true,"uiauto":true,"shell_ctx":true,"clipboard":true,"events":true,"vdisplays":2,"video_streaming":true,"audio_active":"duplex","uhid":true,"uhid_devices":1,"display_power":true,"screen_powered_off":false,"inject_events_denied":false,"dex_hash":"0123456789abcdef","uiauto_err":""}"#;
        let st6: HelperStatus = serde_json::from_str(v08).expect("parse v0.8");
        assert_eq!(st6.version, HELPER_EXPECTED_VERSION);
        assert_eq!(st6.banner, HELPER_PROTOCOL_BANNER);
        assert!(st6.shell_ctx && st6.clipboard && st6.events && st6.uhid && st6.display_power);
        assert_eq!(st6.uhid_devices, 1);
        assert_eq!(st6.vdisplays, 2);
        assert!(st6.video_streaming);
        assert_eq!(st6.audio_active, "duplex");
        assert_eq!(st6.dex_hash, "0123456789abcdef");
    }

    #[test]
    fn parse_native_tts_voices_response_parses_catalog_and_errors() {
        let raw = "OK com.google.android.tts\n\
                   en-us-x-iob-local|en-US|400|200\n\
                   en-us-x-sfg-local|en-US|400|200\n";
        let cat = parse_native_tts_voices_response(raw).expect("parse TTS_VOICES");
        assert_eq!(cat.engine, "com.google.android.tts");
        assert_eq!(
            cat.voices,
            vec![
                NativeTtsVoice {
                    name: "en-us-x-iob-local".to_string(),
                    locale: "en-US".to_string(),
                    quality: 400,
                    latency: 200,
                },
                NativeTtsVoice {
                    name: "en-us-x-sfg-local".to_string(),
                    locale: "en-US".to_string(),
                    quality: 400,
                    latency: 200,
                },
            ]
        );

        let empty = parse_native_tts_voices_response("OK com.google.android.tts\n").expect("empty");
        assert_eq!(empty.engine, "com.google.android.tts");
        assert!(empty.voices.is_empty());

        assert!(parse_native_tts_voices_response("ERR no engine").is_err());
        assert!(parse_native_tts_voices_response("OK com.google.android.tts\nbad_row").is_err());
    }

    #[test]
    fn parse_native_tts_synth_response_parses_wav_header_and_validates_payload() {
        let mut fake_wav = Vec::new();
        fake_wav.extend_from_slice(b"RIFF");
        fake_wav.extend_from_slice(&36u32.to_le_bytes());
        fake_wav.extend_from_slice(b"WAVE");
        fake_wav.extend_from_slice(&[0u8; 32]);

        let mut frame = format!(
            "OK com.google.android.tts 24000 1 31 {}\n",
            fake_wav.len()
        )
        .into_bytes();
        frame.extend_from_slice(&fake_wav);

        let audio = parse_native_tts_synth_response(&frame).expect("parse TTS_SYNTH");
        assert_eq!(audio.engine, "com.google.android.tts");
        assert_eq!(audio.sample_rate, 24_000);
        assert_eq!(audio.channels, 1);
        assert_eq!(audio.elapsed_ms, 31);
        assert_eq!(audio.wav_bytes, fake_wav);

        assert!(parse_native_tts_synth_response(b"ERR synth timeout\n").is_err());
        assert!(parse_native_tts_synth_response(b"OK com.google.android.tts 24000 1 31 999\nRIFF0000WAVE").is_err());
        assert!(parse_native_tts_synth_response(b"OK com.google.android.tts 24000 1 31 4\nNOPE").is_err());
    }

    #[test]
    fn parse_native_stt_languages_response_handles_installed_and_empty() {
        let raw = "OK engine=com.google.android.as/com.google.android.apps.miphone.aiai.app.AiAiSpeechRecognitionService installed=en-US,es-ES supported_count=36\n";
        let info = parse_native_stt_languages_response(raw).expect("parse STT_LANGUAGES");
        assert_eq!(
            info.engine,
            "com.google.android.as/com.google.android.apps.miphone.aiai.app.AiAiSpeechRecognitionService"
        );
        assert_eq!(info.installed_languages, vec!["en-US", "es-ES"]);
        assert_eq!(info.supported_count, 36);

        let empty = parse_native_stt_languages_response(
            "OK engine=com.google.android.tts/GoogleTTSRecognitionService installed= supported_count=0",
        )
        .expect("empty installed");
        assert!(empty.installed_languages.is_empty());
        assert_eq!(empty.supported_count, 0);

        assert!(parse_native_stt_languages_response("ERR unavailable").is_err());
        assert!(parse_native_stt_languages_response("OK engine=foo").is_err());
    }

    #[test]
    fn parse_native_stt_transcribe_response_decodes_base64_and_errors() {
        let text = "Hello, Papz! Café 🎙️";
        let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let raw = format!("OK com.google.android.as 1018 {b64}\n");
        let res = parse_native_stt_transcribe_response(&raw).expect("parse STT_TRANSCRIBE");
        assert_eq!(res.engine, "com.google.android.as");
        assert_eq!(res.elapsed_ms, 1018);
        assert_eq!(res.transcript, text);

        let silent = parse_native_stt_transcribe_response("OK com.google.android.as 412 \n")
            .expect("empty transcript");
        assert_eq!(silent.transcript, "");
        assert_eq!(silent.elapsed_ms, 412);

        assert!(parse_native_stt_transcribe_response("ERR SpeechRecognizer error 7 (ERROR_NO_MATCH)\n").is_err());
        assert!(parse_native_stt_transcribe_response("OK com.google.android.as bad_ms !!").is_err());
    }

    #[tokio::test]
    async fn helper_stt_transcribe_pcm_streams_header_and_raw_pcm_over_localabstract() {
        use crate::client::AdbClient;
        use crate::wire::AdbWire;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let sample_pcm = vec![0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let expected_pcm = sample_pcm.clone();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).await.expect("len1");
            let len1 = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
            let mut cmd1 = vec![0u8; len1];
            sock.read_exact(&mut cmd1).await.expect("cmd1");
            assert_eq!(std::str::from_utf8(&cmd1).unwrap(), "host:transport:speech-dev");
            sock.write_all(b"OKAY").await.unwrap();

            sock.read_exact(&mut len_buf).await.expect("len2");
            let len2 = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
            let mut cmd2 = vec![0u8; len2];
            sock.read_exact(&mut cmd2).await.expect("cmd2");
            assert_eq!(
                std::str::from_utf8(&cmd2).unwrap(),
                "localabstract:papz_mobile_helper"
            );
            sock.write_all(b"OKAY").await.unwrap();

            let expected_hdr = format!("STT_TRANSCRIBE en-US 16000 {}\n", expected_pcm.len());
            let mut got_hdr = vec![0u8; expected_hdr.len()];
            sock.read_exact(&mut got_hdr).await.expect("read hdr");
            assert_eq!(std::str::from_utf8(&got_hdr).unwrap(), expected_hdr);

            let mut got_pcm = vec![0u8; expected_pcm.len()];
            sock.read_exact(&mut got_pcm).await.expect("read pcm");
            assert_eq!(got_pcm, expected_pcm);

            let b64 = base64::engine::general_purpose::STANDARD.encode(b"testing native stt");
            let body = format!("OK com.google.android.as 980 {b64}\n");
            let mut resp = Vec::with_capacity(5 + body.len());
            resp.push(0u8);
            resp.extend_from_slice(&(body.len() as u32).to_be_bytes());
            resp.extend_from_slice(body.as_bytes());
            sock.write_all(&resp).await.unwrap();
        });

        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            port,
            Duration::from_secs(2),
            Duration::from_secs(2),
            false,
        ));
        let dev = client.device("speech-dev");
        let res = dev
            .helper_stt_transcribe_pcm(&sample_pcm, 16_000, Some("en-US"))
            .await
            .expect("transcribe");
        assert_eq!(res.engine, "com.google.android.as");
        assert_eq!(res.elapsed_ms, 980);
        assert_eq!(res.transcript, "testing native stt");
        server.await.expect("server join");
    }

    #[test]
    fn parse_display_create_and_list_responses() {
        assert_eq!(parse_display_create_response("OK 15\n").unwrap(), 15);
        assert!(parse_display_create_response("ERR denied").is_err());

        let raw = "15 720 1280 320 42\n16 1080 1920 420 0\n";
        let list = parse_display_list_response(raw).expect("parse DISPLAY_LIST");
        assert_eq!(
            list,
            vec![
                VirtualDisplayInfo {
                    display_id: 15,
                    width: 720,
                    height: 1280,
                    density_dpi: 320,
                    frame_seq: 42,
                },
                VirtualDisplayInfo {
                    display_id: 16,
                    width: 1080,
                    height: 1920,
                    density_dpi: 420,
                    frame_seq: 0,
                },
            ]
        );
        assert!(parse_display_list_response("").unwrap().is_empty());
        assert!(parse_display_list_response("15 720 1280").is_err());
    }

    #[test]
    fn parse_smart_screencap_handles_unchanged_and_webp_frames() {
        let unchanged = parse_smart_screencap_response(b"UNCHANGED 77").expect("unchanged");
        assert_eq!(
            unchanged,
            SmartFrame {
                seq: 77,
                unchanged: true,
                webp: None,
            }
        );

        let fake_webp = b"RIFF\x14\x00\x00\x00WEBPVP8 \x08\x00\x00\x00\x00\x00\x00\x00";
        let mut frame_bytes = format!("OK 78 {}\n", fake_webp.len()).into_bytes();
        frame_bytes.extend_from_slice(fake_webp);
        let parsed = parse_smart_screencap_response(&frame_bytes).expect("ok webp");
        assert_eq!(parsed.seq, 78);
        assert!(!parsed.unchanged);
        assert_eq!(parsed.webp.as_deref(), Some(fake_webp.as_slice()));

        // Length mismatch and invalid magic must fail cleanly.
        assert!(parse_smart_screencap_response(b"OK 78 999\nRIFF0000WEBP").is_err());
        assert!(parse_smart_screencap_response(b"OK 78 4\nNOPE").is_err());
        assert!(parse_smart_screencap_response(b"ERR fail").is_err());
    }

    #[test]
    fn parse_clipboard_get_handles_empty_and_unicode() {
        assert_eq!(parse_clipboard_get_response("OK ").unwrap(), "");
        let sample = "Hello 🌍 café — \"quoted\"";
        let b64 = base64::engine::general_purpose::STANDARD.encode(sample.as_bytes());
        assert_eq!(
            parse_clipboard_get_response(&format!("OK {b64}")).unwrap(),
            sample
        );
        assert!(parse_clipboard_get_response("ERR nope").is_err());
    }

    #[test]
    fn parse_helper_events_decodes_seq_and_json_array() {
        let json = r#"[
            {"seq":4,"timestamp_ms":1710000001000,"event_type":"toast","package":"com.example.app","text":"Saved ✓"},
            {"seq":5,"timestamp_ms":1710000002500,"event_type":"window_state_changed","package":"com.google.android.permissioncontroller","text":"GrantPermissionsActivity"},
            {"seq":6,"timestamp_ms":1710000003000,"event_type":"announcement","package":"com.example.app","text":"Item added to cart"}
        ]"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
        let (latest, events) =
            parse_helper_events_response(&format!("OK 6 {b64}")).expect("decode events");
        assert_eq!(latest, 6);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].seq, 4);
        assert_eq!(events[0].display_id, None);
        assert_eq!(events[0].event_type, "toast");
        assert_eq!(events[0].text, "Saved ✓");
        assert_eq!(events[1].seq, 5);
        assert_eq!(events[1].display_id, None);
        assert_eq!(events[1].event_type, "window_state_changed");
        assert_eq!(
            events[1].package,
            "com.google.android.permissioncontroller"
        );
        assert_eq!(events[2].seq, 6);
        assert_eq!(events[2].display_id, None);
        assert_eq!(events[2].event_type, "announcement");
        assert_eq!(events[2].text, "Item added to cart");

        let empty_b64 = base64::engine::general_purpose::STANDARD.encode(b"[]");
        let (latest_empty, empty_events) =
            parse_helper_events_response(&format!("OK 5 {empty_b64}")).expect("empty");
        assert_eq!(latest_empty, 5);
        assert!(empty_events.is_empty());

        assert!(parse_helper_events_response("ERR boom").is_err());
        assert!(parse_helper_events_response("OK not_a_num W10=").is_err());
    }

    #[test]
    fn parse_helper_events_handles_display_id_and_negative_values() {
        let json = r#"[
            {"seq":10,"timestamp_ms":1710000010000,"display_id":0,"event_type":"toast","package":"com.example.a","text":"Main"},
            {"seq":11,"timestamp_ms":1710000011000,"display_id":3,"event_type":"window_state_changed","package":"com.example.b","text":"TabActivity"},
            {"seq":12,"timestamp_ms":1710000012000,"display_id":-1,"event_type":"notification","package":"com.example.c","text":"UnknownDisplay"},
            {"seq":13,"timestamp_ms":1710000013000,"display_id":null,"event_type":"announcement","package":"com.example.d","text":"NullDisplay"}
        ]"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
        let (latest, events) =
            parse_helper_events_response(&format!("OK 13 {b64}")).expect("decode events");
        assert_eq!(latest, 13);
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].display_id, Some(0));
        assert_eq!(events[1].display_id, Some(3));
        assert_eq!(events[2].display_id, None);
        assert_eq!(events[3].display_id, None);

        let serialized_some = serde_json::to_string(&events[1]).expect("serialize with display_id");
        assert!(serialized_some.contains("\"display_id\":3"));
        let serialized_none = serde_json::to_string(&events[2]).expect("serialize without display_id");
        assert!(!serialized_none.contains("display_id"));
    }

    #[tokio::test]
    async fn helper_recent_events_for_display_sends_optional_display_arg() {
        use crate::client::AdbClient;
        use crate::wire::AdbWire;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            let expected_cmds = ["EVENTS_GET 10\n", "EVENTS_GET 10 2\n"];
            for (idx, expected_cmd) in expected_cmds.iter().enumerate() {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut len_buf = [0u8; 4];
                sock.read_exact(&mut len_buf).await.expect("len1");
                let len1 =
                    usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
                let mut cmd1 = vec![0u8; len1];
                sock.read_exact(&mut cmd1).await.expect("cmd1");
                assert_eq!(std::str::from_utf8(&cmd1).unwrap(), "host:transport:ev-dev");
                sock.write_all(b"OKAY").await.unwrap();

                sock.read_exact(&mut len_buf).await.expect("len2");
                let len2 =
                    usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
                let mut cmd2 = vec![0u8; len2];
                sock.read_exact(&mut cmd2).await.expect("cmd2");
                assert_eq!(
                    std::str::from_utf8(&cmd2).unwrap(),
                    "localabstract:papz_mobile_helper"
                );
                sock.write_all(b"OKAY").await.unwrap();

                let mut got = vec![0u8; expected_cmd.len()];
                sock.read_exact(&mut got).await.expect("read req");
                assert_eq!(std::str::from_utf8(&got).unwrap(), *expected_cmd);

                let json = if idx == 0 {
                    r#"[{"seq":11,"timestamp_ms":100,"display_id":0,"event_type":"toast","package":"p0","text":"d0"},{"seq":12,"timestamp_ms":200,"display_id":2,"event_type":"toast","package":"p2","text":"d2"}]"#
                } else {
                    r#"[{"seq":12,"timestamp_ms":200,"display_id":2,"event_type":"toast","package":"p2","text":"d2"}]"#
                };
                let b64 = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
                let body = format!("OK 12 {b64}");
                let mut resp = Vec::with_capacity(5 + body.len());
                resp.push(0u8);
                resp.extend_from_slice(&(body.len() as u32).to_be_bytes());
                resp.extend_from_slice(body.as_bytes());
                sock.write_all(&resp).await.unwrap();
            }
        });

        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            port,
            Duration::from_secs(2),
            Duration::from_secs(2),
            false,
        ));
        let dev = client.device("ev-dev");

        let (seq_all, ev_all) = dev
            .helper_recent_events_for_display(10, None)
            .await
            .expect("all events");
        assert_eq!(seq_all, 12);
        assert_eq!(ev_all.len(), 2);
        assert_eq!(ev_all[0].display_id, Some(0));
        assert_eq!(ev_all[1].display_id, Some(2));

        let (seq_d2, ev_d2) = dev
            .helper()
            .recent_events_for_display(10, Some(2))
            .await
            .expect("d2 events");
        assert_eq!(seq_d2, 12);
        assert_eq!(ev_d2.len(), 1);
        assert_eq!(ev_d2[0].display_id, Some(2));
        assert_eq!(ev_d2[0].text, "d2");

        server.await.expect("server join");
    }

    #[test]
    fn android_device_implements_driver_and_sprint_b_extensions() {
        fn assert_ext<T: papz_mobile_core::DeviceDriver + papz_mobile_core::VirtualDisplayExt + papz_mobile_core::VideoStreamExt>() {}
        assert_ext::<AndroidDevice>();
    }

    #[tokio::test]
    async fn connect_video_stream_opens_localabstract_video_socket() {
        use crate::client::AdbClient;
        use crate::wire::AdbWire;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            // 1. Expect host:transport:test-serial
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).await.expect("len1");
            let len1 = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
            let mut cmd1 = vec![0u8; len1];
            sock.read_exact(&mut cmd1).await.expect("cmd1");
            assert_eq!(std::str::from_utf8(&cmd1).unwrap(), "host:transport:test-serial");
            sock.write_all(b"OKAY").await.unwrap();

            // 2. Expect localabstract:papz_mobile_video
            sock.read_exact(&mut len_buf).await.expect("len2");
            let len2 = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
            let mut cmd2 = vec![0u8; len2];
            sock.read_exact(&mut cmd2).await.expect("cmd2");
            assert_eq!(
                std::str::from_utf8(&cmd2).unwrap(),
                "localabstract:papz_mobile_video"
            );
            sock.write_all(b"OKAY").await.unwrap();

            // 3. Emit a 24-byte PMV1 STREAM_INFO packet (720x1280).
            let mut pkt = Vec::with_capacity(24);
            pkt.extend_from_slice(b"PMV1");
            pkt.push(0x04); // STREAM_INFO
            pkt.push(0x01); // H.264 Annex-B
            pkt.extend_from_slice(&0u16.to_be_bytes());
            pkt.extend_from_slice(&0u64.to_be_bytes());
            pkt.extend_from_slice(&4u32.to_be_bytes());
            pkt.extend_from_slice(&720u16.to_be_bytes());
            pkt.extend_from_slice(&1280u16.to_be_bytes());
            sock.write_all(&pkt).await.unwrap();
        });

        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            port,
            Duration::from_secs(2),
            Duration::from_secs(2),
            false,
        ));
        let dev = client.device("test-serial");
        let mut stream = dev.connect_video_stream().await.expect("connect video");
        let mut buf = [0u8; 24];
        stream.read_exact(&mut buf).await.expect("read PMV1");
        assert_eq!(&buf[0..4], b"PMV1");
        assert_eq!(buf[4], 0x04);
        assert_eq!(buf[5], 0x01);
        assert_eq!(u16::from_be_bytes([buf[20], buf[21]]), 720);
        assert_eq!(u16::from_be_bytes([buf[22], buf[23]]), 1280);
        server.await.expect("server join");
    }

    #[tokio::test]
    async fn connect_audio_stream_opens_localabstract_audio_socket() {
        use crate::client::AdbClient;
        use crate::wire::AdbWire;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            // 1. Expect host:transport:test-serial
            let mut len_buf = [0u8; 4];
            sock.read_exact(&mut len_buf).await.expect("len1");
            let len1 = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
            let mut cmd1 = vec![0u8; len1];
            sock.read_exact(&mut cmd1).await.expect("cmd1");
            assert_eq!(std::str::from_utf8(&cmd1).unwrap(), "host:transport:test-serial");
            sock.write_all(b"OKAY").await.unwrap();

            // 2. Expect localabstract:papz_mobile_audio
            sock.read_exact(&mut len_buf).await.expect("len2");
            let len2 = usize::from_str_radix(std::str::from_utf8(&len_buf).unwrap(), 16).unwrap();
            let mut cmd2 = vec![0u8; len2];
            sock.read_exact(&mut cmd2).await.expect("cmd2");
            assert_eq!(
                std::str::from_utf8(&cmd2).unwrap(),
                "localabstract:papz_mobile_audio"
            );
            sock.write_all(b"OKAY").await.unwrap();

            // 3. Emit exact 16-byte PMA1 header (16000 Hz, 1 ch, 16-bit, reserved=0) + 4 PCM bytes.
            let mut hdr = Vec::with_capacity(20);
            hdr.extend_from_slice(b"PMA1");
            hdr.extend_from_slice(&16_000u32.to_be_bytes());
            hdr.extend_from_slice(&1u16.to_be_bytes());
            hdr.extend_from_slice(&16u16.to_be_bytes());
            hdr.extend_from_slice(&0u32.to_be_bytes());
            hdr.extend_from_slice(&1024i16.to_le_bytes());
            hdr.extend_from_slice(&(-1024i16).to_le_bytes());
            sock.write_all(&hdr).await.unwrap();
        });

        let client = AdbClient::with_wire(AdbWire::new(
            "127.0.0.1",
            port,
            Duration::from_secs(2),
            Duration::from_secs(2),
            false,
        ));
        let dev = client.device("test-serial");
        let mut stream = dev.connect_audio_stream().await.expect("connect audio");
        let mut buf = [0u8; 20];
        stream.read_exact(&mut buf).await.expect("read PMA1");
        assert_eq!(&buf[0..4], b"PMA1");
        assert_eq!(u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]), 16_000);
        assert_eq!(u16::from_be_bytes([buf[8], buf[9]]), 1);
        assert_eq!(u16::from_be_bytes([buf[10], buf[11]]), 16);
        assert_eq!(u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]), 0);
        assert_eq!(i16::from_le_bytes([buf[16], buf[17]]), 1024);
        assert_eq!(i16::from_le_bytes([buf[18], buf[19]]), -1024);
        server.await.expect("server join");
    }

    #[test]
    fn parse_encoders_response_parses_hw_alignment_and_low_latency() {
        let raw = "video/avc|c2.exynos.h264.encoder|hw=1|align=16x16|max=3840x2160|low_latency=1|tier=hw\n\
                   video/hevc|c2.mtk.hevc.encoder|hw=1|align=64x32|max=7680x4320|low_latency=0\n\
                   video/avc|c2.android.inproc.avc.encoder|hw=0|align=2x2|max=1920x1080|low_latency=0|tier=inproc_sw\n\
                   video/avc|c2.android.avc.encoder|hw=0|align=2x2|max=1920x1080|low_latency=0|tier=ipc_sw\n";
        let encs = parse_encoders_response(raw);
        assert_eq!(encs.len(), 4);
        assert_eq!(encs[0].name, "c2.exynos.h264.encoder");
        assert!(encs[0].hardware);
        assert!(encs[0].low_latency);
        assert_eq!(encs[0].tier, "hw");
        assert_eq!((encs[0].width_align, encs[0].height_align), (16, 16));
        assert_eq!((encs[0].max_width, encs[0].max_height), (3840, 2160));
        assert_eq!(encs[1].name, "c2.mtk.hevc.encoder");
        assert_eq!(encs[1].tier, "hw");
        assert_eq!((encs[1].width_align, encs[1].height_align), (64, 32));
        assert!(!encs[2].hardware);
        assert_eq!(encs[2].tier, "inproc_sw");
        assert!(!encs[3].hardware);
        assert_eq!(encs[3].tier, "ipc_sw");
    }
}
