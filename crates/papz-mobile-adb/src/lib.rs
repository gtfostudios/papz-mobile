//! `papz-mobile-adb` — Pure-Rust async ADB smart-socket wire client for USB, Wireless ADB,
//! and Android Emulators.

#![forbid(unsafe_code)]

pub mod apk_audit;
pub mod client;
pub mod helper;
pub mod telemetry;
pub mod wire;

pub use apk_audit::{
    audit_artifact, audit_elf_bytes, audit_zip_bytes, ApkAuditReport, ArtifactKind, AuditFinding,
    AuditSeverity, NativeLibAudit, PAGE_SIZE_16KB, PAGE_SIZE_4KB,
};
pub use client::{
    classify_adb_transport, escape_android_input_text, parse_animation_scales, parse_devices_long,
    parse_foreground_component, parse_gfxinfo_frame_count, parse_notifications_dumpsys,
    parse_package_list, parse_package_uid, parse_wifi_ipv4_from_addr, parse_wifi_ipv4_from_route,
    AdbClient, AndroidDevice, AnimationScales, DeviceNotification, StartedRecording,
};
pub use helper::{
    helper_dex_hash, helper_dex_size, parse_camera_list_response, parse_clipboard_get_response,
    parse_display_create_response, parse_display_list_response, parse_encoders_response,
    parse_helper_events_response, parse_native_stt_languages_response,
    parse_native_stt_transcribe_response, parse_native_tts_synth_response,
    parse_native_tts_voices_response, parse_smart_screencap_response, AudioCapturePreset,
    AudioPolicyConfig, AudioStreamCodec, AudioUsage, CameraInfo, HardwareEncoderInfo, HelperClient,
    HelperEvent, HelperStatus, HwProbeReport, InputMode, NativeSttInfo, NativeSttResult,
    NativeTtsAudio, NativeTtsCatalog, NativeTtsVoice, SmartFrame, UhidKind, VirtualDisplayInfo,
    AUDIO_SOCKET_NAME, HELPER_EXPECTED_VERSION, HELPER_PROTOCOL_BANNER, HELPER_SOCKET_NAME,
    HELPER_VERSION, VIDEO_SOCKET_NAME,
};
pub use telemetry::{
    check_network_state_safety, collect_crashes_detailed, is_wireless_adb_serial,
    merge_and_filter_crashes, merge_and_filter_crashes_detailed, parse_battery_dumpsys,
    parse_dropbox_crashes, parse_dropbox_crashes_detailed, parse_gfxinfo_stats,
    parse_logcat_crashes, parse_logcat_crashes_detailed, parse_meminfo, parse_resolved_activity,
    parse_startup_metrics, parse_thermal_status, DetailedCrashEntry, DEFAULT_CRASH_LIMIT,
    MAX_CRASH_FRAMES,
};
pub use wire::{
    AdbError, AdbWire, SyncDirEntry, SyncStat, MAX_BINARY_PAYLOAD_BYTES, MAX_TEXT_PAYLOAD_BYTES,
};
