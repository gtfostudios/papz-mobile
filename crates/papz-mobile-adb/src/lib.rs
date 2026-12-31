//! `papz-mobile-adb` — Pure-Rust async ADB smart-socket wire client for USB, Wireless ADB,
//! and Android Emulators.

#![forbid(unsafe_code)]

pub mod client;
pub mod helper;
pub mod wire;

pub use client::{
    classify_adb_transport, escape_android_input_text, parse_animation_scales, parse_devices_long,
    parse_foreground_component, parse_gfxinfo_frame_count, parse_notifications_dumpsys,
    parse_package_list, AdbClient, AndroidDevice, AnimationScales, DeviceNotification,
};
pub use helper::{
    helper_dex_hash, helper_dex_size, parse_clipboard_get_response, parse_helper_events_response,
    HelperClient, HelperEvent, HelperStatus, HELPER_EXPECTED_VERSION, HELPER_PROTOCOL_BANNER,
    HELPER_SOCKET_NAME, HELPER_VERSION,
};
pub use wire::{AdbError, AdbWire, MAX_BINARY_PAYLOAD_BYTES, MAX_TEXT_PAYLOAD_BYTES};
