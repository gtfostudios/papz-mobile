//! `papz-mobile-adb` — Pure-Rust async ADB smart-socket wire client for USB, Wireless ADB,
//! and Android Emulators.

#![forbid(unsafe_code)]

pub mod client;
pub mod helper;
pub mod wire;

pub use client::{
    classify_adb_transport, escape_android_input_text, parse_devices_long,
    parse_foreground_component, AdbClient, AndroidDevice,
};
pub use helper::{HelperStatus, HELPER_EXPECTED_VERSION, HELPER_SOCKET_NAME};
pub use wire::{AdbError, AdbWire, MAX_BINARY_PAYLOAD_BYTES, MAX_TEXT_PAYLOAD_BYTES};
