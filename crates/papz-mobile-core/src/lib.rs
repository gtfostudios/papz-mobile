//! `papz-mobile-core` — Platform-agnostic mobile automation types, TOML v1.1 config,
//! LAN/package/read-only safety policies, and exclusive per-device `flock` leases.

#![forbid(unsafe_code)]

pub mod config;
pub mod lease;
pub mod policy;
pub mod types;

pub use config::{
    AdbConfig, CaptureConfig, ConfigError, LoadedConfig, McpConfig, MobileConfig, NetworkConfig,
    PolicyConfig,
};
pub use lease::{DeviceLease, LeaseError};
pub use policy::{PolicyError, PolicyGuard};
pub use types::{
    DeviceDetails, DeviceInfo, DeviceState, MobileKey, Platform, Rect, SwipeDirection, Transport,
    UiNode, UiSnapshot,
};
