//! `papz-mobile-ios` — Pure-Rust `#![forbid(unsafe_code)]` iOS automation backend.
//!
//! Provides cross-platform `usbmuxd` and `lockdownd` wire protocol clients, iOS 17+/18+/26+
//! Remote Service Discovery (`RSD`) and Personalized Developer Disk Image (`DDI`) framing,
//! a macOS `xcrun simctl` Simulator backend (compiles cleanly on Linux/Windows), a thin HTTP/1.1
//! client for `ios/PapzIosRunner/` (with iOS AX JSON -> `UiSnapshot` conversion and native
//! on-device TTS/STT endpoints), and a unified [`IosDevice`] driver implementing
//! `papz-mobile-core`'s [`papz_mobile_core::DeviceDriver`], [`papz_mobile_core::SystemStateExt`],
//! and [`papz_mobile_core::TelemetryExt`] traits.

#![forbid(unsafe_code)]

pub mod driver;
pub mod error;
pub mod host;
pub mod lockdown;
pub mod plist;
pub mod rsd;
pub mod simctl;
pub mod usbmux;
pub mod xctest;

pub use driver::{
    discover_ios_devices, is_runner_unreachable_error, IosAppMgmtDispatch, IosClipboardDispatch,
    IosDevice, IosDiscoveredDevice, IosDispatchPlan, IosOrientationDispatch, IosScreenshotDispatch,
    IosTarget, IosTelemetryDispatch, IosUiStyleDispatch,
};
pub use error::IosError;
pub use host::coredevice_native::{
    NativeOrientationState, NativeRotationDirection, NativeUiStyle,
};
pub use host::installer::{
    parse_mobileprovision_expiry, parse_mobileprovision_expiry_at, AppFilter, InstalledAppInfo,
    ProvisioningProfileInfo, PROVISIONING_EXPIRING_SOON_DAYS,
};
pub use host::native_dvt::{DvtSysmonSnapshot, OsTraceEntry, OsTraceFilter, OsTraceLevel};
pub use host::{
    host_stack_capabilities, host_stack_enabled, host_stack_status, HostProviderConfig,
    HostStackCapabilities, HostStackStatus, UsbmuxdConfigSource, UsbmuxdTarget,
};
pub use lockdown::{
    encode_lockdown_frame, parse_device_values, read_lockdown_plist, write_lockdown_plist,
    IosDeviceDetails, LockdownClient, LockdownServiceDescriptor, LOCKDOWN_PORT,
};
pub use plist::PlistValue;
pub use rsd::{
    ddi_cache_dir, detect_ddi_train, inspect_ddi_cache_at, inspect_local_ddi_cache,
    is_memory_constrained_product, negotiate_ios_capabilities, parse_rsd_handshake,
    product_type_default_scale, scale_pt_to_px, scale_px_to_pt, scale_rect_pt_to_px,
    strip_displayservice_hevc_trailer, DdiCacheStatus, DdiTrain, IosCapabilities,
    IosDisplayBackend, IosInputBackend, IosVoiceSttBackend, RsdHandshake, RsdService,
    COREDEVICE_SERVICES_IOS17_18, COREDEVICE_SERVICES_IOS26_ADDED, COREDEVICE_SERVICES_IOS26_PLUS,
    DDI_TRAIN_IOS17_18_BUILD, DDI_TRAIN_IOS26_PLUS_BUILD, DISPLAYSERVICE_HEVC_TRAILER,
    DVT_DTX_CHANNELS, PAPZ_IOS_DDI_DIR_ENV,
};
pub use simctl::{
    add_media, boot, clear_status_bar, install_app, launch_app, list_simulators, open_url,
    parse_simctl_devices_json, pbcopy, pbpaste, screenshot_png, send_push, set_appearance,
    set_demo_status_bar, set_location, set_privacy, shutdown, terminate_app, uninstall_app,
    IosSimulator, PrivacyAction, SimAppearance,
};
pub use usbmux::{
    connect_device_port, decode_usbmux_port, encode_usbmux_port, frame_plist_packet,
    list_usb_devices, parse_device_list_plist, parse_plist_packet, read_buid, read_pair_record,
    UsbmuxClient, UsbmuxDevice, UsbmuxEndpoint, UsbmuxHeader, UsbmuxStream, USBMUXD_ADDR_ENV,
    USBMUXD_TCP_ADDR, USBMUXD_UNIX_SOCKET,
};
pub use xctest::{
    parse_ios_ax_tree_json, AlertAction, AlertResponse, IosVoiceSttRequest, IosVoiceSttResponse,
    IosVoiceTtsRequest, IosVoiceTtsResponse, PapzIosRunnerClient, RunnerHealth, RunnerTransport,
    SnapshotRequestOptions, DEFAULT_RUNNER_PORT,
};
