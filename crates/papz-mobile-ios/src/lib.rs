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
pub mod signing;
pub mod simctl;
pub mod usbmux;
pub mod webinspector;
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
pub use signing::{
    build_signing_guidance, detect_signing_tools, detect_signing_tools_in_dirs,
    detect_signing_tools_with_overrides, extract_mobileprovision_from_ipa_bytes,
    extract_mobileprovision_from_ipa_bytes_at, extract_mobileprovision_from_ipa_file,
    extract_mobileprovision_raw_from_ipa_bytes, DetectedSigningTool, IosSigningGuidance,
    IosSigningToolOverrides, IosSigningToolStatus, ProvisioningHealth, MAX_MOBILEPROVISION_BYTES,
};
pub use simctl::{
    add_media, boot, clear_status_bar, install_app, launch_app, list_simulators, open_url,
    parse_simctl_devices_json, pbcopy, pbpaste, screenshot_png, send_push, set_appearance,
    set_demo_status_bar, set_location, set_privacy, shutdown, terminate_app, uninstall_app,
    IosSimulator, PrivacyAction, SimAppearance,
};
pub use usbmux::{
    bind_usbmux_tcp_forward, connect_device_port, decode_usbmux_port, encode_usbmux_port,
    frame_plist_packet, list_usb_devices, parse_device_list_plist, parse_plist_packet, read_buid,
    read_pair_record, start_tcp_port_forward, start_tcp_port_forward_with_client, UsbmuxClient,
    UsbmuxDevice, UsbmuxEndpoint, UsbmuxHeader, UsbmuxStream, UsbmuxTcpForwardHandle,
    USBMUXD_ADDR_ENV, USBMUXD_TCP_ADDR, USBMUXD_UNIX_SOCKET,
};
pub use webinspector::{
    build_rpc_forward_get_listing, build_rpc_forward_socket_data, build_rpc_forward_socket_setup,
    build_rpc_report_identifier, decode_wir_frame_bytes, decode_wir_plist_bytes,
    encode_wir_chunked_frames, encode_wir_frame_bytes, encode_wir_plist_bytes,
    extract_webkit_target_created_id, format_cdp_json_list, format_cdp_json_version,
    list_webinspector_targets_from_stream, list_webinspector_targets_usb, parse_wir_rpc_message,
    read_wir_raw_frame, read_wir_rpc, split_wir_payload_chunks,
    start_webinspector_cdp_bridge_usb, start_webinspector_cdp_bridge_with_transport,
    translate_cdp_to_webkit, translate_webkit_to_cdp, unwrap_webkit_target_message,
    wrap_webkit_target_message, write_wir_raw_frame, write_wir_rpc, WebInspectorApp,
    WebInspectorCdpBridge, WebInspectorPage, WebInspectorPageType, WebInspectorTarget,
    WirChunkReassembler, WirReassembledPayload, WirRpcMessage, MAX_WIR_FRAME_LEN,
    MAX_WIR_REASSEMBLED_LEN, WEBINSPECTOR_ENABLE_HINT, WEBINSPECTOR_SERVICE_NAME,
    WIR_DEFAULT_CHUNK_SIZE, WIR_FINAL_MESSAGE_KEY, WIR_PARTIAL_MESSAGE_KEY,
    WIR_RPC_APPLICATION_CONNECTED, WIR_RPC_APPLICATION_DISCONNECTED,
    WIR_RPC_APPLICATION_SENT_DATA, WIR_RPC_APPLICATION_SENT_LISTING,
    WIR_RPC_APPLICATION_UPDATED, WIR_RPC_FORWARD_GET_LISTING, WIR_RPC_FORWARD_SOCKET_DATA,
    WIR_RPC_FORWARD_SOCKET_SETUP, WIR_RPC_REPORT_CONNECTED_APP_LIST, WIR_RPC_REPORT_IDENTIFIER,
};
pub use xctest::{
    parse_ios_ax_tree_json, AlertAction, AlertResponse, IosOptimizedShot, IosVoiceSttRequest,
    IosVoiceSttResponse, IosVoiceTtsRequest, IosVoiceTtsResponse, PapzIosRunnerClient,
    RunnerHealth, RunnerTransport, SnapshotRequestOptions, DEFAULT_RUNNER_PORT,
};
