//! Future iOS 26/27+ native CoreDevice RemoteXPC service adapters:
//! - [`CoreDeviceIndigoHid`] (`com.apple.coredevice.hid.indigo`)
//! - [`CoreDeviceUniversalHid`] (`com.apple.coredevice.hid.universalhidservice`)
//! - [`CoreDeviceDisplayStream`] (`com.apple.coredevice.displayservice`)
//! - [`CoreDeviceScreenCapture`] (`com.apple.coredevice.screencaptureservice`)
//! - [`CoreDevicePasteboard`] (`com.apple.coredevice.pasteboardservice`, `promiseSecondary` + empty-frame skip)
//! - [`CoreDeviceOrientation`] (`com.apple.coredevice.devicecontrol`)
//! - [`CoreDeviceConfiguration`] (`com.apple.coredevice.configuration`)
//!
//! # Verified Wire Protocol Invariants
//! 1. **14-byte HEVC trailer**: Apple's `displayservice` appends
//!    `04f00ac0000003000004ec0ab003` after coded-slice NALs. Always call
//!    [`strip_displayservice_hevc_trailer`] before passing frames to an HEVC decoder.
//! 2. **Audio-before-video same-`clientSessionID` (`CLIENT_SUPPORTED_FEATURES = 140`)**:
//!    `displayservice` MUST start an audio stream first on a shared `clientSessionID` UUID before
//!    starting the video stream, advertising `clientSupportedFeatures = 140` (sending the device's
//!    larger bitmask breaks negotiation).
//! 3. **Omit `VRAE:0` on PT=100**: Offering `VRAE:0` on RTP PT=100 disables encoder resolution
//!    adaptation and causes severe frame dropping / motion smear; send `"FLS;SW:1;"` instead (see
//!    [`sanitize_pt100_fls`]).
//! 4. **UniversalHID authentication gate**: `dtuhidd` silently drops `universalhidservice` events
//!    unless an active `displayservice` media stream is open (plus [`TOUCH_AUTH_SETTLE_MS`] settle).
//! 5. **Pasteboard `promiseSecondary` + empty-frame skip**: Use `promiseSecondary` (avoiding the
//!    ~64-second Notes `public.rtf` daemon wedge) and skip empty ack frames with a bounded read
//!    timeout ([`PASTEBOARD_READ_TIMEOUT`]).

use crate::error::IosError;
use papz_mobile_core::DeviceOrientation;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Exact RSD service name for Indigo HID (`com.apple.coredevice.hid.indigo`).
pub const SVC_INDIGO_HID: &str = "com.apple.coredevice.hid.indigo";
/// Exact RSD service name for Universal HID (`com.apple.coredevice.hid.universalhidservice`).
pub const SVC_UNIVERSAL_HID: &str = "com.apple.coredevice.hid.universalhidservice";
/// Exact RSD service name for DisplayService (`com.apple.coredevice.displayservice`).
pub const SVC_DISPLAY_SERVICE: &str = "com.apple.coredevice.displayservice";
/// Exact RSD service name for ScreenCaptureService (`com.apple.coredevice.screencaptureservice`).
pub const SVC_SCREEN_CAPTURE: &str = "com.apple.coredevice.screencaptureservice";
/// Exact RSD service name for PasteboardService (`com.apple.coredevice.pasteboardservice`).
pub const SVC_PASTEBOARD: &str = "com.apple.coredevice.pasteboardservice";
/// Exact RSD service name for DeviceControl / Orientation (`com.apple.coredevice.devicecontrol`).
pub const SVC_ORIENTATION: &str = "com.apple.coredevice.devicecontrol";
/// Exact RSD service name for ConfigurationService (`com.apple.coredevice.configuration`).
pub const SVC_CONFIGURATION: &str = "com.apple.coredevice.configuration";

/// Exact 14-byte trailer (`04f00ac0000003000004ec0ab003`) appended by Apple CoreDevice
/// `displayservice` to HEVC NAL frames.
pub const DISPLAYSERVICE_HEVC_TRAILER: [u8; 14] = [
    0x04, 0xf0, 0x0a, 0xc0, 0x00, 0x00, 0x03, 0x00, 0x00, 0x04, 0xec, 0x0a, 0xb0, 0x03,
];

/// Controller feature mask required by `displayservice` `startmediastream`.
///
/// Sending the device's larger mask causes AVConference negotiation to fail.
pub const CLIENT_SUPPORTED_FEATURES: u64 = 140;

/// Recommended PT=100 codec bank feature string with `VRAE:0` omitted to prevent encoder frame
/// drops and motion smear.
pub const PT100_RECOMMENDED_FLS: &str = "FLS;SW:1;";
/// Problematic PT=100 token that disables video resolution adaptation and must be omitted.
pub const PT100_DISALLOWED_VRAE_TOKEN: &str = "VRAE:0";

/// Required settle delay after starting `displayservice` before `dtuhidd` accepts `universalhidservice`
/// touchscreen reports without silently dropping the first contact.
pub const TOUCH_AUTH_SETTLE_MS: u64 = 500;
/// Recommended settle delay after registering a virtual `mainKeyboard` surface.
pub const KEYBOARD_ATTACH_SETTLE_MS: u64 = 300;
/// Bounded read timeout for `pasteboardservice` RPCs to detect daemon wedges early.
pub const PASTEBOARD_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default sender port allocated for the audio half of a `displayservice` session.
pub const DISPLAY_AUDIO_DEFAULT_SENDER_PORT: u16 = 50000;
/// Default sender port allocated for the video half of a `displayservice` session.
pub const DISPLAY_VIDEO_DEFAULT_SENDER_PORT: u16 = 50001;

/// Strips the 14-byte CoreDevice `displayservice` HEVC trailer (`04f00ac0000003000004ec0ab003`)
/// from the end of `frame` when present, returning the clean slice unchanged otherwise.
#[must_use]
pub fn strip_displayservice_hevc_trailer(frame: &[u8]) -> &[u8] {
    frame
        .strip_suffix(&DISPLAYSERVICE_HEVC_TRAILER)
        .unwrap_or(frame)
}

/// Removes `VRAE:0` from a semicolon-delimited PT=100 codec `FLS` string so AVConference keeps
/// video resolution adaptation enabled (`"FLS;VRAE:0;SW:1;"` -> `"FLS;SW:1;"`).
#[must_use]
pub fn sanitize_pt100_fls(fls: &str) -> String {
    let had_trailing_semi = fls.trim_end().ends_with(';');
    let kept: Vec<&str> = fls
        .split(';')
        .map(str::trim)
        .filter(|tok| !tok.is_empty() && !tok.eq_ignore_ascii_case(PT100_DISALLOWED_VRAE_TOKEN))
        .collect();
    if kept.is_empty() {
        return PT100_RECOMMENDED_FLS.to_string();
    }
    let mut out = kept.join(";");
    if had_trailing_semi {
        out.push(';');
    }
    out
}

/// Converts a normalized `0.0..=1.0` coordinate into `UniversalHidServiceClient`'s `UInt16`
/// (`0..=65535`) touchscreen coordinate space.
#[must_use]
pub fn normalized_to_hid_u16(norm: f64) -> u16 {
    if !norm.is_finite() {
        return 0;
    }
    (norm.clamp(0.0, 1.0) * f64::from(u16::MAX)).round() as u16
}

/// Immutable session plan documenting the required `displayservice` startup invariants:
/// audio stream started FIRST, video stream SECOND on the exact same `client_session_id`,
/// `client_supported_features = 140`, and PT=100 `FLS` without `VRAE:0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayStreamSessionPlan {
    pub client_session_id: String,
    pub display_id: i64,
    pub client_supported_features: u64,
    pub start_audio_first: bool,
    pub pt100_fls: String,
    pub audio_sender_port: u16,
    pub video_sender_port: u16,
}

impl DisplayStreamSessionPlan {
    /// Builds a compliant session plan for `display_id` using `client_session_id`.
    #[must_use]
    pub fn for_display(display_id: i64, client_session_id: impl Into<String>) -> Self {
        Self {
            client_session_id: client_session_id.into(),
            display_id,
            client_supported_features: CLIENT_SUPPORTED_FEATURES,
            start_audio_first: true,
            pt100_fls: PT100_RECOMMENDED_FLS.to_string(),
            audio_sender_port: DISPLAY_AUDIO_DEFAULT_SENDER_PORT,
            video_sender_port: DISPLAY_VIDEO_DEFAULT_SENDER_PORT,
        }
    }
}

/// Returns `true` when a pasteboard reply frame contains no metadata and no items (an empty
/// transport ACK frame that should be skipped before reading the real `PULL_REPLY`).
#[must_use]
pub fn is_empty_pasteboard_ack_frame(
    pasteboard_name: Option<&str>,
    change_count: Option<i64>,
    item_count: usize,
) -> bool {
    pasteboard_name.is_none() && change_count.is_none() && item_count == 0
}

/// Image format requested from `com.apple.coredevice.screencaptureservice`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeImageFormat {
    #[default]
    Png,
    Jpeg,
}

/// 90-degree rotation direction sent to `com.apple.coredevice.devicecontrol`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeRotationDirection {
    Left,
    Right,
}

/// System light/dark appearance toggled via `com.apple.coredevice.configuration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeUiStyle {
    Light,
    Dark,
}

/// Hardware or keyboard button press state for `com.apple.coredevice.hid.indigo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeButtonState {
    Down,
    Up,
}

/// Pasteboard `PULL` data-inclusion policy.
///
/// Defaults to [`Self::PromiseSecondary`] so copying rich text (e.g. `public.rtf` from Notes)
/// never triggers the ~64-second pasteboard daemon hang.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativePasteboardPolicy {
    #[default]
    PromiseSecondary,
    AllResolved,
    AllPromised,
    MatchSource,
    Threshold(i64),
}

/// Normalized result from `com.apple.coredevice.pasteboardservice` `PULL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativePasteboardText {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pasteboard_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_count: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub promised_utis: Vec<String>,
}

/// Device orientation state returned by `com.apple.coredevice.devicecontrol`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeOrientationState {
    pub orientation: String,
    pub non_flat_orientation: String,
    pub locked: bool,
}

/// Parses a `devicecontrol` orientation state label (wire camelCase or Rust Debug PascalCase)
/// into [`DeviceOrientation`], returning `None` for flat (`FaceUp`/`FaceDown`) or unknown labels.
#[must_use]
pub fn parse_native_orientation(raw: &str) -> Option<DeviceOrientation> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "portrait" => Some(DeviceOrientation::Portrait),
        "portraitupsidedown" | "portrait_upside_down" => {
            Some(DeviceOrientation::PortraitUpsideDown)
        }
        "landscapeleft" | "landscape_left" => Some(DeviceOrientation::LandscapeLeft),
        "landscaperight" | "landscape_right" => Some(DeviceOrientation::LandscapeRight),
        _ => None,
    }
}

/// Returns `true` when `state` matches `target`, checking `orientation` first and falling back
/// to `non_flat_orientation` when the device is resting flat (`FaceUp`/`FaceDown`).
#[must_use]
pub fn orientation_state_matches(
    state: &NativeOrientationState,
    target: DeviceOrientation,
) -> bool {
    parse_native_orientation(&state.orientation)
        .or_else(|| parse_native_orientation(&state.non_flat_orientation))
        == Some(target)
}

/// Active `displayservice` stream ports and session metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeDisplayStreamInfo {
    pub client_session_id: String,
    pub display_id: i64,
    pub audio_receiver_port: u16,
    pub video_receiver_port: u16,
}

/// Registered HID surface descriptor returned by `UniversalHidServiceClient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHidSurface {
    pub service_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
}

// ============================================================================
// Live `idevice-host` CoreDevice 26/27+ adapter wrappers
// ============================================================================

/// Connects to an RSD service via `adapter.connect(port)` + `RsdService::from_stream` inside a
/// boxed `Send` future (erasing `idevice 0.1.69`'s non-`Send` `connect_rsd` and rustc's HRTB
/// `Box<dyn ReadWrite + 'static>` lifetime bug when awaited from RPITIT `+ Send` driver traits).
#[cfg(feature = "idevice-host")]
fn connect_send_rsd_service<'a, T>(
    session: &'a mut crate::host::tunnel::UserspaceTunnelSession,
    service_name: &'a str,
    context: &'static str,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, IosError>> + Send + 'a>>
where
    T: idevice::RsdService + Send + 'static,
{
    Box::pin(async move {
        let port = session
            .rsd()
            .find_service(service_name)
            .map(|s| s.port)
            .ok_or_else(|| {
                IosError::Unsupported(format!("device RSD does not advertise {service_name}"))
            })?;
        let stream = session.adapter_mut().connect(port).await?;
        let boxed: Box<dyn idevice::ReadWrite + 'static> = Box::new(stream);
        T::from_stream(boxed)
            .await
            .map_err(|e| IosError::from_idevice(context, e))
    })
}

/// Adapter around `idevice::core_device::IndigoHidClient` (`com.apple.coredevice.hid.indigo`).
#[cfg(feature = "idevice-host")]
#[derive(Debug)]
pub struct CoreDeviceIndigoHid {
    inner: idevice::core_device::IndigoHidClient<Box<dyn idevice::ReadWrite>>,
}

#[cfg(feature = "idevice-host")]
impl CoreDeviceIndigoHid {
    /// Connects to `com.apple.coredevice.hid.indigo` over an active RSD userspace tunnel.
    pub async fn connect(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ) -> Result<Self, IosError> {
        let inner = connect_send_rsd_service(
            session,
            SVC_INDIGO_HID,
            "IndigoHidClient RSD connect",
        )
        .await?;
        Ok(Self { inner })
    }

    /// Sends a hardware button press or release (`usage_page`, `usage_code`).
    pub async fn send_button(
        &mut self,
        usage_page: u64,
        usage_code: u64,
        state: NativeButtonState,
    ) -> Result<(), IosError> {
        let raw_state = match state {
            NativeButtonState::Down => idevice::core_device::ButtonState::Down,
            NativeButtonState::Up => idevice::core_device::ButtonState::Up,
        };
        self.inner
            .send_button(usage_page, usage_code, raw_state)
            .await
            .map_err(|e| IosError::from_idevice("IndigoHidClient send_button", e))
    }

    /// Sends a HID Keyboard/Keypad page (`0x07`) key state change.
    pub async fn send_keyboard(
        &mut self,
        usage_code: u64,
        state: NativeButtonState,
    ) -> Result<(), IosError> {
        let raw_state = match state {
            NativeButtonState::Down => idevice::core_device::ButtonState::Down,
            NativeButtonState::Up => idevice::core_device::ButtonState::Up,
        };
        self.inner
            .send_keyboard(usage_code, raw_state)
            .await
            .map_err(|e| IosError::from_idevice("IndigoHidClient send_keyboard", e))
    }

    /// Sends a tap (Start + 50ms hold + End) via `IndigoDigitizerEvent` on the main screen.
    pub async fn tap_digitizer(&mut self, x: f64, y: f64) -> Result<(), IosError> {
        use idevice::core_device::{DigitizerEdge, DigitizerEventType, DigitizerTarget};
        self.inner
            .send_digitizer(
                (x, y),
                None,
                DigitizerEventType::Start,
                DigitizerEdge::None,
                DigitizerTarget::MainScreen,
            )
            .await
            .map_err(|e| IosError::from_idevice("IndigoHidClient digitizer start", e))?;
        tokio::time::sleep(Duration::from_millis(50)).await;
        self.inner
            .send_digitizer(
                (x, y),
                None,
                DigitizerEventType::End,
                DigitizerEdge::None,
                DigitizerTarget::MainScreen,
            )
            .await
            .map_err(|e| IosError::from_idevice("IndigoHidClient digitizer end", e))
    }
}

/// Adapter around `idevice::core_device::UniversalHidServiceClient`
/// (`com.apple.coredevice.hid.universalhidservice`).
///
/// Remember: `dtuhidd` drops reports unless a [`CoreDeviceDisplayStream`] is active (+ 500ms settle).
#[cfg(feature = "idevice-host")]
#[derive(Debug)]
pub struct CoreDeviceUniversalHid {
    inner: idevice::core_device::UniversalHidServiceClient<Box<dyn idevice::ReadWrite>>,
}

#[cfg(feature = "idevice-host")]
impl CoreDeviceUniversalHid {
    /// Connects to `com.apple.coredevice.hid.universalhidservice` over an active RSD tunnel.
    pub async fn connect(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ) -> Result<Self, IosError> {
        let inner = connect_send_rsd_service(
            session,
            SVC_UNIVERSAL_HID,
            "UniversalHidServiceClient RSD connect",
        )
        .await?;
        Ok(Self { inner })
    }

    /// Enumerates currently registered HID surfaces on the device.
    pub async fn list_surfaces(&mut self) -> Result<Vec<NativeHidSurface>, IosError> {
        let surfaces = self
            .inner
            .list_connected_services()
            .await
            .map_err(|e| IosError::from_idevice("UniversalHid list_connected_services", e))?;
        Ok(surfaces
            .into_iter()
            .map(|s| NativeHidSurface {
                service_id: s.service_id,
                product: s.product,
            })
            .collect())
    }

    /// Taps at a `0..=65535` touchscreen coordinate.
    pub async fn tap_u16(&mut self, x: u16, y: u16) -> Result<(), IosError> {
        self.inner
            .tap(x, y)
            .await
            .map_err(|e| IosError::from_idevice("UniversalHid tap", e))
    }

    /// Taps at a normalized `0.0..=1.0` coordinate converted to `0..=65535`.
    pub async fn tap_normalized(&mut self, x_norm: f64, y_norm: f64) -> Result<(), IosError> {
        self.tap_u16(normalized_to_hid_u16(x_norm), normalized_to_hid_u16(y_norm))
            .await
    }

    /// Drags between two `0..=65535` coordinates over `steps` samples spaced by `delay_ms`.
    pub async fn drag_u16(
        &mut self,
        x1: u16,
        y1: u16,
        x2: u16,
        y2: u16,
        steps: u32,
        delay_ms: u64,
    ) -> Result<(), IosError> {
        self.inner
            .drag(x1, y1, x2, y2, steps, delay_ms)
            .await
            .map_err(|e| IosError::from_idevice("UniversalHid drag", e))
    }

    /// Taps 1..=5 simultaneous touchscreen positions in a single multi-contact frame.
    pub async fn multi_tap_u16(&mut self, positions: &[(u16, u16)]) -> Result<(), IosError> {
        self.inner
            .multi_tap(positions)
            .await
            .map_err(|e| IosError::from_idevice("UniversalHid multi_tap", e))
    }
}

/// Active CoreDevice `displayservice` screen-sharing session holding both the audio and video
/// userspace UDP receiver sockets (`jktcp::handle::UdpSocketHandle`).
#[cfg(feature = "idevice-host")]
pub struct CoreDeviceDisplayStream {
    client: idevice::core_device::DisplayServiceClient<Box<dyn idevice::ReadWrite>>,
    audio_udp: idevice::tcp::handle::UdpSocketHandle,
    video_udp: idevice::tcp::handle::UdpSocketHandle,
    info: NativeDisplayStreamInfo,
}

#[cfg(feature = "idevice-host")]
impl std::fmt::Debug for CoreDeviceDisplayStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreDeviceDisplayStream")
            .field("info", &self.info)
            .finish()
    }
}

#[cfg(feature = "idevice-host")]
impl CoreDeviceDisplayStream {
    /// Starts an audio-first + video-second screen media stream on a shared `clientSessionID`
    /// with `CLIENT_SUPPORTED_FEATURES = 140`.
    pub async fn start(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
        display_id: i64,
    ) -> Result<Self, IosError> {
        use idevice::core_device::{
            build_screen_audio_offer, build_screen_video_offer, build_start_audio_parameters,
            build_start_video_parameters, CallInfoBlob, DisplayServiceClient,
        };

        // 1. Connect displayservice and bind userspace UDP receiver sockets for audio and video.
        let mut client: DisplayServiceClient<Box<dyn idevice::ReadWrite>> =
            connect_send_rsd_service(
                session,
                SVC_DISPLAY_SERVICE,
                "DisplayServiceClient RSD connect",
            )
            .await?;
        let adapter = session.adapter_mut();

        let audio_udp = adapter.bind_udp(0).await?;
        let video_udp = adapter.bind_udp(0).await?;

        let receiver_ip = adapter.host_ip().to_string();
        let sender_ip = adapter.peer_ip().to_string();
        let audio_receiver_port = audio_udp.local_port();
        let video_receiver_port = video_udp.local_port();

        let call_info = CallInfoBlob {
            call_id: 0,
            client_version: 1,
            device_type: "Mac17,7".to_string(),
            framework_version: "2205.3.1".to_string(),
            os_version: "25F71".to_string(),
            device_name: None,
            audio_device_uid: None,
        };

        // 2. Start audio FIRST on the shared clientSessionID so AVConference creates screen rules.
        let client_session_id = uuid::Uuid::new_v4();
        let plan = DisplayStreamSessionPlan::for_display(display_id, client_session_id.to_string());

        let audio_call_id = uuid::Uuid::new_v4().to_string().to_uppercase();
        let audio_offer = build_screen_audio_offer(&audio_call_id, &call_info)
            .map_err(|e| IosError::from_idevice("build_screen_audio_offer", e))?;
        let audio_params = build_start_audio_parameters(
            &receiver_ip,
            audio_receiver_port,
            &sender_ip,
            plan.audio_sender_port,
            audio_offer,
            plan.client_supported_features,
            client_session_id,
        );
        client
            .start_media_stream(audio_params)
            .await
            .map_err(|e| IosError::from_idevice("displayservice start_media_stream(audio)", e))?;

        // 3. Start video SECOND on the exact same clientSessionID.
        let video_call_id = uuid::Uuid::new_v4().to_string().to_uppercase();
        let ssrc = uuid::Uuid::new_v4().as_u128() as u32;
        let video_offer = build_screen_video_offer(&video_call_id, &call_info, ssrc)
            .map_err(|e| IosError::from_idevice("build_screen_video_offer", e))?;
        let video_params = build_start_video_parameters(
            &receiver_ip,
            video_receiver_port,
            &sender_ip,
            plan.video_sender_port,
            video_offer,
            plan.client_supported_features,
            display_id,
            client_session_id,
        );
        client
            .start_media_stream(video_params)
            .await
            .map_err(|e| IosError::from_idevice("displayservice start_media_stream(video)", e))?;

        Ok(Self {
            client,
            audio_udp,
            video_udp,
            info: NativeDisplayStreamInfo {
                client_session_id: plan.client_session_id,
                display_id,
                audio_receiver_port,
                video_receiver_port,
            },
        })
    }

    /// Negotiated stream metadata and bound receiver ports.
    #[must_use]
    pub const fn info(&self) -> &NativeDisplayStreamInfo {
        &self.info
    }

    /// Access to the userspace audio RTP receiver UDP socket.
    pub fn audio_udp_mut(&mut self) -> &mut idevice::tcp::handle::UdpSocketHandle {
        &mut self.audio_udp
    }

    /// Access to the userspace video RTP receiver UDP socket.
    pub fn video_udp_mut(&mut self) -> &mut idevice::tcp::handle::UdpSocketHandle {
        &mut self.video_udp
    }

    /// Stops all active media streams so the device releases camera/mic lock and "observed remotely" state.
    pub async fn stop(&mut self) -> Result<(), IosError> {
        self.client
            .stop_media_stream()
            .await
            .map_err(|e| IosError::from_idevice("displayservice stop_media_stream", e))?;
        Ok(())
    }
}

/// Adapter around `idevice::core_device::ScreenCaptureServiceClient`
/// (`com.apple.coredevice.screencaptureservice`).
#[cfg(feature = "idevice-host")]
#[derive(Debug)]
pub struct CoreDeviceScreenCapture {
    inner: idevice::core_device::ScreenCaptureServiceClient<Box<dyn idevice::ReadWrite>>,
}

#[cfg(feature = "idevice-host")]
impl CoreDeviceScreenCapture {
    /// Connects to `com.apple.coredevice.screencaptureservice` over an active RSD tunnel.
    pub async fn connect(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ) -> Result<Self, IosError> {
        let inner = connect_send_rsd_service(
            session,
            SVC_SCREEN_CAPTURE,
            "ScreenCaptureServiceClient RSD connect",
        )
        .await?;
        Ok(Self { inner })
    }

    /// Captures a lossless PNG or JPEG screenshot of `display_unique_id` (or the main display).
    pub async fn take_screenshot(
        &mut self,
        display_unique_id: Option<&str>,
        format: NativeImageFormat,
    ) -> Result<Vec<u8>, IosError> {
        let fmt = match format {
            NativeImageFormat::Png => idevice::core_device::ImageFormat::Png,
            NativeImageFormat::Jpeg => idevice::core_device::ImageFormat::Jpeg,
        };
        self.inner
            .take_screenshot(display_unique_id, fmt)
            .await
            .map_err(|e| IosError::from_idevice("ScreenCaptureService take_screenshot", e))
    }
}

/// Adapter around `idevice::core_device::PasteboardServiceClient`
/// (`com.apple.coredevice.pasteboardservice`) defaulting to `promiseSecondary` + empty-frame skip.
#[cfg(feature = "idevice-host")]
#[derive(Debug)]
pub struct CoreDevicePasteboard {
    inner: idevice::core_device::PasteboardServiceClient<Box<dyn idevice::ReadWrite>>,
}

#[cfg(feature = "idevice-host")]
impl CoreDevicePasteboard {
    /// Connects to `com.apple.coredevice.pasteboardservice` over an active RSD tunnel.
    pub async fn connect(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ) -> Result<Self, IosError> {
        let inner = connect_send_rsd_service(
            session,
            SVC_PASTEBOARD,
            "PasteboardServiceClient RSD connect",
        )
        .await?;
        Ok(Self { inner })
    }

    /// Pulls the general pasteboard using `promiseSecondary` (preventing the 64-second Notes
    /// `public.rtf` wedge), skipping an initial empty ack frame if received, bounded by
    /// [`PASTEBOARD_READ_TIMEOUT`].
    pub async fn pull_text(&mut self) -> Result<NativePasteboardText, IosError> {
        self.pull_text_with_policy(
            idevice::core_device::GENERAL_PASTEBOARD,
            NativePasteboardPolicy::PromiseSecondary,
        )
        .await
    }

    /// Pulls `pasteboard_name` with an explicit [`NativePasteboardPolicy`] and empty-frame skip.
    pub async fn pull_text_with_policy(
        &mut self,
        pasteboard_name: &str,
        policy: NativePasteboardPolicy,
    ) -> Result<NativePasteboardText, IosError> {
        let wire_policy = match policy {
            NativePasteboardPolicy::PromiseSecondary => {
                idevice::core_device::DataInclusionPolicy::PromiseSecondary
            }
            NativePasteboardPolicy::AllResolved => {
                idevice::core_device::DataInclusionPolicy::AllResolved
            }
            NativePasteboardPolicy::AllPromised => {
                idevice::core_device::DataInclusionPolicy::AllPromised
            }
            NativePasteboardPolicy::MatchSource => {
                idevice::core_device::DataInclusionPolicy::MatchSource
            }
            NativePasteboardPolicy::Threshold(bytes) => {
                idevice::core_device::DataInclusionPolicy::Threshold(bytes)
            }
        };

        // Retry once if the device emits an empty transport ack frame ahead of PULL_REPLY.
        for attempt in 0..2 {
            let snap = tokio::time::timeout(
                PASTEBOARD_READ_TIMEOUT,
                self.inner.get_with_policy(pasteboard_name, wire_policy),
            )
            .await
            .map_err(|_| {
                IosError::Timeout(
                    "pasteboardservice PULL timed out (possible daemon wedge)".to_string(),
                )
            })?
            .map_err(|e| IosError::from_idevice("PasteboardServiceClient PULL", e))?;

            if attempt == 0
                && is_empty_pasteboard_ack_frame(
                    snap.pasteboard_name.as_deref(),
                    snap.change_count,
                    snap.items.len(),
                )
            {
                continue;
            }

            let text = snap.text();
            let promised_utis = snap
                .promised_items()
                .into_iter()
                .map(|p| p.uti)
                .collect();
            return Ok(NativePasteboardText {
                pasteboard_name: snap.pasteboard_name,
                change_count: snap.change_count,
                text,
                promised_utis,
            });
        }

        Ok(NativePasteboardText {
            pasteboard_name: Some(pasteboard_name.to_string()),
            change_count: None,
            text: None,
            promised_utis: Vec::new(),
        })
    }

    /// Replaces the general pasteboard with UTF-8 `text`.
    pub async fn set_text(&mut self, text: &str) -> Result<(), IosError> {
        tokio::time::timeout(
            PASTEBOARD_READ_TIMEOUT,
            self.inner
                .set_text(text, idevice::core_device::GENERAL_PASTEBOARD),
        )
        .await
        .map_err(|_| IosError::Timeout("pasteboardservice SET timed out".to_string()))?
        .map_err(|e| IosError::from_idevice("PasteboardServiceClient SET", e))
    }
}

/// Adapter around `idevice::core_device::OrientationServiceClient`
/// (`com.apple.coredevice.devicecontrol`).
#[cfg(feature = "idevice-host")]
#[derive(Debug)]
pub struct CoreDeviceOrientation {
    inner: idevice::core_device::OrientationServiceClient<Box<dyn idevice::ReadWrite>>,
}

#[cfg(feature = "idevice-host")]
impl CoreDeviceOrientation {
    /// Connects to `com.apple.coredevice.devicecontrol` over an active RSD tunnel.
    pub async fn connect(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ) -> Result<Self, IosError> {
        let inner = connect_send_rsd_service(
            session,
            SVC_ORIENTATION,
            "OrientationServiceClient RSD connect",
        )
        .await?;
        Ok(Self { inner })
    }

    /// Rotates the device 90 degrees left (CCW) or right (CW), even if orientation lock is enabled.
    pub async fn rotate(
        &mut self,
        direction: NativeRotationDirection,
    ) -> Result<NativeOrientationState, IosError> {
        let dir = match direction {
            NativeRotationDirection::Left => idevice::core_device::RotationDirection::Left,
            NativeRotationDirection::Right => idevice::core_device::RotationDirection::Right,
        };
        let state = self
            .inner
            .rotate(dir)
            .await
            .map_err(|e| IosError::from_idevice("OrientationServiceClient rotate", e))?;
        Ok(NativeOrientationState {
            orientation: format!("{:?}", state.orientation),
            non_flat_orientation: format!("{:?}", state.non_flat_orientation),
            locked: state.locked,
        })
    }

    /// Rotates the device in bounded 90-degree clockwise steps (at most 4 rotations) until
    /// `target` is reached.
    ///
    /// # Errors
    /// Returns [`IosError::Unsupported`] if 4 full rotations never reach `target` (e.g.
    /// `PortraitUpsideDown` on hardware that disallows upside-down orientation).
    pub async fn set_orientation(
        &mut self,
        target: DeviceOrientation,
    ) -> Result<NativeOrientationState, IosError> {
        let mut last_state = None;
        for _ in 0..4 {
            let state = self.rotate(NativeRotationDirection::Right).await?;
            if orientation_state_matches(&state, target) {
                return Ok(state);
            }
            last_state = Some(state);
        }
        Err(IosError::Unsupported(format!(
            "CoreDevice devicecontrol could not reach orientation {target:?} after 4 rotations (last state: {last_state:?})"
        )))
    }
}

/// Adapter around `idevice::core_device::ConfigurationServiceClient`
/// (`com.apple.coredevice.configuration`).
#[cfg(feature = "idevice-host")]
#[derive(Debug)]
pub struct CoreDeviceConfiguration {
    inner: idevice::core_device::ConfigurationServiceClient<Box<dyn idevice::ReadWrite>>,
}

#[cfg(feature = "idevice-host")]
impl CoreDeviceConfiguration {
    /// Connects to `com.apple.coredevice.configuration` over an active RSD tunnel.
    pub async fn connect(
        session: &mut crate::host::tunnel::UserspaceTunnelSession,
    ) -> Result<Self, IosError> {
        let inner = connect_send_rsd_service(
            session,
            SVC_CONFIGURATION,
            "ConfigurationServiceClient RSD connect",
        )
        .await?;
        Ok(Self { inner })
    }

    /// Queries the current light/dark UI appearance.
    pub async fn get_user_interface_style(&mut self) -> Result<NativeUiStyle, IosError> {
        let style = self
            .inner
            .get_user_interface_style()
            .await
            .map_err(|e| IosError::from_idevice("ConfigurationService get_ui_style", e))?;
        Ok(match style {
            idevice::core_device::UserInterfaceStyle::Light => NativeUiStyle::Light,
            idevice::core_device::UserInterfaceStyle::Dark => NativeUiStyle::Dark,
        })
    }

    /// Switches the device between light and dark appearance.
    pub async fn set_user_interface_style(&mut self, style: NativeUiStyle) -> Result<(), IosError> {
        let wire = match style {
            NativeUiStyle::Light => idevice::core_device::UserInterfaceStyle::Light,
            NativeUiStyle::Dark => idevice::core_device::UserInterfaceStyle::Dark,
        };
        self.inner
            .set_user_interface_style(wire)
            .await
            .map_err(|e| IosError::from_idevice("ConfigurationService set_ui_style", e))
    }

    /// Sets system liquid-glass opacity (`0.0..=1.0`, encoded as IEEE-754 `f32`).
    pub async fn set_liquid_glass_opacity(&mut self, opacity: f32) -> Result<(), IosError> {
        self.inner
            .set_liquid_glass_opacity(opacity)
            .await
            .map_err(|e| IosError::from_idevice("ConfigurationService set_liquid_glass_opacity", e))
    }

    /// Reads the active Dynamic Type text-size preset name (e.g. `medium`, `large`).
    pub async fn get_device_text_size(&mut self) -> Result<String, IosError> {
        self.inner
            .get_device_text_size()
            .await
            .map_err(|e| IosError::from_idevice("ConfigurationService get_device_text_size", e))
    }
}

/// Captures a screenshot via iOS 26/27+ `com.apple.coredevice.screencaptureservice` over USB.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host` or when
/// the connected device's RSD table does not advertise [`SVC_SCREEN_CAPTURE`].
pub async fn capture_coredevice_screenshot_usb(
    udid: Option<&str>,
    display_unique_id: Option<&str>,
    format: NativeImageFormat,
    config: &crate::host::HostProviderConfig,
) -> Result<Vec<u8>, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_SCREEN_CAPTURE) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_SCREEN_CAPTURE}"
            )));
        }
        let mut sc = CoreDeviceScreenCapture::connect(&mut session).await?;
        sc.take_screenshot(display_unique_id, format).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, display_unique_id, format, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice ScreenCaptureService",
        ))
    }
}

/// Reads the device clipboard via iOS 26/27+ `com.apple.coredevice.pasteboardservice`
/// (`promiseSecondary` + empty-frame skip) over USB.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host` or when
/// the connected device's RSD table does not advertise [`SVC_PASTEBOARD`].
pub async fn pull_coredevice_pasteboard_usb(
    udid: Option<&str>,
    config: &crate::host::HostProviderConfig,
) -> Result<NativePasteboardText, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_PASTEBOARD) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_PASTEBOARD}"
            )));
        }
        let mut pb = CoreDevicePasteboard::connect(&mut session).await?;
        pb.pull_text().await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice PasteboardService",
        ))
    }
}

/// Writes UTF-8 `text` to the device clipboard via iOS 26/27+
/// `com.apple.coredevice.pasteboardservice` over USB.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host` or when
/// the connected device's RSD table does not advertise [`SVC_PASTEBOARD`].
pub async fn set_coredevice_pasteboard_usb(
    udid: Option<&str>,
    text: &str,
    config: &crate::host::HostProviderConfig,
) -> Result<(), IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_PASTEBOARD) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_PASTEBOARD}"
            )));
        }
        let mut pb = CoreDevicePasteboard::connect(&mut session).await?;
        pb.set_text(text).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, text, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice PasteboardService",
        ))
    }
}

/// Rotates the device 90 degrees via iOS 26/27+ `com.apple.coredevice.devicecontrol` over USB.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host` or when
/// the connected device's RSD table does not advertise [`SVC_ORIENTATION`].
pub async fn rotate_coredevice_orientation_usb(
    udid: Option<&str>,
    direction: NativeRotationDirection,
    config: &crate::host::HostProviderConfig,
) -> Result<NativeOrientationState, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_ORIENTATION) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_ORIENTATION}"
            )));
        }
        let mut orient = CoreDeviceOrientation::connect(&mut session).await?;
        orient.rotate(direction).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, direction, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice OrientationService",
        ))
    }
}

/// Steps the device through 90-degree rotations via iOS 26/27+ `com.apple.coredevice.devicecontrol`
/// until `target` orientation is reached.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host`, when
/// [`SVC_ORIENTATION`] is not advertised, or when `target` is unreachable on the device.
pub async fn set_coredevice_orientation_usb(
    udid: Option<&str>,
    target: DeviceOrientation,
    config: &crate::host::HostProviderConfig,
) -> Result<NativeOrientationState, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_ORIENTATION) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_ORIENTATION}"
            )));
        }
        let mut orient = CoreDeviceOrientation::connect(&mut session).await?;
        orient.set_orientation(target).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, target, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice OrientationService",
        ))
    }
}

/// Reads the current light/dark appearance via iOS 26/27+ `com.apple.coredevice.configuration`
/// over USB.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host` or when
/// the connected device's RSD table does not advertise [`SVC_CONFIGURATION`].
pub async fn get_coredevice_ui_style_usb(
    udid: Option<&str>,
    config: &crate::host::HostProviderConfig,
) -> Result<NativeUiStyle, IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_CONFIGURATION) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_CONFIGURATION}"
            )));
        }
        let mut cfg = CoreDeviceConfiguration::connect(&mut session).await?;
        cfg.get_user_interface_style().await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice ConfigurationService",
        ))
    }
}

/// Sets the system light/dark appearance via iOS 26/27+ `com.apple.coredevice.configuration`
/// over USB.
///
/// # Errors
/// Returns [`IosError::Unsupported`] when compiled without `--features idevice-host` or when
/// the connected device's RSD table does not advertise [`SVC_CONFIGURATION`].
pub async fn set_coredevice_ui_style_usb(
    udid: Option<&str>,
    style: NativeUiStyle,
    config: &crate::host::HostProviderConfig,
) -> Result<(), IosError> {
    #[cfg(feature = "idevice-host")]
    {
        let (provider, _) = crate::host::build_usbmuxd_provider(udid, config).await?;
        let mut session = crate::host::tunnel::UserspaceTunnelSession::establish(&provider).await?;
        if !session.has_service(SVC_CONFIGURATION) {
            return Err(IosError::Unsupported(format!(
                "device RSD does not advertise {SVC_CONFIGURATION}"
            )));
        }
        let mut cfg = CoreDeviceConfiguration::connect(&mut session).await?;
        cfg.set_user_interface_style(style).await
    }
    #[cfg(not(feature = "idevice-host"))]
    {
        let _ = (udid, style, config);
        Err(IosError::idevice_host_disabled(
            "CoreDevice ConfigurationService",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_displayservice_hevc_trailer_removes_exact_14_byte_suffix() {
        let mut frame = vec![0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAA, 0xBB];
        let clean_len = frame.len();
        frame.extend_from_slice(&DISPLAYSERVICE_HEVC_TRAILER);

        assert_eq!(strip_displayservice_hevc_trailer(&frame).len(), clean_len);
        assert_eq!(
            strip_displayservice_hevc_trailer(&frame),
            &[0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAA, 0xBB]
        );

        // Clean frames without the trailer pass through untouched.
        let clean = &[0x00, 0x00, 0x00, 0x01, 0x40, 0x01];
        assert_eq!(strip_displayservice_hevc_trailer(clean), clean);
    }

    #[test]
    fn sanitize_pt100_fls_strips_vrae_zero_without_corrupting_other_tokens() {
        assert_eq!(sanitize_pt100_fls("FLS;VRAE:0;SW:1;"), "FLS;SW:1;");
        assert_eq!(sanitize_pt100_fls("FLS;vrae:0;SW:1;"), "FLS;SW:1;");
        assert_eq!(sanitize_pt100_fls("FLS;SW:1;"), "FLS;SW:1;");
        assert_eq!(sanitize_pt100_fls("VRAE:0;"), PT100_RECOMMENDED_FLS);
    }

    #[test]
    fn display_stream_session_plan_enforces_audio_first_and_feature_mask_140() {
        let plan = DisplayStreamSessionPlan::for_display(1, "session-uuid-1");
        assert_eq!(plan.client_supported_features, 140);
        assert!(plan.start_audio_first);
        assert_eq!(plan.pt100_fls, "FLS;SW:1;");
        assert!(!plan.pt100_fls.contains(PT100_DISALLOWED_VRAE_TOKEN));
        assert_eq!(plan.client_session_id, "session-uuid-1");
    }

    #[test]
    fn normalized_to_hid_u16_clamps_and_scales_endpoints() {
        assert_eq!(normalized_to_hid_u16(-0.5), 0);
        assert_eq!(normalized_to_hid_u16(0.0), 0);
        assert_eq!(normalized_to_hid_u16(0.5), 32768);
        assert_eq!(normalized_to_hid_u16(1.0), u16::MAX);
        assert_eq!(normalized_to_hid_u16(1.5), u16::MAX);
        assert_eq!(normalized_to_hid_u16(f64::NAN), 0);
    }

    #[test]
    fn pasteboard_empty_ack_detector_and_default_policy_prevent_notes_hang() {
        assert_eq!(
            NativePasteboardPolicy::default(),
            NativePasteboardPolicy::PromiseSecondary
        );
        assert!(is_empty_pasteboard_ack_frame(None, None, 0));
        assert!(!is_empty_pasteboard_ack_frame(Some("general"), None, 0));
        assert!(!is_empty_pasteboard_ack_frame(None, Some(4), 0));
        assert!(!is_empty_pasteboard_ack_frame(None, None, 1));
    }

    #[test]
    fn parse_native_orientation_and_flat_fallback_match_expected_variants() {
        assert_eq!(
            parse_native_orientation("Portrait"),
            Some(DeviceOrientation::Portrait)
        );
        assert_eq!(
            parse_native_orientation("landscapeLeft"),
            Some(DeviceOrientation::LandscapeLeft)
        );
        assert_eq!(
            parse_native_orientation("PortraitUpsideDown"),
            Some(DeviceOrientation::PortraitUpsideDown)
        );
        assert_eq!(
            parse_native_orientation("landscape_right"),
            Some(DeviceOrientation::LandscapeRight)
        );
        assert_eq!(parse_native_orientation("FaceUp"), None);

        let flat_state = NativeOrientationState {
            orientation: "FaceUp".to_string(),
            non_flat_orientation: "LandscapeRight".to_string(),
            locked: false,
        };
        assert!(orientation_state_matches(
            &flat_state,
            DeviceOrientation::LandscapeRight
        ));
        assert!(!orientation_state_matches(
            &flat_state,
            DeviceOrientation::Portrait
        ));
    }
}
