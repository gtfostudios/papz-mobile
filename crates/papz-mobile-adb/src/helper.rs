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
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const HELPER_SOCKET_NAME: &str = "papz_mobile_helper";
pub const HELPER_REMOTE_PATH: &str = "/data/local/tmp/papz-helper.dex";
pub const HELPER_EXPECTED_VERSION: &str = "0.2.0";
pub const HELPER_VERSION: &str = HELPER_EXPECTED_VERSION;
pub const HELPER_PROTOCOL_BANNER: &str = "PONG papz-helper v0.2.0";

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
}

/// Ephemeral accessibility event captured by `papz-helper.dex` (Toasts, notifications, windows).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event_type: String,
    pub package: String,
    pub text: String,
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

impl AndroidDevice {
    /// Returns a typed `HelperClient` view bound to this device.
    #[must_use]
    pub fn helper(&self) -> HelperClient {
        HelperClient::new(self.clone())
    }

    /// Pings a running `papz_mobile_helper` daemon on `localabstract:papz_mobile_helper`.
    pub async fn helper_ping(&self) -> Result<HelperStatus, AdbError> {
        let (ok, body) = self
            .wire()
            .device_abstract_exchange(
                self.serial(),
                HELPER_SOCKET_NAME,
                b"PING\n",
                MAX_TEXT_PAYLOAD_BYTES,
            )
            .await?;
        if !ok {
            return Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ));
        }
        serde_json::from_slice(&body)
            .map_err(|e| AdbError::MalformedResponse(format!("helper ping JSON: {e}")))
    }

    /// Gracefully shuts down any running `papz-helper.dex` daemon.
    pub async fn helper_quit(&self) -> Result<(), AdbError> {
        let _ = self
            .wire()
            .device_abstract_exchange(self.serial(), HELPER_SOCKET_NAME, b"QUIT\n", 1024)
            .await;
        Ok(())
    }

    /// Ensures the matching `papz-helper.dex` daemon is running on the device (pushes via `sync:SEND`
    /// and starts `app_process` on cold boot or version/hash mismatch; `<3 ms` no-op when warm).
    pub async fn ensure_helper(&self) -> Result<HelperStatus, AdbError> {
        let expected_hash = helper_dex_hash();
        if let Ok(st) = self.helper_ping().await {
            let hash_matches = st.dex_hash.is_empty() || st.dex_hash == expected_hash;
            if st.ok && st.version == HELPER_EXPECTED_VERSION && hash_matches {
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
            .wire()
            .device_abstract_exchange(
                self.serial(),
                HELPER_SOCKET_NAME,
                req.as_bytes(),
                MAX_TEXT_PAYLOAD_BYTES,
            )
            .await?;
        if ok {
            Ok(body)
        } else {
            Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ))
        }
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
        let req = format!("EVENTS_GET {since_seq}\n");
        let body = self.helper_simple_cmd(&req).await?;
        let text = String::from_utf8_lossy(&body);
        parse_helper_events_response(&text)
    }

    pub async fn helper_screencap_png(&self) -> Result<Vec<u8>, AdbError> {
        let (ok, body) = self
            .wire()
            .device_abstract_exchange(
                self.serial(),
                HELPER_SOCKET_NAME,
                b"SCREENCAP\n",
                MAX_BINARY_PAYLOAD_BYTES,
            )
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
            .wire()
            .device_abstract_exchange(
                self.serial(),
                HELPER_SOCKET_NAME,
                req.as_bytes(),
                MAX_BINARY_PAYLOAD_BYTES,
            )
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
            .wire()
            .device_abstract_exchange(
                self.serial(),
                HELPER_SOCKET_NAME,
                req.as_bytes(),
                MAX_TEXT_PAYLOAD_BYTES,
            )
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
    fn helper_status_deserializes_v01_and_v02_payloads() {
        let v01 = r#"{"ok":true,"version":"0.1.7","api":34,"input":true,"uiauto":true,"uiauto_err":""}"#;
        let st1: HelperStatus = serde_json::from_str(v01).expect("parse v0.1");
        assert_eq!(st1.version, "0.1.7");
        assert!(!st1.shell_ctx);
        assert!(st1.dex_hash.is_empty());

        let v02 = r#"{"ok":true,"banner":"PONG papz-helper v0.2.0","version":"0.2.0","api":35,"input":true,"uiauto":true,"shell_ctx":true,"clipboard":true,"events":true,"dex_hash":"0123456789abcdef","uiauto_err":""}"#;
        let st2: HelperStatus = serde_json::from_str(v02).expect("parse v0.2");
        assert_eq!(st2.version, HELPER_EXPECTED_VERSION);
        assert_eq!(st2.banner, HELPER_PROTOCOL_BANNER);
        assert!(st2.shell_ctx && st2.clipboard && st2.events);
        assert_eq!(st2.dex_hash, "0123456789abcdef");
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
            {"seq":5,"timestamp_ms":1710000002500,"event_type":"window_state_changed","package":"com.google.android.permissioncontroller","text":"GrantPermissionsActivity"}
        ]"#;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json.as_bytes());
        let (latest, events) =
            parse_helper_events_response(&format!("OK 5 {b64}")).expect("decode events");
        assert_eq!(latest, 5);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].seq, 4);
        assert_eq!(events[0].event_type, "toast");
        assert_eq!(events[0].text, "Saved ✓");
        assert_eq!(events[1].seq, 5);
        assert_eq!(events[1].event_type, "window_state_changed");
        assert_eq!(
            events[1].package,
            "com.google.android.permissioncontroller"
        );

        let empty_b64 = base64::engine::general_purpose::STANDARD.encode(b"[]");
        let (latest_empty, empty_events) =
            parse_helper_events_response(&format!("OK 5 {empty_b64}")).expect("empty");
        assert_eq!(latest_empty, 5);
        assert!(empty_events.is_empty());

        assert!(parse_helper_events_response("ERR boom").is_err());
        assert!(parse_helper_events_response("OK not_a_num W10=").is_err());
    }
}
