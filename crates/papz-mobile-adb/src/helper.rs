//! Fast on-device `app_process` DEX helper bridge over `localabstract:papz_mobile_helper`.
//!
//! Pushes the tiny (~13 KB) embedded `papz-helper.dex` to `/data/local/tmp/papz-helper.dex`
//! (`shell` UID, zero APK install, zero network sockets) for:
//! - `<10 ms` `InputManager.injectInputEvent` taps & swipes
//! - True UTF-8 / Unicode / quote / space text injection
//! - Stall-free `UiAutomation.getRootInActiveWindow()` accessibility XML dumps
//! - Fast `UiAutomation.takeScreenshot()` PNG captures
//!
//! Every operation falls back cleanly to stock ADB commands if the helper is unavailable.

use crate::client::AndroidDevice;
use crate::wire::{AdbError, MAX_BINARY_PAYLOAD_BYTES, MAX_TEXT_PAYLOAD_BYTES};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const HELPER_SOCKET_NAME: &str = "papz_mobile_helper";
pub const HELPER_REMOTE_PATH: &str = "/data/local/tmp/papz-helper.dex";
pub const HELPER_EXPECTED_VERSION: &str = "0.1.7";

const HELPER_DEX_BYTES: &[u8] = include_bytes!("../assets/papz-helper.dex");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelperStatus {
    pub ok: bool,
    pub version: String,
    pub api: u32,
    pub input: bool,
    pub uiauto: bool,
    #[serde(default)]
    pub uiauto_err: String,
}

impl AndroidDevice {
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

    /// Ensures the matching `papz-helper.dex` daemon is running on the device (pushes via `sync:SEND`
    /// and starts `app_process` on cold boot; `<3 ms` no-op when already warm).
    pub async fn ensure_helper(&self) -> Result<HelperStatus, AdbError> {
        if let Ok(st) = self.helper_ping().await {
            if st.ok && st.version == HELPER_EXPECTED_VERSION {
                return Ok(st);
            }
            // Shut down older helper version cleanly before pushing the new DEX.
            let _ = self
                .wire()
                .device_abstract_exchange(self.serial(), HELPER_SOCKET_NAME, b"QUIT\n", 1024)
                .await;
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        // 1. Push embedded ~13 KB DEX over native ADB sync:SEND (0o644).
        self.wire()
            .sync_push_bytes(self.serial(), HELPER_DEX_BYTES, HELPER_REMOTE_PATH, 0o100644)
            .await?;

        // 2. Spawn detached `app_process` under `shell` UID (no network ports opened).
        let _ = self
            .exec_text(
                "CLASSPATH=/data/local/tmp/papz-helper.dex \
                 app_process /system/bin com.gtfostudios.papzhelper.Main \
                 </dev/null >/data/local/tmp/papz-helper.log 2>&1 &",
            )
            .await;

        // 3. Poll `PING` up to ~2 seconds until the abstract socket is ready.
        for _ in 0..16 {
            tokio::time::sleep(Duration::from_millis(125)).await;
            if let Ok(st) = self.helper_ping().await {
                if st.ok {
                    return Ok(st);
                }
            }
        }
        Err(AdbError::ProtocolFail(
            "papz-helper did not become ready on localabstract:papz_mobile_helper".to_string(),
        ))
    }

    pub async fn helper_tap(&self, x: i32, y: i32, duration_ms: u32) -> Result<(), AdbError> {
        let req = format!("TAP {x} {y} {duration_ms}\n");
        let (ok, body) = self
            .wire()
            .device_abstract_exchange(self.serial(), HELPER_SOCKET_NAME, req.as_bytes(), 4096)
            .await?;
        if ok {
            Ok(())
        } else {
            Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ))
        }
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
        let (ok, body) = self
            .wire()
            .device_abstract_exchange(self.serial(), HELPER_SOCKET_NAME, req.as_bytes(), 4096)
            .await?;
        if ok {
            Ok(())
        } else {
            Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ))
        }
    }

    pub async fn helper_type_utf8(&self, text: &str) -> Result<(), AdbError> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let req = format!("TYPE {b64}\n");
        let (ok, body) = self
            .wire()
            .device_abstract_exchange(self.serial(), HELPER_SOCKET_NAME, req.as_bytes(), 4096)
            .await?;
        if ok {
            Ok(())
        } else {
            Err(AdbError::ProtocolFail(
                String::from_utf8_lossy(&body).into_owned(),
            ))
        }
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
        let (ok, body) = self
            .wire()
            .device_abstract_exchange(
                self.serial(),
                HELPER_SOCKET_NAME,
                b"UI_XML\n",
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
