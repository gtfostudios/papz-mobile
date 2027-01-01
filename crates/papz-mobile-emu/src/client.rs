//! Android Emulator Console TCP controller (`127.0.0.1:<console_port>`) and media helpers.
//!
//! Authenticates automatically using `~/.emulator_console_auth_token` (or an explicit token),
//! maintains a pooled TCP console connection behind a `tokio::sync::Mutex`, and exposes gRPC
//! endpoint metadata (`grpc_endpoint()`, `has_grpc()`) alongside deterministic audio chunking
//! and Linux `v4l2loopback` virtual camera hints.

use crate::discovery::{find_emulator_for_serial, EmulatorInstance};
use crate::proto::{AudioFormat, AudioPacket, SensorType};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

/// Default per-command I/O timeout for the local Emulator Console TCP socket.
const DEFAULT_CONSOLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default inter-sample pause for [`EmulatorClient::shake_device`].
const DEFAULT_SHAKE_INTERVAL: Duration = Duration::from_millis(35);

/// Default audio chunk duration (ms) for 16kHz mono PCM injection packets.
const DEFAULT_AUDIO_CHUNK_MS: u32 = 30;

/// Sample rate (Hz) expected by [`build_inject_audio_packets`].
const AUDIO_SAMPLE_RATE_16K: u64 = 16_000;

#[derive(Debug, Error)]
pub enum EmuError {
    #[error("no running Android Emulator found for serial '{0}'")]
    NotFound(String),
    #[error("invalid emulator control argument: {0}")]
    InvalidArgument(String),
    #[error("emulator console requires authentication, but no auth token was found in ~/.emulator_console_auth_token")]
    AuthRequired,
    #[error("emulator console authentication rejected: {0}")]
    AuthFailed(String),
    #[error("emulator console command rejected: {0}")]
    CommandRejected(String),
    #[error("emulator console I/O timed out after {0} ms")]
    Timeout(u64),
    #[error("emulator console TCP I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Supported Android Emulator virtual hardware sensors (`sensor set <name> <x>:<y>:<z>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EmulatorSensor {
    Acceleration,
    Gyroscope,
    MagneticField,
    Light,
    Proximity,
    Pressure,
    Humidity,
    Temperature,
    HingeAngle0,
}

impl EmulatorSensor {
    /// Returns the exact Android Emulator Console `sensor set` sensor identifier.
    #[must_use]
    pub const fn console_name(self) -> &'static str {
        match self {
            Self::Acceleration => "acceleration",
            Self::Gyroscope => "gyroscope",
            Self::MagneticField => "magnetic-field",
            Self::Light => "light",
            Self::Proximity => "proximity",
            Self::Pressure => "pressure",
            Self::Humidity => "humidity",
            Self::Temperature => "temperature",
            Self::HingeAngle0 => "hinge-angle0",
        }
    }

    /// Maps this sensor to its AOSP `EmulatorController` protobuf [`SensorType`] enum value.
    #[must_use]
    pub const fn proto_sensor_type(self) -> SensorType {
        match self {
            Self::Acceleration => SensorType::Acceleration,
            Self::Gyroscope => SensorType::Gyroscope,
            Self::MagneticField => SensorType::MagneticField,
            Self::Light => SensorType::Light,
            Self::Proximity => SensorType::Proximity,
            Self::Pressure => SensorType::Pressure,
            Self::Humidity => SensorType::Humidity,
            Self::Temperature => SensorType::Temperature,
            Self::HingeAngle0 => SensorType::HingeAngle0,
        }
    }
}

impl FromStr for EmulatorSensor {
    type Err = EmuError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_ascii_lowercase().replace('_', "-");
        match normalized.as_str() {
            "acceleration" | "accel" | "accelerometer" => Ok(Self::Acceleration),
            "gyroscope" | "gyro" => Ok(Self::Gyroscope),
            "magnetic-field" | "magnetic" | "magnetometer" => Ok(Self::MagneticField),
            "light" => Ok(Self::Light),
            "proximity" | "prox" => Ok(Self::Proximity),
            "pressure" | "barometer" => Ok(Self::Pressure),
            "humidity" => Ok(Self::Humidity),
            "temperature" | "temp" => Ok(Self::Temperature),
            "hinge-angle0" | "hinge0" | "hinge" => Ok(Self::HingeAngle0),
            other => Err(EmuError::InvalidArgument(format!(
                "unknown emulator sensor '{other}'"
            ))),
        }
    }
}

struct ConsoleConn {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
}

/// Async controller for a running Android Emulator instance.
pub struct EmulatorClient {
    instance: EmulatorInstance,
    auth_token: Option<String>,
    io_timeout: Duration,
    conn: Mutex<Option<ConsoleConn>>,
}

impl EmulatorClient {
    /// Creates a client for a discovered [`EmulatorInstance`], loading
    /// `~/.emulator_console_auth_token` if present.
    #[must_use]
    pub fn new(instance: EmulatorInstance) -> Self {
        Self {
            instance,
            auth_token: load_default_console_auth_token(),
            io_timeout: DEFAULT_CONSOLE_TIMEOUT,
            conn: Mutex::new(None),
        }
    }

    /// Creates a client with an explicit console auth token and I/O timeout (useful for tests).
    #[must_use]
    pub fn with_auth_token(
        instance: EmulatorInstance,
        auth_token: Option<String>,
        io_timeout: Duration,
    ) -> Self {
        Self {
            instance,
            auth_token,
            io_timeout,
            conn: Mutex::new(None),
        }
    }

    /// Discovers the emulator matching `serial` (e.g. `"emulator-5554"`) and returns a ready client.
    pub fn for_serial(serial: &str) -> Result<Self, EmuError> {
        let inst = find_emulator_for_serial(serial)
            .ok_or_else(|| EmuError::NotFound(serial.to_string()))?;
        Ok(Self::new(inst))
    }

    /// Returns the underlying discovered [`EmulatorInstance`] metadata.
    #[must_use]
    pub const fn instance(&self) -> &EmulatorInstance {
        &self.instance
    }

    /// Returns the local gRPC endpoint URI (`http://127.0.0.1:<grpc_port>`) if advertised in
    /// `pid_<PID>.ini`.
    #[must_use]
    pub fn grpc_endpoint(&self) -> Option<String> {
        self.instance
            .grpc_port
            .map(|port| format!("http://127.0.0.1:{port}"))
    }

    /// Returns `true` when the emulator instance exposes an Android EmulatorController gRPC port.
    #[must_use]
    pub const fn has_grpc(&self) -> bool {
        self.instance.grpc_port.is_some()
    }

    /// Returns the gRPC bearer token from `pid_<PID>.ini`, if present.
    #[must_use]
    pub fn grpc_token(&self) -> Option<&str> {
        self.instance.grpc_token.as_deref()
    }

    /// Executes a single line command over the authenticated Emulator Console TCP session.
    pub async fn send_command(&self, command: &str) -> Result<String, EmuError> {
        if command.contains('\r') || command.contains('\n') {
            return Err(EmuError::InvalidArgument(
                "console command must not contain CR/LF characters".to_string(),
            ));
        }

        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            let fresh = self.connect_and_authenticate().await?;
            *guard = Some(fresh);
        }

        let conn = guard.as_mut().expect("connection initialized");
        let res = send_console_line(conn, command, self.io_timeout).await;
        if matches!(res, Err(EmuError::Io(_) | EmuError::Timeout(_))) {
            // Drop broken/timed-out socket so the next command establishes a fresh session.
            *guard = None;
        }
        res
    }

    /// Simulates touching or lifting a biometric fingerprint sensor (`finger touch <id>` /
    /// `finger remove`).
    pub async fn send_fingerprint(&self, finger_id: i32, touch: bool) -> Result<(), EmuError> {
        if touch {
            if finger_id <= 0 {
                return Err(EmuError::InvalidArgument(format!(
                    "fingerprint id must be positive, got {finger_id}"
                )));
            }
            self.send_command(&format!("finger touch {finger_id}")).await?;
        } else {
            self.send_command("finger remove").await?;
        }
        Ok(())
    }

    /// Updates the emulated GPS fix (`geo fix <lon> <lat> [alt]`).
    ///
    /// Note that Android Emulator Console expects **longitude first**, then latitude.
    pub async fn set_gps(
        &self,
        lat: f64,
        lon: f64,
        altitude_m: f64,
        speed_mps: f32,
    ) -> Result<(), EmuError> {
        if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
            return Err(EmuError::InvalidArgument(format!(
                "latitude must be in [-90, 90], got {lat}"
            )));
        }
        if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
            return Err(EmuError::InvalidArgument(format!(
                "longitude must be in [-180, 180], got {lon}"
            )));
        }
        if !altitude_m.is_finite() {
            return Err(EmuError::InvalidArgument(format!(
                "altitude must be finite, got {altitude_m}"
            )));
        }
        if !speed_mps.is_finite() || speed_mps < 0.0 {
            return Err(EmuError::InvalidArgument(format!(
                "speed_mps must be finite and >= 0, got {speed_mps}"
            )));
        }

        let cmd = if speed_mps > 0.0 {
            // Android Emulator `geo fix` velocity parameter is in knots (1 m/s = 1.943844 kt).
            let knots = f64::from(speed_mps) * 1.943_844_492_440_6;
            format!("geo fix {lon:.6} {lat:.6} {altitude_m:.2} 4 {knots:.2}")
        } else {
            format!("geo fix {lon:.6} {lat:.6} {altitude_m:.2}")
        };
        self.send_command(&cmd).await?;
        Ok(())
    }

    /// Sets a virtual hardware sensor (`sensor set <name> <x>:<y>:<z>`).
    pub async fn set_sensor(
        &self,
        sensor: EmulatorSensor,
        values: [f32; 3],
    ) -> Result<(), EmuError> {
        if values.iter().any(|v| !v.is_finite()) {
            return Err(EmuError::InvalidArgument(format!(
                "sensor values must be finite, got {values:?}"
            )));
        }
        let cmd = format!(
            "sensor set {} {:.4}:{:.4}:{:.4}",
            sensor.console_name(),
            values[0],
            values[1],
            values[2]
        );
        self.send_command(&cmd).await?;
        Ok(())
    }

    /// Runs a deterministic multi-sample accelerometer shake gesture macro and restores resting
    /// gravity (`[0.0, 9.81, 0.0]`).
    pub async fn shake_device(&self) -> Result<(), EmuError> {
        self.shake_device_with_interval(DEFAULT_SHAKE_INTERVAL).await
    }

    /// Variant of [`Self::shake_device`] with an explicit inter-sample interval (useful for tests).
    pub async fn shake_device_with_interval(&self, interval: Duration) -> Result<(), EmuError> {
        const SHAKE_SAMPLES: [[f32; 3]; 7] = [
            [22.5, 9.81, 0.0],
            [-22.5, 9.81, 0.0],
            [24.0, 12.0, 2.5],
            [-24.0, 7.5, -2.5],
            [18.0, 11.0, 1.5],
            [-18.0, 8.5, -1.5],
            [0.0, 9.81, 0.0],
        ];

        for (idx, sample) in SHAKE_SAMPLES.iter().enumerate() {
            self.set_sensor(EmulatorSensor::Acceleration, *sample).await?;
            if idx + 1 < SHAKE_SAMPLES.len() && !interval.is_zero() {
                tokio::time::sleep(interval).await;
            }
        }
        Ok(())
    }

    /// Sets the primary foldable hinge posture (`hinge-angle0` sensor, degrees in `0..=360`).
    pub async fn set_foldable_posture(&self, hinge_angle_deg: f32) -> Result<(), EmuError> {
        if !hinge_angle_deg.is_finite() || !(0.0..=360.0).contains(&hinge_angle_deg) {
            return Err(EmuError::InvalidArgument(format!(
                "hinge_angle_deg must be in [0, 360], got {hinge_angle_deg}"
            )));
        }
        self.set_sensor(EmulatorSensor::HingeAngle0, [hinge_angle_deg, 0.0, 0.0])
            .await
    }

    /// Updates simulated battery percentage (`0..=100`) and AC charging state
    /// (`power capacity <pct>` + `power ac on|off`).
    pub async fn set_battery(&self, level_pct: u8, charging: bool) -> Result<(), EmuError> {
        if level_pct > 100 {
            return Err(EmuError::InvalidArgument(format!(
                "battery level_pct must be in 0..=100, got {level_pct}"
            )));
        }
        self.send_command(&format!("power capacity {level_pct}")).await?;
        let ac_state = if charging { "on" } else { "off" };
        self.send_command(&format!("power ac {ac_state}")).await?;
        Ok(())
    }

    /// Chunks 16 kHz mono signed-16-bit PCM into backpressure-paced protobuf [`AudioPacket`]
    /// payloads (defaulting to 30 ms / 480 samples / 960 bytes per packet when `chunk_ms == 0`).
    #[must_use]
    pub fn build_inject_audio_packets(pcm_16k_mono: &[i16], chunk_ms: u32) -> Vec<Vec<u8>> {
        build_inject_audio_packets(pcm_16k_mono, chunk_ms)
    }

    /// Returns a clean setup hint for feeding a still image or video into an Android Emulator
    /// virtual camera via `-camera-back webcam0` and Linux `v4l2loopback`.
    #[must_use]
    pub fn v4l2_camera_hint(image_path: &Path) -> String {
        v4l2_camera_hint(image_path)
    }

    async fn connect_and_authenticate(&self) -> Result<ConsoleConn, EmuError> {
        let addr = format!("127.0.0.1:{}", self.instance.console_port);
        let stream = timeout(self.io_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| EmuError::Timeout(self.io_timeout.as_millis() as u64))??;
        let _ = stream.set_nodelay(true);

        let (read_half, write_half) = stream.into_split();
        let mut conn = ConsoleConn {
            reader: BufReader::new(read_half),
            writer: write_half,
        };

        // 1. Read the Emulator Console greeting banner until `OK`.
        let banner = read_console_response(&mut conn.reader, self.io_timeout).await?;

        // 2. Authenticate if the banner requires a token.
        let needs_auth = banner.contains("Authentication required") || banner.contains("type 'auth");
        if needs_auth {
            let token = self.auth_token.as_deref().ok_or(EmuError::AuthRequired)?;
            send_console_line(&mut conn, &format!("auth {token}"), self.io_timeout)
                .await
                .map_err(|err| match err {
                    EmuError::CommandRejected(reason) => EmuError::AuthFailed(reason),
                    other => other,
                })?;
        }

        Ok(conn)
    }
}

/// Chunks 16 kHz mono signed-16-bit PCM into protobuf [`AudioPacket`] wire frames paced at
/// `chunk_ms` (defaulting to 30 ms = 480 samples = 960 bytes when `chunk_ms == 0`).
///
/// The first packet carries the full [`AudioFormat::pcm_16k_mono`] descriptor; every packet
/// carries a monotonically increasing microsecond timestamp for gRPC `injectAudio` streaming.
#[must_use]
pub fn build_inject_audio_packets(pcm_16k_mono: &[i16], chunk_ms: u32) -> Vec<Vec<u8>> {
    if pcm_16k_mono.is_empty() {
        return Vec::new();
    }
    let effective_ms = if chunk_ms == 0 {
        DEFAULT_AUDIO_CHUNK_MS
    } else {
        chunk_ms
    };
    let samples_per_chunk = ((AUDIO_SAMPLE_RATE_16K * u64::from(effective_ms)) / 1000).max(1) as usize;
    let format = AudioFormat::pcm_16k_mono();

    let mut packets = Vec::with_capacity(pcm_16k_mono.len().div_ceil(samples_per_chunk));
    for (idx, chunk) in pcm_16k_mono.chunks(samples_per_chunk).enumerate() {
        let mut audio_bytes = Vec::with_capacity(chunk.len() * 2);
        for &sample in chunk {
            audio_bytes.extend_from_slice(&sample.to_le_bytes());
        }
        let packet = AudioPacket {
            format: Some(format),
            timestamp_us: (idx as u64) * u64::from(effective_ms) * 1000,
            audio: audio_bytes,
        };
        packets.push(packet.encode());
    }
    packets
}

/// Builds a concise, actionable setup guide for injecting a still image into an Android Emulator
/// camera on Linux via `v4l2loopback` + `-camera-back webcam0`.
#[must_use]
pub fn v4l2_camera_hint(image_path: &Path) -> String {
    let path_display = image_path.display();
    format!(
        "Android Emulator virtual camera setup for '{path_display}':\n\
         1. Load Linux v4l2loopback: `sudo modprobe v4l2loopback devices=1 video_nr=10 card_label=\"PapzCam\" exclusive_caps=1`\n\
         2. Stream the image into /dev/video10: `ffmpeg -re -loop 1 -i \"{path_display}\" -vf format=yuv420p -f v4l2 /dev/video10`\n\
         3. Launch the emulator with `-camera-back webcam0` (or `-camera-front webcam0`).\n\
         Tip: For Flutter debug builds with `ext.papz.camera.inject`, use the Dart VM bridge directly without v4l2loopback."
    )
}

fn load_default_console_auth_token() -> Option<String> {
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()?;
    let token_path = PathBuf::from(home).join(".emulator_console_auth_token");
    let raw = std::fs::read_to_string(token_path).ok()?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

async fn send_console_line(
    conn: &mut ConsoleConn,
    command: &str,
    io_timeout: Duration,
) -> Result<String, EmuError> {
    let line = format!("{command}\r\n");
    timeout(io_timeout, async {
        conn.writer.write_all(line.as_bytes()).await?;
        conn.writer.flush().await?;
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| EmuError::Timeout(io_timeout.as_millis() as u64))??;

    read_console_response(&mut conn.reader, io_timeout).await
}

async fn read_console_response(
    reader: &mut BufReader<OwnedReadHalf>,
    io_timeout: Duration,
) -> Result<String, EmuError> {
    timeout(io_timeout, async {
        let mut body = Vec::new();
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(EmuError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "emulator console closed TCP connection",
                )));
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed == "OK" {
                return Ok(body.join("\n"));
            }
            if let Some(reason) = trimmed.strip_prefix("KO:") {
                return Err(EmuError::CommandRejected(reason.trim().to_string()));
            }
            body.push(trimmed.to_string());
        }
    })
    .await
    .map_err(|_| EmuError::Timeout(io_timeout.as_millis() as u64))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    fn test_instance(console_port: u16) -> EmulatorInstance {
        EmulatorInstance {
            pid: 55555,
            serial: format!("emulator-{console_port}"),
            console_port,
            grpc_port: Some(8554),
            grpc_token: Some("grpc-secret".to_string()),
            avd_id: Some("Pixel_8_API_35".to_string()),
            avd_dir: None,
        }
    }

    #[tokio::test]
    async fn console_client_authenticates_and_sends_controls_against_mock_tcp() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded);

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);

            w.write_all(
                b"Android Console: Authentication required\r\n\
                  Android Console: type 'auth <auth_token>' to authenticate\r\n\
                  OK\r\n",
            )
            .await
            .unwrap();
            w.flush().await.unwrap();

            let mut authed = false;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).await.unwrap();
                if n == 0 {
                    break;
                }
                let cmd = line.trim().to_string();
                recorded_srv.lock().await.push(cmd.clone());

                if !authed {
                    if cmd == "auth test-console-token" {
                        authed = true;
                        w.write_all(b"Android Console: type 'help' for a list of commands\r\nOK\r\n")
                            .await
                            .unwrap();
                    } else {
                        w.write_all(b"KO: authentication failed\r\n").await.unwrap();
                    }
                } else {
                    w.write_all(b"OK\r\n").await.unwrap();
                }
                w.flush().await.unwrap();
            }
        });

        let client = EmulatorClient::with_auth_token(
            test_instance(port),
            Some("test-console-token".to_string()),
            Duration::from_secs(2),
        );

        assert!(client.has_grpc());
        assert_eq!(client.grpc_endpoint().as_deref(), Some("http://127.0.0.1:8554"));
        assert_eq!(client.grpc_token(), Some("grpc-secret"));

        client.send_fingerprint(3, true).await.expect("finger touch");
        client.send_fingerprint(3, false).await.expect("finger remove");
        client
            .set_gps(-33.8688, 151.2093, 42.5, 0.0)
            .await
            .expect("geo fix");
        client
            .set_sensor(EmulatorSensor::Light, [450.0, 0.0, 0.0])
            .await
            .expect("sensor set");
        client
            .set_foldable_posture(120.0)
            .await
            .expect("foldable posture");
        client.set_battery(82, true).await.expect("battery");
        client
            .shake_device_with_interval(Duration::ZERO)
            .await
            .expect("shake");

        drop(client);
        let _ = server.await;

        let cmds = recorded.lock().await;
        assert_eq!(cmds[0], "auth test-console-token");
        assert_eq!(cmds[1], "finger touch 3");
        assert_eq!(cmds[2], "finger remove");
        assert_eq!(cmds[3], "geo fix 151.209300 -33.868800 42.50");
        assert_eq!(cmds[4], "sensor set light 450.0000:0.0000:0.0000");
        assert_eq!(cmds[5], "sensor set hinge-angle0 120.0000:0.0000:0.0000");
        assert_eq!(cmds[6], "power capacity 82");
        assert_eq!(cmds[7], "power ac on");
        // Shake macro emits 7 accelerometer samples ending at resting gravity.
        assert_eq!(cmds.len(), 8 + 7);
        assert_eq!(cmds[8], "sensor set acceleration 22.5000:9.8100:0.0000");
        assert_eq!(cmds[14], "sensor set acceleration 0.0000:9.8100:0.0000");
    }

    #[test]
    fn builds_30ms_pcm_audio_packets_and_v4l2_hint() {
        // 1000 samples at 16kHz with 30ms chunks (480 samples/chunk) -> 3 packets: 480, 480, 40.
        let pcm: Vec<i16> = (0..1000).map(|i| (i * 10) as i16).collect();
        let packets = EmulatorClient::build_inject_audio_packets(&pcm, 30);
        assert_eq!(packets.len(), 3);
        // Each packet carries 960B, 960B, 80B audio payload plus protobuf headers.
        assert!(packets[0].len() > 960);
        assert!(packets[1].len() > 960);
        assert!(packets[2].len() > 80 && packets[2].len() < 120);

        // Empty PCM returns zero packets; chunk_ms == 0 defaults to 30ms.
        assert!(build_inject_audio_packets(&[], 30).is_empty());
        assert_eq!(build_inject_audio_packets(&pcm, 0).len(), 3);

        let hint = EmulatorClient::v4l2_camera_hint(Path::new("/tmp/qr_code.png"));
        assert!(hint.contains("v4l2loopback"));
        assert!(hint.contains("-camera-back webcam0"));
        assert!(hint.contains("/tmp/qr_code.png"));
    }

    #[test]
    fn parses_emulator_sensor_names() {
        assert_eq!(
            "hinge-angle0".parse::<EmulatorSensor>().unwrap(),
            EmulatorSensor::HingeAngle0
        );
        assert_eq!(
            "magnetic_field".parse::<EmulatorSensor>().unwrap(),
            EmulatorSensor::MagneticField
        );
        assert!("unknown_sensor".parse::<EmulatorSensor>().is_err());
    }

    #[tokio::test]
    async fn validates_arguments_and_reports_auth_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            w.write_all(b"Android Console: Authentication required\r\nOK\r\n")
                .await
                .unwrap();
            w.flush().await.unwrap();
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            w.write_all(b"KO: bad token\r\n").await.unwrap();
            w.flush().await.unwrap();
        });

        let client = EmulatorClient::with_auth_token(
            test_instance(port),
            Some("wrong-token".to_string()),
            Duration::from_secs(2),
        );
        assert!(matches!(
            client.set_gps(91.0, 0.0, 0.0, 0.0).await,
            Err(EmuError::InvalidArgument(_))
        ));
        assert!(matches!(
            client.set_battery(101, false).await,
            Err(EmuError::InvalidArgument(_))
        ));
        assert!(matches!(
            client.set_foldable_posture(400.0).await,
            Err(EmuError::InvalidArgument(_))
        ));
        assert!(matches!(
            client.send_fingerprint(0, true).await,
            Err(EmuError::InvalidArgument(_))
        ));
        assert!(matches!(
            client.send_fingerprint(1, true).await,
            Err(EmuError::AuthFailed(_))
        ));
        let _ = server.await;
    }
}
